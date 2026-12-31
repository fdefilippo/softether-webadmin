// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

// The change of single items of the configuration of the VPN Server (spec
// Tappa 7a, 6.6 step 3 and 7): GetConfig, the items changed in place, one
// SetConfig, the wait for the restart it causes and the check of the items
// the restarted server holds. The page that asks for it decides what to
// change and whether a downloaded copy is needed first; this part does not.

// configEditOutcome is the outcome of a change of items of the configuration.
type configEditOutcome string

const (
	// editDone: the server came back with the items as wanted.
	editDone configEditOutcome = "done"
	// editUnchanged: the items already had the wanted values, nothing was
	// sent.
	editUnchanged configEditOutcome = "unchanged"
	// editNotApplied: the server came back with other values.
	editNotApplied configEditOutcome = "not_applied"
	// editUnverified: the server did not come back in time, or its
	// configuration could not be read again.
	editUnverified configEditOutcome = "unverified"
	// editFailed: SetConfig was refused, nothing changed.
	editFailed configEditOutcome = "failed"
)

// configEditResult is what applyConfigEdits did. The maps are keyed by
// Edit.Key (the folders and the name of the item, "DDnsClient/Disabled"), so
// that two items with the same name in different folders do not collide.
type configEditResult struct {
	// Outcome is "" when nothing was attempted because of Stale or
	// Unreadable.
	Outcome configEditOutcome
	// Before holds the values read before the change, After those read from
	// the restarted server (empty if they were not read). An item the file
	// lacks has SoftEther's default value (false, 0).
	Before, After map[string]string
	// Stale: the ConfigRevision was not the expected one; nothing written.
	Stale bool
	// Unreadable: the configuration does not parse, lacks a folder of an
	// edit, or does not take an edit; nothing written.
	Unreadable bool
	// Detail is the SoftEther error of a refused SetConfig.
	Detail string
	// Method is the call that failed when the error comes with an empty
	// Outcome: GetConfig or GetServerStatus.
	Method string
	// Unauthorized is set when, after SetConfig, the restarted server turned
	// out not to take the password of the session: its answer to the wait for
	// the restart, or to the reread of the configuration, was unauthorized.
	// The Outcome is what is known (unverified), and the caller ends the
	// session as for any other unauthorized read (expireSession).
	Unauthorized error
}

// applyConfigEdits sets the items of edits in the configuration of the
// server with cred, the credential of the server administrator, and with no
// other call to the server in flight (exclusiveRPC):
// GetConfig, refused if wantRev is given and the ConfigRevision is another
// (Stale) or the file does not take the edits (Unreadable); the current
// values (Before), and nothing more if they are already the wanted ones;
// the StartTime of the server; one SetConfig of the file with only those
// items changed, never repeated on an uncertain outcome, and the restart it
// causes (writeConfigRestart, the certificate does not change); GetConfig
// again and the values of the restarted server (After); the probe.
// Everything after SetConfig is detached from the request, as in
// applyRestore. No session of the panel is closed: the administrator
// password does not change.
//
// The error is that of a call the caller shows with failRPC, and comes in
// one of two ways:
//   - with an empty Outcome: GetConfig or GetServerStatus failed (server
//     unreachable, session not authorized), nothing was written;
//   - with Outcome editFailed: SetConfig was attempted and refused other
//     than by SoftEther (not sent, or not authorized). The caller records
//     the attempted write (its audit event, as for any editFailed) before
//     it calls failRPC.
//
// A SetConfig refused by SoftEther is editFailed with Detail and a nil
// error. Neither the error, nor the log, nor the result ever quotes the
// file.
//
// The caller holds the "server-config" object lock.
func (s *Server) applyConfigEdits(r *http.Request, cred rpc.Credential, edits []softcfg.Edit, wantRev *uint32) (configEditResult, error) {
	var (
		res configEditResult
		err error
	)
	_ = s.exclusiveRPC(r.Context(), func(ctx context.Context) error {
		res, err = s.applyConfigEditsLocked(ctx, r, cred, edits, wantRev)
		return nil
	})
	return res, err
}

// applyConfigEditsLocked is applyConfigEdits for a caller that already holds
// exclusiveRPC (and the "server-config" object lock): the "Restore to Factory
// Default", which changes the TLS versions in the exclusive section in which
// it reset the server. ctx is what the calls before SetConfig run with; r
// gives the language of the detail of a refusal.
func (s *Server) applyConfigEditsLocked(ctx context.Context, r *http.Request, cred rpc.Credential, edits []softcfg.Edit, wantRev *uint32) (configEditResult, error) {
	var (
		res       configEditResult
		attempted bool
		waited    time.Duration
	)
	err := func() error {
		s.mu.RLock()
		generation := s.stateGen
		s.mu.RUnlock()
		failed := func(method string, err error) error {
			res.Method = method
			return callError(generation, fmt.Errorf("%s: %w", method, err))
		}

		cur, err := s.d.API.GetConfig(ctx, cred)
		if err != nil {
			return failed("GetConfig", err)
		}
		d := bytes.TrimRight(cur.FileData, "\x00")
		summary, ok := configSummary(d)
		if !ok {
			res.Unreadable = true
			return nil
		}
		if wantRev != nil && summary.Revision != *wantRev {
			res.Stale = true
			return nil
		}
		before, err := lookupEdits(d, edits)
		if err != nil {
			s.d.Audit.Slog().Error("config edit: items not read", "err", err.Error())
			res.Unreadable = true
			return nil
		}
		res.Before = before
		if editsHold(before, edits) {
			res.Outcome = editUnchanged
			return nil
		}
		next, err := softcfg.Apply(d, edits)
		if err != nil {
			s.d.Audit.Slog().Error("config edit: items not changed", "err", err.Error())
			res.Unreadable = true
			return nil
		}

		status, err := s.d.API.GetServerStatus(ctx, cred)
		if err != nil {
			return failed("GetServerStatus", err)
		}

		// The certificate does not change: there is none to trust, and so
		// waitRestart needs no pin.
		attempted = true
		cw := s.writeConfigRestart(ctx, r, cred, next, status.StartTime.Time, "", "", func(ctx context.Context, cw configWrite) {
			switch {
			case cw.WaitErr != nil:
				s.d.Audit.Slog().Error("config edit: wait for the restart failed", "err", cw.WaitErr.Error())
				res.Outcome = editUnverified
			case !cw.Restarted:
				s.d.Audit.Slog().Warn("config edit: the server did not come back in time")
				res.Outcome = editUnverified
			case cw.AuthLost:
				s.d.Audit.Slog().Warn("config edit: the restarted server refuses the password of the session")
				res.Outcome = editUnverified
				res.Unauthorized = fmt.Errorf("GetServerStatus: %w", rpc.ErrUnauthorized)
			default:
				var verr error
				res.Outcome, res.After, verr = s.verifyEdits(ctx, cred, edits)
				if errors.Is(verr, rpc.ErrUnauthorized) {
					res.Unauthorized = fmt.Errorf("GetConfig: %w", verr)
				}
			}
		})
		waited = cw.Waited
		if cw.Refused {
			res.Outcome, res.Detail = editFailed, cw.Detail
			return cw.Err // nil when SoftEther refused it: Detail says why
		}
		return nil
	}()
	if attempted {
		s.d.Audit.Slog().Info("config edit", "wait_ms", waited.Milliseconds(), "outcome", string(res.Outcome), "items", editNames(edits))
	}
	return res, err
}

// verifyEdits reads the configuration of the restarted server: done if the
// items have the wanted values, not applied if not, unverified (and no
// values) if it cannot be read, with the error of the read when that is why.
func (s *Server) verifyEdits(ctx context.Context, cred rpc.Credential, edits []softcfg.Edit) (configEditOutcome, map[string]string, error) {
	cur, err := s.d.API.GetConfig(ctx, cred)
	if err != nil {
		s.d.Audit.Slog().Error("config edit: configuration of the restarted server not read", "err", err.Error())
		return editUnverified, nil, err
	}
	after, err := lookupEdits(bytes.TrimRight(cur.FileData, "\x00"), edits)
	if err != nil {
		s.d.Audit.Slog().Error("config edit: items of the restarted server not read", "err", err.Error())
		return editUnverified, nil, nil
	}
	if editsHold(after, edits) {
		return editDone, after, nil
	}
	return editNotApplied, after, nil
}

// lookupEdits reads the current value of the item of every edit, keyed by
// Edit.Key; a missing item has SoftEther's default. An item of another type
// than the edit's is an error, as softcfg.Apply would refuse it.
func lookupEdits(d []byte, edits []softcfg.Edit) (map[string]string, error) {
	out := make(map[string]string, len(edits))
	for _, e := range edits {
		it, ok, err := softcfg.Lookup(d, e.Path, e.Name)
		switch {
		case err != nil:
			return nil, err
		case !ok:
			out[e.Key()] = defaultItemValue(e.Type)
		case it.Type != e.Type:
			return nil, fmt.Errorf("%w: item has another type", softcfg.ErrEditType)
		default:
			out[e.Key()] = it.Value
		}
	}
	return out, nil
}

// defaultItemValue is the value SoftEther reads for an item of type typ the
// file lacks.
func defaultItemValue(typ string) string {
	if typ == "bool" {
		return "false"
	}
	return "0"
}

// editsHold reports whether values has every item of edits at its wanted
// value: a bool compared without regard to case, a uint as a number.
func editsHold(values map[string]string, edits []softcfg.Edit) bool {
	for _, e := range edits {
		v := values[e.Key()]
		switch e.Type {
		case "bool":
			if !strings.EqualFold(v, e.Value) {
				return false
			}
		default:
			a, errA := strconv.ParseUint(v, 10, 32)
			b, errB := strconv.ParseUint(e.Value, 10, 32)
			if errA != nil || errB != nil || a != b {
				return false
			}
		}
	}
	return true
}

// editNames are the keys of the items of edits, for the log.
func editNames(edits []softcfg.Edit) string {
	names := make([]string, len(edits))
	for i, e := range edits {
		names[i] = e.Key()
	}
	return strings.Join(names, ",")
}
