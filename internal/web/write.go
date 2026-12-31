// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

var ErrConflict = errors.New("web: object changed since the form was loaded")

type WriteOutcome int

const (
	WriteOK WriteOutcome = iota
	WriteRefused
	WriteUncertain
)

// Result is the audit value of the outcome: ok, refused or uncertain.
func (o WriteOutcome) Result() string {
	switch o {
	case WriteOK:
		return "ok"
	case WriteRefused:
		return "refused"
	}
	return "uncertain"
}

// execWrite executes the write once under the shared RPC gate and, unless the
// server refused it, asks the server to save its configuration (flushConfig)
// within the same hold of the gate. The outcome is the write's alone.
//
// A write sent with a Virtual Hub Administrator's credential (a user name) is
// not followed by a Flush: the server refuses Flush to them (52) and saves
// the change by itself (design 5.9), so there is no Flush, no config_flush
// event and no change to the global "not saved" warning. It is decided on
// the credential, so that no caller can forget it. Nor is a write that says it
// changes nothing of the configuration (writeReq.NoFlush).
func (s *Server) execWrite(ctx context.Context, wr writeReq, do func(context.Context) error) (outcome WriteOutcome, err error) {
	gen, err := s.withRPC(ctx, func(ctx context.Context) error {
		var err error
		outcome, err = s.execWriteLocked(ctx, do)
		if outcome != WriteRefused && wr.Cred.Username == "" && !wr.NoFlush {
			s.flushConfig(ctx, wr)
		}
		return err
	})
	if err != nil {
		var ce *rpcCallError
		if errors.As(err, &ce) {
			return outcome, err
		}
	}
	return outcome, callError(gen, err)
}

// writeTimeout is how long a write may take: the detached context of
// execWriteLocked ends then.
const writeTimeout = 30 * time.Second

// execWriteOutsideGate is execWrite for the one write that may take minutes,
// the change of the DDNS hostname, which waits for a service on the Internet
// (up to 150 s): do runs once, detached from the browser, with timeout, and
// WITHOUT the RPC gate. The gate is a sync.RWMutex: a shared hold of that
// length would make every exclusiveRPC (restore or edit of the configuration,
// change of the certificate) wait for it and, as a waiting writer keeps new
// readers out, every other page and the probe loop with it. The price is that
// such an operation may run meanwhile: a restart or a new certificate makes
// the call fail or its outcome uncertain, which the caller already reports
// as it does for any write. The call made by do must carry its own limit
// (rpc.WithCallTimeout), or the client's of 15 s ends it first. The Flush
// that follows a write not refused takes the gate, shared, for its own time.
func (s *Server) execWriteOutsideGate(ctx context.Context, wr writeReq, timeout time.Duration, do func(context.Context) error) (WriteOutcome, error) {
	outcome, err := s.execWriteLockedWithin(ctx, timeout, do)
	if outcome != WriteRefused && wr.Cred.Username == "" && !wr.NoFlush {
		// flushConfig reports nothing to the gate: the callback never fails.
		_, _ = s.withRPC(ctx, func(ctx context.Context) error { s.flushConfig(ctx, wr); return nil })
	}
	return outcome, err
}

// execWriteLocked executes once, detached from browser cancellation. The caller
// already holds a gate mode; this helper must never acquire rpcGate itself.
func (s *Server) execWriteLocked(ctx context.Context, do func(context.Context) error) (WriteOutcome, error) {
	return s.execWriteLockedWithin(ctx, writeTimeout, do)
}

// execWriteLockedWithin is execWriteLocked with the write's time limit given.
func (s *Server) execWriteLockedWithin(ctx context.Context, timeout time.Duration, do func(context.Context) error) (WriteOutcome, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	err := do(ctx)
	if err == nil {
		s.d.Audit.Slog().Debug("write outcome", "outcome", "ok")
		return WriteOK, nil
	}
	s.mu.RLock()
	gen := s.stateGen
	s.mu.RUnlock()
	var api *rpc.APIError
	if errors.Is(err, rpc.ErrNotSent) || errors.As(err, &api) || errors.Is(err, rpc.ErrUnauthorized) {
		s.d.Audit.Slog().Debug("write outcome", "outcome", "refused")
		return WriteRefused, callError(gen, err)
	}
	s.d.Audit.Slog().Debug("write outcome", "outcome", "uncertain")
	return WriteUncertain, callError(gen, err)
}

func (s *Server) reconcile(ctx context.Context, reread func(context.Context) error) bool {
	if st := s.probeNow(ctx); st != softether.StatePasswordSet {
		s.d.Audit.Slog().Debug("reconcile skipped", "state", st.String())
		return false
	}
	gen, err := s.withRPC(ctx, reread)
	if err != nil {
		s.observe(gen, err)
		return false
	}
	return s.publishCurrent(gen, func() {})
}

// WriteDisplay is caller-approved display text, never an RPC request or key.
// A nil data argument means that reconciliation could not read current state.
type WriteDisplay struct{ Text string }

func (s *Server) renderWriteResult(w http.ResponseWriter, r *http.Request, sess *Session, method string, outcome WriteOutcome, err error, data any) {
	if outcome == WriteRefused {
		if errors.Is(err, rpc.ErrUnauthorized) {
			s.failRPC(w, r, sess, method, err)
			return
		}
		if s.apiErrorPage(w, r, err) {
			return
		}
		s.failRPC(w, r, sess, method, err)
		return
	}
	if outcome == WriteUncertain {
		ev := audit.Event{Action: "write_uncertain", Role: roleServerAdmin, Method: method, Result: "uncertain"}
		if sess != nil {
			ev.Role, ev.Hub = roleOf(sess), sess.Hub
		}
		s.audit(r, ev)
		// Accept only a deliberately constructed display DTO, never fmt/JSON of any.
		display, _ := data.(*WriteDisplay)
		s.rnd.Page(w, r, "uncertain_write", display)
	}
}

type ConfirmData struct {
	// TitleKey is the page heading: the question about the object, formatted
	// with Args ("Delete Hub %s?"). BodyKey, optional and without format
	// verbs, says what the action changes or loses.
	TitleKey, BodyKey string
	Args              []any
	Action            string
	Fields            map[string]string
	// Back is where Cancel leads; empty means the dashboard.
	Back string
	// Danger styles the confirm button as destructive (deletion, replacing
	// the certificate); otherwise it is the primary action.
	Danger bool
	// Notes are listed under the body: what else the action leaves behind or
	// changes. Their text is already translated and is escaped on output.
	Notes []ConfirmNote
	// Multipart makes the confirmation post its fields as multipart/form-data,
	// for an action whose route reads that and nothing else (pemMultipart).
	Multipart bool
	// SubmitKey labels the confirm button when the action is more than the
	// question says (stop, apply and restart); empty means confirm.submit.
	SubmitKey string
}

// ConfirmNote is a line of the notes list of the confirmation page. Href and
// LinkKey are optional: a link to an internal page, labelled by the catalog
// text LinkKey.
type ConfirmNote struct {
	Text, Href, LinkKey string
}

// ConfirmTitle is the heading of the confirmation page.
func (v View) ConfirmTitle() string { d := v.Data.(ConfirmData); return v.T(d.TitleKey, d.Args...) }

// ConfirmBody is the text under the heading, or "" when there is none.
func (v View) ConfirmBody() string {
	d := v.Data.(ConfirmData)
	if d.BodyKey == "" {
		return ""
	}
	return v.T(d.BodyKey)
}

// Crumb is the breadcrumb of a page under a menu item: the menu group, and
// the item with its link.
type Crumb struct{ GroupKey, ItemKey, Path string }

// ConfirmCrumb is the menu item that the page the confirmation came from
// (Back) belongs to.
func (v View) ConfirmCrumb() Crumb {
	d := v.Data.(ConfirmData)
	for _, g := range serverNav {
		for _, it := range g.Items {
			if d.Back == it.Path || strings.HasPrefix(d.Back, it.Path+"/") {
				return Crumb{GroupKey: g.Key, ItemKey: it.Key, Path: it.Path}
			}
		}
	}
	return Crumb{GroupKey: "nav.group.server", ItemKey: "nav.overview", Path: "/dashboard"}
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request, data ConfirmData) {
	// Fields are trusted textual form values; reserved fields cannot shadow tokens.
	for k := range data.Fields {
		if strings.EqualFold(k, "csrf") || strings.EqualFold(k, "confirm") {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
	}
	if safeNext(data.Action) != data.Action {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	for _, n := range data.Notes {
		if n.Href != "" && safeNext(n.Href) != n.Href {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
	}
	if data.Back == "" {
		data.Back = "/dashboard"
	}
	s.rnd.Page(w, r, "confirm", data)
}

func (s *Server) requireServerAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := SessionFrom(r.Context())
		if !ok || sess.Cred.Username != "" {
			s.errorText(w, r, http.StatusForbidden, "error.forbidden", "/")
			return
		}
		next.ServeHTTP(w, r)
	})
}
