// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// "Restore to Factory Default" (design 2026-12-31): the button of the "Edit
// Config File" window of VPN Server Manager, RebootServer with IntValue 1. The
// VPN Server restarts without reading its configuration file and comes back
// as a new installation: no administrator password, a new certificate, the
// default listeners, the Virtual Hub DEFAULT alone.
//
// A server without a password takes any credential on every listener, so the
// panel does not leave it that way: as soon as the server presents its new
// certificate the panel trusts it (the panel itself asked for the change) and
// sets the administrator password of the session that asked again, in the
// same exclusive section, before any other request or the probe loop can see
// the server. Only then, if asked, it leaves TLS 1.3 as the only version, as
// the first access does.

const (
	// configFactoryPath is the tab: GET shows it, POST performs the reset.
	configFactoryPath = configPath + "/factory"
	// factoryWord is what the confirmation asks to type for a server that
	// tells no host name.
	factoryWord = "RESET"
	// factoryDeadline bounds what follows the sending of RebootServer up to
	// the saving of the password set again: the write, the wait for the new
	// certificate, the password and the Flush.
	factoryDeadline = 60 * time.Second
	// factoryCheckTimeout bounds the check of the server that came back and
	// the probe that ends the reset.
	factoryCheckTimeout = 20 * time.Second
	// factoryPasswordTries is how many times the password is sent to a server
	// that still has none.
	factoryPasswordTries = 3
	// factoryPoll is how often the reset server is looked for, at most: the
	// time between its first answer and the panel noticing it is time the
	// server spends with no password. A handshake costs the server little,
	// so this is shorter than the poll of the other restarts.
	factoryPoll = 50 * time.Millisecond
)

// factoryPorts are the TCP listeners of the initial configuration of the
// server (Cedar/Server.c, SiInitListenerList); JSON-RPC answers on all four.
var factoryPorts = []uint32{443, 992, 1194, 5555}

// configTabs are the tabs of the configuration page.
func configTabs() []Tab {
	return []Tab{
		{Path: configPath, Key: "config.tab_backup"},
		{Path: configFactoryPath, Key: "config.tab_factory"},
	}
}

// factoryOutcome is the outcome of a confirmed reset, as the audit event
// records it. Each one is a state the server is left in.
type factoryOutcome string

const (
	// factoryDone: the server is reset, its new certificate is trusted, the
	// administrator password is the one of the session again and the server
	// has the Virtual Hub DEFAULT alone.
	factoryDone factoryOutcome = "done"
	// factoryPasswordNotRestored: the server is reset and has NO administrator
	// password: the panel goes to the first access.
	factoryPasswordNotRestored factoryOutcome = "password_not_restored"
	// factoryPasswordRefused: the server is reset and has a password that is
	// not the one of the session: somebody else set it.
	factoryPasswordRefused factoryOutcome = "password_refused"
	// factoryUnverified: RebootServer was sent, and the panel does not know
	// the whole state of the server; factoryResult.Reason says what it knows.
	factoryUnverified factoryOutcome = "unverified"
	// factoryFailed: RebootServer was refused, nothing changed.
	factoryFailed factoryOutcome = "failed"
)

// The reasons of factoryUnverified.
const (
	// factoryNoAnswer: the server did not come back in time. When it does it
	// presents a certificate the panel does not trust and has no password.
	factoryNoAnswer = "no_answer"
	// factoryOldCertificate: the server still presents the certificate of
	// before: as far as the panel can tell it was not reset.
	factoryOldCertificate = "old_certificate"
	// factoryPinNotSaved: the server came back reset, and the panel could not
	// save the fingerprint of its certificate: it cannot call it, and the
	// server has no password.
	factoryPinNotSaved = "pin_not_saved"
	// factoryPasswordUnknown: the password was sent, and the server did not
	// answer the check of what became of it.
	factoryPasswordUnknown = "password_unknown"
	// factoryCheckFailed: the password is set again, and the Virtual Hubs or
	// the role of the server could not be read.
	factoryCheckFailed = "check_failed"
	// factoryNotDefault: the password is set again, and the server does not
	// have the Virtual Hub DEFAULT alone, or is not stand-alone.
	factoryNotDefault = "not_default"
)

// The outcomes of the "TLS 1.3 only" switch of the confirmation.
const (
	factoryTLSDone        = "done"
	factoryTLSNotApplied  = "not_applied"
	factoryTLSUnverified  = "unverified"
	factoryTLSUnsupported = "unsupported"
)

// factoryResult is the outcome of a reset as the tab shows it.
type factoryResult struct {
	Outcome factoryOutcome
	// Reason is why the outcome is factoryUnverified, "" otherwise.
	Reason string
	// Fingerprint is the SHA-256 of the new certificate of the server, which
	// the panel trusts now; "" when it trusts none.
	Fingerprint string
	// PasswordSet tells that the administrator password is the one of the
	// session again, whatever the outcome.
	PasswordSet bool
	// TLS is what became of the "TLS 1.3 only" switch, "" when it was off or
	// the reset did not get that far.
	TLS string
	// Unsaved tells that the server did not confirm writing the password set
	// again to its disk: until its next save, a server that stops abnormally
	// starts again with no password.
	Unsaved bool
	// Detail is the SoftEther error of a refused RebootServer.
	Detail string
	// Closed is how many other sessions of the panel were closed.
	Closed int
}

// Key is the catalog key of the outcome.
func (r *factoryResult) Key() string {
	if r.Outcome == factoryUnverified {
		return "factory.unverified." + r.Reason
	}
	return "factory.outcome." + string(r.Outcome)
}

// Alert is the class of the alert that shows the outcome.
func (r *factoryResult) Alert() string {
	switch {
	case r.Outcome == factoryDone && !r.Unsaved && (r.TLS == "" || r.TLS == factoryTLSDone):
		return "ok"
	case r.Outcome == factoryDone, r.Outcome == factoryUnverified && r.PasswordSet, r.Reason == factoryOldCertificate:
		return "warn"
	}
	return "danger"
}

// TLSKey is the catalog key of what became of the "TLS 1.3 only" switch, ""
// if there is nothing to say.
func (r *factoryResult) TLSKey() string {
	if r.TLS == "" {
		return ""
	}
	return "factory.tls13." + r.TLS
}

// factoryData is the model of the "Restore to Factory Default" tab.
type factoryData struct {
	Tabs []Tab
	// Confirm is what the confirmation asks to type: the host name of the
	// server, or factoryWord when it tells none (HostKnown false).
	Confirm   string
	HostKnown bool
	// BackupDone tells whether the session downloaded the configuration since
	// the last restart the panel caused.
	BackupDone bool
	// PanelPort is the port of the URL the panel reaches the server at when
	// the initial configuration has no listener on it, 0 otherwise.
	PanelPort uint32
	// NoTLS13 shows the "TLS 1.3 only" switch off: the form was sent that way.
	NoTLS13 bool
	// Alert is why a confirmation was refused before anything was sent to the
	// server, ConfirmError what is wrong with the typed name.
	Alert, ConfirmError string
	// Result is the outcome of a reset just confirmed, nil if none.
	Result *factoryResult
}

// Erased are the catalog keys of what the reset erases, Kept of what it
// leaves, as the tab lists them.
func (d factoryData) Erased() []string {
	return []string{"factory.erased.hubs", "factory.erased.network", "factory.erased.protocols", "factory.erased.internet",
		"factory.erased.cert", "factory.erased.cluster", "factory.erased.sessions"}
}

// Kept: see Erased.
func (d factoryData) Kept() []string {
	return []string{"factory.kept.password", "factory.kept.adminip", "factory.kept.panel"}
}

// Ports are the listeners of the initial configuration, for the warning
// about PanelPort.
func (d factoryData) Ports() string {
	ports := make([]string, len(factoryPorts))
	for i, p := range factoryPorts {
		ports[i] = strconv.FormatUint(uint64(p), 10)
	}
	return strings.Join(ports, ", ")
}

// factoryConfirm is what the confirmation asks to type for a server whose
// host name is host, and whether that is the host name.
func factoryConfirm(host string) (string, bool) {
	if host = strings.TrimSpace(host); host != "" {
		return host, true
	}
	return factoryWord, false
}

// factoryPageData is the model of the tab for the session, of a server whose
// host name is host.
func (s *Server) factoryPageData(sess *Session, host string) factoryData {
	d := factoryData{Tabs: configTabs()}
	d.Confirm, d.HostKnown = factoryConfirm(host)
	_, d.BackupDone = s.backups.Revision(sess.ID)
	if !slices.Contains(factoryPorts, s.protectedPort) {
		d.PanelPort = s.protectedPort
	}
	return d
}

// factoryPage is the "Restore to Factory Default" tab: what the reset erases
// and keeps, the download it needs, and the confirmation.
func (s *Server) factoryPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var host string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		info, err := s.d.API.GetServerInfo(ctx, sess.Cred)
		host = info.ServerHostName
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, "GetServerInfo", gen, err)
		return
	}
	s.rnd.Page(w, r, "server_config_factory", s.factoryPageData(sess, host))
}

// factoryApply confirms the reset: the form carries the name of the server
// typed by hand and the "TLS 1.3 only" switch; the session must have
// downloaded the configuration the server has now. Then factoryReset.
func (s *Server) factoryApply(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", configFactoryPath)
		return
	}
	tls13, ok := switchValue(r.PostForm, "tls13only")
	if !ok || len(r.PostForm["confirm"]) > 1 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", configFactoryPath)
		return
	}
	typed := strings.TrimSpace(r.PostForm.Get("confirm"))
	// One reset, restore or change of the configuration at a time: a second
	// confirmation waits for the first, and then finds no downloaded copy.
	unlock := s.objects.Lock("server-config")
	defer unlock()
	// The reset waits for the restart of the server, and for a second one
	// when TLS 1.3 is asked for, past the WriteTimeout of the HTTP server:
	// the outcome must still go out.
	s.extendWriteDeadline(w, factoryDeadline+setupTimeout+restoreDeadline+factoryCheckTimeout+15*time.Second)
	s.factoryReset(w, r, sess, typed, tls13)
}

// factoryPassword is what became of the administrator password of a server
// just reset.
type factoryPassword string

const (
	// passwordRestored: the server refuses other passwords and takes the one
	// of the session.
	passwordRestored factoryPassword = "ok"
	// passwordEmpty: the server still has none.
	passwordEmpty factoryPassword = "empty"
	// passwordOther: the server has one, and it is not the session's.
	passwordOther factoryPassword = "refused"
	// passwordUnknown: the server did not answer the check.
	passwordUnknown factoryPassword = "unknown"
)

// factoryReset performs the reset with no other call to the server in flight
// (exclusiveRPC), so that no other request and no probe sees the server while
// it has no password:
//
//  1. the checks, which send nothing: the typed name is the server's; the
//     session downloaded the configuration, and its ConfigRevision is still
//     the server's; the server has a password, which the session's is (it
//     will be set again); the pinned certificate is read;
//  2. RebootServer with IntValue 1, once;
//  3. the wait for the server to present another certificate than the pinned
//     one, which the panel then trusts (waitFactory);
//  4. SetServerPassword with the password of the session, at once, and the
//     check that the server now refuses other passwords and takes that one
//     (restoreFactoryPassword); the Flush that saves it;
//  5. if asked, TLS 1.3 only (factoryTLS13): a second restart;
//  6. the check of what the server has: the Virtual Hub DEFAULT alone, a
//     stand-alone server;
//  7. the probe, which publishes the state of the server (and, for a server
//     left without a password, starts the first access), and the end of the
//     other sessions of the panel.
//
// Everything from 2 on is detached from the request: a browser that goes
// away does not leave the server without its password.
//
// The caller holds the "server-config" object lock.
func (s *Server) factoryReset(w http.ResponseWriter, r *http.Request, sess *Session, typed string, tls13 bool) {
	var (
		res        factoryResult
		host       string
		generation uint64
		method     string
		refusal    string // catalog key of why nothing was sent
		status     int
		unreadable bool
		noPassword bool  // the server has no password now: the first access
		pinErr     error // the pin store could not be read
		attempted  bool
		refused    error // RebootServer refused, not by SoftEther
	)
	err := s.exclusiveRPC(r.Context(), func(ctx context.Context) error {
		s.mu.RLock()
		generation = s.stateGen
		s.mu.RUnlock()
		method = "GetServerInfo"
		info, err := s.d.API.GetServerInfo(ctx, sess.Cred)
		if err != nil {
			return err
		}
		host = info.ServerHostName
		if want, _ := factoryConfirm(host); !strings.EqualFold(typed, want) {
			refusal, status = "factory.confirm_wrong", http.StatusBadRequest
			return nil
		}
		rev, backed := s.backups.Revision(sess.ID)
		if !backed {
			refusal, status = "factory.need_backup", http.StatusConflict
			return nil
		}
		method = "GetConfig"
		cur, err := s.d.API.GetConfig(ctx, sess.Cred)
		if err != nil {
			return err
		}
		current, ok := configSummary(cur.FileData)
		if !ok {
			unreadable = true
			return nil
		}
		if current.Revision != rev {
			refusal, status = "factory.backup_stale", http.StatusConflict
			return nil
		}
		// The password set again will be the session's. GetConfig proved the
		// server takes it; the probe proves it is the server's password, and
		// not any password taken by a server that has none.
		method = "Test"
		switch st, err := s.d.Prober.Probe(ctx); {
		case st == softether.StateEmptyPassword:
			s.publishState(st, nil)
			if err := s.d.Setup.Refresh(ctx, st); err != nil {
				s.d.Audit.Slog().Error("setup token refresh failed", "err", err.Error())
			}
			noPassword = true
			return nil
		case st != softether.StatePasswordSet:
			return err
		}
		// The certificate the panel trusts before the reset: the reset server
		// is told from the old one by it.
		old, pinned, err := s.d.Pins.Load()
		switch {
		case err != nil:
			pinErr = err
			return nil
		case !pinned:
			pinErr = errors.New("no certificate is pinned")
			return nil
		}
		attempted = true
		refused = s.runFactoryReset(ctx, r, sess, old, tls13, &res)
		return nil
	})
	if err != nil {
		s.failRPC(w, r, sess, method, callError(generation, err))
		return
	}
	switch {
	case refusal != "":
		d := s.factoryPageData(sess, host)
		d.NoTLS13 = !tls13
		if refusal == "factory.confirm_wrong" {
			d.ConfirmError = s.text(r, refusal, d.Confirm)
		} else {
			d.Alert = s.text(r, refusal)
		}
		s.rnd.PageStatus(w, r, status, "server_config_factory", d)
		return
	case unreadable:
		s.errorText(w, r, http.StatusBadGateway, "factory.current_unreadable", configFactoryPath)
		return
	case noPassword:
		s.redirect(w, r, "/setup")
		return
	case pinErr != nil:
		s.d.Audit.Slog().Error("factory reset: pin store not read", "err", pinErr.Error())
		s.errorText(w, r, http.StatusInternalServerError, "error.internal", configFactoryPath)
		return
	}
	if attempted {
		s.audit(r, audit.Event{Action: "server_factory_reset", Role: roleServerAdmin, Method: "RebootServer", Detail: res.Fingerprint, Result: string(res.Outcome)})
	}
	if refused != nil {
		// Not sent (unreachable server, certificate) or not authorized: the
		// pages of those errors.
		s.failRPC(w, r, sess, "RebootServer", refused)
		return
	}
	switch res.Outcome {
	case factoryPasswordNotRestored:
		// The session is over, and the probe found the server without a
		// password: the first access says what happened.
		ClearSessionCookie(w)
		s.redirect(w, r, withNotice("/setup", noticeFactoryNoPassword))
		return
	case factoryPasswordRefused:
		ClearSessionCookie(w)
		s.redirect(w, r, withNotice("/login", noticeFactoryRefused))
		return
	}
	d := s.factoryPageData(sess, host)
	d.NoTLS13 = !tls13
	d.Result = &res
	s.rnd.Page(w, r, "server_config_factory", d)
}

// The notices of the first access and of the login page for a reset that
// left the server without the password of the session.
const (
	noticeFactoryNoPassword = "factory.outcome." + string(factoryPasswordNotRestored)
	noticeFactoryRefused    = "factory.outcome." + string(factoryPasswordRefused)
)

// runFactoryReset is the part of factoryReset that changes the server: steps
// 2 to 7. old is the fingerprint the panel trusts. It fills res, and returns
// the error of a RebootServer that was refused other than by SoftEther (not
// sent, not authorized), for failRPC; a refusal by SoftEther is in
// res.Detail. The caller holds exclusiveRPC.
func (s *Server) runFactoryReset(ctx context.Context, r *http.Request, sess *Session, old string, tls13 bool, res *factoryResult) error {
	cred := sess.Cred
	log := s.d.Audit.Slog()
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), factoryDeadline)
	defer cancel()
	outcome, err := s.execWriteLocked(rctx, func(wctx context.Context) error {
		_, err := s.d.API.RebootServer(wctx, cred, rpcapi.Test{IntValue: 1})
		return err
	})
	if outcome == WriteRefused {
		res.Outcome = factoryFailed
		var api *rpc.APIError
		if errors.As(err, &api) {
			res.Detail = strings.TrimSpace(s.text(r, "error.api", api.Code) + " " + softetherErrorText(Negotiate(r), api.Code))
			return nil
		}
		return err
	}
	// Sent, or maybe sent. The reset server counts its ConfigRevision from
	// the start again: no downloaded copy, of any session, is known to hold
	// the configuration a later change would replace.
	s.backups.Reset()
	s.pending.ClearBackups()

	started := time.Now()
	var tries int
	res.Fingerprint, res.Reason = s.waitFactory(rctx, old)
	waited := time.Since(started)
	if res.Reason != "" {
		res.Outcome = factoryUnverified
	} else {
		var pw factoryPassword
		pw, tries = s.restoreFactoryPassword(rctx, cred)
		s.audit(r, audit.Event{Action: "server_password_restored", Role: roleServerAdmin, Method: "SetServerPassword", Result: string(pw)})
		switch pw {
		case passwordRestored:
			res.PasswordSet = true
			// The password is in the memory of the server only: a server
			// that stopped before its next save would start without one.
			res.Unsaved = s.flushConfig(rctx, writeReq{R: r, Cred: cred, Method: "SetServerPassword"}) != nil
		case passwordEmpty:
			res.Outcome = factoryPasswordNotRestored
		case passwordOther:
			res.Outcome = factoryPasswordRefused
		default:
			res.Outcome, res.Reason = factoryUnverified, factoryPasswordUnknown
		}
	}
	empty := time.Since(started)
	if res.PasswordSet && tls13 {
		res.TLS = s.factoryTLS13(ctx, r, cred)
		if res.TLS == factoryTLSDone {
			// The server restarted from a file that holds the password.
			res.Unsaved = false
		}
	}

	cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), factoryCheckTimeout)
	defer ccancel()
	if res.PasswordSet {
		res.Outcome, res.Reason = s.verifyFactory(cctx, cred)
	}
	// Directly, under the exclusive gate, as writeConfigRestart does. For a
	// server left without a password this is where the first access starts:
	// not before, so that nobody is offered the setup while the panel can
	// still set the password itself.
	st, probeErr := s.d.Prober.Probe(cctx)
	s.publishState(st, probeErr)
	if err := s.d.Setup.Refresh(cctx, st); err != nil {
		log.Error("setup token refresh failed", "err", err.Error())
	}

	// The Virtual Hubs and the passwords the other sessions hold are gone.
	// The session that asked stays unless the server is known not to have
	// its password.
	res.Closed = s.d.Sessions.DestroyOthers(sess.ID)
	if res.Outcome == factoryPasswordNotRestored || res.Outcome == factoryPasswordRefused {
		s.d.Sessions.Destroy(sess.ID)
	}
	s.pending.Drop(sess.ID)
	s.sweepSessions()
	log.Info("factory reset", "outcome", string(res.Outcome), "reason", res.Reason, "wait_ms", waited.Milliseconds(),
		"password_ms", (empty - waited).Milliseconds(), "password_tries", tries, "tls13", res.TLS, "sessions_closed", res.Closed)
	return nil
}

// waitFactory waits, up to the wait for a restart, for the server to present
// a certificate other than old, the one the panel trusted before the reset:
// the old server answers for a moment after its reply, then nothing does,
// then the reset server presents the certificate it has just made. The panel
// asked for the reset, so it trusts the first other certificate, and only
// that one, as it trusts the first one it ever sees (rpc.TrustServerCert): it
// returns its fingerprint, pinned.
//
// reason is why there is none: factoryNoAnswer, factoryOldCertificate (the
// server was still presenting old when the wait ended) or factoryPinNotSaved.
func (s *Server) waitFactory(ctx context.Context, old string) (fingerprint, reason string) {
	end := time.Now().Add(s.restart.wait)
	ctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	reason = factoryNoAnswer
	poll := min(s.restart.poll, factoryPoll)
	for {
		// A handshake alone: no request, no credential.
		fp, err := rpc.PresentedFingerprint(ctx, s.d.Cfg.SoftEtherURL)
		switch {
		case err != nil && (ctx.Err() != nil || !time.Now().Before(end)):
			// Cut short by the end of the wait (the deadline of the
			// connection may fire a moment before the context's): it tells
			// nothing about the server, and what the last whole attempt saw
			// stands.
		case err != nil:
			reason = factoryNoAnswer
		case fp == old:
			reason = factoryOldCertificate
		default:
			// Trusted by its fingerprint: a second handshake that presents
			// yet another certificate pins nothing.
			var mm *rpc.CertMismatchError
			_, err := rpc.TrustServerCert(ctx, s.d.Cfg.SoftEtherURL, s.d.Pins, fp)
			switch {
			case err == nil:
				return fp, ""
			case errors.As(err, &mm), errors.Is(err, rpc.ErrUnreachable):
				reason = factoryNoAnswer
			default:
				s.d.Audit.Slog().Error("factory reset: the new certificate of the server was not pinned", "err", err.Error())
				return "", factoryPinNotSaved
			}
		}
		select {
		case <-ctx.Done():
			return "", reason
		case <-time.After(poll):
		}
	}
}

// restoreFactoryPassword sets the administrator password of the server just
// reset to the one of cred, the session's, and tells what the server holds
// afterwards, and how many times the password was sent. Whatever the reply of
// SetServerPassword, the server is asked: a probe with a random password,
// which only a server without a password takes, then a call with cred.
//
// Unlike every other write of the panel this one is sent again, up to
// factoryPasswordTries times, when the probe shows that the server still has
// no password: the call did not take effect, the same call cannot do more
// than it would have, and the alternative is a server anybody can take.
//
// The password is never part of an error or of a log line: the calls carry
// it in their body and in their Authorization header only.
func (s *Server) restoreFactoryPassword(ctx context.Context, cred rpc.Credential) (factoryPassword, int) {
	log := s.d.Audit.Slog()
	for try := 1; ; try++ {
		_, setErr := s.d.API.SetServerPassword(ctx, rpc.Credential{}, rpcapi.SetPassword{PlainTextPassword: cred.Password})
		switch st, err := s.d.Prober.Probe(ctx); st {
		case softether.StatePasswordSet:
			_, err := s.d.API.Test(ctx, cred, rpcapi.Test{})
			switch {
			case err == nil:
				return passwordRestored, try
			case errors.Is(err, rpc.ErrUnauthorized):
				log.Error("factory reset: the reset server has an administrator password that is not the one of the session")
				return passwordOther, try
			}
			log.Error("factory reset: the password set again was not checked", "err", err.Error())
			return passwordUnknown, try
		case softether.StateEmptyPassword:
			log.Warn("factory reset: the reset server still has no administrator password", "try", try, "err", errText(setErr))
			if try == factoryPasswordTries {
				return passwordEmpty, try
			}
		default:
			log.Error("factory reset: the reset server did not answer after the password was sent", "err", errText(err))
			return passwordUnknown, try
		}
		select {
		case <-ctx.Done():
			return passwordEmpty, try
		case <-time.After(min(s.restart.poll, factoryPoll)):
		}
	}
}

// errText is the text of err for a log line, "none" for nil.
func errText(err error) string {
	if err == nil {
		return "none"
	}
	return err.Error()
}

// factoryTLS13 is the "TLS 1.3 only" switch of the confirmation, once the
// password is set again: what setupTLS13 does at the first access, in the
// exclusive section of the reset. It returns what became of it.
func (s *Server) factoryTLS13(ctx context.Context, r *http.Request, cred rpc.Credential) string {
	event := audit.Event{Action: "server_tls_versions", Role: roleServerAdmin, Method: "SetConfig"}
	// As at the first access: a server that did not use TLS 1.3 with the
	// panel (the calls that set the password) would come back accepting no
	// version at all.
	if s.d.Client == nil || s.d.Client.ObservedTLSVersion() != tls.VersionTLS13 {
		s.d.Audit.Slog().Warn("factory reset: the VPN Server did not use TLS 1.3 with the panel, the earlier TLS versions stay on")
		event.Detail, event.Result = acceptedTLS(nil)+"->1.3", "no_tls13"
		s.audit(r, event)
		return factoryTLSUnsupported
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), setupTimeout)
	defer cancel()
	res, err := s.applyConfigEditsLocked(ctx, r, cred, tls13OnlyEdits, nil)
	result := string(res.Outcome)
	switch {
	case result != "":
	case err != nil:
		result = "error"
	default:
		result = "unreadable"
	}
	switch {
	case err != nil:
		s.d.Audit.Slog().Error("factory reset: TLS versions not changed", "err", err.Error())
	case res.Outcome == editFailed:
		s.d.Audit.Slog().Warn("factory reset: TLS versions not changed, SetConfig refused", "detail", res.Detail)
	}
	event.Detail, event.Result = acceptedTLS(res.Before)+"->1.3", result
	s.audit(r, event)
	switch res.Outcome {
	case editDone, editUnchanged:
		return factoryTLSDone
	case editUnverified:
		return factoryTLSUnverified
	}
	return factoryTLSNotApplied
}

// verifyFactory checks what the reset server has, with the password set
// again: the Virtual Hub DEFAULT alone and a stand-alone server is
// factoryDone; anything else is factoryUnverified with its reason.
func (s *Server) verifyFactory(ctx context.Context, cred rpc.Credential) (factoryOutcome, string) {
	list, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		s.d.Audit.Slog().Error("factory reset: Virtual Hubs of the reset server not read", "err", err.Error())
		return factoryUnverified, factoryCheckFailed
	}
	farm, err := s.d.API.GetFarmSetting(ctx, cred)
	if err != nil {
		s.d.Audit.Slog().Error("factory reset: role of the reset server not read", "err", err.Error())
		return factoryUnverified, factoryCheckFailed
	}
	if len(list.HubList) != 1 || !softcfg.SameName(list.HubList[0].HubName, "DEFAULT") || farm.ServerType != rpcapi.ServerTypeStandalone {
		return factoryUnverified, factoryNotDefault
	}
	return factoryDone, ""
}
