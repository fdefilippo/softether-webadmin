// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/setup"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// formData is the data of the login and setup pages: Error and Notice are
// catalog keys.
type formData struct {
	Error  string
	Notice string
	// NoticeWarn shows Notice as a warning (a session that ended by itself).
	NoticeWarn bool
	// Hub is what the login form shows again in its Virtual Hub field, and
	// HubNote the catalog key of the note under that field, or "".
	Hub, HubNote string
	// NoTLS13 shows the setup form with the "TLS 1.3 only" box cleared: the
	// form was sent that way. The box is ticked otherwise.
	NoTLS13 bool
}

// The notices of the dashboard for what became of the "TLS 1.3 only" box of
// the first access (catalog key -> warns).
const (
	noticeTLS13Done       = "setup.tls13_done"
	noticeTLS13NotApplied = "setup.tls13_not_applied"
	noticeTLS13Unverified = "setup.tls13_unverified"
	noticeTLS13NoTLS13    = "setup.tls13_unsupported"
)

var setupNotices = map[string]bool{
	noticeTLS13Done:       false,
	noticeTLS13NotApplied: true,
	noticeTLS13Unverified: true,
	noticeTLS13NoTLS13:    true,
}

// tlsDisableItem is the item of ServerConfiguration that says whether the
// server refuses TLS 1.minor. A real server reads the four of them only when
// it starts, and no RPC call changes them.
func tlsDisableItem(minor int, off bool) softcfg.Edit {
	return softcfg.Edit{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "Tls_Disable1_" + strconv.Itoa(minor), Value: strconv.FormatBool(off)}
}

// tls13OnlyEdits leave TLS 1.3 as the only version the server accepts.
var tls13OnlyEdits = []softcfg.Edit{
	tlsDisableItem(0, true), tlsDisableItem(1, true), tlsDisableItem(2, true), tlsDisableItem(3, false),
}

// acceptedTLS names the TLS versions a server accepts, from the values of the
// four items as applyConfigEdits read them: "1.2,1.3", "none" if it has all
// four off, "unknown" if they were not read.
func acceptedTLS(values map[string]string) string {
	if values == nil {
		return "unknown"
	}
	var on []string
	for minor := range 4 {
		if !strings.EqualFold(values[tlsDisableItem(minor, false).Key()], "true") {
			on = append(on, "1."+strconv.Itoa(minor))
		}
	}
	if len(on) == 0 {
		return "none"
	}
	return strings.Join(on, ",")
}

// setupForm is the form of the first access. After a "Restore to Factory
// Default" that could not set the administrator password again it says so
// (exact value only).
func (s *Server) setupForm(w http.ResponseWriter, r *http.Request) {
	d := formData{}
	if r.URL.Query().Get("notice") == noticeFactoryNoPassword {
		d.Notice, d.NoticeWarn = noticeFactoryNoPassword, true
	}
	s.rnd.Page(w, r, "setup", d)
}

// setupFail shows the setup form again with the error key; tls13 is the box
// as it was sent.
func (s *Server) setupFail(w http.ResponseWriter, r *http.Request, key, result string, tls13 bool) {
	s.audit(r, audit.Event{Action: "setup_failed", Role: "setup", Result: result})
	s.rnd.Page(w, r, "setup", formData{Error: key, NoTLS13: !tls13})
}

// setupTLS13 is the "TLS 1.3 only" box of the first access, once the password
// is set: it turns TLS 1.0, 1.1 and 1.2 off in the configuration of the server
// (applyConfigEdits: only those lines change, one SetConfig, the restart, the
// reread), records the audit event and returns the notice for the dashboard.
// Whatever happens here the first access is over: the password is the
// server's. Like the setting of the password it is detached from the request,
// so that a browser that goes away does not undo the choice it sent.
//
// Nothing is changed unless the server has just used TLS 1.3 with the panel
// (the calls that set the password): a server built without TLS 1.3 that knows
// the items would come back accepting no version at all, out of reach of the
// panel and of everything else.
func (s *Server) setupTLS13(r *http.Request, cred rpc.Credential) string {
	if s.d.Client == nil || s.d.Client.ObservedTLSVersion() != tls.VersionTLS13 {
		s.d.Audit.Slog().Warn("setup: the VPN Server did not use TLS 1.3 with the panel, the earlier TLS versions stay on")
		s.audit(r, audit.Event{Action: "server_tls_versions", Role: "setup", Method: "SetConfig", Detail: acceptedTLS(nil) + "->1.3", Result: "no_tls13"})
		return noticeTLS13NoTLS13
	}
	unlock := s.objects.Lock("server-config")
	defer unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), setupTimeout)
	defer cancel()
	res, err := s.applyConfigEdits(r.WithContext(ctx), cred, tls13OnlyEdits, nil)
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
		s.d.Audit.Slog().Error("setup: TLS versions not changed", "err", err.Error())
	case res.Outcome == editFailed:
		// The SoftEther error of the refused SetConfig, which no page shows.
		s.d.Audit.Slog().Warn("setup: TLS versions not changed, SetConfig refused", "detail", res.Detail)
	}
	s.audit(r, audit.Event{Action: "server_tls_versions", Role: "setup", Method: "SetConfig", Detail: acceptedTLS(res.Before) + "->1.3", Result: result})
	switch res.Outcome {
	case editDone, editUnchanged:
		return noticeTLS13Done
	case editUnverified:
		return noticeTLS13Unverified
	}
	return noticeTLS13NotApplied
}

// setupSubmit sets the administrator password with the one-time token and
// then, if the "TLS 1.3 only" box was sent ticked, leaves TLS 1.3 as the only
// version the server accepts (setupTLS13). A form without the box is one with
// the box cleared.
func (s *Server) setupSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/setup")
		return
	}
	tls13, ok := switchValue(r.PostForm, "tls13only")
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/setup")
		return
	}
	token := strings.TrimSpace(r.PostFormValue("token"))
	password := r.PostFormValue("password")
	if password != r.PostFormValue("password2") {
		s.setupFail(w, r, "setup.password_mismatch", "password_mismatch", tls13)
		return
	}

	// Detached from the request: a browser that disconnects after the write
	// must not turn a successful change into a spurious ErrUncertain.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), setupTimeout)
	defer cancel()
	gen, err := s.withRPC(ctx, func(ctx context.Context) error {
		if err := s.d.Setup.Complete(ctx, token, password); err != nil {
			return err
		}
		// The password is set: save it at once. The setup succeeds whatever the
		// outcome of the Flush (a failure only lights the global warning).
		s.flushConfig(ctx, writeReq{R: r, Cred: rpc.Credential{Username: "", Password: password}, Method: "SetServerPassword", Role: "setup"})
		return nil
	})

	var mm *rpc.CertMismatchError
	switch {
	case err == nil:
		cred := rpc.Credential{Username: "", Password: password}
		s.publishCurrent(gen, func() { s.setState(softether.StatePasswordSet, nil, nil) })
		s.startSession(w, r, cred, "")
		s.audit(r, audit.Event{Action: "setup_completed", Role: "setup", Method: "SetServerPassword", Result: "ok"})
		next := "/dashboard"
		if tls13 {
			// The change may wait for the restart of the server past the
			// WriteTimeout of the HTTP server: the redirect and the cookie
			// of the session must still go out.
			s.extendWriteDeadline(w, setupTimeout+restoreDeadline+15*time.Second)
			next = withNotice(next, s.setupTLS13(r, cred))
		}
		s.redirect(w, r, next)
	case errors.Is(err, setup.ErrBadToken):
		s.setupFail(w, r, "setup.bad_token", "bad_token", tls13)
	case errors.Is(err, setup.ErrWeakPassword):
		s.setupFail(w, r, "setup.weak_password", "weak_password", tls13)
	case errors.Is(err, setup.ErrPasswordTooLong):
		s.setupFail(w, r, "setup.long_password", "long_password", tls13)
	case errors.Is(err, setup.ErrPasswordInvalid):
		s.setupFail(w, r, "setup.invalid_password", "invalid_password", tls13)
	case errors.Is(err, setup.ErrAlreadyConfigured), errors.Is(err, setup.ErrNoToken):
		if errors.Is(err, setup.ErrAlreadyConfigured) {
			s.publishCurrent(gen, func() { s.setState(softether.StatePasswordSet, nil, nil) })
		}
		s.audit(r, audit.Event{Action: "setup_failed", Role: "setup", Result: "already_configured"})
		s.redirect(w, r, "/login?notice=configured")
	case errors.As(err, &mm), errors.Is(err, rpc.ErrUnreachable):
		page, ok := s.observe(gen, err)
		if !ok {
			s.failRPC(w, r, nil, "SetServerPassword", callError(gen, err))
			return
		}
		s.audit(r, audit.Event{Action: "setup_failed", Role: "setup", Result: "server_unavailable"})
		s.redirect(w, r, page)
	case errors.Is(err, setup.ErrUncertain):
		// Learn the current state right away so that the first poll of
		// /status already reflects it. The write is never repeated.
		s.ProbeOnce(ctx)
		s.audit(r, audit.Event{Action: "setup_failed", Role: "setup", Method: "SetServerPassword", Result: "uncertain"})
		s.rnd.Page(w, r, "uncertain", nil)
	default:
		s.audit(r, audit.Event{Action: "setup_failed", Role: "setup", Result: "error"})
		s.d.Audit.Slog().Error("setup failed", "err", err.Error())
		s.errorText(w, r, http.StatusBadGateway, "error.upstream", "/setup")
	}
}
