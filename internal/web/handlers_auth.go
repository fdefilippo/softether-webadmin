// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// noticeSessionExpired is the notice of the login page after a session ended
// because the server no longer accepts its credential (failRPC).
const noticeSessionExpired = "session_expired"

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		if sess, ok := s.d.Sessions.Get(c.Value); ok {
			http.Redirect(w, r, homePath(sess), http.StatusSeeOther)
			return
		}
	}
	d := formData{}
	switch r.URL.Query().Get("notice") { // exact values only
	case "configured":
		d.Notice = "setup.already_configured"
	case "cert.applied_relogin":
		d.Notice = "cert.applied_relogin"
	case "config.restored_relogin":
		d.Notice = "config.restored_relogin"
	case noticeSessionExpired:
		d.Notice, d.NoticeWarn = "login.session_expired", true
	case noticeFactoryRefused:
		d.Notice, d.NoticeWarn = noticeFactoryRefused, true
	}
	s.rnd.Page(w, r, "login", d)
}

// loginSubmit logs in the server administrator, with only the password
// (empty user name), or the Virtual Hub Administrator of the Hub typed in the
// Virtual Hub field, with the Hub's password (design 5.1): the field empty or
// "administrator" (in any ASCII case) is the server administrator, anything
// else is sent as the user name, without the spaces around it. The per-IP
// limiter is consulted before the VPN server is called, and reset on success.
// A successful Test is confirmed by a fresh probe (design 5.2): with an empty
// password any credential succeeds. The Virtual Hub Administrator's Hub is
// then read with EnumHub, so that the session holds its name as the server
// spells it.
func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/login")
		return
	}
	ip := ClientIP(r)
	typed := strings.TrimSpace(r.PostFormValue("hub"))
	cred := rpc.Credential{Username: typed, Password: r.PostFormValue("password")}
	if isServerAdminName(typed) {
		cred.Username = ""
	}
	role := credRole(cred)
	// shown is the Virtual Hub field shown again after a failure, and
	// auditHub the Hub of the failure's audit event: what was typed, only
	// when it passes as a Hub name. Anything else (a password typed in the
	// wrong field, say) is neither shown again nor logged.
	shown, auditHub := typed, ""
	if softether.CheckHubName(shown) != nil {
		shown = ""
	}
	if cred.Username != "" {
		auditHub = shown
	}
	// The attempt is reserved before the VPN server is called, so that
	// parallel requests cannot exceed the limit.
	if !s.limiter.Begin(ip) {
		s.audit(r, audit.Event{Action: "login_rate_limited", Role: role, Hub: auditHub, Result: "rate_limited"})
		s.rnd.PageStatus(w, r, http.StatusTooManyRequests, "login", formData{Error: "login.rate_limited", Hub: shown})
		return
	}
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error { _, err := s.d.API.Test(ctx, cred, rpcapi.Test{}); return err })
	err = callError(gen, err)
	switch {
	case err == nil:
		// A server whose password was removed from outside accepts any
		// credential, and the cached state may still say "password set":
		// confirm with a fresh probe before trusting the success.
		if st := s.probeNow(r.Context()); st != softether.StatePasswordSet {
			s.limiter.Cancel(ip) // no verdict on the password
			s.audit(r, audit.Event{Action: "login_refused", Role: role, Hub: auditHub, Method: "Test", Result: st.String()})
			s.redirect(w, r, stateTarget(st))
			return
		}
		hub, target := "", "/dashboard"
		if cred.Username != "" {
			var gen uint64
			var err error
			hub, gen, err = s.loginHub(r.Context(), cred)
			switch {
			case errors.Is(err, rpc.ErrUnauthorized) || (err == nil && hub == ""):
				// A verdict on this credential and Hub, like a 401 of
				// Test: the reservation stays as the recorded failure.
				result := "no_hub"
				if err != nil {
					result = "unauthorized"
				}
				s.audit(r, audit.Event{Action: "login_failed", Role: role, Hub: auditHub, Method: "EnumHub", Result: result})
				s.rnd.Page(w, r, "login", formData{Error: "login.failed", Hub: shown})
				return
			case err != nil:
				// Test accepted the credential: no verdict on it.
				s.limiter.Cancel(ip)
				s.failRPC(w, r, nil, "EnumHub", callError(gen, err))
				return
			}
			target = hubStatusPath(hub)
		}
		s.limiter.Reset(ip)
		s.startSession(w, r, cred, hub)
		s.audit(r, audit.Event{Action: "login_succeeded", Role: role, Hub: hub, Method: "Test", Result: "ok"})
		s.redirect(w, r, target)
	case errors.Is(err, rpc.ErrUnauthorized):
		// The reservation stays: it is the recorded failure. The same
		// message for both roles: it does not tell whether the Hub exists.
		s.audit(r, audit.Event{Action: "login_failed", Role: role, Hub: auditHub, Method: "Test", Result: "unauthorized"})
		d := formData{Error: "login.failed", Hub: shown}
		if cred.Username != "" {
			d.HubNote = "login.hub_nopassword"
			// A Cluster Member refuses every Virtual Hub Administrator,
			// whatever the password, and the answer is the same as for a
			// wrong one: the note says so when the server is known to be
			// one (serverRole). It does not say where the controller is.
			if s.role.member() {
				d.HubNote = "login.hub_member"
			}
		}
		s.rnd.Page(w, r, "login", d)
	default:
		s.limiter.Cancel(ip) // no verdict: not the user's failure
		s.failRPC(w, r, nil, "Test", err)
	}
}

// loginHub reads, with the Virtual Hub Administrator's credential, the name
// of their Hub as the server spells it (EnumHub lists only that Hub to them).
// hub is "" with a nil error when the list has no such Hub; gen is the
// generation of the call, for failRPC.
func (s *Server) loginHub(ctx context.Context, cred rpc.Credential) (hub string, gen uint64, err error) {
	var list rpcapi.EnumHub
	gen, err = s.withRPC(ctx, func(ctx context.Context) error {
		var err error
		list, err = s.d.API.EnumHub(ctx, cred)
		return err
	})
	if err != nil {
		return "", gen, err
	}
	for _, h := range list.HubList {
		if h.HubName != "" && asciiEqualFold(h.HubName, cred.Username) {
			return h.HubName, gen, nil
		}
	}
	return "", gen, nil
}

// isServerAdminName reports whether the Virtual Hub field of the login form
// asks for the server administrator: empty, or "administrator" in any ASCII
// case (the user name SoftEther itself gives to the server administrator).
func isServerAdminName(typed string) bool {
	return typed == "" || asciiEqualFold(typed, "administrator")
}

// asciiEqualFold reports whether a and b are equal ignoring the case of
// ASCII letters only, as SoftEther compares Hub and user names (StrCmpi).
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	ev := audit.Event{Action: "logout", Role: roleServerAdmin, Result: "ok"}
	if sess, ok := SessionFrom(r.Context()); ok {
		s.d.Sessions.Destroy(sess.ID)
		s.pending.Drop(sess.ID)
		s.backups.Drop(sess.ID)
		s.certBundles.Drop(sess.ID)
		s.clusterPending.Drop(sess.ID)
		ev.Role, ev.Hub = roleOf(sess), sess.Hub
	}
	ClearSessionCookie(w)
	s.audit(r, ev)
	s.redirect(w, r, "/login")
}
