// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// hubPassword is the password of the Hub HQ in hubAdminEnv: like
// adminPassword it has a space and a non-ASCII rune.
const hubPassword = "hub pass è 2026"

// hubAdminEnv is a configured env whose server has the Hubs HQ (with
// hubPassword) and Branch (without a password).
func hubAdminEnv(t *testing.T) *env {
	t.Helper()
	e := configured(t)
	e.fake.SetHubs("HQ", "Branch")
	e.fake.SetHubPassword("HQ", hubPassword)
	return e
}

// hubLogin posts the login form with the Virtual Hub field.
func (b *browser) hubLogin(hub, password string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.post("/login", url.Values{"csrf": {b.formCSRF("/login")}, "hub": {hub}, "password": {password}})
}

// mustHubLogin signs in as the Virtual Hub Administrator of HQ.
func (b *browser) mustHubLogin() {
	b.e.t.Helper()
	wantRedirect(b.e.t, b.hubLogin("HQ", hubPassword), "/hub/status?hub=HQ")
}

// session is the session of the browser's cookie.
func (b *browser) session() *Session {
	b.e.t.Helper()
	s, ok := b.e.srv.d.Sessions.Get(b.cookies[SessionCookie])
	if !ok {
		b.e.t.Fatal("browser has no valid session")
	}
	return s
}

// auditLine reports whether one audit line has all of parts.
func auditLine(e *env, parts ...string) bool {
	for _, line := range strings.Split(e.audit.String(), "\n") {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(line, p)
		}
		if all {
			return true
		}
	}
	return false
}

func TestLoginHubAdmin(t *testing.T) {
	t.Run("hub name in another case", func(t *testing.T) { // Review Focus 1
		e := hubAdminEnv(t)
		b := e.browser()
		wantRedirect(t, b.hubLogin("  hq ", hubPassword), "/hub/status?hub=HQ")
		s := b.session()
		if s.Hub != "HQ" || s.Cred.Username != "hq" || s.Cred.Password != hubPassword {
			t.Fatalf("session Hub %q, user %q", s.Hub, s.Cred.Username)
		}
		if got := roleOf(s); got != roleHubAdmin {
			t.Fatalf("roleOf = %q", got)
		}
		if e.fake.LastAuthHub() != "HQ" {
			t.Fatalf("last authenticated as Hub %q", e.fake.LastAuthHub())
		}
		if !auditLine(e, `"action":"login_succeeded"`, `"role":"hub_admin"`, `"hub":"HQ"`) {
			t.Fatalf("no login_succeeded with the role and the Hub:\n%s", e.audit.String())
		}
		wantRedirect(t, b.get("/login"), "/hub/status?hub=HQ")
		rec := b.post("/logout", url.Values{"csrf": {b.sessionCSRF()}})
		wantRedirect(t, rec, "/login")
		if !auditLine(e, `"action":"logout"`, `"role":"hub_admin"`, `"hub":"HQ"`) {
			t.Fatalf("no logout with the role and the Hub:\n%s", e.audit.String())
		}
	})
	for _, hub := range []string{"", "  ", "administrator", "ADMINISTRATOR", " Administrator "} {
		t.Run("server administrator "+strings.TrimSpace(hub), func(t *testing.T) {
			e := hubAdminEnv(t)
			b := e.browser()
			wantRedirect(t, b.hubLogin(hub, adminPassword), "/dashboard")
			if s := b.session(); s.Cred.Username != "" || s.Hub != "" || roleOf(s) != roleServerAdmin {
				t.Fatalf("session user %q Hub %q", s.Cred.Username, s.Hub)
			}
			if !auditLine(e, `"action":"login_succeeded"`, `"role":"server_admin"`) || strings.Contains(e.audit.String(), `"hub":`) {
				t.Fatalf("audit:\n%s", e.audit.String())
			}
		})
	}
	t.Run("wrong password", func(t *testing.T) {
		e := hubAdminEnv(t)
		b := e.browser()
		for _, tc := range []struct{ hub, pw string }{{"HQ", "nope-pw-41"}, {"Branch", ""}, {"Branch", "nope-pw-42"}, {"GHOST", hubPassword}, {"hq", adminPassword}} {
			rec := b.hubLogin(tc.hub, tc.pw)
			if rec.Code != http.StatusOK {
				t.Fatalf("%v: code %d", tc, rec.Code)
			}
			wantBody(t, rec, e.tr("login.failed"), e.tr("login.hub_nopassword"), `name="hub"`, `value="`+tc.hub+`"`)
			if tc.pw != "" && strings.Contains(rec.Body.String(), tc.pw) {
				t.Fatalf("%v: password shown again", tc)
			}
			if _, ok := b.cookies[SessionCookie]; ok {
				t.Fatalf("%v: session cookie set", tc)
			}
		}
		if !auditLine(e, `"action":"login_failed"`, `"role":"hub_admin"`, `"hub":"GHOST"`) {
			t.Fatalf("no login_failed with the role and the Hub:\n%s", e.audit.String())
		}
		// Five failures: the sixth is refused before the server, Hub or not.
		before := e.fake.MethodCount("Test")
		rec := b.hubLogin("HQ", hubPassword)
		if rec.Code != http.StatusTooManyRequests || e.fake.MethodCount("Test") != before {
			t.Fatalf("6th attempt: code %d, Test %d -> %d", rec.Code, before, e.fake.MethodCount("Test"))
		}
		wantBody(t, rec, `value="HQ"`)
	})
	t.Run("no note for the server administrator", func(t *testing.T) {
		e := hubAdminEnv(t)
		for _, hub := range []string{"", "administrator"} {
			rec := e.browser().hubLogin(hub, "wrong")
			wantBody(t, rec, e.tr("login.failed"))
			if strings.Contains(rec.Body.String(), e.tr("login.hub_nopassword")) {
				t.Fatalf("hub %q: note shown", hub)
			}
		}
	})
	t.Run("server without password", func(t *testing.T) {
		e := hubAdminEnv(t)
		b := e.browser()
		csrf := b.formCSRF("/login") // the cached state is still "password set"
		e.fake.SetPassword("")
		rec := b.post("/login", url.Values{"csrf": {csrf}, "hub": {"HQ"}, "password": {"anything"}})
		wantRedirect(t, rec, "/setup")
		if _, ok := b.cookies[SessionCookie]; ok {
			t.Fatal("a session cookie was set")
		}
		if e.fake.MethodCount("EnumHub") != 0 {
			t.Fatal("EnumHub called after the refused probe")
		}
	})
	// EnumHub answers 401 (the Hub's password changed between Test and
	// EnumHub): a verdict on this credential, counted like a failed Test.
	t.Run("EnumHub unauthorized", func(t *testing.T) {
		e := hubAdminEnv(t)
		b := e.browser()
		form := url.Values{"csrf": {b.formCSRF("/login")}, "hub": {"HQ"}, "password": {hubPassword}}
		arrived, release := e.fake.HoldMethod("Test") // the login's Test, not the probe's
		done := make(chan *httptest.ResponseRecorder)
		go func() { done <- b.post("/login", form) }()
		await(t, arrived)
		e.fake.SetHubPassword("HQ", "changed meanwhile")
		release()
		rec := <-done
		if rec.Code != http.StatusOK {
			t.Fatalf("code %d", rec.Code)
		}
		wantBody(t, rec, e.tr("login.failed"), `value="HQ"`)
		if _, ok := b.cookies[SessionCookie]; ok {
			t.Fatal("a session cookie was set")
		}
		if !auditLine(e, `"action":"login_failed"`, `"method":"EnumHub"`, `"result":"unauthorized"`) {
			t.Fatalf("no login_failed for EnumHub:\n%s", e.audit.String())
		}
		e.fake.SetHubPassword("HQ", hubPassword)
		// It counts: four more failures and the limiter stops.
		for i := 0; i < 4; i++ {
			b.hubLogin("HQ", "nope-pw-43")
		}
		if rec := b.hubLogin("HQ", hubPassword); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("6th attempt: code %d, want 429", rec.Code)
		}
	})
	// Any other failure of EnumHub after a good Test says nothing about the
	// password: failRPC answers it and the limiter does not count it.
	for _, tc := range []struct {
		name string
		arm  func(e *env)
		code int
		to   string
	}{
		{"EnumHub unreachable", func(e *env) { e.fake.DropBefore("EnumHub") }, http.StatusSeeOther, "/unreachable"},
		{"EnumHub refused", func(e *env) { e.fake.RefuseOnce("EnumHub", 52) }, http.StatusBadGateway, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := hubAdminEnv(t)
			b := e.browser()
			csrf := b.formCSRF("/login")
			tc.arm(e)
			rec := b.post("/login", url.Values{"csrf": {csrf}, "hub": {"HQ"}, "password": {hubPassword}})
			if rec.Code != tc.code || rec.Header().Get("Location") != tc.to {
				t.Fatalf("code %d Location %q, want %d %q\n%s", rec.Code, rec.Header().Get("Location"), tc.code, tc.to, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), e.tr("login.failed")) {
				t.Fatal("the page blames the password")
			}
			if _, ok := b.cookies[SessionCookie]; ok {
				t.Fatal("a session cookie was set")
			}
			if strings.Contains(e.audit.String(), `"action":"login_failed"`) || strings.Contains(e.audit.String(), `"action":"login_succeeded"`) {
				t.Fatalf("audit:\n%s", e.audit.String())
			}
			e.srv.ProbeOnce(context.Background()) // the server is back
			// Not counted: four failures, and the fifth attempt still gets in.
			for i := 0; i < 4; i++ {
				if rec := b.hubLogin("HQ", "nope-pw-44"); rec.Code != http.StatusOK {
					t.Fatalf("attempt %d: code %d", i, rec.Code)
				}
			}
			b.mustHubLogin()
		})
	}
	// R9a: what does not pass as a Hub name (a password typed in the wrong
	// field, say) is neither audited nor shown again.
	t.Run("not a Hub name", func(t *testing.T) {
		e := hubAdminEnv(t)
		const typo = "s3cret!pw@x" // '!' and '@' are not in a Hub name
		b := e.browser()
		for i := 0; i < 6; i++ { // five failures, then rate-limited
			if rec := b.hubLogin(typo, "nope-pw-45"); strings.Contains(rec.Body.String(), "s3cret") {
				t.Fatalf("attempt %d: the field is shown again\n%s", i, rec.Body.String())
			}
		}
		if strings.Contains(e.audit.String(), "s3cret") {
			t.Fatalf("typed value in the audit:\n%s", e.audit.String())
		}
		for _, action := range []string{"login_failed", "login_rate_limited"} {
			if !auditLine(e, `"action":"`+action+`"`, `"role":"hub_admin"`) || auditLine(e, `"action":"`+action+`"`, `"hub":`) {
				t.Fatalf("%s: want the role and no hub:\n%s", action, e.audit.String())
			}
		}
	})
}
