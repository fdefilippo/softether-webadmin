// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestSetupFlush(t *testing.T) {
	e := newEnv(t)
	e.srv.ProbeOnce(context.Background())
	b := e.browser()
	wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")
	if n := e.fake.MethodCount("SetServerPassword"); n != 1 {
		t.Fatalf("SetServerPassword called %d times", n)
	}
	if n := e.fake.MethodCount("Flush"); n != 1 {
		t.Errorf("Flush called %d times, want 1", n)
	}
	if flushFailures(e) != 0 || e.srv.unsaved() {
		t.Errorf("a successful Flush lit the warning\n%s", e.audit.String())
	}
	if r := b.get("/dashboard"); r.Code != 200 || unsavedShown(e, "en", r) {
		t.Errorf("/dashboard (%d) shows the warning", r.Code)
	}
}

func TestSetupFlushFailed(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e := newEnv(t)
			e.srv.ProbeOnce(context.Background())
			b := e.browser()
			b.cookies[LangCookie] = lang
			e.fake.RefuseOnce("Flush", 1)
			wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")
			if n := e.fake.MethodCount("Flush"); n != 1 {
				t.Errorf("Flush called %d times, want 1", n)
			}
			wantAudit(t, e, `"action":"setup_completed"`, `"result":"ok"`)
			found := false
			for _, line := range strings.Split(e.audit.String(), "\n") {
				if strings.Contains(line, `"action":"config_flush"`) && strings.Contains(line, `"role":"setup"`) &&
					strings.Contains(line, `"method":"SetServerPassword"`) && strings.Contains(line, `"result":"failed"`) {
					found = true
				}
			}
			if !found {
				t.Errorf("no config_flush event for the setup\n%s", e.audit.String())
			}
			if strings.Contains(e.audit.String(), adminPassword) {
				t.Error("password in the audit log")
			}
			if r := b.get("/dashboard"); r.Code != 200 || !unsavedShown(e, lang, r) {
				t.Errorf("/dashboard (%d) lacks the warning\n%s", r.Code, r.Body.String())
			}
		})
	}
}

// The setup page says where to read the token: on Windows the program is not
// on the PATH, so the command names its full path.
func TestSetupIntroCommand(t *testing.T) {
	e := newEnv(t)
	e.srv.ProbeOnce(context.Background())
	for _, lang := range []string{"en", "it"} {
		b := e.browser()
		b.cookies[LangCookie] = lang
		r := b.get("/setup")
		if r.Code != 200 {
			t.Fatalf("%s: GET /setup = %d", lang, r.Code)
		}
		body := r.Body.String()
		want, notWant := "softether-webadmin setup-token", ".exe"
		if runtime.GOOS == "windows" {
			want, notWant = `%ProgramFiles%\softether-webadmin\softether-webadmin.exe&#34; setup-token`, "journal"
		}
		if !strings.Contains(body, want) || strings.Contains(body, notWant) {
			t.Errorf("%s: setup page lacks %q or has %q:\n%s", lang, want, notWant, body)
		}
	}
}

// --- the TLS 1.3 box of the first access (bead dd3) --------------------------

// tls13Only is what the fake holds when TLS 1.3 is the only version left:
// Tls_Disable1_0, 1_1 and 1_2 true, Tls_Disable1_3 false.
var tls13Only = [4]bool{true, true, true, false}

// postSetupTLS posts the setup form with the given values of the TLS 1.3 box
// (none: the box is cleared, a browser sends no field).
func (b *browser) postSetupTLS(box ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	v := url.Values{"csrf": {b.formCSRF("/setup")}, "token": {b.e.setupToken()}, "password": {adminPassword}, "password2": {adminPassword}}
	if len(box) > 0 {
		v["tls13only"] = box
	}
	return b.post("/setup", v)
}

// setupEnv is a fresh server waiting for its first access.
func setupEnv(t *testing.T) (*env, *browser) {
	t.Helper()
	e := newEnv(t)
	e.srv.ProbeOnce(context.Background())
	fastRestart(e, 5*time.Second)
	return e, e.browser()
}

// wantSetupDone checks that the first access is over whatever became of the
// TLS versions: the password is the server's and the session works.
func wantSetupDone(t *testing.T, e *env, b *browser) {
	t.Helper()
	wantAudit(t, e, `"action":"setup_completed"`)
	if e.srv.d.Setup.Active() {
		t.Error("the setup token is still active")
	}
	if _, err := e.srv.d.API.Test(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.Test{}); err != nil {
		t.Errorf("the new password does not work: %v", err)
	}
	if r := b.get("/dashboard"); r.Code != 200 {
		t.Errorf("/dashboard = %d", r.Code)
	}
}

// tlsAudit is the audit line of the change of the TLS versions, or "".
func tlsAudit(e *env) string {
	for _, line := range strings.Split(e.audit.String(), "\n") {
		if strings.Contains(line, `"action":"server_tls_versions"`) {
			return line
		}
	}
	return ""
}

func wantTLSAudit(t *testing.T, e *env, detail, result string) {
	t.Helper()
	line := tlsAudit(e)
	for _, w := range []string{`"role":"setup"`, `"method":"SetConfig"`, `"detail":"` + detail + `"`, `"result":"` + result + `"`} {
		if !strings.Contains(line, w) {
			t.Errorf("audit line lacks %s: %q", w, line)
		}
	}
}

func TestSetupPageTLS13Box(t *testing.T) {
	e, b := setupEnv(t)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		rec := b.get("/setup")
		wantBody(t, rec, e.trLang(lang, "setup.tls13"), e.trLang(lang, "setup.tls13_desc"))
		if !regexp.MustCompile(`<input[^>]*name="tls13only"[^>]*value="on"[^>]* checked>`).MatchString(rec.Body.String()) {
			t.Errorf("%s: the TLS 1.3 box is not ticked\n%s", lang, rec.Body.String())
		}
	}
}

func TestSetupTLS13(t *testing.T) {
	t.Run("done", func(t *testing.T) {
		e, b := setupEnv(t)
		piece := keyPiece(t, e)
		wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_done")
		if got := e.fake.TLSDisabled(); got != tls13Only {
			t.Errorf("Tls_Disable1_0..1_3 = %v", got)
		}
		if n, rs := e.fake.MethodCount("SetConfig"), e.fake.Restarts(); n != 1 || rs != 1 {
			t.Errorf("%d SetConfig, %d restarts", n, rs)
		}
		// The file sent is the server's with the three lines changed, and
		// the server's holds the password just set.
		sent := string(e.fake.LastConfig())
		for _, w := range []string{"bool Tls_Disable1_0 true\r\n", "bool Tls_Disable1_1 true\r\n", "bool Tls_Disable1_2 true\r\n", "bool Tls_Disable1_3 false\r\n"} {
			if strings.Count(sent, w) != 1 {
				t.Errorf("the file sent lacks %q", w)
			}
		}
		if !strings.HasPrefix(sent, "\xef\xbb\xbf") || strings.Contains(strings.ReplaceAll(sent, "\r\n", ""), "\n") {
			t.Error("the file sent lost its BOM or its CRLF line ends")
		}
		wantTLSAudit(t, e, "1.0,1.1,1.2,1.3->1.3", "done")
		wantSetupDone(t, e, b)
		for _, lang := range []string{"en", "it"} {
			b.cookies[LangCookie] = lang
			rec := b.get("/dashboard?notice=setup.tls13_done")
			wantBody(t, rec, e.trLang(lang, "setup.tls13_done"))
			if !strings.Contains(rec.Body.String(), `class="alert ok"`) {
				t.Errorf("%s: the notice is not shown as done", lang)
			}
		}
		noKeyInLog(t, e, piece)
		if strings.Contains(e.audit.String(), adminPassword) {
			t.Error("password in the log")
		}
	})

	t.Run("box cleared", func(t *testing.T) {
		e, b := setupEnv(t)
		wantRedirect(t, b.postSetupTLS(), "/dashboard")
		if n := e.fake.MethodCount("GetConfig") + e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d calls to the configuration", n)
		}
		if got := e.fake.TLSDisabled(); got != ([4]bool{}) {
			t.Errorf("Tls_Disable1_0..1_3 = %v", got)
		}
		if line := tlsAudit(e); line != "" {
			t.Errorf("audit event without the box: %s", line)
		}
		wantSetupDone(t, e, b)
	})

	t.Run("already TLS 1.3 only", func(t *testing.T) {
		e, b := setupEnv(t)
		e.fake.SetTLSDisabled(tls13Only)
		wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_done")
		if n, rs := e.fake.MethodCount("SetConfig"), e.fake.Restarts(); n != 0 || rs != 0 {
			t.Errorf("%d SetConfig, %d restarts", n, rs)
		}
		wantTLSAudit(t, e, "1.3->1.3", "unchanged")
		wantSetupDone(t, e, b)
	})

	t.Run("some versions already off", func(t *testing.T) {
		e, b := setupEnv(t)
		e.fake.SetTLSDisabled([4]bool{true, true, false, true})
		wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_done")
		if got := e.fake.TLSDisabled(); got != tls13Only {
			t.Errorf("Tls_Disable1_0..1_3 = %v", got)
		}
		wantTLSAudit(t, e, "1.2->1.3", "done")
	})

	// The restarted server holds other values than the file's: the first
	// access is over all the same, and the notice warns.
	t.Run("not applied", func(t *testing.T) {
		e, b := setupEnv(t)
		e.fake.OnRestart(func() { e.fake.SetTLSDisabled([4]bool{}) })
		wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_not_applied")
		wantTLSAudit(t, e, "1.0,1.1,1.2,1.3->1.3", "not_applied")
		wantSetupDone(t, e, b)
		for _, lang := range []string{"en", "it"} {
			b.cookies[LangCookie] = lang
			rec := b.get("/dashboard?notice=setup.tls13_not_applied")
			wantBody(t, rec, e.trLang(lang, "setup.tls13_not_applied"))
			if !strings.Contains(rec.Body.String(), `class="alert warn" role="status"`) {
				t.Errorf("%s: the notice is not shown as a warning", lang)
			}
		}
	})

	t.Run("SetConfig refused", func(t *testing.T) {
		e, b := setupEnv(t)
		e.fake.RefuseOnce("SetConfig", 9)
		wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_not_applied")
		if e.fake.Restarts() != 0 || e.fake.TLSDisabled() != ([4]bool{}) {
			t.Error("a refused SetConfig changed the server")
		}
		wantTLSAudit(t, e, "1.0,1.1,1.2,1.3->1.3", "failed")
		wantSetupDone(t, e, b)
	})

	t.Run("configuration not read", func(t *testing.T) {
		e, b := setupEnv(t)
		e.fake.RefuseOnce("GetConfig", 9)
		wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_not_applied")
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
		wantTLSAudit(t, e, "unknown->1.3", "error")
		wantSetupDone(t, e, b)
	})

	t.Run("reread fails", func(t *testing.T) {
		e, b := setupEnv(t)
		e.fake.RefuseAfter("GetConfig", 1, 9)
		wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_unverified")
		wantTLSAudit(t, e, "1.0,1.1,1.2,1.3->1.3", "unverified")
		wantSetupDone(t, e, b)
		rec := b.get("/dashboard?notice=setup.tls13_unverified")
		wantBody(t, rec, e.tr("setup.tls13_unverified"))
		if !strings.Contains(rec.Body.String(), `class="alert warn" role="status"`) {
			t.Error("the notice is not shown as a warning")
		}
	})

	t.Run("the server does not come back in time", func(t *testing.T) {
		e, b := setupEnv(t)
		fastRestart(e, 300*time.Millisecond)
		release := make(chan struct{})
		defer close(release)
		e.fake.OnRestart(func() { <-release })
		wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_unverified")
		wantTLSAudit(t, e, "1.0,1.1,1.2,1.3->1.3", "unverified")
		wantAudit(t, e, `"action":"setup_completed"`)
	})

	// A box that says anything but "on", or says it twice, is not a form of
	// the panel: nothing is done, the password is not set.
	t.Run("bad field", func(t *testing.T) {
		for _, box := range [][]string{{"yes"}, {""}, {"on", "on"}} {
			e, b := setupEnv(t)
			if rec := b.postSetupTLS(box...); rec.Code != http.StatusBadRequest {
				t.Errorf("%q: %d, want 400", box, rec.Code)
			}
			if n := e.fake.MethodCount("SetServerPassword") + e.fake.MethodCount("GetConfig"); n != 0 {
				t.Errorf("%q: %d calls to the server", box, n)
			}
		}
	})

	// The setup fails before the TLS step: the versions are not touched.
	t.Run("wrong token", func(t *testing.T) {
		e, b := setupEnv(t)
		rec := b.post("/setup", url.Values{"csrf": {b.formCSRF("/setup")}, "token": {"WRONG"}, "password": {adminPassword}, "password2": {adminPassword}, "tls13only": {"on"}})
		wantBody(t, rec, e.tr("setup.bad_token"))
		if n := e.fake.MethodCount("GetConfig") + e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d calls to the configuration", n)
		}
	})
}

// The form shown again after an error keeps the box as it was sent: a box
// cleared on purpose must not come back ticked.
func TestSetupErrorKeepsTLS13Box(t *testing.T) {
	ticked := regexp.MustCompile(`<input[^>]*name="tls13only"[^>]* checked>`)
	box := regexp.MustCompile(`<input[^>]*name="tls13only"`)
	for _, c := range []struct {
		name string
		box  []string
		want bool
	}{{"cleared", nil, false}, {"ticked", []string{"on"}, true}} {
		t.Run(c.name, func(t *testing.T) {
			_, b := setupEnv(t)
			v := url.Values{"csrf": {b.formCSRF("/setup")}, "token": {b.e.setupToken()}, "password": {adminPassword}, "password2": {adminPassword + "x"}}
			if c.box != nil {
				v["tls13only"] = c.box
			}
			body := b.post("/setup", v).Body.String()
			if !box.MatchString(body) || ticked.MatchString(body) != c.want {
				t.Errorf("box ticked = %v, want %v\n%s", ticked.MatchString(body), c.want, body)
			}
		})
	}
}

// A notice the dashboard does not know is not shown.
func TestDashboardUnknownNotice(t *testing.T) {
	e, b := setupEnv(t)
	wantRedirect(t, b.postSetupTLS(), "/dashboard")
	rec := b.get("/dashboard?notice=internet.outcome.done")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), e.tr("internet.outcome.done")) {
		t.Errorf("/dashboard (%d) shows a notice that is not its own", rec.Code)
	}
}

func TestAcceptedTLS(t *testing.T) {
	values := func(off ...string) map[string]string {
		m := map[string]string{}
		for i, v := range off {
			m[tlsDisableItem(i, false).Key()] = v
		}
		return m
	}
	for _, c := range []struct {
		values map[string]string
		want   string
	}{
		{nil, "unknown"},
		{values("false", "false", "false", "false"), "1.0,1.1,1.2,1.3"},
		{values("true", "TRUE", "false", "false"), "1.2,1.3"},
		{values("true", "true", "true", "false"), "1.3"},
		{values("true", "true", "true", "true"), "none"},
	} {
		if got := acceptedTLS(c.values); got != c.want {
			t.Errorf("acceptedTLS(%v) = %q, want %q", c.values, got, c.want)
		}
	}
}

// A server that does not take TLS 1.3 from the panel is left as it is: with
// the earlier versions off it would accept none.
func TestSetupTLS13ServerWithoutTLS13(t *testing.T) {
	e, b := setupEnv(t)
	e.fake.SetMaxTLSVersion(tls.VersionTLS12)
	wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_unsupported")
	if n := e.fake.MethodCount("GetConfig") + e.fake.MethodCount("SetConfig"); n != 0 {
		t.Errorf("%d calls to the configuration", n)
	}
	if got := e.fake.TLSDisabled(); got != ([4]bool{}) {
		t.Errorf("Tls_Disable1_0..1_3 = %v", got)
	}
	wantTLSAudit(t, e, "unknown->1.3", "no_tls13")
	wantSetupDone(t, e, b)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		rec := b.get("/dashboard?notice=setup.tls13_unsupported")
		wantBody(t, rec, e.trLang(lang, "setup.tls13_unsupported"))
		if !strings.Contains(rec.Body.String(), `class="alert warn" role="status"`) {
			t.Errorf("%s: the notice is not shown as a warning", lang)
		}
	}
}

// The SoftEther error of a refused SetConfig is in the log.
func TestSetupTLS13RefusedLogged(t *testing.T) {
	e, b := setupEnv(t)
	e.fake.RefuseOnce("SetConfig", 9)
	wantRedirect(t, b.postSetupTLS("on"), "/dashboard?notice=setup.tls13_not_applied")
	if !strings.Contains(e.audit.String(), "SetConfig refused") || !strings.Contains(e.audit.String(), e.tr("error.api", 9)) {
		t.Errorf("the refusal is not logged\n%s", e.audit.String())
	}
}
