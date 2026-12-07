// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"html/template"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// flushFailures is the number of config_flush audit events.
func flushFailures(e *env) int { return strings.Count(e.audit.String(), `"action":"config_flush"`) }

// wantFlushFailed checks that a config_flush event with the role, the method
// and the result is in the audit.
func wantFlushFailed(t *testing.T, e *env, method string) {
	t.Helper()
	for _, line := range strings.Split(e.audit.String(), "\n") {
		if strings.Contains(line, `"action":"config_flush"`) &&
			strings.Contains(line, `"role":"server_admin"`) &&
			strings.Contains(line, `"method":"`+method+`"`) &&
			strings.Contains(line, `"result":"failed"`) {
			return
		}
	}
	t.Errorf("no config_flush event for %s in the audit\n%s", method, e.audit.String())
}

// unsavedShown reports whether the page shows the global warning.
func unsavedShown(e *env, lang string, rec *httptest.ResponseRecorder) bool {
	body := rec.Body.String()
	return strings.Contains(body, `banner-global`) &&
		(strings.Contains(body, e.trLang(lang, "unsaved.title")) || strings.Contains(body, template.HTMLEscapeString(e.trLang(lang, "unsaved.title")))) &&
		(strings.Contains(body, e.trLang(lang, "unsaved.body")) || strings.Contains(body, template.HTMLEscapeString(e.trLang(lang, "unsaved.body"))))
}

func TestFlushAfterEachWrite(t *testing.T) {
	on, off := [2]bool{true, true}, [2]bool{false, true}
	for _, tc := range []struct {
		name    string
		post    func(b *browser) *httptest.ResponseRecorder
		writes  int
		methods []string
	}{
		{"listener", func(b *browser) *httptest.ResponseRecorder {
			return b.post("/server/listeners/create", url.Values{"csrf": {b.sessionCSRF()}, "port": {"8443"}})
		}, 1, []string{"CreateListener"}},
		{"encryption algorithm", func(b *browser) *httptest.ResponseRecorder {
			return b.post("/server/cipher", url.Values{"csrf": {b.sessionCSRF()}, "cipher": {"AES256-SHA"}, "orig": {"AES128-SHA"}})
		}, 1, []string{"SetServerCipher"}},
		{"protocols, two calls", func(b *browser) *httptest.ResponseRecorder {
			return b.post("/server/protocols/compat", compatForm(b, on, off, off))
		}, 2, []string{"SetOpenVpnSstpConfig", "SetProtoOptions"}},
		{"virtual hub", func(b *browser) *httptest.ResponseRecorder {
			return b.post("/hubs/new", hubForm(b, "name", "Sede", "online", "1"))
		}, 1, []string{"CreateHub"}},
		{"cascade connection, created online", func(b *browser) *httptest.ResponseRecorder {
			return cascadePost(b, nil, "online", "1")
		}, 2, []string{"CreateLink", "SetLinkOnline"}},
		{"local bridge", func(b *browser) *httptest.ResponseRecorder {
			return bridgePost(b)
		}, 1, []string{"AddLocalBridge"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			if n := e.fake.MethodCount("Flush"); n != 0 {
				t.Fatalf("Flush before the write: %d", n)
			}
			r := tc.post(b)
			if r.Code != 303 {
				t.Fatalf("status %d\n%s", r.Code, r.Body.String())
			}
			for _, m := range tc.methods {
				if e.fake.MethodCount(m) != 1 {
					t.Errorf("%s called %d times", m, e.fake.MethodCount(m))
				}
			}
			if n := e.fake.MethodCount("Flush"); n != tc.writes {
				t.Errorf("Flush called %d times, want %d", n, tc.writes)
			}
			if flushFailures(e) != 0 {
				t.Errorf("config_flush in the audit\n%s", e.audit.String())
			}
		})
	}
}

func TestFlushNotAfterRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("CreateHub", 52)
	b.post("/hubs/new", hubForm(b, "name", "Sede", "online", "1"))
	if e.fake.MethodCount("CreateHub") != 1 {
		t.Fatalf("CreateHub called %d times", e.fake.MethodCount("CreateHub"))
	}
	if n := e.fake.MethodCount("Flush"); n != 0 {
		t.Errorf("Flush called %d times after a refusal", n)
	}
}

func TestFlushAfterUncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.DropAfter("CreateHub")
	r := b.post("/hubs/new", hubForm(b, "name", "Sede", "online", "1"))
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubs.current_exists", "Sede"))
	if n := e.fake.MethodCount("Flush"); n != 1 {
		t.Errorf("Flush called %d times, want 1", n)
	}
	if flushFailures(e) != 0 || unsavedShown(e, "en", r) {
		t.Error("a successful Flush lit the warning")
	}
}

func TestFlushFailedKeepsSuccess(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			if unsavedShown(e, lang, b.get("/hubs")) {
				t.Fatal("warning before any write")
			}
			e.fake.RefuseOnce("Flush", 1)
			wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Sede", "online", "1")), "/hubs?notice=hubs.created")
			if _, found := hubOnline(e, "Sede"); !found {
				t.Fatal("Hub not created")
			}
			wantAudit(t, e, `"action":"hub_created"`, `"result":"ok"`)
			wantFlushFailed(t, e, "CreateHub")
			if n := e.fake.MethodCount("Flush"); n != 1 {
				t.Errorf("Flush called %d times, want 1 (never repeated)", n)
			}
			for _, page := range []string{"/hubs", "/dashboard"} {
				r := b.get(page)
				if r.Code != 200 || !unsavedShown(e, lang, r) {
					t.Errorf("%s (%d) lacks the warning\n%s", page, r.Code, r.Body.String())
				}
			}
			// The session survives a failed Flush.
			if _, ok := e.srv.d.Sessions.Get(b.cookies[SessionCookie]); !ok {
				t.Fatal("session destroyed")
			}
			wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Altra", "online", "1")), "/hubs?notice=hubs.created")
			for _, page := range []string{"/hubs", "/dashboard"} {
				if r := b.get(page); unsavedShown(e, lang, r) {
					t.Errorf("%s still shows the warning", page)
				}
			}
			if flushFailures(e) != 1 {
				t.Errorf("%d config_flush events, want 1", flushFailures(e))
			}
		})
	}
}

// Review Focus 1: the outcome is uncertain and the server is gone.
func TestFlushUncertainUnreachable(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.StopAfter("CreateHub")
	r := b.post("/hubs/new", hubForm(b, "name", "Sede", "online", "1"))
	wantBody(t, r, e.tr("write.uncertain"))
	wantFlushFailed(t, e, "CreateHub")
	if !unsavedShown(e, "en", r) {
		t.Error("the uncertain outcome page lacks the warning")
	}
	e.fake.Start()
	r = b.get("/hubs")
	for i := 0; i < 5 && r.Code == 303; i++ {
		r = b.get(r.Header().Get("Location"))
	}
	if r.Code != 200 || !unsavedShown(e, "en", r) {
		t.Errorf("the first page served after Start (%d) lacks the warning\n%s", r.Code, r.Body.String())
	}
}

// Review Focus 2: the browser gives up right after the write is sent.
func TestFlushSurvivesCancel(t *testing.T) {
	e := configured(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest("POST", "/hubs/new", nil).WithContext(ctx)
	cred := rpc.Credential{Password: adminPassword}
	outcome, err := e.srv.execWrite(ctx, writeReq{R: r, Cred: cred, Method: "CreateHub"}, func(wctx context.Context) error {
		_, err := e.srv.d.API.CreateHub(wctx, cred, rpcapi.CreateHub{HubName: "Sede", Online: true})
		cancel() // the browser disconnects
		return err
	})
	if outcome != WriteOK || err != nil {
		t.Fatalf("outcome %v, err %v", outcome, err)
	}
	if n := e.fake.MethodCount("Flush"); n != 1 {
		t.Errorf("Flush called %d times after a cancelled request, want 1", n)
	}
	if e.srv.unsaved() {
		t.Error("warning lit")
	}
}

// Review Focus 3: one Flush for every applied write, none for the refused one.
func TestFlushHubDeletePartial(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth1"})
	e.fake.RefuseOnce("DeleteLocalBridge", 1)
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.deleted_bridges_left&n=1")
	if n := e.fake.MethodCount("DeleteLocalBridge"); n != 2 {
		t.Fatalf("DeleteLocalBridge called %d times", n)
	}
	if n := e.fake.MethodCount("Flush"); n != 2 {
		t.Errorf("Flush called %d times, want 2 (DeleteHub and the bridge deleted)", n)
	}
}

// Review Focus 4: a Flush slower than its timeout.
func TestFlushTimeout(t *testing.T) {
	old := flushTimeout
	flushTimeout = 100 * time.Millisecond
	t.Cleanup(func() { flushTimeout = old })
	e, b := listenerBrowser(t)
	_, release := e.fake.HoldMethod("Flush")
	t.Cleanup(release)
	start := time.Now()
	wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Sede", "online", "1")), "/hubs?notice=hubs.created")
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the write took %v", d)
	}
	wantFlushFailed(t, e, "CreateHub")
	release()
	if r := b.get("/hubs"); !unsavedShown(e, "en", r) {
		t.Error("warning not lit after a Flush timeout")
	}
}

// Review Focus 5: the warning is the server's, not the session's.
func TestFlushBannerGlobal(t *testing.T) {
	e, a := listenerBrowser(t)
	b := e.browser()
	b.mustLogin(adminPassword)
	e.fake.RefuseOnce("Flush", 1)
	wantRedirect(t, a.post("/hubs/new", hubForm(a, "name", "Sede", "online", "1")), "/hubs?notice=hubs.created")
	if !unsavedShown(e, "en", a.get("/hubs")) || !unsavedShown(e, "en", b.get("/dashboard")) {
		t.Fatal("warning not shown to both sessions")
	}
	wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Altra", "online", "1")), "/hubs?notice=hubs.created")
	if unsavedShown(e, "en", a.get("/hubs")) {
		t.Error("A still sees the warning after B's successful Flush")
	}
}

// auditOrder checks that the audit actions in wants appear in that order.
func auditOrder(t *testing.T, e *env, wants ...string) {
	t.Helper()
	log := e.audit.String()
	at := 0
	for _, w := range wants {
		i := strings.Index(log[at:], `"action":"`+w+`"`)
		if i < 0 {
			t.Fatalf("audit lacks %s after the previous events, want order %v\n%s", w, wants, log)
		}
		at += i + 1
	}
}

// The config_flush event comes after the audit of the write it follows.
func TestFlushAuditAfterWrite(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("Flush", 1)
	wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Sede", "online", "1")), "/hubs?notice=hubs.created")
	auditOrder(t, e, "hub_created", "config_flush")
}

func TestSetupFlushAuditAfterSetup(t *testing.T) {
	e := newEnv(t)
	e.srv.ProbeOnce(context.Background())
	b := e.browser()
	e.fake.RefuseOnce("Flush", 1)
	wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")
	auditOrder(t, e, "setup_completed", "config_flush")
}

// bead 4sj: the Virtual Hub Administrator cannot Flush (52), so the writes
// sent with a Hub's credential are not followed by one; the server's are.
func TestHubAdminNoFlush(t *testing.T) {
	hubCred := rpc.Credential{Username: "hq", Password: hubPassword}
	online := func(e *env, cred rpc.Credential, on bool) {
		t.Helper()
		r := httptest.NewRequest("POST", "/hub/online", nil)
		outcome, err := e.srv.execWrite(r.Context(), writeReq{R: r, Cred: cred, Method: "SetHubOnline"}, func(ctx context.Context) error {
			_, err := e.srv.d.API.SetHubOnline(ctx, cred, rpcapi.SetHubOnline{HubName: "HQ", Online: on})
			return err
		})
		if outcome != WriteOK || err != nil {
			t.Fatalf("outcome %v, err %v", outcome, err)
		}
	}
	for _, lit := range []bool{false, true} {
		e := hubAdminEnv(t)
		if lit {
			e.srv.saved.mark() // a failed Flush of the server administrator
		}
		audit := flushFailures(e)
		online(e, hubCred, false)
		if n := e.fake.MethodCount("Flush"); n != 0 {
			t.Errorf("lit %v: Flush called %d times after a Hub write", lit, n)
		}
		if flushFailures(e) != audit {
			t.Errorf("lit %v: config_flush audited\n%s", lit, e.audit.String())
		}
		if e.srv.unsaved() != lit {
			t.Errorf("lit %v: warning %v after a Hub write", lit, e.srv.unsaved())
		}
		if on, _ := hubOnline(e, "HQ"); on {
			t.Errorf("lit %v: the write was not applied", lit)
		}
		online(e, rpc.Credential{Password: adminPassword}, true)
		if n := e.fake.MethodCount("Flush"); n != 1 {
			t.Errorf("lit %v: Flush called %d times after the server's write, want 1", lit, n)
		}
		if e.srv.unsaved() {
			t.Errorf("lit %v: the server's Flush did not turn the warning off", lit)
		}
	}
}
