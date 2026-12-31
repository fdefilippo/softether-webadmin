// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The leftover DefaultGateway and DefaultSubnet of HQ in the tests: a panel
// SetHub must send them back as GetHub gave them (StSetHub copies them).
const (
	testGateway uint32 = 0x0101a8c0
	testSubnet  uint32 = 0x00ffffff
)

// propsEnv is hubAdminEnv with the leftover gateway and subnet on HQ, a
// browser of the server administrator and one of the Virtual Hub
// Administrator of HQ.
func propsEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e = hubAdminEnv(t)
	e.fake.SetHubDefaults("HQ", testGateway, testSubnet)
	server = e.browser()
	server.mustLogin(adminPassword)
	hub = e.browser()
	hub.mustHubLogin()
	return e, server, hub
}

// lastSetHub is the request of the latest SetHub.
func lastSetHub(t *testing.T, e *env) rpcapi.CreateHub {
	t.Helper()
	raw := e.fake.LastParams("SetHub")
	if raw == nil {
		t.Fatal("SetHub was not called")
	}
	var p rpcapi.CreateHub
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeHub is the fake's Hub called name.
func fakeHub(t *testing.T, e *env, name string) rpctest.FakeHub {
	t.Helper()
	for _, h := range e.fake.Hubs() {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no Hub %s", name)
	return rpctest.FakeHub{}
}

// wantDefaults fails when the leftover gateway and subnet of HQ are gone.
func wantDefaults(t *testing.T, e *env) {
	t.Helper()
	if h := fakeHub(t, e, "HQ"); h.DefaultGateway != testGateway || h.DefaultSubnet != testSubnet {
		t.Errorf("DefaultGateway %#x DefaultSubnet %#x, want them kept", h.DefaultGateway, h.DefaultSubnet)
	}
}

// formOf is the form of the page that posts to action, or "".
func formOf(body, action string) string {
	return regexp.MustCompile(`(?s)<form method="post" action="` + regexp.QuoteMeta(action) + `">.*?</form>`).FindString(body)
}

const propsHQ = "/hub/properties?hub=HQ"

func TestHubPropertiesPage(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_offline", 0)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get("/hub/properties?hub=hq")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, "<h1><bdi>HQ</bdi></h1>", e.tr("nav.hub_properties"),
				`href="/hub/properties?hub=HQ" aria-current="page">`+e.tr("hubprops.tab_general"),
				`href="/hub/properties/admin?hub=HQ">`+e.tr("hubprops.tab_admin"),
				`href="/hub/properties/ext?hub=HQ">`+e.tr("hubprops.tab_ext"),
				`href="/hub/properties/message?hub=HQ">`+e.tr("hubprops.tab_message"),
				e.tr("hub.online"), e.tr("hubs.go_offline"), e.tr("hub.max_sessions"), e.tr("hub.no_enum"))
			for _, action := range []string{"/hub/online", "/hub/settings", "/hub/password"} {
				f := formOf(body, action)
				if f == "" || !strings.Contains(f, `name="hub" value="HQ"`) || !strings.Contains(f, `name="csrf"`) {
					t.Errorf("form %s:\n%s", action, f)
				}
			}
			pw := formOf(body, "/hub/password")
			if strings.Contains(pw, hubPassword) || regexp.MustCompile(`type="password"[^>]*value="[^"]`).MatchString(pw) {
				t.Errorf("the password form is filled in:\n%s", pw)
			}
			if got := strings.Contains(pw, `name="confirm"`); got != (name == "server") {
				t.Errorf("confirm box in the password form: %v\n%s", got, pw)
			}
			if strings.Contains(body, " disabled") {
				t.Errorf("a disabled control without a reason:\n%s", body)
			}
		})
	}
	// Max sessions and no enum as the server has them.
	if _, err := e.srv.d.API.SetHub(t.Context(), server.session().Cred, rpcapi.CreateHub{HubName: "HQ", Online: true, MaxSession: 12, NoEnum: true}); err != nil {
		t.Fatal(err)
	}
	r := server.get(propsHQ)
	wantBody(t, r, `name="max_sessions" value="12"`)
	if !regexp.MustCompile(`name="no_enum" value="1"[^>]* checked`).MatchString(formOf(r.Body.String(), "/hub/settings")) {
		t.Errorf("no_enum not checked\n%s", formOf(r.Body.String(), "/hub/settings"))
	}
	// An offline Hub offers to put it online.
	e.fake.SetHubAdminOption("HQ", "no_online", 0)
	if _, err := e.srv.d.API.SetHubOnline(t.Context(), server.session().Cred, rpcapi.SetHubOnline{HubName: "HQ"}); err != nil {
		t.Fatal(err)
	}
	r = server.get(propsHQ)
	wantBody(t, r, e.tr("hub.offline"), e.tr("hubs.go_online"), `name="online" value="1"`)
	// A Hub that is not there.
	if r := server.get("/hub/properties?hub=GHOST"); r.Code != http.StatusNotFound {
		t.Fatalf("GHOST: code %d", r.Code)
	}
}

func TestHubSettings(t *testing.T) {
	e, server, hub := propsEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			e.fake.SetHubDefaults("HQ", testGateway, testSubnet)
			flushes := e.fake.MethodCount("Flush")
			r := b.post("/hub/settings", hubForm(b, "hub", "HQ", "max_sessions", "7", "no_enum", "1"))
			wantRedirect(t, r, propsHQ+"&notice=hub.settings_saved")
			p := lastSetHub(t, e)
			if p.HubName != "HQ" || !p.Online || p.HubType != rpcapi.HubTypeStandalone || p.MaxSession != 7 || !p.NoEnum ||
				p.AdminPasswordPlainText != "" || p.DefaultGateway != testGateway || p.DefaultSubnet != testSubnet {
				t.Errorf("SetHub %+v", p)
			}
			if h := fakeHub(t, e, "HQ"); h.MaxSession != 7 || !h.NoEnum || !h.Online || h.Password != hubPassword {
				t.Errorf("Hub %+v", h)
			}
			wantDefaults(t, e)
			wantBody(t, b.get(propsHQ+"&notice=hub.settings_saved"), e.tr("hub.settings_saved"), `name="max_sessions" value="7"`)
			role := roleServerAdmin
			if name == "hub" {
				role = roleHubAdmin
				if n := e.fake.MethodCount("Flush"); n != flushes {
					t.Errorf("%d Flush for the Virtual Hub Administrator", n-flushes)
				}
			}
			if !auditLine(e, `"action":"hub_settings_saved"`, `"role":"`+role+`"`, `"hub":"HQ"`, `"method":"SetHub"`, `"result":"ok"`) {
				t.Errorf("audit:\n%s", e.audit.String())
			}
			// No limit and no hiding.
			wantRedirect(t, b.post("/hub/settings", hubForm(b, "hub", "HQ", "max_sessions", " 0 ")), propsHQ+"&notice=hub.settings_saved")
			if h := fakeHub(t, e, "HQ"); h.MaxSession != 0 || h.NoEnum {
				t.Errorf("Hub %+v", h)
			}
		})
	}

	// A number that is not a u32: the form again, no write.
	for _, v := range []string{"-1", "x", "4294967296", "", "1e3", "+5"} {
		n := e.fake.MethodCount("SetHub")
		r := server.post("/hub/settings", hubForm(server, "hub", "HQ", "max_sessions", v, "no_enum", "1"))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("%q: code %d\n%s", v, r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hub.max_sessions_invalid"), `aria-invalid="true"`)
		if e.fake.MethodCount("SetHub") != n {
			t.Errorf("%q: SetHub called", v)
		}
	}
	wantRedirect(t, server.post("/hub/settings", hubForm(server, "hub", "HQ", "max_sessions", "4294967295")), propsHQ+"&notice=hub.settings_saved")
	// A form this page did not make.
	for _, f := range [][]string{
		{"hub", "HQ", "max_sessions", "1", "max_sessions", "2"},
		{"hub", "HQ", "max_sessions", "1", "no_enum", "yes"},
		{"hub", "HQ", "max_sessions", "1", "no_enum", "1", "no_enum", "1"},
	} {
		n := e.fake.MethodCount("SetHub")
		if r := server.post("/hub/settings", hubForm(server, f...)); r.Code != http.StatusBadRequest {
			t.Errorf("%v: code %d", f, r.Code)
		}
		if e.fake.MethodCount("SetHub") != n {
			t.Errorf("%v: SetHub called", f)
		}
	}

	// Review Focus 2: another Hub, refused before any call.
	for _, other := range []string{"OTHER", "Branch"} {
		before := e.fake.Requests()
		r := hub.post("/hub/settings", hubForm(hub, "hub", other, "max_sessions", "3"))
		if r.Code != http.StatusForbidden {
			t.Fatalf("%s: code %d", other, r.Code)
		}
		if n := e.fake.Requests(); n != before {
			t.Errorf("%s: %d requests", other, n-before)
		}
	}

	// The server answers OK but the values read back are others.
	e.fake.ReplyOnce("SetHub", rpcapi.CreateHub{HubName: "HQ"})
	r := server.post("/hub/settings", hubForm(server, "hub", "HQ", "max_sessions", "99"))
	wantRedirect(t, r, propsHQ+"&notice=hub.settings_not_applied")
	r = server.get(propsHQ + "&notice=hub.settings_not_applied")
	wantBody(t, r, e.tr("hub.settings_not_applied"), `class="alert warn"`)

	// Uncertain: never repeated, the page says what the server has now.
	e.fake.DropAfter("SetHub")
	n := e.fake.MethodCount("SetHub")
	r = server.post("/hub/settings", hubForm(server, "hub", "HQ", "max_sessions", "5", "no_enum", "1"))
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hub.current_settings", "HQ", 5, e.tr("hub.no_enum_on")))
	if e.fake.MethodCount("SetHub") != n+1 {
		t.Error("SetHub retried")
	}

	// Refused: the error page leads back to the Properties of the Hub.
	e.fake.RefuseOnce("SetHub", 58)
	r = server.post("/hub/settings", hubForm(server, "hub", "HQ", "max_sessions", "5"))
	wantErrorPage(t, r, propsHQ)

	// Deleted since the read (8): the page of a Hub that is not there, as on
	// the other tabs, with no group in the menu for it.
	e.fake.RefuseOnce("SetHub", 8)
	r = server.post("/hub/settings", hubForm(server, "hub", "HQ", "max_sessions", "5"))
	wantHubGone(t, e, r)
}

// wantHubGone checks the page of a Hub that is gone: 404, the link to the
// list of the Hubs, and no menu group for HQ.
func wantHubGone(t *testing.T, e *env, r *httptest.ResponseRecorder) {
	t.Helper()
	if r.Code != http.StatusNotFound {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hub.not_found"), `href="/hubs"`)
	if strings.Contains(sidebar(r.Body.String()), "<bdi>HQ</bdi>") {
		t.Error("a menu group for a Hub that is gone")
	}
}

// Review Focus 5 and spec 5.4.1: the online/offline switch of the Virtual Hub
// Administrator, the Admin Options that block it and the note on the Virtual
// Layer 3 Switches.
func TestHubOnlineHubAdmin(t *testing.T) {
	e, _, hub := propsEnv(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{l3If("HQ", "10.1.0.1"), l3If("Branch", "10.2.0.1")}})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "bonly", Active: true, Ifs: []rpctest.FakeL3If{l3If("Branch", "10.6.0.1")}})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "fermo", Ifs: []rpctest.FakeL3If{l3If("HQ", "10.4.0.1")}})

	// The confirmation names the started switches on HQ, with no link to the
	// switches page (403 for them) and nothing about the other Hubs.
	r := hub.post("/hub/online", hubForm(hub, "hub", "HQ", "online", "0"))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("hubs.offline_head", "HQ"), e.tr("hubs.offline_l3", isolate("core")), `action="/hub/online"`,
		`name="hub" value="HQ"`, `name="online" value="0"`, `<a class="btn" href="/hub/properties?hub=HQ">`)
	if strings.Contains(body, "/l3switches") || strings.Contains(confirmList(body), "bonly") || strings.Contains(confirmList(body), "fermo") {
		t.Errorf("the note says too much:\n%s", confirmList(body))
	}
	if e.fake.MethodCount("SetHubOnline") != 0 {
		t.Fatal("written without confirmation")
	}
	// The switches cannot be read: the note says so.
	e.fake.RefuseOnce("EnumL3Switch", 1)
	wantBody(t, hub.post("/hub/online", hubForm(hub, "hub", "HQ", "online", "0")), e.tr("hubs.offline_l3_unknown"))

	// Confirmed: offline, then online again; no Flush.
	wantRedirect(t, hub.post("/hub/online", hubForm(hub, "hub", "HQ", "online", "0", "confirm", "yes")), propsHQ+"&notice=hubs.offline_done")
	if fakeHub(t, e, "HQ").Online {
		t.Fatal("HQ still online")
	}
	if !auditLine(e, `"action":"hub_offline"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	wantBody(t, hub.get(propsHQ+"&notice=hubs.offline_done"), e.tr("hubs.offline_done"), e.tr("hubs.go_online"))
	wantRedirect(t, hub.post("/hub/online", hubForm(hub, "hub", "HQ", "online", "1")), propsHQ+"&notice=hubs.online_done")
	wantRedirect(t, hub.post("/hub/online", hubForm(hub, "hub", "HQ", "online", "1")), propsHQ+"&notice=hubs.unchanged")
	if n := e.fake.MethodCount("Flush"); n != 0 {
		t.Errorf("%d Flush", n)
	}

	// no_offline: the button is off with the reason; a forced POST is refused
	// with the option named, without a write.
	e.fake.SetHubAdminOption("HQ", "no_offline", 1)
	r = hub.get(propsHQ)
	online := formOf(r.Body.String(), "/hub/online")
	if !strings.Contains(online, " disabled") {
		t.Errorf("button not disabled:\n%s", online)
	}
	wantBody(t, r, e.tr("hub.blocked_by", "no_offline"))
	for _, f := range [][]string{{"hub", "HQ", "online", "0"}, {"hub", "HQ", "online", "0", "confirm", "yes"}} {
		n := e.fake.MethodCount("SetHubOnline")
		r = hub.post("/hub/online", hubForm(hub, f...))
		if r.Code != http.StatusForbidden {
			t.Fatalf("%v: code %d\n%s", f, r.Code, r.Body.String())
		}
		wantErrorPage(t, r, propsHQ)
		wantBody(t, r, e.tr("hub.denied_option", "no_offline"))
		if e.fake.MethodCount("SetHubOnline") != n {
			t.Errorf("%v: SetHubOnline called", f)
		}
	}
	// Settings saved with no_offline on: Online as read, no change, no false
	// warning.
	wantRedirect(t, hub.post("/hub/settings", hubForm(hub, "hub", "HQ", "max_sessions", "3")), propsHQ+"&notice=hub.settings_saved")
	if p := lastSetHub(t, e); !p.Online {
		t.Errorf("SetHub %+v", p)
	}
	if !fakeHub(t, e, "HQ").Online {
		t.Error("HQ went offline")
	}

	// The option is set by another after the page was read: the server's 52
	// is translated with the option that guards the action.
	e.fake.SetHubAdminOption("HQ", "no_offline", 0)
	e.fake.RefuseOnce("SetHubOnline", 52)
	r = hub.post("/hub/online", hubForm(hub, "hub", "HQ", "online", "0", "confirm", "yes"))
	wantErrorPage(t, r, propsHQ)
	wantBody(t, r, e.tr("hub.denied_option", "no_offline"))
	if !fakeHub(t, e, "HQ").Online {
		t.Error("HQ went offline")
	}

	// no_online on an offline Hub.
	if _, err := e.srv.d.API.SetHubOnline(t.Context(), rpcCredServer(), rpcapi.SetHubOnline{HubName: "HQ"}); err != nil {
		t.Fatal(err)
	}
	e.fake.SetHubAdminOption("HQ", "no_online", 1)
	r = hub.get(propsHQ)
	wantBody(t, r, e.tr("hub.blocked_by", "no_online"))
	r = hub.post("/hub/online", hubForm(hub, "hub", "HQ", "online", "1"))
	wantBody(t, r, e.tr("hub.denied_option", "no_online"))

	// Bad forms and another Hub.
	for _, f := range [][]string{{"hub", "HQ"}, {"hub", "HQ", "online", "2"}, {"hub", "HQ", "online", "1", "online", "1"}, {"hub", "HQ", "online", "0", "confirm", "yes", "confirm", "yes"}} {
		r := hub.post("/hub/online", hubForm(hub, f...))
		if r.Code != http.StatusBadRequest {
			t.Errorf("%v: code %d", f, r.Code)
		}
		wantErrorPage(t, r, propsHQ)
	}
	if r := hub.post("/hub/online", hubForm(hub, "hub", "OTHER", "online", "1")); r.Code != http.StatusForbidden {
		t.Errorf("OTHER: code %d", r.Code)
	}
}

// rpcCredServer is the server administrator's credential in hubAdminEnv.
func rpcCredServer() rpc.Credential { return rpc.Credential{Password: adminPassword} }

func TestHubOnlineServerAdmin(t *testing.T) {
	e, server, _ := propsEnv(t)
	// The server administrator is bound by no Admin Option and keeps the
	// link to the switches.
	e.fake.SetHubAdminOption("HQ", "no_offline", 1)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{l3If("HQ", "10.1.0.1")}})
	r := server.get(propsHQ)
	if strings.Contains(formOf(r.Body.String(), "/hub/online"), " disabled") {
		t.Error("disabled for the server administrator")
	}
	r = server.post("/hub/online", hubForm(server, "hub", "hq", "online", "0"))
	wantBody(t, r, e.tr("hubs.offline_l3", isolate("core")), `href="/l3switches"`, `name="hub" value="HQ"`)
	wantRedirect(t, server.post("/hub/online", hubForm(server, "hub", "HQ", "online", "0", "confirm", "yes")), propsHQ+"&notice=hubs.offline_done")
	if !auditLine(e, `"action":"hub_offline"`, `"role":"server_admin"`, `"hub":"HQ"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	// Refused for another reason: SoftEther's text, back to the Properties.
	e.fake.RefuseOnce("SetHubOnline", 52)
	r = server.post("/hub/online", hubForm(server, "hub", "HQ", "online", "1"))
	wantErrorPage(t, r, propsHQ)
	wantBody(t, r, e.tr("error.api", 52))
	// Uncertain: the state now.
	e.fake.DropAfter("SetHubOnline")
	r = server.post("/hub/online", hubForm(server, "hub", "HQ", "online", "1"))
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubs.current_online", "HQ"))
	// Deleted in the meantime: the page of a Hub that is not there, with no
	// group in the menu for it.
	e.fake.RefuseOnce("SetHubOnline", 8)
	r = server.post("/hub/online", hubForm(server, "hub", "HQ", "online", "0", "confirm", "yes"))
	if r.Code != http.StatusNotFound {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hub.not_found"), `href="/hubs"`)
	if strings.Contains(sidebar(r.Body.String()), "<bdi>HQ</bdi>") {
		t.Error("a menu group for a Hub that is gone")
	}
}

func TestHubPassword(t *testing.T) {
	const newPassword = "nuova Segreta 7 è"
	t.Run("form errors", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		for _, tc := range []struct {
			b    *browser
			form []string
			key  string
		}{
			{hub, []string{"hub", "HQ", "password", "", "password2", ""}, "hub.password_empty"},
			{hub, []string{"hub", "HQ", "password", newPassword, "password2", newPassword + "x"}, "hub.password_mismatch"},
			{hub, []string{"hub", "HQ", "password", strings.Repeat("p", 256), "password2", strings.Repeat("p", 256)}, "hubs.password_long"},
			{hub, []string{"hub", "HQ", "password", "a\tb", "password2", "a\tb"}, "hubs.password_bad"},
			{server, []string{"hub", "HQ", "password", "", "password2", "", "confirm", "yes"}, "hub.password_empty"},
			// The server administrator confirms first: the sessions of the
			// Virtual Hub Administrators of the Hub end.
			{server, []string{"hub", "HQ", "password", newPassword, "password2", newPassword}, "hub.password_confirm_missing"},
		} {
			r := tc.b.post("/hub/password", hubForm(tc.b, tc.form...))
			if r.Code != http.StatusBadRequest {
				t.Fatalf("%v: code %d\n%s", tc.form, r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr(tc.key), `aria-invalid="true"`)
			if strings.Contains(formOf(r.Body.String(), "/hub/password"), newPassword) {
				t.Errorf("%v: the password is in the page again", tc.form)
			}
			if n := e.fake.MethodCount("SetHub"); n != 0 {
				t.Fatalf("%v: SetHub called", tc.form)
			}
		}
		for _, f := range [][]string{
			{"hub", "HQ", "password", "a", "password", "a", "password2", "a"},
			{"hub", "HQ", "password", "a", "password2", "a", "confirm", "no"},
		} {
			if r := server.post("/hub/password", hubForm(server, f...)); r.Code != http.StatusBadRequest {
				t.Errorf("%v: code %d", f, r.Code)
			}
		}
		if r := hub.post("/hub/password", hubForm(hub, "hub", "OTHER", "password", "a", "password2", "a")); r.Code != http.StatusForbidden {
			t.Errorf("OTHER: code %d", r.Code)
		}
		if n := e.fake.MethodCount("SetHub"); n != 0 {
			t.Fatalf("SetHub called %d times", n)
		}
	})

	t.Run("server administrator", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		r := server.post("/hub/password", hubForm(server, "hub", "HQ", "password", newPassword, "password2", newPassword, "confirm", "yes"))
		wantRedirect(t, r, propsHQ+"&notice=hub.password_changed")
		p := lastSetHub(t, e)
		if p.AdminPasswordPlainText != newPassword || !p.Online || p.MaxSession != 0 || p.DefaultGateway != testGateway || p.DefaultSubnet != testSubnet {
			t.Errorf("SetHub %+v", p)
		}
		if h := fakeHub(t, e, "HQ"); h.Password != newPassword {
			t.Errorf("password %q", h.Password)
		}
		wantDefaults(t, e)
		wantBody(t, server.get(propsHQ+"&notice=hub.password_changed"), e.tr("hub.password_changed"))
		if !auditLine(e, `"action":"hub_password_changed"`, `"role":"server_admin"`, `"hub":"HQ"`, `"method":"SetHub"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		if strings.Contains(e.audit.String(), newPassword) {
			t.Error("the password is in the journal")
		}
		// The Virtual Hub Administrator signed in with the old one is out.
		wantRedirect(t, hub.get(propsHQ), "/login?notice=session_expired")
		// Uncertain: it is not known whether it changed.
		e.fake.DropAfter("SetHub")
		r = server.post("/hub/password", hubForm(server, "hub", "HQ", "password", "altra", "password2", "altra", "confirm", "yes"))
		wantRedirect(t, r, propsHQ+"&notice=hub.password_uncertain")
		wantBody(t, server.get(propsHQ+"&notice=hub.password_uncertain"), e.tr("hub.password_uncertain"), `class="alert warn"`)
		if strings.Contains(e.audit.String(), "altra") {
			t.Error("the password is in the journal")
		}
		// Deleted since the read (8): the page of a Hub that is not there.
		e.fake.RefuseOnce("SetHub", 8)
		r = server.post("/hub/password", hubForm(server, "hub", "HQ", "password", "altra", "password2", "altra", "confirm", "yes"))
		wantHubGone(t, e, r)
	})

	t.Run("hub administrator", func(t *testing.T) {
		e, _, hub := propsEnv(t)
		r := hub.post("/hub/password", hubForm(hub, "hub", "HQ", "password", newPassword, "password2", newPassword))
		wantRedirect(t, r, propsHQ+"&notice=hub.password_changed")
		if p := lastSetHub(t, e); p.AdminPasswordPlainText != newPassword || p.DefaultGateway != testGateway {
			t.Errorf("SetHub %+v", p)
		}
		if got := hub.session().Cred; got.Password != newPassword || got.Username != "HQ" {
			t.Errorf("session credential %q, password updated %v", got.Username, got.Password == newPassword)
		}
		// Still signed in: the next page uses the new password.
		r = hub.get(propsHQ + "&notice=hub.password_changed")
		if r.Code != http.StatusOK {
			t.Fatalf("next page: code %d", r.Code)
		}
		wantBody(t, r, e.tr("hub.password_changed"))
		if !auditLine(e, `"action":"hub_password_changed"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		if strings.Contains(e.audit.String(), newPassword) || strings.Contains(e.audit.String(), hubPassword) {
			t.Error("a password is in the journal")
		}
		if n := e.fake.MethodCount("Flush"); n != 0 {
			t.Errorf("%d Flush", n)
		}

		// Uncertain and applied: Test with the new password succeeds, the
		// session takes it.
		e.fake.DropAfter("SetHub")
		r = hub.post("/hub/password", hubForm(hub, "hub", "HQ", "password", "terza", "password2", "terza"))
		wantRedirect(t, r, propsHQ+"&notice=hub.password_changed")
		if hub.session().Cred.Password != "terza" {
			t.Error("session not updated after an uncertain change that was applied")
		}
		if r := hub.get(propsHQ); r.Code != http.StatusOK {
			t.Fatalf("next page: code %d", r.Code)
		}
		if !auditLine(e, `"action":"hub_password_changed"`, `"result":"uncertain"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}

		// Uncertain and not applied: Test fails, the session keeps the old
		// password and stays.
		e.fake.DropBefore("SetHub")
		r = hub.post("/hub/password", hubForm(hub, "hub", "HQ", "password", "quarta", "password2", "quarta"))
		wantRedirect(t, r, propsHQ+"&notice=hub.password_uncertain")
		if hub.session().Cred.Password != "terza" {
			t.Error("session took a password the server did not")
		}
		if r := hub.get(propsHQ); r.Code != http.StatusOK {
			t.Fatalf("next page: code %d", r.Code)
		}
		for _, pw := range []string{"terza", "quarta"} {
			if strings.Contains(e.audit.String(), pw) {
				t.Errorf("%q is in the journal", pw)
			}
		}
	})

	t.Run("no_change_admin_password", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_change_admin_password", 1)
		r := hub.get(propsHQ)
		f := formOf(r.Body.String(), "/hub/password")
		if strings.Count(f, " disabled") < 3 {
			t.Errorf("form not disabled:\n%s", f)
		}
		wantBody(t, r, e.tr("hub.blocked_by", "no_change_admin_password"))
		r = hub.post("/hub/password", hubForm(hub, "hub", "HQ", "password", newPassword, "password2", newPassword))
		if r.Code != http.StatusForbidden {
			t.Fatalf("code %d", r.Code)
		}
		wantErrorPage(t, r, propsHQ)
		wantBody(t, r, e.tr("hub.denied_option", "no_change_admin_password"))
		if n := e.fake.MethodCount("SetHub"); n != 0 {
			t.Fatalf("SetHub called %d times", n)
		}
		// Set by another after the page was read: the server's 52.
		e.fake.SetHubAdminOption("HQ", "no_change_admin_password", 0)
		e.fake.RefuseOnce("SetHub", 52)
		r = hub.post("/hub/password", hubForm(hub, "hub", "HQ", "password", newPassword, "password2", newPassword))
		wantBody(t, r, e.tr("hub.denied_option", "no_change_admin_password"))
		if hub.session().Cred.Password != hubPassword {
			t.Error("session changed after a refusal")
		}
		// The server administrator is not bound by it.
		e.fake.SetHubAdminOption("HQ", "no_change_admin_password", 1)
		if strings.Contains(formOf(server.get(propsHQ).Body.String(), "/hub/password"), " disabled") {
			t.Error("disabled for the server administrator")
		}
	})
}

// The pages under /hub/ lead back to the Properties of their Hub: the error
// and confirmation pages keep ?hub= (the server administrator gets a 400
// without it).
func TestHubPropsBack(t *testing.T) {
	for p, want := range map[string]string{
		"/hub/online":     "/hub/properties",
		"/hub/settings":   "/hub/properties",
		"/hub/password":   "/hub/properties",
		"/hub/properties": "/hub/properties",
	} {
		if got := backPath(p); got != want {
			t.Errorf("backPath(%q) = %q, want %q", p, got, want)
		}
	}
	e, server, _ := propsEnv(t)
	req := httptest.NewRequest("POST", "/hub/settings", nil)
	if got := backURL(req); got != "/hub/properties" {
		t.Errorf("backURL outside the section = %q", got)
	}
	// A bad form is refused before the Hub is read: the link keeps the
	// spelling of the request.
	r := server.post("/hub/online", hubForm(server, "hub", "hq", "online", "x"))
	wantErrorPage(t, r, "/hub/properties?hub=hq")
	e.fake.RefuseOnce("GetHubAdminOptions", 1)
	r = server.post("/hub/settings", hubForm(server, "hub", "HQ", "max_sessions", "1"))
	wantErrorPage(t, r, propsHQ)
	// The breadcrumb of the confirmation is the Hub's.
	r = server.post("/hub/online", hubForm(server, "hub", "HQ", "online", "0"))
	if c := breadcrumb(r.Body.String()); !strings.Contains(c, "<bdi>HQ</bdi>") || !strings.Contains(c, e.tr("nav.hub_properties")) {
		t.Errorf("breadcrumb %s", c)
	}
}

// I-1: a request that got 401 with a password its session no longer holds
// (the Virtual Hub Administrator changed it meanwhile) does not end the
// session; one that got 401 with the password the session still holds does.
func TestExpireSessionStalePassword(t *testing.T) {
	e := hubAdminEnv(t)
	created := e.srv.d.Sessions.CreateWithHub(rpc.Credential{Username: "HQ", Password: hubPassword}, "HQ", "en")
	stale, _ := e.srv.d.Sessions.Get(created.ID)
	e.srv.d.Sessions.SetPassword(created.ID, "nuova")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", propsHQ, nil)
	expired, retry := e.srv.expireSession(rec, req, stale, "GetHub", rpc.ErrUnauthorized)
	if expired || !retry {
		t.Fatalf("stale password: expired %v retry %v", expired, retry)
	}
	if _, ok := e.srv.d.Sessions.Get(created.ID); !ok {
		t.Fatal("the session was destroyed by a request with the old password")
	}
	if strings.Contains(rec.Header().Get("Set-Cookie"), SessionCookie) || strings.Contains(e.audit.String(), "session_expired_unauthorized") {
		t.Errorf("cookie cleared or expiry audited: %q\n%s", rec.Header().Get("Set-Cookie"), e.audit.String())
	}
	current, _ := e.srv.d.Sessions.Get(created.ID)
	expired, retry = e.srv.expireSession(httptest.NewRecorder(), req, current, "GetHub", rpc.ErrUnauthorized)
	if !expired || retry {
		t.Fatalf("current password: expired %v retry %v", expired, retry)
	}
	if _, ok := e.srv.d.Sessions.Get(created.ID); ok {
		t.Fatal("the session survived a 401 with its own password")
	}
}

// I-1, at the handlers: a page or a form read with the old password while the
// session's own password change lands is answered "try again", and the
// session stays.
func TestHubPasswordChangeInFlight(t *testing.T) {
	const newPassword = "cambiata 9"
	for _, tc := range []struct {
		name string
		send func(b *browser) *httptest.ResponseRecorder
	}{
		{"page", func(b *browser) *httptest.ResponseRecorder { return b.get(propsHQ) }},
		{"form", func(b *browser) *httptest.ResponseRecorder {
			return b.post("/hub/settings", hubForm(b, "hub", "HQ", "max_sessions", "3"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, hub := propsEnv(t)
			id := hub.cookies[SessionCookie]
			arrived, release := e.fake.HoldMethod("GetHub")
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- tc.send(hub) }()
			<-arrived
			// The session's own change completes while the request waits:
			// the server has the new password, and so has the session.
			e.fake.SetHubPassword("HQ", newPassword)
			e.srv.d.Sessions.SetPassword(id, newPassword)
			release()
			r := <-done
			if tc.name == "page" {
				wantRedirect(t, r, propsHQ)
			} else {
				if r.Code != http.StatusConflict {
					t.Fatalf("code %d\n%s", r.Code, r.Body.String())
				}
				wantErrorPage(t, r, propsHQ)
				wantBody(t, r, e.tr("error.session_password_changed"))
				if n := e.fake.MethodCount("SetHub"); n != 0 {
					t.Errorf("SetHub called %d times", n)
				}
			}
			if strings.Contains(e.audit.String(), "session_expired_unauthorized") {
				t.Errorf("expiry audited\n%s", e.audit.String())
			}
			if r := hub.get(propsHQ); r.Code != http.StatusOK {
				t.Fatalf("next page: code %d", r.Code)
			}
		})
	}
}

// The Test after an uncertain password change is not cut short by the
// browser's request, which the uncertain write has often outlived.
func TestHubPasswordAcceptedDetached(t *testing.T) {
	e := hubAdminEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "/hub/password", nil).WithContext(ctx)
	cred := rpc.Credential{Username: "HQ", Password: "old"}
	if !e.srv.passwordAccepted(r, cred, hubPassword) {
		t.Error("the right password was not accepted on a cancelled request")
	}
	if e.srv.passwordAccepted(r, cred, "wrong") {
		t.Error("a wrong password was accepted")
	}
}

// 6we: while a Virtual Hub Administrator's own password change is landing
// (the server has the new password, the session still the old one), another
// request of the session that got 401 waits for the end of the change: the
// session stays when it ends with the new password, and is closed, as ever,
// when it ends with the password the server refused.
func TestExpireSessionWaitsForPasswordChange(t *testing.T) {
	for _, tc := range []struct {
		name           string
		kept           bool
		expired, retry bool
	}{
		{"the session takes the new password", true, false, true},
		{"the change ends without it", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := hubAdminEnv(t)
			created := e.srv.d.Sessions.CreateWithHub(rpc.Credential{Username: "HQ", Password: hubPassword}, "HQ", "en")
			sess, _ := e.srv.d.Sessions.Get(created.ID)
			end := e.srv.d.Sessions.BeginPasswordChange(created.ID)
			type verdict struct{ expired, retry bool }
			done := make(chan verdict, 1)
			go func() {
				expired, retry := e.srv.expireSession(httptest.NewRecorder(), httptest.NewRequest("GET", propsHQ, nil), sess, "GetHub", rpc.ErrUnauthorized)
				done <- verdict{expired, retry}
			}()
			select {
			case v := <-done:
				t.Fatalf("judged while the change was running: %+v", v)
			case <-time.After(100 * time.Millisecond):
			}
			if _, ok := e.srv.d.Sessions.Get(created.ID); !ok {
				t.Fatal("the session was closed while its password change was running")
			}
			if tc.kept {
				e.srv.d.Sessions.SetPassword(created.ID, "nuova")
			}
			end()
			end() // harmless twice
			v := <-done
			if v.expired != tc.expired || v.retry != tc.retry {
				t.Fatalf("expired %v retry %v, want %v %v", v.expired, v.retry, tc.expired, tc.retry)
			}
			if _, ok := e.srv.d.Sessions.Get(created.ID); ok != tc.kept {
				t.Fatalf("session there: %v, want %v", ok, tc.kept)
			}
			if e.srv.d.Sessions.PasswordChanging(created.ID) != nil {
				t.Error("the mark outlived the change")
			}
		})
	}
}

// 6we, at the handlers: the change of the Hub's own password is uncertain and
// its Test is still running when another page of the same session is refused
// with the old password. The page waits, then is asked again; the session is
// not closed.
func TestHubOwnPasswordChangeRace(t *testing.T) {
	e, _, hub := propsEnv(t)
	other := e.browser() // the same session in another tab
	other.cookies[SessionCookie] = hub.cookies[SessionCookie]
	e.fake.DropAfter("SetHub")
	arrived, release := e.fake.HoldMethod("Test")
	changed := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		changed <- hub.post("/hub/password", hubForm(hub, "hub", "HQ", "password", "terza", "password2", "terza"))
	}()
	<-arrived // the server has the new password, the session the old one
	page := make(chan *httptest.ResponseRecorder, 1)
	go func() { page <- other.get(propsHQ) }()
	select {
	case r := <-page:
		t.Fatalf("the page was answered while the change was running: %d %s", r.Code, r.Header().Get("Location"))
	case <-time.After(200 * time.Millisecond):
	}
	release()
	wantRedirect(t, <-changed, propsHQ+"&notice=hub.password_changed")
	wantRedirect(t, <-page, propsHQ)
	if strings.Contains(e.audit.String(), "session_expired_unauthorized") {
		t.Errorf("the session was closed\n%s", e.audit.String())
	}
	if r := other.get(propsHQ); r.Code != http.StatusOK {
		t.Fatalf("next page: code %d", r.Code)
	}
	if hub.session().Cred.Password != "terza" {
		t.Error("the session does not hold the new password")
	}
}
