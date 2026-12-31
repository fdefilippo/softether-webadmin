// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// easyPost sends the form of Easy Setup: by default a Remote Access VPN
// Server with the Virtual Hub VPN, changed by kv (name, value pairs; an empty
// value removes the field).
func easyPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	form := url.Values{"csrf": {b.sessionCSRF()}, "remote": {"1"}, "hub": {"VPN"}}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			form.Del(kv[i])
		} else {
			form.Set(kv[i], kv[i+1])
		}
	}
	return b.post(easySetupPath, form)
}

// easyConfirmForm is the form of the confirmation page, as the browser would
// send it without ticking anything.
func easyConfirmForm(t *testing.T, r *httptest.ResponseRecorder) url.Values {
	t.Helper()
	form := regexp.MustCompile(`(?s)<form method="post" action="/server/easysetup/apply">.*?</form>`).FindString(r.Body.String())
	if form == "" {
		t.Fatalf("no confirmation form (code %d):\n%s", r.Code, r.Body.String())
	}
	out := url.Values{}
	for _, m := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`).FindAllStringSubmatch(form, -1) {
		out.Add(m[1], html.UnescapeString(m[2]))
	}
	if out.Get("once") == "" || out.Get("csrf") == "" {
		t.Fatalf("the confirmation form lacks its tokens: %v", out)
	}
	return out
}

// easyApply confirms the form f, with the acknowledgement when ack.
func easyApply(b *browser, f url.Values, ack bool) *httptest.ResponseRecorder {
	f = cloneValues(f)
	if ack {
		f.Set("ack", "1")
	}
	return b.post(easySetupPath+"/apply", f)
}

func cloneValues(f url.Values) url.Values {
	out := url.Values{}
	for k, v := range f {
		out[k] = slices.Clone(v)
	}
	return out
}

// easyRun sends the form, downloads the configuration and confirms with the
// acknowledgement.
func easyRun(t *testing.T, b *browser, kv ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := easyPost(b, kv...)
	if r.Code != http.StatusOK {
		t.Fatalf("form: code %d\n%s", r.Code, r.Body.String())
	}
	f := easyConfirmForm(t, r)
	downloadConfig(t, b)
	return easyApply(b, f, true)
}

func easyAudit(t *testing.T, e *env) string {
	t.Helper()
	lines := configAudit(e, "easy_setup_applied")
	if len(lines) != 1 {
		t.Fatalf("audit lines: %q", lines)
	}
	return lines[0]
}

// populate gives the fake a started Virtual Layer 3 Switch and two Local
// Bridges, one of a Virtual Hub that is not there.
func populate(e *env) {
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "HQ", Device: "eth0"})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "GONE", Device: "tap_x", Tap: true})
}

func offered(b *browser) bool {
	r := b.get("/dashboard")
	if r.Code != 200 {
		b.e.t.Fatalf("dashboard: %d\n%s", r.Code, r.Body.String())
	}
	return strings.Contains(r.Body.String(), `id="easysetup-offer"`)
}

// The server "is new" as SmSetupIsNew of the VPN Server Manager says: every
// condition, one at a time, on the dashboard (the box) and on the page.
func TestEasySetupServerIsNew(t *testing.T) {
	admin := rpc.Credential{Password: adminPassword}
	ctx := context.Background()
	cases := []struct {
		name string
		prep func(t *testing.T, e *env)
		new  bool
	}{
		{"a fresh server", func(*testing.T, *env) {}, true},
		{"no Virtual Hub at all", func(_ *testing.T, e *env) { e.fake.SetHubs() }, true},
		{"DEFAULT spelled otherwise", func(_ *testing.T, e *env) { e.fake.SetHubs("Default") }, true},
		{"a server that cannot use Local Bridges", func(_ *testing.T, e *env) { e.fake.SetBridgeSupported(false) }, true},
		{"one Virtual Hub with another name", func(_ *testing.T, e *env) { e.fake.SetHubs("VPN") }, false},
		{"two Virtual Hubs", func(_ *testing.T, e *env) { e.fake.SetHubs("DEFAULT", "B") }, false},
		{"a Virtual Layer 3 Switch", func(_ *testing.T, e *env) { e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "sw"}) }, false},
		{"a Local Bridge", func(_ *testing.T, e *env) { e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "X", Device: "eth0"}) }, false},
		{"a session", func(_ *testing.T, e *env) { e.fake.SetHubStatus("DEFAULT", rpcapi.HubStatus{NumSessions: 1}) }, false},
		{"an Access List entry", func(_ *testing.T, e *env) { e.fake.SetHubStatus("DEFAULT", rpcapi.HubStatus{NumAccessLists: 1}) }, false},
		{"a user", func(_ *testing.T, e *env) { e.fake.SetHubStatus("DEFAULT", rpcapi.HubStatus{NumUsers: 1}) }, false},
		{"a group", func(_ *testing.T, e *env) { e.fake.SetHubStatus("DEFAULT", rpcapi.HubStatus{NumGroups: 1}) }, false},
		{"a MAC address", func(_ *testing.T, e *env) { e.fake.SetHubStatus("DEFAULT", rpcapi.HubStatus{NumMacTables: 1}) }, false},
		{"an IP address", func(_ *testing.T, e *env) { e.fake.SetHubStatus("DEFAULT", rpcapi.HubStatus{NumIpTables: 1}) }, false},
		{"SecureNAT on", func(_ *testing.T, e *env) { e.fake.SetSecureNAT("DEFAULT", true) }, false},
		{"a Cascade Connection", func(t *testing.T, e *env) { seedCascade(t, e, "DEFAULT", "to-hq", "vpn.example.it", "HQ") }, false},
		{"a trusted CA", func(t *testing.T, e *env) {
			e.fake.AddCA("DEFAULT", testCA(t, "Alfa Root CA", time.Now().AddDate(5, 0, 0), true))
		}, false},
		{"a revoked certificate", func(_ *testing.T, e *env) {
			e.fake.AddCRL("DEFAULT", rpcapi.Crl{HubName: "DEFAULT", CommonName: "Mallory"})
		}, false},
		{"a RADIUS server", func(_ *testing.T, e *env) {
			e.fake.SetHubRadiusState("DEFAULT", rpcapi.Radius{HubName: "DEFAULT", RadiusServerName: "radius.example.it", RadiusPort: 1812})
		}, false},
		{"not listed", func(t *testing.T, e *env) {
			if _, err := e.srv.d.API.SetHub(ctx, admin, rpcapi.CreateHub{HubName: "DEFAULT", Online: true, NoEnum: true}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a limit of sessions", func(t *testing.T, e *env) {
			if _, err := e.srv.d.API.SetHub(ctx, admin, rpcapi.CreateHub{HubName: "DEFAULT", Online: true, MaxSession: 10}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"offline", func(t *testing.T, e *env) {
			if _, err := e.srv.d.API.SetHubOnline(ctx, admin, rpcapi.SetHubOnline{HubName: "DEFAULT", Online: false}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a Source IP Address Limit List entry", func(_ *testing.T, e *env) {
			e.fake.SetACRules("DEFAULT", []rpcapi.Ac{{Id: 1, Priority: 1, IpAddress: "198.51.100.1"}})
		}, false},
		{"an Admin Option", func(_ *testing.T, e *env) { e.fake.SetHubAdminOption("DEFAULT", "max_users", 5) }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			tc.prep(t, e)
			if got := offered(b); got != tc.new {
				t.Errorf("the dashboard offers Easy Setup: %v, want %v", got, tc.new)
			}
			r := b.get(easySetupPath)
			if r.Code != 200 {
				t.Fatalf("page: %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			if isNew := strings.Contains(body, `id="easysetup-new"`); isNew != tc.new || strings.Contains(body, `id="easysetup-not-new"`) == tc.new {
				t.Errorf("the page says new: %v, want %v", isNew, tc.new)
			}
		})
	}

	// A read that fails offers nothing, and the dashboard is still there; the
	// page of Easy Setup says that the server did not answer.
	for _, method := range []string{"EnumHub", "EnumL3Switch", "EnumLocalBridge", "GetHubStatus", "EnumLink", "EnumCa", "EnumCrl",
		"GetHubRadius", "GetHub", "GetAcList", "GetHubAdminOptions"} {
		t.Run("failed "+method, func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.fake.RefuseOnce(method, 52)
			if offered(b) {
				t.Error("Easy Setup offered without knowing whether the server is new")
			}
			if n := e.fake.MethodCount(method); n != 1 {
				t.Fatalf("%s called %d times", method, n)
			}
			e.fake.RefuseOnce(method, 52)
			if r := b.get(easySetupPath); r.Code != http.StatusBadGateway {
				t.Errorf("the page with a failed %s: %d", method, r.Code)
			}
			if !offered(b) {
				t.Error("not offered once the server answers")
			}
		})
	}
}

// Easy Setup is for a Standalone Server: in a cluster the dashboard does not
// ask whether the server is new, the page says why, and nothing is applied.
func TestEasySetupCluster(t *testing.T) {
	for _, role := range []rpcapi.ServerType{rpcapi.ServerTypeFarmController, rpcapi.ServerTypeFarmMember} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.fake.SetServerType(role)
			if offered(b) {
				t.Error("offered in a cluster")
			}
			if n := e.fake.MethodCount("EnumL3Switch"); n != 0 {
				t.Errorf("the dashboard read the objects of a cluster server (%d)", n)
			}
			r := b.get(easySetupPath)
			if r.Code != 200 {
				t.Fatalf("page: %d", r.Code)
			}
			wantBody(t, r, `id="easysetup-cluster"`, e.tr("easysetup.cluster"))
			if strings.Contains(r.Body.String(), "<form method=\"post\" action=\"/server/easysetup\"") {
				t.Error("the form in a cluster")
			}
			if r := easyPost(b); r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), `id="easysetup-cluster"`) {
				t.Errorf("form in a cluster: %d", r.Code)
			}
			// A confirmation made before the server joined the cluster.
			e.fake.SetServerType(rpcapi.ServerTypeStandalone)
			f := easyConfirmForm(t, easyPost(b))
			e.fake.SetServerType(role)
			if r := easyApply(b, f, true); r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), `id="easysetup-cluster"`) {
				t.Errorf("apply in a cluster: %d\n%s", r.Code, r.Body.String())
			}
			for _, m := range []string{"DeleteHub", "CreateHub", "DelL3Switch", "DeleteLocalBridge"} {
				if n := e.fake.MethodCount(m); n != 0 {
					t.Errorf("%s called %d times", m, n)
				}
			}
			if len(configAudit(e, "easy_setup_applied")) != 0 {
				t.Error("audit event for a run that was not attempted")
			}
			if r := b.get("/hubs"); strings.Contains(r.Body.String(), `id="easysetup-link"`) {
				t.Error("the Virtual Hubs page links Easy Setup in a cluster")
			}
		})
	}
}

func TestEasySetupPageAndLinks(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		e, b := listenerBrowser(t)
		b.cookies[LangCookie] = lang
		r := b.get("/dashboard")
		wantBody(t, r, `id="easysetup-offer"`, e.trLang(lang, "easysetup.offer_title"), e.trLang(lang, "easysetup.offer"),
			`<a class="btn" href="/server/easysetup">`+e.trLang(lang, "easysetup.offer_link")+`</a>`)
		r = b.get("/hubs")
		wantBody(t, r, `id="easysetup-link"`, `<a href="/server/easysetup">`+e.trLang(lang, "hubs.easysetup_link")+`</a>`)
		if r := b.get("/hubs/new"); strings.Contains(r.Body.String(), `id="easysetup-link"`) {
			t.Error("the link is in the creation tab too")
		}
		r = b.get(easySetupPath)
		if r.Code != 200 {
			t.Fatalf("page: %d", r.Code)
		}
		wantBody(t, r, e.trLang(lang, "easysetup.title"), e.trLang(lang, "easysetup.new"), e.trLang(lang, "easysetup.remote"),
			e.trLang(lang, "easysetup.site"), e.trLang(lang, "easysetup.center"), e.trLang(lang, "easysetup.edge"),
			`name="hub" value="VPN"`, `name="remote" value="1"`, `name="site" value="1"`, `name="role" value="center"`, `name="role" value="edge"`)
		if strings.Contains(r.Body.String(), " checked") {
			t.Error("a type is chosen before the administrator chooses")
		}
	}
	// Not in the menu: no item is the current one, and the language switch
	// comes back to the page.
	_, b := listenerBrowser(t)
	body := b.get(easySetupPath).Body.String()
	side := regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(body)
	if strings.Contains(side, "easysetup") || strings.Contains(side, `aria-current`) {
		t.Errorf("Easy Setup in the menu, or an item marked current:\n%s", side)
	}
	for p, want := range map[string]string{easySetupPath: easySetupPath, easySetupPath + "/apply": easySetupPath, easySetupTasksPath: easySetupTasksPath, bridgesVLanPath: bridgesVLanPath} {
		if got := backPath(p); got != want {
			t.Errorf("backPath(%s) = %s", p, got)
		}
	}
}

func TestEasySetupFormErrors(t *testing.T) {
	e, b := listenerBrowser(t)
	for name, tc := range map[string]struct {
		kv         []string
		field, key string
	}{
		"no type":                  {[]string{"remote", ""}, "type", "easysetup.type_required"},
		"a role without its type":  {[]string{"remote", "", "role", "edge"}, "type", "easysetup.type_required"},
		"Site-to-site, no role":    {[]string{"remote", "", "site", "1"}, "role", "easysetup.role_required"},
		"both, no role":            {[]string{"site", "1"}, "role", "easysetup.role_required"},
		"no name":                  {[]string{"hub", ""}, "hub", "hubs.name_empty"},
		"a character not allowed":  {[]string{"hub", "a/b"}, "hub", "hubs.name_chars"},
		"a name that ends badly":   {[]string{"hub", "vpn."}, "hub", "hubs.name_edge"},
		"a name that is too long":  {[]string{"hub", strings.Repeat("a", 256)}, "hub", "hubs.name_long"},
		"two errors, one of them":  {[]string{"remote", "", "hub", "a/b"}, "hub", "hubs.name_chars"},
		"two errors, the other":    {[]string{"remote", "", "hub", "a/b"}, "type", "easysetup.type_required"},
		"spaces are not a name":    {[]string{"hub", " "}, "hub", "hubs.name_edge"},
		"a name of periods":        {[]string{"hub", "."}, "hub", "hubs.name_edge"},
		"a control character":      {[]string{"hub", "a\tb"}, "hub", "hubs.name_chars"},
		"not ASCII":                {[]string{"hub", "città"}, "hub", "hubs.name_chars"},
		"Site-to-site alone, none": {[]string{"remote", "", "site", "1", "role", ""}, "role", "easysetup.role_required"},
	} {
		r := easyPost(b, tc.kv...)
		if r.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d", name, r.Code)
			continue
		}
		if !strings.Contains(r.Body.String(), `id="`+tc.field+`-e">`+html.EscapeString(e.tr(tc.key))+`</span>`) {
			t.Errorf("%s: no error %s on %s\n%s", name, tc.key, tc.field, r.Body.String())
		}
		if strings.Contains(r.Body.String(), `action="/server/easysetup/apply"`) {
			t.Errorf("%s: a confirmation", name)
		}
	}
	// What was typed comes back.
	r := easyPost(b, "remote", "", "site", "1", "role", "edge", "hub", "a/b")
	wantBody(t, r, `name="hub" value="a/b"`, `id="site" name="site" value="1" checked`, `id="role-edge" name="role" value="edge" checked`)
	if strings.Contains(r.Body.String(), `name="remote" value="1" checked`) {
		t.Error("a type that was not chosen is ticked")
	}
	// Values the page cannot send.
	for name, f := range map[string]url.Values{
		"remote not 1":  {"remote": {"yes"}, "hub": {"VPN"}},
		"site not 1":    {"site": {"center"}, "hub": {"VPN"}},
		"unknown role":  {"remote": {"1"}, "role": {"hub"}, "hub": {"VPN"}},
		"hub twice":     {"remote": {"1"}, "hub": {"VPN", "B"}},
		"remote twice":  {"remote": {"1", "1"}, "hub": {"VPN"}},
		"role repeated": {"remote": {"1"}, "site": {"1"}, "role": {"center", "edge"}, "hub": {"VPN"}},
	} {
		f.Set("csrf", b.sessionCSRF())
		if r := b.post(easySetupPath, f); r.Code != http.StatusBadRequest || strings.Contains(r.Body.String(), `name="once"`) {
			t.Errorf("%s: code %d", name, r.Code)
		}
	}
	for _, m := range []string{"DeleteHub", "CreateHub"} {
		if n := e.fake.MethodCount(m); n != 0 {
			t.Errorf("%s called %d times by forms", m, n)
		}
	}
}

func TestEasySetupConfirm(t *testing.T) {
	t.Run("a new server", func(t *testing.T) {
		for _, lang := range []string{"en", "it"} {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			r := easyPost(b, "site", "1", "role", "center", "hub", "Sede")
			if r.Code != 200 {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			f := easyConfirmForm(t, r)
			if f.Get("remote") != "1" || f.Get("site") != "1" || f.Get("role") != "center" || f.Get("hub") != "Sede" {
				t.Errorf("the confirmation carries %v", f)
			}
			wantBody(t, r, e.trLang(lang, "easysetup.confirm_title"), e.trLang(lang, "easysetup.remote"),
				e.trLang(lang, "easysetup.site")+": "+e.trLang(lang, "easysetup.center"), "<bdi>Sede</bdi>", "<bdi>DEFAULT</bdi>",
				e.trLang(lang, "easysetup.confirm_creates"), e.trLang(lang, "easysetup.n_hubs", 1), e.trLang(lang, "easysetup.confirm_no_undo"))
			body := r.Body.String()
			// Nothing to lose: no download and no box to tick.
			for _, not := range []string{`name="ack"`, `/server/config/download`, e.trLang(lang, "easysetup.confirm_securenat")} {
				if strings.Contains(body, not) {
					t.Errorf("a new server is asked %s", not)
				}
			}
			if n := e.fake.MethodCount("DeleteHub") + e.fake.MethodCount("CreateHub"); n != 0 {
				t.Errorf("the form wrote to the server (%d calls)", n)
			}
		}
	})

	t.Run("a server that is not new", func(t *testing.T) {
		e, b, _ := propsEnv(t)
		populate(e)
		r := easyPost(b, "remote", "", "site", "1", "role", "edge")
		f := easyConfirmForm(t, r)
		if f.Get("remote") != "" || f.Get("role") != "edge" {
			t.Errorf("the confirmation carries %v", f)
		}
		wantBody(t, r, e.tr("easysetup.site")+": "+e.tr("easysetup.edge"), "<bdi>HQ</bdi>, <bdi>Branch</bdi>", "<bdi>core</bdi>",
			"<bdi>HQ</bdi> / <bdi>eth0</bdi>, <bdi>GONE</bdi> / <bdi>tap_x</bdi>",
			e.tr("easysetup.n_hubs", 2), e.tr("easysetup.n_l3", 1), e.tr("easysetup.n_bridges", 2),
			e.tr("easysetup.confirm_hub_content"), e.tr("easysetup.confirm_hub_admins"), e.tr("easysetup.confirm_left"),
			e.tr("easysetup.confirm_backup"), `href="/server/config/download"`, `id="ack" name="ack" value="1" required`, e.tr("easysetup.ack"))
		if strings.Contains(r.Body.String(), e.tr("easysetup.remote")+"<") {
			t.Error("a type that was not chosen")
		}
	})

	t.Run("many objects", func(t *testing.T) {
		e, b := listenerBrowser(t)
		var names []string
		for i := range 23 {
			names = append(names, fmt.Sprintf("hub%02d", i))
			e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: fmt.Sprintf("sw%02d", i)})
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "hub00", Device: fmt.Sprintf("eth%02d", i)})
		}
		e.fake.SetHubs(names...)
		r := easyPost(b)
		wantBody(t, r, "<bdi>hub19</bdi>", "<bdi>sw19</bdi>", "<bdi>eth19</bdi>", e.tr("easysetup.more", 3), e.tr("easysetup.n_hubs", 23))
		for _, not := range []string{"hub20", "sw20", "eth20"} {
			if strings.Contains(r.Body.String(), not) {
				t.Errorf("%s is listed beyond the first %d", not, easyNamesShown)
			}
		}
		if n := strings.Count(r.Body.String(), e.tr("easysetup.more", 3)); n != 3 {
			t.Errorf("%d lists say how many more", n)
		}
	})

	t.Run("SecureNAT when the server cannot use Local Bridges", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetBridgeSupported(false)
		wantBody(t, easyPost(b), e.tr("easysetup.confirm_securenat"))
		// Without the answer of the server nothing is promised.
		e.fake.RefuseOnce("GetBridgeSupport", 52)
		if r := easyPost(b); r.Code != 200 || strings.Contains(r.Body.String(), e.tr("easysetup.confirm_securenat")) {
			t.Errorf("without GetBridgeSupport: %d", r.Code)
		}
	})

	t.Run("an empty server", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs()
		r := easyPost(b)
		wantBody(t, r, e.tr("easysetup.confirm_deletes_nothing"), `class="btn primary" type="submit" id="easysetup-apply"`)
		if strings.Contains(r.Body.String(), `id="easysetup-deletes"`) {
			t.Error("a list of nothing")
		}
	})
}

func TestEasySetupApplyNewServer(t *testing.T) {
	e, b := listenerBrowser(t)
	f := easyConfirmForm(t, easyPost(b, "site", "1", "role", "edge", "hub", "Sede"))
	flushes := e.fake.MethodCount("Flush")
	// No download and no acknowledgement: the server has nothing to lose.
	r := easyApply(b, f, false)
	to := easySetupTasksPath + "?hub=Sede&remote=1&site=edge"
	wantRedirect(t, r, withNotice(to, "easysetup.done"))
	if got := fakeHubNames(e); !slices.Equal(got, []string{"Sede"}) {
		t.Fatalf("the server has %v", got)
	}
	var sent rpcapi.CreateHub
	if err := json.Unmarshal(e.fake.LastParams("CreateHub"), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.HubName != "Sede" || !sent.Online || sent.HubType != rpcapi.HubTypeStandalone || sent.NoEnum || sent.AdminPasswordPlainText != "" {
		t.Errorf("CreateHub sent %+v", sent)
	}
	for m, want := range map[string]int{"DeleteHub": 1, "CreateHub": 1, "DelL3Switch": 0, "DeleteLocalBridge": 0, "EnableSecureNAT": 0, "GetConfig": 0} {
		if n := e.fake.MethodCount(m); n != want {
			t.Errorf("%s called %d times, want %d", m, n, want)
		}
	}
	// One Flush for the whole run.
	if n := e.fake.MethodCount("Flush") - flushes; n != 1 {
		t.Errorf("Flush called %d times", n)
	}
	line := easyAudit(t, e)
	for _, want := range []string{`"hub":"Sede"`, `"detail":"type=remote+edge l3=0/0 hubs=1/1 bridges=0/0 created=true"`, `"result":"done"`,
		`"method":"CreateHub"`, `"role":"server_admin"`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line lacks %s: %s", want, line)
		}
	}
	// The tasks, with the notice; the server is not new any more.
	r = b.get(r.Header().Get("Location"))
	if r.Code != 200 {
		t.Fatalf("tasks: %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("easysetup.done"), e.tr("easysetup.tasks_title"), "<bdi>Sede</bdi>")
	if offered(b) {
		t.Error("Easy Setup still offered after it was applied")
	}
	// The confirmation does not go twice.
	r = easyApply(b, f, false)
	if r.Code != http.StatusConflict {
		t.Fatalf("second confirmation: %d", r.Code)
	}
	wantBody(t, r, e.tr("easysetup.pending_none"))
	if n := e.fake.MethodCount("CreateHub"); n != 1 || len(configAudit(e, "easy_setup_applied")) != 1 {
		t.Errorf("the second confirmation did something (CreateHub %d)", n)
	}
}

func TestEasySetupApplyNeedsBackup(t *testing.T) {
	e, server, _ := propsEnv(t)
	populate(e)
	untouched := func(t *testing.T) {
		t.Helper()
		for _, m := range []string{"DeleteHub", "CreateHub", "DelL3Switch", "DeleteLocalBridge"} {
			if n := e.fake.MethodCount(m); n != 0 {
				t.Fatalf("%s called %d times", m, n)
			}
		}
		if len(configAudit(e, "easy_setup_applied")) != 0 {
			t.Fatal("audit event for a run that was not attempted")
		}
	}
	refused := func(t *testing.T, r *httptest.ResponseRecorder, key string) url.Values {
		t.Helper()
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `id="easysetup-e"`, e.tr(key), `href="/server/config/download"`)
		untouched(t)
		// The confirmation again, with the same choice and a new token.
		return easyConfirmForm(t, r)
	}
	f := easyConfirmForm(t, easyPost(server))
	// Not ticked.
	downloadConfig(t, server)
	f2 := refused(t, easyApply(server, f, false), "easysetup.need_ack")
	if f2.Get("once") == f.Get("once") || f2.Get("hub") != "VPN" || f2.Get("remote") != "1" {
		t.Errorf("the confirmation after a refusal carries %v", f2)
	}
	// The token of the refused confirmation is spent.
	if r := easyApply(server, f, true); r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), e.tr("easysetup.pending_none")) {
		t.Fatalf("a spent token: %d", r.Code)
	}
	untouched(t)

	// No download: that of another session does not count.
	e2, server2, _ := propsEnv(t)
	populate(e2)
	e = e2
	f = easyConfirmForm(t, easyPost(server2))
	other := e.browser()
	other.mustLogin(adminPassword)
	downloadConfig(t, other)
	f = refused(t, easyApply(server2, f, true), "easysetup.need_backup")

	// The configuration changed after the download.
	downloadConfig(t, server2)
	e.fake.BumpConfigRevision()
	f = refused(t, easyApply(server2, f, true), "easysetup.backup_stale")

	// With the download of the configuration the server has now, it goes.
	downloadConfig(t, server2)
	wantRedirect(t, easyApply(server2, f, true), withNotice(easySetupTasksPath+"?hub=VPN&remote=1", "easysetup.done"))
}

func TestEasySetupApplyPopulated(t *testing.T) {
	e, server, hub := propsEnv(t)
	populate(e)
	e.fake.AddUser("HQ", rpcapi.SetUser{HubName: "HQ", Name: "alice"})
	r := easyRun(t, server, "site", "1", "role", "center")
	wantRedirect(t, r, withNotice(easySetupTasksPath+"?hub=VPN&remote=1&site=center", "easysetup.done"))
	if got := fakeHubNames(e); !slices.Equal(got, []string{"VPN"}) {
		t.Errorf("Virtual Hubs: %v", got)
	}
	if n := len(e.fake.L3Switches()); n != 0 {
		t.Errorf("%d Virtual Layer 3 Switches left", n)
	}
	// The Local Bridges do not go with their Virtual Hub: each is deleted.
	if got := e.fake.Bridges(); len(got) != 0 {
		t.Errorf("Local Bridges left: %+v", got)
	}
	for m, want := range map[string]int{"DelL3Switch": 1, "DeleteHub": 2, "DeleteLocalBridge": 2, "CreateHub": 1, "EnableSecureNAT": 0} {
		if n := e.fake.MethodCount(m); n != want {
			t.Errorf("%s called %d times, want %d", m, n, want)
		}
	}
	line := easyAudit(t, e)
	for _, want := range []string{`"hub":"VPN"`, `"detail":"type=remote+center l3=1/1 hubs=2/2 bridges=2/2 created=true"`, `"result":"done"`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line lacks %s: %s", want, line)
		}
	}
	// The names of what was deleted are in the operational log, not in the
	// audit event.
	if strings.Contains(line, "Branch") || strings.Contains(line, "core") {
		t.Errorf("names of deleted objects in the audit event: %s", line)
	}
	// The Virtual Hub Administrators are signed out, the server administrator
	// is not.
	if sessionLive(e, hub) || !sessionLive(e, server) {
		t.Errorf("sessions: hub %v server %v", sessionLive(e, hub), sessionLive(e, server))
	}
	// The server is not new any more: another run wants its acknowledgement.
	// (That the downloaded copy is of another configuration by now is of the
	// real server, whose ConfigRevision every change increments: the
	// integration test checks it.)
	f := easyConfirmForm(t, easyPost(server, "hub", "Other"))
	if r := easyApply(server, f, false); r.Code != http.StatusConflict {
		t.Fatalf("second run without the acknowledgement: %d", r.Code)
	}
}

// The Virtual Hub may have the name of one that is deleted: it is created
// again, empty.
func TestEasySetupApplySameName(t *testing.T) {
	e, server, _ := propsEnv(t)
	e.fake.AddUser("HQ", rpcapi.SetUser{HubName: "HQ", Name: "alice"})
	wantRedirect(t, easyRun(t, server, "hub", "hq"), withNotice(easySetupTasksPath+"?hub=hq&remote=1", "easysetup.done"))
	if got := fakeHubNames(e); !slices.Equal(got, []string{"hq"}) {
		t.Fatalf("Virtual Hubs: %v", got)
	}
	if _, ok := e.fake.User("hq", "alice"); ok {
		t.Error("the user of the deleted Virtual Hub is in the new one")
	}
}

func TestEasySetupApplySecureNAT(t *testing.T) {
	t.Run("turned on", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetBridgeSupported(false)
		r := easyApply(b, easyConfirmForm(t, easyPost(b)), false)
		wantRedirect(t, r, withNotice(easySetupTasksPath+"?hub=VPN&remote=1", "easysetup.done"))
		if !e.fake.SecureNATOn("VPN") || e.fake.MethodCount("EnableSecureNAT") != 1 {
			t.Errorf("SecureNAT on: %v, EnableSecureNAT called %d times", e.fake.SecureNATOn("VPN"), e.fake.MethodCount("EnableSecureNAT"))
		}
		if line := easyAudit(t, e); !strings.Contains(line, `created=true securenat=on"`) || !strings.Contains(line, `"result":"done"`) {
			t.Errorf("audit: %s", line)
		}
		r = b.get(r.Header().Get("Location"))
		task := regexp.MustCompile(`(?s)<section class="card" id="task-securenat">.*?</section>`).FindString(r.Body.String())
		if !strings.Contains(task, `<span class="pill ok">`+e.tr("easysetup.state_on")) || !strings.Contains(task, `href="/hub/securenat?hub=VPN"`) {
			t.Errorf("the SecureNAT task: %s", task)
		}
		if strings.Contains(r.Body.String(), `id="task-bridge"`) {
			t.Error("the Local Bridge task on a server that cannot use Local Bridges")
		}
	})

	t.Run("could not be turned on", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetBridgeSupported(false)
		f := easyConfirmForm(t, easyPost(b))
		e.fake.RefuseOnce("EnableSecureNAT", 52)
		r := easyApply(b, f, false)
		// The Virtual Hub is there: the run is done, and the tasks say what is
		// left.
		wantRedirect(t, r, withNotice(easySetupTasksPath+"?hub=VPN&remote=1", "easysetup.done_no_securenat"))
		if line := easyAudit(t, e); !strings.Contains(line, `created=true securenat=failed"`) || !strings.Contains(line, `"result":"done"`) {
			t.Errorf("audit: %s", line)
		}
		r = b.get(r.Header().Get("Location"))
		wantBody(t, r, e.tr("easysetup.done_no_securenat"), `<div class="alert warn" role="status">`)
		task := regexp.MustCompile(`(?s)<section class="card" id="task-securenat">.*?</section>`).FindString(r.Body.String())
		if !strings.Contains(task, `<span class="pill off">`+e.tr("easysetup.state_off")) {
			t.Errorf("the SecureNAT task: %s", task)
		}
	})

	t.Run("not when the support is not known", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetBridgeSupported(false)
		f := easyConfirmForm(t, easyPost(b))
		e.fake.RefuseOnce("GetBridgeSupport", 52)
		wantRedirect(t, easyApply(b, f, false), withNotice(easySetupTasksPath+"?hub=VPN&remote=1", "easysetup.done"))
		if n := e.fake.MethodCount("EnableSecureNAT"); n != 0 {
			t.Errorf("EnableSecureNAT called %d times", n)
		}
	})
}

// A call the server refuses, or whose outcome is not known, stops the run:
// nothing after it is sent and nothing is repeated.
func TestEasySetupApplyStops(t *testing.T) {
	start := func(t *testing.T) (*env, *browser, url.Values) {
		t.Helper()
		e, server, _ := propsEnv(t)
		populate(e)
		f := easyConfirmForm(t, easyPost(server))
		downloadConfig(t, server)
		return e, server, f
	}
	counts := func(t *testing.T, e *env, want map[string]int) {
		t.Helper()
		for m, n := range want {
			if got := e.fake.MethodCount(m); got != n {
				t.Errorf("%s called %d times, want %d", m, got, n)
			}
		}
	}

	t.Run("a Virtual Hub is not deleted", func(t *testing.T) {
		e, b, f := start(t)
		e.fake.RefuseAfter("DeleteHub", 1, 52)
		r := easyApply(b, f, true)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		counts(t, e, map[string]int{"DelL3Switch": 1, "DeleteHub": 2, "DeleteLocalBridge": 0, "CreateHub": 0, "EnableSecureNAT": 0})
		if got := fakeHubNames(e); !slices.Equal(got, []string{"Branch"}) {
			t.Errorf("Virtual Hubs: %v", got)
		}
		wantBody(t, r, `id="easysetup-result"`, e.tr("easysetup.outcome_stopped_code", "DeleteHub", 52), e.tr("easysetup.outcome_no_repeat"),
			e.tr("easysetup.deleted_of", 1, 2), e.tr("easysetup.deleted_of", 1, 1), e.tr("easysetup.deleted_of", 0, 2), e.tr("easysetup.created_no"),
			"<bdi>Branch</bdi>", "<bdi>HQ</bdi> / <bdi>eth0</bdi>", `href="/server/easysetup"`)
		if strings.Contains(r.Body.String(), `id="easysetup-tasks"`) {
			t.Error("a link to the tasks of a Virtual Hub that was not created")
		}
		line := easyAudit(t, e)
		for _, want := range []string{`"detail":"type=remote l3=1/1 hubs=1/2 bridges=0/2 created=false"`, `"result":"stopped"`, `"method":"DeleteHub"`} {
			if !strings.Contains(line, want) {
				t.Errorf("audit line lacks %s: %s", want, line)
			}
		}
		// What was done is saved.
		if n := e.fake.MethodCount("Flush"); n == 0 {
			t.Error("no Flush after a run that deleted something")
		}
	})

	t.Run("a Virtual Layer 3 Switch is not deleted", func(t *testing.T) {
		e, b, f := start(t)
		e.fake.RefuseOnce("DelL3Switch", 52)
		flushes := e.fake.MethodCount("Flush")
		r := easyApply(b, f, true)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d", r.Code)
		}
		counts(t, e, map[string]int{"DelL3Switch": 1, "DeleteHub": 0, "DeleteLocalBridge": 0, "CreateHub": 0})
		if got := fakeHubNames(e); len(got) != 2 {
			t.Errorf("Virtual Hubs: %v", got)
		}
		// Nothing was written: nothing to save.
		if n := e.fake.MethodCount("Flush") - flushes; n != 0 {
			t.Errorf("Flush called %d times", n)
		}
		if line := easyAudit(t, e); !strings.Contains(line, `l3=0/1 hubs=0/2 bridges=0/2 created=false"`) || !strings.Contains(line, `"result":"stopped"`) {
			t.Errorf("audit: %s", line)
		}
	})

	t.Run("a Local Bridge is not deleted", func(t *testing.T) {
		e, b, f := start(t)
		e.fake.RefuseAfter("DeleteLocalBridge", 1, 52)
		r := easyApply(b, f, true)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d", r.Code)
		}
		// The VPN Server Manager would go on: here the Virtual Hub is not created.
		counts(t, e, map[string]int{"DeleteHub": 2, "DeleteLocalBridge": 2, "CreateHub": 0})
		wantBody(t, r, e.tr("easysetup.outcome_stopped_code", "DeleteLocalBridge", 52))
		if line := easyAudit(t, e); !strings.Contains(line, `hubs=2/2 bridges=1/2 created=false"`) {
			t.Errorf("audit: %s", line)
		}
	})

	t.Run("the Virtual Hub is not created", func(t *testing.T) {
		e, b, f := start(t)
		e.fake.RefuseOnce("CreateHub", 52)
		r := easyApply(b, f, true)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d", r.Code)
		}
		counts(t, e, map[string]int{"CreateHub": 1})
		if got := fakeHubNames(e); len(got) != 0 {
			t.Errorf("Virtual Hubs: %v", got)
		}
		wantBody(t, r, e.tr("easysetup.outcome_stopped_code", "CreateHub", 52), e.tr("easysetup.created_no"))
		if line := easyAudit(t, e); !strings.Contains(line, `hubs=2/2 bridges=2/2 created=false"`) || !strings.Contains(line, `"method":"CreateHub"`) {
			t.Errorf("audit: %s", line)
		}
	})

	t.Run("outcome not known", func(t *testing.T) {
		e, b, f := start(t)
		e.fake.DropAfter("DeleteHub")
		r := easyApply(b, f, true)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		// Not repeated, and nothing after it.
		counts(t, e, map[string]int{"DeleteHub": 1, "DeleteLocalBridge": 0, "CreateHub": 0})
		wantBody(t, r, e.tr("easysetup.outcome_uncertain", "DeleteHub"), e.tr("easysetup.outcome_no_repeat"), "<bdi>Branch</bdi>")
		if line := easyAudit(t, e); !strings.Contains(line, `"result":"uncertain"`) || !strings.Contains(line, `hubs=0/2`) {
			t.Errorf("audit: %s", line)
		}
	})

	t.Run("an object that is gone already counts as deleted", func(t *testing.T) {
		e, b, f := start(t)
		// The server says the first Virtual Hub is not there, and still has it:
		// every call went through, and the server is not as expected.
		e.fake.RefuseOnce("DeleteHub", 8)
		r := easyApply(b, f, true)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		counts(t, e, map[string]int{"DeleteHub": 2, "DeleteLocalBridge": 2, "CreateHub": 1})
		wantBody(t, r, e.tr("easysetup.outcome_unverified"), e.tr("easysetup.created_yes"), `id="easysetup-tasks"`)
		if line := easyAudit(t, e); !strings.Contains(line, `"result":"unverified"`) || !strings.Contains(line, `hubs=2/2 bridges=2/2 created=true"`) {
			t.Errorf("audit: %s", line)
		}
	})

	t.Run("the server is not read again", func(t *testing.T) {
		e, b, f := start(t)
		e.fake.RefuseAfter("EnumL3Switch", 1, 52)
		r := easyApply(b, f, true)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("easysetup.outcome_unverified"), e.tr("easysetup.result_now_unknown"))
		if line := easyAudit(t, e); !strings.Contains(line, `"result":"unverified"`) {
			t.Errorf("audit: %s", line)
		}
	})

	t.Run("a read fails before anything is written", func(t *testing.T) {
		e, b, f := start(t)
		e.fake.RefuseOnce("EnumL3Switch", 52)
		r := easyApply(b, f, true)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d", r.Code)
		}
		counts(t, e, map[string]int{"DelL3Switch": 0, "DeleteHub": 0, "CreateHub": 0})
		if len(configAudit(e, "easy_setup_applied")) != 0 {
			t.Error("audit event for a run that was not attempted")
		}
	})

	t.Run("the state changed after the confirmation page", func(t *testing.T) {
		// What is deleted is what the server has when the run starts.
		e, b, f := start(t)
		seedLab(t, e)
		downloadConfig(t, b)
		wantRedirect(t, easyApply(b, f, true), withNotice(easySetupTasksPath+"?hub=VPN&remote=1", "easysetup.done"))
		if line := easyAudit(t, e); !strings.Contains(line, `hubs=3/3`) {
			t.Errorf("audit: %s", line)
		}
	})
}

func TestEasySetupApplyBadForms(t *testing.T) {
	e, b := listenerBrowser(t)
	f := easyConfirmForm(t, easyPost(b))
	for name, mod := range map[string]func(url.Values){
		"no token":        func(f url.Values) { f.Del("once") },
		"token twice":     func(f url.Values) { f.Add("once", "x") },
		"ack not 1":       func(f url.Values) { f.Set("ack", "yes") },
		"no type":         func(f url.Values) { f.Del("remote") },
		"a bad name":      func(f url.Values) { f.Set("hub", "a/b") },
		"an unknown role": func(f url.Values) { f.Set("role", "x") },
	} {
		g := cloneValues(f)
		mod(g)
		if r := b.post(easySetupPath+"/apply", g); r.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d", name, r.Code)
		}
	}
	// A token of another session.
	other := e.browser()
	other.mustLogin(adminPassword)
	g := cloneValues(f)
	g.Set("csrf", other.sessionCSRF())
	if r := other.post(easySetupPath+"/apply", g); r.Code != http.StatusConflict {
		t.Errorf("the token of another session: %d", r.Code)
	}
	if n := e.fake.MethodCount("DeleteHub") + e.fake.MethodCount("CreateHub"); n != 0 {
		t.Errorf("%d writes from bad forms", n)
	}
	// None of them spent the token of the form.
	wantRedirect(t, easyApply(b, f, false), withNotice(easySetupTasksPath+"?hub=VPN&remote=1", "easysetup.done"))
}

func TestEasyChoice(t *testing.T) {
	for want, c := range map[string]easyChoice{
		"remote": {Remote: true}, "center": {Site: "center"}, "edge": {Site: "edge"},
		"remote+center": {Remote: true, Site: "center"}, "remote+edge": {Remote: true, Site: "edge"},
	} {
		if got := c.word(); got != want {
			t.Errorf("word() = %q, want %q", got, want)
		}
		c.Hub = "A B&C"
		back, ok := parseEasyTasksQuery(mustQuery(t, c.TasksURL()))
		if !ok || back != c {
			t.Errorf("%s: the tasks URL %s reads back %+v, %v", want, c.TasksURL(), back, ok)
		}
	}
	if (easyChoice{Site: "edge"}).Accepts() || !(easyChoice{Site: "center"}).Accepts() || !(easyChoice{Remote: true, Site: "edge"}).Accepts() {
		t.Error("Accepts()")
	}
}

func mustQuery(t *testing.T, target string) url.Values {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// The page of a run that stopped lists what the server still has, cut as the
// confirmation cuts it.
func TestEasySetupResultManyObjects(t *testing.T) {
	e, b := listenerBrowser(t)
	var names []string
	for i := range 23 {
		names = append(names, fmt.Sprintf("hub%02d", i))
	}
	e.fake.SetHubs(names...)
	f := easyConfirmForm(t, easyPost(b))
	downloadConfig(t, b)
	e.fake.RefuseOnce("DeleteHub", 52)
	r := easyApply(b, f, true)
	if r.Code != http.StatusBadGateway {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	now := regexp.MustCompile(`(?s)<dl class="kv" id="easysetup-now">.*?</dl>`).FindString(r.Body.String())
	for _, want := range []string{e.tr("easysetup.n_hubs", 23), "<bdi>hub19</bdi>", e.tr("easysetup.more", 3), e.tr("easysetup.n_l3", 0), e.tr("easysetup.none")} {
		if !strings.Contains(now, want) {
			t.Errorf("what the server has now lacks %q:\n%s", want, now)
		}
	}
	if strings.Contains(now, "hub20") {
		t.Errorf("more than %d names listed:\n%s", easyNamesShown, now)
	}
	wantBody(t, r, e.tr("easysetup.deleted_of", 0, 23), softetherErrorText("en", 52))
}
