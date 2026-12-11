// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// seedLab adds the offline Hub LAB to the fake server (DEFAULT is there).
func seedLab(t *testing.T, e *env) {
	t.Helper()
	in := rpcapi.CreateHub{HubName: "LAB", Online: false}
	if _, err := e.srv.d.API.CreateHub(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
}

// tabTag is the <a> of the tab that leads to path, or "".
func tabTag(body, path string) string {
	nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
	return regexp.MustCompile(`<a [^>]*href="` + regexp.QuoteMeta(path) + `"[^>]*>`).FindString(nav)
}

func TestHubsNav(t *testing.T) {
	_, b := listenerBrowser(t)
	for path, want := range map[string]string{"/hubs": `aria-current="page"`, "/hubs/new": `aria-current="true"`} {
		r := b.get(path)
		if r.Code != 200 {
			t.Fatalf("%s: %d", path, r.Code)
		}
		side := regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(r.Body.String())
		group := regexp.MustCompile(`(?s)<div class="nav-group"><h2>Virtual network</h2>.*?</div>`).FindString(side)
		item := regexp.MustCompile(`<a href="/hubs"[^>]*>`).FindString(group)
		if item == "" || !strings.Contains(item, want) {
			t.Errorf("%s: menu item %q, want %s in the Virtual network group", path, item, want)
		}
	}
	if n := backPath("/hubs/new"); n != "/hubs/new" {
		t.Errorf("backPath(/hubs/new) = %q", n)
	}
	if n := backPath("/hubs/online"); n != "/hubs" {
		t.Errorf("backPath(/hubs/online) = %q", n)
	}
}

func TestHubsList(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedLab(t, e)
			r := b.get("/hubs")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, "DEFAULT", "LAB", `<table class="data">`, `class="table-wrap"`,
				e.cat.T(lang, "hubs.online"), e.cat.T(lang, "hubs.offline"), e.cat.T(lang, "hubs.type_standalone"),
				e.cat.T(lang, "hubs.title"))
			body := r.Body.String()
			col := map[string]string{"en": "Created", "it": "Creato"}[lang]
			if !strings.Contains(body, `<th scope="col">`+col+`</th>`) {
				t.Errorf("no %q column header", col)
			}
			if tag := tabTag(body, "/hubs"); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("list tab: %q", tag)
			}
			if tag := tabTag(body, "/hubs/new"); tag == "" || strings.Contains(tag, "aria-current") {
				t.Errorf("create tab: %q", tag)
			}
			if strings.Contains(body, e.cat.T(lang, "hubs.member")) {
				t.Error("member notice on a stand-alone server")
			}
		})
	}
}

// The times are short enough to stay on one line and clear of the sticky
// Actions column: minute precision, no wrapping.
func TestHubsListTimes(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.SetHubTimes("DEFAULT", time.Date(2026, 3, 4, 9, 8, 7, 654e6, time.UTC), time.Date(2026, 12, 5, 18, 30, 59, 999e6, time.UTC))
	body := b.get("/hubs").Body.String()
	for _, want := range []string{`<td class="nowrap">2026-12-05 18:30</td>`, `<td class="nowrap">2026-03-04 09:08</td>`} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s\n%s", want, body)
		}
	}
	// LAB has no times: empty cells, still not wrapped.
	if strings.Contains(body, "0001-01-01") || !strings.Contains(body, `<td class="nowrap"></td>`) {
		t.Errorf("a Hub without times\n%s", body)
	}
	if strings.Contains(body, "T18:30") || strings.Contains(body, ":59.999") {
		t.Error("the seconds are shown")
	}
}

func TestHubsNewTab(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/hubs/new")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	body := r.Body.String()
	if tag := tabTag(body, "/hubs/new"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("create tab: %q", tag)
	}
	if tag := tabTag(body, "/hubs"); tag == "" || strings.Contains(tag, "aria-current") {
		t.Errorf("list tab: %q", tag)
	}
	if tag := inputTag(t, body, "name"); !strings.Contains(tag, "required") {
		t.Errorf("name: %s", tag)
	}
	if tag := inputTag(t, body, "password"); !strings.Contains(tag, `type="password"`) || !strings.Contains(tag, `autocomplete="new-password"`) || !strings.Contains(tag, `value=""`) {
		t.Errorf("password: %s", tag)
	}
	if tag := inputTag(t, body, "online"); !strings.Contains(tag, "checked") {
		t.Errorf("online: %s", tag)
	}
	if tag := inputTag(t, body, "noenum"); strings.Contains(tag, "checked") {
		t.Errorf("noenum: %s", tag)
	}
	if strings.Contains(body, `name="type"`) {
		t.Error("type field on a stand-alone server")
	}
	e.fake.SetServerType(rpcapi.ServerTypeFarmController)
	r = b.get("/hubs/new")
	wantBody(t, r, `name="type"`, e.tr("hubs.type_static"), e.tr("hubs.type_dynamic"))
	// Dynamic is SoftEther's default for a Hub created on a controller.
	if !regexp.MustCompile(`<option value="2" selected>`).MatchString(r.Body.String()) || strings.Contains(r.Body.String(), `<option value="1" selected>`) {
		t.Errorf("type select does not preselect Dynamic\n%s", r.Body.String())
	}
}

func TestHubsMember(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	r := b.get("/hubs")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("hubs.member"), "DEFAULT")
	body := r.Body.String()
	if tabTag(body, "/hubs/new") != "" || strings.Contains(body, `href="/hubs/new"`) {
		t.Error("create tab or link on a cluster member")
	}
	if strings.Contains(strings.SplitN(body, `<main class="content"`, 2)[1], "<button") {
		t.Error("buttons on a cluster member")
	}
	// The create tab leads to the list, which says why there is none.
	wantRedirect(t, b.get("/hubs/new"), "/hubs")
}

func TestHubsEmpty(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs()
	r := b.get("/hubs")
	wantBody(t, r, e.tr("hubs.empty"))
	if !strings.Contains(r.Body.String(), `<a href="/hubs/new">`+e.tr("hubs.empty_link")+`</a>`) {
		t.Errorf("no link to the create tab\n%s", r.Body.String())
	}
}

func TestHubsMalformed(t *testing.T) {
	for _, method := range []string{"EnumHub", "GetFarmSetting"} {
		t.Run(method, func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.fake.MalformedAfter(method)
			r := b.get("/hubs")
			if r.Code != 502 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, e.tr("error.upstream"))
			wantErrorPage(t, r, "/hubs")
			if want := `"msg":"rpc reply malformed","method":"` + method + `"`; !strings.Contains(e.audit.String(), want) {
				t.Errorf("log lacks %s\n%s", want, e.audit.String())
			}
		})
	}
}

func TestHubsRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("GetFarmSetting", 52)
	r := b.get("/hubs")
	if r.Code != 502 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, "")
}

func TestHubsNoInlineStyle(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	for _, path := range []string{"/hubs", "/hubs/new"} {
		body := b.get(path).Body.String()
		for _, bad := range []string{` style=`, `<style`, ` onclick=`} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q", path, bad)
			}
		}
	}
}

func TestHubsListClusterTypes(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetServerType(rpcapi.ServerTypeFarmController)
	cred := rpc.Credential{Password: adminPassword}
	for name, typ := range map[string]rpcapi.HubType{"S1": rpcapi.HubTypeFarmStatic, "D1": rpcapi.HubTypeFarmDynamic} {
		if _, err := e.srv.d.API.CreateHub(context.Background(), cred, rpcapi.CreateHub{HubName: name, Online: true, HubType: typ}); err != nil {
			t.Fatal(err)
		}
	}
	wantBody(t, b.get("/hubs"), "S1", "D1", e.tr("hubs.type_static"), e.tr("hubs.type_dynamic"))
}

// hubForm is the create form as a browser posts it.
func hubForm(b *browser, kv ...string) url.Values {
	f := url.Values{"csrf": {b.sessionCSRF()}}
	for i := 0; i < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return f
}

func TestHubCreate(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.post("/hubs/new", hubForm(b, "name", "Sede", "password", "HubSegreta9!", "noenum", "1"))
	wantRedirect(t, r, "/hubs?notice=hubs.created")
	var got *rpctest.FakeHub
	for _, h := range e.fake.Hubs() {
		if h.Name == "Sede" {
			got = &h
		}
	}
	if got == nil || got.Online || !got.NoEnum || got.Type != rpcapi.HubTypeStandalone || got.Password != "HubSegreta9!" {
		t.Fatalf("Hub on the server: %+v", got)
	}
	for _, want := range []string{`"action":"hub_created"`, `"hub":"Sede"`, `"method":"CreateHub"`, `"result":"ok"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s\n%s", want, e.audit.String())
		}
	}
	if leaksInLog(e.audit.String(), "HubSegreta9!") {
		t.Error("the Hub password is in the audit or log")
	}
	wantBody(t, b.get("/hubs?notice=hubs.created"), e.tr("hubs.created"))
	// Online and visible are the form's defaults.
	wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Altro", "online", "1")), "/hubs?notice=hubs.created")
	for _, h := range e.fake.Hubs() {
		if h.Name == "Altro" && (!h.Online || h.NoEnum || h.Password != "") {
			t.Errorf("Altro: %+v", h)
		}
	}
}

func TestHubCreateExistsCaseInsensitive(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("Test")
	r := b.post("/hubs/new", hubForm(b, "name", "test", "online", "1"))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "name", e.tr("hubs.exists"))
	if e.fake.MethodCount("CreateHub") != 0 || len(e.fake.Hubs()) != 1 {
		t.Fatal("CreateHub was called")
	}
}

func TestHubCreateName(t *testing.T) {
	for _, tc := range []struct{ name, in, key string }{
		{"empty", "", "hubs.name_empty"},
		{"slash", "a/b", "hubs.name_chars"},
		{"leading space", " A", "hubs.name_edge"},
		{"trailing dot", "A.", "hubs.name_edge"},
		{"256 bytes", strings.Repeat("H", 256), "hubs.name_long"},
		{"64 two-byte characters, 128 bytes", strings.Repeat("à", 64), "hubs.name_chars"},
		{"128 two-byte characters, 256 bytes", strings.Repeat("à", 128), "hubs.name_long"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			r := b.post("/hubs/new", hubForm(b, "name", tc.in, "online", "1"))
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, "name", e.tr(tc.key))
			if e.fake.MethodCount("CreateHub") != 0 {
				t.Fatal("CreateHub was called")
			}
		})
	}
	t.Run("255 bytes", func(t *testing.T) {
		e, b := listenerBrowser(t)
		name := strings.Repeat("H", 255)
		wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", name, "online", "1")), "/hubs?notice=hubs.created")
		if h := e.fake.Hubs(); len(h) != 2 || h[1].Name != name {
			t.Fatalf("Hubs: %d", len(h))
		}
	})
}

func TestHubCreatePassword(t *testing.T) {
	for _, tc := range []struct{ name, pw, key string }{
		{"256 bytes", strings.Repeat("p", 256), "hubs.password_long"},
		{"control character", "ab\ncd", "hubs.password_bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			r := b.post("/hubs/new", hubForm(b, "name", "Sede", "password", tc.pw))
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, "password", e.tr(tc.key))
			wantNoSecret(t, r.Body.String(), tc.pw)
			if e.fake.MethodCount("CreateHub") != 0 {
				t.Fatal("CreateHub was called")
			}
		})
	}
	_, b := listenerBrowser(t)
	wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Sede", "password", strings.Repeat("p", 255))), "/hubs?notice=hubs.created")
}

func TestHubCreateNoEcho(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.post("/hubs/new", hubForm(b, "name", "a/b", "password", "HubSegreta9!", "noenum", "1"))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantNoSecret(t, r.Body.String(), "HubSegreta9!")
	if tag := inputTag(t, r.Body.String(), "noenum"); !strings.Contains(tag, "checked") {
		t.Errorf("noenum not shown again: %s", tag)
	}
	if tag := inputTag(t, r.Body.String(), "online"); strings.Contains(tag, "checked") {
		t.Errorf("online shown on, it was off: %s", tag)
	}
	if tag := inputTag(t, r.Body.String(), "name"); !strings.Contains(tag, `value="a/b"`) {
		t.Errorf("name: %s", tag)
	}
	if tag := tabTag(r.Body.String(), "/hubs/new"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("create tab: %q", tag)
	}
	if leaksInLog(e.audit.String(), "HubSegreta9!") {
		t.Error("the Hub password is in the log")
	}
}

func TestHubCreateType(t *testing.T) {
	find := func(e *env, name string) (rpctest.FakeHub, bool) {
		for _, h := range e.fake.Hubs() {
			if h.Name == name {
				return h, true
			}
		}
		return rpctest.FakeHub{}, false
	}
	t.Run("controller, dynamic", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Dyn", "type", "2")), "/hubs?notice=hubs.created")
		if h, ok := find(e, "Dyn"); !ok || h.Type != rpcapi.HubTypeFarmDynamic {
			t.Fatalf("%+v", h)
		}
		wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Stat", "type", "1")), "/hubs?notice=hubs.created")
		if h, ok := find(e, "Stat"); !ok || h.Type != rpcapi.HubTypeFarmStatic {
			t.Fatalf("%+v", h)
		}
	})
	t.Run("controller, bad type", func(t *testing.T) {
		for _, typ := range []string{"", "0", "3", "x"} {
			e, b := listenerBrowser(t)
			e.fake.SetServerType(rpcapi.ServerTypeFarmController)
			r := b.post("/hubs/new", hubForm(b, "name", "Dyn", "type", typ))
			if r.Code != 400 {
				t.Fatalf("type %q: %d", typ, r.Code)
			}
			wantFieldError(t, r, "type", e.tr("hubs.type_bad"))
			if e.fake.MethodCount("CreateHub") != 0 {
				t.Fatal("CreateHub was called")
			}
		}
	})
	t.Run("stand-alone ignores the type", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Solo", "type", "2")), "/hubs?notice=hubs.created")
		if h, ok := find(e, "Solo"); !ok || h.Type != rpcapi.HubTypeStandalone {
			t.Fatalf("%+v", h)
		}
	})
	t.Run("member", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
		r := b.post("/hubs/new", hubForm(b, "name", "Solo"))
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		wantErrorPage(t, r, "/hubs")
		wantBody(t, r, e.tr("hubs.member"))
		if e.fake.MethodCount("CreateHub") != 0 {
			t.Fatal("CreateHub was called")
		}
	})
}

func TestHubCreateRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("CreateHub", 58)
	r := b.post("/hubs/new", hubForm(b, "name", "Sede", "password", "HubSegreta9!"))
	if r.Code == 200 || r.Code == 303 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, "/hubs/new")
	wantBody(t, r, "58")
	wantNoSecret(t, r.Body.String(), "HubSegreta9!")
	if !strings.Contains(e.audit.String(), `"result":"refused"`) || len(e.fake.Hubs()) != 1 {
		t.Fatal("audit or state")
	}
	if leaksInLog(e.audit.String(), "HubSegreta9!") {
		t.Error("the Hub password is in the log")
	}
}

// The server's own answers to a name the page let through: 57 (it exists, the
// page's check lost a race) and 38 (it refuses the name or the type).
func TestHubCreateServerAnswers(t *testing.T) {
	for _, tc := range []struct {
		code   int
		status int
		key    string
	}{{57, 409, "hubs.exists"}, {38, 400, "hubs.name_refused"}} {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("CreateHub", tc.code)
		r := b.post("/hubs/new", hubForm(b, "name", "Sede", "password", "HubSegreta9!"))
		if r.Code != tc.status {
			t.Fatalf("%d: status %d", tc.code, r.Code)
		}
		wantFieldError(t, r, "name", e.tr(tc.key))
		wantNoSecret(t, r.Body.String(), "HubSegreta9!")
		if !strings.Contains(e.audit.String(), `"result":"refused"`) {
			t.Errorf("%d: no audit", tc.code)
		}
	}
}

func TestHubCreateUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("CreateHub")
		r := b.post("/hubs/new", hubForm(b, "name", "Sede", "password", "HubSegreta9!"))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubs.current_exists", "Sede"))
		wantNoSecret(t, r.Body.String(), "HubSegreta9!")
		if e.fake.MethodCount("CreateHub") != 1 || leaksInLog(e.audit.String(), "HubSegreta9!") {
			t.Fatal("retried, or the password is in the log")
		}
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropBefore("CreateHub")
		r := b.post("/hubs/new", hubForm(b, "name", "Sede", "password", "HubSegreta9!"))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubs.current_absent", "Sede"))
		wantNoSecret(t, r.Body.String(), "HubSegreta9!")
		if e.fake.MethodCount("CreateHub") != 1 {
			t.Fatal("retried")
		}
	})
}

func TestHubCreateMalformedForm(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, f := range []url.Values{
		hubForm(b, "name", "A", "name", "B"),
		hubForm(b, "name", "A", "online", "yes"),
		hubForm(b, "name", "A", "noenum", "1", "noenum", "1"),
		hubForm(b, "name", "A", "password", "x", "password", "y"),
	} {
		if r := b.post("/hubs/new", f); r.Code != 400 {
			t.Errorf("%v: %d", f, r.Code)
		}
	}
	if e.fake.MethodCount("CreateHub") != 0 {
		t.Fatal("CreateHub was called")
	}
}

// hubOnline reports whether the fake server has the Hub, and its state.
func hubOnline(e *env, name string) (online, found bool) {
	for _, h := range e.fake.Hubs() {
		if strings.EqualFold(h.Name, name) {
			return h.Online, true
		}
	}
	return false, false
}

// seedHub adds a Hub in the given state.
func seedHub(t *testing.T, e *env, name string, online bool) {
	t.Helper()
	in := rpcapi.CreateHub{HubName: name, Online: online}
	if _, err := e.srv.d.API.CreateHub(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
}

func TestHubsListActions(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e) // DEFAULT is online, LAB offline
	r := b.get("/hubs")
	body := r.Body.String()
	wantBody(t, r, `action="/hubs/online"`, e.tr("hubs.actions"), e.tr("hubs.go_offline"), e.tr("hubs.go_online"))
	for _, f := range regexp.MustCompile(`(?s)<form method="post" action="/hubs/online">.*?</form>`).FindAllString(body, -1) {
		if !strings.Contains(f, `name="csrf"`) {
			t.Errorf("form without csrf: %s", f)
		}
	}
	if !regexp.MustCompile(`name="hub" value="DEFAULT"><input type="hidden" name="online" value="0"><button class="btn link danger-text sm">`).MatchString(body) {
		t.Errorf("no offline button for DEFAULT\n%s", body)
	}
	if !regexp.MustCompile(`name="hub" value="LAB"><input type="hidden" name="online" value="1"><button class="btn link sm">`).MatchString(body) {
		t.Errorf("no online button for LAB\n%s", body)
	}
	// The member has no actions column.
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	if strings.Contains(b.get("/hubs").Body.String(), "/hubs/online") {
		t.Error("online/offline form on a cluster member")
	}
}

func TestHubOffline(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	// Without confirmation: the confirmation page, nothing written.
	r := b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "0"))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `btn danger`, `name="hub" value="DEFAULT"`, `name="online" value="0"`, `action="/hubs/online"`, `href="/hubs"`, e.tr("hubs.offline_head", "DEFAULT"), e.tr("hubs.confirm_offline"))
	if e.fake.MethodCount("SetHubOnline") != 0 {
		t.Fatal("written without confirmation")
	}
	if on, _ := hubOnline(e, "DEFAULT"); !on {
		t.Fatal("DEFAULT went offline")
	}
	// Confirmed.
	wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "0", "confirm", "yes")), "/hubs?notice=hubs.offline_done")
	if on, _ := hubOnline(e, "DEFAULT"); on {
		t.Fatal("DEFAULT is still online")
	}
	for _, want := range []string{`"action":"hub_offline"`, `"hub":"DEFAULT"`, `"method":"SetHubOnline"`, `"result":"ok"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s\n%s", want, e.audit.String())
		}
	}
	wantBody(t, b.get("/hubs?notice=hubs.offline_done"), e.tr("hubs.offline_done"))
}

func TestHubOnlineNoConfirm(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", "LAB", "online", "1")), "/hubs?notice=hubs.online_done")
	if on, _ := hubOnline(e, "LAB"); !on {
		t.Fatal("LAB is still offline")
	}
	for _, want := range []string{`"action":"hub_online"`, `"hub":"LAB"`, `"result":"ok"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s\n%s", want, e.audit.String())
		}
	}
	wantBody(t, b.get("/hubs?notice=hubs.online_done"), e.tr("hubs.online_done"))
}

func TestHubOnlineUnchanged(t *testing.T) {
	for _, tc := range []struct{ name, hub, online string }{
		{"online again", "DEFAULT", "1"},
		{"offline again", "LAB", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			seedLab(t, e)
			wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", tc.hub, "online", tc.online, "confirm", "yes")), "/hubs?notice=hubs.unchanged")
			if n := e.fake.MethodCount("SetHubOnline"); n != 0 {
				t.Fatalf("SetHubOnline called %d times", n)
			}
			wantBody(t, b.get("/hubs?notice=hubs.unchanged"), e.tr("hubs.unchanged"))
		})
	}
}

func TestHubOnlineGone(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	b.get("/hubs")
	e.fake.SetHubs("DEFAULT") // LAB deleted between the page and the POST
	wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", "LAB", "online", "1")), "/hubs?notice=hubs.not_found")
	if e.fake.MethodCount("SetHubOnline") != 0 {
		t.Fatal("SetHubOnline was called for an absent Hub")
	}
	wantBody(t, b.get("/hubs?notice=hubs.not_found"), e.tr("hubs.not_found"))
}

// The Hub vanishes after the page check but before SetHubOnline: the server
// answers 8.
func TestHubOnlineRefusedNotFound(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.RefuseOnce("SetHubOnline", 8)
	wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", "LAB", "online", "1")), "/hubs?notice=hubs.not_found")
	if !strings.Contains(e.audit.String(), `"result":"refused"`) {
		t.Errorf("no refused audit\n%s", e.audit.String())
	}
}

func TestHubOnlineRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.RefuseOnce("SetHubOnline", 58)
	r := b.post("/hubs/online", hubForm(b, "hub", "LAB", "online", "1"))
	if r.Code == 200 || r.Code == 303 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, "")
	if on, _ := hubOnline(e, "LAB"); on {
		t.Fatal("LAB went online")
	}
}

func TestHubOnlineUncertain(t *testing.T) {
	for _, tc := range []struct {
		name, drop, hub, online, key string
	}{
		{"online applied", "DropAfter", "LAB", "1", "hubs.current_online"},
		{"online not applied", "DropBefore", "LAB", "1", "hubs.current_offline"},
		{"offline applied", "DropAfter", "DEFAULT", "0", "hubs.current_offline"},
		{"offline not applied", "DropBefore", "DEFAULT", "0", "hubs.current_online"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			seedLab(t, e)
			if tc.drop == "DropAfter" {
				e.fake.DropAfter("SetHubOnline")
			} else {
				e.fake.DropBefore("SetHubOnline")
			}
			r := b.post("/hubs/online", hubForm(b, "hub", tc.hub, "online", tc.online, "confirm", "yes"))
			wantBody(t, r, e.tr("write.uncertain"), e.tr(tc.key, tc.hub))
			if e.fake.MethodCount("SetHubOnline") != 1 {
				t.Fatal("retried")
			}
		})
	}
}

func TestHubOnlineMember(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	r := b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "0", "confirm", "yes"))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, "/hubs")
	wantBody(t, r, e.tr("hubs.member"))
	if e.fake.MethodCount("SetHubOnline") != 0 {
		t.Fatal("SetHubOnline was called")
	}
}

func TestHubOnlineBadForm(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, f := range []url.Values{
		hubForm(b, "online", "1"),
		hubForm(b, "hub", "", "online", "1"),
		hubForm(b, "hub", "a/b", "online", "1"),
		hubForm(b, "hub", " A", "online", "1"),
		hubForm(b, "hub", "DEFAULT"),
		hubForm(b, "hub", "DEFAULT", "online", "yes"),
		hubForm(b, "hub", "DEFAULT", "online", "2"),
		hubForm(b, "hub", "DEFAULT", "online", "1", "online", "1"),
		hubForm(b, "hub", "DEFAULT", "hub", "LAB", "online", "1"),
		hubForm(b, "hub", strings.Repeat("H", 256), "online", "1"),
		// Offline with a bad name: no confirmation page either.
		hubForm(b, "hub", "a/b", "online", "0"),
		hubForm(b, "hub", " A", "online", "0"),
		hubForm(b, "hub", "", "online", "0"),
		hubForm(b, "hub", strings.Repeat("H", 256), "online", "0"),
		hubForm(b, "hub", "a/b", "online", "0", "confirm", "yes"),
		hubForm(b, "hub", " A", "online", "0", "confirm", "yes"),
		hubForm(b, "hub", "", "online", "0", "confirm", "yes"),
		hubForm(b, "hub", strings.Repeat("H", 256), "online", "0", "confirm", "yes"),
		hubForm(b, "hub", "DEFAULT", "online", "0", "confirm", "yes", "confirm", "yes"),
	} {
		r := b.post("/hubs/online", f)
		if r.Code != 400 {
			t.Errorf("%v: %d", f, r.Code)
			continue
		}
		wantErrorPage(t, r, "/hubs")
		wantBody(t, r, e.tr("error.bad_request"))
		if strings.Contains(r.Body.String(), `action="/hubs/online"`) {
			t.Errorf("%v: a confirmation page", f)
		}
	}
	if n := e.fake.MethodCount("SetHubOnline") + e.fake.MethodCount("EnumHub"); n != 0 {
		t.Fatalf("%d RPCs for a bad form", n)
	}
}

// Going offline asks first, but only about a Hub that is there, that this
// server may change and that is online: otherwise the answer comes at once.
func TestHubOfflineNoQuestion(t *testing.T) {
	t.Run("member", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
		r := b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "0"))
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		wantErrorPage(t, r, "/hubs")
		wantBody(t, r, e.tr("hubs.member"))
		if strings.Contains(r.Body.String(), `action="/hubs/online"`) {
			t.Error("a confirmation page")
		}
	})
	t.Run("already offline", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedLab(t, e)
		wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", "LAB", "online", "0")), "/hubs?notice=hubs.unchanged")
		if n := e.fake.MethodCount("SetHubOnline"); n != 0 {
			t.Fatalf("SetHubOnline called %d times", n)
		}
	})
	t.Run("absent", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", "Nope", "online", "0")), "/hubs?notice=hubs.not_found")
		if n := e.fake.MethodCount("SetHubOnline"); n != 0 {
			t.Fatalf("SetHubOnline called %d times", n)
		}
	})
}

// Hub names do not distinguish case: the Hub is created once, and the second
// spelling waits for the first creation and then finds the Hub there.
func TestHubCreateLockCase(t *testing.T) {
	e, b1 := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	arrived, release := e.fake.HoldMethod("CreateHub")
	defer release()
	done := func(b *browser, hub string) <-chan *httptest.ResponseRecorder {
		c := make(chan *httptest.ResponseRecorder, 1)
		go func() { c <- b.post("/hubs/new", hubForm(b, "name", hub, "password", "HubSegreta9!")) }()
		return c
	}
	first := done(b1, "Test")
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the first write did not arrive")
	}
	second := done(b2, "TEST")
	select {
	case <-second:
		t.Fatal("the second request finished while the first held the lock")
	case <-time.After(150 * time.Millisecond):
	}
	if n := e.fake.MethodCount("CreateHub"); n != 1 {
		t.Fatalf("CreateHub reached %d times while the lock was held", n)
	}
	release()
	select {
	case r := <-first:
		wantRedirect(t, r, "/hubs?notice=hubs.created")
	case <-time.After(5 * time.Second):
		t.Fatal("the first request did not finish")
	}
	select {
	case r := <-second:
		if r.Code != 409 {
			t.Fatalf("second spelling: %d, want 409", r.Code)
		}
		wantFieldError(t, r, "name", e.tr("hubs.exists"))
	case <-time.After(5 * time.Second):
		t.Fatal("the second request did not finish")
	}
	if n := e.fake.MethodCount("CreateHub"); n != 1 {
		t.Fatalf("CreateHub reached %d times", n)
	}
	var names []string
	for _, h := range e.fake.Hubs() {
		names = append(names, h.Name)
	}
	if len(names) != 2 || names[1] != "Test" {
		t.Fatalf("Hubs = %v, want DEFAULT and Test", names)
	}
}

// Hub names do not distinguish case, so "Test" and "TEST" are one lock: the
// second request waits for the first one's write.
func TestHubOnlineLockCase(t *testing.T) {
	e, b1 := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	seedHub(t, e, "Test", false)
	arrived, release := e.fake.HoldMethod("SetHubOnline")
	defer release()
	done := func(b *browser, hub string) <-chan *httptest.ResponseRecorder {
		c := make(chan *httptest.ResponseRecorder, 1)
		go func() { c <- b.post("/hubs/online", hubForm(b, "hub", hub, "online", "1")) }()
		return c
	}
	first := done(b1, "Test")
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the first write did not arrive")
	}
	second := done(b2, "TEST")
	select {
	case <-second:
		t.Fatal("the second request finished while the first held the lock")
	case <-time.After(150 * time.Millisecond):
	}
	if n := e.fake.MethodCount("SetHubOnline"); n != 1 {
		t.Fatalf("SetHubOnline reached %d times while the lock was held", n)
	}
	release()
	for i, c := range []<-chan *httptest.ResponseRecorder{first, second} {
		select {
		case r := <-c:
			// The second one finds the Hub online already.
			wantRedirect(t, r, []string{"/hubs?notice=hubs.online_done", "/hubs?notice=hubs.unchanged"}[i])
		case <-time.After(5 * time.Second):
			t.Fatalf("request %d did not finish", i+1)
		}
	}
	if n := e.fake.MethodCount("SetHubOnline"); n != 1 {
		t.Fatalf("SetHubOnline reached %d times", n)
	}
}

// seedHubRefs binds an EtherIP ID (password PwdSegreta1), a WireGuard key and
// the IPsec default Hub setting to the Hub LAB.
func seedHubRefs(t *testing.T, e *env, etherIP, wgk, ipsecDefault bool) {
	t.Helper()
	ctx, cred := context.Background(), rpc.Credential{Password: adminPassword}
	if etherIP {
		if _, err := e.srv.d.API.AddEtherIpId(ctx, cred, rpcapi.EtherIpId{Id: "r1", HubName: "LAB", UserName: "alice", Password: "PwdSegreta1"}); err != nil {
			t.Fatal(err)
		}
		// An ID of another Hub is not an orphan of LAB.
		if _, err := e.srv.d.API.AddEtherIpId(ctx, cred, rpcapi.EtherIpId{Id: "r2", HubName: "DEFAULT", UserName: "bob", Password: "PwdAltra2"}); err != nil {
			t.Fatal(err)
		}
	}
	if wgk {
		l := softether.EncodeWgk(softether.WireGuardKey{Key: wgKeyOf('a'), Hub: "lab", User: "alice"}, softether.WireGuardKey{Key: wgKeyOf('b'), Hub: "DEFAULT", User: "bob"})
		if _, err := e.srv.d.API.AddWgk(ctx, cred, l); err != nil {
			t.Fatal(err)
		}
	}
	if ipsecDefault {
		ip := e.fake.IPsec()
		ip.L2TP_DefaultHub = "LAB"
		if _, err := e.srv.d.API.SetIPsecServices(ctx, cred, ip); err != nil {
			t.Fatal(err)
		}
	}
}

// noEtherIPSecrets fails if an EtherIP password seeded by seedHubRefs is in
// the log, in any of the forms leaksInLog knows.
func noEtherIPSecrets(t *testing.T, e *env) {
	t.Helper()
	for _, secret := range []string{"PwdSegreta1", "PwdAltra2"} {
		if leaksInLog(e.audit.String(), secret) {
			t.Errorf("EtherIP password %q in the log\n%s", secret, e.audit.String())
		}
	}
}

// confirmList is the notes list of the confirmation page.
func confirmList(body string) string {
	return regexp.MustCompile(`(?s)<ul class="confirm-notes">.*?</ul>`).FindString(body)
}

func TestHubDeleteConfirmOrphans(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	seedHubRefs(t, e, true, true, true)
	r := b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `btn danger`, `name="hub" value="LAB"`, `action="/hubs/delete"`, `href="/hubs"`, e.tr("hubs.delete_head", "LAB"), e.tr("hubs.confirm_delete"),
		e.tr("hubs.orphans_etherip", 1), e.tr("hubs.orphans_wgk", 1), e.tr("hubs.ipsec_default"),
		`href="/server/protocols/etherip"`, `href="/server/protocols/wireguard/clients?hub=LAB"`, e.tr("hubs.open_etherip"), e.tr("hubs.open_wgk"))
	if strings.Contains(r.Body.String(), e.tr("hubs.refs_unknown")) {
		t.Error("references reported unknown")
	}
	if strings.Contains(r.Body.String(), "PwdSegreta1") || strings.Contains(r.Body.String(), "PwdAltra2") {
		t.Error("an EtherIP password reached the page")
	}
	if e.fake.MethodCount("DeleteHub") != 0 {
		t.Fatal("deleted without confirmation")
	}
	noEtherIPSecrets(t, e)
	// Each note is a list item, and the text is escaped, not HTML.
	if n := strings.Count(confirmList(r.Body.String()), "<li"); n != 3 {
		t.Errorf("%d notes, want 3\n%s", n, r.Body.String())
	}
	// Italian too.
	b.cookies[LangCookie] = "it"
	r = b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
	wantBody(t, r, e.cat.T("it", "hubs.orphans_etherip", 1), e.cat.T("it", "hubs.ipsec_default"), e.cat.T("it", "hubs.open_wgk"))
}

// The Hub DEFAULT is the IPsec default Hub of a fresh server. Deleting it
// leaves the setting empty (observed live), not "back to DEFAULT".
func TestHubDeleteConfirmIPsecDefaultGone(t *testing.T) {
	check := func(t *testing.T, e *env, b *browser, hub string) {
		t.Helper()
		r := b.post("/hubs/delete", hubForm(b, "hub", hub))
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("hubs.ipsec_gone"), `href="/server/protocols"`, e.tr("hubs.open_ipsec"))
		if strings.Contains(r.Body.String(), e.tr("hubs.ipsec_default")) {
			t.Error("the note that the default goes back to DEFAULT")
		}
		if n := strings.Count(confirmList(r.Body.String()), "<li"); n != 1 {
			t.Errorf("%d notes, want 1\n%s", n, r.Body.String())
		}
		b.cookies[LangCookie] = "it"
		r = b.post("/hubs/delete", hubForm(b, "hub", hub))
		wantBody(t, r, e.cat.T("it", "hubs.ipsec_gone"), e.cat.T("it", "hubs.open_ipsec"))
	}
	t.Run("DEFAULT itself", func(t *testing.T) {
		e, b := listenerBrowser(t)
		check(t, e, b, "default") // any spelling
	})
	t.Run("DEFAULT already gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedLab(t, e)
		seedHubRefs(t, e, false, false, true)
		e.fake.SetHubs("LAB")
		check(t, e, b, "LAB")
	})
}

func TestHubDeleteConfirmPlain(t *testing.T) {
	e, b := listenerBrowser(t)
	// IDs and keys of other Hubs, and DEFAULT as the IPsec default, are not
	// orphans of this one.
	seedLab(t, e)
	seedHubRefs(t, e, true, true, false)
	seedHub(t, e, "Vuoto", false)
	r := b.post("/hubs/delete", hubForm(b, "hub", "Vuoto"))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `btn danger`, e.tr("hubs.delete_head", "Vuoto"))
	for _, key := range []string{"hubs.refs_unknown", "hubs.ipsec_default", "hubs.open_etherip", "hubs.open_wgk"} {
		if strings.Contains(r.Body.String(), e.tr(key)) {
			t.Errorf("unexpected %s", key)
		}
	}
	if confirmList(r.Body.String()) != "" {
		t.Errorf("a notes list without notes\n%s", r.Body.String())
	}
}

func TestHubDeleteRefsUnreadable(t *testing.T) {
	for _, method := range []string{"EnumEtherIpId", "EnumWgk", "GetIPsecServices"} {
		t.Run(method, func(t *testing.T) {
			e, b := listenerBrowser(t)
			seedLab(t, e)
			seedHubRefs(t, e, true, true, true)
			e.fake.RefuseOnce(method, 52)
			r := b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, e.tr("hubs.refs_unknown"), `btn danger`, `action="/hubs/delete"`)
			if !strings.Contains(e.audit.String(), `"method":"`+method+`"`) {
				t.Errorf("failure not logged with the method\n%s", e.audit.String())
			}
			noEtherIPSecrets(t, e)
			// The delete itself goes ahead.
			wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.deleted")
		})
	}
}

func TestHubDelete(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	seedHubRefs(t, e, true, true, true)
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "lab", "confirm", "yes")), "/hubs?notice=hubs.deleted")
	noEtherIPSecrets(t, e)
	if _, found := hubOnline(e, "LAB"); found {
		t.Fatal("LAB is still there")
	}
	for _, want := range []string{`"action":"hub_deleted"`, `"hub":"LAB"`, `"method":"DeleteHub"`, `"result":"ok"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s\n%s", want, e.audit.String())
		}
	}
	// The references are not touched, and not read again at deletion time.
	if len(e.fake.EtherIP()) != 2 || len(e.fake.Wgk().Key) != 2 || e.fake.IPsec().L2TP_DefaultHub != "DEFAULT" {
		t.Error("references changed")
	}
	if n := e.fake.MethodCount("EnumEtherIpId"); n != 0 {
		t.Errorf("EnumEtherIpId called %d times by a confirmed delete", n)
	}
	wantBody(t, b.get("/hubs?notice=hubs.deleted"), e.tr("hubs.deleted"))
	// Again: already gone.
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.already_deleted")
	wantBody(t, b.get("/hubs?notice=hubs.already_deleted"), e.tr("hubs.already_deleted"))
	if e.fake.MethodCount("DeleteHub") != 1 {
		t.Errorf("DeleteHub called %d times", e.fake.MethodCount("DeleteHub"))
	}
}

// A Hub that is gone when the confirmation is asked for is not confirmed.
func TestHubDeleteConfirmGone(t *testing.T) {
	e, b := listenerBrowser(t)
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "Nessuno")), "/hubs?notice=hubs.already_deleted")
	if e.fake.MethodCount("EnumEtherIpId") != 0 {
		t.Error("references read for a Hub that is not there")
	}
}

func TestHubDeleteRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.RefuseOnce("DeleteHub", 8) // gone between the read and the write
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.already_deleted")
	e.fake.RefuseOnce("DeleteHub", 52)
	r := b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes"))
	if r.Code == 200 || r.Code == 303 {
		t.Fatalf("refusal shown as success: %d", r.Code)
	}
	if _, found := hubOnline(e, "LAB"); !found {
		t.Fatal("LAB was deleted")
	}
}

func TestHubDeleteUncertain(t *testing.T) {
	for _, tc := range []struct{ drop, key string }{
		{"DropAfter", "hubs.current_absent"},
		{"DropBefore", "hubs.current_exists"},
	} {
		t.Run(tc.drop, func(t *testing.T) {
			e, b := listenerBrowser(t)
			seedLab(t, e)
			if tc.drop == "DropAfter" {
				e.fake.DropAfter("DeleteHub")
			} else {
				e.fake.DropBefore("DeleteHub")
			}
			r := b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes"))
			wantBody(t, r, e.tr("write.uncertain"), e.tr(tc.key, "LAB"))
			if e.fake.MethodCount("DeleteHub") != 1 {
				t.Fatal("retried")
			}
			if !strings.Contains(e.audit.String(), `"action":"hub_deleted"`) || !strings.Contains(e.audit.String(), `"result":"uncertain"`) {
				t.Errorf("audit\n%s", e.audit.String())
			}
		})
	}
}

func TestHubDeleteMember(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	for _, f := range []url.Values{hubForm(b, "hub", "DEFAULT"), hubForm(b, "hub", "DEFAULT", "confirm", "yes")} {
		r := b.post("/hubs/delete", f)
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		wantErrorPage(t, r, "/hubs")
		wantBody(t, r, e.tr("hubs.member"))
	}
	if e.fake.MethodCount("DeleteHub")+e.fake.MethodCount("EnumEtherIpId") != 0 {
		t.Fatal("the member was asked")
	}
}

func TestHubDeleteBadForm(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, f := range []url.Values{
		hubForm(b),
		hubForm(b, "hub", ""),
		hubForm(b, "hub", "a/b"),
		hubForm(b, "hub", " A"),
		hubForm(b, "hub", strings.Repeat("H", 256)),
		hubForm(b, "hub", "DEFAULT", "hub", "LAB"),
		hubForm(b, "hub", "DEFAULT", "confirm", "yes", "confirm", "yes"),
		hubForm(b, "hub", "a/b", "confirm", "yes"),
	} {
		r := b.post("/hubs/delete", f)
		if r.Code != 400 {
			t.Errorf("%v: %d", f, r.Code)
			continue
		}
		wantErrorPage(t, r, "/hubs")
		wantBody(t, r, e.tr("error.bad_request"))
		if strings.Contains(r.Body.String(), `action="/hubs/delete"`) {
			t.Errorf("%v: a confirmation page", f)
		}
	}
	for _, m := range []string{"DeleteHub", "EnumHub", "EnumEtherIpId", "EnumWgk", "GetIPsecServices"} {
		if n := e.fake.MethodCount(m); n != 0 {
			t.Errorf("%s called %d times for a bad form", m, n)
		}
	}
}

func TestHubsListDeleteButton(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	body := b.get("/hubs").Body.String()
	if !regexp.MustCompile(`(?s)<form method="post" action="/hubs/delete"><input type="hidden" name="csrf" value="[^"]+"><input type="hidden" name="hub" value="LAB"><button class="btn link danger-text sm">` + regexp.QuoteMeta(e.tr("hubs.delete")) + `</button></form>`).MatchString(body) {
		t.Errorf("no delete button for LAB\n%s", body)
	}
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	if strings.Contains(b.get("/hubs").Body.String(), "/hubs/delete") {
		t.Error("delete form on a cluster member")
	}
}

// fakeBridgesOf is the bridges of the bridges the fake server has for a Hub.
func fakeBridgesOf(e *env, hub string) []rpctest.FakeBridge {
	var out []rpctest.FakeBridge
	for _, b := range e.fake.Bridges() {
		if softether.SameBridgeName(b.Hub, hub) {
			out = append(out, b)
		}
	}
	return out
}

func TestHubDeleteConfirmBridges(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedLab(t, e)
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "lab", Device: "tapl", Tap: true}) // spelled otherwise
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth1"})
			r := b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, e.trLang(lang, "hubs.orphans_bridges", 2, isolate("eth0")+", "+isolate("tapl")+" (TAP)"), `href="/bridges"`, e.trLang(lang, "hubs.open_bridges"))
			if strings.Contains(r.Body.String(), "eth1") {
				t.Error("the bridge of another Hub is listed")
			}
			if n := strings.Count(confirmList(r.Body.String()), "<li"); n != 1 {
				t.Errorf("%d notes, want 1\n%s", n, r.Body.String())
			}
			if e.fake.MethodCount("DeleteHub") != 0 || e.fake.MethodCount("DeleteLocalBridge") != 0 {
				t.Fatal("deleted without confirmation")
			}
		})
	}
	// A bridge registered as "default" is the bridge of DEFAULT.
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "default", Device: "eth0"})
	wantBody(t, b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT")), e.tr("hubs.orphans_bridges", 1, isolate("eth0")))
	// A Hub without bridges has no such note.
	seedLab(t, e)
	r := b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
	if strings.Contains(r.Body.String(), e.tr("hubs.open_bridges")) {
		t.Error("a bridges note for a Hub without bridges")
	}
}

func TestHubDeleteRemovesBridges(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "default", Device: "eth0"}) // Review Focus 1
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth1"})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "labtap", Tap: true})
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT", "confirm", "yes")), "/hubs?notice=hubs.deleted")
	if got := fakeBridgesOf(e, "DEFAULT"); len(got) != 0 {
		t.Errorf("bridges of DEFAULT left: %+v", got)
	}
	if got := e.fake.Bridges(); len(got) != 2 {
		t.Errorf("bridges of other Hubs changed: %+v", got)
	}
	wantAudit(t, e, `"action":"bridge_deleted"`, `"hub":"default"`, `"object":"eth0"`, `"detail":"physical"`, `"method":"DeleteLocalBridge"`, `"result":"ok"`)
	// The Hub with two bridges, one of them a TAP: two calls, two audits.
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "lab", "confirm", "yes")), "/hubs?notice=hubs.deleted")
	if got := e.fake.Bridges(); len(got) != 0 {
		t.Errorf("bridges left: %+v", got)
	}
	if n := e.fake.MethodCount("DeleteLocalBridge"); n != 3 {
		t.Errorf("DeleteLocalBridge called %d times, want 3", n)
	}
	if n := strings.Count(e.audit.String(), `"action":"bridge_deleted"`); n != 3 {
		t.Errorf("%d bridge_deleted audits, want 3\n%s", n, e.audit.String())
	}
	wantAudit(t, e, `"hub":"LAB"`, `"object":"labtap"`, `"detail":"tap"`)
}

// Both types on the same adapter: N calls remove N entries.
func TestHubDeleteRemovesBothTypes(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0", Tap: true})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.deleted")
	if got := e.fake.Bridges(); len(got) != 0 {
		t.Errorf("bridges left: %+v", got)
	}
}

func TestHubDeleteBridgesLeft(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedLab(t, e)
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
			e.fake.RefuseOnce("DeleteLocalBridge", 1)
			wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.deleted_bridges_left&n=1")
			if e.fake.MethodCount("DeleteLocalBridge") != 1 {
				t.Error("repeated")
			}
			wantAudit(t, e, `"action":"hub_deleted"`, `"action":"bridge_deleted"`, `"result":"refused"`)
			r := b.get("/hubs?notice=hubs.deleted_bridges_left&n=1")
			wantBody(t, r, e.trLang(lang, "hubs.deleted_bridges_left", 1), map[string]string{"en": "Local Bridges not removed: 1", "it": "Local Bridge non rimossi: 1"}[lang], `class="alert warn"`, `href="/bridges"`, e.trLang(lang, "hubs.open_bridges"))
			if strings.Contains(r.Body.String(), `class="alert ok"`) {
				t.Error("a success notice")
			}
			// The bridge is there, without a Hub.
			wantBody(t, b.get("/bridges"), e.trLang(lang, "bridges.state_hub_missing"))
		})
	}
	// The number is a number.
	_, b := listenerBrowser(t)
	for _, n := range []string{"", "0", "-1", "x", "99999999999"} {
		r := b.get("/hubs?notice=hubs.deleted_bridges_left&n=" + n)
		if strings.Contains(r.Body.String(), `class="alert`) {
			t.Errorf("n=%q: a notice", n)
		}
	}
}

// The cleanup after DeleteHub stops at an uncertain deletion (the server may
// not answer), repeats nothing and counts what is left.
func TestHubDeleteBridgesUncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth1"})
	e.fake.DropAfter("DeleteLocalBridge") // applied, the answer lost
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.deleted_bridges_left&n=1")
	if n := e.fake.MethodCount("DeleteLocalBridge"); n != 1 {
		t.Errorf("DeleteLocalBridge called %d times, want 1: nothing is repeated and the loop stops", n)
	}
	if got := e.fake.Bridges(); len(got) != 1 {
		t.Errorf("bridges %+v", got)
	}
	wantAudit(t, e, `"action":"bridge_deleted"`, `"result":"uncertain"`)
}

// M-2: the cleanup does not follow the cancellation of the browser's request.
func TestHubDeleteBridgesSurvivesCancel(t *testing.T) {
	e := configured(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "labtap", Tap: true})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "/hubs/delete", nil).WithContext(ctx)
	left, err := e.srv.deleteHubBridges(r, &Session{Cred: rpc.Credential{Password: adminPassword}}, "LAB")
	if err != nil || left != 0 {
		t.Errorf("left %d, err %v", left, err)
	}
	if got := e.fake.Bridges(); len(got) != 0 {
		t.Errorf("bridges left after a cancelled request: %+v", got)
	}
}

func TestHubDeleteBridgesUnreadable(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedLab(t, e)
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
			e.fake.RefuseOnce("EnumLocalBridge", 1) // the first read after DeleteHub
			wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.deleted_bridges_unknown")
			if e.fake.MethodCount("DeleteLocalBridge") != 0 {
				t.Error("a deletion without the list")
			}
			r := b.get("/hubs?notice=hubs.deleted_bridges_unknown")
			wantBody(t, r, e.trLang(lang, "hubs.deleted_bridges_unknown"), `class="alert warn"`, `href="/bridges"`)
			wantAudit(t, e, `"action":"hub_deleted"`)
		})
	}
	// The confirmation whose read fails says so.
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
	e.fake.RefuseOnce("EnumLocalBridge", 1)
	r := b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
	wantBody(t, r, e.tr("hubs.refs_unknown"), `action="/hubs/delete"`)
	if strings.Contains(r.Body.String(), e.tr("hubs.open_bridges")) {
		t.Error("bridges listed although unreadable")
	}
}

func TestHubDeleteBridgesUnsupported(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.SetBridgeSupported(false)
	r := b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `action="/hubs/delete"`)
	for _, key := range []string{"hubs.refs_unknown", "hubs.open_bridges"} {
		if strings.Contains(r.Body.String(), e.tr(key)) {
			t.Errorf("unexpected %s", key)
		}
	}
	if confirmList(r.Body.String()) != "" {
		t.Errorf("a notes list without notes\n%s", r.Body.String())
	}
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), "/hubs?notice=hubs.deleted")
	noBridgeDeleted(t, e)
}

func TestHubDeleteRefusedKeepsBridges(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
	e.fake.RefuseOnce("DeleteHub", 52)
	r := b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes"))
	if r.Code == 303 {
		t.Fatalf("redirected to %s", r.Header().Get("Location"))
	}
	noBridgeDeleted(t, e)
	if n := e.fake.MethodCount("EnumLocalBridge"); n != 0 {
		t.Errorf("EnumLocalBridge called %d times after a refused DeleteHub", n)
	}
	if len(e.fake.Bridges()) != 1 {
		t.Error("the bridge is gone")
	}
}

// A Hub deleted by someone else between the confirmation and the click does
// not touch the bridges either.
func TestHubDeleteAlreadyGoneKeepsBridges(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "Nessuno", Device: "eth0"})
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "Nessuno", "confirm", "yes")), "/hubs?notice=hubs.already_deleted")
	noBridgeDeleted(t, e)
}
