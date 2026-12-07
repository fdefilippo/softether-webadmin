// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"html"
	"io/fs"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// seedCascade creates the cascade name in the local Hub hub, through the API.
func seedCascade(t *testing.T, e *env, hub, name, host, remoteHub string) {
	t.Helper()
	in := rpcapi.CreateLink{HubName_Ex: hub, AccountName: name, Hostname: host, Port: 443, HubName: remoteHub, Username: "u", AuthType: rpcapi.ClientAuthTypeAnonymous}
	if _, err := e.srv.d.API.CreateLink(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
}

// setOnline puts the cascade online through the API.
func setOnline(t *testing.T, e *env, hub, name string) {
	t.Helper()
	if _, err := e.srv.d.API.SetLinkOnline(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.Link{HubName: hub, AccountName: name}); err != nil {
		t.Fatal(err)
	}
}

// menuItem is the sidebar <a> of the item that leads to path, or "".
func menuItem(body, path string) string {
	side := regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(body)
	return regexp.MustCompile(`<a href="` + regexp.QuoteMeta(path) + `"[^>]*>`).FindString(side)
}

func TestCascadesNav(t *testing.T) {
	_, b := listenerBrowser(t)
	for path, want := range map[string]string{"/cascades": `aria-current="page"`, "/cascades/new": `aria-current="true"`} {
		r := b.get(path)
		if r.Code != 200 {
			t.Fatalf("%s: %d", path, r.Code)
		}
		side := regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(r.Body.String())
		group := regexp.MustCompile(`(?s)<div class="nav-group"><h2>Virtual network</h2>.*?</div>`).FindString(side)
		item := regexp.MustCompile(`<a href="/cascades"[^>]*>`).FindString(group)
		if item == "" || !strings.Contains(item, want) {
			t.Errorf("%s: menu item %q, want %s in the Virtual network group", path, item, want)
		}
		if strings.Index(group, `href="/hubs"`) > strings.Index(group, `href="/cascades"`) {
			t.Errorf("%s: the cascades item is not after the Hubs one", path)
		}
	}
	for p, want := range map[string]string{
		"/cascades": "/cascades", "/cascades/new": "/cascades/new", "/cascades/status": "/cascades",
		"/cascades/connection": "/cascades", "/cascades/delete": "/cascades",
	} {
		if got := backPath(p); got != want {
			t.Errorf("backPath(%q) = %q, want %q", p, got, want)
		}
	}
	c := View{Data: ConfirmData{Back: "/cascades"}}.ConfirmCrumb()
	if c.GroupKey != "nav.group.network" || c.ItemKey != "nav.cascades" || c.Path != "/cascades" {
		t.Errorf("crumb %+v", c)
	}
}

func TestCascadesList(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedLab(t, e)
			seedCascade(t, e, "DEFAULT", "to-milan", "vpn.milano.example.it", "SEDE")
			seedCascade(t, e, "DEFAULT", "retrying", "10.20.0.5", "DC")
			seedCascade(t, e, "LAB", "off & <b>x</b>", "lab.example.it", "L")
			setOnline(t, e, "DEFAULT", "to-milan")
			e.fake.SetLinkState("DEFAULT", "to-milan", true, 0)
			setOnline(t, e, "DEFAULT", "retrying")
			e.fake.SetLinkState("DEFAULT", "retrying", false, 85)
			r := b.get("/cascades")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, e.cat.T(lang, "cascades.title"), `<table class="data">`,
				"to-milan", "retrying", "off & <b>x</b>", "vpn.milano.example.it", "10.20.0.5", "lab.example.it",
				"SEDE", "DC", e.cat.T(lang, "cascades.connected"), e.cat.T(lang, "cascades.connecting"),
				e.cat.T(lang, "cascades.offline"), softetherErrorText(lang, 85))
			body := r.Body.String()
			if strings.Contains(body, "<b>x</b>") {
				t.Error("a cascade name is not escaped")
			}
			if softetherErrorText(lang, 85) == "" {
				t.Fatal("no text for error 85")
			}
			// The name links to the Status tab, by Hub and name.
			link := `/cascades/status?hub=DEFAULT&amp;name=to-milan`
			if !strings.Contains(body, `<a href="`+link+`"`) {
				t.Errorf("no link %s\n%s", link, body)
			}
			// A name with special characters survives the round trip through the link.
			m := regexp.MustCompile(`href="(/cascades/status\?hub=LAB[^"]*)"`).FindStringSubmatch(body)
			if m == nil {
				t.Fatalf("no link for the LAB cascade\n%s", body)
			}
			q, err := url.ParseQuery(strings.TrimPrefix(html.UnescapeString(m[1]), "/cascades/status?"))
			if err != nil || q.Get("hub") != "LAB" || q.Get("name") != "off & <b>x</b>" {
				t.Errorf("link %q: %v %v", m[1], q, err)
			}
			// The list tab is current, and the second tab leads to the form.
			if tag := tabTag(body, "/cascades"); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("list tab: %q", tag)
			}
			if tag := tabTag(body, "/cascades/new"); tag == "" || strings.Contains(tag, "aria-current") {
				t.Errorf("new tab: %q", tag)
			}
			if strings.Contains(body, "!cascades.") {
				t.Error("a catalog key is missing")
			}
		})
	}
}

// A connected cascade shows no error, even if a past one is remembered.
func TestCascadesConnectedShowsNoError(t *testing.T) {
	e, b := listenerBrowser(t)
	seedCascade(t, e, "DEFAULT", "c", "h.example.it", "X")
	setOnline(t, e, "DEFAULT", "c")
	e.fake.SetLinkState("DEFAULT", "c", true, 85)
	body := b.get("/cascades").Body.String()
	if strings.Contains(body, softetherErrorText("en", 85)) {
		t.Error("the last error of a connected cascade is shown")
	}
}

func TestCascadesHubEnumFails(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	seedCascade(t, e, "DEFAULT", "kept", "h.example.it", "X")
	seedCascade(t, e, "LAB", "lost", "l.example.it", "Y")
	// EnumHub lists DEFAULT first, then LAB: the first EnumLink is DEFAULT's.
	e.fake.RefuseOnce("EnumLink", 8)
	r := b.get("/cascades")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	if !strings.Contains(body, "lost") || strings.Contains(body, "kept") {
		t.Errorf("only the cascade of the other Hub should be listed\n%s", body)
	}
	wantBody(t, r, e.tr("cascades.hub_failed", "DEFAULT"))
}

func TestCascadesTransportFailureIsNotPerHub(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.MalformedAfter("EnumLink")
	r := b.get("/cascades")
	if r.Code == 200 {
		t.Errorf("a malformed EnumLink reply was shown as a page\n%s", r.Body.String())
	}
}

func TestCascadesNotStandalone(t *testing.T) {
	for _, st := range []rpcapi.ServerType{rpcapi.ServerTypeFarmController, rpcapi.ServerTypeFarmMember} {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(st)
		before := e.fake.MethodCount("EnumLink")
		r := b.get("/cascades")
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("cascades.not_standalone"))
		body := r.Body.String()
		if strings.Contains(body, `<nav class="tabs"`) || strings.Contains(body, `<table`) {
			t.Errorf("tabs or table on a server that is not stand-alone\n%s", body)
		}
		if n := e.fake.MethodCount("EnumLink") - before; n != 0 {
			t.Errorf("EnumLink called %d times", n)
		}
		// The form has nothing to offer: back to the list.
		nr := b.get("/cascades/new")
		if nr.Code != 303 && nr.Code != 302 || nr.Header().Get("Location") != "/cascades" {
			t.Errorf("/cascades/new: %d %q", nr.Code, nr.Header().Get("Location"))
		}
	}
}

func TestCascadesEmpty(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/cascades")
	wantBody(t, r, e.tr("cascades.empty"), `href="/cascades/new"`)
	if !strings.Contains(r.Body.String(), `<a href="/cascades/new">`+e.tr("cascades.empty_link")+`</a>`) {
		t.Errorf("no link to the form in the empty text\n%s", r.Body.String())
	}
}

func TestCascadesNoHubs(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs()
	r := b.get("/cascades")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("cascades.no_hubs"))
	if !strings.Contains(body, `<a href="/hubs">`+e.tr("cascades.no_hubs_link")+`</a>`) {
		t.Errorf("no link to the Hubs page\n%s", body)
	}
	if tag := tabTag(body, "/cascades/new"); tag != "" {
		t.Errorf("a new tab without a Hub: %q", tag)
	}
	nr := b.get("/cascades/new")
	if nr.Header().Get("Location") != "/cascades" {
		t.Errorf("/cascades/new: %d %q", nr.Code, nr.Header().Get("Location"))
	}
}

func TestCascadesNotice(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/cascades?notice=cascades.not_found")
	wantBody(t, r, e.tr("cascades.not_found"))
	r = b.get("/cascades?notice=hubs.created")
	if strings.Contains(r.Body.String(), e.tr("hubs.created")) {
		t.Error("a notice outside the closed set is shown")
	}
}

func TestCascadesNewForm(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	r := b.get("/cascades/new")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	body := r.Body.String()
	if tag := tabTag(body, "/cascades/new"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("new tab: %q", tag)
	}
	if tag := tabTag(body, "/cascades"); tag == "" || strings.Contains(tag, "aria-current") {
		t.Errorf("list tab: %q", tag)
	}
	if strings.Contains(body, `<table`) {
		t.Error("the list is shown on the form tab")
	}
	if !regexp.MustCompile(`<form method="post" action="/cascades/new" enctype="multipart/form-data">`).MatchString(body) {
		t.Errorf("no form\n%s", body)
	}
	for _, name := range []string{"name", "host", "port", "remote_hub", "username"} {
		if tag := inputTag(t, body, name); !strings.Contains(tag, "required") && name != "username" {
			t.Errorf("%s: %q", name, tag)
		}
	}
	if tag := inputTag(t, body, "port"); !strings.Contains(tag, `value="443"`) {
		t.Errorf("port: %q", tag)
	}
	if tag := inputTag(t, body, "password"); !strings.Contains(tag, `type="password"`) || !strings.Contains(tag, `value=""`) {
		t.Errorf("password: %q", tag)
	}
	// The certificate and the key are uploaded files, never typed or shown again.
	for name, accept := range map[string]string{"cert": `accept=".pem,.crt,.cer"`, "key": `accept=".pem,.key"`} {
		tag := inputTag(t, body, name)
		if !strings.Contains(tag, `type="file"`) || !strings.Contains(tag, accept) || strings.Contains(tag, "value=") {
			t.Errorf("%s: %q", name, tag)
		}
	}
	if strings.Contains(body, "<textarea") {
		t.Error("a textarea on the form")
	}
	for _, name := range []string{"remote", "user"} {
		if regexp.MustCompile(`name="` + name + `"`).MatchString(body) {
			t.Errorf("old field name %q", name)
		}
	}
	auth := regexp.MustCompile(`(?s)<select[^>]*name="auth".*?</select>`).FindString(body)
	var vals []string
	for _, m := range regexp.MustCompile(`<option value="([^"]*)"`).FindAllStringSubmatch(auth, -1) {
		vals = append(vals, m[1])
	}
	if strings.Join(vals, ",") != "anonymous,password,radius,cert" {
		t.Errorf("auth options %v", vals)
	}
	if !regexp.MustCompile(`<option value="anonymous" selected>`).MatchString(auth) {
		t.Errorf("anonymous is not the default: %q", auth)
	}
	sel := regexp.MustCompile(`(?s)<select[^>]*name="hub".*?</select>`).FindString(body)
	if !strings.Contains(sel, `value="DEFAULT"`) || !strings.Contains(sel, `value="LAB"`) {
		t.Errorf("hub select: %q", sel)
	}
	if regexp.MustCompile(`name="online"[^>]*checked`).MatchString(body) {
		t.Error("online is on by default")
	}
}

func TestTabsHref(t *testing.T) {
	layout, err := fs.ReadFile(assetsFS, "assets/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	tpls := fstest.MapFS{
		"layout.html":   {Data: layout},
		"tabsdemo.html": {Data: []byte(`{{define "content"}}{{template "tabs" .}}{{end}}`)},
	}
	sub, _ := fs.Sub(assetsFS, "assets/i18n")
	cat, err := LoadCatalogs(sub)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(cat, tpls)
	if err != nil {
		t.Fatal(err)
	}
	q := "?hub=A&name=b+c"
	data := struct{ Tabs []Tab }{[]Tab{
		{Path: "/cascades/status", Key: "hubs.tab_list", Href: "/cascades/status" + q},
		{Path: "/cascades/connection", Key: "hubs.tab_new", Href: "/cascades/connection" + q},
		{Path: "/plain", Key: "hubs.tab_new"},
	}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/cascades/status?hub=A&name=b+c", nil)
	r.Page(rec, req, "tabsdemo", data)
	body := rec.Body.String()
	nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
	for _, want := range []string{
		`<a href="/cascades/status?hub=A&amp;name=b&#43;c" aria-current="page">`,
		`<a href="/cascades/connection?hub=A&amp;name=b&#43;c">`,
		`<a href="/plain">`,
	} {
		if !strings.Contains(nav, want) {
			t.Errorf("tabs lack %s\n%s", want, nav)
		}
	}
}

func TestCascadeURL(t *testing.T) {
	for _, c := range []struct{ hub, name string }{
		{"DEFAULT", "to milan"}, {"A&B", "x&y=z"}, {"H", "a/b\\c"}, {"H", "città è né"}, {"H", "100% #1 ?+"}, {"H", `"q"<>`},
	} {
		got := cascadeURL("/cascades/status", c.hub, c.name)
		if safeNext(got) != got {
			t.Errorf("safeNext(%q) = %q: not usable as a redirect target", got, safeNext(got))
		}
		path, query, ok := strings.Cut(got, "?")
		if !ok || path != "/cascades/status" {
			t.Fatalf("%q", got)
		}
		v, err := url.ParseQuery(query)
		if err != nil || v.Get("hub") != c.hub || v.Get("name") != c.name || len(v) != 2 {
			t.Errorf("%q: hub %q name %q err %v", got, v.Get("hub"), v.Get("name"), err)
		}
	}
	if got := cascadeURL("/cascades/status", "H", "n"); got != "/cascades/status?hub=H&name=n" {
		t.Errorf("%q", got)
	}
}

func TestCascadeLock(t *testing.T) {
	if a, b := cascadeLock("Sede", "Verso-MILANO"), cascadeLock("SEDE", "verso-milano"); a != b || a != "link:sede/verso-milano" {
		t.Errorf("%q %q", a, b)
	}
	// Only ASCII letters fold in a cascade name.
	if cascadeLock("H", "É") == cascadeLock("H", "é") {
		t.Error("non-ASCII letters fold")
	}
}

// The host and port rules the create form, the Connection tab and the Proxy tab share.
func TestCascadeHostAndPortRules(t *testing.T) {
	for _, tc := range []struct{ host, key string }{
		{"vpn.example.org", ""}, {"192.0.2.1", ""}, {"", "EMPTY"}, {"a b", "cascades.host_bad"},
		{"a\tb", "cascades.host_bad"}, {"a\x00b", "cascades.host_bad"}, {"\xff", "cascades.host_bad"},
		{strings.Repeat("a", maxCascadeString), ""}, {strings.Repeat("a", maxCascadeString+1), "cascades.host_long"},
	} {
		if got := cascadeHostKey(tc.host, "EMPTY"); got != tc.key {
			t.Errorf("host %q: %q, want %q", tc.host, got, tc.key)
		}
	}
	for _, tc := range []struct {
		in string
		n  uint32
		ok bool
	}{
		{"1", 1, true}, {"443", 443, true}, {" 443 ", 443, true}, {"65535", 65535, true},
		{"0", 0, false}, {"65536", 0, false}, {"", 0, false}, {"4 43", 0, false}, {"+443", 0, false}, {"44x", 0, false},
	} {
		if n, ok := cascadePort(tc.in); ok != tc.ok || (ok && n != tc.n) {
			t.Errorf("port %q: %d %v, want %d %v", tc.in, n, ok, tc.n, tc.ok)
		}
	}
}
