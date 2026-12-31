// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// hubCascadeForm is the create form of a cascade in the Hub HQ.
func hubCascadeForm(b *browser, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	kv = append([]string{"hub", "HQ", "name", "to-rome"}, kv...)
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, formRequest(b, "/cascades/new", cascadeDefaults, nil, kv...))
	return rec
}

// hubGroup is the title of the sidebar group of the Hub hub, as the page has it.
func hubGroupTitle(hub string) string {
	return template.HTMLEscapeString("Virtual Hub: ") + "<bdi>" + hub + "</bdi>"
}

// The Virtual Hub Administrator manages the Cascade Connections of their own
// Hub: the list shows that Hub only, a cascade is created there with their
// credential and no Flush, and another Hub, in the query or in a form, is
// refused before any call to the server (Review Focus 2).
func TestCascadesHubAdmin(t *testing.T) {
	e := hubAdminEnv(t)
	seedCascade(t, e, "HQ", "to-milan", "vpn.milano.example", "SEDE")
	seedCascade(t, e, "Branch", "to-turin", "vpn.torino.example", "SEDE")
	b := e.browser()
	b.mustHubLogin()

	for _, target := range []string{"/cascades", "/cascades?hub=hq", "/cascades?hub=HQ"} {
		r := b.get(target)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: code %d\n%s", target, r.Code, r.Body.String())
		}
		body := r.Body.String()
		if !strings.Contains(body, "to-milan") || strings.Contains(body, "to-turin") || strings.Contains(body, "<bdi>Branch</bdi>") {
			t.Errorf("%s: the list is not HQ's alone\n%s", target, body)
		}
		if strings.Contains(body, `href="/hubs"`) {
			t.Errorf("%s: link to the server's list of Hubs\n%s", target, body)
		}
		side := sidebar(body)
		if !strings.Contains(side, hubGroupTitle("HQ")) || !strings.Contains(side, `<a href="/cascades?hub=HQ" aria-current="page">`) {
			t.Errorf("%s: sidebar\n%s", target, side)
		}
		wantBody(t, r, e.tr("hub.autosave_note"))
	}
	if r := b.get("/cascades/new"); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `<option value="HQ" selected>HQ</option>`) || strings.Contains(r.Body.String(), "Branch") {
		t.Fatalf("create tab: code %d\n%s", r.Code, r.Body.String())
	}
	r := b.get("/cascades/status?hub=hq&name=to-milan")
	if r.Code != http.StatusOK {
		t.Fatalf("status: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, "<h1><bdi>to-milan</bdi></h1>", "<dd><bdi>HQ</bdi></dd>")
	if strings.Contains(r.Body.String(), "<bdi>hq</bdi>") {
		t.Errorf("status: the Hub spelled as typed\n%s", r.Body.String())
	}
	if crumb := breadcrumb(r.Body.String()); !strings.Contains(crumb, e.tr("hub.crumb")+" / <bdi>HQ</bdi>") || strings.Contains(crumb, e.tr("nav.group.network")) {
		t.Errorf("status: breadcrumb %q", crumb)
	}

	// Create in HQ: with the Virtual Hub Administrator's credential, no Flush.
	flushes := e.fake.MethodCount("Flush")
	wantRedirect(t, hubCascadeForm(b), "/cascades/status?hub=HQ&name=to-rome&notice=cascades.created")
	if got := string(e.fake.LastParams("CreateLink")); !strings.Contains(got, `"HubName_Ex_str":"HQ"`) || !strings.Contains(got, `"HubName_str":"SEDE"`) {
		t.Errorf("CreateLink params %s", got)
	}
	if e.fake.LastAuthHub() != "HQ" {
		t.Errorf("CreateLink authenticated as Hub %q", e.fake.LastAuthHub())
	}
	if !auditLine(e, `"action":"cascade_created"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"object":"to-rome"`, `"result":"ok"`) {
		t.Errorf("no cascade_created line with the role\n%s", e.audit.String())
	}
	if n := e.fake.MethodCount("Flush"); n != flushes {
		t.Errorf("%d Flush after a write of the Virtual Hub Administrator", n-flushes)
	}
	// Online, then a save of a tab: the same role, no Flush.
	csrf := b.sessionCSRF()
	wantRedirect(t, b.post("/cascades/online", url.Values{"csrf": {csrf}, "hub": {"HQ"}, "name": {"to-rome"}, "online": {"1"}, "confirm": {""}}),
		"/cascades/status?hub=HQ&name=to-rome&notice=cascades.online_done")
	if !auditLine(e, `"action":"cascade_online"`, `"role":"hub_admin"`, `"hub":"HQ"`) {
		t.Errorf("no cascade_online line with the role\n%s", e.audit.String())
	}
	wantRedirect(t, b.post("/cascades/proxy", url.Values{"csrf": {csrf}, "name": {"to-rome"}, "proxy_type": {"direct"}}),
		"/cascades/proxy?hub=HQ&name=to-rome&notice=cascades.saved_online")
	if !auditLine(e, `"action":"cascade_saved"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"detail":"proxy"`) {
		t.Errorf("no cascade_saved line with the role\n%s", e.audit.String())
	}
	if n := e.fake.MethodCount("Flush"); n != flushes {
		t.Errorf("%d Flush after the writes of the Virtual Hub Administrator", n-flushes)
	}
	// A confirmation: the Hub in the breadcrumb, which keeps the link to the
	// list; no menu group of the server.
	r = b.post("/cascades/delete", url.Values{"csrf": {csrf}, "name": {"to-rome"}})
	if r.Code != http.StatusOK {
		t.Fatalf("confirmation: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, `name="hub" value="HQ"`)
	if crumb := breadcrumb(r.Body.String()); !strings.Contains(crumb, e.tr("hub.crumb")+` / <bdi>HQ</bdi> / <a href="/cascades">`) || strings.Contains(crumb, e.tr("nav.group.network")) {
		t.Errorf("confirmation: breadcrumb %q", crumb)
	}

	// Another Hub: refused before any call.
	for _, tc := range []struct {
		name string
		do   func() *httptest.ResponseRecorder
		code int
	}{
		{"list of another Hub", func() *httptest.ResponseRecorder { return b.get("/cascades?hub=Branch") }, 403},
		{"list of an unknown Hub", func() *httptest.ResponseRecorder { return b.get("/cascades?hub=OTHER") }, 403},
		{"status of another Hub", func() *httptest.ResponseRecorder { return b.get("/cascades/status?hub=OTHER&name=x") }, 403},
		{"tab of another Hub", func() *httptest.ResponseRecorder { return b.get("/cascades/connection?hub=Branch&name=to-turin") }, 403},
		{"create in another Hub", func() *httptest.ResponseRecorder { return hubCascadeForm(b, "hub", "OTHER") }, 403},
		{"create in Branch", func() *httptest.ResponseRecorder { return hubCascadeForm(b, "hub", "Branch") }, 403},
		{"delete in Branch", func() *httptest.ResponseRecorder {
			return b.post("/cascades/delete", url.Values{"csrf": {csrf}, "hub": {"Branch"}, "name": {"to-turin"}, "confirm": {"yes"}})
		}, 403},
		{"Hub in the query of a POST", func() *httptest.ResponseRecorder {
			return b.post("/cascades/delete?hub=Branch", url.Values{"csrf": {csrf}, "name": {"to-turin"}, "confirm": {"yes"}})
		}, 400},
		{"save in Branch", func() *httptest.ResponseRecorder {
			return b.post("/cascades/proxy", url.Values{"csrf": {csrf}, "hub": {"Branch"}, "name": {"to-turin"}, "proxy_type": {"direct"}})
		}, 403},
	} {
		before := e.fake.Requests()
		r := tc.do()
		if r.Code != tc.code {
			t.Fatalf("%s: code %d, want %d\n%s", tc.name, r.Code, tc.code, r.Body.String())
		}
		if n := e.fake.Requests(); n != before {
			t.Errorf("%s: %d requests to the server", tc.name, n-before)
		}
	}
	if links := e.fake.Links(); len(links) != 3 {
		t.Errorf("%d cascades, want 3", len(links))
	}
}

// With no_cascade the Virtual Hub Administrator sees the cascades and their
// pages, every action that changes one is disabled with the option named, and
// a write sent anyway is the server's 52 told with the option. The server
// administrator is not bound.
func TestCascadesNoCascade(t *testing.T) {
	e := hubAdminEnv(t)
	seedCascade(t, e, "HQ", "to-milan", "vpn.milano.example", "SEDE")
	e.fake.SetHubAdminOption("HQ", "no_cascade", 1)
	b := e.browser()
	b.mustHubLogin()
	reason := e.tr("hub.blocked_by", "no_cascade")
	disabled := `disabled aria-describedby="cascade-block"`
	for _, tc := range []struct {
		target string
		n      int // buttons disabled
	}{
		{"/cascades", 2},                               // online, delete
		{"/cascades/new", 1},                           // create
		{"/cascades/status?name=to-milan", 2},          // online, delete
		{"/cascades/connection?name=to-milan", 4},      // online, delete, rename, save
		{"/cascades/servercert?name=to-milan", 4},      // online, delete, save, upload
		{"/cascades/proxy?name=to-milan", 3},           // online, delete, save
		{"/cascades/advanced?hub=HQ&name=to-milan", 3}, // online, delete, save
		{"/cascades/policy?hub=HQ&name=to-milan", 3},   // online, delete, save
	} {
		r := b.get(tc.target)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: code %d\n%s", tc.target, r.Code, r.Body.String())
		}
		wantBody(t, r, reason, `id="cascade-block"`)
		if n := strings.Count(r.Body.String(), disabled); n != tc.n {
			t.Errorf("%s: %d disabled buttons, want %d\n%s", tc.target, n, tc.n, r.Body.String())
		}
	}
	if r := b.get("/cascades"); !strings.Contains(r.Body.String(), "to-milan") {
		t.Errorf("the list does not show the cascade\n%s", r.Body.String())
	}

	// Sent anyway: the server refuses with 52, the page names the option.
	csrf := b.sessionCSRF()
	denied := e.tr("hub.denied_option", "no_cascade")
	for _, tc := range []struct {
		name, method string
		do           func() *httptest.ResponseRecorder
	}{
		{"online", "SetLinkOnline", func() *httptest.ResponseRecorder {
			return b.post("/cascades/online", url.Values{"csrf": {csrf}, "hub": {"HQ"}, "name": {"to-milan"}, "online": {"1"}, "confirm": {""}})
		}},
		{"delete", "DeleteLink", func() *httptest.ResponseRecorder {
			return b.post("/cascades/delete", url.Values{"csrf": {csrf}, "hub": {"HQ"}, "name": {"to-milan"}, "confirm": {"yes"}})
		}},
		{"rename", "RenameLink", func() *httptest.ResponseRecorder {
			return b.post("/cascades/rename", url.Values{"csrf": {csrf}, "hub": {"HQ"}, "name": {"to-milan"}, "new_name": {"to-milano"}})
		}},
		{"save", "SetLink", func() *httptest.ResponseRecorder {
			return b.post("/cascades/proxy", url.Values{"csrf": {csrf}, "hub": {"HQ"}, "name": {"to-milan"}, "proxy_type": {"direct"}})
		}},
		{"create", "CreateLink", func() *httptest.ResponseRecorder { return hubCascadeForm(b) }},
	} {
		before := e.fake.MethodCount(tc.method)
		r := tc.do()
		if r.Code != http.StatusForbidden {
			t.Fatalf("%s: code %d\n%s", tc.name, r.Code, r.Body.String())
		}
		wantBody(t, r, denied)
		if e.fake.MethodCount(tc.method) != before+1 {
			t.Errorf("%s: %s not sent once", tc.name, tc.method)
		}
		if !auditLine(e, `"role":"hub_admin"`, `"method":"`+tc.method+`"`, `"result":"refused"`) {
			t.Errorf("%s: no refused audit line\n%s", tc.name, e.audit.String())
		}
	}
	if links := e.fake.Links(); len(links) != 1 || links[0].Online || links[0].Config.AccountName != "to-milan" {
		t.Errorf("cascades changed: %+v", links)
	}

	// The server administrator: nothing disabled, the options not read.
	server := e.browser()
	server.mustLogin(adminPassword)
	reads := e.fake.MethodCount("GetHubAdminOptions")
	for _, target := range []string{"/cascades", "/cascades?hub=HQ", "/cascades/status?hub=HQ&name=to-milan", "/cascades/connection?hub=HQ&name=to-milan"} {
		r := server.get(target)
		if r.Code != http.StatusOK {
			t.Fatalf("server %s: code %d", target, r.Code)
		}
		if body := r.Body.String(); strings.Contains(body, "disabled") || strings.Contains(body, "cascade-block") {
			t.Errorf("server %s: something disabled\n%s", target, body)
		}
	}
	if n := e.fake.MethodCount("GetHubAdminOptions"); n != reads {
		t.Errorf("the server administrator's pages read the Admin Options %d times", n-reads)
	}
}

// The server administrator sees the group of the Hub on the pages of one
// cascade, with Cascade Connection current, and on the list filtered on a Hub
// that exists (spelled as the server does); the general list has no such
// group.
func TestCascadesServerNav(t *testing.T) {
	e := hubAdminEnv(t)
	seedCascade(t, e, "HQ", "x", "vpn.milano.example", "SEDE")
	seedCascade(t, e, "Branch", "y", "vpn.torino.example", "SEDE")
	b := e.browser()
	b.mustLogin(adminPassword)
	group := hubGroupTitle("HQ")

	for _, target := range []string{"/cascades/status?hub=HQ&name=x", "/cascades/proxy?hub=HQ&name=x"} {
		r := b.get(target)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: code %d\n%s", target, r.Code, r.Body.String())
		}
		side := sidebar(r.Body.String())
		if !strings.Contains(side, group) || !strings.Contains(side, `<a href="/cascades?hub=HQ" aria-current="true">`) {
			t.Errorf("%s: no Hub group with Cascade Connection current\n%s", target, side)
		}
		if n := strings.Count(side, "aria-current"); n != 1 {
			t.Errorf("%s: %d current items\n%s", target, n, side)
		}
		// The links of stage 4b are unchanged: back to the general list.
		if crumb := breadcrumb(r.Body.String()); !strings.Contains(crumb, e.tr("nav.group.network")+` / <a href="/cascades">`) {
			t.Errorf("%s: breadcrumb %q", target, crumb)
		}
	}
	// A confirmation of an action on a cascade is a page of that Hub too.
	r := b.post("/cascades/delete", url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "name": {"x"}})
	if r.Code != http.StatusOK || !strings.Contains(sidebar(r.Body.String()), group) {
		t.Errorf("confirmation: code %d\n%s", r.Code, sidebar(r.Body.String()))
	}

	r = b.get("/cascades")
	if side := sidebar(r.Body.String()); strings.Contains(side, "<bdi>") || !strings.Contains(side, `<a href="/cascades" aria-current="page">`) {
		t.Errorf("general list: sidebar\n%s", side)
	}
	wantBody(t, r, "<bdi>x</bdi>", "<bdi>y</bdi>")

	// The list filtered on a Hub: its cascades, the group with the server's spelling.
	r = b.get("/cascades?hub=hq")
	if r.Code != http.StatusOK {
		t.Fatalf("filtered list: code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	if !strings.Contains(body, "<bdi>x</bdi>") || strings.Contains(body, "<bdi>y</bdi>") {
		t.Errorf("filtered list is not HQ's alone\n%s", body)
	}
	if side := sidebar(body); !strings.Contains(side, group) || strings.Contains(side, "<bdi>hq</bdi>") {
		t.Errorf("filtered list: sidebar\n%s", side)
	}
	if tab := tabTag(body, "/cascades/new?hub=HQ"); tab == "" {
		t.Errorf("filtered list: the create tab loses the Hub\n%s", body)
	}
	if r := b.get("/cascades/new?hub=HQ"); !strings.Contains(r.Body.String(), `<option value="HQ" selected>HQ</option>`) || strings.Contains(r.Body.String(), `<option value="Branch"`) {
		t.Errorf("filtered create tab\n%s", r.Body.String())
	}

	// A Hub that is not there: not found, no group with the name typed.
	r = b.get("/cascades?hub=GHOST")
	if r.Code != http.StatusNotFound {
		t.Fatalf("GHOST: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hub.not_found"))
	if side := sidebar(r.Body.String()); strings.Contains(side, "GHOST") {
		t.Errorf("GHOST: sidebar\n%s", side)
	}
}

// On a server that is not stand-alone the Virtual Hub Administrator's list of
// cascades still names their Hub: the breadcrumb, the menu group and the note
// on saving the configuration.
func TestCascadesNotStandaloneHubAdmin(t *testing.T) {
	e := hubAdminEnv(t)
	b := e.browser()
	b.mustHubLogin()
	e.fake.SetServerType(rpcapi.ServerTypeFarmController)
	r := b.get("/cascades")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("cascades.not_standalone"), e.tr("hub.autosave_note"))
	if crumb := breadcrumb(r.Body.String()); !strings.Contains(crumb, e.tr("hub.crumb")+" / <bdi>HQ</bdi> / ") {
		t.Errorf("breadcrumb %q", crumb)
	}
	if side := sidebar(r.Body.String()); !strings.Contains(side, hubGroupTitle("HQ")) {
		t.Errorf("sidebar\n%s", side)
	}
	// A Cluster Member refuses every Virtual Hub Administrator: the session
	// opened before the server became one ends at its next request.
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	wantRedirect(t, b.get("/cascades"), "/login?notice="+noticeSessionExpired)
}
