// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"fmt"
	"html/template"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// sidebar is the sidebar menu of a page, or "".
func sidebar(body string) string {
	return regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(body)
}

// breadcrumb is the breadcrumb of a page, or "".
func breadcrumb(body string) string {
	return regexp.MustCompile(`(?s)<p class="breadcrumb">.*?</p>`).FindString(body)
}

// The Virtual Hub Administrator reaches their own Hub only, whichever way its
// name is spelled, and another one is refused before any call to the server;
// the server administrator reaches any Hub that exists.
func TestHubSectionAccess(t *testing.T) {
	e := hubAdminEnv(t)
	hub := e.browser()
	hub.mustHubLogin()
	for _, target := range []string{"/hub/status", "/hub/status?hub=hq", "/hub/status?hub=HQ"} {
		r := hub.get(target)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: code %d\n%s", target, r.Code, r.Body.String())
		}
		wantBody(t, r, "<h1><bdi>HQ</bdi></h1>")
		if strings.Contains(r.Body.String(), "<bdi>hq</bdi>") {
			t.Errorf("%s: the page spells the Hub as typed\n%s", target, r.Body.String())
		}
		if got := string(e.fake.LastParams("GetHubStatus")); !strings.Contains(got, `"HubName_str":"HQ"`) {
			t.Errorf("%s: GetHubStatus params %s", target, got)
		}
	}
	for target, want := range map[string]int{
		"/hub/status?hub=Branch":             http.StatusForbidden,
		"/hub/status?hub=OTHER":              http.StatusForbidden,
		"/hub/status?hub=%EF%BC%A8%EF%BC%B1": http.StatusForbidden, // fullwidth ＨＱ
		"/hub/status?hub=HQ%E2%80%8B":        http.StatusForbidden, // HQ and a zero-width space
		"/hub/status?hub=H%C2%ADQ":           http.StatusForbidden, // soft hyphen
		"/hub/status?hub=HQ&hub=Branch":      http.StatusBadRequest,
		"/hub/status?hub=HQ&hub=HQ":          http.StatusBadRequest,
		"/hub/status?hub=":                   http.StatusBadRequest,
	} {
		before := e.fake.Requests()
		r := hub.get(target)
		if r.Code != want {
			t.Fatalf("%s: code %d, want %d\n%s", target, r.Code, want, r.Body.String())
		}
		if want == http.StatusForbidden {
			wantBody(t, r, e.tr("error.forbidden"))
		}
		if n := e.fake.Requests(); n != before {
			t.Errorf("%s: %d requests to the server", target, n-before)
		}
	}

	server := e.browser()
	server.mustLogin(adminPassword)
	for _, target := range []string{"/hub/status?hub=HQ", "/hub/status?hub=hq"} {
		r := server.get(target)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: code %d\n%s", target, r.Code, r.Body.String())
		}
		wantBody(t, r, "<h1><bdi>HQ</bdi></h1>")
	}
	if r := server.get("/hub/status?hub=Branch"); r.Code != http.StatusOK {
		t.Fatalf("Branch: code %d", r.Code)
	}
	r := server.get("/hub/status?hub=GHOST")
	if r.Code != http.StatusNotFound {
		t.Fatalf("GHOST: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hub.not_found"), `href="/hubs"`)
	if side := sidebar(r.Body.String()); strings.Contains(side, "GHOST") || !strings.Contains(side, `href="/hubs"`) {
		t.Errorf("GHOST: sidebar\n%s", side)
	}
	for _, target := range []string{"/hub/status", "/hub/status?hub="} {
		before := e.fake.Requests()
		if r := server.get(target); r.Code != http.StatusBadRequest {
			t.Fatalf("%s: code %d", target, r.Code)
		}
		if n := e.fake.Requests(); n != before {
			t.Errorf("%s: %d requests to the server", target, n-before)
		}
	}
}

// requireHubAccess reads the Hub of a POST from its body alone: a hub in the
// query is refused, and so is a multipart body nobody parsed before the guard.
// The handlers of the section take the Hub only from hubFrom (or d.Hub after
// loadHubPage), never from r.FormValue, which would merge in the query.
func TestRequireHubAccessForm(t *testing.T) {
	e := hubAdminEnv(t)
	hubSess := e.srv.d.Sessions.CreateWithHub(rpc.Credential{Username: "hq", Password: hubPassword}, "HQ", "en")
	serverSess := e.srv.d.Sessions.Create(rpc.Credential{Password: adminPassword}, "en")
	urlenc := func(body string) (string, string) { return "application/x-www-form-urlencoded", body }
	multi := func(fields ...string) (string, string) {
		var buf strings.Builder
		mw := multipart.NewWriter(&buf)
		for i := 0; i < len(fields); i += 2 {
			_ = mw.WriteField(fields[i], fields[i+1])
		}
		_ = mw.Close()
		return mw.FormDataContentType(), buf.String()
	}
	for _, tc := range []struct {
		name     string
		sess     *Session
		query    string
		ctype    string
		body     string
		parse    bool // the multipart body is parsed before the guard
		code     int
		wantName string
	}{
		{name: "same Hub other case", sess: hubSess, code: 204, wantName: "HQ"},
		{name: "no hub", sess: hubSess, code: 204, wantName: "HQ"},
		{name: "empty hub", sess: hubSess, code: 400},
		{name: "other Hub", sess: hubSess, code: 403},
		{name: "repeated hub", sess: hubSess, code: 400},
		{name: "other Hub in the query", sess: hubSess, query: "?hub=OTHER", code: 400},
		{name: "other Hub in the query, own in the body", sess: hubSess, query: "?hub=OTHER", code: 400},
		{name: "own Hub in the query", sess: hubSess, query: "?hub=HQ", code: 400},
		{name: "multipart not parsed", sess: hubSess, code: 400},
		{name: "multipart parsed, other Hub", sess: hubSess, parse: true, code: 403},
		{name: "multipart parsed, own Hub", sess: hubSess, parse: true, code: 204, wantName: "HQ"},
		{name: "server, Hub in the body", sess: serverSess, code: 204, wantName: "Branch"},
		{name: "server, no hub", sess: serverSess, code: 400},
		{name: "server, Hub in the query", sess: serverSess, query: "?hub=Branch", code: 400},
	} {
		ctype, body := urlenc(map[string]string{
			"same Hub other case":    "hub=hq",
			"no hub":                 "x=1",
			"empty hub":              "hub=",
			"other Hub":              "hub=OTHER",
			"repeated hub":           "hub=hq&hub=hq",
			"other Hub in the query": "x=1",
			"other Hub in the query, own in the body": "hub=hq",
			"own Hub in the query":                    "hub=HQ",
			"server, Hub in the body":                 "hub=Branch",
			"server, no hub":                          "x=1",
			"server, Hub in the query":                "x=1",
		}[tc.name])
		switch tc.name {
		case "multipart not parsed", "multipart parsed, other Hub":
			ctype, body = multi("hub", "OTHER")
		case "multipart parsed, own Hub":
			ctype, body = multi("hub", "hq")
		}
		called, got := false, ""
		h := e.srv.requireHubAccess(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called, got = true, hubFrom(r.Context()).Name
			w.WriteHeader(http.StatusNoContent)
		}))
		req := httptest.NewRequest(http.MethodPost, "/hub/settings"+tc.query, strings.NewReader(body))
		req.Header.Set("Content-Type", ctype)
		req = req.WithContext(withSession(req.Context(), tc.sess))
		if tc.parse {
			if err := req.ParseMultipartForm(1 << 20); err != nil {
				t.Fatal(err)
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code || got != tc.wantName || called != (tc.code == 204) {
			t.Errorf("%s: code %d name %q called %v, want %d %q", tc.name, rec.Code, got, called, tc.code, tc.wantName)
		}
	}
}

// A GetHub reply that names another Hub, or none, is malformed: the page does
// not go on with it.
func TestHubGetHubNameChecked(t *testing.T) {
	for _, name := range []string{"", "Branch", "HQX"} {
		t.Run(name, func(t *testing.T) {
			e := hubAdminEnv(t)
			b := e.browser()
			b.mustLogin(adminPassword)
			e.fake.ReplyOnce("GetHub", rpcapi.CreateHub{HubName: name})
			r := b.get("/hub/status?hub=HQ")
			if r.Code != http.StatusBadGateway {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("error.upstream"))
			if !strings.Contains(e.audit.String(), `"msg":"rpc reply malformed","method":"GetHub"`) {
				t.Errorf("no malformed log line\n%s", e.audit.String())
			}
			if n := e.fake.MethodCount("GetHubAdminOptions") + e.fake.MethodCount("GetHubStatus"); n != 0 {
				t.Errorf("%d calls after the malformed reply", n)
			}
		})
	}
}

// The server administrator sees the Hub's group under their own on the pages
// of the section only; the Virtual Hub Administrator sees only it.
func TestHubNav(t *testing.T) {
	e := hubAdminEnv(t)
	server := e.browser()
	server.mustLogin(adminPassword)
	group := template.HTMLEscapeString("Virtual Hub: ") + "<bdi>HQ</bdi>"

	r := server.get("/hub/status?hub=hq")
	side := sidebar(r.Body.String())
	for _, want := range []string{
		e.tr("nav.group.server"), e.tr("nav.group.network"), group,
		`<a href="/hub/status?hub=HQ" aria-current="page">`,
		`<a href="/hub/properties?hub=HQ">`, `<a href="/cascades?hub=HQ">`,
		`<a href="/cascades">`, `<a href="/dashboard">`,
	} {
		if !strings.Contains(side, want) {
			t.Errorf("server sidebar lacks %q\n%s", want, side)
		}
	}
	if n := strings.Count(side, "aria-current"); n != 1 {
		t.Errorf("server sidebar: %d current items\n%s", n, side)
	}
	crumb := breadcrumb(r.Body.String())
	if want := `<a href="/hubs">` + e.tr("hub.crumb") + `</a> / <bdi>HQ</bdi> / ` + e.tr("nav.hub_status"); !strings.Contains(crumb, want) {
		t.Errorf("server breadcrumb %q, want %q", crumb, want)
	}
	if side := sidebar(server.get("/hubs").Body.String()); strings.Contains(side, "/hub/status") || strings.Contains(side, "<bdi>") {
		t.Errorf("Hub group on /hubs\n%s", side)
	}

	hub := e.browser()
	hub.mustHubLogin()
	r = hub.get("/hub/status")
	side = sidebar(r.Body.String())
	if n := strings.Count(side, `class="nav-group"`); n != 1 {
		t.Errorf("Virtual Hub Administrator sidebar has %d groups\n%s", n, side)
	}
	if !strings.Contains(side, group) || !strings.Contains(side, `<a href="/hub/status?hub=HQ" aria-current="page">`) {
		t.Errorf("Virtual Hub Administrator sidebar\n%s", side)
	}
	for _, server := range []string{`href="/dashboard"`, `href="/server/`, `href="/hubs"`, `href="/bridges"`, `href="/l3switches"`, `href="/cascades"`} {
		if strings.Contains(side, server) {
			t.Errorf("Virtual Hub Administrator sidebar links %s\n%s", server, side)
		}
	}
	crumb = breadcrumb(r.Body.String())
	if want := e.tr("hub.crumb") + ` / <bdi>HQ</bdi> / ` + e.tr("nav.hub_status"); !strings.Contains(crumb, want) || strings.Contains(crumb, "<a ") {
		t.Errorf("Virtual Hub Administrator breadcrumb %q, want %q without links", crumb, want)
	}
	// On a server page, which is forbidden, the menu is still the Hub's.
	if side := sidebar(hub.get("/server/listeners").Body.String()); !strings.Contains(side, group) || strings.Contains(side, "aria-current") {
		t.Errorf("Virtual Hub Administrator sidebar on a forbidden page\n%s", side)
	}
}

// The Status page shows what GetHubStatus reports; the note about saving is
// for the Virtual Hub Administrator only.
func TestHubStatus(t *testing.T) {
	e := hubAdminEnv(t)
	created := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	login := time.Date(2026, 11, 12, 13, 14, 15, 0, time.UTC)
	comm := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	e.fake.SetHubTimes("HQ", created, login)
	e.fake.SetHubStatus("HQ", rpcapi.HubStatus{
		NumSessions: 701, NumSessionsClient: 702, NumSessionsBridge: 703,
		NumUsers: 704, NumGroups: 705, NumAccessLists: 706, NumMacTables: 707, NumIpTables: 708, NumLogin: 709,
		SecureNATEnabled: true,
		SendUnicastBytes: 1536, SendUnicastCount: 710, SendBroadcastBytes: 3 << 20, SendBroadcastCount: 711,
		RecvUnicastBytes: 512, RecvUnicastCount: 712, RecvBroadcastBytes: 5 << 30, RecvBroadcastCount: 713,
		LastCommTime: rpcapi.Time{Time: comm},
	})
	hub := e.browser()
	hub.mustHubLogin()
	server := e.browser()
	server.mustLogin(adminPassword)
	note := e.tr("hub.autosave_note")
	for _, b := range []*browser{hub, server} {
		r := b.get("/hub/status?hub=HQ")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, "701", "702", "703", "704", "705", "706", "707", "708", "709", "710", "711", "712", "713",
			"1.5 KiB", "512 B", "3.0 MiB", "5.0 GiB",
			"2026-03-04 05:06:07 UTC", "2026-11-12 13:14:15 UTC", "2026-12-01 02:03:04 UTC",
			e.tr("hub.online"), e.tr("hub.securenat_on"), `href="/hub/properties?hub=HQ"`)
		body := r.Body.String()
		hasNote := strings.Contains(body, note) || strings.Contains(body, template.HTMLEscapeString(note))
		if hasNote != (b == hub) {
			t.Errorf("autosave note shown=%v for the Virtual Hub Administrator=%v", hasNote, b == hub)
		}
		if strings.Contains(strings.SplitN(body, `<main class="content"`, 2)[1], "<form") {
			t.Error("the Status page has a form")
		}
	}
	// An offline Hub, SecureNAT off, nobody logged in yet.
	e.fake.SetHubs("Lab")
	e.fake.SetHubTimes("Lab", created, time.Time{})
	if _, err := e.srv.d.API.SetHubOnline(t.Context(), rpc.Credential{Password: adminPassword}, rpcapi.SetHubOnline{HubName: "Lab", Online: false}); err != nil {
		t.Fatal(err)
	}
	r := server.get("/hub/status?hub=Lab")
	wantBody(t, r, e.tr("hub.offline"), e.tr("hub.securenat_off"), e.tr("hub.never"))
	if e.fake.MethodCount("Flush") != 0 {
		t.Error("a read flushed")
	}
}

// A Virtual Hub Administrator whose Hub is deleted, or whose password changes,
// while they are signed in: the next page closes the session as expired.
func TestHubSessionGone(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(e *env)
	}{
		{"deleted", func(e *env) { e.fake.SetHubs("Branch") }},
		{"password", func(e *env) { e.fake.SetHubPassword("HQ", "another one") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := hubAdminEnv(t)
			b := e.browser()
			b.mustHubLogin()
			id := b.cookies[SessionCookie]
			tc.change(e)
			wantRedirect(t, b.get("/hub/status"), "/login?notice=session_expired")
			if _, ok := b.cookies[SessionCookie]; ok {
				t.Error("session cookie not cleared")
			}
			if _, ok := e.srv.d.Sessions.Get(id); ok {
				t.Error("session not destroyed")
			}
			if !auditLine(e, `"action":"session_expired_unauthorized"`, `"role":"hub_admin"`, `"hub":"HQ"`) {
				t.Errorf("no session_expired_unauthorized line\n%s", e.audit.String())
			}
			if e.fake.MethodCount("Flush") != 0 {
				t.Error("Flush called")
			}
			// Spec 5.1: the login page says why.
			wantBody(t, b.get("/login?notice=session_expired"), e.tr("login.session_expired"))
		})
	}
}

// Every row of the list of Virtual Hubs leads to the Hub's section, by its name
// and by the Manage action.
func TestHubsManageLink(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "R&D")
	body := b.get("/hubs").Body.String()
	for _, h := range []struct{ name, href string }{{"DEFAULT", "/hub/status?hub=DEFAULT"}, {"R&amp;D", "/hub/status?hub=R%26D"}} {
		if !strings.Contains(body, `<a href="`+h.href+`"><strong><bdi>`+h.name+`</bdi></strong></a>`) {
			t.Errorf("no name link for %s\n%s", h.name, body)
		}
		if !strings.Contains(body, `<a class="btn link sm" href="`+h.href+`">`+e.tr("hubs.manage")+`</a>`) {
			t.Errorf("no Manage action for %s\n%s", h.name, body)
		}
	}
	// A cluster member has no Hub section: GetHub answers 46 there.
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	if body := b.get("/hubs").Body.String(); strings.Contains(body, "/hub/status") || strings.Contains(body, e.tr("hubs.manage")) {
		t.Errorf("Hub section links on a cluster member\n%s", body)
	}
}

// hubReq is a request of the section for hub, as RequireSession and
// requireHubAccess leave it: the session and the Hub in the context, for the
// helpers that answer on their own.
func hubReq(sess *Session, hub string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/hub/status", nil)
	ctx := context.WithValue(r.Context(), ctxKey{}, sess)
	return r.WithContext(context.WithValue(ctx, hubCtxKey{}, &hubCtx{Name: hub}))
}

// openHubPage, hubGone and hubReadErr answer, once, a Hub that is not there or
// a read that failed, and say whether the handler has to stop.
func TestHubHelpers(t *testing.T) {
	e := hubAdminEnv(t)
	b := e.browser()
	b.mustLogin(adminPassword)
	sess := b.session()

	t.Run("openHubPage found", func(t *testing.T) {
		r, w := hubReq(sess, "hq"), httptest.NewRecorder()
		var d hubPage
		if !e.srv.openHubPage(w, r, sess, &d) {
			t.Fatalf("false, the page was answered: %d\n%s", w.Code, w.Body.String())
		}
		if d.Hub != "HQ" || hubFrom(r.Context()).Name != "HQ" {
			t.Errorf("Hub %q, context %q", d.Hub, hubFrom(r.Context()).Name)
		}
		if w.Body.Len() != 0 {
			t.Errorf("wrote %q", w.Body.String())
		}
	})
	t.Run("openHubPage vanished", func(t *testing.T) {
		r, w := hubReq(sess, "GHOST"), httptest.NewRecorder()
		var d hubPage
		if e.srv.openHubPage(w, r, sess, &d) {
			t.Fatal("true for a Hub that is not there")
		}
		if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), e.tr("hub.not_found")) {
			t.Errorf("code %d\n%s", w.Code, w.Body.String())
		}
		if got := hubFrom(r.Context()).Name; got != "" {
			t.Errorf("context still names the Hub %q", got)
		}
	})
	t.Run("openHubPage read failed", func(t *testing.T) {
		e.fake.RefuseOnce("GetHub", 1)
		r, w := hubReq(sess, "HQ"), httptest.NewRecorder()
		var d hubPage
		if e.srv.openHubPage(w, r, sess, &d) {
			t.Fatal("true for a failed read")
		}
		if w.Code == http.StatusOK || w.Code == http.StatusNotFound || w.Body.Len() == 0 {
			t.Errorf("code %d\n%s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), e.tr("hub.not_found")) {
			t.Errorf("a failed read is not a vanished Hub\n%s", w.Body.String())
		}
	})
	t.Run("hubReadErr vanished", func(t *testing.T) {
		r, w := hubReq(sess, "HQ"), httptest.NewRecorder()
		setHubName(r.Context(), "HQ")
		if !e.srv.hubReadErr(w, r, sess, "GetHubStatus", 0, &rpc.APIError{Code: errHubNotFound}) {
			t.Fatal("false for an error")
		}
		if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), e.tr("hub.not_found")) {
			t.Errorf("code %d\n%s", w.Code, w.Body.String())
		}
		if got := hubFrom(r.Context()).Name; got != "" {
			t.Errorf("context still names the Hub %q", got)
		}
		if side := sidebar(w.Body.String()); !strings.Contains(side, `href="/hubs"`) || strings.Contains(side, "HQ") || strings.Contains(side, "/hub/status") {
			t.Errorf("the Hub's menu is still there\n%s", side)
		}
	})
	t.Run("hubReadErr other error", func(t *testing.T) {
		r, w := hubReq(sess, "HQ"), httptest.NewRecorder()
		if !e.srv.hubReadErr(w, r, sess, "GetHubStatus", 0, &rpc.APIError{Code: 1}) {
			t.Fatal("false for an error")
		}
		if w.Code == http.StatusOK || w.Code == http.StatusNotFound || w.Body.Len() == 0 {
			t.Errorf("code %d\n%s", w.Code, w.Body.String())
		}
		if got := hubFrom(r.Context()).Name; got != "HQ" {
			t.Errorf("context lost the Hub: %q", got)
		}
	})
	t.Run("hubReadErr nil", func(t *testing.T) {
		r, w := hubReq(sess, "HQ"), httptest.NewRecorder()
		if e.srv.hubReadErr(w, r, sess, "GetHubStatus", 0, nil) {
			t.Error("true for no error")
		}
		if w.Code != http.StatusOK || w.Body.Len() != 0 || len(w.Header()) != 0 {
			t.Errorf("wrote: code %d header %v body %q", w.Code, w.Header(), w.Body.String())
		}
	})
	t.Run("hubGone", func(t *testing.T) {
		r, w := hubReq(sess, "HQ"), httptest.NewRecorder()
		if e.srv.hubGone(w, r, sess, &rpc.APIError{Code: 1}) || w.Body.Len() != 0 {
			t.Error("another error is not a vanished Hub")
		}
		if !e.srv.hubGone(w, r, sess, fmt.Errorf("wrapped: %w", &rpc.APIError{Code: errHubNotFound})) || w.Code != http.StatusNotFound {
			t.Errorf("code %d", w.Code)
		}
	})
}
