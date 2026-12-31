// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html/template"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// unsavedBrowser is a logged-in server administrator after a Hub creation
// whose Flush failed: the global warning is on.
func unsavedBrowser(t *testing.T) (*env, *browser) {
	t.Helper()
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("Flush", 1)
	wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Sede", "online", "1")), "/hubs?notice=hubs.created")
	if !e.srv.unsaved() {
		t.Fatal("the warning is off")
	}
	return e, b
}

func saveNow(b *browser, back string) *httptest.ResponseRecorder {
	return b.post("/config/flush", url.Values{"csrf": {b.sessionCSRF()}, "back": {back}})
}

// The warning carries the "Save now" form, which leads back to the page
// without its one-shot notice.
func TestSaveNowButton(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := unsavedBrowser(t)
			b.cookies[LangCookie] = lang
			r := b.get("/hubs?notice=hubs.created")
			body := r.Body.String()
			if !unsavedShown(e, lang, r) {
				t.Fatal("no warning")
			}
			for _, want := range []string{
				`action="/config/flush"`,
				`name="back" value="/hubs"`,
				e.trLang(lang, "unsaved.save_now"),
			} {
				if !strings.Contains(body, want) && !strings.Contains(body, strings.ReplaceAll(want, "&", "&amp;")) {
					t.Errorf("warning lacks %s", want)
				}
			}
		})
	}
}

// A page rendered by a POST leads back to the page the POST belongs to
// (backPath), never to the POST itself.
func TestSaveNowBackFromPost(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("Flush", 1)
	e.fake.DropAfter("CreateHub")
	r := b.post("/hubs/new", hubForm(b, "name", "Altra", "online", "1"))
	if !unsavedShown(e, "en", r) {
		t.Fatal("the uncertain outcome page lacks the warning")
	}
	if !strings.Contains(r.Body.String(), `name="back" value="/hubs/new"`) {
		t.Errorf("back field of a POST page is not /hubs/new\n%s", r.Body.String())
	}
}

func TestSaveNowClearsWarning(t *testing.T) {
	e, b := unsavedBrowser(t)
	wantRedirect(t, saveNow(b, "/hubs"), "/hubs")
	if n := e.fake.MethodCount("Flush"); n != 2 {
		t.Errorf("Flush called %d times, want 2", n)
	}
	if e.srv.unsaved() || unsavedShown(e, "en", b.get("/hubs")) {
		t.Error("the warning is still on")
	}
	if flushFailures(e) != 1 {
		t.Errorf("%d config_flush events, want 1", flushFailures(e))
	}
}

func TestSaveNowFailureKeepsWarning(t *testing.T) {
	e, b := unsavedBrowser(t)
	e.fake.RefuseOnce("Flush", 1)
	wantRedirect(t, saveNow(b, "/hubs?notice=hubs.created"), "/hubs?flush=failed")
	if n := e.fake.MethodCount("Flush"); n != 2 {
		t.Errorf("Flush called %d times, want 2", n)
	}
	r := b.get("/hubs?flush=failed")
	if !unsavedShown(e, "en", r) {
		t.Error("the warning is off after a failed Save now")
	}
	wantBody(t, r, e.tr("unsaved.save_failed"))
	if !strings.Contains(r.Body.String(), `name="back" value="/hubs"`) {
		t.Error("the back field keeps the one-shot flush=failed")
	}
	if strings.Contains(b.get("/hubs").Body.String(), template.HTMLEscapeString(e.tr("unsaved.save_failed"))) {
		t.Error("the failure notice shows without flush=failed")
	}
	wantFlushFailed(t, e, "Flush")
	if flushFailures(e) != 2 {
		t.Errorf("%d config_flush events, want 2", flushFailures(e))
	}
	if _, ok := e.srv.d.Sessions.Get(b.cookies[SessionCookie]); !ok {
		t.Fatal("session destroyed")
	}
}

func TestSaveNowCSRF(t *testing.T) {
	e, b := unsavedBrowser(t)
	r := b.post("/config/flush", url.Values{"back": {"/hubs"}})
	if r.Code != 403 {
		t.Fatalf("status %d, want 403", r.Code)
	}
	if n := e.fake.MethodCount("Flush"); n != 1 {
		t.Errorf("Flush called %d times, want 1 (none for the forged request)", n)
	}
	if !e.srv.unsaved() {
		t.Error("the warning is off")
	}
}

func TestSaveNowBackValidated(t *testing.T) {
	e, b := unsavedBrowser(t)
	for _, back := range []string{
		"", "https://evil.example/", "//evil.example/hubs", "/\\evil.example", "/\t/evil.example",
		"javascript:alert(1)", "hubs", "/config/flush",
	} {
		wantRedirect(t, saveNow(b, back), "/dashboard")
	}
	if n := e.fake.MethodCount("Flush"); n != 9 {
		t.Errorf("Flush called %d times, want 9", n)
	}
	before := e.fake.MethodCount("Flush")
	// Escaped slashes and backslashes must never decode into a
	// protocol-relative or off-site Location, on success or on failure.
	for _, refuse := range []bool{false, true} {
		for _, back := range escapedBacks {
			if refuse {
				e.fake.RefuseOnce("Flush", 1)
			}
			r := saveNow(b, back)
			loc := r.Header().Get("Location")
			if r.Code != 303 || !sameOrigin(loc) {
				t.Errorf("back %q (refused %v): %d Location %q", back, refuse, r.Code, loc)
			}
		}
	}
	if n := e.fake.MethodCount("Flush") - before; n != 2*len(escapedBacks) {
		t.Errorf("Flush called %d times, want %d", n, 2*len(escapedBacks))
	}
	wantRedirect(t, saveNow(b, "/cascades/connection?hub=LAB&name=c1"), "/cascades/connection?hub=LAB&name=c1")
}

// The credential no longer works: the session ends, as for any other action.
func TestSaveNowUnauthorized(t *testing.T) {
	e, b := unsavedBrowser(t)
	e.fake.SetPassword("changed-password")
	wantRedirect(t, saveNow(b, "/hubs"), "/login?notice=session_expired")
	if _, ok := e.srv.d.Sessions.Get(b.cookies[SessionCookie]); ok {
		t.Error("session kept after a 401")
	}
	if !e.srv.unsaved() {
		t.Error("the warning is off")
	}
}

// The server is gone: the unreachable page, as for any other action.
func TestSaveNowUnreachable(t *testing.T) {
	e, b := unsavedBrowser(t)
	e.fake.Stop()
	t.Cleanup(e.fake.Start)
	wantRedirect(t, saveNow(b, "/hubs"), "/unreachable")
	if _, ok := e.srv.d.Sessions.Get(b.cookies[SessionCookie]); !ok {
		t.Error("session destroyed by an unreachable server")
	}
	if !e.srv.unsaved() {
		t.Error("the warning is off")
	}
}

// Without a session the request goes to the login page and sends no Flush.
func TestSaveNowNoSession(t *testing.T) {
	e, _ := listenerBrowser(t)
	before := e.fake.MethodCount("Flush")
	anon := e.browser()
	wantRedirect(t, anon.post("/config/flush", url.Values{"csrf": {"x"}, "back": {"/hubs"}}), "/login")
	if n := e.fake.MethodCount("Flush"); n != before {
		t.Errorf("Flush called %d times, want %d", n, before)
	}
}

// escapedBacks encode a slash or a backslash that would make the path
// protocol-relative once decoded.
var escapedBacks = []string{
	"/%2Fevil.example/x", "/%2fevil.example", "/%2F%2Fevil.example", "/%5Cevil.example",
	"/%2Fevil.example/x?notice=hubs.created",
}

// sameOrigin reports whether a Location stays on this site: a path that
// starts with a single slash, with no scheme and no backslash.
func sameOrigin(loc string) bool {
	return strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") && !strings.Contains(loc, "\\") && safeNext(loc) == loc
}

func TestSaveBack(t *testing.T) {
	for in, want := range map[string]string{
		"/hubs":                     "/hubs",
		"/hubs?notice=hubs.created": "/hubs",
		"/hubs?notice=hubs.deleted_bridges_left&n=1":    "/hubs",
		"/hubs?flush=failed":                            "/hubs",
		"/cascades/connection?hub=LAB&name=c1&notice=x": "/cascades/connection?hub=LAB&name=c1",
		"/%2Fevil.example/x":                            "/%2Fevil.example/x",
		"/%2Fevil.example/x?notice=a":                   "/%2Fevil.example/x",
		"/%2fevil.example":                              "/%2fevil.example",
		"/%2F%2Fevil.example":                           "/%2F%2Fevil.example",
		"/%5Cevil.example":                              "/%5Cevil.example",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		got := saveBack(u)
		if got != want {
			t.Errorf("saveBack(%q) = %q, want %q", in, got, want)
		}
		if !sameOrigin(got) {
			t.Errorf("saveBack(%q) = %q is not same-origin", in, got)
		}
	}
}

var langNextRe = regexp.MustCompile(`href="/lang\?l=en&amp;next=([^"]*)"`)

// The language switch does not carry the one-shot parameters either.
func TestLangNextDropsNotice(t *testing.T) {
	_, b := unsavedBrowser(t)
	for page, want := range map[string]string{
		"/hubs?notice=hubs.created":                  "/hubs",
		"/hubs?notice=hubs.deleted_bridges_left&n=1": "/hubs",
		"/hubs?flush=failed":                         "/hubs",
		"/dashboard":                                 "/dashboard",
	} {
		r := b.get(page)
		m := langNextRe.FindStringSubmatch(r.Body.String())
		if m == nil {
			t.Fatalf("%s: no language link (%d)", page, r.Code)
		}
		got, err := url.QueryUnescape(strings.ReplaceAll(m[1], "&amp;", "&"))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: language link next=%q, want %q", page, got, want)
		}
	}
}

// langNext is where the language switch of the page r leads back to.
func langNext(t *testing.T, r *httptest.ResponseRecorder) string {
	t.Helper()
	m := langNextRe.FindStringSubmatch(r.Body.String())
	if m == nil {
		t.Fatalf("no language link (%d)", r.Code)
	}
	got, err := url.QueryUnescape(strings.ReplaceAll(m[1], "&amp;", "&"))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The language switch of a page rendered by a POST leads back where its
// "Save now" does, the page the POST belongs to: the address of the POST has
// lost what its form carried (the Hub), and a GET of it is an error page.
func TestLangNextFromPost(t *testing.T) {
	t.Run("the new WireGuard client", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		r := wgNewPost(t, b)
		if r.Code != 200 {
			t.Fatalf("status %d", r.Code)
		}
		if got, want := langNext(t, r), clientsURL("DEFAULT"); got != want {
			t.Errorf("language link next=%q, want %q", got, want)
		}
	})
	t.Run("a form shown again", func(t *testing.T) {
		_, b := listenerBrowser(t)
		r := b.post("/hubs/new", hubForm(b, "name", "", "online", "1"))
		if got := langNext(t, r); got != "/hubs/new" {
			t.Errorf("language link next=%q, want /hubs/new (%d)", got, r.Code)
		}
	})
}
