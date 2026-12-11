// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
)

func testRenderer(t *testing.T) Renderer {
	t.Helper()
	layout, err := fs.ReadFile(assetsFS, "assets/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	tpls := fstest.MapFS{
		"layout.html": {Data: layout},
		"test.html":   {Data: []byte(`{{define "content"}}<p id="c">{{.Data}}</p>{{end}}`)},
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
	return r.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestRenderAnonymousPage(t *testing.T) {
	r := testRenderer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/login", nil)
	req.Header.Set("Accept-Language", "it")
	r.Page(rec, req, "test", "<b>x</b>")
	body := rec.Body.String()

	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, want := range []string{
		`<html lang="it">`,
		`<meta name="htmx-config" content='{"mode":"same-origin","implicitInheritance":false,"includeIndicatorCSS":false,"history":false,"noSwap":[204,304,"4xx","5xx"]}'>`,
		`<script src="/static/htmx.min.js"></script>`,
		`<script src="/static/app.js" defer></script>`,
		`<div id="busy" class="busy-veil" hidden aria-hidden="true"><div class="busy-box"><span class="spinner"></span>Operazione in corso…</div></div>`,
		`<p id="busy-status" class="sr-only" aria-live="polite" data-text="Operazione in corso…"></p>`,
		`href="/static/app.css"`,
		`/lang?l=en`, `/lang?l=it`,
		`<p id="c">&lt;b&gt;x&lt;/b&gt;</p>`, // data is escaped
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q\n%s", want, body)
		}
	}
	if strings.Contains(body, "hx-headers") || strings.Contains(body, `action="/logout"`) {
		t.Errorf("anonymous page must have no hx-headers and no logout form:\n%s", body)
	}
	if !strings.Contains(body, `class="bare"`) {
		t.Errorf("anonymous page lacks the bare frame:\n%s", body)
	}
	for _, unwanted := range []string{`id="sidebar"`, `id="nav-toggle"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("anonymous page must not contain %s:\n%s", unwanted, body)
		}
	}
	if strings.Contains(body, "!") && regexp.MustCompile(`![a-z.]+!`).MatchString(body) {
		t.Errorf("missing catalog key in layout:\n%s", body)
	}
}

func TestRenderCSPCompatible(t *testing.T) {
	r := testRenderer(t)
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	s := st.Create(rpc.Credential{}, "en")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil).WithContext(withSession(httptest.NewRequest("GET", "/", nil).Context(), s))
	r.Page(rec, req, "test", "x")
	body := rec.Body.String()

	if m := regexp.MustCompile(`(?is)<script\b[^>]*>`).FindAllString(body, -1); len(m) != 2 || !strings.Contains(m[0], `src="/static/htmx.min.js"`) || !strings.Contains(m[1], `src="/static/app.js"`) {
		t.Errorf("only the external htmx and app scripts are allowed, got %v", m)
	}
	if regexp.MustCompile(`(?is)<script[^>]*>[^<]`).MatchString(body) {
		t.Error("inline script content")
	}
	if regexp.MustCompile(`(?is)<style\b`).MatchString(body) {
		t.Error("inline <style>")
	}
	if regexp.MustCompile(`(?is)<[^>]+\sstyle\s*=`).MatchString(body) {
		t.Error("inline style attribute")
	}
	if regexp.MustCompile(`(?is)<[^>]+\son[a-z]+\s*=`).MatchString(body) {
		t.Error("inline on* event handler")
	}
	if strings.Contains(body, "javascript:") {
		t.Error("javascript: URL")
	}
}

func TestRenderAuthenticatedPage(t *testing.T) {
	r := testRenderer(t)
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	s := st.Create(rpc.Credential{Password: "topsecret"}, "en")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req = req.WithContext(withSession(req.Context(), s))
	r.Page(rec, req, "test", "x")
	body := rec.Body.String()

	// html/template escapes the quotes of the attribute value as &#34;.
	wantHdr := `hx-headers:inherited='{&#34;X-CSRF-Token&#34;:&#34;` + s.CSRF + `&#34;}'`
	if !strings.Contains(body, wantHdr) {
		t.Errorf("missing %s in\n%s", wantHdr, body)
	}
	if !strings.Contains(body, `action="/logout"`) || !strings.Contains(body, `name="csrf" value="`+s.CSRF+`"`) {
		t.Errorf("missing logout form with csrf field:\n%s", body)
	}
	if strings.Contains(body, "topsecret") || strings.Contains(body, s.ID) {
		t.Error("page leaks credentials or session id")
	}
}

func serverSessionRequest(t *testing.T, path string) (*http.Request, *Session) {
	t.Helper()
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	s := st.Create(rpc.Credential{}, "en")
	req := httptest.NewRequest("GET", path, nil)
	return req.WithContext(withSession(req.Context(), s)), s
}

func TestRenderSessionFrame(t *testing.T) {
	r := testRenderer(t).WithHost("vpn01.test")
	req, _ := serverSessionRequest(t, "/server/listeners")
	rec := httptest.NewRecorder()
	r.Page(rec, req, "test", "x")
	body := rec.Body.String()

	i := strings.Index(body, "<body")
	if i < 0 {
		t.Fatalf("no <body>:\n%s", body)
	}
	first := regexp.MustCompile(`<(a|input|button|select|textarea)\b[^>]*>`).FindString(body[i:])
	if first != `<a class="skip" href="#main">` {
		t.Errorf("first focusable element = %q, want the skip link", first)
	}
	for _, want := range []string{
		`id="nav-toggle" aria-label="`,
		`class="name">vpn01.test<`,
		`href="/server/listeners" aria-current="page"`,
		`action="/logout"`,
		`class="sidebar" id="sidebar"`,
		`class="content" id="main"`,
		`<a href="/lang?l=en&amp;next=%2fserver%2flisteners" hreflang="en" lang="en" title="English" aria-current="true">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q\n%s", want, body)
		}
	}
	if n := strings.Count(body, `aria-current="page"`); n != 1 {
		t.Errorf("aria-current=page appears %d times, want 1:\n%s", n, body)
	}
	if strings.Contains(body, `class="bare"`) {
		t.Error("session page must not use the bare frame")
	}
	if regexp.MustCompile(`(?is)<[^>]+\sstyle\s*=`).MatchString(body) {
		t.Error("inline style attribute")
	}
}

// A hub session has the menu of its Hub alone, with the Hub's name isolated
// in the title of the group.
func TestRenderHubSessionFrame(t *testing.T) {
	r := testRenderer(t)
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	s := st.CreateWithHub(rpc.Credential{Username: "hq", Password: "x"}, "H<Q>", "en")
	req := httptest.NewRequest("GET", "/", nil)
	req = req.WithContext(withSession(req.Context(), s))
	rec := httptest.NewRecorder()
	r.Page(rec, req, "test", "x")
	body := rec.Body.String()

	if strings.Contains(body, `nomenu`) {
		t.Errorf("hub frame has no menu column:\n%s", body)
	}
	for _, want := range []string{`id="sidebar"`, `id="nav-toggle"`, `class="menu-btn"`, `action="/logout"`,
		`<h2>Virtual Hub: <bdi>H&lt;Q&gt;</bdi></h2>`, `href="/hub/status?hub=H%3CQ%3E"`} {
		if !strings.Contains(body, want) {
			t.Errorf("hub frame lacks %s:\n%s", want, body)
		}
	}
	if n := strings.Count(body, `class="nav-group"`); n != 1 {
		t.Errorf("hub frame has %d menu groups:\n%s", n, body)
	}
}

func TestRenderServerFrameKeepsMenuColumn(t *testing.T) {
	r := testRenderer(t)
	req, _ := serverSessionRequest(t, "/dashboard")
	rec := httptest.NewRecorder()
	r.Page(rec, req, "test", "x")
	if strings.Contains(rec.Body.String(), "nomenu") {
		t.Error("server frame must not be nomenu")
	}
}

func TestRenderHostHiddenWhenUnknown(t *testing.T) {
	r := testRenderer(t)
	req, _ := serverSessionRequest(t, "/dashboard")
	rec := httptest.NewRecorder()
	r.Page(rec, req, "test", "x")
	if body := rec.Body.String(); strings.Contains(body, `class="host"`) || strings.Contains(body, `class="mono"`) {
		t.Errorf("host shown without a host name:\n%s", body)
	}
}

func TestRenderUnreachableDot(t *testing.T) {
	r := testRenderer(t).WithHost("vpn01.test")
	for _, tc := range []struct {
		page string
		bad  bool
	}{{"unreachable", true}, {"certmismatch", true}, {"test", false}} {
		t.Run(tc.page, func(t *testing.T) {
			req, _ := serverSessionRequest(t, "/dashboard")
			rec := httptest.NewRecorder()
			// The test layout set only has "test"; alias it under the page name.
			rr := r
			rr.pages = map[string]*template.Template{tc.page: r.pages["test"]}
			rr.Page(rec, req, tc.page, "x")
			if got := strings.Contains(rec.Body.String(), "dot bad"); got != tc.bad {
				t.Errorf("page %q: dot bad = %v, want %v\n%s", tc.page, got, tc.bad, rec.Body.String())
			}
			// The sighted dot has a text twin for assistive technology.
			if got := strings.Contains(rec.Body.String(), "— "+testTr(t, "host.down")); got != tc.bad {
				t.Errorf("page %q: host.down text = %v, want %v", tc.page, got, tc.bad)
			}
		})
	}
}

// htmx 4 does not inherit attributes implicitly: the CSRF header on <body>
// reaches the children only through the explicit :inherited form.
func TestRenderSessionInheritsCSRFHeader(t *testing.T) {
	r := testRenderer(t)
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	s := st.Create(rpc.Credential{}, "en")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req = req.WithContext(withSession(req.Context(), s))
	r.Page(rec, req, "test", "x")
	body := rec.Body.String()

	want := `hx-headers:inherited='{&#34;X-CSRF-Token&#34;:&#34;` + s.CSRF + `&#34;}'`
	if !strings.Contains(body, want) {
		t.Errorf("missing %s in\n%s", want, body)
	}
	if strings.Contains(body, " hx-headers='") {
		t.Errorf("non-inherited hx-headers must not be present:\n%s", body)
	}
}

// TestHTMXPinned ties the embedded htmx build to third_party/htmx/UPSTREAM.
func TestHTMXPinned(t *testing.T) {
	up, err := os.ReadFile("../../third_party/htmx/UPSTREAM")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^sha256 ([0-9a-f]{64})$`).FindSubmatch(up)
	if m == nil {
		t.Fatal("UPSTREAM has no 'sha256 <hex>' line")
	}
	js, err := fs.ReadFile(assetsFS, "assets/static/htmx.min.js")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(js)
	if got := hex.EncodeToString(sum[:]); got != string(m[1]) {
		t.Errorf("embedded htmx.min.js sha256 = %s, UPSTREAM pins %s", got, m[1])
	}
	if !bytes.Contains(js, []byte(`this.version="4.0.2"`)) {
		t.Error(`embedded htmx.min.js lacks this.version="4.0.2"`)
	}
	if !regexp.MustCompile(`(?m)^tag v4\.0\.2$`).Match(up) {
		t.Error("UPSTREAM does not pin tag v4.0.2")
	}
}

func TestRenderUnknownPage(t *testing.T) {
	r := testRenderer(t)
	rec := httptest.NewRecorder()
	r.Page(rec, httptest.NewRequest("GET", "/", nil), "nope", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code = %d, want 500", rec.Code)
	}
}

func TestEmbeddedAssets(t *testing.T) {
	for _, p := range []string{"assets/static/htmx.min.js", "assets/static/app.js", "assets/static/app.css", "assets/templates/layout.html", "assets/i18n/en.json", "assets/i18n/it.json"} {
		if _, err := fs.Stat(assetsFS, p); err != nil {
			t.Errorf("missing embedded asset %s: %v", p, err)
		}
	}
	for _, f := range []string{"htmx.min.js", "app.js"} {
		if _, err := fs.Stat(StaticFS(), f); err != nil {
			t.Errorf("StaticFS must serve %s: %v", f, err)
		}
	}
	if _, err := fs.Stat(StaticFS(), "layout.html"); err == nil {
		t.Error("templates must not be reachable through StaticFS")
	}
}

// The embed names the _*.html partials one by one: nothing else that starts
// with an underscore or a dot (an editor swap file, .DS_Store) is compiled in,
// and above all not served from /static/.
func TestEmbeddedNoHiddenFiles(t *testing.T) {
	if _, err := fs.Stat(EmbeddedTemplates(), "_policy.html"); err != nil {
		t.Errorf("the partial is not embedded: %v", err)
	}
	var odd []string
	err := fs.WalkDir(assetsFS, "assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if base := path.Base(p); strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") {
			if !(path.Dir(p) == "assets/templates" && strings.HasPrefix(base, "_") && strings.HasSuffix(base, ".html")) {
				odd = append(odd, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(odd) != 0 {
		t.Errorf("hidden files embedded: %v", odd)
	}
	err = fs.WalkDir(StaticFS(), ".", func(p string, d fs.DirEntry, err error) error {
		if base := path.Base(p); err == nil && p != "." && (strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_")) {
			t.Errorf("StaticFS serves %s", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRenderLogsTemplateErrorWithoutData(t *testing.T) {
	var logs bytes.Buffer
	layout, _ := fs.ReadFile(assetsFS, "assets/templates/layout.html")
	tpls := fstest.MapFS{
		"layout.html": {Data: layout},
		"bad.html":    {Data: []byte(`{{define "content"}}{{index .Data 5}}{{end}}`)},
	}
	sub, _ := fs.Sub(assetsFS, "assets/i18n")
	cat, _ := LoadCatalogs(sub)
	r, err := NewRenderer(cat, tpls)
	if err != nil {
		t.Fatal(err)
	}
	r = r.WithLogger(slog.New(slog.NewTextHandler(&logs, nil)))

	rec := httptest.NewRecorder()
	r.Page(rec, httptest.NewRequest("GET", "/x", nil), "bad", []string{"s3cret-value"})
	if rec.Code != 500 {
		t.Fatalf("code = %d, want 500", rec.Code)
	}
	if !strings.Contains(logs.String(), "bad") || strings.Contains(logs.String(), "s3cret-value") {
		t.Fatalf("log must name the page and not contain data: %s", logs.String())
	}
}

func TestRenderFragmentHasNoLayout(t *testing.T) {
	r := testRenderer(t)
	rec := httptest.NewRecorder()
	r.Fragment(rec, httptest.NewRequest("GET", "/status", nil), "test", "hi")
	body := rec.Body.String()
	if !strings.Contains(body, `<p id="c">hi</p>`) || strings.Contains(body, "<html") {
		t.Fatalf("fragment = %s", body)
	}
}

func embeddedRenderer(t *testing.T) Renderer {
	t.Helper()
	cat, err := EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(cat, EmbeddedTemplates())
	if err != nil {
		t.Fatal(err)
	}
	return r.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestStatusFragmentKeepsPolling(t *testing.T) {
	r := embeddedRenderer(t)
	render := func(state string) string {
		rec := httptest.NewRecorder()
		r.Fragment(rec, httptest.NewRequest("GET", "/status", nil), "status", statusData{State: state})
		if rec.Code != 200 {
			t.Fatalf("%s: code = %d", state, rec.Code)
		}
		return rec.Body.String()
	}
	body := render("unreachable")
	for _, want := range []string{`id="status"`, `hx-get="/status"`, `hx-trigger="every 3s"`, `hx-swap="outerHTML"`} {
		if !strings.Contains(body, want) {
			t.Errorf("unreachable fragment lacks %s:\n%s", want, body)
		}
	}
	body = render("password-set")
	if !strings.Contains(body, `id="status"`) || strings.Contains(body, "hx-get") {
		t.Errorf("password-set fragment must be a bare #status without polling:\n%s", body)
	}
}

func TestCertMismatchFingerprintWraps(t *testing.T) {
	r := embeddedRenderer(t)
	rec := httptest.NewRecorder()
	r.Page(rec, httptest.NewRequest("GET", "/certmismatch", nil), "certmismatch",
		certMismatchData{Pinned: "AA:BB", Presented: "CC:DD", Command: "run this"})
	body := rec.Body.String()
	if n := strings.Count(body, `class="fp"`); n != 2 {
		t.Fatalf("class=\"fp\" appears %d times, want 2:\n%s", n, body)
	}
	for _, want := range []string{"AA:BB", "CC:DD", "<pre><code>run this</code></pre>"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestNoLegacyClasses(t *testing.T) {
	legacy := []string{`class="error"`, `class="notice"`, `class="banner`, `class="topbar"`, `class="tools"`, `class="inline"`}
	pages, err := fs.Glob(EmbeddedTemplates(), "*.html")
	if err != nil || len(pages) == 0 {
		t.Fatal(err, pages)
	}
	for _, p := range pages {
		b, err := fs.ReadFile(EmbeddedTemplates(), p)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range legacy {
			// The masthead of the new frame legitimately has a .tools block.
			if p == "layout.html" && l == `class="tools"` {
				continue
			}
			if strings.Contains(string(b), l) {
				t.Errorf("%s still uses legacy %s", p, l)
			}
		}
	}
}

// testTr returns the English catalog text of key.
func testTr(t *testing.T, key string) string {
	t.Helper()
	sub, _ := fs.Sub(assetsFS, "assets/i18n")
	cat, err := LoadCatalogs(sub)
	if err != nil {
		t.Fatal(err)
	}
	return cat.T("en", key)
}

// Spec 5.6: the real templates stay compatible with the CSP and the
// "no external resource" rule, whatever page they render.
func TestTemplatesCSPClean(t *testing.T) {
	pages, err := fs.Glob(EmbeddedTemplates(), "*.html")
	if err != nil || len(pages) == 0 {
		t.Fatal(err, pages)
	}
	forbidden := map[string]*regexp.Regexp{
		"style attribute":      regexp.MustCompile(`(?i)\sstyle\s*=`),
		"<style>":              regexp.MustCompile(`(?i)<style\b`),
		"on* handler":          regexp.MustCompile(`(?i)\son[a-z]+\s*=`),
		"javascript: URL":      regexp.MustCompile(`(?i)javascript:`),
		"external http(s) URL": regexp.MustCompile(`(?i)https?://`),
	}
	script := regexp.MustCompile(`(?is)<script\b[^>]*>`)
	for _, p := range pages {
		b, err := fs.ReadFile(EmbeddedTemplates(), p)
		if err != nil {
			t.Fatal(err)
		}
		for name, re := range forbidden {
			if m := re.FindString(string(b)); m != "" {
				t.Errorf("%s contains %s: %q", p, name, m)
			}
		}
		m := script.FindAllString(string(b), -1)
		if p == "layout.html" {
			if len(m) != 2 || m[0] != `<script src="/static/htmx.min.js">` || m[1] != `<script src="/static/app.js" defer>` {
				t.Errorf("layout.html scripts = %v, want only htmx and app.js", m)
			}
		} else if len(m) != 0 {
			t.Errorf("%s contains <script>: %v", p, m)
		}
	}
}

// The brand link keeps an accessible name when CSS hides its text (< 40rem).
func TestRenderBrandHasAccessibleName(t *testing.T) {
	r := testRenderer(t)
	req, _ := serverSessionRequest(t, "/dashboard")
	rec := httptest.NewRecorder()
	r.Page(rec, req, "test", "x")
	want := `<a class="brand" href="/" aria-label="` + testTr(t, "app.short") + `">`
	if !strings.Contains(rec.Body.String(), want) {
		t.Errorf("brand link lacks %q:\n%s", want, rec.Body.String())
	}
}

// The language switch texts come from the catalogs, not from the template.
func TestRenderLangLinksUseCatalog(t *testing.T) {
	r := testRenderer(t)
	for _, key := range []string{"lang.en_short", "lang.it_short"} {
		if tr := testTr(t, key); strings.HasPrefix(tr, "!") || tr == "" {
			t.Fatalf("catalog lacks %s", key)
		}
	}
	for _, session := range []bool{true, false} {
		req := httptest.NewRequest("GET", "/login", nil)
		if session {
			req, _ = serverSessionRequest(t, "/dashboard")
		}
		rec := httptest.NewRecorder()
		r.Page(rec, req, "test", "x")
		if !strings.Contains(rec.Body.String(), ">"+testTr(t, "lang.en_short")+"</a>") {
			t.Errorf("session=%v: no EN link text from the catalog", session)
		}
	}
	b, _ := fs.ReadFile(EmbeddedTemplates(), "layout.html")
	if regexp.MustCompile(`>\s*(EN|IT)\s*</a>`).Match(b) {
		t.Error("layout.html has a literal EN/IT link text")
	}
}

// A breadcrumb without links is a line of text, not a navigation landmark.
func TestNoEmptyBreadcrumbNav(t *testing.T) {
	pages, _ := fs.Glob(EmbeddedTemplates(), "*.html")
	for _, p := range pages {
		b, _ := fs.ReadFile(EmbeddedTemplates(), p)
		if strings.Contains(string(b), `<nav class="breadcrumb"`) {
			t.Errorf("%s: breadcrumb must be a <p>, not a <nav>", p)
		}
	}
}

// A file whose name starts with an underscore is a partial: it is no page, and
// what it defines can be called from every page.
func TestRendererPartials(t *testing.T) {
	layout, err := fs.ReadFile(assetsFS, "assets/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	tpls := fstest.MapFS{
		"layout.html": {Data: layout},
		"_x.html":     {Data: []byte(`{{define "x_part"}}<i id="part">{{.Data}}</i>{{end}}`)},
		"a.html":      {Data: []byte(`{{define "content"}}{{template "x_part" .}}{{end}}`)},
		"b.html":      {Data: []byte(`{{define "content"}}<b>{{template "x_part" .}}</b>{{end}}`)},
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
	r = r.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, page := range []string{"a", "b"} {
		rec := httptest.NewRecorder()
		r.Page(rec, httptest.NewRequest("GET", "/x", nil), page, "<v>")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<i id="part">&lt;v&gt;</i>`) {
			t.Errorf("%s: %d\n%s", page, rec.Code, rec.Body.String())
		}
	}
	for _, page := range []string{"_x", "x"} {
		rec := httptest.NewRecorder()
		r.Page(rec, httptest.NewRequest("GET", "/x", nil), page, nil)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%s is a page: %d", page, rec.Code)
		}
	}
	// A partial that does not parse is an error of the renderer, as a page.
	tpls["_bad.html"] = &fstest.MapFile{Data: []byte(`{{define "bad"}}{{end`)}
	if _, err := NewRenderer(cat, tpls); err == nil {
		t.Error("a broken partial")
	}
}
