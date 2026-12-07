// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// wantErrorPage checks that rec is the "error" page inside the layout: HTML,
// a danger alert, and (when back is not empty) the link back to the form.
func wantErrorPage(t *testing.T, rec *httptest.ResponseRecorder, back string) {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type %q, want an HTML page\n%s", ct, rec.Body.String())
	}
	wantBody(t, rec, `<div class="alert danger" role="alert">`, `<main`)
	if back != "" {
		wantBody(t, rec, `<a class="btn" href="`+back+`">`)
	}
}

// wantFieldError checks a form re-rendered with an error under one field.
func wantFieldError(t *testing.T, rec *httptest.ResponseRecorder, field, msg string) {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type %q, want an HTML page\n%s", ct, rec.Body.String())
	}
	wantBody(t, rec, `aria-invalid="true" aria-describedby="`+field+`-e"`, `<span class="err" id="`+field+`-e">`, msg)
}

func TestSoftEtherErrorText(t *testing.T) {
	if got := softetherErrorText("it", 52); got != "Privilegi insufficienti." {
		t.Fatalf("it 52 = %q", got)
	}
	if got := softetherErrorText("en", 54); got != "The listener of the specified port number already exists." {
		t.Fatalf("en 54 = %q", got)
	}
	if got := softetherErrorText("fr", 52); got != "Not enough privileges." {
		t.Fatalf("unknown language must fall back to English: %q", got)
	}
	if got := softetherErrorText("it", 99999); got != "" {
		t.Fatalf("unknown code = %q, want empty", got)
	}
	tables := softetherErrors()
	if len(tables["en"]) < 150 || len(tables["en"]) != len(tables["it"]) {
		t.Fatalf("tables: en %d, it %d", len(tables["en"]), len(tables["it"]))
	}
	for code := range tables["en"] {
		if tables["it"][code] == "" {
			t.Errorf("code %d has no Italian text", code)
		}
	}
}

func TestAPIErrorPageInLayout(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		if c := listenerPost(b, "create", "443"); c != 502 {
			t.Fatalf("status %d", c)
		}
		wantErrorPage(t, b.lastRec, "/server/listeners")
		wantBody(t, b.lastRec, e.cat.T(lang, "error.api", 54), softetherErrorText(lang, 54), `class="sidebar"`, e.cat.T(lang, "error.title"))
	}
	e.fake.RefuseOnce("CreateListener", 52)
	listenerPost(b, "create", "7777")
	wantErrorPage(t, b.lastRec, "/server/listeners")
	wantBody(t, b.lastRec, softetherErrorText("it", 52))
	if strings.Contains(b.lastRec.Body.String(), "refused by fake") {
		t.Fatal("the server's raw message reached the page")
	}
}

func TestListenerValidationErrorsInPage(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		if c := listenerPost(b, "create", "70000"); c != 400 {
			t.Fatalf("create: status %d", c)
		}
		wantFieldError(t, b.lastRec, "port", e.cat.T(lang, "listeners.bad_port"))
		wantBody(t, b.lastRec, `value="70000"`, `<table class="data">`)

		if c := listenerPost(b, "disable", "x"); c != 400 {
			t.Fatalf("disable: status %d", c)
		}
		wantBody(t, b.lastRec, `<div class="alert danger" role="alert">`, e.cat.T(lang, "listeners.bad_port"), `<table class="data">`)

		if c := listenerPost(b, "delete", strconv.Itoa(int(e.srv.protectedPort))); c != 409 {
			t.Fatalf("protected delete: status %d", c)
		}
		wantBody(t, b.lastRec, `<div class="alert danger" role="alert">`, e.cat.T(lang, "listeners.protected_refused"), `<table class="data">`)
	}
	if n := e.fake.MethodCount("CreateListener") + e.fake.MethodCount("DeleteListener") + e.fake.MethodCount("EnableListener"); n != 0 {
		t.Fatalf("invalid input reached the RPC %d times", n)
	}
}

func TestCipherUnknownIsFieldError(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		if c := cipherPost(b, "bogus", "AES128-SHA"); c != 400 {
			t.Fatal(c)
		}
		wantFieldError(t, b.lastRec, "cipher", e.cat.T(lang, "cipher.unknown"))
		wantBody(t, b.lastRec, `<select class="input" id="cipher" name="cipher"`)
	}
}

func TestCertificateErrorsInPage(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		r := b.post("/server/certificate/generate", url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {"bad name!"}})
		if r.Code != 400 {
			t.Fatalf("cn: status %d", r.Code)
		}
		wantFieldError(t, r, "cn", e.cat.T(lang, "cert.invalid_cn"))
		wantBody(t, r, `value="bad name!"`, e.cat.T(lang, "cert.upload"))

		r = certificateUpload(b, nil, nil, orig, "")
		if r.Code != 400 {
			t.Fatalf("confirm: status %d", r.Code)
		}
		wantBody(t, r, `<div class="alert danger" role="alert" id="upload-e">`, e.cat.T(lang, "cert.confirm_required"), `action="/server/certificate/upload"`, `aria-describedby="upload-e" autofocus`)
	}
}

func TestCertificateMultipartErrorIsErrorPage(t *testing.T) {
	e, b := listenerBrowser(t)
	r := httptest.NewRequest("POST", "/server/certificate/upload", strings.NewReader("x"))
	r.Header.Set("Content-Type", "text/plain")
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	before := e.fake.Requests()
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, r)
	if rec.Code != 400 {
		t.Fatalf("status %d", rec.Code)
	}
	wantErrorPage(t, rec, "/server/certificate")
	wantBody(t, rec, e.tr("cert.invalid_pem"))
	if n := e.fake.Requests() - before; n != 0 {
		t.Fatalf("an error before the CSRF check called the VPN server %d times", n)
	}
}

func TestCertificateRefusedShowsSoftEtherCode(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("new.example", time.Now())
	e.fake.RefuseOnce("SetServerCert", 52)
	r := certificateUpload(b, c, k, orig, "yes")
	wantBody(t, r, e.tr("cert.not_applied"), e.tr("error.api", 52), softetherErrorText("en", 52))
	if strings.Contains(r.Body.String(), "refused by fake") {
		t.Fatal("the server's raw message reached the page")
	}
}

func TestCNEchoIsBounded(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	long := strings.Repeat("a", 300) + "!"
	r := b.post("/server/certificate/generate", url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {long}})
	wantFieldError(t, r, "cn", e.tr("cert.invalid_cn"))
	if strings.Contains(r.Body.String(), long) {
		t.Fatal("an over-long CN was echoed back")
	}
}

func TestNoAdminIPWithoutServerAdminSession(t *testing.T) {
	e := configured(t)
	if err := os.Remove(e.adminIP); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	for _, rec := range []*httptest.ResponseRecorder{b.get("/login"), b.do("POST", "/login", nil, map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=%zz"})} {
		if s := rec.Body.String(); strings.Contains(s, "banner-global") || strings.Contains(s, e.tr("adminip.missing")) {
			t.Fatalf("adminip.txt state shown without a session:\n%s", s)
		}
	}
}

func TestAdminIPBannerOnEveryServerPage(t *testing.T) {
	e, b := listenerBrowser(t)
	pages := []string{"/server/listeners", "/server/cipher", "/server/certificate"}
	for _, p := range append(pages, "/dashboard") {
		if strings.Contains(b.get(p).Body.String(), "banner-global") {
			t.Fatalf("%s: banner for an isolated adminip.txt", p)
		}
	}
	if err := os.Remove(e.adminIP); err != nil {
		t.Fatal(err)
	}
	for _, p := range pages {
		rec := b.get(p)
		wantBody(t, rec, `<section class="alert warn banner-global" aria-label="adminip.txt">`, e.tr("adminip.title"), e.tr("adminip.missing"), `href="/dashboard#adminip"`, e.tr("adminip.fix"))
	}
	dash := b.get("/dashboard")
	if strings.Contains(dash.Body.String(), "banner-global") {
		t.Fatal("dashboard repeats the banner above its own warning")
	}
	wantBody(t, dash, `id="adminip"`, `action="/adminip/restrict"`)

	e.writeAdminIP("10.1.2.3/24\n127.0.0.1\n")
	rec := b.get("/server/listeners")
	wantBody(t, rec, "banner-global", e.tr("adminip.not_isolated"), "<code>10.1.2.3/24</code>")
	if strings.Contains(rec.Body.String(), "<code>127.0.0.1</code>") {
		t.Fatal("loopback entry listed as offending")
	}
}

func TestAdminIPBannerUnreadable(t *testing.T) {
	e, b := listenerBrowser(t)
	e.srv.d.Cfg.AdminIPPath = t.TempDir() // a directory cannot be read as a file
	rec := b.get("/server/cipher")
	wantBody(t, rec, "banner-global", e.tr("adminip.unreadable"))
	if strings.Contains(rec.Body.String(), e.tr("adminip.title")) {
		t.Fatal("unreadable file reported as not limited")
	}
	wantBody(t, b.get("/dashboard"), `id="adminip"`, e.tr("adminip.unreadable"))
}

// The adminip.txt state is read and shown only for the server administrator:
// not for a Hub administrator's framed page.
func TestAdminIPOnlyForServerAdmin(t *testing.T) {
	reads := 0
	r := testRenderer(t).WithAdminIP(func() (softether.Isolation, error) {
		reads++
		return softether.Isolation{Missing: true}, nil
	})
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	for _, tc := range []struct {
		user string
		want bool
	}{{"hubadmin", false}, {"", true}} {
		req := httptest.NewRequest("GET", "/", nil)
		req = req.WithContext(withSession(req.Context(), st.Create(rpc.Credential{Username: tc.user}, "en")))
		rec := httptest.NewRecorder()
		r.Page(rec, req, "test", "x")
		if got := strings.Contains(rec.Body.String(), "banner-global"); got != tc.want {
			t.Errorf("user %q: banner %v, want %v\n%s", tc.user, got, tc.want, rec.Body.String())
		}
	}
	if reads != 1 {
		t.Fatalf("adminip.txt read %d times, want once (server administrator only)", reads)
	}
}
