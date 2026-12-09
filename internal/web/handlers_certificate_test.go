// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"html"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func certificateFP(t *testing.T, b *browser) string {
	t.Helper()
	r := b.get("/server/certificate")
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	m := regexp.MustCompile(`name="orig_fp" value="([a-f0-9]{64})"`).FindStringSubmatch(r.Body.String())
	if len(m) != 2 {
		t.Fatal("missing fingerprint", r.Body.String())
	}
	return m[1]
}
func certificateRequest(b *browser, c, k []byte, orig, confirm string) *http.Request {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for n, v := range map[string]string{"csrf": b.sessionCSRF(), "orig_fp": orig, "confirm": confirm} {
		_ = mw.WriteField(n, v)
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{"cert", c}, {"key", k}} {
		p, _ := mw.CreateFormFile(f.name, f.name+".pem")
		_, _ = p.Write(f.data)
	}
	_ = mw.Close()
	r := httptest.NewRequest("POST", "https://web.test/server/certificate/upload", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	return r
}
func certificateUpload(b *browser, c, k []byte, orig, confirm string) *httptest.ResponseRecorder {
	r := certificateRequest(b, c, k, orig, confirm)
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, r)
	return rec
}
func TestCertificateUploadAndDownload(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, err := certutil.SelfSigned("new.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := certificateUpload(b, c, k, orig, "yes")
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("cert.applied"))
	block, _ := pem.Decode(c)
	fp, ok, err := e.pins.Load()
	if err != nil || !ok || fp != rpc.Fingerprint(block.Bytes) {
		t.Fatal(fp, err)
	}
	if e.fake.MethodCount("SetServerCert") != 1 {
		t.Fatal("write count")
	}
	r = b.get("/server/certificate/download")
	if r.Code != 200 || !strings.Contains(r.Header().Get("Content-Disposition"), "attachment") || !strings.Contains(r.Header().Get("Cache-Control"), "no-store") {
		t.Fatal(r.Code, r.Header())
	}
	if strings.Contains(r.Body.String(), "PRIVATE KEY") || !strings.Contains(r.Body.String(), string(c)) {
		t.Fatal("download")
	}
	if _, err = e.srv.d.API.Test(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.Test{}); err != nil {
		t.Fatal(err)
	}
}
func TestCertificateValidation(t *testing.T) {
	for _, kind := range []string{"missing confirm", "bad pair", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			e, b := listenerBrowser(t)
			orig := certificateFP(t, b)
			c, k, _ := certutil.SelfSigned("new.example", time.Now())
			confirm := "yes"
			switch kind {
			case "missing confirm":
				confirm = ""
			case "bad pair":
				k = []byte("secret-invalid-key")
			case "oversize":
				k = bytes.Repeat([]byte("x"), 65537)
			}
			r := certificateUpload(b, c, k, orig, confirm)
			if r.Code != 400 && r.Code != 413 {
				t.Fatal(r.Code, r.Body.String())
			}
			if e.fake.MethodCount("SetServerCert") != 0 {
				t.Fatal("invalid write")
			}
			if strings.Contains(r.Body.String(), "secret-invalid-key") || strings.Contains(e.audit.String(), "PRIVATE KEY") {
				t.Fatal("leak")
			}
		})
	}
}
func TestCertificateValidityFormat(t *testing.T) {
	_, b := listenerBrowser(t)
	r := b.get("/server/certificate")
	m := regexp.MustCompile(`<dt>[^<]*</dt><dd>(\d{4}-\d\d-\d\d \d\d:\d\d UTC) – (\d{4}-\d\d-\d\d \d\d:\d\d UTC)</dd>`).FindStringSubmatch(r.Body.String())
	if m == nil {
		t.Fatal("validity not formatted as 2006-01-02 15:04 UTC:", r.Body.String())
	}
	if strings.Contains(r.Body.String(), "+0000") || strings.Contains(r.Body.String(), "m=+") {
		t.Fatal("raw time.String output on the page")
	}
}
func TestCertificateGenerateConfirmation(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	v := url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {"generated.example"}}
	r := b.post("/server/certificate/generate", v)
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `name="confirm" value="yes"`, `name="cn" value="generated.example"`, `<a class="btn" href="/server/certificate">`+e.tr("confirm.cancel"))
	if e.fake.MethodCount("SetServerCert") != 0 {
		t.Fatal("unconfirmed")
	}
	v.Set("confirm", "yes")
	r = b.post("/server/certificate/generate", v)
	wantBody(t, r, e.tr("cert.applied"))
}

func TestCertificateGenerateCN(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if len(long) != 253 {
		t.Fatal(len(long))
	}
	bad := map[string]string{
		"non-ascii":      "séance.example",
		"non-ascii-cjk":  "例え.example",
		"space":          "my host",
		"slash":          "host/name",
		"empty label":    "a..example",
		"leading dot":    ".example",
		"trailing dot":   "example.",
		"leading hyphen": "-a.example",
		"trail hyphen":   "a-.example",
		"label too long": strings.Repeat("a", 64) + ".example",
		"too long":       long + "x", // over 64, but the name check comes first
		"wildcard only":  "*.",
		"inner wildcard": "a.*.example",
		"bare wildcard":  "*",
		"underscore":     "a_b.example",
	}
	for name, cn := range bad {
		t.Run("bad "+name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			orig := certificateFP(t, b)
			for _, confirm := range []string{"", "yes"} {
				v := url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {cn}}
				if confirm != "" {
					v.Set("confirm", confirm)
				}
				r := b.post("/server/certificate/generate", v)
				if r.Code != 400 {
					t.Fatalf("confirm=%q: status %d, want 400", confirm, r.Code)
				}
				wantBody(t, r, e.tr("cert.invalid_cn"))
			}
			if n := e.fake.MethodCount("SetServerCert"); n != 0 {
				t.Fatal("invalid CN reached the RPC", n)
			}
		})
	}
	good := map[string]string{
		"hostname": "vpn.example.com",
		"single":   "localhost",
		"ipv4":     "192.0.2.10",
		"ipv6":     "2001:db8::1",
		"wildcard": "*.example.com",
		"digits":   "123.example",
		"max":      strings.Repeat("a", 60) + ".com",
	}
	for name, cn := range good {
		t.Run("good "+name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			orig := certificateFP(t, b)
			v := url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {cn}}
			r := b.post("/server/certificate/generate", v)
			if r.Code != 200 {
				t.Fatal(r.Code, r.Body.String())
			}
			wantBody(t, r, `name="confirm" value="yes"`)
			if e.fake.MethodCount("SetServerCert") != 0 {
				t.Fatal("unconfirmed")
			}
		})
	}
}

// RFC 5280 bounds the common name at 64 characters (ub-common-name); a longer
// host name is still accepted among the other names, up to 253.
func TestCertificateGenerateCNLength(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	for _, cn := range []string{strings.Repeat("a", 61) + ".com", long} {
		e, b := listenerBrowser(t)
		orig := certificateFP(t, b)
		for _, confirm := range []string{"", "yes"} {
			v := url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {cn}}
			if confirm != "" {
				v.Set("confirm", confirm)
			}
			r := b.post("/server/certificate/generate", v)
			if r.Code != 400 {
				t.Fatalf("len %d confirm=%q: status %d, want 400", len(cn), confirm, r.Code)
			}
			wantBody(t, r, e.tr("cert.cn_too_long", 64), `aria-describedby="cn-e"`, `name="cn" value="`+cn+`"`)
		}
		if n := e.fake.MethodCount("SetServerCert"); n != 0 {
			t.Fatal("long CN reached the RPC", n)
		}
	}

	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	v := url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {"vpn.example.com"}, "san": {long}, "confirm": {"yes"}}
	r := b.post("/server/certificate/generate", v)
	wantBody(t, r, e.tr("cert.applied"))
	if got := e.fake.Cert().DNSNames; len(got) != 2 || got[1] != long {
		t.Fatalf("SAN %v", got)
	}
	wantBody(t, b.get("/server/certificate"), `maxlength="64"`)
}

func TestCertificateGenerateAppliesIPAndWildcard(t *testing.T) {
	for _, cn := range []string{"192.0.2.10", "2001:db8::1", "*.example.com"} {
		e, b := listenerBrowser(t)
		orig := certificateFP(t, b)
		v := url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {cn}, "confirm": {"yes"}}
		r := b.post("/server/certificate/generate", v)
		wantBody(t, r, e.tr("cert.applied"))
	}
}

func TestCertificateConflict(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("new.example", time.Now())
	r := certificateUpload(b, c, k, "stale", "yes")
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, orig, e.tr("cert.conflict"))
	if e.fake.MethodCount("SetServerCert") != 0 {
		t.Fatal("conflict wrote")
	}
}
func TestCertificateUncertainReconciliation(t *testing.T) {
	for _, mode := range []string{"before", "after", "malformed", "stop"} {
		t.Run(mode, func(t *testing.T) {
			e, b := listenerBrowser(t)
			orig := certificateFP(t, b)
			c, k, _ := certutil.SelfSigned("new.example", time.Now())
			want := "cert.applied"
			switch mode {
			case "before":
				e.fake.DropBefore("SetServerCert")
				want = "cert.not_applied"
			case "after":
				e.fake.DropAfter("SetServerCert")
			case "malformed":
				e.fake.MalformedAfter("SetServerCert")
			case "stop":
				e.fake.StopAfter("SetServerCert")
				want = "cert.uncertain"
			}
			r := certificateUpload(b, c, k, orig, "yes")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, e.tr(want))
			fp, _, _ := e.pins.Load()
			block, _ := pem.Decode(c)
			expected := rpc.Fingerprint(block.Bytes)
			if mode == "before" || mode == "stop" {
				expected = orig
			}
			if fp != expected {
				t.Fatal(fp, expected)
			}
			if e.fake.MethodCount("SetServerCert") != 1 {
				t.Fatal("retry")
			}
		})
	}
}

func TestCertificateInvalidPairsLocalized(t *testing.T) {
	c, k, _ := certutil.SelfSigned("pair.example", time.Now())
	_, other, _ := certutil.SelfSigned("other", time.Now())
	der, _ := pem.Decode(c)
	encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("secret-contents")})
	legacy := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"}, Bytes: []byte("secret-contents")})
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			orig := certificateFP(t, b)
			for _, tc := range []struct {
				name, key string
				c, k      []byte
			}{
				{"no cert", "cert.no_cert", nil, k}, {"no key", "cert.no_key", c, nil}, {"DER", "cert.invalid_pem", der.Bytes, k}, {"encrypted", "cert.encrypted_key", c, encrypted}, {"legacy", "cert.encrypted_key", c, legacy}, {"mismatch", "cert.key_mismatch", c, other},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r := certificateUpload(b, tc.c, tc.k, orig, "yes")
					if r.Code != 400 {
						t.Fatal(r.Code)
					}
					wantBody(t, r, e.cat.T(lang, tc.key))
					if strings.Contains(r.Body.String(), "secret-contents") || strings.Contains(e.audit.String(), "PRIVATE KEY") {
						t.Fatal("private key leak")
					}
				})
			}
			if e.fake.MethodCount("SetServerCert") != 0 {
				t.Fatal("invalid pair written")
			}
		})
	}
}
func TestCertificateECAndChain(t *testing.T) {
	for _, pkcs8 := range []bool{false, true} {
		t.Run(map[bool]string{false: "SEC1", true: "PKCS8"}[pkcs8], func(t *testing.T) {
			e, b := listenerBrowser(t)
			orig := certificateFP(t, b)
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ec.example"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			keyDER, _ := x509.MarshalECPrivateKey(key)
			typ := "EC PRIVATE KEY"
			if pkcs8 {
				keyDER, _ = x509.MarshalPKCS8PrivateKey(key)
				typ = "PRIVATE KEY"
			}
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			chain := append(append([]byte(nil), cert...), cert...)
			r := certificateUpload(b, chain, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: keyDER}), orig, "yes")
			if r.Code != 200 {
				t.Fatal(r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("cert.applied"), e.tr("cert.chain_warning"))
			pair, err := e.srv.d.API.GetServerCert(context.Background(), rpc.Credential{Password: adminPassword})
			if err != nil || len(pair.Chain) != 0 || !bytes.Equal(pair.Cert, der) {
				t.Fatal(pair.Chain, err)
			}
			for _, want := range []string{`"action":"server_cert_changed"`, `"method":"SetServerCert"`, `"result":"ok"`} {
				if !strings.Contains(e.audit.String(), want) {
					t.Fatal(e.audit.String())
				}
			}
			if strings.Contains(e.audit.String(), "ec.example") || strings.Contains(e.audit.String(), string(cert)) {
				t.Fatal("audit payload")
			}
		})
	}
}
func TestCertificateMultipartLimitsNoDisk(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("limits.example", time.Now())
	for _, tc := range []struct {
		name      string
		cert, key []byte
		trailing  int
		chunked   bool
	}{
		{"certificate file", bytes.Repeat([]byte("x"), certificateFileLimit+1), k, 0, false},
		{"key file", c, bytes.Repeat([]byte("x"), certificateFileLimit+1), 0, true},
		{"trailing fixed", c, k, certificateBodyLimit, false},
		{"trailing chunked", c, k, certificateBodyLimit, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := certificateRequest(b, tc.cert, tc.key, orig, "yes")
			if tc.trailing > 0 {
				body, _ := io.ReadAll(r.Body)
				body = append(body, bytes.Repeat([]byte("z"), tc.trailing)...)
				r.Body = io.NopCloser(bytes.NewReader(body))
				r.ContentLength = int64(len(body))
			}
			if tc.chunked {
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
			}
			rec := httptest.NewRecorder()
			e.srv.ServeHTTP(rec, r)
			if rec.Code != 413 {
				t.Fatal(rec.Code, rec.Body.String())
			}
			wantBody(t, rec, e.tr("cert.too_large"))
		})
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("multipart created disk files", entries, err)
	}
	if e.fake.MethodCount("SetServerCert") != 0 {
		t.Fatal("oversized write")
	}
}
func TestCertificateSecurity(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("security.example", time.Now())
	for _, path := range []string{"/server/certificate", "/server/certificate/download"} {
		if code := e.browser().get(path).Code; code != 303 {
			t.Fatal(code)
		}
	}
	r := certificateRequest(b, c, k, orig, "yes")
	r.Header.Set("X-CSRF-Token", "wrong")
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatal(rec.Code)
	}
	unauth := certificateRequest(b, c, k, orig, "yes")
	unauth.Header.Del("Cookie")
	rec = httptest.NewRecorder()
	e.srv.ServeHTTP(rec, unauth)
	if rec.Code != 303 {
		t.Fatal(rec.Code)
	}
	sess := e.srv.d.Sessions.Create(rpc.Credential{Username: "hub", Password: adminPassword}, "en")
	b.cookies[SessionCookie] = sess.ID
	if r := certificateUpload(b, c, k, orig, "yes"); r.Code != 403 {
		t.Fatal(r.Code)
	}
	if code := b.post("/server/certificate/generate", url.Values{"csrf": {sess.CSRF}, "cn": {"host"}, "orig_fp": {orig}, "confirm": {"yes"}}).Code; code != 403 {
		t.Fatal(code)
	}
	if e.fake.MethodCount("SetServerCert") != 0 {
		t.Fatal("unauthorized write")
	}
}
func TestCertificateReadErrorMethod(t *testing.T) {
	for _, method := range []string{"GetServerCert", "GetServerInfo"} {
		t.Run(method, func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.fake.MalformedAfter(method)
			r := b.get("/server/certificate")
			if r.Code != 502 {
				t.Fatal(r.Code)
			}
			if !strings.Contains(e.audit.String(), `"method":"`+method+`"`) {
				t.Fatal(e.audit.String())
			}
		})
	}
}

func TestCertificateRefusedUnauthorized(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("refused.example", time.Now())
	sessionID := b.cookies[SessionCookie]
	arrived, release := e.fake.HoldMethod("GetServerInfo")
	defer release()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- certificateUpload(b, c, k, orig, "yes") }()
	await(t, arrived)
	e.fake.SetPassword("changed-password")
	release()
	r := <-done
	wantRedirect(t, r, "/login?notice=session_expired")
	if _, ok := e.srv.d.Sessions.Get(sessionID); ok {
		t.Fatal("refused credential retained")
	}
	fp, _, _ := e.pins.Load()
	if fp != orig {
		t.Fatal("refusal changed pin")
	}
	if e.fake.MethodCount("SetServerCert") != 1 {
		t.Fatal("write attempts")
	}
	if !strings.Contains(e.audit.String(), `"result":"refused"`) {
		t.Fatal(e.audit.String())
	}
}

// The outcome alert reflects the outcome: applied is ok, uncertain warns,
// anything else is a refusal shown as danger.
func TestCertificateResultAlertClass(t *testing.T) {
	for _, tc := range []struct{ mode, result, class, role string }{
		{"after", "cert.applied", "alert ok", "status"},
		{"before", "cert.not_applied", "alert danger", "alert"},
		{"stop", "cert.uncertain", "alert warn", "status"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			e, b := listenerBrowser(t)
			orig := certificateFP(t, b)
			c, k, _ := certutil.SelfSigned("new.example", time.Now())
			switch tc.mode {
			case "before":
				e.fake.DropBefore("SetServerCert")
			case "after":
				e.fake.DropAfter("SetServerCert")
			case "stop":
				e.fake.StopAfter("SetServerCert")
			}
			r := certificateUpload(b, c, k, orig, "yes")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			i := strings.Index(body, html.EscapeString(e.tr(tc.result)))
			if i < 0 {
				t.Fatalf("no %s text in body", tc.result)
			}
			j := strings.LastIndex(body[:i], `class="alert `)
			if j < 0 || !strings.HasPrefix(body[j:], `class="`+tc.class+`" role="`+tc.role+`"`) {
				t.Errorf("%s: alert is %q, want %q role=%s", tc.result, body[j:i], tc.class, tc.role)
			}
		})
	}
}

// The Flush follows the re-pin: the fake presents the new certificate once
// SetServerCert is accepted, so a Flush sent earlier would fail on the pin and
// leave a config_flush in the audit and the warning on.
func TestCertificateFlushAfterRepin(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("new.example", time.Now())
	r := certificateUpload(b, c, k, orig, "yes")
	wantBody(t, r, e.tr("cert.applied"))
	if n := e.fake.MethodCount("SetServerCert"); n != 1 {
		t.Fatalf("SetServerCert called %d times", n)
	}
	if n := e.fake.MethodCount("Flush"); n != 1 {
		t.Errorf("Flush called %d times, want 1", n)
	}
	if flushFailures(e) != 0 {
		t.Errorf("config_flush in the audit\n%s", e.audit.String())
	}
	if e.srv.unsaved() || unsavedShown(e, "en", r) || unsavedShown(e, "en", b.get("/dashboard")) {
		t.Error("the warning is on")
	}
}

func TestCertificateNoFlushWhenRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("new.example", time.Now())
	e.fake.RefuseOnce("SetServerCert", 1)
	r := certificateUpload(b, c, k, orig, "yes")
	wantBody(t, r, e.tr("cert.not_applied"))
	if n := e.fake.MethodCount("SetServerCert"); n != 1 {
		t.Fatalf("SetServerCert called %d times", n)
	}
	if n := e.fake.MethodCount("Flush"); n != 0 {
		t.Errorf("Flush called %d times after a refusal", n)
	}
}

// The new certificate is presented and trusted, but the Test that follows
// fails for a reason other than the credential: the outcome stays uncertain,
// and a Flush is still sent (the server holds the new certificate in memory).
// When that Flush fails the global warning lights.
func TestCertificateTestFailedStillFlushes(t *testing.T) {
	for _, flushFails := range []bool{false, true} {
		name := "flush ok"
		if flushFails {
			name = "flush failed"
		}
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			orig := certificateFP(t, b)
			c, k, _ := certutil.SelfSigned("new.example", time.Now())
			e.fake.RefuseOnce("Test", 1)
			if flushFails {
				e.fake.DropBefore("Flush")
			}
			r := certificateUpload(b, c, k, orig, "yes")
			wantBody(t, r, e.tr("cert.uncertain"))
			if n := e.fake.MethodCount("Test"); n < 1 {
				t.Fatalf("Test called %d times", n)
			}
			if n := e.fake.MethodCount("Flush"); n != 1 {
				t.Errorf("Flush called %d times, want 1", n)
			}
			if _, ok := e.srv.d.Sessions.Get(b.cookies[SessionCookie]); !ok {
				t.Error("session destroyed by a non-auth Test failure")
			}
			if !flushFails {
				if flushFailures(e) != 0 || e.srv.unsaved() {
					t.Errorf("warning on after a successful Flush\n%s", e.audit.String())
				}
				return
			}
			wantFlushFailed(t, e, "SetServerCert")
			auditOrder(t, e, "server_cert_changed", "config_flush")
			if !e.srv.unsaved() || !unsavedShown(e, "en", b.get("/dashboard")) {
				t.Error("the warning is off after a failed Flush")
			}
		})
	}
}

// The certificate is applied and trusted, but the credential stops working
// before the Test that follows: no Flush can be sent, so the certificate is
// not on disk. The global warning lights and the audit records it.
// The fake checks the credential before it holds a request, so the password
// changes while SetServerCert is held: that request is already authorized, is
// applied once released, and the Test after the re-pin gets a 401.
func TestCertificateExpiredSessionLightsWarning(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("expired.example", time.Now())
	arrived, release := e.fake.HoldMethod("SetServerCert")
	defer release()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- certificateUpload(b, c, k, orig, "yes") }()
	await(t, arrived)
	e.fake.SetPassword("changed-password")
	release()
	r := <-done
	wantRedirect(t, r, "/login?notice=cert.applied_relogin")
	if n := e.fake.MethodCount("Flush"); n != 0 {
		t.Errorf("Flush called %d times without a valid credential", n)
	}
	wantFlushFailed(t, e, "SetServerCert")
	auditOrder(t, e, "server_cert_changed", "config_flush")
	if !e.srv.unsaved() {
		t.Fatal("the warning is off")
	}
	b2 := e.browser()
	b2.mustLogin("changed-password")
	if !unsavedShown(e, "en", b2.get("/dashboard")) {
		t.Error("the warning is not shown after a new login")
	}
}
