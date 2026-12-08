// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"log/slog"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

const (
	// cascadePw has the characters that HTML, URLs and JSON each escape.
	cascadePw      = "Segreta-B1<>&\"'+"
	cascadeCreated = "/cascades/status?hub=DEFAULT&name=to-milan&notice=cascades.created"
)

// cascadeDefaults is a form that creates an anonymous cascade in DEFAULT.
var cascadeDefaults = [][2]string{
	{"name", "to-milan"}, {"hub", "DEFAULT"}, {"host", "vpn.milano.example.it"}, {"port", "443"},
	{"remote_hub", "SEDE"}, {"auth", "anonymous"},
}

// cascadeRequest is the create form as a browser sends it: see formRequest.
func cascadeRequest(b *browser, files map[string][]byte, kv ...string) *http.Request {
	b.e.t.Helper()
	return formRequest(b, "/cascades/new", cascadeDefaults, files, kv...)
}

// formRequest is a multipart form to path as a browser sends it: the CSRF token,
// the defaults changed by kv (name, value pairs; a name that is not a default is
// added, one starting with "+" is added again even if it is a default). files
// are the uploaded "cert" and "key"; a file input left empty sends an empty
// file part, as a browser does.
func formRequest(b *browser, path string, defaults [][2]string, files map[string][]byte, kv ...string) *http.Request {
	b.e.t.Helper()
	fields := [][2]string{{"csrf", b.sessionCSRF()}}
	fields = append(fields, defaults...)
	for i := 0; i < len(kv); i += 2 {
		name := kv[i]
		if strings.HasPrefix(name, "+") {
			fields = append(fields, [2]string{name[1:], kv[i+1]})
			continue
		}
		found := false
		for j := range fields {
			if fields[j][0] == name {
				fields[j][1], found = kv[i+1], true
			}
		}
		if !found {
			fields = append(fields, [2]string{name, kv[i+1]})
		}
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, f := range fields {
		_ = mw.WriteField(f[0], f[1])
	}
	for _, name := range []string{"cert", "key"} {
		p, _ := mw.CreateFormFile(name, name+".pem")
		_, _ = p.Write(files[name])
	}
	_ = mw.Close()
	r := httptest.NewRequest("POST", "https://web.test"+path, &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	return r
}

func cascadePost(b *browser, files map[string][]byte, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, cascadeRequest(b, files, kv...))
	return rec
}

// keyBody is the first line of the base64 body of a PEM key: a piece of the
// key that no page or log may show.
func keyBody(keyPEM []byte) string { return strings.TrimSpace(strings.Split(string(keyPEM), "\n")[1]) }

func rsaPair(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	c, k, err := certutil.SelfSigned(cn, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

// ecPair is a self-signed certificate with an EC key: valid, and no cascade
// can sign in with it.
func ecPair(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ec.example"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

func pemDER(t *testing.T, p []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(p)
	if b == nil {
		t.Fatal("not PEM")
	}
	return b.Bytes
}

// onlyLink is the one cascade the fake server has.
func onlyLink(t *testing.T, e *env) rpctest.FakeLink {
	t.Helper()
	l := e.fake.Links()
	if len(l) != 1 {
		t.Fatalf("%d cascades on the server, want 1", len(l))
	}
	return l[0]
}

func wantAudit(t *testing.T, e *env, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(e.audit.String(), w) {
			t.Errorf("audit lacks %s\n%s", w, e.audit.String())
		}
	}
}

func TestCascadeCreate(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		r := cascadePost(b, nil, "auth", "password", "username", "casc", "password", cascadePw)
		wantRedirect(t, r, cascadeCreated)
		l := onlyLink(t, e)
		c := l.Config
		// The hash of the password and the user, and no password in clear.
		if want := softether.HashCascadePassword("casc", cascadePw); !bytes.Equal(c.HashedPassword, want) {
			t.Errorf("hash %x, want %x", c.HashedPassword, want)
		}
		if c.PlainPassword != "" || c.AuthType != rpcapi.ClientAuthTypeSHA0_Hashed_Password || c.Username != "casc" {
			t.Errorf("auth: %+v", c)
		}
		if l.Hub != "DEFAULT" || c.AccountName != "to-milan" || c.Hostname != "vpn.milano.example.it" || c.Port != 443 || c.HubName != "SEDE" {
			t.Errorf("destination: %+v", l)
		}
		if l.Online || e.fake.MethodCount("SetLinkOnline") != 0 {
			t.Error("a cascade not asked online was put online")
		}
		// The defaults of NewCascade reached the server.
		if c.MaxConnection != 8 || !c.UseEncrypt || c.AdditionalConnectionInterval != 1 || !c.PolicyVer3 {
			t.Errorf("defaults: %+v", c)
		}
		wantAudit(t, e, `"action":"cascade_created"`, `"hub":"DEFAULT"`, `"object":"to-milan"`, `"method":"CreateLink"`, `"result":"ok"`)
		if strings.Contains(e.audit.String(), "cascade_online") {
			t.Error("an online event for a cascade left offline")
		}
		if leaksInLog(e.audit.String(), cascadePw) {
			t.Error("the password is in the audit")
		}
	})
	t.Run("hash of spec 3.4", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, cascadePost(b, nil, "auth", "password", "username", "casc", "password", "Segreta-B1"), cascadeCreated)
		if got := base64.StdEncoding.EncodeToString(onlyLink(t, e).Config.HashedPassword); got != "9IafGJi0xFF8O2kknPGt0QA7QH0=" {
			t.Errorf("hash %s", got)
		}
	})
	t.Run("radius", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, cascadePost(b, nil, "auth", "radius", "username", "rad", "password", cascadePw), cascadeCreated)
		c := onlyLink(t, e).Config
		if c.AuthType != rpcapi.ClientAuthTypePlainPassword || c.PlainPassword != cascadePw || len(c.HashedPassword) != 0 || c.Username != "rad" {
			t.Errorf("auth: %+v", c)
		}
	})
	t.Run("anonymous", func(t *testing.T) {
		e, b := listenerBrowser(t)
		// A password typed and then another type chosen is not sent.
		wantRedirect(t, cascadePost(b, nil, "password", cascadePw, "username", "u"), cascadeCreated)
		c := onlyLink(t, e).Config
		if c.AuthType != rpcapi.ClientAuthTypeAnonymous || c.PlainPassword != "" || len(c.HashedPassword) != 0 || len(c.ClientX) != 0 || len(c.ClientK) != 0 {
			t.Errorf("auth: %+v", c)
		}
	})
	for _, form := range []string{"RSA PRIVATE KEY", "PRIVATE KEY"} {
		t.Run("certificate "+form, func(t *testing.T) {
			e, b := listenerBrowser(t)
			certPEM, keyPEM := rsaPair(t, "casc.example")
			if form == "PRIVATE KEY" {
				der, err := certutil.KeyDER(keyPEM)
				if err != nil {
					t.Fatal(err)
				}
				keyPEM = pem.EncodeToMemory(&pem.Block{Type: form, Bytes: der})
			}
			r := cascadePost(b, map[string][]byte{"cert": certPEM, "key": keyPEM}, "auth", "cert", "username", "casc", "password", cascadePw)
			wantRedirect(t, r, cascadeCreated)
			c := onlyLink(t, e).Config
			if c.AuthType != rpcapi.ClientAuthTypeCert || c.Username != "casc" {
				t.Errorf("auth: %+v", c)
			}
			// DER, not PEM: the fake server keeps only what the real one can use.
			if !bytes.Equal(c.ClientX, pemDER(t, certPEM)) {
				t.Error("the client certificate is not the DER of the upload")
			}
			key, err := x509.ParsePKCS1PrivateKey(c.ClientK)
			if err != nil {
				t.Fatalf("the client key is not a DER RSA key: %v", err)
			}
			if !key.Equal(parseRSA(t, keyPEM)) {
				t.Error("another key on the server")
			}
			if len(c.HashedPassword) != 0 || c.PlainPassword != "" {
				t.Error("a password was sent with certificate authentication")
			}
		})
	}
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, cascadePost(b, nil, "online", "1"), cascadeCreated)
		if l := onlyLink(t, e); !l.Online {
			t.Error("not online")
		}
		if e.fake.MethodCount("CreateLink") != 1 || e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Errorf("CreateLink %d, SetLinkOnline %d", e.fake.MethodCount("CreateLink"), e.fake.MethodCount("SetLinkOnline"))
		}
		wantAudit(t, e, `"action":"cascade_created"`, `"action":"cascade_online"`, `"method":"SetLinkOnline"`)
	})
	t.Run("Hub spelled otherwise", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, cascadePost(b, nil, "hub", "default"), cascadeCreated)
		if l := onlyLink(t, e); l.Hub != "DEFAULT" {
			t.Errorf("Hub %q", l.Hub)
		}
		wantAudit(t, e, `"hub":"DEFAULT"`)
	})
	t.Run("name with special characters", func(t *testing.T) {
		e, b := listenerBrowser(t)
		name := ` à/b "q" &x=1+2 `
		r := cascadePost(b, nil, "name", name)
		wantRedirect(t, r, cascadeURL("/cascades/status", "DEFAULT", name)+"&notice=cascades.created")
		if got := onlyLink(t, e).Config.AccountName; got != name {
			t.Errorf("name %q", got)
		}
	})
	t.Run("the notice is shown", func(t *testing.T) {
		e, b := listenerBrowser(t)
		for _, key := range []string{"cascades.created", "cascades.created_offline"} {
			wantBody(t, b.get("/cascades?notice="+key), e.tr(key))
		}
	})
}

// parseRSA is the RSA private key of a PKCS#1 or PKCS#8 PEM.
func parseRSA(t *testing.T, keyPEM []byte) *rsa.PrivateKey {
	t.Helper()
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		t.Fatal("not PEM")
	}
	if b.Type == "RSA PRIVATE KEY" {
		k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(*rsa.PrivateKey)
}

func TestCascadeCreateBadForm(t *testing.T) {
	certPEM, keyPEM := rsaPair(t, "casc.example")
	_, otherKey := rsaPair(t, "other.example")
	ecCert, ecKey := ecPair(t)
	encrypted := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"}, Bytes: []byte("not a key at all, but long enough")})
	good := map[string][]byte{"cert": certPEM, "key": keyPEM}
	cert := func(c, k []byte) map[string][]byte { return map[string][]byte{"cert": c, "key": k} }
	for _, tc := range []struct {
		name  string
		files map[string][]byte
		kv    []string
		field string
		key   string
	}{
		{"empty name", nil, []string{"name", ""}, "name", "cascades.name_empty"},
		{"blank name", nil, []string{"name", "  \t "}, "name", "cascades.name_empty"},
		{"long name", nil, []string{"name", strings.Repeat("n", 256)}, "name", "cascades.name_long"},
		{"control character in name", nil, []string{"name", "a\x01b"}, "name", "cascades.name_chars"},
		{"emoji in name", nil, []string{"name", "a\U0001F600"}, "name", "cascades.name_chars"},
		{"unknown Hub", nil, []string{"hub", "NOPE"}, "hub", "cascades.hub_unknown"},
		{"empty host", nil, []string{"host", ""}, "host", "cascades.host_empty"},
		{"long host", nil, []string{"host", strings.Repeat("h", 256)}, "host", "cascades.host_long"},
		{"space in host", nil, []string{"host", "a b"}, "host", "cascades.host_bad"},
		{"control character in host", nil, []string{"host", "a\tb"}, "host", "cascades.host_bad"},
		{"empty port", nil, []string{"port", ""}, "port", "cascades.port_bad"},
		{"port 0", nil, []string{"port", "0"}, "port", "cascades.port_bad"},
		{"port 65536", nil, []string{"port", "65536"}, "port", "cascades.port_bad"},
		{"port text", nil, []string{"port", "https"}, "port", "cascades.port_bad"},
		{"negative port", nil, []string{"port", "-1"}, "port", "cascades.port_bad"},
		{"port beyond 32 bits", nil, []string{"port", "4294967297"}, "port", "cascades.port_bad"},
		{"empty remote Hub", nil, []string{"remote_hub", ""}, "remote_hub", "hubs.name_empty"},
		{"remote Hub with a slash", nil, []string{"remote_hub", "a/b"}, "remote_hub", "hubs.name_chars"},
		{"unknown authentication", nil, []string{"auth", "kerberos"}, "auth", "cascades.auth_bad"},
		{"password without user", nil, []string{"auth", "password", "password", cascadePw}, "username", "cascades.user_needed"},
		{"RADIUS without user", nil, []string{"auth", "radius", "password", cascadePw}, "username", "cascades.user_needed"},
		{"certificate without user", good, []string{"auth", "cert"}, "username", "cascades.user_needed"},
		{"long user", nil, []string{"username", strings.Repeat("u", 256)}, "username", "cascades.user_long"},
		{"NUL in user", nil, []string{"auth", "password", "username", "u\x00x"}, "username", "cascades.user_bad"},
		{"control character in user", nil, []string{"auth", "radius", "username", "a\tb"}, "username", "cascades.user_bad"},
		{"DEL in anonymous user", nil, []string{"username", "a\x7fb"}, "username", "cascades.user_bad"},
		{"password missing", nil, []string{"auth", "password", "username", "u", "password", ""}, "password", "cascades.password_needed"},
		{"RADIUS password missing", nil, []string{"auth", "radius", "username", "u", "password", ""}, "password", "cascades.password_needed"},
		{"long password", nil, []string{"auth", "password", "username", "u", "password", strings.Repeat("p", 256)}, "password", "hubs.password_long"},
		{"invalid UTF-8 in user", nil, []string{"auth", "radius", "username", "a\xffb"}, "username", "cascades.user_bad"},
		{"invalid UTF-8 in password", nil, []string{"auth", "radius", "username", "u", "password", "ab\xffcd"}, "password", "hubs.password_bad"},
		{"control character in password", nil, []string{"auth", "radius", "username", "u", "password", "ab\ncd"}, "password", "hubs.password_bad"},
		{"certificate and key missing", nil, []string{"auth", "cert", "username", "u"}, "cert", "cert.no_cert"},
		{"key missing", map[string][]byte{"cert": certPEM}, []string{"auth", "cert", "username", "u"}, "key", "cert.no_key"},
		{"certificate not PEM", cert([]byte("junk"), keyPEM), []string{"auth", "cert", "username", "u"}, "cert", "cert.invalid_pem"},
		{"key not PEM", cert(certPEM, []byte("junk")), []string{"auth", "cert", "username", "u"}, "key", "cert.invalid_pem"},
		{"encrypted key", cert(certPEM, encrypted), []string{"auth", "cert", "username", "u"}, "key", "cert.encrypted_key"},
		{"key of another certificate", cert(certPEM, otherKey), []string{"auth", "cert", "username", "u"}, "key", "cert.key_mismatch"},
		{"EC key", cert(ecCert, ecKey), []string{"auth", "cert", "username", "u"}, "key", "cascades.key_not_rsa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			kv := append([]string{"password", cascadePw}, tc.kv...)
			r := cascadePost(b, tc.files, kv...)
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, tc.field, e.tr(tc.key))
			if n := e.fake.MethodCount("CreateLink"); n != 0 {
				t.Errorf("CreateLink called %d times", n)
			}
			body := r.Body.String()
			for _, secret := range []string{cascadePw, keyBody(keyPEM), keyBody(otherKey), keyBody(ecKey)} {
				if strings.Contains(body, secret) {
					t.Errorf("the page shows %q", secret)
				}
			}
			if strings.Contains(body, "BEGIN") {
				t.Error("the page shows PEM")
			}
			if tag := tabTag(body, "/cascades/new"); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("new tab: %q", tag)
			}
			if len(e.fake.Links()) != 0 {
				t.Error("a cascade was created")
			}
		})
	}
}

// The key and the certificate are each wrong in their own field, both shown.
func TestCascadeCreateBothFilesMissing(t *testing.T) {
	e, b := listenerBrowser(t)
	r := cascadePost(b, nil, "auth", "cert", "username", "u")
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "cert", e.tr("cert.no_cert"))
	wantFieldError(t, r, "key", e.tr("cert.no_key"))
}

// A 400 shows again what was typed, except the secrets.
func TestCascadeCreateAgain(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	certPEM, keyPEM := rsaPair(t, "casc.example")
	r := cascadePost(b, map[string][]byte{"cert": certPEM, "key": keyPEM},
		"name", "Verso <b>", "hub", "lab", "host", "h.example.it", "port", "x", "remote_hub", "R", "auth", "password",
		"username", "casc", "password", cascadePw, "online", "1")
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	body := r.Body.String()
	wantFieldError(t, r, "port", e.tr("cascades.port_bad"))
	for name, want := range map[string]string{
		"name": `value="Verso &lt;b&gt;"`, "host": `value="h.example.it"`, "port": `value="x"`,
		"remote_hub": `value="R"`, "username": `value="casc"`,
	} {
		if tag := inputTag(t, body, name); !strings.Contains(tag, want) {
			t.Errorf("%s: %s", name, tag)
		}
	}
	if !strings.Contains(body, `<option value="LAB" selected>`) || !strings.Contains(body, `<option value="password" selected>`) {
		t.Errorf("Hub or authentication not shown again\n%s", body)
	}
	if tag := inputTag(t, body, "online"); !strings.Contains(tag, "checked") {
		t.Errorf("online: %s", tag)
	}
	if tag := inputTag(t, body, "password"); !strings.Contains(tag, `value=""`) {
		t.Errorf("password: %s", tag)
	}
	for _, tag := range []string{inputTag(t, body, "cert"), inputTag(t, body, "key")} {
		if strings.Contains(tag, "value=") {
			t.Errorf("a file input has a value: %s", tag)
		}
	}
	wantNoSecret(t, body, cascadePw)
	if strings.Contains(body, keyBody(keyPEM)) || strings.Contains(body, "BEGIN") {
		t.Error("the key or the certificate is in the page")
	}
}

// What the form could not have sent as such is refused before the CSRF check
// and before the server is asked anything.
func TestCascadeCreateMalformed(t *testing.T) {
	for _, tc := range []struct {
		name string
		kv   []string
		code int
	}{
		{"repeated name", []string{"+name", "other"}, 400},
		{"repeated auth", []string{"+auth", "cert"}, 400},
		{"repeated online", []string{"online", "1", "+online", "1"}, 400},
		{"unknown field", []string{"bogus", "1"}, 400},
		{"online neither 1 nor absent", []string{"online", "2"}, 400},
		{"file field as text", []string{"+key", "-----BEGIN PRIVATE KEY-----"}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			r := cascadePost(b, nil, tc.kv...)
			if r.Code != tc.code {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			if e.fake.MethodCount("CreateLink") != 0 || len(e.fake.Links()) != 0 {
				t.Error("a cascade was created")
			}
		})
	}
	t.Run("not multipart", func(t *testing.T) {
		e, b := listenerBrowser(t)
		r := b.post("/cascades/new", url.Values{"csrf": {b.sessionCSRF()}, "name": {"x"}, "hub": {"DEFAULT"}})
		if r.Code != 400 || e.fake.MethodCount("CreateLink") != 0 {
			t.Errorf("%d", r.Code)
		}
	})
	t.Run("no CSRF token", func(t *testing.T) {
		e, b := listenerBrowser(t)
		req := cascadeRequest(b, nil, "csrf", "")
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		if rec.Code != 403 || e.fake.MethodCount("CreateLink") != 0 {
			t.Errorf("%d", rec.Code)
		}
	})
	t.Run("file too large", func(t *testing.T) {
		e, b := listenerBrowser(t)
		r := cascadePost(b, map[string][]byte{"cert": bytes.Repeat([]byte("a"), certificateFileLimit+1)}, "auth", "cert", "username", "u")
		if r.Code != 413 || e.fake.MethodCount("CreateLink") != 0 {
			t.Errorf("%d", r.Code)
		}
	})
	t.Run("not logged in", func(t *testing.T) {
		e, b := listenerBrowser(t)
		req := cascadeRequest(b, nil)
		req.Header.Del("Cookie")
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		if rec.Code == 200 || e.fake.MethodCount("CreateLink") != 0 {
			t.Errorf("%d", rec.Code)
		}
	})
}

func TestCascadeCreateExists(t *testing.T) {
	e, b := listenerBrowser(t)
	seedCascade(t, e, "DEFAULT", "VERSO-B", "x.example.it", "X")
	r := cascadePost(b, nil, "name", "verso-b", "auth", "radius", "username", "u", "password", cascadePw)
	if r.Code != 409 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantFieldError(t, r, "name", e.tr("cascades.exists"))
	wantNoSecret(t, r.Body.String(), cascadePw)
	if e.fake.MethodCount("CreateLink") != 2 { // the seed and the 59
		t.Errorf("CreateLink called %d times", e.fake.MethodCount("CreateLink"))
	}
	if l := onlyLink(t, e); l.Config.AccountName != "VERSO-B" || l.Config.Hostname != "x.example.it" {
		t.Errorf("the existing cascade changed: %+v", l)
	}
	wantAudit(t, e, `"action":"cascade_created"`, `"result":"refused"`, `"object":"verso-b"`)
	// Only ASCII letters fold in a name: two cascades that differ in an accented one.
	seedCascade(t, e, "DEFAULT", "Città", "x.example.it", "X")
	wantRedirect(t, cascadePost(b, nil, "name", "CITTÀ"), "/cascades/status?hub=DEFAULT&name=CITT%C3%80&notice=cascades.created")
	if r := cascadePost(b, nil, "name", "città"); r.Code != 409 {
		t.Errorf("città: %d", r.Code)
	}
	if n := len(e.fake.Links()); n != 3 {
		t.Errorf("%d cascades", n)
	}
	// The same name in another Hub is another cascade.
	seedLab(t, e)
	wantRedirect(t, cascadePost(b, nil, "name", "VERSO-b", "hub", "LAB"), "/cascades/status?hub=LAB&name=VERSO-b&notice=cascades.created")
}

// Refusals of the server that the form does not answer itself are the error page
// with the code; a Hub that went away is an error under the Hub.
func TestCascadeCreateRefused(t *testing.T) {
	t.Run("other code", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("CreateLink", 52)
		r := cascadePost(b, nil, "auth", "radius", "username", "u", "password", cascadePw)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("error.api", 52), softetherErrorText("en", 52))
		wantNoSecret(t, r.Body.String(), cascadePw)
		wantAudit(t, e, `"action":"cascade_created"`, `"result":"refused"`)
		if e.fake.MethodCount("CreateLink") != 1 || len(e.fake.Links()) != 0 {
			t.Error("retried, or created")
		}
	})
	t.Run("Hub gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("CreateLink", 8)
		r := cascadePost(b, nil)
		if r.Code != 409 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "hub", e.tr("cascades.hub_unknown"))
	})
	t.Run("online refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("SetLinkOnline", 52)
		wantRedirect(t, cascadePost(b, nil, "online", "1"), "/cascades/status?hub=DEFAULT&name=to-milan&notice=cascades.created_offline")
		if l := onlyLink(t, e); l.Online {
			t.Error("online")
		}
		if e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("SetLinkOnline was repeated")
		}
		wantAudit(t, e, `"action":"cascade_online"`, `"result":"refused"`)
	})
}

func TestCascadeCreateKeyMismatch(t *testing.T) {
	e, b := listenerBrowser(t)
	certPEM, keyPEM := rsaPair(t, "casc.example")
	_, otherKey := rsaPair(t, "other.example")
	for _, k := range [][]byte{otherKey, keyPEM[:0]} {
		files := map[string][]byte{"cert": certPEM, "key": k}
		r := cascadePost(b, files, "auth", "cert", "username", "casc")
		if r.Code != 400 {
			t.Fatalf("%d", r.Code)
		}
		if len(k) > 0 {
			wantFieldError(t, r, "key", e.tr("cert.key_mismatch"))
		} else {
			wantFieldError(t, r, "key", e.tr("cert.no_key"))
		}
		for _, secret := range []string{keyBody(otherKey), keyBody(keyPEM)} {
			if strings.Contains(r.Body.String(), secret) {
				t.Error("a key is in the page")
			}
		}
	}
	if e.fake.MethodCount("CreateLink") != 0 {
		t.Error("something was sent to the server")
	}
	for _, secret := range []string{keyBody(otherKey), keyBody(keyPEM)} {
		if leaksInLog(e.audit.String(), secret) {
			t.Error("a key is in the log")
		}
	}
}

func TestCascadeCreateUncertain(t *testing.T) {
	notice := func(key string) string { return "/cascades/status?hub=DEFAULT&name=to-milan&notice=" + key }
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("CreateLink")
		wantRedirect(t, cascadePost(b, nil, "auth", "radius", "username", "u", "password", cascadePw), notice("cascades.created"))
		if e.fake.MethodCount("CreateLink") != 1 || e.fake.MethodCount("SetLinkOnline") != 0 {
			t.Error("retried")
		}
		onlyLink(t, e)
		wantAudit(t, e, `"action":"cascade_created"`, `"result":"uncertain"`)
	})
	t.Run("applied, online asked: the state is reported, not changed", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("CreateLink")
		wantRedirect(t, cascadePost(b, nil, "online", "1"), notice("cascades.created_offline"))
		if e.fake.MethodCount("CreateLink") != 1 || e.fake.MethodCount("SetLinkOnline") != 0 {
			t.Error("retried, or put online blindly")
		}
		if l := onlyLink(t, e); l.Online {
			t.Error("online")
		}
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropBefore("CreateLink")
		r := cascadePost(b, nil, "auth", "radius", "username", "u", "password", cascadePw)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cascades.not_created", isolate("to-milan")))
		wantNoSecret(t, r.Body.String(), cascadePw)
		if e.fake.MethodCount("CreateLink") != 1 || len(e.fake.Links()) != 0 {
			t.Error("retried, or created")
		}
	})
	// Only ASCII letters fold in a name: "Città" is not there under "CITTÀ".
	t.Run("not applied, another cascade of a name that folds only partly", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "Città", "vpn.milano.example.it", "SEDE")
		e.fake.DropBefore("CreateLink")
		r := cascadePost(b, nil, "name", "CITTÀ")
		if r.Code != http.StatusBadGateway {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cascades.not_created", isolate("CITTÀ")))
	})
	t.Run("same spelling the server folds: its spelling is used", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "TO-MILAN", "vpn.milano.example.it", "SEDE")
		e.fake.DropBefore("CreateLink")
		wantRedirect(t, cascadePost(b, nil), "/cascades/status?hub=DEFAULT&name=TO-MILAN&notice=cascades.created")
	})
	// A cascade of that name is there, but it is not the one sent: not "created".
	for _, tc := range []struct{ name, host, remote string }{
		{"another server", "other.example.it", "SEDE"},
		{"another remote Hub", "vpn.milano.example.it", "ALTRA"},
	} {
		t.Run("not applied, "+tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			seedCascade(t, e, "DEFAULT", "To-Milan", tc.host, tc.remote)
			e.fake.DropBefore("CreateLink")
			r := cascadePost(b, nil, "auth", "radius", "username", "u", "password", cascadePw)
			if r.Code == http.StatusSeeOther {
				t.Fatalf("redirected to %s", r.Header().Get("Location"))
			}
			wantBody(t, r, e.tr("write.uncertain"), e.tr("cascades.create_other", isolate("To-Milan")))
			wantNoSecret(t, r.Body.String(), cascadePw)
			if e.fake.MethodCount("CreateLink") != 2 { // the seed and the one that was lost
				t.Error("retried")
			}
		})
	}
	t.Run("server gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.StopAfter("CreateLink")
		r := cascadePost(b, nil, "auth", "radius", "username", "u", "password", cascadePw)
		e.fake.Start()
		wantBody(t, r, e.tr("write.uncertain"))
		wantNoSecret(t, r.Body.String(), cascadePw)
		if e.fake.MethodCount("CreateLink") != 1 {
			t.Error("retried")
		}
	})
	t.Run("online applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("SetLinkOnline")
		wantRedirect(t, cascadePost(b, nil, "online", "1"), notice("cascades.created"))
		if e.fake.MethodCount("CreateLink") != 1 || e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("repeated")
		}
		if l := onlyLink(t, e); !l.Online {
			t.Error("offline")
		}
		wantAudit(t, e, `"action":"cascade_online"`, `"result":"uncertain"`)
	})
	t.Run("online not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropBefore("SetLinkOnline")
		wantRedirect(t, cascadePost(b, nil, "online", "1"), notice("cascades.created_offline"))
		if e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("repeated")
		}
		if l := onlyLink(t, e); l.Online {
			t.Error("online")
		}
	})
	t.Run("online, server gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.StopAfter("SetLinkOnline")
		r := cascadePost(b, nil, "online", "1")
		e.fake.Start()
		wantBody(t, r, e.tr("write.uncertain"))
		if e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("repeated")
		}
	})
}

// A Hub that is deleted while the request waits for the lock is an error under
// the Hub, and with no Hub left the list; nothing is created.
func TestCascadeCreateHubGoneUnderLock(t *testing.T) {
	for _, tc := range []struct {
		name string
		hubs []string
		want func(t *testing.T, e *env, r *httptest.ResponseRecorder)
	}{
		{"another Hub is left", []string{"LAB"}, func(t *testing.T, e *env, r *httptest.ResponseRecorder) {
			if r.Code != http.StatusConflict {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, "hub", e.tr("cascades.hub_unknown"))
			wantBody(t, r, `<option value="LAB"`)
		}},
		{"no Hub is left", nil, func(t *testing.T, e *env, r *httptest.ResponseRecorder) {
			wantRedirect(t, r, "/cascades")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			unlock := e.srv.objects.Lock(cascadeLock("DEFAULT", "to-milan"))
			defer func() {
				if unlock != nil {
					unlock()
				}
			}()
			enums := e.fake.MethodCount("EnumLink")
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- cascadePost(b, nil) }()
			// The form has been read once the Hub's cascades have been listed.
			deadline := time.Now().Add(5 * time.Second)
			for e.fake.MethodCount("EnumLink") == enums {
				if time.Now().After(deadline) {
					t.Fatal("the request did not read the Hubs")
				}
				time.Sleep(5 * time.Millisecond)
			}
			e.fake.SetHubs(tc.hubs...)
			unlock()
			unlock = nil
			select {
			case r := <-done:
				tc.want(t, e, r)
			case <-time.After(5 * time.Second):
				t.Fatal("the request did not finish")
			}
			if n := e.fake.MethodCount("CreateLink"); n != 0 {
				t.Errorf("CreateLink called %d times", n)
			}
		})
	}
}

func TestCascadeCreateNotStandalone(t *testing.T) {
	for _, st := range []rpcapi.ServerType{rpcapi.ServerTypeFarmController, rpcapi.ServerTypeFarmMember} {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(st)
		r := cascadePost(b, nil)
		if r.Code != http.StatusConflict {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cascades.not_standalone"))
		for _, m := range []string{"CreateLink", "SetLinkOnline", "EnumHub", "EnumLink"} {
			if n := e.fake.MethodCount(m); n != 0 {
				t.Errorf("%s called %d times", m, n)
			}
		}
	}
}

// A server with no Hub has nothing to create a cascade in: back to the list.
func TestCascadeCreateNoHubs(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs()
	wantRedirect(t, cascadePost(b, nil), "/cascades")
	if e.fake.MethodCount("CreateLink") != 0 {
		t.Error("CreateLink called")
	}
}

// The password, its hash, the key and the certificate are in no log, at the
// debug level, in no audit record and in no page.
func TestCascadeCreateNoSecrets(t *testing.T) {
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e := newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	e.writeAdminIP("127.0.0.1/32\n")
	e.srv.ProbeOnce(context.Background())
	b := e.browser()
	wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")

	certPEM, keyPEM := rsaPair(t, "casc.example")
	_, otherKey := rsaPair(t, "other.example")
	keyDER, err := certutil.KeyDER(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	var pages []string
	post := func(files map[string][]byte, kv ...string) {
		pages = append(pages, cascadePost(b, files, kv...).Body.String())
	}
	good := map[string][]byte{"cert": certPEM, "key": keyPEM}
	post(nil, "name", "p", "auth", "password", "username", "casc", "password", cascadePw, "online", "1")
	post(nil, "name", "r", "auth", "radius", "username", "rad", "password", cascadePw+"-radius")
	post(good, "name", "c", "auth", "cert", "username", "cu", "online", "1")
	post(nil, "name", "p", "auth", "password", "username", "casc", "password", cascadePw) // exists
	post(nil, "name", "bad name\x01", "auth", "password", "username", "casc", "password", cascadePw)
	post(map[string][]byte{"cert": certPEM, "key": otherKey}, "name", "m", "auth", "cert", "username", "cu")
	fake.RefuseOnce("CreateLink", 52)
	post(nil, "name", "x", "auth", "password", "username", "casc", "password", cascadePw)
	fake.DropAfter("CreateLink")
	post(nil, "name", "u", "auth", "password", "username", "casc", "password", cascadePw)
	fake.DropBefore("CreateLink")
	post(nil, "name", "v", "auth", "password", "username", "casc", "password", cascadePw)

	hash := softether.HashCascadePassword("casc", cascadePw)
	secrets := []string{
		cascadePw, cascadePw + "-radius", keyBody(keyPEM), keyBody(otherKey),
		base64.StdEncoding.EncodeToString(hash), base64.RawStdEncoding.EncodeToString(hash),
		base64.StdEncoding.EncodeToString(keyDER), base64.StdEncoding.EncodeToString(pemDER(t, certPEM)),
	}
	out := e.audit.String()
	for _, s := range secrets {
		if leaksInLog(out, s) {
			t.Errorf("a secret of %d bytes is in the log", len(s))
		}
		for _, p := range pages {
			if leaksSecret(p, s) {
				t.Errorf("a secret of %d bytes is in a page", len(s))
			}
		}
	}
	for _, want := range []string{`"action":"cascade_created"`, `"action":"cascade_online"`, `"object":"p"`, `"msg":"rpc call","method":"CreateLink"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s", want)
		}
	}
	if n := len(fake.Links()); n != 4 { // p, r, c and the applied u
		t.Errorf("%d cascades on the server", n)
	}
}

// The Hub of the create form is matched as the server matches names, ASCII
// letters only: "DEſK" (a long s, which Unicode folds to s) is not DESK.
func TestCascadeCreateHubASCIIFold(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DESK")
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, cascadeRequest(b, nil, "hub", "DEſK"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code %d\n%s", rec.Code, rec.Body.String())
	}
	wantFieldError(t, rec, "hub", e.tr("cascades.hub_unknown"))
	if n := e.fake.MethodCount("CreateLink"); n != 0 {
		t.Fatalf("CreateLink called %d times", n)
	}
	// ASCII case is folded: desk is DESK.
	rec = httptest.NewRecorder()
	e.srv.ServeHTTP(rec, cascadeRequest(b, nil, "hub", "desk"))
	wantRedirect(t, rec, "/cascades/status?hub=DESK&name=to-milan&notice=cascades.created")
}
