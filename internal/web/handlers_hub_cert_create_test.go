// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"archive/zip"
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const (
	createHQ   = "/hub/certs/create?hub=HQ"
	downloadHQ = "/hub/certs/create/download?hub=HQ"
)

// certCreateRequest is the Create certificate form as a browser sends it for
// the Hub HQ: multipart, every file input there (empty when files has none
// for it). The fields start as the page leaves them; kv sets them.
func certCreateRequest(b *browser, files map[string][]byte, kv ...string) *http.Request {
	b.e.t.Helper()
	fields := map[string]string{
		"csrf": b.sessionCSRF(), "hub": "HQ", "cn": "Created Root", "o": "", "ou": "", "l": "", "st": "", "c": "",
		"serial": "", "days": "3650", "bits": "2048", "kind": "root", "issuer_password": "",
		"format": "zip", "p12_password": "", "p12_password2": "", "use": "download", "user": "",
	}
	for i := 0; i < len(kv); i += 2 {
		fields[kv[i]] = kv[i+1]
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	for _, name := range []string{"issuer_cert", "issuer_key", "issuer_p12"} {
		p, _ := mw.CreateFormFile(name, name)
		_, _ = p.Write(files[name])
	}
	_ = mw.Close()
	r := httptest.NewRequest("POST", "https://web.test"+certCreatePath, &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	return r
}

func certCreate(b *browser, files map[string][]byte, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, certCreateRequest(b, files, kv...))
	return rec
}

// zipPair opens the ZIP a download gave: the certificate of name.cer and the
// key of name.key, which must be its key.
func zipPair(t *testing.T, data []byte, name string) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("not a ZIP: %v", err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name], _ = io.ReadAll(rc)
		rc.Close()
	}
	if len(files) != 2 || files[name+".cer"] == nil || files[name+".key"] == nil {
		t.Fatalf("the ZIP has %d files, want %s.cer and %s.key", len(files), name, name)
	}
	der, _, err := certutil.ParsePair(files[name+".cer"], files[name+".key"])
	if err != nil {
		t.Fatalf("the files are not a certificate and its key: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(files[name+".key"])
	key, err := x509.ParsePKCS1PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

// keyPieces are pieces of the private key as a log could carry it: of the
// base64 of its PKCS#1 and PKCS#8 forms, and of its private exponent in
// hexadecimal and decimal.
func keyPieces(t *testing.T, key *rsa.PrivateKey) []string {
	t.Helper()
	p8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	p1 := x509.MarshalPKCS1PrivateKey(key)
	// From the middle: the start of the DER is the same for every key.
	return []string{
		base64.StdEncoding.EncodeToString(p1[len(p1)/2 : len(p1)/2+48]),
		base64.StdEncoding.EncodeToString(p8[len(p8)/2 : len(p8)/2+48]),
		key.D.Text(16)[:48], key.D.Text(10)[:48], key.Primes[0].Text(16)[:48],
	}
}

// wantNoSecrets fails when the log (audit events and operational messages)
// or one of the pages holds one of the secrets.
func wantNoSecrets(t *testing.T, e *env, secrets []string, pages ...*httptest.ResponseRecorder) {
	t.Helper()
	log := e.audit.String()
	for _, s := range secrets {
		if s == "" {
			t.Fatal("an empty secret")
		}
		if strings.Contains(log, s) || strings.Contains(strings.ToLower(log), strings.ToLower(s)) {
			t.Errorf("the log holds %q", s)
		}
		for i, p := range pages {
			if strings.Contains(p.Body.String(), s) || strings.Contains(p.Header().Get("Location"), s) {
				t.Errorf("page %d holds %q", i, s)
			}
		}
	}
}

// download gets the file that waits for the browser, which must be there.
func download(t *testing.T, b *browser, target string) *httptest.ResponseRecorder {
	t.Helper()
	r := b.get(target)
	if r.Code != http.StatusOK {
		t.Fatalf("download: code %d\n%s", r.Code, r.Body.String())
	}
	if got := r.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	return r
}

func TestCertBundleStore(t *testing.T) {
	clk := newClock()
	st := newCertBundleStore(clk.Now)
	if _, ok := st.Take("a", "HQ"); ok {
		t.Fatal("a file in an empty store")
	}
	st.Put("a", certBundle{Data: []byte("one"), Hub: "HQ", Use: certUseCA, Name: "ca.zip"})
	// The pages see what it is, not the file.
	if b, ok := st.Peek("a"); !ok || b.Data != nil || b.Size != 3 || b.Use != certUseCA || !b.Created.Equal(clk.Now()) {
		t.Fatalf("peek %+v %v", b, ok)
	}
	// Another session, and another Hub, do not get it; and it stays.
	if _, ok := st.Take("b", "HQ"); ok {
		t.Error("another session took the file")
	}
	if _, ok := st.Peek("b"); ok {
		t.Error("another session sees the file")
	}
	if _, ok := st.Take("a", "Branch"); ok {
		t.Error("taken for another Hub")
	}
	// A new one replaces it.
	st.Put("a", certBundle{Data: []byte("two"), Hub: "HQ"})
	b, ok := st.Take("a", "hq") // the Hub as the server compares it
	if !ok || string(b.Data) != "two" {
		t.Fatalf("take %q %v", b.Data, ok)
	}
	// Once.
	if _, ok := st.Take("a", "HQ"); ok {
		t.Error("taken twice")
	}
	if _, ok := st.Peek("a"); ok {
		t.Error("still there after it was taken")
	}
	// One that did not reach the browser goes back with its age, unless
	// another took its place or its time is over.
	clk.Add(4 * time.Minute)
	st.Restore("a", b)
	if got, ok := st.Peek("a"); !ok || !got.Created.Equal(b.Created) {
		t.Errorf("not restored with its age: %+v %v", got, ok)
	}
	clk.Add(certBundleTTL - 4*time.Minute - time.Second)
	if _, ok := st.Peek("a"); !ok {
		t.Error("expired before its time")
	}
	clk.Add(time.Second)
	if _, ok := st.Peek("a"); ok {
		t.Error("still there after its time")
	}
	if _, ok := st.Take("a", "HQ"); ok {
		t.Error("taken after its time")
	}
	st.Restore("a", b)
	if _, ok := st.Peek("a"); ok {
		t.Error("an expired file was restored")
	}
	st.Put("a", certBundle{Data: []byte("three"), Hub: "HQ"})
	fresh, _ := st.Take("a", "HQ")
	st.Put("a", certBundle{Data: []byte("four"), Hub: "HQ"})
	st.Restore("a", fresh)
	if got, _ := st.Take("a", "HQ"); string(got.Data) != "four" {
		t.Errorf("a restored file replaced a newer one: %q", got.Data)
	}
	// The sessions that ended lose theirs, and so do the expired ones, also
	// when another session creates one.
	st.Put("live", certBundle{Hub: "HQ"})
	st.Put("dead", certBundle{Hub: "HQ"})
	st.Sweep(func(id string) bool { return id == "live" })
	if _, ok := st.Peek("dead"); ok {
		t.Error("the file of a session that ended is still there")
	}
	if _, ok := st.Peek("live"); !ok {
		t.Error("the file of a live session was swept")
	}
	clk.Add(certBundleTTL)
	st.Put("other", certBundle{Hub: "HQ"})
	st.mu.Lock()
	n := len(st.bySession)
	st.mu.Unlock()
	if n != 1 {
		t.Errorf("%d files in the store, want the new one only", n)
	}
	st.Drop("other")
	if _, ok := st.Peek("other"); ok {
		t.Error("still there after Drop")
	}
}

func TestHubCertCreatePage(t *testing.T) {
	e, server, hub := usersEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get(certsPath(b, server, certCreatePath))
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("hubcerts.tab_create"), e.tr("hubcertcreate.lead"), e.tr("hubcertcreate.submit"),
				`<option value="download" selected>`, `<option value="root" selected>`, `<option value="zip" selected>`, `<option value="2048" selected>`,
				`name="days" value="3650"`, `enctype="multipart/form-data"`, `<a href="/hub/certs/create?hub=HQ" aria-current="page">`)
			if strings.Contains(body, "!hubcertcreate.") || strings.Contains(body, "!hubcerts.") || strings.Contains(body, "!cert.") {
				t.Error("a catalog key is missing")
			}
			if strings.Contains(body, `id="cert-bundle"`) || strings.Contains(body, "disabled") {
				t.Errorf("a download or a disabled choice on a new page\n%s", body)
			}
			// The password fields are never filled.
			for _, f := range []string{"p12_password", "p12_password2", "issuer_password"} {
				if !strings.Contains(body, `name="`+f+`" type="password" value=""`) {
					t.Errorf("field %s is not an empty password field", f)
				}
			}
			// The tab is on the other two tabs, and the entry of the menu stays current.
			for _, p := range []string{"/hub/certs", "/hub/certs/crl"} {
				if !slices.Contains(hrefs(b.get(certsPath(b, server, p)).Body.String()), createHQ) {
					t.Errorf("%s has no link to the tab", p)
				}
			}
			if !strings.Contains(body, `href="/hub/certs?hub=HQ" aria-current="true"`) {
				t.Errorf("the menu entry of the certificates is not current\n%s", body)
			}
		})
	}
	t.Run("italian", func(t *testing.T) {
		r := server.do("GET", createHQ, nil, map[string]string{"Accept-Language": "it"})
		wantBody(t, r, e.trLang("it", "hubcerts.tab_create"), e.trLang("it", "hubcertcreate.use_ca"))
		if strings.Contains(r.Body.String(), "!hubcertcreate.") {
			t.Error("a catalog key is missing in Italian")
		}
	})
	t.Run("from the list of the CAs", func(t *testing.T) {
		want := certCreateURL("HQ", certUseCA, "")
		list := server.get(certsHQ)
		if !slices.Contains(hrefs(list.Body.String()), want) {
			t.Fatalf("no link %s in the list", want)
		}
		wantBody(t, list, e.tr("hubcerts.create_ca"))
		wantBody(t, server.get(want), `<option value="ca" selected>`, `<option value="root" selected>`)
	})
	t.Run("from the user", func(t *testing.T) {
		want := certCreateURL("HQ", certUseUser, "bob")
		tab := server.get("/hub/user/auth?hub=HQ&user=bob")
		if !slices.Contains(hrefs(tab.Body.String()), want) {
			t.Fatalf("no link %s in the Authentication tab", want)
		}
		wantBody(t, tab, e.tr("hubuser.cert_create"), e.tr("hubuser.cert_create_note"))
		// The name of the user is the Common Name, as in the Server Manager.
		wantBody(t, server.get(want), `<option value="user" selected>`, `name="user" value="bob"`, `name="cn" value="bob"`)
		// The default user of RADIUS cannot have a certificate: no link.
		e.fake.AddUser("HQ", rpcapi.SetUser{Name: "*", AuthType: rpcapi.UserAuthTypeRadius})
		if body := server.get("/hub/user/auth?hub=HQ&user=*").Body.String(); strings.Contains(body, `id="cert-create"`) {
			t.Error("the link is on the page of the user *")
		}
	})
	t.Run("bad query", func(t *testing.T) {
		for _, q := range []string{"&use=other", "&use=ca&use=user", "&use=ca&user=bob", "&use=user&user=a%2Fb", "&use=user&user=a&user=b"} {
			if r := server.get(createHQ + q); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", q, r.Code)
			}
		}
	})
}

func TestHubCertCreateDownload(t *testing.T) {
	for _, who := range []string{"server", "hub"} {
		t.Run(who, func(t *testing.T) {
			e, server, hub := usersEnv(t)
			b := map[string]*browser{"server": server, "hub": hub}[who]
			r := certCreate(b, nil, "cn", " Created Root ", "o", "Example", "c", "it", "serial", "1a:2b", "days", "30")
			wantRedirect(t, r, createHQ)
			// Nothing was written to the VPN server.
			if e.fake.MethodCount("AddCa")+e.fake.MethodCount("SetUser") != 0 {
				t.Error("a write for a certificate that is only to download")
			}
			wantAudit(t, e, `"action":"certificate_created"`, `"hub":"HQ"`, `"detail":"root rsa2048 zip use=download"`)
			if e.auditHas("Created Root") {
				t.Error("the Common Name is in the log")
			}
			// The page offers the download, with the Hub.
			page := b.get(certsPath(b, server, certCreatePath))
			wantBody(t, page, `id="cert-bundle"`, e.tr("hubcertcreate.ready"), e.tr("hubcertcreate.download"))
			if !slices.Contains(hrefs(page.Body.String()), downloadHQ) {
				t.Fatalf("no link %s", downloadHQ)
			}
			// The other pages of the certificates do not: it is not a CA of the Hub.
			if body := b.get(certsPath(b, server, "/hub/certs")).Body.String(); strings.Contains(body, `id="cert-bundle"`) {
				t.Error("the list of the CAs offers a file that is not a CA's")
			}
			// A HEAD has no body to carry the file: it leaves it there.
			if h := b.do("HEAD", certsPath(b, server, certCreatePath+"/download"), nil, nil); h.Code != http.StatusOK || h.Body.Len() != 0 {
				t.Errorf("HEAD: code %d, %d bytes", h.Code, h.Body.Len())
			}
			dl := download(t, b, certsPath(b, server, certCreatePath+"/download"))
			if got := dl.Header().Get("Content-Disposition"); got != `attachment; filename="certificate.zip"` {
				t.Errorf("Content-Disposition %q", got)
			}
			if got := dl.Header().Get("Content-Type"); got != "application/zip" {
				t.Errorf("Content-Type %q", got)
			}
			c, key := zipPair(t, dl.Body.Bytes(), "certificate")
			if got := c.Subject.String(); got != "CN=Created Root,O=Example,C=IT" {
				t.Errorf("subject %q", got)
			}
			if c.SerialNumber.Cmp(big.NewInt(0x1a2b)) != 0 || c.NotAfter.Sub(c.NotBefore) != 30*24*time.Hour || !c.NotBefore.Equal(e.clock.Now()) {
				t.Errorf("serial %x, validity %v from %v", c.SerialNumber, c.NotAfter.Sub(c.NotBefore), c.NotBefore)
			}
			if !c.IsCA || c.CheckSignatureFrom(c) != nil || key.N.BitLen() != 2048 {
				t.Error("not a self-signed certificate with SoftEther's extensions and a key of 2048 bits")
			}
			wantAudit(t, e, `"action":"certificate_bundle_downloaded"`, `"detail":"zip"`)
			// Once: the second download says the key is gone, and so does the page.
			again := b.get(certsPath(b, server, certCreatePath+"/download"))
			if again.Code != http.StatusNotFound {
				t.Fatalf("second download: code %d", again.Code)
			}
			wantBody(t, again, e.tr("hubcertcreate.gone"))
			if body := b.get(certsPath(b, server, certCreatePath)).Body.String(); strings.Contains(body, `id="cert-bundle"`) {
				t.Error("the page still offers the download")
			}
			if n := strings.Count(e.audit.String(), `"action":"certificate_bundle_downloaded"`); n != 1 {
				t.Errorf("%d downloads audited, want 1", n)
			}
			wantNoSecrets(t, e, keyPieces(t, key), r, page, again)
		})
	}
}

func TestHubCertCreatePKCS12(t *testing.T) {
	const password = "Segreta-del-P12 è lunga"
	e, server, _ := usersEnv(t)
	// The two passwords must be the same; neither comes back in the page.
	r := certCreate(server, nil, "format", "p12", "p12_password", password, "p12_password2", password+"x")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("mismatch: code %d", r.Code)
	}
	wantFieldError(t, r, "p12_password2", e.tr("hubuser.password_mismatch"))
	wantBody(t, r, `<option value="p12" selected>`, `name="cn" value="Created Root"`)
	if _, ok := e.srv.certBundles.Peek(server.session().ID); ok {
		t.Error("a file waits after a form with errors")
	}
	bad := certCreate(server, nil, "format", "p12", "p12_password", "pw\U0001F600", "p12_password2", "pw\U0001F600")
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("emoji: code %d", bad.Code)
	}
	wantFieldError(t, bad, "p12_password", e.tr("hubcertcreate.p12_password_bad", maxP12Password))
	wantNoSecrets(t, e, []string{password, "pw\U0001F600"}, r, bad)

	ok := certCreate(server, nil, "format", "p12", "p12_password", password, "p12_password2", password, "bits", "3072")
	wantRedirect(t, ok, createHQ)
	wantAudit(t, e, `"detail":"root rsa3072 p12 use=download"`)
	dl := download(t, server, downloadHQ)
	if got := dl.Header().Get("Content-Disposition"); got != `attachment; filename="certificate.p12"` {
		t.Errorf("Content-Disposition %q", got)
	}
	if got := dl.Header().Get("Content-Type"); got != "application/x-pkcs12" {
		t.Errorf("Content-Type %q", got)
	}
	k, c, chain, err := pkcs12.DecodeChain(dl.Body.Bytes(), password)
	if err != nil {
		t.Fatalf("the file does not open with the password: %v", err)
	}
	key := k.(*rsa.PrivateKey)
	if !key.PublicKey.Equal(c.PublicKey) || len(chain) != 0 || c.Subject.CommonName != "Created Root" || key.N.BitLen() != 3072 {
		t.Errorf("not the pair: %s, %d bits, chain %d", c.Subject, key.N.BitLen(), len(chain))
	}
	if _, _, _, err := pkcs12.DecodeChain(dl.Body.Bytes(), "other"); err == nil {
		t.Error("the file opens with another password")
	}
	wantAudit(t, e, `"action":"certificate_bundle_downloaded"`, `"detail":"p12"`)
	wantNoSecrets(t, e, append(keyPieces(t, key), password), ok)

	// An empty password is allowed, as in the Server Manager.
	wantRedirect(t, certCreate(server, nil, "format", "p12"), createHQ)
	if _, _, _, err := pkcs12.DecodeChain(download(t, server, downloadHQ).Body.Bytes(), ""); err != nil {
		t.Errorf("empty password: %v", err)
	}
	// The passwords of another format are ignored.
	wantRedirect(t, certCreate(server, nil, "format", "zip", "p12_password", "a", "p12_password2", "b"), createHQ)
}

// issuerFiles are a root certificate and its key for the form: the two PEM
// files and the PKCS#12 with password.
func issuerFiles(t *testing.T, password string) (root *x509.Certificate, key *rsa.PrivateKey, certPEM, keyPEM, p12 []byte) {
	t.Helper()
	// Valid before the clock of the tests.
	der, key, err := certutil.Create(certutil.CreateRequest{Subject: certutil.Subject{CommonName: "Issuing Root"}}, newClock().Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	p12, err = certutil.BundlePKCS12(der, key, password)
	if err != nil {
		t.Fatal(err)
	}
	return root, key, certPEM, keyPEM, p12
}

func TestHubCertCreateSigned(t *testing.T) {
	const issuerPassword = "Password-di-chi-firma"
	e, server, _ := usersEnv(t)
	root, rootKey, certPEM, keyPEM, p12 := issuerFiles(t, issuerPassword)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	signed := func(t *testing.T, r *httptest.ResponseRecorder) *rsa.PrivateKey {
		t.Helper()
		wantRedirect(t, r, createHQ)
		c, key := zipPair(t, download(t, server, downloadHQ).Body.Bytes(), "certificate")
		if c.Issuer.String() != root.Subject.String() || c.Subject.CommonName != "leaf" {
			t.Errorf("issuer %q, subject %q", c.Issuer, c.Subject)
		}
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: e.clock.Now().Add(time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Errorf("the chain does not verify: %v", err)
		}
		return key
	}
	t.Run("PEM", func(t *testing.T) {
		r := certCreate(server, map[string][]byte{"issuer_cert": certPEM, "issuer_key": keyPEM}, "cn", "leaf", "kind", "signed")
		key := signed(t, r)
		wantAudit(t, e, `"detail":"signed rsa2048 zip use=download"`)
		wantNoSecrets(t, e, append(keyPieces(t, key), keyPieces(t, rootKey)...), r)
	})
	t.Run("PKCS#12", func(t *testing.T) {
		r := certCreate(server, map[string][]byte{"issuer_p12": p12}, "cn", "leaf", "kind", "signed", "issuer_password", issuerPassword)
		key := signed(t, r)
		wantNoSecrets(t, e, append(append(keyPieces(t, key), keyPieces(t, rootKey)...), issuerPassword), r)
	})
	t.Run("errors", func(t *testing.T) {
		_, _, _, otherKey, _ := issuerFiles(t, "x")
		ecCert, ecKey := ecPair(t)
		for name, tc := range map[string]struct {
			files      map[string][]byte
			password   string
			field, key string
		}{
			"nothing":        {nil, "", "issuer_cert", "hubcertcreate.issuer_required"},
			"no key":         {map[string][]byte{"issuer_cert": certPEM}, "", "issuer_key", "cert.no_key"},
			"no certificate": {map[string][]byte{"issuer_key": keyPEM}, "", "issuer_cert", "cert.no_cert"},
			"mismatch":       {map[string][]byte{"issuer_cert": certPEM, "issuer_key": otherKey}, "", "issuer_key", "cert.key_mismatch"},
			"junk":           {map[string][]byte{"issuer_cert": []byte("junk"), "issuer_key": keyPEM}, "", "issuer_cert", "cert.invalid_pem"},
			"EC":             {map[string][]byte{"issuer_cert": ecCert, "issuer_key": ecKey}, "", "issuer_key", "hubcertcreate.issuer_not_rsa"},
			"both":           {map[string][]byte{"issuer_cert": certPEM, "issuer_key": keyPEM, "issuer_p12": p12}, issuerPassword, "issuer_p12", "hubcertcreate.issuer_both"},
			"wrong password": {map[string][]byte{"issuer_p12": p12}, "Sbagliata-per-il-P12", "issuer_password", "hubcertcreate.p12_wrong_password"},
			"not a PKCS#12":  {map[string][]byte{"issuer_p12": certPEM}, "", "issuer_p12", "hubcertcreate.p12_invalid"},
		} {
			r := certCreate(server, tc.files, "cn", "leaf", "kind", "signed", "issuer_password", tc.password)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("%s: code %d\n%s", name, r.Code, r.Body.String())
			}
			wantFieldError(t, r, tc.field, e.tr(tc.key))
			// The group of who signs shows, whatever the form selects.
			wantBody(t, r, `class="auth-fields has-err" data-cert="issuer"`, `<option value="signed" selected>`)
			if _, ok := e.srv.certBundles.Peek(server.session().ID); ok {
				t.Errorf("%s: a file waits after a form with errors", name)
			}
			wantNoSecrets(t, e, append(keyPieces(t, rootKey), issuerPassword, "Sbagliata-per-il-P12"), r)
		}
		if e.auditHas(`"action":"certificate_created"`) && strings.Count(e.audit.String(), `"action":"certificate_created"`) != 2 {
			t.Error("a certificate created by a form with errors")
		}
	})
	// The files of who signs are ignored for a self-signed certificate.
	t.Run("ignored for a root", func(t *testing.T) {
		wantRedirect(t, certCreate(server, map[string][]byte{"issuer_cert": []byte("junk")}, "kind", "root"), createHQ)
	})
}

func TestHubCertCreateFormErrors(t *testing.T) {
	e, server, _ := usersEnv(t)
	long := strings.Repeat("x", 65)
	for name, tc := range map[string]struct {
		kv         []string
		field, msg string
	}{
		"no cn":             {[]string{"cn", "  "}, "cn", e.tr("hubcertcreate.cn_required")},
		"long cn":           {[]string{"cn", long}, "cn", e.tr("cert.invalid_text", 64)},
		"control in cn":     {[]string{"cn", "a\x07b"}, "cn", e.tr("cert.invalid_text", 64)},
		"long o":            {[]string{"o", long}, "o", e.tr("cert.invalid_text", 64)},
		"country":           {[]string{"c", "ITA"}, "c", e.tr("cert.invalid_country")},
		"serial not hex":    {[]string{"serial", "xyz"}, "serial", e.tr("hubcertcreate.serial_bad", 20)},
		"serial zero":       {[]string{"serial", "00:00"}, "serial", e.tr("hubcertcreate.serial_bad", 20)},
		"serial too long":   {[]string{"serial", strings.Repeat("01", 21)}, "serial", e.tr("hubcertcreate.serial_bad", 20)},
		"serial of 161":     {[]string{"serial", strings.Repeat("ff", 20)}, "serial", e.tr("hubcertcreate.serial_bad", 20)},
		"days zero":         {[]string{"days", "0"}, "days", e.tr("cert.invalid_days", 10950)},
		"days too many":     {[]string{"days", "10951"}, "days", e.tr("cert.invalid_days", 10950)},
		"days not a number": {[]string{"days", "ten"}, "days", e.tr("cert.invalid_days", 10950)},
		"signed CA":         {[]string{"use", "ca", "kind", "signed"}, "use", e.tr("hubcertcreate.ca_needs_root")},
		"no user":           {[]string{"use", "user"}, "user", e.tr("hubcertcreate.user_required")},
		"unknown user":      {[]string{"use", "user", "user", "nobody"}, "user", e.tr("hubcertcreate.user_not_found")},
		"bad user":          {[]string{"use", "user", "user", "a/b"}, "user", e.tr("hubcertcreate.user_required")},
		"star":              {[]string{"use", "user", "user", "*"}, "user", e.tr("hubuser.star_auth")},
	} {
		r := certCreate(server, nil, tc.kv...)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("%s: code %d\n%s", name, r.Code, r.Body.String())
		}
		wantFieldError(t, r, tc.field, tc.msg)
	}
	// What was typed comes back, and the tab stays current.
	r := certCreate(server, nil, "cn", "kept name", "o", "Kept Org", "days", "0", "use", "user", "user", "bob")
	wantBody(t, r, `name="cn" value="kept name"`, `name="o" value="Kept Org"`, `name="days" value="0"`, `name="user" value="bob"`,
		`<option value="user" selected>`, `<a href="/hub/certs/create?hub=HQ" aria-current="page">`)
	// A choice the form does not have is no form of this page.
	for _, kv := range [][]string{{"kind", "other"}, {"format", "pem"}, {"use", "smartcard"}, {"bits", "1024"}, {"bits", "1536"}} {
		if r := certCreate(server, nil, kv...); r.Code != http.StatusBadRequest || strings.Contains(r.Body.String(), `class="cert-form"`) {
			t.Errorf("%v: code %d", kv, r.Code)
		}
	}
	// Nothing was created, written or kept.
	if e.auditHas(`"action":"certificate_created"`) || e.fake.MethodCount("AddCa")+e.fake.MethodCount("SetUser") != 0 {
		t.Error("a certificate was created or written by a form with errors")
	}
	if _, ok := e.srv.certBundles.Peek(server.session().ID); ok {
		t.Error("a file waits after forms with errors")
	}
	// The longest serial number and validity go through.
	wantRedirect(t, certCreate(server, nil, "serial", "7f"+strings.Repeat("ff", 19), "days", "10950"), createHQ)
	// An unknown field, or a file where none belongs, is refused before the form is read.
	req := certCreateRequest(server, nil)
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("not multipart: code %d", rec.Code)
	}
	big := bytes.Repeat([]byte("A"), certificateFileLimit+1)
	if r := certCreate(server, map[string][]byte{"issuer_p12": big}, "kind", "signed"); r.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a file over the limit: code %d", r.Code)
	}
}

func TestHubCertCreateCA(t *testing.T) {
	for _, who := range []string{"server", "hub"} {
		t.Run(who, func(t *testing.T) {
			e, server, hub := usersEnv(t)
			b := map[string]*browser{"server": server, "hub": hub}[who]
			r := certCreate(b, nil, "use", "ca", "cn", "Panel Root CA")
			wantRedirect(t, r, caAddURL("HQ", caAddResult{Added: 1}))
			cas := e.fake.CAs("HQ")
			if len(cas) != 1 {
				t.Fatalf("the Hub has %d CAs", len(cas))
			}
			sum, _ := certutil.Summarize(cas[0])
			if sum.Subject != "CN=Panel Root CA" || !sum.IsCA || !sum.SelfSigned {
				t.Errorf("the CA of the Hub: %+v", sum)
			}
			// The same audit as the upload, after the creation.
			wantAuditOrder(t, e, "certificate_created", "ca_added")
			wantAudit(t, e, `"detail":"root rsa2048 zip use=ca"`, `"object":"CN=Panel Root CA"`, `"detail":"`+sum.SHA256+`"`, `"method":"AddCa"`, `"result":"ok"`)
			// The list says it was added, with no warning, and offers the key.
			page := b.get(r.Header().Get("Location"))
			wantBody(t, page, e.tr("hubcerts.added", 1), "Panel Root CA", `id="cert-bundle"`, e.tr("hubcertcreate.download"))
			if strings.Contains(page.Body.String(), `class="alert warn"`) {
				t.Errorf("a warning for a CA the panel created\n%s", page.Body.String())
			}
			dl := download(t, b, certsPath(b, server, certCreatePath+"/download"))
			if got := dl.Header().Get("Content-Disposition"); got != `attachment; filename="ca.zip"` {
				t.Errorf("Content-Disposition %q", got)
			}
			c, key := zipPair(t, dl.Body.Bytes(), "ca")
			if !bytes.Equal(c.Raw, cas[0]) {
				t.Error("the file is not the certificate the Hub trusts")
			}
			wantNoSecrets(t, e, keyPieces(t, key), r, page)
			// As for the upload: the server administrator's write is saved,
			// the Virtual Hub Administrator's has no Flush.
			if n := e.fake.MethodCount("Flush"); (who == "hub") != (n == 0) {
				t.Errorf("%d Flush for %s", n, who)
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		e.fake.RefuseOnce("AddCa", 52)
		r := certCreate(server, nil, "use", "ca")
		if r.Code == http.StatusSeeOther || r.Code == http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantAudit(t, e, `"action":"ca_added"`, `"result":"refused"`)
		// The certificate is discarded: nothing to download.
		if len(e.fake.CAs("HQ")) != 0 {
			t.Error("the Hub has the CA")
		}
		if got := server.get(downloadHQ); got.Code != http.StatusNotFound {
			t.Errorf("download after a refusal: code %d", got.Code)
		}
		if body := server.get(createHQ).Body.String(); strings.Contains(body, `id="cert-bundle"`) {
			t.Error("the page offers a certificate that was discarded")
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		e.fake.DropAfter("AddCa")
		r := certCreate(server, nil, "use", "ca", "cn", "Maybe Root CA")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcerts.current_present", isolate("CN=Maybe Root CA")), e.tr("hubcertcreate.uncertain_keep"))
		wantAudit(t, e, `"action":"ca_added"`, `"result":"uncertain"`)
		if e.fake.MethodCount("AddCa") != 1 {
			t.Errorf("AddCa called %d times", e.fake.MethodCount("AddCa"))
		}
		// The server may have it: the key is kept for its download.
		c, _ := zipPair(t, download(t, server, downloadHQ).Body.Bytes(), "ca")
		if cas := e.fake.CAs("HQ"); len(cas) != 1 || !bytes.Equal(cas[0], c.Raw) {
			t.Error("the file is not the certificate that was sent")
		}
	})
	t.Run("uncertain and unreadable", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		e.fake.StopAfter("AddCa")
		r := certCreate(server, nil, "use", "ca")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("write.uncertain_unreadable"), e.tr("hubcertcreate.uncertain_keep"))
		if _, ok := e.srv.certBundles.Peek(server.session().ID); !ok {
			t.Error("the file was not kept")
		}
	})
}

func TestHubCertCreateUser(t *testing.T) {
	for _, who := range []string{"server", "hub"} {
		t.Run(who, func(t *testing.T) {
			e, server, hub := richEnv(t)
			b := map[string]*browser{"server": server, "hub": hub}[who]
			before, _ := e.fake.User("HQ", "rich")
			// The name as it is typed, in another case: the server's is used.
			r := certCreate(b, nil, "use", "user", "user", "RICH", "cn", "rich", "serial", "0102")
			wantRedirect(t, r, authSaved("rich"))
			u, _ := e.fake.User("HQ", "rich")
			if u.AuthType != rpcapi.UserAuthTypeUserCert || len(u.UserX) == 0 {
				t.Fatalf("rich: type %v, %d bytes of certificate", u.AuthType, len(u.UserX))
			}
			// The rest of the user goes back as it was read.
			if u.Realname != before.Realname || u.Note != before.Note || u.GroupName != before.GroupName || !u.ExpireTime.Time.Equal(before.ExpireTime.Time) {
				t.Errorf("the write changed more than the authentication: %+v", u)
			}
			wantAuditOrder(t, e, "certificate_created", "hub_user_saved")
			wantAudit(t, e, `"detail":"root rsa2048 zip use=user"`, `"action":"hub_user_saved"`, `"object":"rich"`, `"detail":"auth"`, `"method":"SetUser"`, `"result":"ok"`)
			// The tab of the user shows the certificate and offers the key; another user's does not.
			page := b.get(r.Header().Get("Location"))
			wantBody(t, page, e.tr("hubuser.saved"), "CN=rich", "01:02", `id="cert-bundle"`)
			if body := b.get(certsPath(b, server, "/hub/user/auth", "user", "bob")).Body.String(); strings.Contains(body, `id="cert-bundle"`) {
				t.Error("the tab of another user offers the file")
			}
			// So does the Create certificate tab, whatever the use.
			wantBody(t, b.get(certsPath(b, server, certCreatePath)), `id="cert-bundle"`)
			dl := download(t, b, certsPath(b, server, certCreatePath+"/download"))
			if got := dl.Header().Get("Content-Disposition"); got != `attachment; filename="user.zip"` {
				t.Errorf("Content-Disposition %q", got)
			}
			c, key := zipPair(t, dl.Body.Bytes(), "user")
			if !bytes.Equal(c.Raw, u.UserX) {
				t.Error("the file is not the certificate of the user")
			}
			wantNoSecrets(t, e, keyPieces(t, key), r, page)
		})
	}
	t.Run("refused", func(t *testing.T) {
		e, server, _ := richEnv(t)
		e.fake.RefuseOnce("SetUser", 52)
		r := certCreate(server, nil, "use", "user", "user", "rich")
		if r.Code == http.StatusSeeOther || r.Code == http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantAudit(t, e, `"action":"hub_user_saved"`, `"result":"refused"`)
		if u, _ := e.fake.User("HQ", "rich"); u.AuthType == rpcapi.UserAuthTypeUserCert {
			t.Error("the user has the certificate")
		}
		if got := server.get(downloadHQ); got.Code != http.StatusNotFound {
			t.Errorf("download after a refusal: code %d", got.Code)
		}
	})
	t.Run("deleted meanwhile", func(t *testing.T) {
		e, server, _ := richEnv(t)
		e.fake.RefuseOnce("SetUser", errUserNotFound)
		r := certCreate(server, nil, "use", "user", "user", "rich")
		if r.Code != http.StatusNotFound {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("hubuser.not_found"))
		if _, ok := e.srv.certBundles.Peek(server.session().ID); ok {
			t.Error("a file waits for a user that is gone")
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := richEnv(t)
		e.fake.DropAfter("SetUser")
		r := certCreate(server, nil, "use", "user", "user", "rich")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubusers.current_present", isolate("rich")), e.tr("hubcertcreate.uncertain_keep"))
		if strings.Contains(r.Body.String(), e.tr("hubuser.password_unknown")) {
			t.Error("a password warning on a change with no password")
		}
		wantAudit(t, e, `"action":"hub_user_saved"`, `"result":"uncertain"`)
		c, _ := zipPair(t, download(t, server, downloadHQ).Body.Bytes(), "user")
		if u, _ := e.fake.User("HQ", "rich"); !bytes.Equal(u.UserX, c.Raw) {
			t.Error("the file is not the certificate that was sent")
		}
	})
}

// TestHubCertCreateHubAdminOptions: the Admin Options that keep the Virtual
// Hub Administrator from uploading a CA and from changing a user keep them
// from creating one too, before any key is made; a certificate to download
// only is always allowed. The server administrator is not bound.
func TestHubCertCreateHubAdminOptions(t *testing.T) {
	e, server, hub := richEnv(t)
	e.fake.SetHubAdminOption("HQ", noChangeCertList, 1)
	e.fake.SetHubAdminOption("HQ", noChangeUsers, 1)
	page := hub.get(certCreatePath)
	wantBody(t, page, e.tr("hubcertcreate.ca_blocked", noChangeCertList), e.tr("hubcertcreate.user_blocked", noChangeUsers),
		`<option value="ca" disabled>`, `<option value="user" disabled>`)
	if body := server.get(createHQ).Body.String(); strings.Contains(body, "disabled") {
		t.Error("a choice is disabled for the server administrator")
	}
	// The other pages do not lead here.
	if body := hub.get("/hub/certs").Body.String(); !strings.Contains(body, `id="ca-create" disabled aria-describedby="certs-why"`) || slices.Contains(hrefs(body), certCreateURL("HQ", certUseCA, "")) {
		t.Errorf("the button to create a CA is not disabled\n%s", body)
	}
	if body := hub.get("/hub/user/auth?user=rich").Body.String(); strings.Contains(body, `id="cert-create"`) {
		t.Error("the link to create a certificate is on a read-only tab")
	}
	for use, opt := range map[string]string{"ca": noChangeCertList, "user": noChangeUsers} {
		r := certCreate(hub, nil, "use", use, "user", "rich")
		if r.Code != http.StatusForbidden {
			t.Fatalf("%s: code %d\n%s", use, r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hub.denied_option", opt))
	}
	if e.fake.MethodCount("AddCa")+e.fake.MethodCount("SetUser") != 0 || e.auditHas(`"action":"certificate_created"`) {
		t.Error("a write, or a certificate, for a use that is blocked")
	}
	if _, ok := e.srv.certBundles.Peek(hub.session().ID); ok {
		t.Error("a file waits after a refusal")
	}
	// To download only: allowed, with no write and no Flush.
	wantRedirect(t, certCreate(hub, nil), createHQ)
	download(t, hub, certCreatePath+"/download")
	if e.auditHas("config_flush") {
		t.Error("a Flush for a certificate to download")
	}
	// The server administrator is not kept by the options.
	wantRedirect(t, certCreate(server, nil, "use", "ca"), caAddURL("HQ", caAddResult{Added: 1}))
	wantRedirect(t, certCreate(server, nil, "use", "user", "user", "rich"), authSaved("rich"))
	// Without the options the Virtual Hub Administrator does both.
	e.fake.SetHubAdminOption("HQ", noChangeCertList, 0)
	e.fake.SetHubAdminOption("HQ", noChangeUsers, 0)
	wantRedirect(t, certCreate(hub, nil, "use", "ca"), caAddURL("HQ", caAddResult{Added: 1}))
	wantRedirect(t, certCreate(hub, nil, "use", "user", "user", "bob"), authSaved("bob"))
	// Another Hub is not theirs.
	if r := certCreate(hub, nil, "hub", "Branch"); r.Code != http.StatusForbidden {
		t.Errorf("another Hub: code %d", r.Code)
	}
	if r := hub.get(certCreatePath + "/download?hub=Branch"); r.Code != http.StatusForbidden {
		t.Errorf("download of another Hub: code %d", r.Code)
	}
}

// TestHubCertCreateBoundToSession: the file is the session's that created
// it, in the Hub it was created in, for ten minutes, and it goes with the
// session.
func TestHubCertCreateBoundToSession(t *testing.T) {
	e, server, hub := usersEnv(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	wantRedirect(t, certCreate(server, nil), createHQ)
	// Another session of the same administrator, and the Virtual Hub
	// Administrator of the same Hub, get a 404 and see no download.
	for name, b := range map[string]*browser{"other": other, "hub": hub} {
		if r := b.get(downloadHQ); r.Code != http.StatusNotFound {
			t.Errorf("%s: code %d", name, r.Code)
		}
		if body := b.get(createHQ).Body.String(); strings.Contains(body, `id="cert-bundle"`) {
			t.Errorf("%s sees the download of another session", name)
		}
	}
	// Nor is it given for another Hub.
	if r := server.get(certCreatePath + "/download?hub=Branch"); r.Code != http.StatusNotFound {
		t.Errorf("another Hub: code %d", r.Code)
	}
	if body := server.get(certCreatePath + "?hub=Branch").Body.String(); strings.Contains(body, `id="cert-bundle"`) {
		t.Error("the page of another Hub offers the download")
	}
	// It is still there for its session, also with the Hub in another case.
	download(t, server, certCreatePath+"/download?hub=hq")
	if n := strings.Count(e.audit.String(), `"action":"certificate_bundle_downloaded"`); n != 1 {
		t.Errorf("%d downloads audited, want the one that went through", n)
	}

	// A new certificate replaces the one not downloaded yet.
	wantRedirect(t, certCreate(server, nil, "cn", "first"), createHQ)
	wantRedirect(t, certCreate(server, nil, "cn", "second"), createHQ)
	if c, _ := zipPair(t, download(t, server, downloadHQ).Body.Bytes(), "certificate"); c.Subject.CommonName != "second" {
		t.Errorf("downloaded %q, want the second", c.Subject.CommonName)
	}

	// Ten minutes.
	wantRedirect(t, certCreate(server, nil), createHQ)
	e.clock.Add(certBundleTTL - time.Second)
	if body := server.get(createHQ).Body.String(); !strings.Contains(body, `id="cert-bundle"`) {
		t.Error("the download is gone before its time")
	}
	e.clock.Add(time.Second)
	if r := server.get(downloadHQ); r.Code != http.StatusNotFound {
		t.Errorf("after ten minutes: code %d", r.Code)
	}
	if body := server.get(createHQ).Body.String(); strings.Contains(body, `id="cert-bundle"`) {
		t.Error("the page offers an expired download")
	}

	// Logout.
	wantRedirect(t, certCreate(server, nil), createHQ)
	id := server.session().ID
	server.post("/logout", map[string][]string{"csrf": {server.sessionCSRF()}})
	if _, ok := e.srv.certBundles.Peek(id); ok {
		t.Error("the file outlives the logout")
	}
	// A new login in a browser that has a session replaces it.
	server.mustLogin(adminPassword)
	wantRedirect(t, certCreate(server, nil), createHQ)
	id = server.session().ID
	again := httptest.NewRequest("POST", "/login", nil)
	again.AddCookie(&http.Cookie{Name: SessionCookie, Value: id})
	e.srv.startSession(httptest.NewRecorder(), again, server.session().Cred, "")
	if _, ok := e.srv.certBundles.Peek(id); ok {
		t.Error("the file outlives the session a new login replaced")
	}
	// The end of the session.
	wantRedirect(t, certCreate(other, nil), createHQ)
	id = other.session().ID
	e.srv.d.Sessions.Destroy(id)
	e.srv.sweepSessions()
	if _, ok := e.srv.certBundles.Peek(id); ok {
		t.Error("the file outlives its session")
	}
	// Without a session there is nothing to ask.
	if r := e.browser().get(downloadHQ); r.Code != http.StatusSeeOther {
		t.Errorf("no session: code %d", r.Code)
	}
}

// TestHubCertCreateOneAtATime: a creation waits for the one that is running.
func TestHubCertCreateOneAtATime(t *testing.T) {
	_, server, _ := usersEnv(t)
	unlock := server.e.srv.objects.Lock(certCreateLock)
	done := make(chan *httptest.ResponseRecorder, 1)
	req := certCreateRequest(server, nil)
	go func() {
		rec := httptest.NewRecorder()
		server.e.srv.ServeHTTP(rec, req)
		done <- rec
	}()
	select {
	case r := <-done:
		t.Fatalf("created while another creation holds the lock: code %d", r.Code)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case r := <-done:
		wantRedirect(t, r, createHQ)
	case <-time.After(30 * time.Second):
		t.Fatal("not created after the lock was released")
	}
}
