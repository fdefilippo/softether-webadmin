// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"archive/zip"
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// TestRealCertCreate drives the Create certificate tab against the real
// server, on both editions: a CA created by the panel is among the trusted
// CAs of the Hub, a certificate created for a user makes the user one that
// signs in with that certificate and that serial number, a certificate signed
// by the CA just created verifies against it, and each downloaded file holds
// the key of its certificate. The Virtual Hub Administrator is kept out by
// the Admin Options, and no key reaches the log.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealCertCreate
func TestRealCertCreate(t *testing.T) {
	for _, edition := range []struct {
		name  string
		start func(*testing.T) (string, func())
	}{
		{"developer", StartVPNServer},
		{"stable", StartStableVPNServer},
	} {
		t.Run(edition.name, func(t *testing.T) { testRealCertCreate(t, edition.start) })
	}
}

// certCreatePost posts the Create certificate form as a browser does: the
// fields, and the three file inputs of who signs (empty when no file is
// chosen).
func certCreatePost(d *daemon, fields url.Values, files map[string][]byte) *httptest.ResponseRecorder {
	d.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for name, values := range fields {
		for _, v := range values {
			if err := mw.WriteField(name, v); err != nil {
				d.t.Fatal(err)
			}
		}
	}
	for _, name := range []string{"issuer_cert", "issuer_key", "issuer_p12"} {
		part, err := mw.CreateFormFile(name, name)
		if err != nil {
			d.t.Fatal(err)
		}
		if _, err := part.Write(files[name]); err != nil {
			d.t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		d.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/hub/certs/create", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for k, v := range d.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	d.srv.ServeHTTP(rec, req)
	return rec
}

// zipFiles are the files of a ZIP archive, by name.
func zipFiles(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("the download is not a ZIP archive: %v", err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name], err = io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func testRealCertCreate(t *testing.T, start func(*testing.T) (string, func())) {
	apiURL, _ := start(t)
	log := &logBuffer{}
	d := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	root := usersT{t: t, admin: d, hubAdmin: d.fresh(), api: d.prober.API, cred: rpc.Credential{Password: adminPassword}, log: log}
	if _, err := root.api.CreateHub(root.ctx(), root.cred, rpcapi.CreateHub{HubName: usersHub, AdminPasswordPlainText: usersHubPwd, Online: true}); err != nil {
		t.Fatalf("CreateHub: %v", err)
	}
	for _, name := range []string{"alice", "bob"} {
		if _, err := root.api.CreateUser(root.ctx(), root.cred, rpcapi.SetUser{HubName: usersHub, Name: name, AuthType: rpcapi.UserAuthTypeAnonymous}); err != nil {
			t.Fatalf("CreateUser %s: %v", name, err)
		}
	}
	const (
		tab      = "/hub/certs/create"
		p12Pass  = "Pkcs12-Utente-9!"
		caCN     = "Panel Root CA"
		download = tab + "/download"
	)
	page, list := hubPath(tab, usersHub), hubPath("/hub/certs", usersHub)
	// form is the form of the tab as the page shows it, with what the test
	// chooses.
	form := func(u usersT, d *daemon, kv ...string) url.Values {
		u.t.Helper()
		f := formFromPage(u.t, u.get(d, page), tab)
		for _, file := range []string{"issuer_cert", "issuer_key", "issuer_p12"} {
			if _, ok := f[file]; !ok {
				u.t.Fatalf("the form has no file input %s", file)
			}
			f.Del(file) // certCreatePost sends them as files
		}
		for _, sel := range []string{"bits", "kind", "format", "use"} {
			if f.Get(sel) == "" {
				u.t.Fatalf("the form has no value for %s", sel)
			}
		}
		for i := 0; i < len(kv); i += 2 {
			f.Set(kv[i], kv[i+1])
		}
		return f
	}
	// fetch downloads the file that waits for d: once.
	fetch := func(u usersT, d *daemon) *httptest.ResponseRecorder {
		u.t.Helper()
		if !strings.Contains(u.get(d, page), hubPath(download, usersHub)) && !strings.Contains(u.get(d, page), strings.ReplaceAll(hubPath(download, usersHub), "&", "&amp;")) {
			u.t.Fatal("the tab does not offer the download")
		}
		rec := d.do("GET", hubPath(download, usersHub), nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
			u.t.Fatalf("download: code %d, headers %v", rec.Code, rec.Header())
		}
		if again := d.do("GET", hubPath(download, usersHub), nil); again.Code != http.StatusNotFound {
			u.t.Errorf("second download: code %d, want 404", again.Code)
		}
		return rec
	}
	// pair reads the certificate and the key of a downloaded ZIP, which must
	// be a pair.
	pair := func(u usersT, data []byte, name string) (*x509.Certificate, *rsa.PrivateKey, map[string][]byte) {
		u.t.Helper()
		files := zipFiles(u.t, data)
		der, _, err := certutil.ParsePair(files[name+".cer"], files[name+".key"])
		if err != nil {
			u.t.Fatalf("%s.cer and %s.key are not a certificate and its key (%d files)", name, name, len(files))
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			u.t.Fatal(err)
		}
		b, _ := pem.Decode(files[name+".key"])
		key, err := x509.ParsePKCS1PrivateKey(b.Bytes)
		if err != nil {
			u.t.Fatalf("the key is not PKCS#1")
		}
		return c, key, files
	}
	// secrets are pieces of the keys the panel made, which the log must not
	// have.
	var secrets []string
	remember := func(key *rsa.PrivateKey) {
		p1 := x509.MarshalPKCS1PrivateKey(key)
		secrets = append(secrets, base64.StdEncoding.EncodeToString(p1[len(p1)/2:len(p1)/2+48]), key.D.Text(16)[:48])
	}
	// caFiles are the files of the CA the panel creates, for the certificate
	// it signs afterwards.
	var caCert *x509.Certificate
	var caFiles map[string][]byte

	t.Run("ca", func(t *testing.T) {
		u := root.at(t)
		off := u.log.mark()
		rec := certCreatePost(u.admin, form(u, u.admin, "use", "ca", "cn", caCN, "o", "Example", "c", "IT"), nil)
		u.wantLoc(u.admin, rec, "create a CA", withNoticeKey(list, "hubcerts.add_result")+"&added=1")
		got, err := u.api.EnumCa(u.ctx(), u.cred, rpcapi.HubEnumCA{HubName: usersHub})
		if err != nil || len(got.CAList) != 1 {
			t.Fatalf("EnumCa: %v, %d CAs, want 1", err, len(got.CAList))
		}
		onServer, err := u.api.GetCa(u.ctx(), u.cred, rpcapi.HubGetCA{HubName: usersHub, Key: got.CAList[0].Key})
		if err != nil {
			t.Fatalf("GetCa: %v", err)
		}
		dl := fetch(u, u.admin)
		c, key, files := pair(u, dl.Body.Bytes(), "ca")
		remember(key)
		if !bytes.Equal(c.Raw, onServer.Cert) {
			t.Error("the downloaded certificate is not the CA the Hub trusts")
		}
		if c.Subject.CommonName != caCN || !c.IsCA || c.CheckSignatureFrom(c) != nil {
			t.Errorf("the CA: subject %q, CA %v", c.Subject, c.IsCA)
		}
		// The server reads the same subject the panel wrote.
		if !strings.Contains(got.CAList[0].SubjectName, caCN) {
			t.Errorf("the server shows the subject %q", got.CAList[0].SubjectName)
		}
		if !strings.Contains(u.get(u.admin, list), caCN) {
			t.Error("the list of the trusted CAs does not show the new one")
		}
		created, added := false, false
		for _, l := range u.log.since(t, off) {
			if l["msg"] != "audit" || l["hub"] != usersHub || l["result"] != "ok" {
				continue
			}
			created = created || (l["action"] == "certificate_created" && l["detail"] == "root rsa2048 zip use=ca")
			added = added || (l["action"] == "ca_added" && l["detail"] == rpc.Fingerprint(c.Raw))
		}
		if !created || !added {
			t.Errorf("audit: certificate_created %v, ca_added %v", created, added)
		}
		caCert, caFiles = c, files
	})

	t.Run("user", func(t *testing.T) {
		u := root.at(t)
		rec := certCreatePost(u.admin, form(u, u.admin, "use", "user", "user", "alice", "cn", "alice", "serial", "0a:0b:0c",
			"format", "p12", "p12_password", p12Pass, "p12_password2", p12Pass), nil)
		u.wantLoc(u.admin, rec, "create the certificate of alice", withNoticeKey(userPath("/hub/user/auth", "alice"), "hubuser.saved"))
		alice := u.getUser("alice")
		if alice.AuthType != rpcapi.UserAuthTypeUserCert || len(alice.UserX) == 0 {
			t.Fatalf("alice: authentication %v, %d bytes of certificate", alice.AuthType, len(alice.UserX))
		}
		onServer, err := x509.ParseCertificate(alice.UserX)
		if err != nil {
			t.Fatalf("the certificate of alice on the server: %v", err)
		}
		if onServer.SerialNumber.Cmp(big.NewInt(0x0a0b0c)) != 0 || onServer.Subject.CommonName != "alice" {
			t.Errorf("on the server: serial %x, subject %q", onServer.SerialNumber, onServer.Subject)
		}
		dl := fetch(u, u.admin)
		k, c, _, err := pkcs12.DecodeChain(dl.Body.Bytes(), p12Pass)
		if err != nil {
			t.Fatalf("the PKCS#12 does not open with its password: %v", err)
		}
		key, ok := k.(*rsa.PrivateKey)
		if !ok || !key.PublicKey.Equal(c.PublicKey) {
			t.Fatal("the key of the PKCS#12 is not the key of its certificate")
		}
		remember(key)
		if !bytes.Equal(c.Raw, alice.UserX) {
			t.Error("the downloaded certificate is not the one of the user on the server")
		}
		// The tab of the user shows it.
		if tabPage := u.get(u.admin, userPath("/hub/user/auth", "alice")); !strings.Contains(tabPage, "0A:0B:0C") {
			t.Error("the Authentication tab does not show the serial number")
		}
	})

	t.Run("signed", func(t *testing.T) {
		u := root.at(t)
		if caCert == nil {
			t.Skip("no CA from the first step")
		}
		rec := certCreatePost(u.admin, form(u, u.admin, "use", "user", "user", "bob", "cn", "bob", "kind", "signed"),
			map[string][]byte{"issuer_cert": caFiles["ca.cer"], "issuer_key": caFiles["ca.key"]})
		u.wantLoc(u.admin, rec, "create the certificate of bob", withNoticeKey(userPath("/hub/user/auth", "bob"), "hubuser.saved"))
		c, key, _ := pair(u, fetch(u, u.admin).Body.Bytes(), "user")
		remember(key)
		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: time.Now().Add(time.Minute), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Errorf("the certificate does not verify against the CA that signed it: %v", err)
		}
		if bob := u.getUser("bob"); bob.AuthType != rpcapi.UserAuthTypeUserCert || !bytes.Equal(bob.UserX, c.Raw) {
			t.Errorf("bob: authentication %v, the certificate is the downloaded one: %v", bob.AuthType, bytes.Equal(bob.UserX, c.Raw))
		}
	})

	t.Run("hub_admin", func(t *testing.T) {
		u := root.at(t)
		u.wantLoc(u.hubAdmin, u.hubAdmin.loginHub(usersHub, usersHubPwd), "sign in", "/hub/status?hub="+usersHub)
		// Free: the Virtual Hub Administrator creates a CA too.
		rec := certCreatePost(u.hubAdmin, form(u, u.hubAdmin, "use", "ca", "cn", "Hub Admin CA"), nil)
		u.wantLoc(u.hubAdmin, rec, "create a CA as the Virtual Hub Administrator", withNoticeKey(list, "hubcerts.add_result")+"&added=1")
		// The file is the session's: the server administrator does not get it.
		if other := u.admin.do("GET", hubPath(download, usersHub), nil); other.Code != http.StatusNotFound {
			t.Errorf("the download of another session: code %d, want 404", other.Code)
		}
		_, key, _ := pair(u, fetch(u, u.hubAdmin).Body.Bytes(), "ca")
		remember(key)

		u.setAdminOpts(map[string]uint32{"no_change_cert_list": 1, "no_change_users": 1})
		before, err := u.api.EnumCa(u.ctx(), u.cred, rpcapi.HubEnumCA{HubName: usersHub})
		if err != nil {
			t.Fatalf("EnumCa: %v", err)
		}
		off := u.log.mark()
		for _, kv := range [][]string{{"use", "ca"}, {"use", "user", "user", "alice"}} {
			if rec := certCreatePost(u.hubAdmin, form(u, u.hubAdmin, kv...), nil); rec.Code != http.StatusForbidden {
				t.Errorf("%v with the Admin Options: %s; want 403", kv, brief(rec))
			}
		}
		after, err := u.api.EnumCa(u.ctx(), u.cred, rpcapi.HubEnumCA{HubName: usersHub})
		if err != nil || len(after.CAList) != len(before.CAList) {
			t.Errorf("EnumCa: %v, %d CAs, were %d", err, len(after.CAList), len(before.CAList))
		}
		for _, l := range u.log.since(t, off) {
			if l["msg"] == "audit" && (l["action"] == "certificate_created" || l["action"] == "ca_added" || l["action"] == "hub_user_saved") {
				t.Errorf("a %s audit event after the refused requests", l["action"])
			}
		}
		// To download only is always allowed.
		rec = certCreatePost(u.hubAdmin, form(u, u.hubAdmin, "cn", "only a file"), nil)
		u.wantLoc(u.hubAdmin, rec, "create a certificate to download", page)
		_, key, _ = pair(u, fetch(u, u.hubAdmin).Body.Bytes(), "certificate")
		remember(key)
		u.setAdminOpts(map[string]uint32{"no_change_cert_list": 0, "no_change_users": 0})
	})

	// No key the panel made is in its log, the trace of the calls to the
	// server included, nor the password of the PKCS#12.
	all := log.String()
	if len(secrets) < 8 {
		t.Errorf("only %d pieces of keys to look for", len(secrets))
	}
	for i, s := range append(secrets, p12Pass) {
		if strings.Contains(all, s) {
			t.Errorf("the log holds secret %d", i)
		}
	}
}
