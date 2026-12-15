// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// authRequest is the Authentication tab as a browser sends it: multipart,
// with the file input "cert" (an empty file part when nothing was chosen).
// The fields start empty, as the page leaves them; kv sets them.
func authRequest(b *browser, user string, cert []byte, kv ...string) *http.Request {
	b.e.t.Helper()
	fields := map[string]string{
		"csrf": b.sessionCSRF(), "hub": "HQ", "user": user, "auth": "password", "password": "", "password2": "",
		"cn": "", "serial": "", "radius_user": "", "nt_user": "",
	}
	for i := 0; i < len(kv); i += 2 {
		fields[kv[i]] = kv[i+1]
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	p, _ := mw.CreateFormFile("cert", "cert.pem")
	_, _ = p.Write(cert)
	_ = mw.Close()
	r := httptest.NewRequest("POST", "https://web.test/hub/user/auth", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	return r
}

func authPost(b *browser, user string, cert []byte, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, authRequest(b, user, cert, kv...))
	return rec
}

// authSaved is where a good save of the Authentication tab leads.
func authSaved(user string) string {
	return withNotice(userURL("/hub/user/auth", "HQ", user), "hubuser.saved")
}

func bytesOf(t *testing.T, m map[string]json.RawMessage, key string) []byte {
	t.Helper()
	var b []byte
	if raw, ok := m[key]; ok {
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	return b
}

func TestHubUserAuthKeep(t *testing.T) {
	e, server, _ := richEnv(t)
	before, _ := e.fake.User("HQ", "rich")
	// A password user, every field of the tab empty: nothing changes, and the
	// upper-case name goes as the server spells it.
	wantRedirect(t, authPost(server, "RICH", nil, "auth", "password"), authSaved("rich"))
	m := sentUser(t, e)
	if _, ok := m["Auth_Password_str"]; ok {
		t.Errorf("SetUser sends a password: %s", e.fake.LastParams("SetUser"))
	}
	if got := bytesOf(t, m, "HashedKey_bin"); !bytes.Equal(got, before.HashedKey) {
		t.Errorf("HashedKey %x, want %x", got, before.HashedKey)
	}
	if got := bytesOf(t, m, "NtLmSecureHash_bin"); !bytes.Equal(got, before.NtLmSecureHash) {
		t.Errorf("NtLmSecureHash %x, want %x", got, before.NtLmSecureHash)
	}
	if got := jsonString(t, m, "Name_str"); got != `"rich"` {
		t.Errorf("Name %s", got)
	}
	after, _ := e.fake.User("HQ", "rich")
	if !bytes.Equal(after.HashedKey, before.HashedKey) {
		t.Error("the password changed")
	}
	// Review Focus 3: no password at all stays no password.
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "nopw", AuthType: rpcapi.UserAuthTypePassword})
	wantRedirect(t, authPost(server, "nopw", nil, "auth", "password"), authSaved("nopw"))
	if _, ok := sentUser(t, e)["Auth_Password_str"]; ok {
		t.Error("a user with no password got one")
	}
	if u, _ := e.fake.User("HQ", "nopw"); !allZero(u.HashedKey) {
		t.Errorf("hashes %x", u.HashedKey)
	}
	wantAudit(t, e, `"action":"hub_user_saved"`, `"object":"nopw"`, `"detail":"auth"`, `"method":"SetUser"`)
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func TestHubUserAuthChange(t *testing.T) {
	e, server, _ := richEnv(t)
	wantRedirect(t, authPost(server, "rich", nil, "auth", "password", "password", usersPw, "password2", usersPw), authSaved("rich"))
	m := sentUser(t, e)
	if got := jsonString(t, m, "Auth_Password_str"); !strings.Contains(got, "Segreta") {
		t.Errorf("Auth_Password_str %s", got)
	}
	if _, ok := m["HashedKey_bin"]; ok {
		t.Error("the old hash goes with the new password")
	}
	if _, ok := m["NtLmSecureHash_bin"]; ok {
		t.Error("the old NT hash goes with the new password")
	}
	if u, _ := e.fake.User("HQ", "rich"); !bytes.Equal(u.HashedKey, rpctest.FakePasswordHash("rich", usersPw)) || !bytes.Equal(u.NtLmSecureHash, rpctest.FakeNtHash(usersPw)) {
		t.Error("the server did not get the new password")
	}
	if leaksInLog(e.audit.String(), usersPw) {
		t.Error("the password is in the audit")
	}
	// Two passwords that differ, a password and the box: errors under their fields, no call.
	n := e.fake.MethodCount("SetUser")
	r := authPost(server, "rich", nil, "password", "one", "password2", "two")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d", r.Code)
	}
	wantFieldError(t, r, "password2", e.tr("hubuser.password_mismatch"))
	if strings.Contains(r.Body.String(), `value="one"`) || strings.Contains(r.Body.String(), `value="two"`) {
		t.Error("the password is shown again")
	}
	r = authPost(server, "rich", nil, "password", "one", "password2", "one", "empty_password", "1")
	wantFieldError(t, r, "password", e.tr("hubuser.password_and_empty"))
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called with errors")
	}
}

func TestHubUserAuthEmpty(t *testing.T) {
	e, server, _ := richEnv(t)
	wantRedirect(t, authPost(server, "rich", nil, "auth", "password", "empty_password", "1"), authSaved("rich"))
	hashed, ntlm := softether.EmptyPasswordHashes("rich")
	m := sentUser(t, e)
	if !bytes.Equal(bytesOf(t, m, "HashedKey_bin"), hashed) || !bytes.Equal(bytesOf(t, m, "NtLmSecureHash_bin"), ntlm) {
		t.Errorf("SetUser: %s", e.fake.LastParams("SetUser"))
	}
	if u, _ := e.fake.User("HQ", "rich"); !bytes.Equal(u.HashedKey, hashed) {
		t.Error("the server has not the empty password")
	}
	// The page knows it: the box is ticked.
	wantBody(t, server.get("/hub/user/auth?hub=HQ&user=rich"), `name="empty_password" value="1" checked`)
	// From anonymous, no password and no box: an error, nothing written.
	n := e.fake.MethodCount("SetUser")
	r := authPost(server, "bob", nil, "auth", "password")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantFieldError(t, r, "password", e.tr("hubuser.err_password_required"))
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called")
	}
	wantRedirect(t, authPost(server, "bob", nil, "auth", "password", "empty_password", "1"), authSaved("bob"))
	if u, _ := e.fake.User("HQ", "bob"); u.AuthType != rpcapi.UserAuthTypePassword || !bytes.Equal(u.HashedKey, hashed2(t, "bob")) {
		t.Errorf("bob: %+v", u)
	}
	// A password that was not the empty one leaves the box clear.
	if strings.Contains(server.get("/hub/user/auth?hub=HQ&user=alice").Body.String(), `name="empty_password" value="1" checked`) {
		t.Error("the box is ticked for a user with a password")
	}
}

// An error leaves the box as it was sent: unticked stays unticked even when the
// user's stored password is the empty one (else the page loops on
// password_and_empty).
func TestHubUserAuthEmptyBoxAfterError(t *testing.T) {
	e, server, _ := richEnv(t)
	wantRedirect(t, authPost(server, "rich", nil, "auth", "password", "empty_password", "1"), authSaved("rich"))
	r := authPost(server, "rich", nil, "auth", "password", "password", "one", "password2", "two")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantFieldError(t, r, "password2", e.tr("hubuser.password_mismatch"))
	if strings.Contains(r.Body.String(), `name="empty_password" value="1" checked`) {
		t.Error("the box comes back ticked after an error")
	}
	// Ticked and sent ticked: it stays ticked.
	r = authPost(server, "rich", nil, "auth", "password", "password", "one", "password2", "two", "empty_password", "1")
	wantBody(t, r, `name="empty_password" value="1" checked`)
}

func hashed2(t *testing.T, user string) []byte {
	t.Helper()
	h, _ := softether.EmptyPasswordHashes(user)
	return h
}

func TestHubUserAuthCert(t *testing.T) {
	e, server, _ := richEnv(t)
	rsaCert, _ := rsaPair(t, "bob")
	// Anonymous to a certificate with no file: an error.
	n := e.fake.MethodCount("SetUser")
	r := authPost(server, "bob", nil, "auth", "usercert")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("none: code %d", r.Code)
	}
	wantFieldError(t, r, "cert", e.tr("hubuser.err_cert_required"))
	// EC, junk: errors on the field and no call.
	ecCert, _ := ecPair(t)
	r = authPost(server, "bob", ecCert, "auth", "usercert")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("EC: code %d", r.Code)
	}
	wantFieldError(t, r, "cert", e.tr("hubuser.cert_not_rsa"))
	r = authPost(server, "bob", []byte("junk"), "auth", "usercert")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("junk: code %d", r.Code)
	}
	wantFieldError(t, r, "cert", e.tr("hubuser.err_cert_invalid"))
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called with a bad certificate")
	}
	// RSA PEM: the DER goes as UserX.
	wantRedirect(t, authPost(server, "bob", rsaCert, "auth", "usercert"), authSaved("bob"))
	want := pemDER(t, rsaCert)
	if got := bytesOf(t, sentUser(t, e), "UserX_bin"); !bytes.Equal(got, want) {
		t.Errorf("UserX %x", got)
	}
	// A save with no file keeps it.
	wantRedirect(t, authPost(server, "bob", nil, "auth", "usercert"), authSaved("bob"))
	if got := bytesOf(t, sentUser(t, e), "UserX_bin"); !bytes.Equal(got, want) {
		t.Errorf("UserX after the second save: %x", got)
	}
	if u, _ := e.fake.User("HQ", "bob"); u.AuthType != rpcapi.UserAuthTypeUserCert || !bytes.Equal(u.UserX, want) {
		t.Errorf("bob: %+v", u)
	}
	// The page summarises it and links the download.
	page := server.get("/hub/user/auth?hub=HQ&user=bob")
	wantBody(t, page, "CN=bob", e.tr("hubuser.cert_download"))
	if want := userURL("/hub/user/cert", "HQ", "bob"); !slices.Contains(hrefs(page.Body.String()), want) {
		t.Errorf("no link %s", want)
	}
	// The download: the PEM, with a fixed file name.
	d := server.get("/hub/user/cert?hub=HQ&user=bob")
	if d.Code != http.StatusOK {
		t.Fatalf("download: code %d\n%s", d.Code, d.Body.String())
	}
	if got := d.Header().Get("Content-Type"); got != "application/x-pem-file" {
		t.Errorf("Content-Type %q", got)
	}
	if got := d.Header().Get("Content-Disposition"); got != `attachment; filename="user.pem"` {
		t.Errorf("Content-Disposition %q", got)
	}
	if b, _ := pem.Decode(d.Body.Bytes()); b == nil || b.Type != "CERTIFICATE" || !bytes.Equal(b.Bytes, want) {
		t.Errorf("the download is not the certificate\n%s", d.Body.String())
	}
	// The file name is never the user's, whatever the name.
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: oddUser, AuthType: rpcapi.UserAuthTypeUserCert, UserX: want})
	d = server.get(userURL("/hub/user/cert", "HQ", oddUser))
	if got := d.Header().Get("Content-Disposition"); d.Code != http.StatusOK || got != `attachment; filename="user.pem"` {
		t.Errorf("odd name: code %d, Content-Disposition %q", d.Code, got)
	}
	// No certificate: 404. A user that is not there: 404 too.
	if r := server.get("/hub/user/cert?hub=HQ&user=alice"); r.Code != http.StatusNotFound {
		t.Errorf("a user with no certificate: code %d", r.Code)
	}
	if r := server.get("/hub/user/cert?hub=HQ&user=ghost"); r.Code != http.StatusNotFound {
		t.Errorf("a user that is not there: code %d", r.Code)
	}
	if r := server.get("/hub/user/cert?hub=HQ&user=a/b"); r.Code != http.StatusBadRequest {
		t.Errorf("a bad name: code %d", r.Code)
	}
	if r := server.post("/hub/user/cert", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "user": {"bob"}}); r.Code == http.StatusOK {
		t.Errorf("POST: code %d", r.Code)
	}
	// Going to another type leaves the certificate for the server to drop.
	wantRedirect(t, authPost(server, "bob", nil, "auth", "radius", "radius_user", "bob@corp"), authSaved("bob"))
	if u, _ := e.fake.User("HQ", "bob"); u.AuthType != rpcapi.UserAuthTypeRadius || u.RadiusUsername != "bob@corp" || len(u.UserX) != 0 {
		t.Errorf("bob: %+v", u)
	}
}

func TestHubUserAuthRootCert(t *testing.T) {
	e, server, _ := richEnv(t)
	wantRedirect(t, authPost(server, "rich", nil, "auth", "rootcert", "cn", "cn1", "serial", "01:02:03"), authSaved("rich"))
	m := sentUser(t, e)
	if got := jsonString(t, m, "Serial_bin"); got != `"AQID"` {
		t.Errorf("Serial_bin %s", got)
	}
	if got := jsonString(t, m, "CommonName_utf"); got != `"cn1"` {
		t.Errorf("CommonName_utf %s", got)
	}
	if u, _ := e.fake.User("HQ", "rich"); u.AuthType != rpcapi.UserAuthTypeRootCert || u.CommonName != "cn1" || !bytes.Equal(u.Serial, []byte{1, 2, 3}) {
		t.Errorf("rich: %+v", u)
	}
	// The page shows them, the serial the way the page of a certificate does.
	wantBody(t, server.get("/hub/user/auth?hub=HQ&user=rich"), `name="cn" value="cn1"`, `name="serial" value="01:02:03"`)
	n := e.fake.MethodCount("SetUser")
	r := authPost(server, "rich", nil, "auth", "rootcert", "cn", "typed", "serial", "xyz")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d", r.Code)
	}
	wantFieldError(t, r, "serial", e.tr("hubuser.serial_bad"))
	wantBody(t, r, `value="typed"`, `value="xyz"`)
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called")
	}
	// Empty is allowed: no CN, no serial.
	wantRedirect(t, authPost(server, "rich", nil, "auth", "rootcert"), authSaved("rich"))
	if u, _ := e.fake.User("HQ", "rich"); u.CommonName != "" || len(u.Serial) != 0 {
		t.Errorf("rich: %+v", u)
	}
}

func TestHubUserAuthRadiusStar(t *testing.T) {
	e, server, _ := richEnv(t)
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "*", AuthType: rpcapi.UserAuthTypeRadius})
	n := e.fake.MethodCount("SetUser")
	r := authPost(server, "*", nil, "auth", "password", "password", "x", "password2", "x")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantFieldError(t, r, "auth", e.tr("hubuser.star_auth"))
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called")
	}
	wantRedirect(t, authPost(server, "*", nil, "auth", "radius", "radius_user", "someone"), authSaved("*"))
	if u, _ := e.fake.User("HQ", "*"); u.RadiusUsername != "someone" {
		t.Errorf("user: %+v", u)
	}
	wantRedirect(t, authPost(server, "*", nil, "auth", "nt", "nt_user", "DOM\\x"), authSaved("*"))
	if u, _ := e.fake.User("HQ", "*"); u.AuthType != rpcapi.UserAuthTypeNTDomain || u.NtUsername != "DOM\\x" {
		t.Errorf("user: %+v", u)
	}
	// The page says what * is; another user's page does not.
	wantBody(t, server.get("/hub/user/auth?hub=HQ&user=*"), e.tr("hubuser.note_star"))
	if strings.Contains(server.get("/hub/user/auth?hub=HQ&user=rich").Body.String(), e.tr("hubuser.note_star")) {
		t.Error("the note of * on another user")
	}
}

// Review Focus 1: changing the password leaves the rest as read.
func TestHubUserAuthOtherFieldsKept(t *testing.T) {
	e, server, _ := richEnv(t)
	before, _ := e.fake.User("HQ", "rich")
	wantRedirect(t, authPost(server, "rich", nil, "auth", "password", "password", "n3w", "password2", "n3w"), authSaved("rich"))
	m := sentUser(t, e)
	for key, want := range map[string]string{
		"Note_utf": `"old note"`, "Realname_utf": `"Rich User"`, "GroupName_str": `"staff"`, "UsePolicy_bool": "true",
		"policy:MaxConnection_u32": "4", "policy:TimeOut_u32": "20", "ExpireTime_dt": `"2027-03-04T05:06:00.000Z"`,
	} {
		if got := jsonString(t, m, key); got != want {
			t.Errorf("%s = %s, want %s", key, got, want)
		}
	}
	after, _ := e.fake.User("HQ", "rich")
	if after.Note != before.Note || after.GroupName != before.GroupName || !after.UsePolicy || after.PolicyMaxConnection != 4 ||
		!after.ExpireTime.Time.Equal(before.ExpireTime.Time) || after.Realname != before.Realname {
		t.Errorf("user after: %+v", after)
	}
}

// The Signed Certificate note points to the trusted CAs of the Hub, not to
// another tool.
func TestHubUserAuthRootCertLink(t *testing.T) {
	e, server, _ := richEnv(t)
	for _, path := range []string{"/hub/user/auth?hub=HQ&user=rich", "/hub/users/new?hub=HQ"} {
		r := server.get(path)
		wantBody(t, r, `href="/hub/certs?hub=HQ"`, e.tr("hubuser.note_rootcert"), e.tr("hubuser.note_rootcert_link"))
	}
	if strings.Contains(e.tr("hubuser.note_rootcert"), "VPN Server Manager") {
		t.Error("the note names VPN Server Manager")
	}
}

// The User Certificate and Signed Certificate notes say that the revoked
// certificates of the Hub can refuse the sign-in, with a link to that tab.
func TestHubUserAuthCRLLink(t *testing.T) {
	e, server, _ := richEnv(t)
	for _, path := range []string{"/hub/user/auth?hub=HQ&user=rich", "/hub/users/new?hub=HQ"} {
		r := server.get(path)
		wantBody(t, r, `href="/hub/certs/crl?hub=HQ"`, e.tr("hubuser.note_crl"), e.tr("hubuser.note_crl_link"))
		// One note in the User Certificate fields and one in the Signed Certificate fields.
		if n := strings.Count(r.Body.String(), `href="/hub/certs/crl?hub=HQ"`); n != 2 {
			t.Errorf("%s: %d links to the revoked certificates, want 2", path, n)
		}
	}
}

// The RADIUS note says that the type works only with a RADIUS server of the
// Hub, with a link to that tab, and no longer says the panel cannot set it.
func TestHubUserAuthRadiusLink(t *testing.T) {
	e, server, _ := richEnv(t)
	for _, path := range []string{"/hub/user/auth?hub=HQ&user=rich", "/hub/users/new?hub=HQ"} {
		r := server.get(path)
		wantBody(t, r, `href="/hub/properties/radius?hub=HQ"`, e.tr("hubuser.note_radius"), e.tr("hubuser.note_radius_link"))
		if n := strings.Count(r.Body.String(), `href="/hub/properties/radius?hub=HQ"`); n != 1 {
			t.Errorf("%s: %d links to the RADIUS server, want 1", path, n)
		}
	}
	for _, lang := range []string{"it", "en"} {
		for _, key := range []string{"hubuser.note_radius", "hubuser.note_radius_link"} {
			text := e.trLang(lang, key)
			for _, old := range []string{"non lo imposta ancora", "does not set it yet", "VPN Server Manager"} {
				if strings.Contains(text, old) {
					t.Errorf("%s (%s) still says %q", key, lang, old)
				}
			}
		}
	}
}

func TestHubUserAuthPage(t *testing.T) {
	e, server, _ := richEnv(t)
	r := server.get("/hub/user/auth?hub=HQ&user=RICH")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, `<bdi>rich</bdi>`, `action="/hub/user/auth"`, `enctype="multipart/form-data"`, `name="csrf"`, `name="hub" value="HQ"`,
		`name="user" value="rich"`, `<option value="password" selected>`, e.tr("hubuser.auth_password"), e.tr("hubuser.tab_auth"),
		`name="password"`, `name="password2"`, `name="empty_password"`, `name="cert"`, `name="cn"`, `name="serial"`, `name="radius_user"`, `name="nt_user"`,
		e.tr("hubuser.note_rootcert"), e.tr("hubuser.note_radius"), e.tr("hubuser.nt_user_hint"),
		e.tr("hubuser.auth_help_password"), e.tr("hubuser.auth_help_usercert"), e.tr("hubuser.auth_help_rootcert"))
	for _, bad := range []string{"style=", "<style", "<script>", " onclick="} {
		if strings.Contains(body, bad) {
			t.Errorf("page has %q", bad)
		}
	}
	if strings.Contains(body, `type="password" value="`) && !strings.Contains(body, `type="password" value=""`) {
		t.Error("a password in the page")
	}
	// The tab is current.
	if !strings.Contains(body, `aria-current="page"`) {
		t.Error("no current tab")
	}
	// The warning about the Admin Option.
	if strings.Contains(body, e.tr("hubuser.empty_denied")) {
		t.Error("the Virtual Hub does not deny the empty password")
	}
	e.fake.SetHubAdminOption("HQ", "deny_empty_password", 1)
	wantBody(t, server.get("/hub/user/auth?hub=HQ&user=rich"), e.tr("hubuser.empty_denied"))
	// A name made of the characters of a URL: the forms and links carry it intact.
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: oddUser, AuthType: rpcapi.UserAuthTypeRadius, RadiusUsername: "r&d <1>"})
	r = server.get(userURL("/hub/user/auth", "HQ", oddUser))
	wantBody(t, r, `name="user" value="`+html.EscapeString(oddUser)+`"`, `value="r&amp;d &lt;1&gt;"`, `<bdi>`+html.EscapeString(oddUser)+`</bdi>`)
	if want := userURL("/hub/user/auth", "HQ", oddUser); !slices.Contains(hrefs(r.Body.String()), want) {
		t.Errorf("no link %s", want)
	}
	// A user that is not there.
	if r := server.get("/hub/user/auth?hub=HQ&user=ghost"); r.Code != http.StatusNotFound {
		t.Errorf("code %d", r.Code)
	}
	// Italian.
	b := e.browser()
	b.mustLogin(adminPassword)
	b.cookies[LangCookie] = "it"
	if !strings.Contains(b.get("/hub/user/auth?hub=HQ&user=rich").Body.String(), e.trLang("it", "hubuser.note_radius")) {
		t.Error("no Italian text")
	}
	// The notice of a good save.
	wantBody(t, server.get("/hub/user/auth?hub=HQ&user=rich&notice=hubuser.saved"), e.tr("hubuser.saved"))
}

// authBlocks cuts the page into the blocks of the authentication types: for
// each data-auth value, the text of its wrapper div (nested divs counted), and
// the rest of the page with the blocks taken out.
func authBlocks(t *testing.T, body string) (blocks map[string]string, rest string) {
	t.Helper()
	blocks = map[string]string{}
	open := regexp.MustCompile(`<div class="auth-fields" data-auth="([a-z]+)">`)
	rest = body
	for {
		loc := open.FindStringSubmatchIndex(rest)
		if loc == nil {
			return blocks, rest
		}
		kind := rest[loc[2]:loc[3]]
		depth, i := 1, loc[1]
		for depth > 0 {
			next := strings.Index(rest[i:], "div")
			if next < 0 {
				t.Fatalf("the block %s is not closed", kind)
			}
			i += next
			switch {
			case rest[i-1] == '<':
				depth++
			case rest[i-2:i] == "</":
				depth--
			}
			i += 3
		}
		if _, dup := blocks[kind]; dup {
			t.Fatalf("two blocks for %s", kind)
		}
		blocks[kind] = rest[loc[0]:i]
		rest = rest[:loc[0]] + rest[i:]
	}
}

// Every field of an authentication type sits in the block of its type, and the
// block of a type holds no field of another: the CSS shows the block of the
// type selected (spec 5.6; no script).
func TestHubUserAuthBlocks(t *testing.T) {
	e, server, _ := richEnv(t)
	rsaCert, _ := rsaPair(t, "bob")
	wantRedirect(t, authPost(server, "bob", rsaCert, "auth", "usercert"), authSaved("bob"))
	e.fake.SetHubAdminOption("HQ", "deny_empty_password", 1)
	owner := map[string]string{
		"password": "password", "password2": "password", "empty_password": "password",
		"cert": "usercert", "cn": "rootcert", "serial": "rootcert", "radius_user": "radius", "nt_user": "nt",
	}
	pages := map[string]string{
		"auth tab":  server.get("/hub/user/auth?hub=HQ&user=bob").Body.String(),
		"new user":  server.get("/hub/users/new?hub=HQ").Body.String(),
		"auth, 400": authPost(server, "bob", nil, "auth", "password", "password", "a", "password2", "b").Body.String(),
	}
	for name, body := range pages {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(body, `class="auth-form"`) && !strings.Contains(body, `class="auth-form `) {
				t.Error("the form lacks the class auth-form")
			}
			blocks, rest := authBlocks(t, body)
			for _, kind := range userAuthForms {
				if _, ok := blocks[kind]; !ok {
					t.Errorf("no block for %s", kind)
				}
			}
			field := regexp.MustCompile(`<(?:input|select)\b[^>]*\bname="([a-z_0-9]+)"`)
			for kind, text := range blocks {
				for _, m := range field.FindAllStringSubmatch(text, -1) {
					if owner[m[1]] != kind {
						t.Errorf("block %s holds the field %s", kind, m[1])
					}
				}
			}
			for f, kind := range owner {
				if !strings.Contains(blocks[kind], `name="`+f+`"`) {
					t.Errorf("the field %s is not in the block %s", f, kind)
				}
				if strings.Contains(rest, `name="`+f+`"`) {
					t.Errorf("the field %s is outside every block", f)
				}
			}
			if !strings.Contains(rest, `name="auth"`) {
				t.Error("the type selector is inside a block")
			}
			// One note for a type: the NT Domain one is the field's hint.
			if n := strings.Count(body, e.tr("hubuser.nt_user_hint")); n != 1 {
				t.Errorf("the NT Domain explanation is there %d times", n)
			}
			// The empty password warning is what the box says it is described by.
			if !strings.Contains(blocks["password"], e.tr("hubuser.empty_denied")) {
				t.Error("no empty password warning")
			}
			if !strings.Contains(blocks["password"], `aria-describedby="empty_password-h empty_password-w"`) || !strings.Contains(blocks["password"], `id="empty_password-w"`) {
				t.Error("the warning is not the description of the box")
			}
			if strings.Contains(blocks["anonymous"], "<input") {
				t.Error("a field in the block of the anonymous type")
			}
		})
	}
	// The certificate, its summary and its download belong to the certificate block.
	blocks, rest := authBlocks(t, pages["auth tab"])
	for _, want := range []string{"CN=bob", e.tr("hubuser.cert_download"), userURL("/hub/user/cert", "HQ", "bob"), e.tr("hubuser.serial")} {
		if !strings.Contains(blocks["usercert"], html.EscapeString(want)) && !strings.Contains(blocks["usercert"], want) {
			t.Errorf("the certificate block lacks %q", want)
		}
	}
	if strings.Contains(rest, e.tr("hubuser.cert_download")) {
		t.Error("the download is outside the certificate block")
	}
	// A user with a password is told that an empty field keeps it; one that signs in otherwise is not.
	if strings.Contains(pages["auth tab"], e.tr("hubuser.password_keep")) {
		t.Error("password_keep for a user with a certificate")
	}
	blocks, rest = authBlocks(t, server.get("/hub/user/auth?hub=HQ&user=rich").Body.String())
	if !strings.Contains(blocks["password"], e.tr("hubuser.password_keep")) || strings.Contains(rest, e.tr("hubuser.password_keep")) {
		t.Error("password_keep is not only in the password block")
	}
}

func TestHubUserAuthUncertain(t *testing.T) {
	e, server, _ := richEnv(t)
	// An uncertain write of a password: the page says the password is not known.
	e.fake.DropAfter("SetUser")
	r := authPost(server, "rich", nil, "auth", "password", "password", "n3w", "password2", "n3w")
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubuser.password_unknown"))
	if e.fake.MethodCount("SetUser") != 1 {
		t.Errorf("SetUser called %d times", e.fake.MethodCount("SetUser"))
	}
	wantAudit(t, e, `"action":"hub_user_saved"`, `"detail":"auth"`, `"result":"uncertain"`)
	if strings.Contains(r.Body.String(), "n3w") {
		t.Error("the password is in the page")
	}
	// A change that holds no password says what the General tab says.
	e.fake.DropAfter("SetUser")
	r = authPost(server, "rich", nil, "auth", "radius", "radius_user", "x")
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubusers.current_present", isolate("rich")))
	if strings.Contains(r.Body.String(), e.tr("hubuser.password_unknown")) {
		t.Error("a password warning on a change with no password")
	}
}

// A write that is uncertain, when the user cannot be read afterwards, still
// carries the warning about the password, after the text that the state could
// not be read.
func TestHubUserAuthUncertainUnreadable(t *testing.T) {
	e, server, _ := richEnv(t)
	e.fake.StopAfter("SetUser")
	r := authPost(server, "rich", nil, "auth", "password", "password", "n3w", "password2", "n3w")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("write.uncertain"), e.tr("write.uncertain_unreadable"), e.tr("hubuser.password_unknown"))
	body := r.Body.String()
	if strings.Index(body, e.tr("write.uncertain_unreadable")) > strings.Index(body, e.tr("hubuser.password_unknown")) {
		t.Error("the warning comes before the unreadable text")
	}
	if strings.Contains(body, "n3w") {
		t.Error("the password is in the page")
	}
}

func TestHubUserAuthReadOnly(t *testing.T) {
	e, _, hub := richEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_change_users", 1)
	body := hub.get("/hub/user/auth?user=rich").Body.String()
	if !strings.Contains(body, `<fieldset disabled>`) || !strings.Contains(body, e.tr("hub.blocked_by", "no_change_users")) {
		t.Errorf("not read only\n%s", body)
	}
	n := e.fake.MethodCount("SetUser")
	r := authPost(hub, "rich", nil, "auth", "password", "password", "x", "password2", "x")
	if r.Code != http.StatusForbidden {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called")
	}
	// The download is a read: it works.
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "cu", AuthType: rpcapi.UserAuthTypeUserCert, UserX: pemDER(t, func() []byte { c, _ := rsaPair(t, "cu"); return c }())})
	if r := hub.get("/hub/user/cert?user=cu"); r.Code != http.StatusOK {
		t.Errorf("download: code %d", r.Code)
	}
	// Free: it saves with no Flush.
	e.fake.SetHubAdminOption("HQ", "no_change_users", 0)
	wantRedirect(t, authPost(hub, "rich", nil, "auth", "password"), authSaved("rich"))
	if e.auditHas("config_flush") {
		t.Error("a Flush for the Virtual Hub Administrator")
	}
}

func TestHubUserAuthErrors(t *testing.T) {
	e, server, _ := richEnv(t)
	n := e.fake.MethodCount("SetUser")
	r := authPost(server, "rich", nil, "auth", "bogus")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d", r.Code)
	}
	wantFieldError(t, r, "auth", e.tr("hubuser.auth_bad"))
	r = authPost(server, "rich", nil, "auth", "radius", "radius_user", strings.Repeat("x", 256))
	wantFieldError(t, r, "radius_user", e.tr("hubuser.text_long"))
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called")
	}
	// A user deleted meanwhile: the page that says so.
	e.fake.RefuseOnce("SetUser", 29)
	if r := authPost(server, "rich", nil, "auth", "password"); r.Code != http.StatusNotFound {
		t.Errorf("29: code %d", r.Code)
	}
	// The server refuses the certificate (77): under the field.
	e.fake.RefuseOnce("SetUser", 77)
	rsaCert, _ := rsaPair(t, "bob")
	r = authPost(server, "bob", rsaCert, "auth", "usercert")
	wantFieldError(t, r, "cert", e.tr("hubuser.cert_not_rsa"))
}

// parseUserAuth on the user as read (ruling R1, Task 5's deferred tests).
func TestParseUserAuthReadBack(t *testing.T) {
	e, _, _ := propsEnv(t)
	rsaCert, _ := rsaPair(t, "u")
	der := pemDER(t, rsaCert)
	parse := func(cur rpcapi.SetUser, files pemFiles, kv ...string) (rpcapi.SetUser, map[string]string) {
		r := httptest.NewRequest("POST", "/hub/user/auth", nil)
		r.PostForm = url.Values{}
		for i := 0; i < len(kv); i += 2 {
			r.PostForm.Set(kv[i], kv[i+1])
		}
		if files != nil {
			r = r.WithContext(context.WithValue(r.Context(), pemFilesKey{}, files))
		}
		errs := e.srv.parseUserAuth(r, cur.Name, &cur, false)
		return cur, errs
	}
	t.Run("a certificate with no file stays", func(t *testing.T) {
		cur, errs := parse(rpcapi.SetUser{Name: "u", AuthType: rpcapi.UserAuthTypeUserCert, UserX: der}, pemFiles{"cert": nil}, "auth", "usercert")
		if len(errs) != 0 || !bytes.Equal(cur.UserX, der) {
			t.Errorf("errs %v, UserX %x", errs, cur.UserX)
		}
	})
	t.Run("a certificate needs a file from another type, or when the user has none", func(t *testing.T) {
		_, errs := parse(rpcapi.SetUser{Name: "u", AuthType: rpcapi.UserAuthTypeAnonymous}, pemFiles{"cert": nil}, "auth", "usercert")
		if errs["cert"] == "" {
			t.Errorf("errs %v", errs)
		}
		_, errs = parse(rpcapi.SetUser{Name: "u", AuthType: rpcapi.UserAuthTypeUserCert}, pemFiles{"cert": nil}, "auth", "usercert")
		if errs["cert"] == "" {
			t.Errorf("a certificate user with no certificate: errs %v", errs)
		}
	})
	t.Run("a file replaces the certificate", func(t *testing.T) {
		other, _ := rsaPair(t, "other")
		cur, errs := parse(rpcapi.SetUser{Name: "u", AuthType: rpcapi.UserAuthTypeUserCert, UserX: der}, pemFiles{"cert": other}, "auth", "usercert")
		if len(errs) != 0 || !bytes.Equal(cur.UserX, pemDER(t, other)) {
			t.Errorf("errs %v", errs)
		}
	})
	t.Run("empty password on an existing user", func(t *testing.T) {
		cur, errs := parse(rpcapi.SetUser{Name: "u", AuthType: rpcapi.UserAuthTypePassword, HashedKey: []byte{1}, NtLmSecureHash: []byte{2}}, nil, "auth", "password", "empty_password", "1")
		hashed, ntlm := softether.EmptyPasswordHashes("u")
		if len(errs) != 0 || !bytes.Equal(cur.HashedKey, hashed) || !bytes.Equal(cur.NtLmSecureHash, ntlm) || cur.Auth_Password != "" {
			t.Errorf("errs %v, cur %+v", errs, cur)
		}
	})
	t.Run("signed certificate, RADIUS and NT Domain", func(t *testing.T) {
		cur, errs := parse(rpcapi.SetUser{Name: "u", AuthType: rpcapi.UserAuthTypePassword}, nil, "auth", "rootcert", "cn", " cn1 ", "serial", "0a:0B")
		if len(errs) != 0 || cur.AuthType != rpcapi.UserAuthTypeRootCert || cur.CommonName != "cn1" || !bytes.Equal(cur.Serial, []byte{0x0a, 0x0b}) {
			t.Errorf("errs %v, cur %+v", errs, cur)
		}
		cur, errs = parse(rpcapi.SetUser{Name: "u", AuthType: rpcapi.UserAuthTypeRootCert, CommonName: "old"}, nil, "auth", "radius", "radius_user", "r")
		if len(errs) != 0 || cur.AuthType != rpcapi.UserAuthTypeRadius || cur.RadiusUsername != "r" {
			t.Errorf("errs %v, cur %+v", errs, cur)
		}
		cur, errs = parse(rpcapi.SetUser{Name: "u", AuthType: rpcapi.UserAuthTypeRadius}, nil, "auth", "nt", "nt_user", "n")
		if len(errs) != 0 || cur.AuthType != rpcapi.UserAuthTypeNTDomain || cur.NtUsername != "n" {
			t.Errorf("errs %v, cur %+v", errs, cur)
		}
		_, errs = parse(rpcapi.SetUser{Name: "u"}, nil, "auth", "rootcert", "serial", "zz")
		if errs["serial"] == "" {
			t.Errorf("errs %v", errs)
		}
	})
}
