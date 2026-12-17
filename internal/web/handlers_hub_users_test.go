// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

const (
	usersHQ    = "/hub/users?hub=HQ"
	oddUser    = "a&b #1%"
	usersPw    = "Segreta-U1<>&\"'+"
	usersTitle = "Alice Rossi"
)

// usersEnv is propsEnv with the users and groups of the list tests on HQ:
// alice (staff, password, logged in), bob (anonymous, no group), carol (in
// the group "blocked", whose policy denies access), and a user whose name
// holds the characters of a URL.
func usersEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = propsEnv(t)
	e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "staff"})
	e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "blocked", UsePolicy: true, PolicyAccess: false})
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "alice", GroupName: "staff", Realname: usersTitle, Note: "office", AuthType: rpcapi.UserAuthTypePassword,
		HashedKey: rpctest.FakePasswordHash("alice", "x"), NtLmSecureHash: rpctest.FakeNtHash("x"), NumLogin: 7,
		ExpireTime: rpcapi.Time{Time: time.Date(2031, 5, 6, 7, 8, 0, 0, time.UTC)}})
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "bob", Realname: "Bob Verdi", Note: "contractor", AuthType: rpcapi.UserAuthTypeAnonymous})
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "carol", GroupName: "blocked", AuthType: rpcapi.UserAuthTypeRadius})
	// dave's own policy denies access, in a group that allows it.
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "dave", GroupName: "staff", UsePolicy: true, PolicyAccess: false})
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: oddUser, AuthType: rpcapi.UserAuthTypeNTDomain})
	e.fake.SetUserLastLogin("HQ", "alice", time.Date(2026, 3, 2, 10, 11, 12, 0, time.UTC), 7)
	return e, server, hub
}

// rowOf is the table row of the user name in body, or "": the row whose first
// cell holds the name.
func rowOf(body, name string) string {
	want := "<bdi>" + html.EscapeString(name) + "</bdi>"
	for _, row := range strings.Split(body, "<tr>") {
		if first, _, _ := strings.Cut(row, "</td>"); strings.Contains(first, want) {
			row, _, _ = strings.Cut(row, "</tr>")
			return row
		}
	}
	return ""
}

// hrefs are the links of body, as a browser reads them.
func hrefs(body string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

func TestHubUsersList(t *testing.T) {
	e, server, hub := usersEnv(t)
	for name, tc := range map[string]struct {
		b    *browser
		path string
	}{"server": {server, "/hub/users?hub=hq"}, "hub": {hub, "/hub/users"}} {
		t.Run(name, func(t *testing.T) {
			r := tc.b.get(tc.path)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("nav.hub_users"), e.tr("hubusers.new"))
			alice := rowOf(body, "alice")
			for _, want := range []string{usersTitle, "staff", e.tr("hubuser.auth_password"), "2026-03-02 10:11:12", "2031-05-06 07:08", ">7<"} {
				if !strings.Contains(alice, want) {
					t.Errorf("row of alice lacks %q\n%s", want, alice)
				}
			}
			bob := rowOf(body, "bob")
			if strings.Count(bob, e.tr("hub.never")) != 2 { // last login and expiry
				t.Errorf("row of bob: want 2 x %q\n%s", e.tr("hub.never"), bob)
			}
			if !strings.Contains(bob, e.tr("hubuser.auth_anonymous")) {
				t.Errorf("row of bob lacks the type\n%s", bob)
			}
			// Review Focus 2: the link carries the name intact.
			if want := userURL("/hub/user", "HQ", oddUser); !slices.Contains(hrefs(body), want) {
				t.Errorf("no link %s in %q", want, hrefs(body))
			}
			if want := userURL("/hub/user", "HQ", "alice"); !slices.Contains(hrefs(body), want) {
				t.Errorf("no link %s in %q", want, hrefs(body))
			}
			// What the group denies is said, what the user's own policy
			// denies is another word.
			note := html.EscapeString(e.tr("hubusers.denied_by_group_note"))
			if carol := rowOf(body, "carol"); !strings.Contains(carol, e.tr("hubusers.denied_by_group")) || !strings.Contains(carol, `title="`+note+`"`) {
				t.Errorf("row of carol: no label with its note\n%s", carol)
			}
			if !strings.Contains(body, `id="denied-by-group-note">`+html.EscapeString(e.tr("hubusers.denied_by_group"))+": "+note) {
				t.Error("no note under the table")
			}
			// A user whose own policy denies access is denied, not "the group".
			if dave := rowOf(body, "dave"); !strings.Contains(dave, e.tr("hubusers.denied")+"</span>") || strings.Contains(dave, e.tr("hubusers.denied_by_group")) {
				t.Errorf("row of dave\n%s", dave)
			}
			if strings.Contains(alice, e.tr("hubusers.denied_by_group")) || strings.Contains(bob, e.tr("hubusers.denied_by_group")) {
				t.Error("a user is denied by a group that allows")
			}
			if e.fake.MethodCount("EnumUser") == 0 || e.fake.MethodCount("EnumGroup") == 0 {
				t.Error("the list did not read the users and the groups")
			}
		})
	}
	t.Run("filters", func(t *testing.T) {
		body := server.get("/hub/users?hub=HQ&q=ALI").Body.String()
		if rowOf(body, "alice") == "" || rowOf(body, "bob") != "" || rowOf(body, "carol") != "" {
			t.Errorf("q=ALI:\n%s", body)
		}
		// The note and the full name count.
		if body := server.get("/hub/users?hub=HQ&q=contract").Body.String(); rowOf(body, "bob") == "" || rowOf(body, "alice") != "" {
			t.Errorf("q=contract:\n%s", body)
		}
		if body := server.get("/hub/users?hub=HQ&q=rossi").Body.String(); rowOf(body, "alice") == "" || rowOf(body, "bob") != "" {
			t.Errorf("q=rossi:\n%s", body)
		}
		body = server.get("/hub/users?hub=HQ&filter_group=-").Body.String()
		if rowOf(body, "bob") == "" || rowOf(body, oddUser) == "" || rowOf(body, "alice") != "" || rowOf(body, "carol") != "" {
			t.Errorf("filter_group=-:\n%s", body)
		}
		body = server.get("/hub/users?hub=HQ&filter_group=STAFF").Body.String()
		if rowOf(body, "alice") == "" || rowOf(body, "bob") != "" {
			t.Errorf("filter_group=STAFF:\n%s", body)
		}
		wantBody(t, server.get("/hub/users?hub=HQ&q=zzzz"), e.tr("hubusers.no_match"))
	})
	t.Run("notices come from a closed list", func(t *testing.T) {
		wantBody(t, server.get("/hub/users?hub=HQ&notice=hubusers.deleted"), e.tr("hubusers.deleted"))
		body := server.get("/hub/users?hub=HQ&notice=hubusers.nope").Body.String()
		if strings.Contains(body, "hubusers.nope") {
			t.Error("an unknown notice key is shown")
		}
	})
	t.Run("a Hub that is not there", func(t *testing.T) {
		if r := server.get("/hub/users?hub=NOPE"); r.Code != http.StatusNotFound {
			t.Errorf("code %d", r.Code)
		}
	})
}

// newButtonDisabled reports whether the "New user" button of the page is
// disabled, and the page says why.
func newButtonDisabled(body, why string) bool {
	return strings.Contains(body, `id="user-new" disabled`) && strings.Contains(body, html.EscapeString(why))
}

func TestHubUsersListNewDisabled(t *testing.T) {
	t.Run("max_users reached, both roles", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.AddUser("HQ", rpcapi.SetUser{Name: "alice"})
		e.fake.SetHubAdminOption("HQ", "max_users", 1)
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			body := b.get("/hub/users?hub=HQ").Body.String()
			if b == hub {
				body = b.get("/hub/users").Body.String()
			}
			if !newButtonDisabled(body, e.tr("hubusers.full", 1)) {
				t.Errorf("%s: the New user button is not disabled with the reason\n%s", name, body)
			}
		}
		e.fake.SetHubAdminOption("HQ", "max_users", 2)
		if body := server.get(usersHQ).Body.String(); strings.Contains(body, `id="user-new" disabled`) {
			t.Error("disabled below the limit")
		}
	})
	t.Run("no_change_users, Virtual Hub Administrator", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.AddUser("HQ", rpcapi.SetUser{Name: "alice"})
		e.fake.SetHubAdminOption("HQ", "no_change_users", 1)
		body := hub.get("/hub/users").Body.String()
		if !newButtonDisabled(body, e.tr("hub.blocked_by", "no_change_users")) {
			t.Errorf("hub admin: not disabled with the reason\n%s", body)
		}
		if row := rowOf(body, "alice"); !strings.Contains(row, "disabled") {
			t.Errorf("the Delete button is not disabled\n%s", row)
		}
		// The server administrator is not bound by the option.
		if body := server.get(usersHQ).Body.String(); strings.Contains(body, `id="user-new" disabled`) {
			t.Error("server administrator: New user disabled by an Admin Option")
		}
	})
}

// userFormDefaults is a form that creates an anonymous user "newuser".
var userFormDefaults = [][2]string{
	{"hub", "HQ"}, {"name", "newuser"}, {"realname", ""}, {"note", ""}, {"usergroup", ""},
	{"expire", "never"}, {"expire_at", ""}, {"auth", "anonymous"}, {"password", ""}, {"password2", ""},
	{"cn", ""}, {"serial", ""}, {"radius_user", ""}, {"nt_user", ""},
}

// userRequest is the New user form as a browser sends it: multipart, with the
// file input "cert" (an empty file part when nothing was chosen). kv changes
// the defaults; a name starting with "+" adds a field again.
func userRequest(b *browser, path string, cert []byte, kv ...string) *http.Request {
	b.e.t.Helper()
	fields := append([][2]string{{"csrf", b.sessionCSRF()}}, userFormDefaults...)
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
	p, _ := mw.CreateFormFile("cert", "cert.pem")
	_, _ = p.Write(cert)
	_ = mw.Close()
	r := httptest.NewRequest("POST", "https://web.test"+path, &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	return r
}

func userPost(b *browser, cert []byte, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, userRequest(b, "/hub/users/new", cert, kv...))
	return rec
}

const userCreated = "/hub/user?hub=HQ&user=newuser&notice=hubuser.created"

func TestHubUserCreate(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := userPost(server, nil, "auth", "password", "password", usersPw, "password2", usersPw, "realname", "New User", "note", "n", "usergroup", "STAFF")
		wantRedirect(t, r, userCreated)
		raw := string(e.fake.LastParams("CreateUser"))
		if !strings.Contains(raw, `"Auth_Password_str"`) || strings.Contains(raw, "HashedKey") || strings.Contains(raw, "NtLmSecureHash") {
			t.Errorf("CreateUser must carry the password and no hash: %s", raw)
		}
		u, ok := e.fake.User("HQ", "newuser")
		if !ok {
			t.Fatal("no user on the server")
		}
		if u.AuthType != rpcapi.UserAuthTypePassword || u.Realname != "New User" || u.Note != "n" || u.GroupName != "staff" {
			t.Errorf("user: %+v", u)
		}
		if string(u.HashedKey) != string(rpctest.FakePasswordHash("newuser", usersPw)) {
			t.Error("the server did not get the password")
		}
		if !softether.IsNever(u.ExpireTime.Time) {
			t.Errorf("expiry %v, want none", u.ExpireTime.Time)
		}
		wantAudit(t, e, `"action":"hub_user_created"`, `"hub":"HQ"`, `"object":"newuser"`, `"method":"CreateUser"`, `"result":"ok"`)
		if leaksInLog(e.audit.String(), usersPw) {
			t.Error("the password is in the audit")
		}
	})
	t.Run("the name is trimmed and goes as the server spells it", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		wantRedirect(t, userPost(server, nil, "name", "  Newuser  "), "/hub/user?hub=HQ&user=Newuser&notice=hubuser.created")
		if _, ok := e.fake.User("HQ", "newuser"); !ok {
			t.Error("not created")
		}
	})
	t.Run("expiry", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		wantRedirect(t, userPost(server, nil, "expire", "at", "expire_at", "2031-02-03T04:05"), userCreated)
		u, _ := e.fake.User("HQ", "newuser")
		if want := time.Date(2031, 2, 3, 4, 5, 0, 0, time.UTC); !u.ExpireTime.Time.Equal(want) {
			t.Errorf("expiry %v, want %v", u.ExpireTime.Time, want)
		}
		before := e.fake.MethodCount("CreateUser")
		r := userPost(server, nil, "name", "other", "expire", "at", "expire_at", "tomorrow")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "expire_at", e.tr("hubuser.expire_bad"))
		if e.fake.MethodCount("CreateUser") != before {
			t.Error("CreateUser called with a bad date")
		}
	})
	t.Run("mismatching passwords", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := userPost(server, nil, "auth", "password", "password", "one", "password2", "two")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "password2", e.tr("hubuser.password_mismatch"))
		if e.fake.MethodCount("CreateUser") != 0 {
			t.Error("CreateUser called")
		}
		if strings.Contains(r.Body.String(), `value="one"`) {
			t.Error("the password is shown again")
		}
	})
	t.Run("a password is needed, an empty one needs its box", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := userPost(server, nil, "auth", "password")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "password", e.tr("hubuser.err_password_required"))
		wantRedirect(t, userPost(server, nil, "auth", "password", "empty_password", "1"), userCreated)
		raw := string(e.fake.LastParams("CreateUser"))
		if strings.Contains(raw, "Auth_Password_str") || !strings.Contains(raw, "HashedKey_bin") || !strings.Contains(raw, "NtLmSecureHash_bin") {
			t.Errorf("an empty password goes as its hashes: %s", raw)
		}
		hashed, ntlm := softether.EmptyPasswordHashes("newuser")
		u, _ := e.fake.User("HQ", "newuser")
		if !bytes.Equal(u.HashedKey, hashed) || !bytes.Equal(u.NtLmSecureHash, ntlm) {
			t.Errorf("hashes %x %x, want %x %x", u.HashedKey, u.NtLmSecureHash, hashed, ntlm)
		}
		// The box and a password together are a contradiction.
		if r := userPost(server, nil, "name", "x2", "auth", "password", "password", "p", "password2", "p", "empty_password", "1"); r.Code != http.StatusBadRequest {
			t.Errorf("empty_password with a password: code %d", r.Code)
		}
	})
	t.Run("reserved name", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := userPost(server, nil, "name", "Cascade")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "name", e.tr("hubusers.name_reserved"))
		for _, bad := range []string{"", "a/b", strings.Repeat("a", 256)} {
			if r := userPost(server, nil, "name", bad); r.Code != http.StatusBadRequest {
				t.Errorf("name %q: code %d", bad, r.Code)
			}
		}
		if e.fake.MethodCount("CreateUser") != 0 {
			t.Error("CreateUser called")
		}
	})
	t.Run("the user exists, in other case", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := userPost(server, nil, "name", "ALICE")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "name", e.tr("hubusers.exists"))
		if !strings.Contains(r.Body.String(), `value="ALICE"`) {
			t.Error("the name is not shown again")
		}
		if u, _ := e.fake.User("HQ", "alice"); u.Realname != usersTitle {
			t.Errorf("alice changed: %+v", u)
		}
		wantAudit(t, e, `"action":"hub_user_created"`, `"result":"refused"`)
	})
	t.Run("the group is gone", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := userPost(server, nil, "usergroup", "ghost")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "usergroup", e.tr("hubusers.group_gone"))
		if _, ok := e.fake.User("HQ", "newuser"); ok {
			t.Error("the user was created")
		}
	})
	t.Run("too many users", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		e.fake.SetHubAdminOption("HQ", "max_users", 1)
		r := userPost(server, nil)
		if r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), html.EscapeString(e.tr("hubusers.too_many"))) {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
	})
	t.Run("user certificate", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		ecCert, _ := ecPair(t)
		r := userPost(server, ecCert, "auth", "usercert")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("EC: code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "cert", e.tr("hubuser.cert_not_rsa"))
		r = userPost(server, []byte("junk"), "auth", "usercert")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("junk: code %d", r.Code)
		}
		wantFieldError(t, r, "cert", e.tr("hubuser.err_cert_invalid"))
		r = userPost(server, nil, "auth", "usercert")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("none: code %d", r.Code)
		}
		wantFieldError(t, r, "cert", e.tr("hubuser.err_cert_required"))
		if e.fake.MethodCount("CreateUser") != 0 {
			t.Error("CreateUser called")
		}
		rsaCert, _ := rsaPair(t, "alice")
		wantRedirect(t, userPost(server, rsaCert, "auth", "usercert"), userCreated)
		u, _ := e.fake.User("HQ", "newuser")
		if u.AuthType != rpcapi.UserAuthTypeUserCert || !bytes.Equal(u.UserX, pemDER(t, rsaCert)) {
			t.Errorf("user: %+v", u)
		}
	})
	t.Run("signed certificate, RADIUS, NT Domain, anonymous", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		wantRedirect(t, userPost(server, nil, "auth", "rootcert", "cn", "alice.example", "serial", "0A:0b:Ff"), userCreated)
		u, _ := e.fake.User("HQ", "newuser")
		if u.AuthType != rpcapi.UserAuthTypeRootCert || u.CommonName != "alice.example" || !bytes.Equal(u.Serial, []byte{0x0a, 0x0b, 0xff}) {
			t.Errorf("rootcert: %+v", u)
		}
		r := userPost(server, nil, "name", "other", "auth", "rootcert", "serial", "xyz")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("serial: code %d", r.Code)
		}
		wantFieldError(t, r, "serial", e.tr("hubuser.serial_bad"))
		wantRedirect(t, userPost(server, nil, "name", "rad", "auth", "radius", "radius_user", "alice@corp"), "/hub/user?hub=HQ&user=rad&notice=hubuser.created")
		if u, _ := e.fake.User("HQ", "rad"); u.AuthType != rpcapi.UserAuthTypeRadius || u.RadiusUsername != "alice@corp" {
			t.Errorf("radius: %+v", u)
		}
		wantRedirect(t, userPost(server, nil, "name", "nt1", "auth", "nt", "nt_user", "CORP\\alice"), "/hub/user?hub=HQ&user=nt1&notice=hubuser.created")
		if u, _ := e.fake.User("HQ", "nt1"); u.AuthType != rpcapi.UserAuthTypeNTDomain || u.NtUsername != "CORP\\alice" {
			t.Errorf("nt: %+v", u)
		}
		wantRedirect(t, userPost(server, nil, "name", "anon", "cn", "ignored"), "/hub/user?hub=HQ&user=anon&notice=hubuser.created")
		if u, _ := e.fake.User("HQ", "anon"); u.AuthType != rpcapi.UserAuthTypeAnonymous || u.CommonName != "" {
			t.Errorf("anonymous: %+v", u)
		}
		if r := userPost(server, nil, "name", "bad", "auth", "kerberos"); r.Code != http.StatusBadRequest {
			t.Errorf("unknown type: code %d", r.Code)
		}
	})
	t.Run("star needs RADIUS or NT Domain", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := userPost(server, nil, "name", "*", "auth", "password", "password", "p", "password2", "p")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "auth", e.tr("hubuser.star_auth"))
		if e.fake.MethodCount("CreateUser") != 0 {
			t.Error("CreateUser called")
		}
		wantRedirect(t, userPost(server, nil, "name", "*", "auth", "radius"), "/hub/user?hub=HQ&user=%2A&notice=hubuser.created")
	})
	t.Run("a form this page did not make", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, userRequest(server, "/hub/users/new", nil, "+name", "second"))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a repeated field: code %d", rec.Code)
		}
	})
	t.Run("Virtual Hub Administrator with no_change_users", func(t *testing.T) {
		e, _, hub := usersEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_change_users", 1)
		r := hub.get("/hub/users/new")
		if r.Code != http.StatusOK {
			t.Fatalf("GET code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hub.blocked_by", "no_change_users"))
		if !strings.Contains(r.Body.String(), "<fieldset disabled") {
			t.Error("the form is not read-only")
		}
		r = userPost(hub, nil)
		if r.Code != http.StatusForbidden {
			t.Fatalf("POST code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hub.denied_option", "no_change_users"))
		if e.fake.MethodCount("CreateUser") != 0 {
			t.Error("CreateUser called")
		}
	})
	t.Run("the form", func(t *testing.T) {
		e, server, hub := usersEnv(t)
		for name, tc := range map[string]struct {
			b    *browser
			path string
		}{"server": {server, "/hub/users/new?hub=HQ"}, "hub": {hub, "/hub/users/new"}} {
			r := tc.b.get(tc.path)
			if r.Code != http.StatusOK {
				t.Fatalf("%s: code %d\n%s", name, r.Code, r.Body.String())
			}
			body := r.Body.String()
			for _, want := range []string{`action="/hub/users/new"`, `enctype="multipart/form-data"`, `name="hub" value="HQ"`, `name="csrf"`,
				`name="name"`, `name="realname"`, `name="note"`, `name="usergroup"`, `name="expire"`, `name="expire_at"`, `name="auth"`,
				`name="password"`, `name="password2"`, `name="empty_password"`, `name="cert"`, `name="cn"`, `name="serial"`, `name="radius_user"`, `name="nt_user"`,
				`<option value="staff"`, `<option value="blocked"`, e.tr("hubusers.new_title")} {
				if !strings.Contains(body, want) {
					t.Errorf("%s: form lacks %q", name, want)
				}
			}
			if strings.Contains(body, "<fieldset disabled") {
				t.Errorf("%s: form read-only", name)
			}
		}
	})
	t.Run("the form when the Hub is full", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.AddUser("HQ", rpcapi.SetUser{Name: "alice"})
		e.fake.SetHubAdminOption("HQ", "max_users", 1)
		r := server.get("/hub/users/new?hub=HQ")
		wantBody(t, r, e.tr("hubusers.full", 1))
		if !strings.Contains(r.Body.String(), "<fieldset disabled") {
			t.Error("the form is not read-only")
		}
	})
}

func TestHubUserDelete(t *testing.T) {
	post := func(b *browser, user, confirm string) *httptest.ResponseRecorder {
		v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "user": {user}}
		if confirm != "" {
			v.Set("confirm", confirm)
		}
		return b.post("/hub/users/delete", v)
	}
	t.Run("confirmation first, then DeleteUser", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := post(server, "ALICE", "")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubusers.delete_head", isolate("alice"), isolate("HQ")), `name="user" value="alice"`, `name="hub" value="HQ"`, `action="/hub/users/delete"`)
		if e.fake.MethodCount("DeleteUser") != 0 {
			t.Fatal("deleted without the confirmation")
		}
		wantRedirect(t, post(server, "ALICE", "yes"), "/hub/users?hub=HQ&notice=hubusers.deleted")
		if _, ok := e.fake.User("HQ", "alice"); ok {
			t.Error("alice is still there")
		}
		if _, ok := e.fake.User("HQ", "bob"); !ok {
			t.Error("bob was deleted")
		}
		wantAudit(t, e, `"action":"hub_user_deleted"`, `"hub":"HQ"`, `"object":"alice"`, `"method":"DeleteUser"`, `"result":"ok"`)
		wantBody(t, server.get("/hub/users?hub=HQ&notice=hubusers.deleted"), e.tr("hubusers.deleted"))
	})
	t.Run("a name with the characters of a URL", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		r := post(server, oddUser, "")
		wantBody(t, r, `name="user" value="`+html.EscapeString(oddUser)+`"`)
		wantRedirect(t, post(server, oddUser, "yes"), "/hub/users?hub=HQ&notice=hubusers.deleted")
		if _, ok := e.fake.User("HQ", oddUser); ok {
			t.Error("not deleted")
		}
	})
	t.Run("deleted by someone else", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		wantRedirect(t, post(server, "nobody", ""), "/hub/users?hub=HQ&notice=hubusers.already_deleted")
		e.fake.RefuseOnce("DeleteUser", 29)
		wantRedirect(t, post(server, "bob", "yes"), "/hub/users?hub=HQ&notice=hubusers.already_deleted")
		wantBody(t, server.get("/hub/users?hub=HQ&notice=hubusers.already_deleted"), e.tr("hubusers.already_deleted"))
	})
	t.Run("a name that cannot be a user", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		before := e.fake.Requests()
		for _, bad := range []string{"", "Cascade", "a/b"} {
			if r := post(server, bad, "yes"); r.Code != http.StatusBadRequest {
				t.Errorf("user %q: code %d", bad, r.Code)
			}
		}
		r := server.post("/hub/users/delete", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "user": {"alice", "bob"}, "confirm": {"yes"}})
		if r.Code != http.StatusBadRequest {
			t.Errorf("a repeated user: code %d", r.Code)
		}
		if n := e.fake.Requests() - before; n != 0 {
			t.Errorf("%d requests to the server", n)
		}
	})
	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		e, _, hub := usersEnv(t)
		e.fake.AddUser("Branch", rpcapi.SetUser{Name: "dan"})
		before := e.fake.Requests()
		r := hub.post("/hub/users/delete", url.Values{"csrf": {hub.sessionCSRF()}, "hub": {"Branch"}, "user": {"dan"}, "confirm": {"yes"}})
		if r.Code != http.StatusForbidden {
			t.Fatalf("another Hub: code %d", r.Code)
		}
		if n := e.fake.Requests() - before; n != 0 {
			t.Errorf("%d requests to the server", n)
		}
		if _, ok := e.fake.User("Branch", "dan"); !ok {
			t.Error("dan deleted")
		}
		// Their own Hub, with the option that forbids it.
		e.fake.SetHubAdminOption("HQ", "no_change_users", 1)
		r = post(hub, "alice", "yes")
		if r.Code != http.StatusForbidden {
			t.Fatalf("no_change_users: code %d\n%s", r.Code, r.Body.String())
		}
		if e.fake.MethodCount("DeleteUser") != 0 {
			t.Error("DeleteUser called")
		}
		e.fake.SetHubAdminOption("HQ", "no_change_users", 0)
		wantRedirect(t, post(hub, "alice", "yes"), "/hub/users?hub=HQ&notice=hubusers.deleted")
		if e.auditHas("config_flush") {
			t.Error("a Flush for the Virtual Hub Administrator")
		}
	})
}

func (e *env) auditHas(s string) bool { return strings.Contains(e.audit.String(), s) }

func TestHubUserHelpers(t *testing.T) {
	if got, want := userURL("/hub/user", "HQ", oddUser), "/hub/user?hub=HQ&user=a%26b+%231%25"; got != want {
		t.Errorf("userURL = %q, want %q", got, want)
	}
	if got, want := groupURL("/hub/group", "R&D", "g 1"), "/hub/group?group=g+1&hub=R%26D"; got != want {
		t.Errorf("groupURL = %q, want %q", got, want)
	}
	for _, tc := range []struct {
		form    url.Values
		want    time.Time
		wantErr string
	}{
		{url.Values{"expire": {"never"}}, softether.NoExpiry, ""},
		{url.Values{"expire": {"at"}, "expire_at": {"2031-02-03T04:05"}}, time.Date(2031, 2, 3, 4, 5, 0, 0, time.UTC), ""},
		{url.Values{"expire": {"at"}, "expire_at": {""}}, time.Time{}, "hubuser.expire_bad"},
		{url.Values{"expire": {"at"}, "expire_at": {"2031-02-03 04:05"}}, time.Time{}, "hubuser.expire_bad"},
		{url.Values{"expire": {"at"}, "expire_at": {"1969-12-31T00:00"}}, time.Time{}, "hubuser.expire_bad"},
		{url.Values{"expire": {"never", "at"}}, time.Time{}, "hubuser.expire_bad"},
		{url.Values{"expire": {"sometime"}}, time.Time{}, "hubuser.expire_bad"},
		{url.Values{}, time.Time{}, "hubuser.expire_bad"},
	} {
		got, key := expiryOf(tc.form)
		if key != tc.wantErr || (key == "" && !got.Equal(tc.want)) {
			t.Errorf("expiryOf(%v) = %v, %q; want %v, %q", tc.form, got, key, tc.want, tc.wantErr)
		}
	}
	e, _, _ := propsEnv(t)
	d := &hubPage{Opts: hubOpts{"max_users": 2}}
	for users, want := range map[int]bool{0: false, 1: false, 2: true, 3: true} {
		if got := e.srv.hubUsersFull(nil, d, users); got != want {
			t.Errorf("max_users 2, %d users: full = %v", users, got)
		}
	}
	if (e.srv.hubUsersFull(nil, &hubPage{Opts: hubOpts{}}, 99)) || (e.srv.hubUsersFull(nil, &hubPage{Opts: hubOpts{"max_users": 0}}, 99)) {
		t.Error("full without a limit")
	}
}

// Review Focus 3: a password user whose hashes are zero keeps them when the
// form does not change the password.
func TestParseUserAuthKeepsPassword(t *testing.T) {
	e, _, _ := propsEnv(t)
	zero := rpcapi.SetUser{Name: "nopw", AuthType: rpcapi.UserAuthTypePassword}
	r := httptest.NewRequest("POST", "/hub/user/auth", nil)
	r.PostForm = url.Values{"auth": {"password"}}
	cur := zero
	if errs := e.srv.parseUserAuth(r, "nopw", &cur, false); len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if cur.Auth_Password != "" || len(cur.HashedKey) != 0 {
		t.Errorf("a user without a password got one: %+v", cur)
	}
	// Switching to a password from another type needs one.
	cur = rpcapi.SetUser{Name: "bob", AuthType: rpcapi.UserAuthTypeAnonymous}
	if errs := e.srv.parseUserAuth(r, "bob", &cur, false); errs["password"] == "" {
		t.Errorf("no password needed: %v", errs)
	}
	// A new password replaces the hashes read.
	cur = rpcapi.SetUser{Name: "alice", AuthType: rpcapi.UserAuthTypePassword, HashedKey: []byte{1}, NtLmSecureHash: []byte{2}}
	r.PostForm = url.Values{"auth": {"password"}, "password": {"n"}, "password2": {"n"}}
	if errs := e.srv.parseUserAuth(r, "alice", &cur, false); len(errs) != 0 || cur.Auth_Password != "n" || len(cur.HashedKey) != 0 || len(cur.NtLmSecureHash) != 0 {
		t.Errorf("errs %v, cur %+v", errs, cur)
	}
}

func TestHubNavUsersGroups(t *testing.T) {
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	server := st.Create(rpc.Credential{}, "en")
	hubG := hubGroup("HQ", "HQ")
	for _, tc := range []struct {
		path, item, want string
	}{
		{"/hub/users", "/hub/users", "page"},
		{"/hub/user", "/hub/users", "true"},
		{"/hub/user/auth", "/hub/users", "true"},
		{"/hub/user/policy", "/hub/users", "true"},
		{"/hub/users/new", "/hub/users", "true"},
		{"/hub/users/delete", "/hub/users", "true"},
		{"/hub/users/new", "/hub/groups", ""},
		{"/hub/groups", "/hub/groups", "page"},
		{"/hub/group", "/hub/groups", "true"},
		{"/hub/group/members", "/hub/groups", "true"},
		{"/hub/group/members", "/hub/users", ""},
		{"/hub/user/auth", "/hub/groups", ""},
		{"/hub/status", "/hub/users", ""},
		{"/hub/certs", "/hub/certs", "page"},
		{"/hub/certs/ca", "/hub/certs", "true"},
		{"/hub/certs/ca.pem", "/hub/certs", "true"},
		{"/hub/certs/crl", "/hub/certs", "true"},
	} {
		v := View{Session: server, Path: tc.path, Hub: "HQ"}
		if got := v.NavCurrent(hubG, tc.item); got != tc.want {
			t.Errorf("%s: NavCurrent(%s) = %q, want %q", tc.path, tc.item, got, tc.want)
		}
	}
	var items []string
	for _, it := range hubNavItems {
		items = append(items, it.Path+" "+it.Key+" "+it.Icon)
	}
	want := "/hub/status nav.hub_status info,/hub/properties nav.hub_properties sliders,/hub/users nav.hub_users user,/hub/groups nav.hub_groups users,/hub/sessions nav.hub_sessions activity,/hub/access nav.hub_access shield,/hub/certs nav.hub_certs cert,/hub/securenat nav.hub_securenat nat,/hub/logfiles nav.hub_logfiles file,/cascades nav.cascades link"
	if got := strings.Join(items, ","); got != want {
		t.Errorf("hubNavItems = %s", got)
	}
	for p, want := range map[string]string{"/hub/users/new": "/hub/users/new", "/hub/user/auth": "/hub/users", "/hub/users/delete": "/hub/users", "/hub/group/policy": "/hub/groups"} {
		if got := backPath(p); got != want {
			t.Errorf("backPath(%q) = %q, want %q", p, got, want)
		}
	}
	if got := (View{Session: server, Path: "/hub/user/auth", Hub: "HQ"}).HubPageKey(); got != "nav.hub_users" {
		t.Errorf("HubPageKey = %q", got)
	}
	if got := (View{Session: server, Path: "/hub/group", Hub: "HQ"}).HubPageKey(); got != "nav.hub_groups" {
		t.Errorf("HubPageKey = %q", got)
	}
}
