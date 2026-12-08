// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/pem"
	"html"
	"html/template"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The users test keeps the passwords out of its failure messages, and does not
// print the hashes either: it names fields, notices, methods and counts.

const (
	usersHub      = "Staff"        // the Virtual Hub of the test, spelled with a capital
	usersRefHub   = "REF"          // a Hub for the reference users made straight through the API
	usersHubPwd   = "HubUtenti9!"  // the password of the Virtual Hub Administrator of usersHub
	usersPassword = "Segreta-U1+/" // the password of the password users
)

// usersT is what the subtests of TestRealHubUsers use: the panel seen by the
// server administrator (admin) and by the Virtual Hub Administrator of the Hub
// (hubAdmin), the generated API with the server administrator's credential,
// and the panel's log. See hubsT for at.
type usersT struct {
	t               *testing.T
	admin, hubAdmin *daemon
	api             rpcapi.API
	cred            rpc.Credential
	log             *logBuffer
}

func (u usersT) at(t *testing.T) usersT {
	u.t, u.admin, u.hubAdmin = t, u.admin.with(t), u.hubAdmin.with(t)
	return u
}

func (u usersT) ctx() context.Context {
	u.t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	u.t.Cleanup(cancel)
	return c
}

func (u usersT) get(d *daemon, path string) string {
	u.t.Helper()
	rec := d.do("GET", path, nil)
	if rec.Code != http.StatusOK {
		u.t.Fatalf("GET %s: %s", path, brief(rec))
	}
	return rec.Body.String()
}

// hubPath, userPath and groupPath are the URLs the pages are reached at.
func hubPath(path, hub string) string { return path + "?" + url.Values{"hub": {hub}}.Encode() }

func userPath(path, user string) string {
	return path + "?" + url.Values{"hub": {usersHub}, "user": {user}}.Encode()
}

func groupPath(path, group string) string {
	return path + "?" + url.Values{"hub": {usersHub}, "group": {group}}.Encode()
}

// withNoticeKey adds the notice to a URL as the panel does.
func withNoticeKey(path, notice string) string { return path + "&notice=" + url.QueryEscape(notice) }

// multi posts a multipart form as a browser does: the fields, and the file
// input "cert" (empty when no file is chosen).
func (u usersT) multi(d *daemon, path string, fields url.Values, cert []byte) *httptest.ResponseRecorder {
	u.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for name, values := range fields {
		if name == "cert" {
			continue
		}
		for _, v := range values {
			if err := mw.WriteField(name, v); err != nil {
				u.t.Fatal(err)
			}
		}
	}
	part, err := mw.CreateFormFile("cert", "cert.pem")
	if err != nil {
		u.t.Fatal(err)
	}
	if _, err := part.Write(cert); err != nil {
		u.t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		u.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for k, v := range d.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	d.srv.ServeHTTP(rec, req)
	return rec
}

// wantLoc checks that rec is a redirect to want and that the page it leads to
// renders (as the server administrator, or by d).
func (u usersT) wantLoc(d *daemon, rec *httptest.ResponseRecorder, what, want string) string {
	u.t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		u.t.Fatalf("%s: %s; want 303 %s", what, brief(rec), want)
	}
	return u.get(d, want)
}

// form is the form of the page, as a browser would send it: the fields as the
// page shows them (the radio buttons of the expiry follow the date field,
// the select of the group sends "" when it has no selected option).
func (u usersT) form(d *daemon, page, action string) url.Values {
	u.t.Helper()
	f := formFromPage(u.t, u.get(d, page), action)
	if _, ok := f["expire_at"]; ok {
		f.Set("expire", "never")
		if f.Get("expire_at") != "" {
			f.Set("expire", "at")
		}
	}
	for _, sel := range []string{"usergroup"} {
		if _, ok := f[sel]; !ok && strings.Contains(page, `name="`+sel+`"`) {
			f.Set(sel, "")
		}
	}
	return f
}

// getUser reads a user of the Hub through the API.
func (u usersT) getUser(name string) rpcapi.SetUser {
	u.t.Helper()
	got, err := u.api.GetUser(u.ctx(), u.cred, rpcapi.SetUser{HubName: usersHub, Name: name})
	if err != nil {
		u.t.Fatalf("GetUser %s: %v", name, err)
	}
	return got
}

func (u usersT) getGroup(name string) rpcapi.SetGroup {
	u.t.Helper()
	got, err := u.api.GetGroup(u.ctx(), u.cred, rpcapi.SetGroup{HubName: usersHub, Name: name})
	if err != nil {
		u.t.Fatalf("GetGroup %s: %v", name, err)
	}
	return got
}

func (u usersT) enumUsers() map[string]rpcapi.EnumUserItem {
	u.t.Helper()
	got, err := u.api.EnumUser(u.ctx(), u.cred, rpcapi.EnumUser{HubName: usersHub})
	if err != nil {
		u.t.Fatalf("EnumUser: %v", err)
	}
	m := map[string]rpcapi.EnumUserItem{}
	for _, it := range got.UserList {
		m[it.Name] = it
	}
	return m
}

// diffStruct lists the fields in which a and b differ, by name: the values
// are hashes and passwords, which a failure does not print.
func diffStruct(a, b any) []string {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	var out []string
	for i := 0; i < va.NumField(); i++ {
		x, y := va.Field(i).Interface(), vb.Field(i).Interface()
		// A nil and an empty slice are the same thing on the wire.
		if xb, ok := x.([]byte); ok {
			if bytes.Equal(xb, y.([]byte)) {
				continue
			}
		} else if reflect.DeepEqual(x, y) {
			continue
		}
		out = append(out, va.Type().Field(i).Name)
	}
	return out
}

// wantUser checks that the user is as want says it, UpdatedTime aside (the
// server sets it at every write).
func (u usersT) wantUser(what, name string, want rpcapi.SetUser) rpcapi.SetUser {
	u.t.Helper()
	got := u.getUser(name)
	want.UpdatedTime, got.UpdatedTime = rpcapi.Time{}, rpcapi.Time{}
	if d := diffStruct(want, got); len(d) > 0 {
		u.t.Errorf("%s: GetUser %s differs from what it should be in %v", what, name, d)
	}
	return got
}

// savedUser submits the tab of the user and checks that the server took it and
// the panel says "saved" (not "not applied").
func (u usersT) savedUser(what, path, user string, rec *httptest.ResponseRecorder) {
	u.t.Helper()
	u.wantLoc(u.admin, rec, what, withNoticeKey(userPath(path, user), "hubuser.saved"))
}

// general posts the General tab of the user, with what edit changes.
func (u usersT) general(user string, edit func(url.Values)) *httptest.ResponseRecorder {
	u.t.Helper()
	f := u.form(u.admin, userPath("/hub/user", user), "/hub/user")
	edit(f)
	return u.admin.do("POST", "/hub/user", f)
}

// policyUser posts the Security Policy tab of the user.
func (u usersT) policyUser(user string, edit func(url.Values)) *httptest.ResponseRecorder {
	u.t.Helper()
	f := u.form(u.admin, userPath("/hub/user/policy", user), "/hub/user/policy")
	edit(f)
	return u.admin.do("POST", "/hub/user/policy", f)
}

// authUser posts the Authentication tab of the user, with the certificate
// file if there is one.
func (u usersT) authUser(user string, cert []byte, edit func(url.Values)) *httptest.ResponseRecorder {
	u.t.Helper()
	f := u.form(u.admin, userPath("/hub/user/auth", user), "/hub/user/auth")
	edit(f)
	return u.multi(u.admin, "/hub/user/auth", f, cert)
}

// newUser posts the New user form.
func (u usersT) newUser(d *daemon, name string, cert []byte, edit func(url.Values)) *httptest.ResponseRecorder {
	u.t.Helper()
	f := u.form(d, hubPath("/hub/users/new", usersHub), "/hub/users/new")
	f.Set("name", name)
	f.Set("expire", "never")
	f.Set("auth", "anonymous")
	edit(f)
	return u.multi(d, "/hub/users/new", f, cert)
}

func (u usersT) wantCreated(d *daemon, rec *httptest.ResponseRecorder, name string) {
	u.t.Helper()
	u.wantLoc(d, rec, "create "+name, withNoticeKey(userPath("/hub/user", name), "hubuser.created"))
}

// newGroup posts the New group form.
func (u usersT) newGroup(d *daemon, name string) *httptest.ResponseRecorder {
	u.t.Helper()
	f := u.form(d, hubPath("/hub/groups/new", usersHub), "/hub/groups/new")
	f.Set("name", name)
	return d.do("POST", "/hub/groups/new", f)
}

// member posts the Members tab of the group.
func (u usersT) member(group, member, action string, confirm bool) *httptest.ResponseRecorder {
	u.t.Helper()
	f := url.Values{
		"csrf": {u.admin.csrf(groupPath("/hub/group/members", group))}, "hub": {usersHub}, "group": {group},
		"member": {member}, "action": {action},
	}
	if confirm {
		// What the confirmation page carries: the group the user is in.
		f.Set("from", u.getUser(member).GroupName)
		f.Set("confirm", "yes")
	}
	return u.admin.do("POST", "/hub/group/members", f)
}

// flushes lists, since off, the Flushes the panel sent (see hubAdminT).
func (u usersT) flushes(off int) []string {
	u.t.Helper()
	var out []string
	for _, l := range u.log.since(u.t, off) {
		switch {
		case l["msg"] == "configuration saved":
			out = append(out, "saved after "+l["method"])
		case l["action"] == "config_flush":
			out = append(out, l["result"]+" after "+l["method"])
		}
	}
	return out
}

// audited reports whether the log has, since off, the audit event.
func (u usersT) audited(off int, action, role, detail string) bool {
	u.t.Helper()
	for _, l := range u.log.since(u.t, off) {
		if l["msg"] == "audit" && l["action"] == action && l["role"] == role && l["hub"] == usersHub && l["result"] == "ok" &&
			(detail == "" || l["detail"] == detail) {
			return true
		}
	}
	return false
}

// auditedObject reports whether the log has, since off, the audit event action
// with Object name exactly as spelled.
func (u usersT) auditedObject(off int, action, name string) bool {
	u.t.Helper()
	for _, l := range u.log.since(u.t, off) {
		if l["msg"] == "audit" && l["action"] == action && l["object"] == name && l["result"] == "ok" {
			return true
		}
	}
	return false
}

// setAdminOpts sets Admin Options of the Hub, as the server administrator and
// through the API: the whole list goes back with the changes.
func (u usersT) setAdminOpts(changes map[string]uint32) {
	u.t.Helper()
	got, err := u.api.GetHubAdminOptions(u.ctx(), u.cred, rpcapi.RpcAdminOption{HubName: usersHub})
	if err != nil {
		u.t.Fatalf("GetHubAdminOptions: %v", err)
	}
	list := got.AdminOptionList
	seen := map[string]bool{}
	for i := range list {
		if v, ok := changes[list[i].Name]; ok {
			list[i].Value = v
			seen[list[i].Name] = true
		}
		list[i].Descrption = ""
	}
	for name, v := range changes {
		if !seen[name] {
			list = append(list, rpcapi.AdminOption{Name: name, Value: v})
		}
	}
	if _, err := u.api.SetHubAdminOptions(u.ctx(), u.cred, rpcapi.RpcAdminOption{HubName: usersHub, AdminOptionList: list}); err != nil {
		u.t.Fatalf("SetHubAdminOptions: %v", err)
	}
}

// TestRealHubUsers drives the users and groups of a Virtual Hub against the
// real server: the six types of authentication, that a save of one tab keeps
// the rest of the user (hashes, certificate, policy, expiry, group), the empty
// password, the groups and their members, the dates, and the Virtual Hub
// Administrator's limits. Every save is checked to end with the "saved"
// notice, not "not applied": what the panel reads back is what the server has.
//
//	CONTAINER_ENGINE=podman go test -tags integration -race -count=1 ./test/integration/ -run TestRealHubUsers
func TestRealHubUsers(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	log := &logBuffer{}
	d := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	root := usersT{t: t, admin: d, hubAdmin: d.fresh(), api: d.prober.API, cred: rpc.Credential{Password: adminPassword}, log: log}
	for _, hub := range []string{usersHub, usersRefHub} {
		if _, err := root.api.CreateHub(root.ctx(), root.cred, rpcapi.CreateHub{HubName: hub, AdminPasswordPlainText: usersHubPwd, Online: true}); err != nil {
			t.Fatalf("CreateHub %s: %v", hub, err)
		}
	}

	// Two groups: users are put in them below.
	t.Run("groups_create", func(t *testing.T) {
		u := root.at(t)
		for _, g := range []string{"staff", "ops"} {
			rec := u.newGroup(u.admin, g)
			u.wantLoc(u.admin, rec, "create group "+g, withNoticeKey(groupPath("/hub/group", g), "hubgroup.created"))
			if got := u.getGroup(g); got.Name != g || got.UsePolicy {
				t.Errorf("GetGroup %s: name %q, UsePolicy %v", g, got.Name, got.UsePolicy)
			}
		}
		// The same name in another case is the same group.
		rec := u.newGroup(u.admin, "STAFF")
		if rec.Code != http.StatusConflict {
			t.Errorf("create STAFF: %s; want 409", brief(rec))
		}
		f := u.form(u.admin, hubPath("/hub/groups/new", usersHub), "/hub/groups/new")
		f.Set("name", "g*")
		if rec := u.admin.do("POST", "/hub/groups/new", f); rec.Code != http.StatusBadRequest {
			t.Errorf("create g*: %s; want 400", brief(rec))
		}
	})

	// The six types of authentication, created from the panel.
	var certDER []byte
	t.Run("create", func(t *testing.T) {
		u := root.at(t)
		// Anonymous.
		rec := u.newUser(u.admin, "anon1", nil, func(f url.Values) { f.Set("realname", "Anonimo è così"); f.Set("note", "n & <b>") })
		u.wantCreated(u.admin, rec, "anon1")
		got := u.getUser("anon1")
		if got.AuthType != rpcapi.UserAuthTypeAnonymous || got.Realname != "Anonimo è così" || got.Note != "n & <b>" || !softether.IsNever(got.ExpireTime.Time) {
			t.Errorf("anon1: type %v, realname %q, note %q, expire %v", got.AuthType, got.Realname, got.Note, got.ExpireTime.Time)
		}

		// Password, in a group, with an expiry.
		rec = u.newUser(u.admin, "pw1", nil, func(f url.Values) {
			f.Set("auth", "password")
			f.Set("password", usersPassword)
			f.Set("password2", usersPassword)
			f.Set("usergroup", "staff")
			f.Set("expire", "at")
			f.Set("expire_at", "2030-01-02T03:04")
			f.Set("realname", "Password uno")
		})
		noSecret(t, "the create response", rec.Body.String(), usersPassword)
		u.wantCreated(u.admin, rec, "pw1")
		got = u.getUser("pw1")
		wantExpire := time.Date(2030, 1, 2, 3, 4, 0, 0, time.UTC)
		if got.AuthType != rpcapi.UserAuthTypePassword || got.GroupName != "staff" || got.ExpireTime.Time.Unix() != wantExpire.Unix() {
			t.Errorf("pw1: type %v, group %q, expire %v", got.AuthType, got.GroupName, got.ExpireTime.Time)
		}
		if !bytes.Equal(got.HashedKey, softether.HashCascadePassword("pw1", usersPassword)) || len(got.NtLmSecureHash) != 16 {
			t.Errorf("pw1: HashedKey is not the hash of the password (%d bytes), NtLmSecureHash %d bytes", len(got.HashedKey), len(got.NtLmSecureHash))
		}
		noSecret(t, "the user page", u.get(u.admin, userPath("/hub/user/auth", "pw1")), usersPassword)

		// User certificate: an RSA 2048 certificate made here.
		certPEM, _, err := certutil.SelfSigned("user-cert.example", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(certPEM)
		certDER = block.Bytes
		rec = u.newUser(u.admin, "cert1", certPEM, func(f url.Values) { f.Set("auth", "usercert") })
		u.wantCreated(u.admin, rec, "cert1")
		got = u.getUser("cert1")
		if got.AuthType != rpcapi.UserAuthTypeUserCert || !bytes.Equal(got.UserX, certDER) {
			t.Errorf("cert1: type %v, certificate kept %v", got.AuthType, bytes.Equal(got.UserX, certDER))
		}
		dl := u.admin.do("GET", userPath("/hub/user/cert", "cert1"), nil)
		block, rest := pem.Decode(dl.Body.Bytes())
		if dl.Code != http.StatusOK || block == nil || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, certDER) {
			t.Errorf("download of the certificate: %s", brief(dl))
		}
		// A certificate is required.
		rec = u.newUser(u.admin, "cert0", nil, func(f url.Values) { f.Set("auth", "usercert") })
		if rec.Code != http.StatusBadRequest {
			t.Errorf("create with no certificate: %s; want 400", brief(rec))
		}

		// Certificate signed by a CA, with a common name and a serial number.
		rec = u.newUser(u.admin, "ca1", nil, func(f url.Values) {
			f.Set("auth", "rootcert")
			f.Set("cn", "vpn.example.com")
			f.Set("serial", "01:AB:cd")
			f.Set("usergroup", "ops")
		})
		u.wantCreated(u.admin, rec, "ca1")
		got = u.getUser("ca1")
		if got.AuthType != rpcapi.UserAuthTypeRootCert || got.CommonName != "vpn.example.com" || !bytes.Equal(got.Serial, []byte{0x01, 0xAB, 0xCD}) {
			t.Errorf("ca1: type %v, CN %q, serial %x", got.AuthType, got.CommonName, got.Serial)
		}

		// RADIUS and NT Domain: the open source build may not support them; then the
		// server says so (error 147, "not supported"), and nothing else is a pass.
		for _, c := range []struct{ name, auth, field, value string }{
			{"rad1", "radius", "radius_user", "alice@corp"},
			{"nt1", "nt", "nt_user", `CORP\alice`},
			{"*", "radius", "radius_user", ""},
		} {
			rec = u.newUser(u.admin, c.name, nil, func(f url.Values) { f.Set("auth", c.auth); f.Set(c.field, c.value) })
			if rec.Code != http.StatusSeeOther {
				if strings.Contains(strings.ToLower(rec.Body.String()), "not supported") {
					t.Logf("create %s (%s): %s; the server does not support it in the open source version", c.name, c.auth, brief(rec))
				} else {
					t.Errorf("create %s (%s): %s; want a redirect, or the server saying it is not supported", c.name, c.auth, brief(rec))
				}
				continue
			}
			u.wantCreated(u.admin, rec, c.name)
			got = u.getUser(c.name)
			if got.AuthType != userAuth(c.auth) || got.RadiusUsername+got.NtUsername != c.value {
				t.Errorf("%s: type %v, RADIUS user %q, NT user %q", c.name, got.AuthType, got.RadiusUsername, got.NtUsername)
			}
		}
		// The name * is for RADIUS and NT Domain only; the form says so before any call.
		rec = u.newUser(u.admin, "*", nil, func(f url.Values) { f.Set("auth", "password"); f.Set("password", "x1"); f.Set("password2", "x1") })
		if rec.Code != http.StatusBadRequest {
			t.Errorf("create * with a password: %s; want 400", brief(rec))
		}
		// Names are unique without regard to case.
		rec = u.newUser(u.admin, "PW1", nil, func(f url.Values) {})
		if rec.Code != http.StatusConflict {
			t.Errorf("create PW1: %s; want 409", brief(rec))
		}
		if _, ok := u.enumUsers()["PW1"]; ok {
			t.Error("a second user spelled PW1 exists")
		}
	})

	// Review Focus 1: saving a tab sends back what it does not change.
	t.Run("general", func(t *testing.T) {
		u := root.at(t)
		before := u.getUser("pw1")
		rec := u.general("pw1", func(f url.Values) { f.Set("note", "nota nuova"); f.Set("realname", "Password uno è") })
		u.savedUser("general of pw1", "/hub/user", "pw1", rec)
		want := before
		want.Note, want.Realname = "nota nuova", "Password uno è"
		u.wantUser("general of pw1", "pw1", want)

		// The expiry: another date, then none.
		rec = u.general("pw1", func(f url.Values) { f.Set("expire", "at"); f.Set("expire_at", "2031-05-06T07:08") })
		u.savedUser("expiry of pw1", "/hub/user", "pw1", rec)
		want.ExpireTime = rpcapi.Time{Time: time.Date(2031, 5, 6, 7, 8, 0, 0, time.UTC)}
		u.wantUser("expiry of pw1", "pw1", want)
		rec = u.general("pw1", func(f url.Values) { f.Set("expire", "never"); f.Set("expire_at", "") })
		u.savedUser("no expiry of pw1", "/hub/user", "pw1", rec)
		want.ExpireTime = rpcapi.Time{Time: softether.NoExpiry}
		got := u.wantUser("no expiry of pw1", "pw1", want)
		if !softether.IsNever(got.ExpireTime.Time) {
			t.Errorf("expiry after \"never\": %v", got.ExpireTime.Time)
		}

		// A move from a group to another asks first, and changes nothing before the answer.
		move := func(confirm bool) *httptest.ResponseRecorder {
			return u.general("pw1", func(f url.Values) {
				f.Set("usergroup", "ops")
				if confirm {
					f.Set("from", u.getUser("pw1").GroupName) // what the confirmation page carries
					f.Set("confirm", "yes")
				}
			})
		}
		if rec := move(false); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			t.Fatalf("move without confirmation: %s; want the confirmation page", brief(rec))
		}
		if g := u.getUser("pw1").GroupName; g != "staff" {
			t.Fatalf("pw1 is in %q before the confirmation", g)
		}
		u.savedUser("move of pw1", "/hub/user", "pw1", move(true))
		want.GroupName = "ops"
		u.wantUser("move of pw1", "pw1", want)
		u.savedUser("move of pw1 back", "/hub/user", "pw1", u.general("pw1", func(f url.Values) { f.Set("usergroup", "staff"); f.Set("from", "ops"); f.Set("confirm", "yes") }))
		want.GroupName = "staff"
		u.wantUser("move of pw1 back", "pw1", want)

		// The group in another case is the group; the server's spelling stays.
		u.savedUser("group in other case", "/hub/user", "pw1", u.general("pw1", func(f url.Values) { f.Set("usergroup", "STAFF"); f.Set("from", "staff"); f.Set("confirm", "yes") }))
		if g := u.getUser("pw1").GroupName; !strings.EqualFold(g, "staff") {
			t.Errorf("group of pw1 after STAFF: %q", g)
		}

		// The other types keep their data through a save of General.
		for _, name := range []string{"cert1", "ca1", "anon1"} {
			before := u.getUser(name)
			u.savedUser("general of "+name, "/hub/user", name, u.general(name, func(f url.Values) { f.Set("note", "ok "+name) }))
			want := before
			want.Note = "ok " + name
			u.wantUser("general of "+name, name, want)
		}
		if got := u.getUser("ca1"); got.CommonName != "vpn.example.com" || !bytes.Equal(got.Serial, []byte{1, 0xAB, 0xCD}) || got.GroupName != "ops" {
			t.Error("ca1 lost its CN, serial or group")
		}

		// Statistics: the page renders.
		u.get(u.admin, userPath("/hub/user/stats", "pw1"))
	})

	t.Run("policy", func(t *testing.T) {
		u := root.at(t)
		before := u.getUser("pw1")
		if before.UsePolicy {
			t.Fatal("pw1 starts with a policy")
		}
		on := func(edit func(url.Values)) *httptest.ResponseRecorder {
			return u.policyUser("pw1", func(f url.Values) { f.Set("use_policy", "1"); edit(f) })
		}
		// Switched on with the defaults the page offers, then MaxConnection 1,
		// 32 and VLanId 4095: every save is the "saved" notice.
		u.savedUser("policy on", "/hub/user/policy", "pw1", on(func(url.Values) {}))
		got := u.getUser("pw1")
		if !got.UsePolicy || got.PolicyMaxConnection != 32 || !got.PolicyAccess {
			t.Errorf("policy on: UsePolicy %v, MaxConnection %d, Access %v", got.UsePolicy, got.PolicyMaxConnection, got.PolicyAccess)
		}
		u.savedUser("MaxConnection 1", "/hub/user/policy", "pw1", on(func(f url.Values) { f.Set("policy_MaxConnection", "1") }))
		if got := u.getUser("pw1"); got.PolicyMaxConnection != 1 || !got.UsePolicy {
			t.Errorf("MaxConnection 1: read %d, UsePolicy %v", got.PolicyMaxConnection, got.UsePolicy)
		}
		u.savedUser("MaxConnection 32", "/hub/user/policy", "pw1", on(func(f url.Values) { f.Set("policy_MaxConnection", "32") }))
		u.savedUser("VLanId 4095", "/hub/user/policy", "pw1", on(func(f url.Values) {
			f.Set("policy_VLanId", "4095")
			f.Set("policy_NoBridge", "1")
			f.Set("policy_MaxMac", "10")
		}))
		got = u.getUser("pw1")
		if got.PolicyVLanId != 4095 || got.PolicyMaxConnection != 32 || !got.PolicyNoBridge || got.PolicyMaxMac != 10 {
			t.Errorf("VLanId 4095: VLanId %d, MaxConnection %d, NoBridge %v, MaxMac %d", got.PolicyVLanId, got.PolicyMaxConnection, got.PolicyNoBridge, got.PolicyMaxMac)
		}
		// Everything but the policy is as it was; the page of the policy shows it again.
		for _, f := range diffStruct(before, got) {
			if !strings.HasPrefix(f, "Policy") && f != "UsePolicy" && f != "UpdatedTime" {
				t.Errorf("a policy save changed %s", f)
			}
		}
		page := u.get(u.admin, userPath("/hub/user/policy", "pw1"))
		if !strings.Contains(page, `name="policy_VLanId"`) || !strings.Contains(page, `value="4095"`) {
			t.Error("the policy tab does not show VLanId 4095")
		}
		// The same values saved again are still "saved".
		u.savedUser("policy saved again", "/hub/user/policy", "pw1", on(func(url.Values) {}))
		// Switched off: no policy of its own.
		u.savedUser("policy off", "/hub/user/policy", "pw1", u.policyUser("pw1", func(f url.Values) { f.Del("use_policy") }))
		got = u.getUser("pw1")
		if got.UsePolicy {
			t.Error("pw1 has a policy after the switch off")
		}
		u.get(u.admin, userPath("/hub/user/policy", "pw1"))
		// The other types keep the rest of the user too.
		for _, name := range []string{"cert1", "ca1", "anon1"} {
			before := u.getUser(name)
			u.savedUser("policy of "+name, "/hub/user/policy", name, u.policyUser(name, func(f url.Values) { f.Set("use_policy", "1"); f.Set("policy_MaxConnection", "5") }))
			got := u.getUser(name)
			for _, f := range diffStruct(before, got) {
				if !strings.HasPrefix(f, "Policy") && f != "UsePolicy" && f != "UpdatedTime" {
					t.Errorf("the policy save of %s changed %s", name, f)
				}
			}
			if !got.UsePolicy || got.PolicyMaxConnection != 5 {
				t.Errorf("%s: UsePolicy %v, MaxConnection %d", name, got.UsePolicy, got.PolicyMaxConnection)
			}
		}
	})

	t.Run("auth", func(t *testing.T) {
		u := root.at(t)
		before := u.getUser("pw1")
		// No password typed: the hashes stay.
		rec := u.authUser("pw1", nil, func(f url.Values) {})
		u.savedUser("auth of pw1, no change", "/hub/user/auth", "pw1", rec)
		u.wantUser("auth of pw1, no change", "pw1", before)

		// A new password: the hashes change to the ones of the new password.
		const second = "Seconda-U2+/"
		rec = u.authUser("pw1", nil, func(f url.Values) { f.Set("password", second); f.Set("password2", second) })
		noSecret(t, "the auth response", rec.Body.String(), second)
		u.savedUser("auth of pw1, new password", "/hub/user/auth", "pw1", rec)
		got := u.getUser("pw1")
		if !bytes.Equal(got.HashedKey, softether.HashCascadePassword("pw1", second)) || bytes.Equal(got.NtLmSecureHash, before.NtLmSecureHash) {
			t.Error("the hashes of pw1 are not those of the new password")
		}
		if got.GroupName != before.GroupName || got.UsePolicy != before.UsePolicy || got.Realname != before.Realname {
			t.Error("the password change touched the group, the policy or the full name")
		}

		// The certificate of cert1 is kept without a file, and replaced by a new one.
		rec = u.authUser("cert1", nil, func(f url.Values) {})
		u.savedUser("auth of cert1, no file", "/hub/user/auth", "cert1", rec)
		if !bytes.Equal(u.getUser("cert1").UserX, certDER) {
			t.Error("cert1 lost its certificate")
		}
		certPEM, _, err := certutil.SelfSigned("second-cert.example", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(certPEM)
		u.savedUser("auth of cert1, new file", "/hub/user/auth", "cert1", u.authUser("cert1", certPEM, func(f url.Values) {}))
		if !bytes.Equal(u.getUser("cert1").UserX, block.Bytes) {
			t.Error("cert1 does not have the new certificate")
		}

		// CN and serial of ca1 change; the other data stay.
		before = u.getUser("ca1")
		u.savedUser("auth of ca1", "/hub/user/auth", "ca1", u.authUser("ca1", nil, func(f url.Values) { f.Set("cn", "other.example.com"); f.Set("serial", "0A") }))
		want := before
		want.CommonName, want.Serial = "other.example.com", []byte{0x0A}
		u.wantUser("auth of ca1", "ca1", want)

		// From a type to another: one auth data block per user, so a password
		// user has no CN and no serial.
		u.savedUser("anon1 to password", "/hub/user/auth", "anon1", u.authUser("anon1", nil, func(f url.Values) {
			f.Set("auth", "password")
			f.Set("password", usersPassword)
			f.Set("password2", usersPassword)
		}))
		got = u.getUser("anon1")
		if got.AuthType != rpcapi.UserAuthTypePassword || !bytes.Equal(got.HashedKey, softether.HashCascadePassword("anon1", usersPassword)) || got.CommonName != "" || len(got.Serial) != 0 {
			t.Errorf("anon1 as a password user: type %v, CN %q, serial %d bytes", got.AuthType, got.CommonName, len(got.Serial))
		}
		u.savedUser("anon1 to anonymous", "/hub/user/auth", "anon1", u.authUser("anon1", nil, func(f url.Values) { f.Set("auth", "anonymous") }))
		if got := u.getUser("anon1"); got.AuthType != rpcapi.UserAuthTypeAnonymous {
			t.Errorf("anon1 type %v, want anonymous", got.AuthType)
		}
	})

	t.Run("empty_password", func(t *testing.T) {
		u := root.at(t)
		const name = "emp1"
		rec := u.newUser(u.admin, name, nil, func(f url.Values) { f.Set("auth", "password"); f.Set("empty_password", "1") })
		u.wantCreated(u.admin, rec, name)
		got := u.getUser(name)

		// The reference: the same user made straight through the API with an
		// empty Auth_Password_str, in another Hub (the name is the same, and the
		// hashes depend on it).
		client := rpc.NewClient(root.admin.apiURL, root.admin.pins, false)
		ref := map[string]any{"HubName_str": usersRefHub, "Name_str": name, "AuthType_u32": 1, "Auth_Password_str": ""}
		if err := client.Call(u.ctx(), u.cred, "CreateUser", ref, nil); err != nil {
			t.Fatalf("CreateUser of the reference: %v", err)
		}
		want, err := u.api.GetUser(u.ctx(), u.cred, rpcapi.SetUser{HubName: usersRefHub, Name: name})
		if err != nil {
			t.Fatalf("GetUser of the reference: %v", err)
		}
		if !bytes.Equal(got.HashedKey, want.HashedKey) || !bytes.Equal(got.NtLmSecureHash, want.NtLmSecureHash) || len(want.HashedKey) != 20 {
			t.Error("the hashes of the empty password from the panel are not the server's own for an empty Auth_Password_str")
		}
		hashed, ntlm := softether.EmptyPasswordHashes(name)
		if !bytes.Equal(hashed, want.HashedKey) || !bytes.Equal(ntlm, want.NtLmSecureHash) {
			t.Error("EmptyPasswordHashes is not what the server computes for an empty password")
		}
		// The page knows it is an empty password; a save of the tab keeps it.
		if page := u.get(u.admin, userPath("/hub/user/auth", name)); !regexpChecked(page, "empty_password") {
			t.Error("the Authentication tab does not show the empty password box ticked")
		}
		u.savedUser("auth of emp1", "/hub/user/auth", name, u.authUser(name, nil, func(f url.Values) {}))
		u.wantUser("auth of emp1", name, got)
	})

	// Review Focus 3: a password user with no hash, made without a password.
	t.Run("password_user_without_hash", func(t *testing.T) {
		u := root.at(t)
		const name = "nopw"
		if _, err := u.api.CreateUser(u.ctx(), u.cred, rpcapi.SetUser{
			HubName: usersHub, Name: name, AuthType: rpcapi.UserAuthTypePassword,
			ExpireTime: rpcapi.Time{Time: softether.NoExpiry}, CreatedTime: rpcapi.Time{Time: softether.NoExpiry}, UpdatedTime: rpcapi.Time{Time: softether.NoExpiry},
		}); err != nil {
			t.Fatalf("CreateUser %s: %v", name, err)
		}
		before := u.getUser(name)
		zero := func(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }
		if !zero(before.HashedKey) || !zero(before.NtLmSecureHash) {
			t.Fatalf("a user made with no password has hashes (%d, %d bytes): the case does not exist on this server", len(before.HashedKey), len(before.NtLmSecureHash))
		}
		u.savedUser("general of nopw", "/hub/user", name, u.general(name, func(f url.Values) { f.Set("note", "senza password") }))
		u.savedUser("policy of nopw", "/hub/user/policy", name, u.policyUser(name, func(f url.Values) { f.Set("use_policy", "1"); f.Set("policy_MaxConnection", "1") }))
		u.savedUser("auth of nopw", "/hub/user/auth", name, u.authUser(name, nil, func(f url.Values) {}))
		got := u.getUser(name)
		if got.AuthType != rpcapi.UserAuthTypePassword || !zero(got.HashedKey) || !zero(got.NtLmSecureHash) {
			t.Errorf("nopw after the saves: type %v, hashes %d and %d bytes, not zero", got.AuthType, len(got.HashedKey), len(got.NtLmSecureHash))
		}
		// The page does not call it an empty password.
		if regexpChecked(u.get(u.admin, userPath("/hub/user/auth", name)), "empty_password") {
			t.Error("the Authentication tab shows nopw as an empty password")
		}
	})

	// Review Focus 2: names with characters a URL or a page would mangle, and
	// in another case.
	t.Run("names", func(t *testing.T) {
		u := root.at(t)
		const name = "A&b #1% @x"
		u.wantCreated(u.admin, u.newUser(u.admin, name, nil, func(f url.Values) { f.Set("auth", "anonymous") }), name)
		// The page opens in other case. The server's GetUser answers with the
		// spelling it was asked for (StGetUser copies it back), EnumUser has the
		// stored one: the page, its links, the redirect and the audit use the
		// stored spelling, and the write does not change it.
		other := strings.ToUpper(name)
		if got := u.getUser(other).Name; got != other {
			t.Errorf("GetUser answers with %q, not the spelling asked for: the premise of the fix is gone", got)
		}
		page := u.get(u.admin, userPath("/hub/user", other))
		if !strings.Contains(page, "<bdi>"+template.HTMLEscapeString(name)+"</bdi>") || strings.Contains(page, "<bdi>"+template.HTMLEscapeString(other)+"</bdi>") {
			t.Error("the page of the user does not show the name as the server stores it")
		}
		links := hrefs(page)
		for _, path := range []string{"/hub/user", "/hub/user/auth", "/hub/user/policy", "/hub/user/stats"} {
			if want := userPath(path, name); !slices.Contains(links, want) {
				t.Errorf("no link %s on the page opened as %s", want, other)
			}
		}
		off := u.log.mark()
		// The form comes from the page opened as other, which carries the stored
		// name: the POST is made to say the capitals, as a stale link would.
		u.savedUser("general of the odd name", "/hub/user", name, u.general(other, func(f url.Values) { f.Set("user", other); f.Set("note", "strano") }))
		if !u.auditedObject(off, "hub_user_saved", name) {
			t.Errorf("no audit event hub_user_saved with the stored name as Object")
		}
		stored := u.enumUsers()
		if _, ok := stored[name]; !ok {
			t.Errorf("EnumUser has no user spelled %q after the write in capitals", name)
		}
		if _, ok := stored[other]; ok {
			t.Error("the write in capitals renamed the user or made a second one")
		}
		if got := u.getUser(name); got.Note != "strano" {
			t.Errorf("odd name user: note %q", got.Note)
		}
		list := u.get(u.admin, hubPath("/hub/users", usersHub))
		if !strings.Contains(list, "<bdi>"+template.HTMLEscapeString(name)+"</bdi>") {
			t.Error("the list does not show the odd name")
		}
	})

	// Two users whose names differ only by the spaces around them: the server
	// validates a trimmed copy of the name and stores it as sent (IsUserName),
	// so they are two users, and every page and write must select the one it
	// names. Then texts the server cannot carry (above U+FFFF) and a serial
	// with leading zeros, which the server stores without them.
	t.Run("spaced_names_and_texts", func(t *testing.T) {
		u := root.at(t)
		const spaced, plain = " spaced ", "spaced"
		for name, note := range map[string]string{spaced: "original spaced", plain: "plain"} {
			if _, err := u.api.CreateUser(u.ctx(), u.cred, rpcapi.SetUser{HubName: usersHub, Name: name, Note: note, AuthType: rpcapi.UserAuthTypeAnonymous}); err != nil {
				t.Fatalf("CreateUser %q: %v", name, err)
			}
		}
		t.Cleanup(func() {
			for _, name := range []string{spaced, plain} {
				_, _ = u.api.DeleteUser(context.Background(), u.cred, rpcapi.DeleteUser{HubName: usersHub, Name: name})
			}
		})
		if stored := u.enumUsers(); len(stored) == 0 {
			t.Fatal("EnumUser is empty")
		} else if _, ok := stored[spaced]; !ok {
			t.Fatalf("EnumUser has no %q: the premise of the test is gone", spaced)
		}
		notes := func(wantSpaced, wantPlain string) {
			t.Helper()
			if a, b := u.getUser(spaced).Note, u.getUser(plain).Note; a != wantSpaced || b != wantPlain {
				t.Errorf("notes: %q has %q, %q has %q; want %q and %q", spaced, a, plain, b, wantSpaced, wantPlain)
			}
		}
		if page := u.get(u.admin, userPath("/hub/user", spaced)); !strings.Contains(page, "original spaced") {
			t.Error("the page of the spaced user shows another user")
		}
		u.savedUser("general of the spaced user", "/hub/user", spaced, u.general(spaced, func(f url.Values) { f.Set("note", "changed") }))
		notes("changed", "plain")
		// Signed certificate with the serial 00:01: the server keeps 01, and
		// the panel still says "saved".
		u.savedUser("auth of the spaced user", "/hub/user/auth", spaced, u.authUser(spaced, nil, func(f url.Values) {
			f.Set("auth", "rootcert")
			f.Set("cn", "vpn.example.com")
			f.Set("serial", "00:01")
		}))
		if a, b := u.getUser(spaced), u.getUser(plain); a.AuthType != rpcapi.UserAuthTypeRootCert || !bytes.Equal(a.Serial, []byte{1}) || b.AuthType != rpcapi.UserAuthTypeAnonymous {
			t.Errorf("auth: %q type %v serial %x, %q type %v", spaced, a.AuthType, a.Serial, plain, b.AuthType)
		}
		u.savedUser("policy of the spaced user", "/hub/user/policy", spaced, u.policyUser(spaced, func(f url.Values) {
			f.Set("use_policy", "1")
			f.Set("policy_MaxConnection", "8")
		}))
		if a, b := u.getUser(spaced), u.getUser(plain); !a.UsePolicy || a.PolicyMaxConnection != 8 || b.UsePolicy {
			t.Errorf("policy: %q %v/%d, %q %v", spaced, a.UsePolicy, a.PolicyMaxConnection, plain, b.UsePolicy)
		}
		u.wantLoc(u.admin, u.member("ops", spaced, "add", false), "add the spaced user to ops",
			withNoticeKey(groupPath("/hub/group/members", "ops"), "hubgroup.member_added"))
		if a, b := u.getUser(spaced).GroupName, u.getUser(plain).GroupName; !strings.EqualFold(a, "ops") || b != "" {
			t.Errorf("groups: %q in %q, %q in %q", spaced, a, plain, b)
		}

		// A RADIUS user name with an emoji is refused before any write: the
		// server would store "bob" and garbage.
		before := u.getUser(plain)
		rec := u.authUser(plain, nil, func(f url.Values) { f.Set("auth", "radius"); f.Set("radius_user", "bob\U0001F600@example.org") })
		if rec.Code != http.StatusBadRequest {
			t.Errorf("RADIUS user with an emoji: %s; want 400", brief(rec))
		}
		if after := u.getUser(plain); after.AuthType != before.AuthType || after.RadiusUsername != "" {
			t.Errorf("the refused form changed the user: type %v, RADIUS user %q", after.AuthType, after.RadiusUsername)
		}

		// Delete selects the spaced user, not the other.
		page := hubPath("/hub/users", usersHub)
		f := url.Values{"csrf": {u.admin.csrf(page)}, "hub": {usersHub}, "user": {spaced}, "confirm": {"yes"}}
		u.wantLoc(u.admin, u.admin.do("POST", "/hub/users/delete", f), "delete the spaced user", withNoticeKey(page, "hubusers.deleted"))
		stored := u.enumUsers()
		if _, ok := stored[spaced]; ok {
			t.Errorf("%q is still there", spaced)
		}
		if _, ok := stored[plain]; !ok {
			t.Errorf("%q was deleted instead", plain)
		}
	})

	t.Run("groups", func(t *testing.T) {
		u := root.at(t)
		// General of a group, and its Security Policy: on, values, off.
		f := u.form(u.admin, groupPath("/hub/group", "staff"), "/hub/group")
		f.Set("realname", "Personale è")
		f.Set("note", "nota gruppo")
		u.wantLoc(u.admin, u.admin.do("POST", "/hub/group", f), "general of staff", withNoticeKey(groupPath("/hub/group", "staff"), "hubgroup.saved"))
		want := u.getGroup("staff")
		if want.Realname != "Personale è" || want.Note != "nota gruppo" || want.UsePolicy {
			t.Errorf("staff: realname %q, note %q, UsePolicy %v", want.Realname, want.Note, want.UsePolicy)
		}
		groupPolicy := func(edit func(url.Values)) *httptest.ResponseRecorder {
			f := u.form(u.admin, groupPath("/hub/group/policy", "staff"), "/hub/group/policy")
			edit(f)
			return u.admin.do("POST", "/hub/group/policy", f)
		}
		saved := groupPath("/hub/group/policy", "staff")
		u.wantLoc(u.admin, groupPolicy(func(f url.Values) { f.Set("use_policy", "1") }), "group policy on", withNoticeKey(saved, "hubgroup.saved"))
		if g := u.getGroup("staff"); !g.UsePolicy || g.PolicyMaxConnection != 32 || g.Realname != "Personale è" {
			t.Errorf("group policy on: UsePolicy %v, MaxConnection %d, realname %q", g.UsePolicy, g.PolicyMaxConnection, g.Realname)
		}
		for _, v := range []string{"1", "32"} {
			u.wantLoc(u.admin, groupPolicy(func(f url.Values) { f.Set("use_policy", "1"); f.Set("policy_MaxConnection", v) }), "group MaxConnection "+v, withNoticeKey(saved, "hubgroup.saved"))
		}
		u.wantLoc(u.admin, groupPolicy(func(f url.Values) {
			f.Set("use_policy", "1")
			f.Set("policy_VLanId", "4095")
			f.Set("policy_MaxIP", "3")
		}), "group VLanId", withNoticeKey(saved, "hubgroup.saved"))
		if g := u.getGroup("staff"); g.PolicyVLanId != 4095 || g.PolicyMaxIP != 3 || g.PolicyMaxConnection != 32 {
			t.Errorf("group values: VLanId %d, MaxIP %d, MaxConnection %d", g.PolicyVLanId, g.PolicyMaxIP, g.PolicyMaxConnection)
		}
		// The user of the group sees its policy applies.
		if page := u.get(u.admin, userPath("/hub/user/policy", "pw1")); !strings.Contains(page, `/hub/group/policy?`) {
			t.Error("the policy tab of a user in the group does not point to the policy of the group")
		}
		u.wantLoc(u.admin, groupPolicy(func(f url.Values) { f.Del("use_policy") }), "group policy off", withNoticeKey(saved, "hubgroup.saved"))
		if g := u.getGroup("staff"); g.UsePolicy {
			t.Error("staff has a policy after the switch off")
		}

		// Members: add, a move that asks, remove.
		members := groupPath("/hub/group/members", "ops")
		off := u.log.mark()
		u.wantLoc(u.admin, u.member("ops", "ANON1", "add", false), "add ANON1", withNoticeKey(members, "hubgroup.member_added"))
		if g := u.getUser("anon1").GroupName; g != "ops" {
			t.Errorf("anon1 is in %q after the add", g)
		}
		if !u.auditedObject(off, "hub_user_saved", "anon1") {
			t.Error("no audit event hub_user_saved with Object anon1 for the add of ANON1")
		}
		if rec := u.member("ops", "pw1", "add", false); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			t.Fatalf("add of a user of another group: %s; want the confirmation page", brief(rec))
		}
		if g := u.getUser("pw1").GroupName; !strings.EqualFold(g, "staff") {
			t.Fatalf("pw1 is in %q before the confirmation", g)
		}
		before := u.getUser("pw1")
		u.wantLoc(u.admin, u.member("ops", "pw1", "add", true), "move pw1", withNoticeKey(members, "hubgroup.member_added"))
		want2 := before
		want2.GroupName = "ops"
		u.wantUser("move of pw1 into ops", "pw1", want2)
		u.wantLoc(u.admin, u.member("ops", "pw1", "remove", false), "remove pw1", withNoticeKey(members, "hubgroup.member_removed"))
		want2.GroupName = ""
		u.wantUser("removal of pw1 from ops", "pw1", want2)

		// A group deleted from the panel with a member: the member has no group.
		rec := u.admin.do("POST", "/hub/groups/delete", url.Values{"csrf": {u.admin.csrf(hubPath("/hub/groups", usersHub))}, "hub": {usersHub}, "group": {"ops"}})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			t.Fatalf("delete ops without confirmation: %s; want the confirmation page", brief(rec))
		}
		if _, err := u.api.GetGroup(u.ctx(), u.cred, rpcapi.SetGroup{HubName: usersHub, Name: "ops"}); err != nil {
			t.Fatalf("ops is gone before the confirmation: %v", err)
		}
		if g := u.getUser("anon1").GroupName; g != "ops" {
			t.Fatalf("anon1 is in %q before the deletion", g)
		}
		rec = u.admin.do("POST", "/hub/groups/delete", url.Values{"csrf": {u.admin.csrf(hubPath("/hub/groups", usersHub))}, "hub": {usersHub}, "group": {"OPS"}, "confirm": {"yes"}})
		u.wantLoc(u.admin, rec, "delete ops", withNoticeKey(hubPath("/hub/groups", usersHub), "hubgroups.deleted"))
		if _, err := u.api.GetGroup(u.ctx(), u.cred, rpcapi.SetGroup{HubName: usersHub, Name: "ops"}); apiCode(err) != 29 {
			t.Errorf("GetGroup ops after the deletion: err = %v, want 29", err)
		}
		for _, name := range []string{"anon1", "ca1"} {
			if g := u.getUser(name).GroupName; g != "" {
				t.Errorf("%s is in %q after its group was deleted", name, g)
			}
		}
		// Once more: nothing to do.
		rec = u.admin.do("POST", "/hub/groups/delete", url.Values{"csrf": {u.admin.csrf(hubPath("/hub/groups", usersHub))}, "hub": {usersHub}, "group": {"ops"}, "confirm": {"yes"}})
		u.wantLoc(u.admin, rec, "delete ops again", withNoticeKey(hubPath("/hub/groups", usersHub), "hubgroups.already_deleted"))
		u.get(u.admin, groupPath("/hub/group/members", "staff"))
	})

	t.Run("dates", func(t *testing.T) {
		u := root.at(t)
		// Nobody has signed in: the zero shows as "never", not as 1970.
		for name, it := range u.enumUsers() {
			if !softether.IsNever(it.LastLoginTime.Time) {
				t.Errorf("%s has a last login %v", name, it.LastLoginTime.Time)
			}
		}
		list := u.get(u.admin, hubPath("/hub/users", usersHub))
		stats := u.get(u.admin, userPath("/hub/user/stats", "pw1"))
		for what, page := range map[string]string{"list": list, "stats": stats, "general": u.get(u.admin, userPath("/hub/user", "anon1"))} {
			if strings.Contains(page, "1970") {
				t.Errorf("the %s page shows a date of 1970", what)
			}
		}
		never := template.HTMLEscapeString(catalogText(t, "hub.never"))
		if !strings.Contains(list, ">"+never+"<") || !strings.Contains(stats, ">"+never+"<") {
			t.Error("the list or the statistics do not show \"never\" for a user that never signed in")
		}
	})

	t.Run("delete", func(t *testing.T) {
		u := root.at(t)
		page := hubPath("/hub/users", usersHub)
		del := func(name string, confirm bool) *httptest.ResponseRecorder {
			f := url.Values{"csrf": {u.admin.csrf(page)}, "hub": {usersHub}, "user": {name}}
			if confirm {
				f.Set("confirm", "yes")
			}
			return u.admin.do("POST", "/hub/users/delete", f)
		}
		if rec := del("nopw", false); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			t.Fatalf("delete without confirmation: %s; want the confirmation page", brief(rec))
		}
		if _, ok := u.enumUsers()["nopw"]; !ok {
			t.Fatal("nopw is gone before the confirmation")
		}
		off := u.log.mark()
		u.wantLoc(u.admin, del("NOPW", true), "delete nopw", withNoticeKey(page, "hubusers.deleted"))
		if !u.auditedObject(off, "hub_user_deleted", "nopw") {
			t.Error("no audit event hub_user_deleted with Object nopw for the deletion of NOPW")
		}
		if _, ok := u.enumUsers()["nopw"]; ok {
			t.Error("nopw is still there")
		}
		u.wantLoc(u.admin, del("nopw", true), "delete nopw again", withNoticeKey(page, "hubusers.already_deleted"))
		// A page of a user that is gone says so, with the way back.
		rec := u.admin.do("GET", userPath("/hub/user", "nopw"), nil)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "hubuser.not_found"))) {
			t.Errorf("page of a deleted user: %s; want 404 \"not found\"", brief(rec))
		}
	})

	// The Virtual Hub Administrator: no_change_users and no_change_groups make
	// the pages read only and the writes 403; without them it writes, and no
	// Flush goes (the server administrator's writes are followed by one).
	t.Run("hub_admin", func(t *testing.T) {
		u := root.at(t)
		u.wantLoc(u.hubAdmin, u.hubAdmin.loginHub(usersHub, usersHubPwd), "sign in", "/hub/status?hub="+usersHub)
		blocked := func(opt string) string { return template.HTMLEscapeString(catalogText(t, "hub.blocked_by", opt)) }

		// Control: the server administrator's write sends a Flush.
		off := u.log.mark()
		u.savedUser("general by the server administrator", "/hub/user", "pw1", u.general("pw1", func(f url.Values) { f.Set("note", "da admin") }))
		if f := u.flushes(off); len(f) != 1 || f[0] != "saved after SetUser" {
			t.Errorf("Flushes after the server administrator's save: %v, want one after SetUser", f)
		}

		u.setAdminOpts(map[string]uint32{"no_change_users": 1, "no_change_groups": 1})
		users := u.enumUsers()
		eg, err := u.api.EnumGroup(u.ctx(), u.cred, rpcapi.EnumGroup{HubName: usersHub})
		if err != nil {
			t.Fatal(err)
		}
		groups := len(eg.GroupList)
		pw1, staff := u.getUser("pw1"), u.getGroup("staff")

		pages := []struct{ path, opt string }{
			{hubPath("/hub/users", usersHub), "no_change_users"},
			{hubPath("/hub/users/new", usersHub), "no_change_users"},
			{userPath("/hub/user", "pw1"), "no_change_users"},
			{userPath("/hub/user/auth", "pw1"), "no_change_users"},
			{userPath("/hub/user/policy", "pw1"), "no_change_users"},
			{userPath("/hub/user/stats", "pw1"), ""},
			{hubPath("/hub/groups", usersHub), "no_change_groups"},
			{hubPath("/hub/groups/new", usersHub), "no_change_groups"},
			{groupPath("/hub/group", "staff"), "no_change_groups"},
			{groupPath("/hub/group/policy", "staff"), "no_change_groups"},
			{groupPath("/hub/group/members", "staff"), "no_change_users"},
		}
		for _, p := range pages {
			page := u.get(u.hubAdmin, p.path)
			if p.opt != "" && !strings.Contains(page, blocked(p.opt)) {
				t.Errorf("%s does not say it is blocked by %s", p.path, p.opt)
			}
		}
		off = u.log.mark()
		forced := func(what string, rec *httptest.ResponseRecorder) {
			t.Helper()
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s: %s; want 403", what, brief(rec))
			}
		}
		h := u.hubAdmin
		forced("create a user", u.newUser(h, "hubuser1", nil, func(f url.Values) {}))
		fd := u.form(h, userPath("/hub/user", "pw1"), "/hub/user")
		fd.Set("note", "x")
		forced("save General", h.do("POST", "/hub/user", fd))
		fa := u.form(h, userPath("/hub/user/auth", "pw1"), "/hub/user/auth")
		forced("save auth", u.multi(h, "/hub/user/auth", fa, nil))
		fp := u.form(h, userPath("/hub/user/policy", "pw1"), "/hub/user/policy")
		fp.Set("use_policy", "1")
		forced("save policy", h.do("POST", "/hub/user/policy", fp))
		csrf := h.csrf(hubPath("/hub/users", usersHub))
		forced("delete a user", h.do("POST", "/hub/users/delete", url.Values{"csrf": {csrf}, "hub": {usersHub}, "user": {"pw1"}, "confirm": {"yes"}}))
		forced("create a group", u.newGroup(h, "hubgroup1"))
		fg := u.form(h, groupPath("/hub/group", "staff"), "/hub/group")
		fg.Set("note", "x")
		forced("save a group", h.do("POST", "/hub/group", fg))
		fgp := u.form(h, groupPath("/hub/group/policy", "staff"), "/hub/group/policy")
		fgp.Set("use_policy", "1")
		forced("save a group policy", h.do("POST", "/hub/group/policy", fgp))
		forced("delete a group", h.do("POST", "/hub/groups/delete", url.Values{"csrf": {csrf}, "hub": {usersHub}, "group": {"staff"}, "confirm": {"yes"}}))
		forced("add a member", h.do("POST", "/hub/group/members", url.Values{"csrf": {csrf}, "hub": {usersHub}, "group": {"staff"}, "member": {"anon1"}, "action": {"add"}}))
		for _, l := range u.log.since(t, off) {
			if l["msg"] == "audit" && (strings.HasPrefix(l["action"], "hub_user_") || strings.HasPrefix(l["action"], "hub_group_")) {
				t.Errorf("a refused request was audited as %s", l["action"])
			}
		}
		if now := u.enumUsers(); len(now) != len(users) {
			t.Errorf("the Hub has %d users, was %d", len(now), len(users))
		}
		if eg, err := u.api.EnumGroup(u.ctx(), u.cred, rpcapi.EnumGroup{HubName: usersHub}); err != nil || len(eg.GroupList) != groups {
			t.Errorf("the Hub has %d groups (%v), was %d", len(eg.GroupList), err, groups)
		}
		if d := diffStruct(pw1, u.getUser("pw1")); len(d) > 0 {
			t.Errorf("pw1 changed in %v", d)
		}
		if d := diffStruct(staff, u.getGroup("staff")); len(d) > 0 {
			t.Errorf("staff changed in %v", d)
		}

		// With the options off the Virtual Hub Administrator writes, and no Flush goes.
		u.setAdminOpts(map[string]uint32{"no_change_users": 0, "no_change_groups": 0})
		off = u.log.mark()
		created := u.newUser(h, "hubuser1", nil, func(f url.Values) {
			f.Set("auth", "password")
			f.Set("password", usersPassword)
			f.Set("password2", usersPassword)
			f.Set("usergroup", "staff")
		})
		u.wantLoc(h, created, "create by the Virtual Hub Administrator", withNoticeKey(userPath("/hub/user", "hubuser1"), "hubuser.created"))
		if got := u.getUser("hubuser1"); got.AuthType != rpcapi.UserAuthTypePassword || got.GroupName != "staff" {
			t.Errorf("hubuser1: type %v, group %q", got.AuthType, got.GroupName)
		}
		saved := func(what, path, name string, rec *httptest.ResponseRecorder) {
			t.Helper()
			u.wantLoc(h, rec, what, withNoticeKey(userPath(path, name), "hubuser.saved"))
		}
		fd = u.form(h, userPath("/hub/user", "hubuser1"), "/hub/user")
		fd.Set("note", "dal Virtual Hub Administrator")
		saved("general by the Virtual Hub Administrator", "/hub/user", "hubuser1", h.do("POST", "/hub/user", fd))
		fp = u.form(h, userPath("/hub/user/policy", "hubuser1"), "/hub/user/policy")
		fp.Set("use_policy", "1")
		fp.Set("policy_MaxConnection", "1")
		saved("policy by the Virtual Hub Administrator", "/hub/user/policy", "hubuser1", h.do("POST", "/hub/user/policy", fp))
		fa = u.form(h, userPath("/hub/user/auth", "hubuser1"), "/hub/user/auth")
		saved("auth by the Virtual Hub Administrator", "/hub/user/auth", "hubuser1", u.multi(h, "/hub/user/auth", fa, nil))
		if got := u.getUser("hubuser1"); got.Note != "dal Virtual Hub Administrator" || !got.UsePolicy || got.PolicyMaxConnection != 1 {
			t.Errorf("hubuser1: note %q, UsePolicy %v, MaxConnection %d", got.Note, got.UsePolicy, got.PolicyMaxConnection)
		}
		rec := u.newGroup(h, "hubgroup1")
		u.wantLoc(h, rec, "create a group by the Virtual Hub Administrator", withNoticeKey(groupPath("/hub/group", "hubgroup1"), "hubgroup.created"))
		fgp = u.form(h, groupPath("/hub/group/policy", "hubgroup1"), "/hub/group/policy")
		fgp.Set("use_policy", "1")
		u.wantLoc(h, h.do("POST", "/hub/group/policy", fgp), "group policy by the Virtual Hub Administrator", withNoticeKey(groupPath("/hub/group/policy", "hubgroup1"), "hubgroup.saved"))
		u.wantLoc(h, u.memberBy(h, "hubgroup1", "hubuser1", "add"), "member by the Virtual Hub Administrator", withNoticeKey(groupPath("/hub/group/members", "hubgroup1"), "hubgroup.member_added"))
		del := h.do("POST", "/hub/users/delete", url.Values{"csrf": {csrf}, "hub": {usersHub}, "user": {"hubuser1"}, "confirm": {"yes"}})
		u.wantLoc(h, del, "delete by the Virtual Hub Administrator", withNoticeKey(hubPath("/hub/users", usersHub), "hubusers.deleted"))
		if f := u.flushes(off); len(f) > 0 {
			t.Errorf("the Virtual Hub Administrator's writes sent Flush: %v", f)
		}
		for _, a := range [][2]string{{"hub_user_created", ""}, {"hub_user_saved", "general"}, {"hub_user_saved", "policy"}, {"hub_user_saved", "auth"}, {"hub_user_saved", "group"}, {"hub_user_deleted", ""}, {"hub_group_created", ""}, {"hub_group_saved", "policy"}} {
			if !u.audited(off, a[0], "hub_admin", a[1]) {
				t.Errorf("no audit event %s %s by the Virtual Hub Administrator", a[0], a[1])
			}
		}
	})
}

// memberBy posts the Members tab of the group as d.
func (u usersT) memberBy(d *daemon, group, member, action string) *httptest.ResponseRecorder {
	u.t.Helper()
	return d.do("POST", "/hub/group/members", url.Values{
		"csrf": {d.csrf(groupPath("/hub/group/members", group))}, "hub": {usersHub}, "group": {group}, "member": {member}, "action": {action},
		"from": {u.getUser(member).GroupName}, "confirm": {"yes"}, // the user is in another group: moved
	})
}

// userAuth is the type of authentication the auth field names.
func userAuth(form string) rpcapi.UserAuthType {
	switch form {
	case "radius":
		return rpcapi.UserAuthTypeRadius
	case "nt":
		return rpcapi.UserAuthTypeNTDomain
	}
	return rpcapi.UserAuthTypeAnonymous
}

var hrefRe = regexp.MustCompile(`href="([^"]*)"`)

// hrefs are the links of the page, as a browser reads them.
func hrefs(page string) []string {
	var out []string
	for _, m := range hrefRe.FindAllStringSubmatch(page, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

// regexpChecked reports whether the page has the checkbox of the field ticked.
func regexpChecked(page, name string) bool {
	for _, tag := range inputRe.FindAllString(page, -1) {
		a := attrs(tag)
		if a["type"] == "checkbox" && a["name"] == name {
			return checkedRe.MatchString(tag)
		}
	}
	return false
}
