// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// richUser is a user with everything the General tab does not touch: the
// password hashes, a Common Name and a serial, a policy of its own, an expiry
// and a group (Review Focus 1).
func richUser() rpcapi.SetUser {
	return rpcapi.SetUser{
		Name: "rich", GroupName: "staff", Realname: "Rich User", Note: "old note", AuthType: rpcapi.UserAuthTypePassword,
		HashedKey: rpctest.FakePasswordHash("rich", "x"), NtLmSecureHash: rpctest.FakeNtHash("x"),
		CommonName: "cn.example", Serial: []byte{0x01, 0x02, 0xab},
		UsePolicy: true, PolicyAccess: true, PolicyMaxConnection: 4, PolicyTimeOut: 20,
		ExpireTime: rpcapi.Time{Time: time.Date(2027, 3, 4, 5, 6, 0, 0, time.UTC)},
		NumLogin:   3, CreatedTime: rpcapi.Time{Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
		UpdatedTime:      rpcapi.Time{Time: time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)},
		RecvUnicastBytes: 3 * 1024 * 1024, RecvUnicastCount: 4321,
		RecvBroadcastBytes: 2048, RecvBroadcastCount: 17,
		SendUnicastBytes: 5 * 1024, SendUnicastCount: 99,
		SendBroadcastBytes: 100, SendBroadcastCount: 5,
	}
}

// savedURL is where a good save of the user leads.
func savedURL(user string) string {
	return withNotice(userURL("/hub/user", "HQ", user), "hubuser.saved")
}

// generalForm is what the General tab sends for the user: its values as the
// page shows them, kv changes them.
func generalForm(b *browser, user string, kv ...string) url.Values {
	v := url.Values{
		"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "user": {user},
		"realname": {"Rich User"}, "note": {"old note"}, "usergroup": {"staff"},
		"expire": {"at"}, "expire_at": {"2027-03-04T05:06"},
	}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// sentUser is the latest SetUser the fake got, as keys of the JSON.
func sentUser(t *testing.T, e *env) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(e.fake.LastParams("SetUser"), &m); err != nil {
		t.Fatalf("no SetUser: %v", err)
	}
	return m
}

func jsonString(t *testing.T, m map[string]json.RawMessage, key string) string {
	t.Helper()
	raw, ok := m[key]
	if !ok {
		t.Fatalf("SetUser has no %s", key)
	}
	return string(raw)
}

func richEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = usersEnv(t)
	e.fake.AddUser("HQ", richUser())
	return e, server, hub
}

func TestHubUserGeneral(t *testing.T) {
	e, server, _ := richEnv(t)
	before, _ := e.fake.User("HQ", "rich")
	r := server.post("/hub/user", generalForm(server, "rich", "note", "new note"))
	wantRedirect(t, r, savedURL("rich"))
	m := sentUser(t, e)
	for key, want := range map[string][]byte{
		"HashedKey_bin": before.HashedKey, "NtLmSecureHash_bin": before.NtLmSecureHash, "Serial_bin": before.Serial,
	} {
		var got []byte
		if err := json.Unmarshal(m[key], &got); err != nil || string(got) != string(want) {
			t.Errorf("%s = %s, want %x", key, m[key], want)
		}
	}
	for key, want := range map[string]string{
		"CommonName_utf": `"cn.example"`, "policy:MaxConnection_u32": "4", "UsePolicy_bool": "true",
		"GroupName_str": `"staff"`, "Note_utf": `"new note"`, "Realname_utf": `"Rich User"`,
		"ExpireTime_dt": `"2027-03-04T05:06:00.000Z"`, "Name_str": `"rich"`, "HubName_str": `"HQ"`,
	} {
		if got := jsonString(t, m, key); got != want {
			t.Errorf("%s = %s, want %s", key, got, want)
		}
	}
	if _, ok := m["Auth_Password_str"]; ok {
		t.Errorf("SetUser sends a password: %s", e.fake.LastParams("SetUser"))
	}
	after, _ := e.fake.User("HQ", "rich")
	if after.Note != "new note" || string(after.HashedKey) != string(before.HashedKey) || after.PolicyMaxConnection != 4 || after.GroupName != "staff" {
		t.Errorf("user after: %+v", after)
	}
	if !after.ExpireTime.Time.Equal(before.ExpireTime.Time) {
		t.Errorf("expiry %v, want %v", after.ExpireTime.Time, before.ExpireTime.Time)
	}
	wantBody(t, server.get("/hub/user?hub=HQ&user=rich&notice=hubuser.saved"), e.tr("hubuser.saved"))
	// The audit says which tab, and holds nothing secret.
	wantAudit(t, e, `"action":"hub_user_saved"`, `"hub":"HQ"`, `"object":"rich"`, `"detail":"general"`, `"method":"SetUser"`, `"result":"ok"`)
	if strings.Contains(e.audit.String(), "new note") || strings.Contains(e.audit.String(), "HashedKey") {
		t.Errorf("secrets in the audit\n%s", e.audit.String())
	}
	// The server accepted it but did not apply it: the read back says so.
	e.fake.ReplyOnce("SetUser", nil)
	wantRedirect(t, server.post("/hub/user", generalForm(server, "rich", "note", "never applied")),
		withNotice(userURL("/hub/user", "HQ", "rich"), "hubuser.not_applied"))
	wantBody(t, server.get("/hub/user?hub=HQ&user=rich&notice=hubuser.not_applied"), e.tr("hubuser.not_applied"), `class="alert warn"`)
}

func TestHubUserGeneralKeepsSeconds(t *testing.T) {
	// The field shows minutes: saving without touching it must not cut the seconds.
	e, server, _ := usersEnv(t)
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "sec", ExpireTime: rpcapi.Time{Time: at}})
	wantRedirect(t, server.post("/hub/user", generalForm(server, "sec", "realname", "x", "usergroup", "", "expire_at", "2030-01-02T03:04")),
		savedURL("sec"))
	if u, _ := e.fake.User("HQ", "sec"); !u.ExpireTime.Time.Equal(at) {
		t.Errorf("expiry %v, want %v", u.ExpireTime.Time, at)
	}
}

func TestHubUserGeneralZeroHash(t *testing.T) {
	// Review Focus 3: a password user with no password stays one.
	e, server, _ := usersEnv(t)
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "nopw", AuthType: rpcapi.UserAuthTypePassword})
	wantRedirect(t, server.post("/hub/user", generalForm(server, "nopw", "realname", "No Pw", "note", "", "usergroup", "", "expire", "never")),
		savedURL("nopw"))
	if _, ok := sentUser(t, e)["Auth_Password_str"]; ok {
		t.Errorf("SetUser sends a password: %s", e.fake.LastParams("SetUser"))
	}
	u, _ := e.fake.User("HQ", "nopw")
	if u.Realname != "No Pw" {
		t.Errorf("realname %q", u.Realname)
	}
	for _, b := range append(slices.Clone(u.HashedKey), u.NtLmSecureHash...) {
		if b != 0 {
			t.Fatalf("the hashes are not zero: %x %x", u.HashedKey, u.NtLmSecureHash)
		}
	}
}

func TestHubUserCase(t *testing.T) {
	// Review Focus 2.
	e, server, _ := usersEnv(t)
	r := server.get("/hub/user?hub=HQ&user=ALICE")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, `<bdi>alice</bdi>`, `name="user" value="alice"`)
	r = server.post("/hub/user", generalForm(server, "ALICE", "realname", usersTitle, "note", "office", "usergroup", "staff", "expire_at", "2031-05-06T07:08"))
	wantRedirect(t, r, savedURL("alice"))
	if got := jsonString(t, sentUser(t, e), "Name_str"); got != `"alice"` {
		t.Errorf("SetUser for %s, want alice", got)
	}
	// The server's GetUser answers with the name asked for: the spelling the
	// page uses everywhere is the stored one (EnumUser), the audit's included.
	wantAudit(t, e, `"action":"hub_user_saved"`, `"object":"alice"`, `"detail":"general"`)
	if strings.Contains(e.audit.String(), `"object":"ALICE"`) {
		t.Errorf("the audit names the user as asked for\n%s", e.audit.String())
	}
	for _, path := range []string{"/hub/user", "/hub/user/auth", "/hub/user/policy", "/hub/user/stats"} {
		if want := userURL(path, "HQ", "alice"); !slices.Contains(hrefs(server.get(userURL("/hub/user", "HQ", "ALICE")).Body.String()), want) {
			t.Errorf("no link %s on the page of ALICE", want)
		}
	}
	// A name made of the characters of a URL.
	r = server.get(userURL("/hub/user", "HQ", oddUser))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, `<bdi>`+html.EscapeString(oddUser)+`</bdi>`, `name="user" value="`+html.EscapeString(oddUser)+`"`)
	links := hrefs(body)
	for _, path := range []string{"/hub/user", "/hub/user/auth", "/hub/user/policy", "/hub/user/stats"} {
		if want := userURL(path, "HQ", oddUser); !slices.Contains(links, want) {
			t.Errorf("no link %s in %q", want, links)
		}
	}
	wantRedirect(t, server.post("/hub/user", generalForm(server, oddUser, "realname", "odd", "note", "", "usergroup", "", "expire", "never")),
		savedURL(oddUser))
	if u, _ := e.fake.User("HQ", oddUser); u.Realname != "odd" {
		t.Errorf("user: %+v", u)
	}
	// A name that cannot be a user: 400, no call to the server.
	n := e.fake.Requests()
	for _, bad := range []string{"", "Cascade", "a/b"} {
		if r := server.get(userURL("/hub/user", "HQ", bad)); r.Code != http.StatusBadRequest {
			t.Errorf("user %q: code %d", bad, r.Code)
		}
	}
	if got := e.fake.Requests() - n; got != 0 {
		t.Errorf("%d requests to the server", got)
	}
}

func TestHubUserGone(t *testing.T) {
	// Review Focus 4: deleted by someone else with the page open.
	e, server, _ := usersEnv(t)
	wantBody(t, server.get("/hub/user?hub=HQ&user=bob"), "Bob Verdi")
	if r := server.post("/hub/users/delete", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "user": {"bob"}, "confirm": {"yes"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", r.Code)
	}
	r := server.post("/hub/user", generalForm(server, "bob", "usergroup", "", "expire", "never"))
	if r.Code != http.StatusNotFound {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubuser.not_found"), `href="/hub/users?hub=HQ"`)
	if e.fake.MethodCount("CreateUser") != 0 || e.fake.MethodCount("SetUser") != 0 {
		t.Error("the page wrote to the server")
	}
	if r := server.get("/hub/user?hub=HQ&user=bob"); r.Code != http.StatusNotFound {
		t.Errorf("GET: code %d", r.Code)
	}
	// Deleted between the read and the write: the server says 29.
	e.fake.RefuseOnce("SetUser", 29)
	r = server.post("/hub/user", generalForm(server, "alice", "realname", "A", "note", "", "usergroup", "staff", "expire", "never"))
	if r.Code != http.StatusNotFound {
		t.Fatalf("29 on write: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubuser.not_found"))
	if e.fake.MethodCount("CreateUser") != 0 {
		t.Error("CreateUser called")
	}
}

func TestHubUserGroupVanished(t *testing.T) {
	// Review Focus 5.
	e, server, _ := richEnv(t)
	before, _ := e.fake.User("HQ", "rich")
	check := func(r *httptest.ResponseRecorder) {
		t.Helper()
		if r.Code != http.StatusBadRequest && r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "usergroup", e.tr("hubusers.group_gone"))
		after, _ := e.fake.User("HQ", "rich")
		if after.GroupName != before.GroupName || after.Note != before.Note || string(after.HashedKey) != string(before.HashedKey) {
			t.Errorf("the user changed: %+v", after)
		}
	}
	// Deleted between the read and the write.
	e.fake.RefuseOnce("SetUser", 65)
	check(server.post("/hub/user", generalForm(server, "rich", "note", "changed", "confirm", "yes")))
	// A group that is not there at all.
	check(server.post("/hub/user", generalForm(server, "rich", "note", "changed", "usergroup", "ghost", "from", "staff", "confirm", "yes")))
	if strings.Contains(server.get("/hub/user?hub=HQ&user=rich").Body.String(), "ghost") {
		t.Error("the page offers a group that is not there")
	}
}

func TestHubUserGroupMove(t *testing.T) {
	e, server, _ := richEnv(t)
	e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "ops"})
	n := e.fake.MethodCount("SetUser")
	r := server.post("/hub/user", generalForm(server, "rich", "usergroup", "ops", "note", "moved"))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubuser.move_head", isolate("rich"), isolate("staff"), isolate("ops")), `action="/hub/user"`,
		`name="usergroup" value="ops"`, `name="note" value="moved"`, `name="user" value="rich"`, `name="from" value="staff"`, `name="confirm" value="yes"`)
	if e.fake.MethodCount("SetUser") != n {
		t.Fatal("moved without the confirmation")
	}
	wantRedirect(t, server.post("/hub/user", generalForm(server, "rich", "usergroup", "OPS", "note", "moved", "from", "STAFF", "confirm", "yes")),
		savedURL("rich"))
	if u, _ := e.fake.User("HQ", "rich"); u.GroupName != "ops" || u.Note != "moved" {
		t.Errorf("user: %+v", u)
	}
	// Leaving the group needs the confirmation too; joining one from none does not.
	r = server.post("/hub/user", generalForm(server, "rich", "usergroup", ""))
	wantBody(t, r, e.tr("hubuser.leave_head", isolate("rich"), isolate("ops")))
	wantRedirect(t, server.post("/hub/user", generalForm(server, "bob", "realname", "Bob", "note", "", "usergroup", "staff", "expire", "never")),
		savedURL("bob"))
	// Same group, in other letters: nothing to confirm.
	wantRedirect(t, server.post("/hub/user", generalForm(server, "bob", "realname", "Bob", "note", "", "usergroup", "STAFF", "expire", "never")),
		savedURL("bob"))
	if r := server.post("/hub/user", generalForm(server, "rich", "usergroup", "staff", "confirm", "maybe")); r.Code != http.StatusBadRequest {
		t.Errorf("confirm=maybe: code %d", r.Code)
	}
}

// The confirmation is for the group the page showed: when the user is in another
// one by the time it is confirmed, it is asked again with the group they are
// in now, and nothing is written.
func TestHubUserGroupMoveStale(t *testing.T) {
	e, server, _ := richEnv(t)
	e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "ops"})
	e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "sales"})
	r := server.post("/hub/user", generalForm(server, "rich", "usergroup", "ops", "note", "moved"))
	wantBody(t, r, e.tr("hubuser.move_head", isolate("rich"), isolate("staff"), isolate("ops")), `name="from" value="staff"`)
	// Another administrator moves the user to sales before the confirmation.
	u, _ := e.fake.User("HQ", "rich")
	u.GroupName = "sales"
	e.fake.AddUser("HQ", u)
	n := e.fake.MethodCount("SetUser")
	r = server.post("/hub/user", generalForm(server, "rich", "usergroup", "ops", "note", "moved", "from", "staff", "confirm", "yes"))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubuser.move_head", isolate("rich"), isolate("sales"), isolate("ops")), `name="from" value="sales"`)
	if e.fake.MethodCount("SetUser") != n {
		t.Fatal("written on a stale confirmation")
	}
	if got, _ := e.fake.User("HQ", "rich"); got.GroupName != "sales" || got.Note == "moved" {
		t.Errorf("user: %+v", got)
	}
	// Confirmed again, for the group they are in: written.
	wantRedirect(t, server.post("/hub/user", generalForm(server, "rich", "usergroup", "ops", "note", "moved", "from", "SALES", "confirm", "yes")), savedURL("rich"))
	if got, _ := e.fake.User("HQ", "rich"); got.GroupName != "ops" {
		t.Errorf("user: %+v", got)
	}
	// A confirmation that says nothing of the group it was for is no confirmation.
	e.fake.AddUser("HQ", u)
	n = e.fake.MethodCount("SetUser")
	r = server.post("/hub/user", generalForm(server, "rich", "usergroup", "ops", "confirm", "yes"))
	wantBody(t, r, e.tr("hubuser.move_head", isolate("rich"), isolate("sales"), isolate("ops")))
	if e.fake.MethodCount("SetUser") != n {
		t.Error("written with no from")
	}
}

func TestHubUserExpiry(t *testing.T) {
	e, server, _ := richEnv(t)
	wantRedirect(t, server.post("/hub/user", generalForm(server, "rich", "expire", "at", "expire_at", "2027-01-01T12:00")),
		savedURL("rich"))
	if got := jsonString(t, sentUser(t, e), "ExpireTime_dt"); got != `"2027-01-01T12:00:00.000Z"` {
		t.Errorf("ExpireTime %s", got)
	}
	wantRedirect(t, server.post("/hub/user", generalForm(server, "rich", "expire", "never", "expire_at", "")),
		savedURL("rich"))
	if got := jsonString(t, sentUser(t, e), "ExpireTime_dt"); got != `"1970-01-01T09:00:00.000Z"` {
		t.Errorf("ExpireTime %s", got)
	}
	if u, _ := e.fake.User("HQ", "rich"); !softether.IsNever(u.ExpireTime.Time) {
		t.Errorf("expiry %v", u.ExpireTime.Time)
	}
	n := e.fake.MethodCount("SetUser")
	r := server.post("/hub/user", generalForm(server, "rich", "expire", "at", "expire_at", "tomorrow", "note", "typed here"))
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantFieldError(t, r, "expire_at", e.tr("hubuser.expire_bad"))
	wantBody(t, r, `value="typed here"`, `value="tomorrow"`)
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called with a bad date")
	}
	// The page says the time is UTC, and shows the expiry it has.
	e.fake.AddUser("HQ", richUser())
	body := server.get("/hub/user?hub=HQ&user=rich").Body.String()
	for _, want := range []string{e.tr("hubuser.expire_hint"), `value="2027-03-04T05:06"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestHubUserTextErrors(t *testing.T) {
	e, server, _ := richEnv(t)
	n := e.fake.MethodCount("SetUser")
	r := server.post("/hub/user", generalForm(server, "rich", "realname", strings.Repeat("x", 256), "usergroup", "a/b"))
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d", r.Code)
	}
	wantFieldError(t, r, "realname", e.tr("hubuser.text_long"))
	wantFieldError(t, r, "usergroup", e.tr("hubusers.group_bad"))
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called")
	}
	if r := server.post("/hub/user", generalForm(server, "rich")); r.Code != http.StatusSeeOther {
		t.Errorf("unchanged form: code %d", r.Code)
	}
	v := generalForm(server, "rich")
	v.Add("note", "second")
	if r := server.post("/hub/user", v); r.Code != http.StatusBadRequest {
		t.Errorf("a repeated field: code %d", r.Code)
	}
}

func TestHubUserStats(t *testing.T) {
	e, server, _ := richEnv(t)
	e.fake.SetUserLastLogin("HQ", "rich", time.Date(2026, 3, 2, 10, 11, 12, 0, time.UTC), 3)
	r := server.get("/hub/user/stats?hub=HQ&user=RICH")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, "2026-01-02 03:04:05", "2026-02-03 04:05:06", "2026-03-02 10:11:12",
		"3.0 MiB", "4321", "2.0 KiB", "5.0 KiB", "99", "100 B", ">17<", ">5<",
		e.tr("hub.st_send_unicast"), e.tr("hub.st_recv_broadcast"), e.tr("hubuser.tab_stats"))
	if e.fake.MethodCount("SetUser") != 0 {
		t.Error("the page wrote")
	}
	// Dates the server does not have are "never".
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "fresh"})
	body := server.get("/hub/user/stats?hub=HQ&user=fresh").Body.String()
	if got := strings.Count(body, e.tr("hub.never")); got < 2 {
		t.Errorf("%d x %q, want at least the last login and the last change\n%s", got, e.tr("hub.never"), body)
	}
	if strings.Contains(body, "1970-01-01") {
		t.Error("the SoftEther zero shown as a date")
	}
	// Not a form: no POST.
	if r := server.post("/hub/user/stats", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "user": {"rich"}}); r.Code == http.StatusOK || r.Code == http.StatusSeeOther {
		t.Errorf("POST: code %d", r.Code)
	}
	if r := server.get("/hub/user/stats?hub=HQ&user=nobody"); r.Code != http.StatusNotFound {
		t.Errorf("a user that is not there: code %d", r.Code)
	}
}

func TestHubUserReadOnly(t *testing.T) {
	e, _, hub := richEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_change_users", 1)
	r := hub.get("/hub/user?user=rich")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("hub.blocked_by", "no_change_users"), `<fieldset disabled>`)
	if strings.Contains(body, `<button class="btn primary">`) {
		t.Error("an active save button")
	}
	before := e.fake.MethodCount("SetUser")
	r = hub.post("/hub/user", generalForm(hub, "rich", "hub", "HQ", "note", "x"))
	if r.Code != http.StatusForbidden {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, "no_change_users")
	if e.fake.MethodCount("SetUser") != before {
		t.Error("SetUser called")
	}
	// The server's own 52 says the same.
	e.fake.SetHubAdminOption("HQ", "no_change_users", 0)
	e.fake.RefuseOnce("SetUser", 52)
	r = hub.post("/hub/user", generalForm(hub, "rich", "note", "x"))
	if r.Code != http.StatusForbidden {
		t.Fatalf("52: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, "no_change_users")
	// Free: it saves, with no Flush for the Virtual Hub Administrator.
	wantRedirect(t, hub.post("/hub/user", generalForm(hub, "rich", "note", "x")), savedURL("rich"))
	if e.auditHas("config_flush") {
		t.Error("a Flush for the Virtual Hub Administrator")
	}
	// The statistics are readable whatever the option says.
	e.fake.SetHubAdminOption("HQ", "no_change_users", 1)
	if r := hub.get("/hub/user/stats?user=rich"); r.Code != http.StatusOK {
		t.Errorf("stats: code %d", r.Code)
	}
}

func TestHubUserUncertain(t *testing.T) {
	e, server, _ := richEnv(t)
	e.fake.DropAfter("SetUser")
	r := server.post("/hub/user", generalForm(server, "rich", "note", "x"))
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubusers.current_present", isolate("rich")))
	if e.fake.MethodCount("SetUser") != 1 {
		t.Errorf("SetUser called %d times", e.fake.MethodCount("SetUser"))
	}
	wantAudit(t, e, `"action":"hub_user_saved"`, `"result":"uncertain"`)
}

func TestHubUserPage(t *testing.T) {
	e, server, _ := richEnv(t)
	r := server.get("/hub/user?hub=HQ&user=rich")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("hubuser.tab_general"), e.tr("hubuser.tab_auth"), e.tr("hubuser.tab_policy"), e.tr("hubuser.tab_stats"),
		`name="csrf"`, `name="hub" value="HQ"`, `<option value="staff" selected>`, `<option value="">`, `name="expire" value="at" checked`)
	// The tabs, in order.
	last := -1
	for _, path := range []string{"/hub/user?", "/hub/user/auth?", "/hub/user/policy?", "/hub/user/stats?"} {
		i := strings.Index(body, `href="`+path)
		if i <= last {
			t.Errorf("tab %s out of order or missing", path)
		}
		last = i
	}
	if !strings.Contains(body, `aria-current="page"`) {
		t.Error("no current tab")
	}
	for _, bad := range []string{"style=", "<style", "<script>", " onclick="} {
		if strings.Contains(body, bad) {
			t.Errorf("page has %q", bad)
		}
	}
	// A user with no expiry.
	body = server.get("/hub/user?hub=HQ&user=bob").Body.String()
	if !strings.Contains(body, `name="expire" value="never" checked`) {
		t.Error("never is not selected for a user with no expiry")
	}
	// Italian.
	b := e.browser()
	b.mustLogin(adminPassword)
	b.cookies[LangCookie] = "it"
	if !strings.Contains(b.get("/hub/user?hub=HQ&user=rich").Body.String(), e.trLang("it", "hubuser.tab_stats")) {
		t.Error("no Italian text")
	}
}

func TestHubUserTabs(t *testing.T) {
	tabs := hubUserTabs("HQ", oddUser)
	var paths []string
	for _, tb := range tabs {
		paths = append(paths, tb.Path)
		if want := userURL(tb.Path, "HQ", oddUser); tb.Href != want {
			t.Errorf("%s: href %q, want %q", tb.Path, tb.Href, want)
		}
	}
	if want := []string{"/hub/user", "/hub/user/auth", "/hub/user/policy", "/hub/user/stats"}; !slices.Equal(paths, want) {
		t.Errorf("tabs %v, want %v", paths, want)
	}
}

// TestSaveHubUserTabs drives saveHubUser as the tabs of the next tasks will,
// with a stub edit: a good save returns to the tab it was made on, with the
// notice, and the audit says the tab.
func TestSaveHubUserTabs(t *testing.T) {
	e, server, _ := richEnv(t)
	for tab, path := range map[string]string{"general": "/hub/user", "auth": "/hub/user/auth", "policy": "/hub/user/policy"} {
		t.Run(tab, func(t *testing.T) {
			h := func(w http.ResponseWriter, r *http.Request) {
				sess, _ := SessionFrom(r.Context())
				e.srv.saveHubUser(w, r, sess, tab, func(u *rpcapi.SetUser) map[string]string {
					u.Note = "from " + tab
					return nil
				})
			}
			handler := e.srv.deferFlushAudit(RequireSession(e.srv.d.Sessions, CSRF(e.srv.requireHubAccess(http.HandlerFunc(h)))))
			form := url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "user": {"RICH"}}
			req := httptest.NewRequest("POST", "https://web.test/hub/user/stub", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for k, v := range server.cookies {
				req.AddCookie(&http.Cookie{Name: k, Value: v})
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			wantRedirect(t, rec, withNotice(userURL(path, "HQ", "rich"), "hubuser.saved"))
			if u, _ := e.fake.User("HQ", "rich"); u.Note != "from "+tab {
				t.Errorf("note %q", u.Note)
			}
			wantAudit(t, e, `"action":"hub_user_saved"`, `"detail":"`+tab+`"`)
			// The tab's page errors use the tab's own template.
			if got := userTabOf(tab).Path; got != path {
				t.Errorf("path %s", got)
			}
		})
	}
	t.Run("an unknown tab is a bug", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		userTabOf("members")
	})
}
