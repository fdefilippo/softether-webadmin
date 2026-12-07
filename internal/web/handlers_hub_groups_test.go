// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

const (
	groupsHQ  = "/hub/groups?hub=HQ"
	oddGroup  = "a&b #1"
	groupNote = "old group note"
)

// richGroup is a group with a policy of its own and the texts: what the
// General tab does not touch must go back as read (Review Focus 1).
func richGroup() rpcapi.SetGroup {
	return rpcapi.SetGroup{
		Name: "ops", Realname: "Operations", Note: groupNote,
		UsePolicy: true, PolicyVer3: true, PolicyAccess: true, PolicyMaxConnection: 4, PolicyTimeOut: 20, PolicyMaxUpload: 1000,
		PolicyNoBridge: true,
	}
}

// groupsEnv is usersEnv with the group "ops" (a policy of its own) and a
// group whose name holds the characters of a URL; carol's group "blocked"
// denies access, "staff" has alice and dave.
func groupsEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = usersEnv(t)
	e.fake.AddGroup("HQ", richGroup())
	e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: oddGroup, Realname: "Odd & co"})
	return e, server, hub
}

func sentGroup(t *testing.T, e *env) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(e.fake.LastParams("SetGroup"), &m); err != nil {
		t.Fatalf("no SetGroup: %v", err)
	}
	return m
}

func groupSavedURL(path, group string) string {
	return withNotice(groupURL(path, "HQ", group), "hubgroup.saved")
}

// groupGeneralForm is what the General tab of "ops" sends: its values as the
// page shows them, kv changes them.
func groupGeneralForm(b *browser, group string, kv ...string) url.Values {
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "group": {group}, "realname": {"Operations"}, "note": {groupNote}}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

func TestHubGroupsList(t *testing.T) {
	e, server, hub := groupsEnv(t)
	for name, tc := range map[string]struct {
		b    *browser
		path string
	}{"server": {server, "/hub/groups?hub=hq"}, "hub": {hub, "/hub/groups"}} {
		t.Run(name, func(t *testing.T) {
			r := tc.b.get(tc.path)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("nav.hub_groups"), e.tr("hubgroups.new"))
			ops := rowOf(body, "ops")
			for _, want := range []string{"Operations", groupNote, e.tr("hubgroups.allowed")} {
				if !strings.Contains(ops, want) {
					t.Errorf("row of ops lacks %q\n%s", want, ops)
				}
			}
			if staff := rowOf(body, "staff"); !strings.Contains(staff, ">2<") { // alice and dave
				t.Errorf("row of staff: members\n%s", staff)
			}
			if blocked := rowOf(body, "blocked"); !strings.Contains(blocked, e.tr("hubgroups.denied")) || !strings.Contains(blocked, ">1<") {
				t.Errorf("row of blocked\n%s", blocked)
			}
			// Review Focus 2: the link carries the name intact.
			if want := groupURL("/hub/group", "HQ", oddGroup); !slices.Contains(hrefs(body), want) {
				t.Errorf("no link %s in %q", want, hrefs(body))
			}
			if rowOf(body, oddGroup) == "" {
				t.Error("no row for the odd name")
			}
			if strings.Contains(body, "!hubgroups.") {
				t.Error("a catalog key is missing")
			}
		})
	}
	t.Run("max_groups reached, both roles", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "only"})
		e.fake.SetHubAdminOption("HQ", "max_groups", 1)
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			path := "/hub/groups?hub=HQ"
			if b == hub {
				path = "/hub/groups"
			}
			body := b.get(path).Body.String()
			if !strings.Contains(body, `id="group-new" disabled`) || !strings.Contains(body, html.EscapeString(e.tr("hubgroups.full", 1))) {
				t.Errorf("%s: the New group button is not disabled with the reason\n%s", name, body)
			}
		}
		e.fake.SetHubAdminOption("HQ", "max_groups", 2)
		if body := server.get(groupsHQ).Body.String(); strings.Contains(body, `id="group-new" disabled`) {
			t.Error("disabled below the limit")
		}
	})
	t.Run("no_change_groups, Virtual Hub Administrator", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "only"})
		e.fake.SetHubAdminOption("HQ", "no_change_groups", 1)
		body := hub.get("/hub/groups").Body.String()
		if !strings.Contains(body, `id="group-new" disabled`) || !strings.Contains(body, html.EscapeString(e.tr("hub.blocked_by", "no_change_groups"))) {
			t.Errorf("hub admin: not disabled with the reason\n%s", body)
		}
		if row := rowOf(body, "only"); !strings.Contains(row, "disabled") {
			t.Errorf("the Delete button is not disabled\n%s", row)
		}
		if body := server.get(groupsHQ).Body.String(); strings.Contains(body, `id="group-new" disabled`) {
			t.Error("server administrator: New group disabled by an Admin Option")
		}
	})
	t.Run("notices come from a closed list", func(t *testing.T) {
		wantBody(t, server.get(groupsHQ+"&notice=hubgroups.deleted"), e.tr("hubgroups.deleted"))
		if body := server.get(groupsHQ + "&notice=hubgroups.nope").Body.String(); strings.Contains(body, "hubgroups.nope") {
			t.Error("an unknown notice key is shown")
		}
	})
	t.Run("a Hub that is not there", func(t *testing.T) {
		if r := server.get("/hub/groups?hub=NOPE"); r.Code != http.StatusNotFound {
			t.Errorf("code %d", r.Code)
		}
	})
}

func TestHubGroupCreateDelete(t *testing.T) {
	create := func(b *browser, kv ...string) *httptest.ResponseRecorder {
		v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "name": {"newgroup"}, "realname": {"New Group"}, "note": {"fresh"}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return b.post("/hub/groups/new", v)
	}
	t.Run("form", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		r := server.get("/hub/groups/new?hub=HQ")
		wantBody(t, r, e.tr("hubgroups.new_title"), `action="/hub/groups/new"`, `name="name"`, `name="realname"`, `name="note"`, `name="csrf"`)
	})
	t.Run("create", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		wantRedirect(t, create(server), withNotice(groupURL("/hub/group", "HQ", "newgroup"), "hubgroup.created"))
		g, ok := e.fake.Group("HQ", "newgroup")
		if !ok || g.Realname != "New Group" || g.Note != "fresh" || g.UsePolicy {
			t.Errorf("group: %+v", g)
		}
		wantAudit(t, e, `"action":"hub_group_created"`, `"hub":"HQ"`, `"object":"newgroup"`, `"method":"CreateGroup"`, `"result":"ok"`)
		wantBody(t, server.get("/hub/group?hub=HQ&group=newgroup&notice=hubgroup.created"), e.tr("hubgroup.created"))
	})
	t.Run("a name that exists, in other letters: 67 under name", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		r := create(server, "name", "STAFF")
		if r.Code != http.StatusConflict && r.Code != http.StatusBadRequest {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "name", e.tr("hubgroups.exists"))
		wantBody(t, r, `value="STAFF"`, `value="New Group"`)
	})
	t.Run("a name that cannot be a group: 400 with no call", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		before := e.fake.Requests()
		for _, bad := range []string{"bob@corp", "", "a/b", strings.Repeat("x", 256), "star*"} {
			r := create(server, "name", bad)
			if r.Code != http.StatusBadRequest {
				t.Errorf("name %q: code %d", bad, r.Code)
			}
			wantFieldError(t, r, "name", "")
		}
		if n := e.fake.Requests() - before; n != 0 {
			// The page reads the Hub and the groups to show the form again: the
			// write is what must not happen.
			if e.fake.MethodCount("CreateGroup") != 0 {
				t.Errorf("CreateGroup called")
			}
		}
		if r := create(server, "note", "a\x01b"); r.Code != http.StatusBadRequest {
			t.Errorf("a control character: code %d", r.Code)
		}
		if e.fake.MethodCount("CreateGroup") != 0 {
			t.Error("CreateGroup called")
		}
	})
	t.Run("too many groups: 64 at the head", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		e.fake.RefuseOnce("CreateGroup", 64)
		r := create(server)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `role="alert"`, e.tr("hubgroups.too_many"), `value="newgroup"`)
		if _, ok := e.fake.Group("HQ", "newgroup"); ok {
			t.Error("created")
		}
	})
	t.Run("max_groups: the form is disabled", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		e.fake.SetHubAdminOption("HQ", "max_groups", 3)
		body := server.get("/hub/groups/new?hub=HQ").Body.String()
		if !strings.Contains(body, "<fieldset disabled>") || !strings.Contains(body, html.EscapeString(e.tr("hubgroups.full", 3))) {
			t.Errorf("not disabled with the reason\n%s", body)
		}
	})
	t.Run("Virtual Hub Administrator with no_change_groups", func(t *testing.T) {
		e, _, hub := groupsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_change_groups", 1)
		body := hub.get("/hub/groups/new").Body.String()
		if !strings.Contains(body, "<fieldset disabled>") || !strings.Contains(body, html.EscapeString(e.tr("hub.blocked_by", "no_change_groups"))) {
			t.Errorf("form not disabled with the reason\n%s", body)
		}
		r := create(hub)
		if r.Code != http.StatusForbidden {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		if e.fake.MethodCount("CreateGroup") != 0 {
			t.Error("CreateGroup called")
		}
	})
	post := func(b *browser, group, confirm string) *httptest.ResponseRecorder {
		v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "group": {group}}
		if confirm != "" {
			v.Set("confirm", confirm)
		}
		return b.post("/hub/groups/delete", v)
	}
	t.Run("delete: the confirmation says how many members are left with no group", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		r := post(server, "STAFF", "")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubgroups.delete_head", isolate("staff"), isolate("HQ")), e.tr("hubgroups.delete_members", 2),
			`name="group" value="staff"`, `name="hub" value="HQ"`, `action="/hub/groups/delete"`)
		if e.fake.MethodCount("DeleteGroup") != 0 {
			t.Fatal("deleted without the confirmation")
		}
		wantRedirect(t, post(server, "STAFF", "yes"), groupsHQ+"&notice=hubgroups.deleted")
		if _, ok := e.fake.Group("HQ", "staff"); ok {
			t.Error("staff is still there")
		}
		if u, _ := e.fake.User("HQ", "alice"); u.GroupName != "" {
			t.Errorf("alice is still in %q", u.GroupName)
		}
		if _, ok := e.fake.Group("HQ", "ops"); !ok {
			t.Error("ops was deleted")
		}
		wantAudit(t, e, `"action":"hub_group_deleted"`, `"hub":"HQ"`, `"object":"staff"`, `"method":"DeleteGroup"`, `"result":"ok"`)
	})
	t.Run("a group with no members says nothing about them", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		r := post(server, "ops", "")
		if strings.Contains(r.Body.String(), e.tr("hubgroups.delete_members", 0)) {
			t.Error("a note about no members")
		}
		wantBody(t, r, e.tr("hubgroups.delete_head", isolate("ops"), isolate("HQ")))
	})
	t.Run("a group with one member says so in the singular", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "solo"})
		e.fake.AddUser("HQ", rpcapi.SetUser{Name: "zed", GroupName: "solo", AuthType: rpcapi.UserAuthTypeAnonymous})
		r := post(server, "solo", "")
		wantBody(t, r, e.tr("hubgroups.delete_member_one"))
		if strings.Contains(r.Body.String(), e.tr("hubgroups.delete_members", 1)) {
			t.Error("1 members")
		}
	})
	t.Run("a name with the characters of a URL", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		wantBody(t, post(server, oddGroup, ""), `name="group" value="`+html.EscapeString(oddGroup)+`"`)
		wantRedirect(t, post(server, oddGroup, "yes"), groupsHQ+"&notice=hubgroups.deleted")
		if _, ok := e.fake.Group("HQ", oddGroup); ok {
			t.Error("not deleted")
		}
	})
	t.Run("deleted by someone else", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		wantRedirect(t, post(server, "nobody", ""), groupsHQ+"&notice=hubgroups.already_deleted")
		e.fake.RefuseOnce("DeleteGroup", 29)
		wantRedirect(t, post(server, "ops", "yes"), groupsHQ+"&notice=hubgroups.already_deleted")
		wantBody(t, server.get(groupsHQ+"&notice=hubgroups.already_deleted"), e.tr("hubgroups.already_deleted"))
	})
	t.Run("a name that cannot be a group", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		before := e.fake.Requests()
		for _, bad := range []string{"", "a@b", "a/b"} {
			if r := post(server, bad, "yes"); r.Code != http.StatusBadRequest {
				t.Errorf("group %q: code %d", bad, r.Code)
			}
		}
		r := server.post("/hub/groups/delete", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "group": {"ops", "staff"}, "confirm": {"yes"}})
		if r.Code != http.StatusBadRequest {
			t.Errorf("a repeated group: code %d", r.Code)
		}
		if r := post(server, "ops", "maybe"); r.Code != http.StatusBadRequest {
			t.Errorf("confirm=maybe: code %d", r.Code)
		}
		if n := e.fake.Requests() - before; n != 0 {
			t.Errorf("%d requests to the server", n)
		}
	})
	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		e, _, hub := groupsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_change_groups", 1)
		if r := post(hub, "ops", "yes"); r.Code != http.StatusForbidden {
			t.Fatalf("no_change_groups: code %d\n%s", r.Code, r.Body.String())
		}
		if e.fake.MethodCount("DeleteGroup") != 0 {
			t.Error("DeleteGroup called")
		}
		e.fake.SetHubAdminOption("HQ", "no_change_groups", 0)
		wantRedirect(t, post(hub, "ops", "yes"), groupsHQ+"&notice=hubgroups.deleted")
		if e.auditHas("config_flush") {
			t.Error("a Flush for the Virtual Hub Administrator")
		}
	})
}

func TestHubGroupGeneral(t *testing.T) {
	e, server, _ := groupsEnv(t)
	before, _ := e.fake.Group("HQ", "ops")
	r := server.post("/hub/group", groupGeneralForm(server, "OPS", "note", "new note"))
	wantRedirect(t, r, groupSavedURL("/hub/group", "ops"))
	m := sentGroup(t, e)
	for key, want := range map[string]string{
		"Name_str": `"ops"`, "HubName_str": `"HQ"`, "Note_utf": `"new note"`, "Realname_utf": `"Operations"`,
		"UsePolicy_bool": "true", "policy:MaxConnection_u32": "4", "policy:TimeOut_u32": "20", "policy:MaxUpload_u32": "1000",
		"policy:NoBridge_bool": "true", "policy:Access_bool": "true", "policy:Ver3_bool": "true",
	} {
		if got := jsonString(t, m, key); got != want {
			t.Errorf("%s = %s, want %s", key, got, want)
		}
	}
	after, _ := e.fake.Group("HQ", "ops")
	want := before
	want.Note = "new note"
	if !reflect.DeepEqual(after, want) {
		t.Errorf("group after: %+v\nwant %+v", after, want)
	}
	wantBody(t, server.get("/hub/group?hub=HQ&group=ops&notice=hubgroup.saved"), e.tr("hubgroup.saved"))
	wantAudit(t, e, `"action":"hub_group_saved"`, `"hub":"HQ"`, `"object":"ops"`, `"detail":"general"`, `"method":"SetGroup"`, `"result":"ok"`)
	if strings.Contains(e.audit.String(), "new note") || strings.Contains(e.audit.String(), "MaxUpload") {
		t.Errorf("values in the audit\n%s", e.audit.String())
	}
	t.Run("a group with no policy stays with none", func(t *testing.T) {
		wantRedirect(t, server.post("/hub/group", groupGeneralForm(server, "staff", "realname", "Staff", "note", "")), groupSavedURL("/hub/group", "staff"))
		if g, _ := e.fake.Group("HQ", "staff"); g.UsePolicy || g.Realname != "Staff" {
			t.Errorf("group: %+v", g)
		}
		if got := jsonString(t, sentGroup(t, e), "UsePolicy_bool"); got != "false" {
			t.Errorf("UsePolicy %s", got)
		}
	})
	t.Run("the server accepted it but did not apply it", func(t *testing.T) {
		e.fake.ReplyOnce("SetGroup", nil)
		wantRedirect(t, server.post("/hub/group", groupGeneralForm(server, "ops", "note", "never applied")),
			withNotice(groupURL("/hub/group", "HQ", "ops"), "hubgroup.not_applied"))
		wantBody(t, server.get("/hub/group?hub=HQ&group=ops&notice=hubgroup.not_applied"), e.tr("hubgroup.not_applied"), `class="alert warn"`)
	})
	t.Run("text errors", func(t *testing.T) {
		n := e.fake.MethodCount("SetGroup")
		r := server.post("/hub/group", groupGeneralForm(server, "ops", "note", strings.Repeat("x", 256)))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "note", e.tr("hubuser.text_long"))
		if e.fake.MethodCount("SetGroup") != n {
			t.Error("SetGroup called")
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		e.fake.DropAfter("SetGroup")
		r := server.post("/hub/group", groupGeneralForm(server, "ops", "note", "x"))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubgroups.current_present", isolate("ops")))
		if e.fake.MethodCount("SetGroup") != 1 {
			t.Errorf("SetGroup called %d times", e.fake.MethodCount("SetGroup"))
		}
		wantAudit(t, e, `"action":"hub_group_saved"`, `"result":"uncertain"`)
	})
}

func TestHubGroupPage(t *testing.T) {
	e, server, _ := groupsEnv(t)
	for _, path := range []string{"/hub/group", "/hub/group/members", "/hub/group/policy"} {
		r := server.get(path + "?hub=HQ&group=" + url.QueryEscape("OPS"))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: code %d\n%s", path, r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("hubgroup.tab_general"), e.tr("hubgroup.tab_members"), e.tr("hubgroup.tab_policy"), `name="csrf"`)
		// Review Focus 2: the tabs and the crumbs carry the name as the server spells it.
		for _, tab := range hubGroupTabs("HQ", "ops") {
			if tag := tabTag(body, html.EscapeString(tab.Href)); tag == "" {
				t.Errorf("%s: no tab %s", path, tab.Href)
			}
		}
		if tag := tabTag(body, html.EscapeString(groupURL(path, "HQ", "ops"))); !strings.Contains(tag, `aria-current="page"`) {
			t.Errorf("%s: current tab %q", path, tag)
		}
		if !strings.Contains(body, "<bdi>ops</bdi>") {
			t.Errorf("%s: no name as the server spells it", path)
		}
		for _, bad := range []string{"style=", "<style", "<script>", " onclick=", "!hubgroup", "!policy."} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: page has %q", path, bad)
			}
		}
	}
	t.Run("General", func(t *testing.T) {
		r := server.get("/hub/group?hub=HQ&group=ops")
		wantBody(t, r, `action="/hub/group"`, `name="group" value="ops"`, `value="Operations"`, `value="`+groupNote+`"`)
	})
	t.Run("the order of the tabs", func(t *testing.T) {
		tabs := hubGroupTabs("HQ", oddGroup)
		var paths []string
		for _, tb := range tabs {
			paths = append(paths, tb.Path)
			if want := groupURL(tb.Path, "HQ", oddGroup); tb.Href != want {
				t.Errorf("%s: href %q, want %q", tb.Path, tb.Href, want)
			}
		}
		if want := []string{"/hub/group", "/hub/group/members", "/hub/group/policy"}; !slices.Equal(paths, want) {
			t.Errorf("tabs %v, want %v", paths, want)
		}
	})
	t.Run("a name with the characters of a URL", func(t *testing.T) {
		r := server.get(groupURL("/hub/group", "HQ", oddGroup))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `name="group" value="`+html.EscapeString(oddGroup)+`"`, "<bdi>"+html.EscapeString(oddGroup)+"</bdi>")
		if want := groupURL("/hub/group/members", "HQ", oddGroup); !slices.Contains(hrefs(r.Body.String()), want) {
			t.Errorf("no link %s in %q", want, hrefs(r.Body.String()))
		}
	})
	t.Run("bad requests", func(t *testing.T) {
		n := e.fake.Requests()
		for _, p := range []string{"/hub/group?hub=HQ", "/hub/group?hub=HQ&group=a@b", "/hub/group?hub=HQ&group=a&group=b"} {
			if r := server.get(p); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", p, r.Code)
			}
		}
		if e.fake.Requests() != n {
			t.Error("requests to the server")
		}
		if r := server.get("/hub/group?hub=HQ&group=ghost"); r.Code != http.StatusNotFound {
			t.Errorf("ghost: code %d", r.Code)
		}
	})
}

func TestHubGroupGone(t *testing.T) {
	// Review Focus 4: deleted by someone else with the page open.
	e, server, _ := groupsEnv(t)
	wantBody(t, server.get("/hub/group?hub=HQ&group=ops"), "Operations")
	if r := server.post("/hub/groups/delete", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "group": {"ops"}, "confirm": {"yes"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", r.Code)
	}
	r := server.post("/hub/group", groupGeneralForm(server, "ops", "note", "late"))
	if r.Code != http.StatusNotFound {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubgroup.not_found"), `href="/hub/groups?hub=HQ"`)
	if e.fake.MethodCount("CreateGroup") != 0 || e.fake.MethodCount("SetGroup") != 0 {
		t.Error("the page wrote to the server")
	}
	for _, path := range []string{"/hub/group", "/hub/group/members", "/hub/group/policy"} {
		if r := server.get(path + "?hub=HQ&group=ops"); r.Code != http.StatusNotFound {
			t.Errorf("GET %s: code %d", path, r.Code)
		}
	}
	// Deleted between the read and the write: the server says 29.
	e.fake.RefuseOnce("SetGroup", 29)
	r = server.post("/hub/group", groupGeneralForm(server, "staff", "realname", "S", "note", ""))
	if r.Code != http.StatusNotFound {
		t.Fatalf("29 on write: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubgroup.not_found"))
	if e.fake.MethodCount("CreateGroup") != 0 {
		t.Error("CreateGroup called")
	}
	// The policy tab and the members too.
	r = server.post("/hub/group/policy", groupPolicyPost(server, "ops"))
	if r.Code != http.StatusNotFound {
		t.Errorf("policy POST: code %d", r.Code)
	}
	r = server.post("/hub/group/members", membersForm(server, "ops", "add", "bob"))
	if r.Code != http.StatusNotFound {
		t.Errorf("members POST: code %d", r.Code)
	}
	wantBody(t, r, e.tr("hubgroup.not_found"))
	if e.fake.MethodCount("SetUser") != 0 {
		t.Error("SetUser called for a group that is gone")
	}
}

func TestHubGroupReadOnly(t *testing.T) {
	e, _, hub := groupsEnv(t)
	t.Run("no_change_groups: General and Policy are read only, Members are not", func(t *testing.T) {
		e.fake.SetHubAdminOption("HQ", "no_change_groups", 1)
		defer e.fake.SetHubAdminOption("HQ", "no_change_groups", 0)
		r := hub.get("/hub/group?group=ops")
		body := r.Body.String()
		wantBody(t, r, e.tr("hub.blocked_by", "no_change_groups"), `<fieldset disabled>`)
		if strings.Contains(body, `<button class="btn primary">`) {
			t.Error("an active save button")
		}
		n := e.fake.MethodCount("SetGroup")
		r = hub.post("/hub/group", groupGeneralForm(hub, "ops", "note", "x"))
		if r.Code != http.StatusForbidden {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, "no_change_groups")
		r = hub.post("/hub/group/policy", groupPolicyPost(hub, "ops"))
		if r.Code != http.StatusForbidden {
			t.Fatalf("policy: code %d\n%s", r.Code, r.Body.String())
		}
		if e.fake.MethodCount("SetGroup") != n {
			t.Error("SetGroup called")
		}
		// The members are users: free.
		if body := hub.get("/hub/group/members?group=ops").Body.String(); strings.Contains(body, e.tr("hub.blocked_by", "no_change_users")) {
			t.Error("Members blocked by no_change_groups")
		}
		wantRedirect(t, hub.post("/hub/group/members", membersForm(hub, "ops", "add", "bob")),
			withNotice(groupURL("/hub/group/members", "HQ", "ops"), "hubgroup.member_added"))
	})
	t.Run("the server's own 52", func(t *testing.T) {
		e.fake.RefuseOnce("SetGroup", 52)
		r := hub.post("/hub/group", groupGeneralForm(hub, "ops", "note", "x"))
		if r.Code != http.StatusForbidden {
			t.Fatalf("52: code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, "no_change_groups")
		wantRedirect(t, hub.post("/hub/group", groupGeneralForm(hub, "ops", "note", "x")), groupSavedURL("/hub/group", "ops"))
		if e.auditHas("config_flush") {
			t.Error("a Flush for the Virtual Hub Administrator")
		}
	})
}

// membersForm is the Members tab's form: the action on the member.
func membersForm(b *browser, group, action, member string, kv ...string) url.Values {
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "group": {group}, "action": {action}, "member": {member}}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// membersOf is what the Members page lists as the members and as the users
// that can be added.
func membersOf(t *testing.T, body string) (members, others []string) {
	t.Helper()
	table := regexp.MustCompile(`(?s)<table class="data" id="group-members">.*?</table>`).FindString(body)
	for _, m := range regexp.MustCompile(`<td><a href="[^"]*"><strong><bdi>(.*?)</bdi>`).FindAllStringSubmatch(table, -1) {
		members = append(members, html.UnescapeString(m[1]))
	}
	sel := regexp.MustCompile(`(?s)<select[^>]*id="member".*?</select>`).FindString(body)
	for _, m := range regexp.MustCompile(`<option value="([^"]*)"`).FindAllStringSubmatch(sel, -1) {
		if m[1] != "" {
			others = append(others, html.UnescapeString(m[1]))
		}
	}
	return members, others
}

func TestHubGroupMembers(t *testing.T) {
	e, server, _ := groupsEnv(t)
	// Review Focus 2: the server has the group "staff" and alice with the
	// group as "STAFF": she is a member all the same.
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "alice", GroupName: "STAFF", Realname: usersTitle, Note: "office", AuthType: rpcapi.UserAuthTypePassword,
		HashedKey: rpctest.FakePasswordHash("alice", "x"), NtLmSecureHash: rpctest.FakeNtHash("x"), CommonName: "cn.example", Serial: []byte{1, 2, 3},
		UsePolicy: true, PolicyAccess: true, PolicyMaxConnection: 5})
	t.Run("the page", func(t *testing.T) {
		r := server.get("/hub/group/members?hub=HQ&group=STAFF")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		members, others := membersOf(t, r.Body.String())
		if !slices.Equal(members, []string{"alice", "dave"}) {
			t.Errorf("members %q", members)
		}
		if slices.Contains(others, "alice") || slices.Contains(others, "dave") || !slices.Contains(others, "bob") || !slices.Contains(others, "carol") || !slices.Contains(others, oddUser) {
			t.Errorf("others %q", others)
		}
		if want := userURL("/hub/user", "HQ", "alice"); !slices.Contains(hrefs(r.Body.String()), want) {
			t.Errorf("no link %s", want)
		}
		// The user that has another group says which, in the list to add.
		wantBody(t, r, "carol", "blocked", `action="/hub/group/members"`, `name="action" value="remove"`, `name="member" value="alice"`)
	})
	t.Run("add a user with no group", func(t *testing.T) {
		before, _ := e.fake.User("HQ", "bob")
		wantRedirect(t, server.post("/hub/group/members", membersForm(server, "STAFF", "add", "BOB")),
			withNotice(groupURL("/hub/group/members", "HQ", "staff"), "hubgroup.member_added"))
		after, _ := e.fake.User("HQ", "bob")
		want := before
		want.GroupName, want.UpdatedTime = "staff", after.UpdatedTime
		if softether.IsNever(before.ExpireTime.Time) && softether.IsNever(after.ExpireTime.Time) {
			want.ExpireTime = after.ExpireTime // the fake writes the zero as SoftEther does
		}
		if !reflect.DeepEqual(after, want) {
			t.Errorf("bob after: %+v\nwant %+v", after, want)
		}
		wantAudit(t, e, `"action":"hub_user_saved"`, `"object":"bob"`, `"detail":"group"`, `"method":"SetUser"`, `"result":"ok"`)
		// BOB was typed; the server stores bob, and GetUser answers BOB.
		if got := jsonString(t, sentUser(t, e), "Name_str"); got != `"bob"` {
			t.Errorf("SetUser for %s, want bob", got)
		}
		members, _ := membersOf(t, server.get("/hub/group/members?hub=HQ&group=staff&notice=hubgroup.member_added").Body.String())
		if !slices.Contains(members, "bob") {
			t.Errorf("members %q", members)
		}
		wantBody(t, server.get("/hub/group/members?hub=HQ&group=staff&notice=hubgroup.member_added"), e.tr("hubgroup.member_added"))
	})
	t.Run("a user of another group needs the confirmation, which names it", func(t *testing.T) {
		n := e.fake.MethodCount("SetUser")
		r := server.post("/hub/group/members", membersForm(server, "staff", "add", "carol"))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubuser.move_head", isolate("carol"), isolate("blocked"), isolate("staff")), `action="/hub/group/members"`,
			`name="group" value="staff"`, `name="member" value="carol"`, `name="action" value="add"`, `name="from" value="blocked"`, `name="confirm" value="yes"`)
		if e.fake.MethodCount("SetUser") != n {
			t.Fatal("moved without the confirmation")
		}
		wantRedirect(t, server.post("/hub/group/members", membersForm(server, "staff", "add", "carol", "from", "BLOCKED", "confirm", "yes")),
			withNotice(groupURL("/hub/group/members", "HQ", "staff"), "hubgroup.member_added"))
		if u, _ := e.fake.User("HQ", "carol"); u.GroupName != "staff" || u.AuthType != rpcapi.UserAuthTypeRadius {
			t.Errorf("carol: %+v", u)
		}
	})
	t.Run("a stale confirmation is asked again, naming the group the user is in now", func(t *testing.T) {
		e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "sales"})
		e.fake.AddUser("HQ", rpcapi.SetUser{Name: "erin", GroupName: "blocked", AuthType: rpcapi.UserAuthTypeAnonymous})
		r := server.post("/hub/group/members", membersForm(server, "staff", "add", "erin"))
		wantBody(t, r, e.tr("hubuser.move_head", isolate("erin"), isolate("blocked"), isolate("staff")), `name="from" value="blocked"`)
		// Another administrator moves erin to sales before the confirmation.
		u, _ := e.fake.User("HQ", "erin")
		u.GroupName = "sales"
		e.fake.AddUser("HQ", u)
		n := e.fake.MethodCount("SetUser")
		r = server.post("/hub/group/members", membersForm(server, "staff", "add", "erin", "from", "blocked", "confirm", "yes"))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubuser.move_head", isolate("erin"), isolate("sales"), isolate("staff")), `name="from" value="sales"`)
		if e.fake.MethodCount("SetUser") != n {
			t.Fatal("written on a stale confirmation")
		}
		if got, _ := e.fake.User("HQ", "erin"); got.GroupName != "sales" {
			t.Errorf("erin: %+v", got)
		}
	})
	t.Run("remove keeps the rest of the user", func(t *testing.T) {
		before, _ := e.fake.User("HQ", "alice")
		wantRedirect(t, server.post("/hub/group/members", membersForm(server, "staff", "remove", "alice")),
			withNotice(groupURL("/hub/group/members", "HQ", "staff"), "hubgroup.member_removed"))
		after, _ := e.fake.User("HQ", "alice")
		if after.GroupName != "" || after.Realname != before.Realname || after.Note != before.Note || after.AuthType != before.AuthType ||
			string(after.HashedKey) != string(before.HashedKey) || string(after.NtLmSecureHash) != string(before.NtLmSecureHash) ||
			!after.UsePolicy || after.PolicyMaxConnection != 5 || !after.PolicyAccess {
			t.Errorf("alice after: %+v", after)
		}
		m := sentUser(t, e)
		for key, want := range map[string]string{
			"CommonName_utf": `"cn.example"`, "UsePolicy_bool": "true", "policy:MaxConnection_u32": "5", "GroupName_str": `""`,
			"Realname_utf": `"` + usersTitle + `"`, "Note_utf": `"office"`, "Name_str": `"alice"`,
		} {
			if got := jsonString(t, m, key); got != want {
				t.Errorf("%s = %s, want %s", key, got, want)
			}
		}
		if _, ok := m["Auth_Password_str"]; ok {
			t.Error("SetUser sends a password")
		}
		if got := bytesOf(t, m, "HashedKey_bin"); string(got) != string(before.HashedKey) {
			t.Errorf("HashedKey %x", got)
		}
		if got := bytesOf(t, m, "Serial_bin"); string(got) != string(before.Serial) {
			t.Errorf("Serial %x", got)
		}
		wantAudit(t, e, `"object":"alice"`, `"detail":"group"`)
		if strings.Contains(e.audit.String(), "HashedKey") || strings.Contains(e.audit.String(), "cn.example") {
			t.Errorf("secrets in the audit\n%s", e.audit.String())
		}
		members, _ := membersOf(t, server.get("/hub/group/members?hub=HQ&group=staff").Body.String())
		if slices.Contains(members, "alice") {
			t.Errorf("members %q", members)
		}
	})
	t.Run("the user is in another group by now: nothing is removed", func(t *testing.T) {
		n := e.fake.MethodCount("SetUser")
		r := server.post("/hub/group/members", membersForm(server, "ops", "remove", "carol"))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `role="alert"`, e.tr("hubgroup.not_member", isolate("carol"), isolate("ops")))
		if e.fake.MethodCount("SetUser") != n {
			t.Error("SetUser called")
		}
		if u, _ := e.fake.User("HQ", "carol"); u.GroupName != "staff" {
			t.Errorf("carol: %q", u.GroupName)
		}
	})
	t.Run("a user already in the group: nothing to write", func(t *testing.T) {
		n := e.fake.MethodCount("SetUser")
		wantRedirect(t, server.post("/hub/group/members", membersForm(server, "staff", "add", "dave")),
			withNotice(groupURL("/hub/group/members", "HQ", "staff"), "hubgroup.member_added"))
		if e.fake.MethodCount("SetUser") != n {
			t.Error("SetUser called")
		}
	})
	t.Run("the user vanished (29), the group vanished (65)", func(t *testing.T) {
		n := e.fake.MethodCount("CreateUser")
		e.fake.RefuseOnce("SetUser", 29)
		r := server.post("/hub/group/members", membersForm(server, "ops", "add", "bob", "from", "staff", "confirm", "yes"))
		if r.Code != http.StatusConflict {
			t.Fatalf("29: code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `role="alert"`, e.tr("hubgroup.member_gone"), e.tr("hubgroup.tab_members"))
		e.fake.RefuseOnce("SetUser", 65)
		r = server.post("/hub/group/members", membersForm(server, "ops", "add", "bob", "from", "staff", "confirm", "yes"))
		if r.Code != http.StatusConflict {
			t.Fatalf("65: code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `role="alert"`, e.tr("hubgroup.group_gone"))
		if e.fake.MethodCount("CreateUser") != n {
			t.Error("CreateUser called")
		}
		// A user that is not there at all.
		r = server.post("/hub/group/members", membersForm(server, "ops", "add", "ghost"))
		if r.Code != http.StatusConflict {
			t.Fatalf("ghost: code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubgroup.member_gone"))
	})
	t.Run("uncertain", func(t *testing.T) {
		e.fake.DropAfter("SetUser")
		r := server.post("/hub/group/members", membersForm(server, "ops", "add", "bob", "from", "staff", "confirm", "yes"))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubusers.current_present", isolate("bob")))
	})
	t.Run("bad forms", func(t *testing.T) {
		n := e.fake.Requests()
		for name, v := range map[string]url.Values{
			"no action":     membersForm(server, "ops", "", "bob"),
			"unknown":       membersForm(server, "ops", "drop", "bob"),
			"bad member":    membersForm(server, "ops", "add", "a/b"),
			"no member":     membersForm(server, "ops", "add", ""),
			"bad group":     membersForm(server, "a@b", "add", "bob"),
			"bad confirm":   membersForm(server, "ops", "add", "bob", "confirm", "maybe"),
			"two members":   {"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "group": {"ops"}, "action": {"add"}, "member": {"bob", "carol"}},
			"reserved name": membersForm(server, "ops", "add", "Cascade"),
		} {
			if r := server.post("/hub/group/members", v); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		if e.fake.Requests() != n {
			t.Error("requests to the server")
		}
	})
	t.Run("names with the characters of a URL", func(t *testing.T) {
		wantRedirect(t, server.post("/hub/group/members", membersForm(server, oddGroup, "add", oddUser)),
			withNotice(groupURL("/hub/group/members", "HQ", oddGroup), "hubgroup.member_added"))
		r := server.get(groupURL("/hub/group/members", "HQ", oddGroup))
		members, _ := membersOf(t, r.Body.String())
		if !slices.Equal(members, []string{oddUser}) {
			t.Errorf("members %q", members)
		}
		wantBody(t, r, `name="member" value="`+html.EscapeString(oddUser)+`"`, `name="group" value="`+html.EscapeString(oddGroup)+`"`)
		if want := userURL("/hub/user", "HQ", oddUser); !slices.Contains(hrefs(r.Body.String()), want) {
			t.Errorf("no link %s in %q", want, hrefs(r.Body.String()))
		}
	})
}

func TestHubGroupMembersReadOnly(t *testing.T) {
	e, _, hub := groupsEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_change_users", 1)
	r := hub.get("/hub/group/members?group=staff")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	wantBody(t, r, e.tr("hub.blocked_by", "no_change_users"), `<fieldset disabled>`)
	if strings.Contains(r.Body.String(), `<button class="btn primary">`) || strings.Contains(r.Body.String(), `<button class="btn link danger-text sm">`) {
		t.Error("an active button")
	}
	n := e.fake.MethodCount("SetUser")
	for _, action := range []string{"add", "remove"} {
		r = hub.post("/hub/group/members", membersForm(hub, "staff", action, "alice"))
		if r.Code != http.StatusForbidden {
			t.Fatalf("%s: code %d\n%s", action, r.Code, r.Body.String())
		}
		wantBody(t, r, "no_change_users")
	}
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called")
	}
	// The General tab of the group is the other option's.
	wantRedirect(t, hub.post("/hub/group", groupGeneralForm(hub, "ops", "note", "x")), groupSavedURL("/hub/group", "ops"))
	// The server's 52 on the user.
	e.fake.SetHubAdminOption("HQ", "no_change_users", 0)
	e.fake.RefuseOnce("SetUser", 52)
	r = hub.post("/hub/group/members", membersForm(hub, "staff", "remove", "alice"))
	if r.Code != http.StatusForbidden {
		t.Fatalf("52: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, "no_change_users")
}

// groupPolicyPost is the Security Policy tab as the browser sends it, like
// userPolicyPost for a group.
func groupPolicyPost(b *browser, group string, kv ...string) url.Values {
	v := userPolicyPost(b, "", kv...)
	v.Del("user")
	v.Set("group", group)
	return v
}

func TestHubGroupPolicy(t *testing.T) {
	e, server, _ := groupsEnv(t)
	t.Run("page", func(t *testing.T) {
		r := server.get("/hub/group/policy?hub=HQ&group=ops")
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		for _, p := range softether.Policies {
			tag := inputTag(t, body, "policy_"+p.Name)
			if p.Numeric != strings.Contains(tag, `inputmode="numeric"`) {
				t.Errorf("%s: %s", p.Name, tag)
			}
		}
		if tag := inputTag(t, body, "use_policy"); !strings.Contains(tag, " checked") {
			t.Errorf("use_policy: %s", tag)
		}
		if tag := inputTag(t, body, "policy_MaxConnection"); !strings.Contains(tag, `value="4"`) {
			t.Errorf("MaxConnection: %s", tag)
		}
		if tag := inputTag(t, body, "policy_NoBridge"); !strings.Contains(tag, " checked") {
			t.Errorf("NoBridge: %s", tag)
		}
		wantBody(t, r, e.tr("policy.precedence"), e.tr("hubgroup.policy_note"), `action="/hub/group/policy"`, `name="group" value="ops"`, e.tr("policy.group_access"))
	})
	t.Run("a group with no policy shows the defaults, off", func(t *testing.T) {
		body := server.get("/hub/group/policy?hub=HQ&group=staff").Body.String()
		if tag := inputTag(t, body, "use_policy"); strings.Contains(tag, " checked") {
			t.Errorf("use_policy: %s", tag)
		}
		for name, v := range map[string]string{"MaxConnection": "32", "TimeOut": "20", "MaxUpload": "0"} {
			if tag := inputTag(t, body, "policy_"+name); !strings.Contains(tag, `value="`+v+`"`) {
				t.Errorf("%s: %s", name, tag)
			}
		}
	})
	t.Run("turn on", func(t *testing.T) {
		before, _ := e.fake.Group("HQ", "staff")
		wantRedirect(t, server.post("/hub/group/policy", groupPolicyPost(server, "STAFF", "policy_MaxUpload", "7654321", "policy_NoBridge", "1", "policy_TimeOut", "30")),
			groupSavedURL("/hub/group/policy", "staff"))
		m := sentGroup(t, e)
		for key, want := range map[string]string{
			"UsePolicy_bool": "true", "policy:Ver3_bool": "true", "policy:Access_bool": "true", "policy:NoBridge_bool": "true",
			"policy:MaxConnection_u32": "32", "policy:TimeOut_u32": "30", "policy:MaxUpload_u32": "7654321", "policy:NoRouting_bool": "false",
			"Name_str": `"staff"`,
		} {
			if got := jsonString(t, m, key); got != want {
				t.Errorf("%s = %s, want %s", key, got, want)
			}
		}
		after, _ := e.fake.Group("HQ", "staff")
		if !after.UsePolicy || after.PolicyMaxUpload != 7654321 || after.Note != before.Note || after.Realname != before.Realname {
			t.Errorf("group after: %+v", after)
		}
		wantAudit(t, e, `"action":"hub_group_saved"`, `"object":"staff"`, `"detail":"policy"`, `"method":"SetGroup"`, `"result":"ok"`)
		if strings.Contains(e.audit.String(), "7654321") || strings.Contains(e.audit.String(), "MaxUpload") {
			t.Errorf("policy values in the audit\n%s", e.audit.String())
		}
	})
	t.Run("the texts stay", func(t *testing.T) {
		wantRedirect(t, server.post("/hub/group/policy", groupPolicyPost(server, "ops", "policy_MaxConnection", "8")), groupSavedURL("/hub/group/policy", "ops"))
		m := sentGroup(t, e)
		for key, want := range map[string]string{"Note_utf": `"` + groupNote + `"`, "Realname_utf": `"Operations"`, "policy:MaxConnection_u32": "8"} {
			if got := jsonString(t, m, key); got != want {
				t.Errorf("%s = %s, want %s", key, got, want)
			}
		}
	})
	t.Run("out of range: on the field, nothing written", func(t *testing.T) {
		n := e.fake.MethodCount("SetGroup")
		for field, bad := range map[string]string{"policy_MaxConnection": "33", "policy_TimeOut": "4", "policy_VLanId": "4096", "policy_MaxMac": "70000", "policy_MaxUpload": "x"} {
			r := server.post("/hub/group/policy", groupPolicyPost(server, "ops", field, bad))
			if r.Code != http.StatusBadRequest {
				t.Errorf("%s=%s: code %d", field, bad, r.Code)
				continue
			}
			wantFieldError(t, r, field, "")
			wantBody(t, r, `value="`+bad+`"`)
		}
		if e.fake.MethodCount("SetGroup") != n {
			t.Error("SetGroup called")
		}
		// At the limits it goes.
		wantRedirect(t, server.post("/hub/group/policy", groupPolicyPost(server, "ops", "policy_MaxConnection", "32", "policy_TimeOut", "60", "policy_VLanId", "4095", "policy_MaxUpload", "4294967295")),
			groupSavedURL("/hub/group/policy", "ops"))
	})
	t.Run("turn off", func(t *testing.T) {
		wantRedirect(t, server.post("/hub/group/policy", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "group": {"ops"}}), groupSavedURL("/hub/group/policy", "ops"))
		m := sentGroup(t, e)
		if got := jsonString(t, m, "UsePolicy_bool"); got != "false" {
			t.Errorf("UsePolicy %s", got)
		}
		if got := jsonString(t, m, "policy:MaxConnection_u32"); got != "0" {
			t.Errorf("a policy value with no policy: %s", got)
		}
		g, _ := e.fake.Group("HQ", "ops")
		if g.UsePolicy || g.Note != groupNote {
			t.Errorf("group: %+v", g)
		}
		if tag := inputTag(t, server.get("/hub/group/policy?hub=HQ&group=ops").Body.String(), "use_policy"); strings.Contains(tag, " checked") {
			t.Errorf("use_policy: %s", tag)
		}
	})
	t.Run("a stored value out of range is shown and reported", func(t *testing.T) {
		e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "wild", UsePolicy: true, PolicyAccess: true, PolicyMaxConnection: 99})
		body := server.get("/hub/group/policy?hub=HQ&group=wild").Body.String()
		if !strings.Contains(body, `id="policy_MaxConnection-e"`) {
			t.Error("no error under the field")
		}
	})
	t.Run("the notes of the Admin Options", func(t *testing.T) {
		e.fake.SetHubAdminOption("HQ", "deny_bridge", 1)
		e.fake.SetHubAdminOption("HQ", "max_bitrates_upload", 5000)
		body := server.get("/hub/group/policy?hub=HQ&group=ops").Body.String()
		if !strings.Contains(body, html.EscapeString(e.tr("policy.override_force", "deny_bridge"))) || !strings.Contains(body, html.EscapeString(e.tr("policy.override_cap", "max_bitrates_upload", 5000))) {
			t.Errorf("no note of the Admin Options")
		}
	})
}

func TestHubGroupPolicyReadOnly(t *testing.T) {
	e, _, hub := groupsEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_change_groups", 1)
	r := hub.get("/hub/group/policy?group=ops")
	if r.Code != 200 {
		t.Fatalf("%d", r.Code)
	}
	wantBody(t, r, e.tr("hub.blocked_by", "no_change_groups"), `<fieldset class="stack" disabled>`)
	if n := strings.Count(r.Body.String(), `<fieldset class="stack" disabled>`); n != 2 {
		t.Errorf("%d disabled fieldsets, want 2", n)
	}
	n := e.fake.MethodCount("SetGroup")
	if r = hub.post("/hub/group/policy", groupPolicyPost(hub, "ops")); r.Code != http.StatusForbidden {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	if e.fake.MethodCount("SetGroup") != n {
		t.Error("SetGroup called")
	}
}

func TestGroupSavedAndTabs(t *testing.T) {
	a := richGroup()
	b := richGroup()
	if !groupSaved(a, b) {
		t.Error("equal groups differ")
	}
	b.PolicyMaxUpload++
	if groupSaved(a, b) {
		t.Error("a policy value differs")
	}
	b = richGroup()
	b.Note = "x"
	if groupSaved(a, b) {
		t.Error("the note differs")
	}
	b = richGroup()
	softether.SetGroupPolicy(&b, nil)
	if groupSaved(a, b) {
		t.Error("the policy is gone")
	}
	defer func() {
		if recover() == nil {
			t.Error("an unknown group tab does not panic")
		}
	}()
	groupTabOf("nope")
}
