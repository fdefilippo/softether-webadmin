// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// userPolicyPost is the Security Policy tab as the browser sends it: with
// use_policy, the 38 items as the form of a policy with every default shows
// them (the boxes that are off absent), kv changes them; a "-" value removes
// the field.
func userPolicyPost(b *browser, user string, kv ...string) url.Values {
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "user": {user}, "use_policy": {"1"}}
	for name, n := range softether.DefaultPolicy() {
		it, _ := policyItem(name)
		switch {
		case it.Numeric:
			v.Set(policyField(name), strconv.FormatUint(uint64(n), 10))
		case n == 1:
			v.Set(policyField(name), "1")
		}
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "-" {
			v.Del(kv[i])
		} else {
			v.Set(kv[i], kv[i+1])
		}
	}
	return v
}

func policySaved(user string) string {
	return withNotice(userURL("/hub/user/policy", "HQ", user), "hubuser.saved")
}

func TestUserPolicyGroups(t *testing.T) {
	if len(userPolicyGroups) != 4 {
		t.Fatalf("%d groups", len(userPolicyGroups))
	}
	seen := map[string]string{}
	var count int
	for _, g := range userPolicyGroups {
		for _, p := range g.Policies {
			count++
			if other, dup := seen[p.Name]; dup {
				t.Errorf("%s is in %s and %s", p.Name, other, g.Title)
			}
			seen[p.Name] = g.Title
		}
	}
	for _, p := range softether.Policies {
		if seen[p.Name] == "" {
			t.Errorf("%s is in no group", p.Name)
		}
	}
	if count != len(softether.Policies) || count != 38 {
		t.Errorf("%d policies in the groups", count)
	}
	// The cascade groups are parts of these, with the same titles.
	titles := map[string]bool{}
	for _, g := range userPolicyGroups {
		titles[g.Title] = true
	}
	for _, g := range policyGroups {
		if !titles[g.Title] {
			t.Errorf("cascade group %s", g.Title)
		}
	}
}

func TestPolicyCatalog(t *testing.T) {
	e, _ := listenerBrowser(t)
	for _, lang := range []string{"en", "it"} {
		seen := map[string]string{}
		for _, p := range softether.Policies {
			for _, key := range []string{"policy." + p.Name, "policy." + p.Name + "_help"} {
				text := e.cat[lang][key]
				if strings.TrimSpace(text) == "" {
					t.Errorf("%s: no %s", lang, key)
				}
				if other, dup := seen[text]; dup {
					t.Errorf("%s: %s and %s have the same text", lang, key, other)
				}
				seen[text] = key
			}
			if len(e.cat[lang]["policy."+p.Name+"_help"]) <= len(e.cat[lang]["policy."+p.Name]) {
				t.Errorf("%s %s: the explanation is not longer than the name", lang, p.Name)
			}
		}
		for _, g := range userPolicyGroups {
			if e.cat[lang][g.Title] == "" {
				t.Errorf("%s: group %s", lang, g.Title)
			}
		}
		for key := range e.cat[lang] {
			if strings.HasPrefix(key, "cascades.pol_") && key != "cascades.pol_title" && key != "cascades.pol_note" {
				t.Errorf("%s: %s moved to policy.*", lang, key)
			}
		}
	}
}

func TestParsePolicy(t *testing.T) {
	e, server, _ := richEnv(t)
	parse := func(kv ...string) (softether.Policy, map[string]string) {
		r, _ := http.NewRequest("POST", "/hub/user/policy", nil)
		r.PostForm = userPolicyPost(server, "x", kv...)
		return e.srv.parsePolicy(r)
	}
	// The defaults: absent boxes are 0.
	p, errs := parse()
	if len(errs) != 0 || p["Access"] != 1 || p["MaxConnection"] != 32 || p["TimeOut"] != 20 || p["NoBridge"] != 0 || len(p) != 38 {
		t.Errorf("defaults: %v %v", p, errs)
	}
	// A box is 1 or absent; an empty omittable number is 0.
	p, errs = parse("policy_NoBridge", "1", "policy_MaxUpload", "", "policy_VLanId", " 4095 ", "policy_Access", "-")
	if len(errs) != 0 || p["NoBridge"] != 1 || p["MaxUpload"] != 0 || p["VLanId"] != 4095 || p["Access"] != 0 {
		t.Errorf("%v %v", p, errs)
	}
	// Each limit, on both sides.
	for _, tc := range []struct {
		field, value string
		ok           bool
	}{
		{"policy_MaxConnection", "1", true}, {"policy_MaxConnection", "32", true}, {"policy_MaxConnection", "0", false}, {"policy_MaxConnection", "33", false},
		{"policy_MaxConnection", "", false}, {"policy_TimeOut", "5", true}, {"policy_TimeOut", "60", true}, {"policy_TimeOut", "4", false},
		{"policy_TimeOut", "61", false}, {"policy_TimeOut", "", false}, {"policy_MaxMac", "65535", true}, {"policy_MaxMac", "65536", false},
		{"policy_MultiLogins", "65536", false}, {"policy_MaxUpload", "4294967295", true}, {"policy_MaxUpload", "4294967296", false},
		{"policy_AutoDisconnect", "4294967295", true}, {"policy_AutoDisconnect", "-1", false}, {"policy_VLanId", "4096", false},
		{"policy_MaxIPv6", "abc", false}, {"policy_MaxIP", "+5", false}, {"policy_MaxDownload", "1.5", false},
	} {
		_, errs := parse(tc.field, tc.value)
		if got := len(errs) == 0; got != tc.ok {
			t.Errorf("%s=%q: errors %v", tc.field, tc.value, errs)
		}
		if !tc.ok && errs[tc.field] == "" {
			t.Errorf("%s=%q: error under another field %v", tc.field, tc.value, errs)
		}
	}
	// A box with another value, or two values, is an error under the box.
	if _, errs := parse("policy_NoBridge", "yes"); errs["policy_NoBridge"] == "" {
		t.Errorf("box yes: %v", errs)
	}
}

func TestHubUserPolicy(t *testing.T) {
	e, server, _ := richEnv(t)
	t.Run("page", func(t *testing.T) {
		r := server.get("/hub/user/policy?hub=HQ&user=rich")
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		for _, p := range softether.Policies {
			tag := inputTag(t, body, "policy_"+p.Name)
			if p.Numeric != strings.Contains(tag, `inputmode="numeric"`) {
				t.Errorf("%s: %s", p.Name, tag)
			}
			if !p.Numeric && !strings.Contains(tag, `type="checkbox"`) {
				t.Errorf("%s is not a check box: %s", p.Name, tag)
			}
		}
		if tag := inputTag(t, body, "use_policy"); !strings.Contains(tag, " checked") {
			t.Errorf("use_policy: %s", tag)
		}
		if tag := inputTag(t, body, "policy_MaxConnection"); !strings.Contains(tag, `value="4"`) {
			t.Errorf("MaxConnection: %s", tag)
		}
		if tag := inputTag(t, body, "policy_Access"); !strings.Contains(tag, " checked") {
			t.Errorf("Access: %s", tag)
		}
		if tag := inputTag(t, body, "policy_NoBridge"); strings.Contains(tag, " checked") {
			t.Errorf("NoBridge: %s", tag)
		}
		wantBody(t, r, e.tr("policy.precedence"), `action="/hub/user/policy"`, `name="user" value="rich"`, e.tr("policy.group_access"), e.tr("policy.MaxConnection"))
		if tag := tabTag(body, html.EscapeString(userURL("/hub/user/policy", "HQ", "rich"))); !strings.Contains(tag, `aria-current="page"`) {
			t.Errorf("tab: %q", tag)
		}
		if strings.Contains(body, "!policy.") || strings.Contains(body, "!hubuser.") {
			t.Error("a catalog key is missing")
		}
	})
	t.Run("a user with no policy shows the defaults, off", func(t *testing.T) {
		body := server.get("/hub/user/policy?hub=HQ&user=bob").Body.String()
		if tag := inputTag(t, body, "use_policy"); strings.Contains(tag, " checked") {
			t.Errorf("use_policy: %s", tag)
		}
		for name, v := range map[string]string{"MaxConnection": "32", "TimeOut": "20", "MaxUpload": "0"} {
			if tag := inputTag(t, body, "policy_"+name); !strings.Contains(tag, `value="`+v+`"`) {
				t.Errorf("%s: %s", name, tag)
			}
		}
		if tag := inputTag(t, body, "policy_Access"); !strings.Contains(tag, " checked") {
			t.Errorf("Access: %s", tag)
		}
	})
	t.Run("turn on", func(t *testing.T) {
		before, _ := e.fake.User("HQ", "bob")
		r := server.post("/hub/user/policy", userPolicyPost(server, "bob", "policy_MaxUpload", "7654321", "policy_NoBridge", "1", "policy_TimeOut", "30"))
		wantRedirect(t, r, policySaved("bob"))
		m := sentUser(t, e)
		for key, want := range map[string]string{
			"UsePolicy_bool": "true", "policy:Ver3_bool": "true", "policy:Access_bool": "true", "policy:NoBridge_bool": "true",
			"policy:MaxConnection_u32": "32", "policy:TimeOut_u32": "30", "policy:MaxUpload_u32": "7654321", "policy:NoRouting_bool": "false",
		} {
			if got := jsonString(t, m, key); got != want {
				t.Errorf("%s = %s, want %s", key, got, want)
			}
		}
		after, _ := e.fake.User("HQ", "bob")
		if !after.UsePolicy || !after.PolicyVer3 || after.PolicyMaxUpload != 7654321 || after.Note != before.Note || after.Realname != before.Realname || after.AuthType != before.AuthType {
			t.Errorf("user after: %+v", after)
		}
		wantBody(t, server.get(strings.TrimPrefix(policySaved("bob"), "")), e.tr("hubuser.saved"))
		wantAudit(t, e, `"action":"hub_user_saved"`, `"object":"bob"`, `"detail":"policy"`, `"method":"SetUser"`, `"result":"ok"`)
		if strings.Contains(e.audit.String(), "7654321") || strings.Contains(e.audit.String(), "MaxUpload") {
			t.Errorf("policy values in the audit\n%s", e.audit.String())
		}
	})
	t.Run("the rest of the user stays", func(t *testing.T) {
		before, _ := e.fake.User("HQ", "rich")
		wantRedirect(t, server.post("/hub/user/policy", userPolicyPost(server, "RICH", "policy_MaxConnection", "8")), policySaved("rich"))
		m := sentUser(t, e)
		for key, want := range map[string]string{
			"CommonName_utf": `"cn.example"`, "GroupName_str": `"staff"`, "Note_utf": `"old note"`, "Realname_utf": `"Rich User"`,
			"ExpireTime_dt": `"2027-03-04T05:06:00.000Z"`, "Name_str": `"rich"`, "policy:MaxConnection_u32": "8",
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
		after, _ := e.fake.User("HQ", "rich")
		if got := bytesOf(t, m, "Serial_bin"); string(got) != string(before.Serial) {
			t.Errorf("Serial %x", got)
		}
		if string(after.NtLmSecureHash) != string(before.NtLmSecureHash) || after.PolicyMaxConnection != 8 {
			t.Errorf("user after: %+v", after)
		}
	})
	t.Run("a user with no password stays with none", func(t *testing.T) {
		e.fake.AddUser("HQ", rpcapi.SetUser{Name: "nopw", AuthType: rpcapi.UserAuthTypePassword})
		wantRedirect(t, server.post("/hub/user/policy", userPolicyPost(server, "nopw")), policySaved("nopw"))
		if _, ok := sentUser(t, e)["Auth_Password_str"]; ok {
			t.Error("a user with no password got one")
		}
		if u, _ := e.fake.User("HQ", "nopw"); !allZero(u.HashedKey) || !u.UsePolicy {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("a value out of its range, a number left empty", func(t *testing.T) {
		n := e.fake.MethodCount("SetUser")
		r := server.post("/hub/user/policy", userPolicyPost(server, "rich", "policy_MaxConnection", "33", "policy_TimeOut", "", "policy_MaxMac", "70000"))
		if r.Code != 400 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "policy_MaxConnection", e.tr("policy.number_bad", 1, 32))
		wantFieldError(t, r, "policy_TimeOut", e.tr("policy.number_bad", 5, 60))
		wantFieldError(t, r, "policy_MaxMac", e.tr("policy.number_bad_zero", 1, 65535))
		// What was typed is shown again.
		if tag := inputTag(t, r.Body.String(), "policy_MaxConnection"); !strings.Contains(tag, `value="33"`) {
			t.Errorf("MaxConnection: %s", tag)
		}
		if tag := inputTag(t, r.Body.String(), "use_policy"); !strings.Contains(tag, " checked") {
			t.Errorf("use_policy: %s", tag)
		}
		if e.fake.MethodCount("SetUser") != n {
			t.Error("SetUser was called")
		}
	})
	t.Run("a bad form", func(t *testing.T) {
		n := e.fake.MethodCount("SetUser")
		v := userPolicyPost(server, "rich")
		v.Add("use_policy", "1")
		if r := server.post("/hub/user/policy", v); r.Code != 400 {
			t.Errorf("two use_policy: %d", r.Code)
		}
		v = userPolicyPost(server, "rich", "use_policy", "yes")
		if r := server.post("/hub/user/policy", v); r.Code != 400 {
			t.Errorf("use_policy=yes: %d", r.Code)
		}
		if e.fake.MethodCount("SetUser") != n {
			t.Error("SetUser was called")
		}
	})
	t.Run("turn off", func(t *testing.T) {
		before, _ := e.fake.User("HQ", "rich")
		v := userPolicyPost(server, "rich")
		v.Del("use_policy")
		wantRedirect(t, server.post("/hub/user/policy", v), policySaved("rich"))
		m := sentUser(t, e)
		if got := jsonString(t, m, "UsePolicy_bool"); got != "false" {
			t.Errorf("UsePolicy_bool = %s", got)
		}
		for _, k := range []string{"policy:Access_bool", "policy:Ver3_bool"} {
			if got := jsonString(t, m, k); got != "false" {
				t.Errorf("%s = %s", k, got)
			}
		}
		after, _ := e.fake.User("HQ", "rich")
		if after.UsePolicy || after.PolicyAccess || after.Note != before.Note || after.GroupName != "staff" || string(after.HashedKey) != string(before.HashedKey) {
			t.Errorf("user after: %+v", after)
		}
		// With the box off, the numbers are not read: an empty one does not stop it.
		v.Set("policy_TimeOut", "")
		wantRedirect(t, server.post("/hub/user/policy", v), policySaved("rich"))
	})
	t.Run("not applied", func(t *testing.T) {
		e.fake.ReplyOnce("SetUser", nil)
		wantRedirect(t, server.post("/hub/user/policy", userPolicyPost(server, "bob", "policy_MaxConnection", "9")),
			withNotice(userURL("/hub/user/policy", "HQ", "bob"), "hubuser.not_applied"))
		wantBody(t, server.get(withNotice(userURL("/hub/user/policy", "HQ", "bob"), "hubuser.not_applied")), e.tr("hubuser.not_applied"), `class="alert warn"`)
	})
	t.Run("gone", func(t *testing.T) {
		e.fake.RefuseOnce("SetUser", 29)
		r := server.post("/hub/user/policy", userPolicyPost(server, "bob"))
		if r.Code != http.StatusNotFound {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubuser.not_found"))
	})
}

// A policy the server has with a value out of its range is shown, and
// reported under its field (the server does not check).
func TestHubUserPolicyOutOfRange(t *testing.T) {
	e, server, _ := richEnv(t)
	u, _ := e.fake.User("HQ", "rich")
	u.PolicyMaxConnection, u.PolicyVLanId = 99999, 9999
	e.fake.AddUser("HQ", u)
	r := server.get("/hub/user/policy?hub=HQ&user=rich")
	if r.Code != 200 {
		t.Fatalf("%d", r.Code)
	}
	wantFieldError(t, r, "policy_MaxConnection", e.tr("policy.number_bad", 1, 32))
	wantFieldError(t, r, "policy_VLanId", e.tr("policy.number_bad_vlan", 1, 4095))
	if tag := inputTag(t, r.Body.String(), "policy_MaxConnection"); !strings.Contains(tag, `value="99999"`) {
		t.Errorf("MaxConnection: %s", tag)
	}
	if strings.Contains(r.Body.String(), `id="policy_TimeOut-e"`) {
		t.Error("an error under a field that is fine")
	}
}

func TestHubUserPolicyOverrides(t *testing.T) {
	e, server, hub := richEnv(t)
	notes := regexp.MustCompile(`id="policy_[A-Za-z0-9]+-o"`)
	for _, who := range []struct {
		name string
		b    *browser
	}{{"server", server}, {"hub", hub}} {
		t.Run(who.name, func(t *testing.T) {
			e.fake.SetHubAdminOption("HQ", "max_bitrates_upload", 0)
			e.fake.SetHubAdminOption("HQ", "deny_bridge", 0)
			if n := notes.FindAllString(who.b.get("/hub/user/policy?hub=HQ&user=rich").Body.String(), -1); len(n) != 0 {
				t.Errorf("notes without options: %v", n)
			}
			e.fake.SetHubAdminOption("HQ", "max_bitrates_upload", 1000000)
			e.fake.SetHubAdminOption("HQ", "deny_bridge", 1)
			r := who.b.get("/hub/user/policy?hub=HQ&user=rich")
			if r.Code != 200 {
				t.Fatalf("%d", r.Code)
			}
			body := r.Body.String()
			up := e.tr("policy.override_cap", "max_bitrates_upload", 1000000)
			br := e.tr("policy.override_force", "deny_bridge")
			if !strings.Contains(up, "1000000") || !strings.Contains(up, "max_bitrates_upload") || !strings.Contains(br, "deny_bridge") {
				t.Fatalf("notes: %q %q", up, br)
			}
			if !strings.Contains(body, `id="policy_MaxUpload-o">`+html.EscapeString(up)) || !strings.Contains(body, `id="policy_NoBridge-o">`+html.EscapeString(br)) {
				t.Errorf("notes are not next to their fields: %v", notes.FindAllString(body, -1))
			}
			if n := notes.FindAllString(body, -1); len(n) != 2 {
				t.Errorf("notes %v", n)
			}
			// The notes block nothing: the value is accepted.
			wantRedirect(t, who.b.post("/hub/user/policy", userPolicyPost(who.b, "rich", "policy_NoBridge", "1", "policy_MaxUpload", "0")), policySaved("rich"))
		})
	}
	// The other four options.
	for opt, name := range map[string]string{"deny_qos": "NoQoS", "deny_routing": "NoRouting", "max_bitrates_download": "MaxDownload", "max_multilogins_per_user": "MultiLogins"} {
		e.fake.SetHubAdminOption("HQ", opt, 5)
		if body := server.get("/hub/user/policy?hub=HQ&user=rich").Body.String(); !strings.Contains(body, `id="policy_`+name+`-o"`) {
			t.Errorf("%s: no note for %s", opt, name)
		}
		e.fake.SetHubAdminOption("HQ", opt, 0)
	}
	// A note on the page shown again after an error.
	e.fake.SetHubAdminOption("HQ", "deny_bridge", 1)
	r := server.post("/hub/user/policy", userPolicyPost(server, "rich", "policy_MaxConnection", "99"))
	if r.Code != 400 || !strings.Contains(r.Body.String(), `id="policy_NoBridge-o"`) {
		t.Errorf("after an error: %d", r.Code)
	}
}

func TestHubUserPolicyFromGroup(t *testing.T) {
	e, server, _ := richEnv(t)
	e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: "ops", UsePolicy: true, PolicyAccess: true})
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "erin", GroupName: "OPS", AuthType: rpcapi.UserAuthTypeAnonymous})
	link := `href="` + html.EscapeString(groupURL("/hub/group/policy", "HQ", "ops")) + `"`
	if !strings.Contains(link, "/hub/group/policy?group=ops&amp;hub=HQ") {
		t.Fatalf("link %s", link)
	}
	r := server.get("/hub/user/policy?hub=HQ&user=erin")
	wantBody(t, r, link, "<bdi>ops</bdi>")
	// Own policy: no note. A group with no policy: none either. No group: none.
	for user, why := range map[string]string{"rich": "own policy", "alice": "group without policy", "bob": "no group"} {
		if body := server.get("/hub/user/policy?hub=HQ&user=" + user).Body.String(); strings.Contains(body, "/hub/group/policy") {
			t.Errorf("%s: a note", why)
		}
	}
	// The page shown again after an error keeps the note and its link.
	r = server.post("/hub/user/policy", userPolicyPost(server, "erin", "policy_MaxConnection", "99"))
	if r.Code != 400 {
		t.Fatalf("after an error: %d", r.Code)
	}
	wantBody(t, r, link, "<bdi>ops</bdi>")
	// ... and none when the user has a policy of its own.
	if r := server.post("/hub/user/policy", userPolicyPost(server, "rich", "policy_MaxConnection", "99")); r.Code != 400 || strings.Contains(r.Body.String(), "/hub/group/policy") {
		t.Errorf("own policy after an error: %d", r.Code)
	}
	// A group that is gone since the user was read is no note, not an error.
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "frank", GroupName: "ghost", AuthType: rpcapi.UserAuthTypeAnonymous})
	if r := server.get("/hub/user/policy?hub=HQ&user=frank"); r.Code != 200 || strings.Contains(r.Body.String(), "/hub/group/policy") {
		t.Errorf("ghost group: %d", r.Code)
	}
}

func TestHubUserPolicyReadOnly(t *testing.T) {
	e, _, hub := richEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_change_users", 1)
	r := hub.get("/hub/user/policy?user=rich")
	if r.Code != 200 {
		t.Fatalf("%d", r.Code)
	}
	wantBody(t, r, e.tr("hub.blocked_by", "no_change_users"), `<fieldset class="stack" disabled>`)
	// The page's own fieldset and the partial's: two of them are disabled.
	if n := strings.Count(r.Body.String(), `<fieldset class="stack" disabled>`); n != 2 {
		t.Errorf("%d disabled fieldsets, want 2", n)
	}
	n := e.fake.MethodCount("SetUser")
	r = hub.post("/hub/user/policy", userPolicyPost(hub, "rich"))
	if r.Code != http.StatusForbidden {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	if e.fake.MethodCount("SetUser") != n {
		t.Error("SetUser called")
	}
}

// userSaved compares the policy too: a server that took the call and kept
// other values says so.
func TestUserSavedPolicy(t *testing.T) {
	a := rpcapi.SetUser{Name: "u"}
	softether.SetUserPolicy(&a, softether.DefaultPolicy())
	b := a
	if !userSaved(a, b) {
		t.Error("equal users")
	}
	p, _ := softether.UserPolicy(b)
	p["MaxUpload"] = 5
	softether.SetUserPolicy(&b, p)
	if userSaved(a, b) {
		t.Error("another MaxUpload")
	}
	softether.SetUserPolicy(&b, nil)
	if userSaved(a, b) {
		t.Error("no policy")
	}
	softether.SetUserPolicy(&a, nil)
	if !userSaved(a, b) {
		t.Error("no policy on both")
	}
}

// policyPage gives the partial a policyForm as a page's data does.
type policyPage struct{ form policyForm }

func (p policyPage) PolicyForm() policyForm { return p.form }

// The partial honours policyForm.Disabled on its own, whatever the page around
// it does (Task 9 reuses it for groups).
func TestPolicyFieldsDisabled(t *testing.T) {
	layout, err := fs.ReadFile(assetsFS, "assets/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	partial, err := fs.ReadFile(assetsFS, "assets/templates/_policy.html")
	if err != nil {
		t.Fatal(err)
	}
	tpls := fstest.MapFS{
		"layout.html":  {Data: layout},
		"_policy.html": {Data: partial},
		"p.html":       {Data: []byte(`{{define "content"}}{{template "policy_fields" .}}{{end}}`)},
	}
	sub, _ := fs.Sub(assetsFS, "assets/i18n")
	cat, err := LoadCatalogs(sub)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(cat, tpls)
	if err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []bool{false, true} {
		form := policyForm{Groups: userPolicyGroups, Input: policyInputOf(softether.DefaultPolicy()), Errors: map[string]string{}, Disabled: disabled}
		rec := httptest.NewRecorder()
		r.Page(rec, httptest.NewRequest("GET", "/x", nil), "p", policyPage{form})
		body := rec.Body.String()
		if rec.Code != 200 {
			t.Fatalf("%d", rec.Code)
		}
		if got := strings.Count(body, `<fieldset class="stack" disabled>`); got != map[bool]int{false: 0, true: 1}[disabled] {
			t.Errorf("Disabled=%v: %d disabled fieldsets", disabled, got)
		}
		if got := strings.Count(body, "<fieldset"); got != 1 {
			t.Errorf("Disabled=%v: %d fieldsets", disabled, got)
		}
	}
}
