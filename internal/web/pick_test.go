// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func pickValues(a pickAnswer) []string {
	var out []string
	for _, it := range a.Items {
		out = append(out, it.Value)
	}
	return out
}

func items(names ...string) []pickItem {
	var out []pickItem
	for _, n := range names {
		out = append(out, pickItem{Value: n, Label: n})
	}
	return out
}

func TestPickSearchThreshold(t *testing.T) {
	if pickSearch(20) {
		t.Error("20 names: want a menu")
	}
	if !pickSearch(21) {
		t.Error("21 names: want a search field")
	}
}

func TestPickMatch(t *testing.T) {
	list := items("Mario", "anna", "Marianna", "giovanna", "Àlberto", "bob")
	for _, tc := range []struct {
		q    string
		want []string
	}{
		{"an", nil},     // too short
		{"  an  ", nil}, // the spaces do not count
		{"ANN", []string{"anna", "giovanna", "Marianna"}}, // the prefix first, then by name
		{"mar", []string{"Marianna", "Mario"}},
		{"àlb", []string{"Àlberto"}}, // three runes, more bytes; case folded
		{"zzz", nil},
	} {
		got := pickMatch(list, tc.q)
		if !slices.Equal(pickValues(got), tc.want) || got.More {
			t.Errorf("%q: got %v (more %v), want %v", tc.q, pickValues(got), got.More, tc.want)
		}
		if got.Items == nil {
			t.Errorf("%q: items nil, want an empty list in the JSON", tc.q)
		}
	}
	var many []string
	for i := range pickMax + 5 {
		many = append(many, fmt.Sprintf("user%02d", i))
	}
	got := pickMatch(items(many...), "user")
	if len(got.Items) != pickMax || !got.More {
		t.Errorf("many: %d items, more %v; want %d and more", len(got.Items), got.More, pickMax)
	}
}

func TestNewPickOptions(t *testing.T) {
	v := View{}
	p, err := newPick(v, "usergroup", "staff", "/x", "empty", "None", "also", "-", "No group", "hint", "usergroup-h", "required", true)
	if err != nil {
		t.Fatal(err)
	}
	if p.Empty != "None" || p.Hint != "usergroup-h" || !p.Required || len(p.Also) != 1 || p.Also[0] != (pickItem{"-", "No group"}) {
		t.Errorf("got %+v", p)
	}
	if got := p.DescribedBy(); got != "usergroup-h usergroup-pick" {
		t.Errorf("described by %q", got)
	}
	p.Err = "bad"
	if got := p.DescribedBy(); got != "usergroup-e" {
		t.Errorf("with an error, described by %q", got)
	}
	for _, opts := range [][]any{{"nope", "x"}, {"empty"}, {"empty", 3}, {"required", "yes"}, {"also", "-"}} {
		if _, err := newPick(v, "f", "", "/x", opts...); err == nil {
			t.Errorf("%v: want an error", opts)
		}
	}
}

// manyEnv is usersEnv with pickLimit+1 more groups and users in HQ: "team01"
// and on, "user01" and on (user01 in the group staff).
func manyEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = usersEnv(t)
	for i := 1; i <= pickLimit+1; i++ {
		e.fake.AddGroup("HQ", rpcapi.SetGroup{Name: fmt.Sprintf("team%02d", i)})
		u := rpcapi.SetUser{Name: fmt.Sprintf("user%02d", i), AuthType: rpcapi.UserAuthTypePassword}
		if i == 1 {
			u.GroupName = "staff"
		}
		e.fake.AddUser("HQ", u)
	}
	return e, server, hub
}

func pickJSON(t *testing.T, r *httptest.ResponseRecorder) pickAnswer {
	t.Helper()
	if r.Code != 200 {
		t.Fatalf("status %d: %s", r.Code, r.Body)
	}
	if ct := r.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
	var a pickAnswer
	if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestHubPick(t *testing.T) {
	e, server, hub := manyEnv(t)
	q := func(kv ...string) string {
		v := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return "/hub/pick?" + v.Encode()
	}
	got := pickJSON(t, server.get(q("hub", "HQ", "kind", "groups", "q", "TEAM0")))
	if len(got.Items) != 9 || got.Items[0].Value != "team01" || got.More {
		t.Errorf("groups: %+v", got)
	}
	got = pickJSON(t, hub.get(q("kind", "users", "q", "ali")))
	if !slices.Equal(pickValues(got), []string{"alice"}) {
		t.Errorf("users of the hub administrator: %v", pickValues(got))
	}
	// The users who are not in staff, with the group of those in another.
	got = pickJSON(t, server.get(q("hub", "HQ", "kind", "users", "not", "STAFF", "q", "ar")))
	if len(got.Items) != 0 {
		t.Errorf("two characters: %v", pickValues(got))
	}
	got = pickJSON(t, server.get(q("hub", "HQ", "kind", "users", "not", "STAFF", "q", "aro")))
	if len(got.Items) != 1 || got.Items[0].Value != "carol" || got.Items[0].Label != "carol ("+e.tr("hubgroup.add_in_group")+" blocked)" {
		t.Errorf("not in staff: %+v", got.Items)
	}
	got = pickJSON(t, server.get(q("hub", "HQ", "kind", "users", "not", "staff", "q", "user")))
	if slices.Contains(pickValues(got), "user01") || len(got.Items) != pickLimit {
		t.Errorf("user01 is in staff: %v", pickValues(got))
	}
	got = pickJSON(t, server.get(q("hub", "HQ", "kind", "users", "q", "user")))
	if !got.More || len(got.Items) != pickMax {
		t.Errorf("21 users: %d items, more %v", len(got.Items), got.More)
	}
	for _, bad := range []string{q("hub", "HQ", "kind", "hubs", "q", "abc"), q("hub", "HQ", "kind", "groups", "not", "x", "q", "abc"), q("hub", "HQ", "q", "abc")} {
		if r := server.get(bad); r.Code != 400 {
			t.Errorf("%s: %d, want 400", bad, r.Code)
		}
	}
	if r := hub.get(q("hub", "Branch", "kind", "users", "q", "abc")); r.Code != 403 {
		t.Errorf("another Hub for the hub administrator: %d, want 403", r.Code)
	}
	if r := server.get(q("hub", "Nowhere", "kind", "users", "q", "abc")); r.Code != 404 {
		t.Errorf("a Hub that is not there: %d, want 404", r.Code)
	}
}

func TestServerPick(t *testing.T) {
	_, server, hub := usersEnv(t)
	got := pickJSON(t, server.get("/server/pick?q=bra"))
	if !slices.Equal(pickValues(got), []string{"Branch"}) {
		t.Errorf("hubs: %v", pickValues(got))
	}
	if r := hub.get("/server/pick?q=bra"); r.Code == 200 {
		t.Errorf("hub administrator: %d", r.Code)
	}
}

// pickInput is the search field named name in body, "" when there is none.
func pickInput(body, name string) string {
	i := strings.Index(body, `<input class="input" type="text" id="`+name+`"`)
	if i < 0 {
		return ""
	}
	return body[i : i+strings.Index(body[i:], ">")+1]
}

func hasSelect(body, name string) bool {
	return strings.Contains(body, `<select class="input" id="`+name+`"`)
}

func TestPickPages(t *testing.T) {
	_, server, _ := usersEnv(t)
	// Few groups: the menus as before.
	body := server.get("/hub/user?hub=HQ&user=alice").Body.String()
	if !hasSelect(body, "usergroup") || pickInput(body, "usergroup") != "" {
		t.Fatal("a few groups: want the menu")
	}

	e, server, hub := manyEnv(t)
	body = server.get("/hub/user?hub=HQ&user=alice").Body.String()
	in := pickInput(body, "usergroup")
	if hasSelect(body, "usergroup") || in == "" {
		t.Fatalf("many groups: want the search field\n%s", body)
	}
	for _, want := range []string{`value="staff"`, `data-pick-url="/hub/pick?hub=HQ&amp;kind=groups"`, `placeholder="` + e.tr("hubuser.group_none") + `"`, `aria-describedby="usergroup-h usergroup-pick"`} {
		if !strings.Contains(in, want) {
			t.Errorf("usergroup: no %s in %s", want, in)
		}
	}
	if !strings.Contains(body, `id="usergroup-pick">`+html.EscapeString(e.tr("pick.hint"))+`<`) {
		t.Error("no hint of the search")
	}

	body = hub.get("/hub/users").Body.String()
	in = pickInput(body, "filter_group")
	if in == "" || !strings.Contains(body, `<li role="option" data-value="-" data-fixed>`+e.tr("hubusers.filter_none")+`</li>`) {
		t.Errorf("filter: want the search field with the No group choice\n%s", in)
	}

	body = server.get("/hub/group/members?hub=HQ&group=staff").Body.String()
	in = pickInput(body, "member")
	if in == "" || !strings.Contains(in, " required") || !strings.Contains(in, `data-pick-url="/hub/pick?hub=HQ&amp;kind=users&amp;not=staff"`) {
		t.Errorf("members: %s", in)
	}

	body = server.get("/hub/users/new?hub=HQ").Body.String()
	if pickInput(body, "usergroup") == "" {
		t.Error("new user: want the search field")
	}
}

func TestPickHubs(t *testing.T) {
	e, b := listenerBrowser(t)
	names := []string{"DEFAULT"}
	for i := 1; i <= pickLimit; i++ {
		names = append(names, fmt.Sprintf("site%02d", i))
	}
	e.fake.SetHubs(names...) // 21
	body := b.get("/server/protocols").Body.String()
	in := pickInput(body, "default_hub")
	if in == "" || hasSelect(body, "default_hub") || !strings.Contains(in, `data-pick-url="/server/pick"`) {
		t.Fatalf("protocols: want the search field: %q", in)
	}
	// A Hub typed that is not on the server: the field error, the value kept.
	off := [2]bool{false, false}
	r := b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "NOPE", "DEFAULT", ""))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "default_hub", e.tr("protocols.hub_unknown"))
	in = pickInput(r.Body.String(), "default_hub")
	if !strings.Contains(in, `value="NOPE"`) || !strings.Contains(in, `aria-invalid="true"`) || !strings.Contains(in, `aria-describedby="default_hub-e"`) {
		t.Errorf("unknown hub: %s", in)
	}
}
