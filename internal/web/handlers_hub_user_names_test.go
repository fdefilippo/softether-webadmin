// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// spacedEnv has two users whose names differ only by the spaces around them:
// the server validates a trimmed copy of a name but stores it as it was sent
// (IsUserName), so " spaced " and "spaced" are two users.
func spacedEnv(t *testing.T) (*env, *browser) {
	t.Helper()
	e, server, _ := usersEnv(t)
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: " spaced ", Note: "original spaced", AuthType: rpcapi.UserAuthTypeAnonymous})
	e.fake.AddUser("HQ", rpcapi.SetUser{Name: "spaced", Note: "plain", AuthType: rpcapi.UserAuthTypeAnonymous})
	return e, server
}

// wantNotes checks the notes of the two users.
func wantNotes(t *testing.T, e *env, spaced, plain string) {
	t.Helper()
	a, ok1 := e.fake.User("HQ", " spaced ")
	b, ok2 := e.fake.User("HQ", "spaced")
	if !ok1 || !ok2 || a.Note != spaced || b.Note != plain {
		t.Errorf(`" spaced ": %v %q, "spaced": %v %q; want %q and %q`, ok1, a.Note, ok2, b.Note, spaced, plain)
	}
}

func TestHubUserSpacedName(t *testing.T) {
	t.Run("page", func(t *testing.T) {
		_, server := spacedEnv(t)
		r := server.get(userURL("/hub/user", "HQ", " spaced "))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `name="user" value=" spaced "`, "original spaced")
	})
	t.Run("general", func(t *testing.T) {
		e, server := spacedEnv(t)
		r := server.post("/hub/user", generalForm(server, " spaced ", "realname", "", "note", "changed", "usergroup", "", "expire", "never"))
		wantRedirect(t, r, savedURL(" spaced "))
		wantNotes(t, e, "changed", "plain")
		wantAudit(t, e, `"action":"hub_user_saved"`, `"object":" spaced "`)
	})
	t.Run("authentication", func(t *testing.T) {
		e, server := spacedEnv(t)
		wantRedirect(t, authPost(server, " spaced ", nil, "auth", "radius", "radius_user", "ext"), authSaved(" spaced "))
		a, _ := e.fake.User("HQ", " spaced ")
		b, _ := e.fake.User("HQ", "spaced")
		if a.AuthType != rpcapi.UserAuthTypeRadius || b.AuthType != rpcapi.UserAuthTypeAnonymous {
			t.Errorf(`types: " spaced " %v, "spaced" %v`, a.AuthType, b.AuthType)
		}
	})
	t.Run("policy", func(t *testing.T) {
		e, server := spacedEnv(t)
		wantRedirect(t, server.post("/hub/user/policy", userPolicyPost(server, " spaced ", "policy_MaxConnection", "8")), policySaved(" spaced "))
		a, _ := e.fake.User("HQ", " spaced ")
		b, _ := e.fake.User("HQ", "spaced")
		if !a.UsePolicy || a.PolicyMaxConnection != 8 || b.UsePolicy {
			t.Errorf(`policies: " spaced " %v %d, "spaced" %v`, a.UsePolicy, a.PolicyMaxConnection, b.UsePolicy)
		}
	})
	t.Run("delete", func(t *testing.T) {
		e, server := spacedEnv(t)
		r := server.post("/hub/users/delete", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "user": {" spaced "}})
		wantBody(t, r, `name="user" value=" spaced "`)
		server.post("/hub/users/delete", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "user": {" spaced "}, "confirm": {"yes"}})
		if _, ok := e.fake.User("HQ", " spaced "); ok {
			t.Error(`" spaced " not deleted`)
		}
		if _, ok := e.fake.User("HQ", "spaced"); !ok {
			t.Error(`"spaced" deleted instead`)
		}
	})
	t.Run("member", func(t *testing.T) {
		e, server := spacedEnv(t)
		r := server.post("/hub/group/members", membersForm(server, "staff", "add", " spaced "))
		if r.Code != http.StatusSeeOther {
			t.Fatalf("add: code %d\n%s", r.Code, r.Body.String())
		}
		a, _ := e.fake.User("HQ", " spaced ")
		b, _ := e.fake.User("HQ", "spaced")
		if a.GroupName != "staff" || b.GroupName != "" {
			t.Errorf(`groups after add: " spaced " %q, "spaced" %q`, a.GroupName, b.GroupName)
		}
		if members, _ := membersOf(t, server.get(groupURL("/hub/group/members", "HQ", "staff")).Body.String()); !slices.Contains(members, " spaced ") {
			t.Errorf("members page lacks %q", html.EscapeString(" spaced "))
		}
		if r := server.post("/hub/group/members", membersForm(server, "staff", "remove", " spaced ")); r.Code != http.StatusSeeOther {
			t.Fatalf("remove: code %d\n%s", r.Code, r.Body.String())
		}
		if a, _ := e.fake.User("HQ", " spaced "); a.GroupName != "" {
			t.Errorf(`" spaced " still in %q`, a.GroupName)
		}
	})
	t.Run("only the spaced user", func(t *testing.T) {
		// Without "spaced", the page of " spaced " is still its page, not
		// "no such user".
		e, server, _ := usersEnv(t)
		e.fake.AddUser("HQ", rpcapi.SetUser{Name: " lonely ", AuthType: rpcapi.UserAuthTypeAnonymous})
		if r := server.get(userURL("/hub/user", "HQ", " lonely ")); r.Code != http.StatusOK {
			t.Errorf("code %d", r.Code)
		}
	})
	t.Run("names that cannot be users", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		n := e.fake.Requests()
		for _, bad := range []string{"   ", " Cascade ", " a/b "} {
			if r := server.get(userURL("/hub/user", "HQ", bad)); r.Code != http.StatusBadRequest {
				t.Errorf("user %q: code %d", bad, r.Code)
			}
		}
		if got := e.fake.Requests() - n; got != 0 {
			t.Errorf("%d requests to the server", got)
		}
	})
}
