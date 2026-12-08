// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// emoji is a character outside the Basic Multilingual Plane: the server's
// UTF-8 decoder (Utf8ToUni) knows sequences of three bytes at most, so it
// corrupts the text and cuts what follows.
const emoji = "alice\U0001F600@example.org"

func TestUserTextKeyNonBMP(t *testing.T) {
	for v, want := range map[string]string{
		emoji:        "hubuser.text_nonbmp",
		"\U00010000": "hubuser.text_nonbmp",
		"caffè ☕ �":  "",
		"￿":          "",
	} {
		if got := userTextKey(v); got != want {
			t.Errorf("userTextKey(%q) = %q, want %q", v, got, want)
		}
	}
}

func TestHubUserNonBMP(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		n := e.fake.MethodCount("CreateUser")
		r := userPost(server, nil, "auth", "radius", "radius_user", emoji)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "radius_user", e.tr("hubuser.text_nonbmp"))
		if e.fake.MethodCount("CreateUser") != n {
			t.Error("CreateUser called")
		}
	})
	t.Run("authentication", func(t *testing.T) {
		e, server := richAuthEnv(t)
		n := e.fake.MethodCount("SetUser")
		for _, kv := range [][]string{
			{"auth", "radius", "radius_user", emoji},
			{"auth", "nt", "nt_user", emoji},
			{"auth", "rootcert", "cn", emoji},
		} {
			r := authPost(server, "rich", nil, kv...)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("%v: code %d", kv, r.Code)
			}
			wantFieldError(t, r, kv[2], e.tr("hubuser.text_nonbmp"))
		}
		if e.fake.MethodCount("SetUser") != n {
			t.Error("SetUser called")
		}
	})
	t.Run("general", func(t *testing.T) {
		e, server, _ := richEnv(t)
		n := e.fake.MethodCount("SetUser")
		r := server.post("/hub/user", generalForm(server, "rich", "note", emoji))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "note", e.tr("hubuser.text_nonbmp"))
		if e.fake.MethodCount("SetUser") != n {
			t.Error("SetUser called")
		}
	})
	t.Run("group", func(t *testing.T) {
		e, server, _ := groupsEnv(t)
		n := e.fake.MethodCount("SetGroup")
		r := server.post("/hub/group", groupGeneralForm(server, richGroup().Name, "realname", emoji))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "realname", e.tr("hubuser.text_nonbmp"))
		if e.fake.MethodCount("SetGroup") != n {
			t.Error("SetGroup called")
		}
	})
}

// richAuthEnv is richEnv for the Authentication tab.
func richAuthEnv(t *testing.T) (*env, *browser) {
	t.Helper()
	e, server, _ := richEnv(t)
	return e, server
}

func TestUserSavedAuth(t *testing.T) {
	// What the read back of the Authentication tab compares: the texts of
	// the type, and the serial as the server keeps it (no leading zeros).
	for _, c := range []struct {
		name      string
		want, got rpcapi.SetUser
		saved     bool
	}{
		{"radius same", rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRadius, RadiusUsername: "ext"}, rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRadius, RadiusUsername: "ext"}, true},
		{"radius changed", rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRadius, RadiusUsername: "bob\U0001F600"}, rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRadius, RadiusUsername: "bobߘ"}, false},
		{"nt changed", rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeNTDomain, NtUsername: "a"}, rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeNTDomain, NtUsername: "b"}, false},
		{"cn changed", rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRootCert, CommonName: "a"}, rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRootCert, CommonName: "b"}, false},
		{"serial changed", rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRootCert, Serial: []byte{1}}, rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRootCert, Serial: []byte{2}}, false},
		{"serial leading zeros", rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRootCert, CommonName: "a", Serial: []byte{0, 0, 1}}, rpcapi.SetUser{AuthType: rpcapi.UserAuthTypeRootCert, CommonName: "a", Serial: []byte{1}}, true},
		// The texts of another type are not the user's: the server drops them.
		{"radius text on a password user", rpcapi.SetUser{AuthType: rpcapi.UserAuthTypePassword, RadiusUsername: "x"}, rpcapi.SetUser{AuthType: rpcapi.UserAuthTypePassword}, true},
	} {
		if got := userSaved(c.want, c.got); got != c.saved {
			t.Errorf("%s: userSaved = %v, want %v", c.name, got, c.saved)
		}
	}
}
