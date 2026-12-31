// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// optRow is the row of the option name in the table of the page body, "" when
// the table has none.
func optRow(body, name string) string {
	for _, row := range strings.Split(body, "<tr>") {
		if strings.Contains(row, "<code><bdi>"+name+"</bdi></code>") {
			return row
		}
	}
	return ""
}

// knownAdminOptions are the Admin Options the fake knows now, as it lists
// them.
func knownAdminOptions(t *testing.T, e *env) []rpcapi.AdminOption {
	t.Helper()
	got, err := e.srv.d.API.GetDefaultHubAdminOptions(t.Context(), rpcCredServer(), rpcapi.RpcAdminOption{})
	if err != nil {
		t.Fatal(err)
	}
	return got.AdminOptionList
}

func TestHubAdminOptionsDefaults(t *testing.T) {
	t.Run("as the real server", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", "max_users", 12)
		e.fake.SetHubAdminOption("HQ", "no_offline", 1)
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			t.Run(name, func(t *testing.T) {
				r := b.get(adminOptsHQ)
				if r.Code != http.StatusOK {
					t.Fatalf("code %d\n%s", r.Code, r.Body.String())
				}
				body := r.Body.String()
				// Every one of the 41 has the default of the server beside it.
				if n := strings.Count(body, `class="muted opt-default"`); n != 41 {
					t.Errorf("%d defaults, want 41", n)
				}
				if n := strings.Count(body, "<small>"+e.tr("hubopt.default", 0)+"</small>"); n != 41 {
					t.Errorf("%d rows say default 0, want 41", n)
				}
				// Only the two that are not at their default say so.
				tag := `<span class="tag">` + e.tr("hubopt.differs") + `</span>`
				if n := strings.Count(body, tag); n != 2 {
					t.Errorf("%d rows differ, want 2", n)
				}
				for _, o := range []string{"max_users", "no_offline"} {
					if !strings.Contains(optRow(body, o), tag) {
						t.Errorf("%s does not say it differs:\n%s", o, optRow(body, o))
					}
				}
				if strings.Contains(body, `id="opt-nodefaults"`) {
					t.Error("the note of the missing defaults on a server that lists them")
				}
			})
		}
		// The call carries no Hub name: the server does not look at one.
		if raw := string(e.fake.LastParams("GetDefaultHubAdminOptions")); strings.Contains(raw, "HQ") {
			t.Errorf("GetDefaultHubAdminOptions was sent %s", raw)
		}
	})

	t.Run("a server that knows more", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		known := knownAdminOptions(t, e)
		for i := range known {
			if known[i].Name == "max_sessions" {
				known[i].Value = 100
			}
		}
		known = append(known,
			rpcapi.AdminOption{Name: "max_future_things", Value: 25, Descrption: "Limit of <b>future</b> things."},
			rpcapi.AdminOption{Name: "no_future_switch", Value: 1, Descrption: "A switch of a later server."},
			rpcapi.AdminOption{Name: "future_plain", Value: 0})
		e.fake.SetDefaultHubAdminOptions(known...)

		r := server.get(adminOptsHQ)
		body := r.Body.String()
		// The 41 of the Hub and the three the Hub has not got yet.
		if n := strings.Count(body, `<td class="key">`); n != 44 {
			t.Fatalf("%d rows, want 44\n%s", n, body)
		}
		// The ones of the Hub come first, in the order read.
		if strings.Index(body, "opt_max_future_things") < strings.Index(body, "opt_no_securenat_enablenat") {
			t.Error("an option the Hub has not got is listed before the ones it has")
		}
		row := optRow(body, "max_future_things")
		if !regexp.MustCompile(`<input class="input opt-num"[^>]* name="opt_max_future_things" value="25"`).MatchString(row) ||
			!strings.Contains(row, e.tr("hubopt.default", 25)) || strings.Contains(row, e.tr("hubopt.differs")) {
			t.Errorf("max_future_things:\n%s", row)
		}
		// The text of the server is text.
		if !strings.Contains(row, "Limit of &lt;b&gt;future&lt;/b&gt; things.") || strings.Contains(row, "<b>future</b>") {
			t.Errorf("the description of the server:\n%s", row)
		}
		if row := optRow(body, "no_future_switch"); !regexp.MustCompile(`type="checkbox"[^>]* name="opt_no_future_switch" value="1"[^>]* checked`).MatchString(row) ||
			!strings.Contains(row, e.tr("hubopt.default", 1)) || !strings.Contains(row, "A switch of a later server.") {
			t.Errorf("no_future_switch:\n%s", row)
		}
		// A default that is not the value of the Hub.
		if row := optRow(body, "max_sessions"); !strings.Contains(row, e.tr("hubopt.default", 100)) || !strings.Contains(row, e.tr("hubopt.differs")) ||
			!strings.Contains(row, e.tr("hubopt.max_sessions")) {
			t.Errorf("max_sessions:\n%s", row)
		}
		// An option nobody describes has the text the server sends for those.
		if row := optRow(body, "future_plain"); !strings.Contains(row, "The description of the item was not found.") {
			t.Errorf("future_plain:\n%s", row)
		}

		// The Virtual Hub Administrator reads the same list.
		if n := strings.Count(hub.get(adminOptsHQ).Body.String(), `class="muted opt-default"`); n != 44 {
			t.Errorf("the Virtual Hub Administrator sees %d defaults, want 44", n)
		}

		// A save sends them all: the ones the Hub has not got at the value of
		// the form, which is the default until it is changed.
		wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "max_users", "4", "max_future_things", "25", "no_future_switch", "1", "future_plain", "0")), adminOptsHQ+"&notice=hubopt.saved")
		req, sent := lastAdminOptions(t, e)
		if len(req.AdminOptionList) != 44 || sent["max_users"] != 4 || sent["max_future_things"] != 25 || sent["no_future_switch"] != 1 {
			t.Errorf("sent %d options, max_users %d, max_future_things %d, no_future_switch %d", len(req.AdminOptionList), sent["max_users"], sent["max_future_things"], sent["no_future_switch"])
		}
		if v, ok := sent["future_plain"]; !ok || v != 0 {
			t.Errorf("future_plain sent as %d (%v)", v, ok)
		}
		wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "max_future_things", "30", "no_future_switch", "0")), adminOptsHQ+"&notice=hubopt.saved")
		if v, _ := fakeOptValue(e, "max_future_things"); v != 30 {
			t.Errorf("max_future_things %d on the server", v)
		}
		if v, _ := fakeOptValue(e, "no_future_switch"); v != 0 {
			t.Errorf("no_future_switch %d on the server", v)
		}
		row = optRow(server.get(adminOptsHQ).Body.String(), "max_future_things")
		if !strings.Contains(row, `value="30"`) || !strings.Contains(row, e.tr("hubopt.default", 25)) || !strings.Contains(row, e.tr("hubopt.differs")) {
			t.Errorf("max_future_things after the save:\n%s", row)
		}
		// A number the form does not carry is a form the page did not make,
		// as for the options of the Hub.
		f := optsForm(server)
		f.Del("opt_max_future_things")
		if r := server.post("/hub/properties/admin", f); r.Code != http.StatusBadRequest {
			t.Errorf("a number missing from the form: code %d", r.Code)
		}
	})

	t.Run("an option of the Hub the server does not know", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.AddHubAdminOptionRaw("HQ", "future_opt", 3)
		body := server.get(adminOptsHQ).Body.String()
		if row := optRow(body, "future_opt"); row == "" || strings.Contains(row, "opt-default") {
			t.Errorf("future_opt has a default:\n%s", row)
		}
		if n := strings.Count(body, `class="muted opt-default"`); n != 41 {
			t.Errorf("%d defaults, want 41", n)
		}
	})

	for name, fail := range map[string]func(*env){
		"not supported": func(e *env) { e.fake.Unsupported("GetDefaultHubAdminOptions") },
		"refused":       func(e *env) { e.fake.RefuseOnce("GetDefaultHubAdminOptions", 2) },
		"malformed":     func(e *env) { e.fake.MalformedAfter("GetDefaultHubAdminOptions") },
	} {
		t.Run("defaults "+name, func(t *testing.T) {
			e, server, _ := propsEnv(t)
			e.fake.SetHubAdminOption("HQ", "max_users", 12)
			fail(e)
			r := server.get(adminOptsHQ)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			// The tab as it was before the defaults: the options of the Hub.
			wantBody(t, r, `id="opt-nodefaults"`, e.tr("hubopt.no_defaults"), `name="opt_max_users"`, `value="12"`)
			if n := strings.Count(body, `name="opt_`); n != 41 {
				t.Errorf("%d option fields, want 41", n)
			}
			if strings.Contains(body, "opt-default") || strings.Contains(body, e.tr("hubopt.differs")) {
				t.Errorf("a default without the list of the server:\n%s", body)
			}
			// And the save goes on as before.
			if name == "refused" {
				e.fake.RefuseOnce("GetDefaultHubAdminOptions", 2)
			}
			if name == "malformed" {
				e.fake.MalformedAfter("GetDefaultHubAdminOptions")
			}
			wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "max_users", "4")), adminOptsHQ+"&notice=hubopt.saved")
			if req, sent := lastAdminOptions(t, e); len(req.AdminOptionList) != 41 || sent["max_users"] != 4 {
				t.Errorf("sent %d options, max_users %d", len(req.AdminOptionList), sent["max_users"])
			}
		})
	}

	t.Run("Cluster Member", func(t *testing.T) {
		// A Member refuses the read of the Hub itself (46): the tab is the
		// page of the Hub section on a Cluster Member Server, as every other
		// one, and the defaults are not asked for.
		e, server, _ := propsEnv(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
		before := e.fake.MethodCount("GetDefaultHubAdminOptions")
		r := server.get(adminOptsHQ)
		if r.Code != http.StatusConflict {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubmember.title"))
		if n := e.fake.MethodCount("GetDefaultHubAdminOptions") - before; n != 0 {
			t.Errorf("GetDefaultHubAdminOptions called %d times", n)
		}
	})

	t.Run("Extended Options", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		before := e.fake.MethodCount("GetDefaultHubAdminOptions")
		body := server.get(extOptsHQ).Body.String()
		if strings.Contains(body, "opt-default") || strings.Contains(body, `id="opt-nodefaults"`) {
			t.Errorf("the Extended Options show defaults:\n%s", body)
		}
		if n := e.fake.MethodCount("GetDefaultHubAdminOptions") - before; n != 0 {
			t.Errorf("GetDefaultHubAdminOptions called %d times", n)
		}
	})

	t.Run("italian", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", "max_users", 12)
		r := server.do(http.MethodGet, adminOptsHQ, nil, map[string]string{"Accept-Language": "it"})
		wantBody(t, r, "predefinito: 0", `<span class="tag">diverso</span>`)
	})
}

func TestMergeAdminOpts(t *testing.T) {
	opt := func(name string, v uint32, descr string) rpcapi.AdminOption {
		return rpcapi.AdminOption{Name: name, Value: v, Descrption: descr}
	}
	for _, c := range []struct {
		name            string
		hub, defs, want []rpcapi.AdminOption
	}{
		{"no defaults", []rpcapi.AdminOption{opt("a", 1, "A")}, nil, []rpcapi.AdminOption{opt("a", 1, "A")}},
		{"the same list", []rpcapi.AdminOption{opt("a", 1, "A"), opt("b", 0, "B")}, []rpcapi.AdminOption{opt("b", 9, "B2"), opt("a", 0, "A2")},
			[]rpcapi.AdminOption{opt("a", 1, "A"), opt("b", 0, "B")}},
		{"one more, at its default", []rpcapi.AdminOption{opt("a", 1, "A")}, []rpcapi.AdminOption{opt("a", 0, "A2"), opt("c", 7, "C")},
			[]rpcapi.AdminOption{opt("a", 1, "A"), opt("c", 7, "C")}},
		{"the names in another case are the same option", []rpcapi.AdminOption{opt("Max_Users", 1, "")}, []rpcapi.AdminOption{opt("max_users", 0, "M")},
			[]rpcapi.AdminOption{opt("Max_Users", 1, "M")}},
		{"a name twice or empty in the defaults", []rpcapi.AdminOption{opt("a", 1, "A")}, []rpcapi.AdminOption{opt("c", 7, "C"), opt("C", 8, "C2"), opt("", 3, "")},
			[]rpcapi.AdminOption{opt("a", 1, "A"), opt("c", 7, "C")}},
		{"an empty Hub", nil, []rpcapi.AdminOption{opt("c", 7, "C")}, []rpcapi.AdminOption{opt("c", 7, "C")}},
	} {
		if got := mergeAdminOpts(c.hub, c.defs); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
