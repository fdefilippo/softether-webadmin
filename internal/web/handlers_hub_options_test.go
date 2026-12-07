// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const adminOptsHQ = "/hub/properties/admin?hub=HQ"

// optsForm is the form of the Admin Options tab as a browser posts it for the
// Hub HQ as the fake has it now: a box for each switch that is on, a number
// for each limit, with the changes of set (name, value) applied.
func optsForm(b *browser, set ...string) url.Values {
	b.e.t.Helper()
	f := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}}
	for _, o := range b.e.fake.HubAdminOptions("HQ") {
		v := strconv.FormatUint(uint64(o.Value), 10)
		f.Set("opt_"+o.Name, v)
	}
	for i := 0; i < len(set); i += 2 {
		f.Set("opt_"+set[i], set[i+1])
	}
	for name := range f {
		if n, ok := strings.CutPrefix(name, "opt_"); ok && optIsBool(n) {
			f.Set(switchMarker(n), "1")
			if f.Get(name) == "0" {
				f.Del(name)
			} else {
				f.Set(name, "1")
			}
		}
	}
	return f
}

// lastAdminOptions is the request of the latest SetHubAdminOptions, by name.
func lastAdminOptions(t *testing.T, e *env) (rpcapi.RpcAdminOption, map[string]uint32) {
	t.Helper()
	raw := e.fake.LastParams("SetHubAdminOptions")
	if raw == nil {
		t.Fatal("SetHubAdminOptions was not called")
	}
	var p rpcapi.RpcAdminOption
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	m := map[string]uint32{}
	for _, o := range p.AdminOptionList {
		m[o.Name] = o.Value
	}
	return p, m
}

// fakeOptValue is the value of the Admin Option name of HQ on the fake.
func fakeOptValue(e *env, name string) (uint32, bool) {
	for _, o := range e.fake.HubAdminOptions("HQ") {
		if o.Name == name {
			return o.Value, true
		}
	}
	return 0, false
}

func TestHubAdminOptionsPage(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_offline", 1)
	e.fake.SetHubAdminOption("HQ", "max_users", 12)
	e.fake.SetHubAdminOption("HQ", "allow_hub_admin_change_option", 1)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get("/hub/properties/admin?hub=hq")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, "<h1><bdi>HQ</bdi></h1>",
				`href="/hub/properties/admin?hub=HQ" aria-current="page">`+e.tr("hubprops.tab_admin"),
				`<form method="post" action="/hub/properties/admin">`, `name="hub" value="HQ"`, `name="csrf"`,
				`name="opt_max_users"`, `value="12"`, `name="opt_no_offline"`,
				e.tr("hubopt.max_users"), e.tr("hubopt.no_offline"), e.tr("hubopt.col_desc"))
			if n := strings.Count(body, `name="opt_`); n != 41 {
				t.Errorf("%d option fields, want 41", n)
			}
			// A limit is a number, a switch a box that is on when the value is not 0.
			if !regexp.MustCompile(`<input class="input opt-num"[^>]* name="opt_max_users" value="12"`).MatchString(body) {
				t.Errorf("max_users field:\n%s", body)
			}
			if !regexp.MustCompile(`type="checkbox"[^>]* name="opt_no_offline" value="1"[^>]* checked`).MatchString(body) {
				t.Errorf("no_offline box:\n%s", body)
			}
			if regexp.MustCompile(`name="opt_no_online" value="1"[^>]* checked`).MatchString(body) {
				t.Error("no_online is checked")
			}
		})
	}
	// Without the right to change them the Virtual Hub Administrator only reads.
	e.fake.SetHubAdminOption("HQ", "allow_hub_admin_change_option", 0)
	r := hub.get(adminOptsHQ)
	body := r.Body.String()
	wantBody(t, r, e.tr("hubopt.readonly"), "no_offline", e.tr("hubopt.no_offline"))
	if strings.Contains(body, `name="opt_`) || strings.Contains(body, `action="/hub/properties/admin"`) {
		t.Errorf("the page can be filled in:\n%s", body)
	}
	// The server administrator still can.
	wantBody(t, server.get(adminOptsHQ), `name="opt_max_users"`)
	// A Hub that is not there.
	if r := server.get("/hub/properties/admin?hub=GHOST"); r.Code != http.StatusNotFound {
		t.Fatalf("GHOST: code %d", r.Code)
	}
	// Review Focus 2: another Hub.
	before := e.fake.Requests()
	if r := hub.get("/hub/properties/admin?hub=Branch"); r.Code != http.StatusForbidden {
		t.Fatalf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}
}

func TestHubAdminOptionsSave(t *testing.T) {
	e, server, _ := propsEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_offline", 1)
	e.fake.SetHubAdminOption("HQ", "max_sessions", 20)
	before := e.fake.HubAdminOptions("HQ")
	if len(before) != 41 {
		t.Fatalf("%d options on the fake", len(before))
	}
	flushes := e.fake.MethodCount("Flush")
	r := server.post("/hub/properties/admin", optsForm(server, "max_users", "5"))
	wantRedirect(t, r, adminOptsHQ+"&notice=hubopt.saved")
	p, sent := lastAdminOptions(t, e)
	if p.HubName != "HQ" {
		t.Errorf("Hub %q", p.HubName)
	}
	// The whole list, in the order read, with the new value and the others as read.
	if len(p.AdminOptionList) != len(before) {
		t.Fatalf("%d options sent, want %d", len(p.AdminOptionList), len(before))
	}
	for i, o := range before {
		got := p.AdminOptionList[i]
		want := o.Value
		if o.Name == "max_users" {
			want = 5
		}
		if got.Name != o.Name || got.Value != want {
			t.Errorf("option %d: sent %s=%d, want %s=%d", i, got.Name, got.Value, o.Name, want)
		}
	}
	if sent["no_offline"] != 1 || sent["max_sessions"] != 20 {
		t.Errorf("options as read not kept: %v", sent)
	}
	if v, _ := fakeOptValue(e, "max_users"); v != 5 {
		t.Errorf("max_users %d on the server", v)
	}
	if v, _ := fakeOptValue(e, "no_offline"); v != 1 {
		t.Errorf("no_offline %d on the server", v)
	}
	if e.fake.MethodCount("Flush") != flushes+1 {
		t.Error("no Flush after the write of the server administrator")
	}
	if !auditLine(e, `"action":"hub_admin_options_saved"`, `"role":"server_admin"`, `"hub":"HQ"`, `"method":"SetHubAdminOptions"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	if strings.Contains(e.audit.String(), "max_users") {
		t.Errorf("an option in the audit:\n%s", e.audit.String())
	}
	wantBody(t, server.get(adminOptsHQ+"&notice=hubopt.saved"), e.tr("hubopt.saved"), `name="opt_max_users" value="5"`)

	// Turn a switch off by leaving its box out; the others stay.
	f := optsForm(server)
	f.Del("opt_no_offline")
	wantRedirect(t, server.post("/hub/properties/admin", f), adminOptsHQ+"&notice=hubopt.saved")
	if v, _ := fakeOptValue(e, "no_offline"); v != 0 {
		t.Errorf("no_offline %d", v)
	}
	if v, _ := fakeOptValue(e, "max_sessions"); v != 20 {
		t.Errorf("max_sessions %d", v)
	}
	// Turn one on.
	wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "no_cascade", "1")), adminOptsHQ+"&notice=hubopt.saved")
	if v, _ := fakeOptValue(e, "no_cascade"); v != 1 {
		t.Errorf("no_cascade %d", v)
	}

	// The largest value, with the spaces around it of a pasted number.
	wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "max_users", " 4294967295 ")), adminOptsHQ+"&notice=hubopt.saved")
	if v, _ := fakeOptValue(e, "max_users"); v != 4294967295 {
		t.Errorf("max_users %d", v)
	}

	// The server answers OK but the options read back are others.
	e.fake.ReplyOnce("SetHubAdminOptions", rpcapi.RpcAdminOption{HubName: "HQ"})
	wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "max_users", "77")), adminOptsHQ+"&notice=hubopt.not_applied")
	wantBody(t, server.get(adminOptsHQ+"&notice=hubopt.not_applied"), e.tr("hubopt.not_applied"), `class="alert warn"`)
	// A notice that is not in the list is not shown.
	if r := server.get(adminOptsHQ + "&notice=hub.password_changed%20x"); strings.Contains(r.Body.String(), "!hub.password") {
		t.Error("a notice outside the list")
	}

	// Uncertain: never repeated; the page says which options are not 0 now.
	e.fake.DropAfter("SetHubAdminOptions")
	n := e.fake.MethodCount("SetHubAdminOptions")
	r = server.post("/hub/properties/admin", optsForm(server, "max_users", "9"))
	wantBody(t, r, e.tr("write.uncertain"), "max_users=9")
	if e.fake.MethodCount("SetHubAdminOptions") != n+1 {
		t.Error("SetHubAdminOptions retried")
	}

	// Refused: the error page leads back to the tab, with the Hub.
	e.fake.RefuseOnce("SetHubAdminOptions", 58)
	r = server.post("/hub/properties/admin", optsForm(server, "max_users", "3"))
	wantErrorPage(t, r, adminOptsHQ)

	// A Hub deleted meanwhile.
	e.fake.RefuseOnce("SetHubAdminOptions", 8)
	if r := server.post("/hub/properties/admin", optsForm(server, "max_users", "3")); r.Code != http.StatusNotFound {
		t.Errorf("deleted Hub: code %d", r.Code)
	}
}

// Review Focus 4: a name this panel does not know, which a newer VPN Server
// lists, stays on the page with the server's description and goes back at its
// value on every save.
func TestHubAdminOptionsUnknown(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.AddHubAdminOptionRaw("HQ", "future_opt", 3)
	e.fake.SetHubAdminOption("HQ", "allow_hub_admin_change_option", 1)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get(adminOptsHQ)
			wantBody(t, r, "future_opt", `name="opt_future_opt"`, `value="3"`,
				"The description of the item was not found.")
			// It is a number: a limit, not a switch.
			if !regexp.MustCompile(`<input class="input opt-num"[^>]* name="opt_future_opt" value="3"`).MatchString(r.Body.String()) {
				t.Errorf("future_opt is not a number:\n%s", r.Body.String())
			}
			wantRedirect(t, b.post("/hub/properties/admin", optsForm(b, "max_users", "4")), adminOptsHQ+"&notice=hubopt.saved")
			if _, sent := lastAdminOptions(t, e); sent["future_opt"] != 3 {
				t.Errorf("future_opt sent as %d, want 3", sent["future_opt"])
			}
			if v, ok := fakeOptValue(e, "future_opt"); !ok || v != 3 {
				t.Errorf("future_opt %d (%v) on the server", v, ok)
			}
			// Changed by hand it is written like any other number.
			wantRedirect(t, b.post("/hub/properties/admin", optsForm(b, "future_opt", "8")), adminOptsHQ+"&notice=hubopt.saved")
			if v, _ := fakeOptValue(e, "future_opt"); v != 8 {
				t.Errorf("future_opt %d", v)
			}
			e.fake.AddHubAdminOptionRaw("HQ", "future_opt", 3)
		})
	}
	// An option the form does not carry goes back at the value read.
	f := optsForm(server)
	f.Del("opt_future_opt")
	if r := server.post("/hub/properties/admin", f); r.Code != http.StatusBadRequest {
		t.Errorf("a number missing from the form: code %d", r.Code)
	}
}

func TestHubAdminOptionsHubAdmin(t *testing.T) {
	e, server, hub := propsEnv(t)
	denied := func(f url.Values) {
		t.Helper()
		n := e.fake.MethodCount("SetHubAdminOptions")
		r := hub.post("/hub/properties/admin", f)
		if r.Code != http.StatusForbidden {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantErrorPage(t, r, adminOptsHQ)
		wantBody(t, r, e.tr("hub.denied_option", "allow_hub_admin_change_option"))
		if e.fake.MethodCount("SetHubAdminOptions") != n {
			t.Error("SetHubAdminOptions called")
		}
	}
	// No right: read only, and a form made by hand is refused.
	wantBody(t, hub.get(adminOptsHQ), e.tr("hubopt.readonly"))
	denied(optsForm(hub, "max_users", "1"))
	if v, _ := fakeOptValue(e, "max_users"); v != 0 {
		t.Errorf("max_users %d", v)
	}
	// Another Hub in the form: refused before any call (Review Focus 2).
	other := optsForm(hub)
	other.Set("hub", "Branch")
	before := e.fake.Requests()
	if r := hub.post("/hub/properties/admin", other); r.Code != http.StatusForbidden {
		t.Errorf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}

	// The server administrator gives the right: the page is a form, and the
	// save goes without a Flush.
	wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "allow_hub_admin_change_option", "1")), adminOptsHQ+"&notice=hubopt.saved")
	wantBody(t, hub.get(adminOptsHQ), `name="opt_max_users"`)
	flushes := e.fake.MethodCount("Flush")
	wantRedirect(t, hub.post("/hub/properties/admin", optsForm(hub, "max_users", "6", "no_cascade", "1")), adminOptsHQ+"&notice=hubopt.saved")
	if v, _ := fakeOptValue(e, "max_users"); v != 6 {
		t.Errorf("max_users %d", v)
	}
	if e.fake.MethodCount("Flush") != flushes {
		t.Error("Flush for the Virtual Hub Administrator")
	}
	if !auditLine(e, `"action":"hub_admin_options_saved"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}

	// The server's 52 (the right was taken by another meanwhile) names the option.
	e.fake.RefuseOnce("SetHubAdminOptions", 52)
	r := hub.post("/hub/properties/admin", optsForm(hub, "max_users", "7"))
	wantErrorPage(t, r, adminOptsHQ)
	wantBody(t, r, e.tr("hub.denied_option", "allow_hub_admin_change_option"))

	// Taking the right away asks first, and says what it means.
	f := optsForm(hub)
	f.Del("opt_allow_hub_admin_change_option")
	n := e.fake.MethodCount("SetHubAdminOptions")
	r = hub.post("/hub/properties/admin", f)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubopt.confirm_drop_title"), e.tr("hubopt.confirm_drop_allow"),
		`action="/hub/properties/admin"`, `name="hub" value="HQ"`, `name="opt_max_users" value="6"`, `name="opt_no_cascade" value="1"`,
		// The markers of the switches go with the confirmation, the right that is turned off among them.
		`name="optsw_allow_hub_admin_change_option"`, `name="optsw_no_cascade"`)
	if strings.Contains(r.Body.String(), `name="optsw_max_users"`) {
		t.Error("a marker for a number")
	}
	if strings.Contains(r.Body.String(), `name="opt_allow_hub_admin_change_option"`) {
		t.Error("the confirmation carries the right it takes away")
	}
	if e.fake.MethodCount("SetHubAdminOptions") != n {
		t.Fatal("written without the confirmation")
	}
	if v, _ := fakeOptValue(e, "allow_hub_admin_change_option"); v != 1 {
		t.Fatal("the right is gone without the confirmation")
	}
	f.Set("confirm", "yes")
	wantRedirect(t, hub.post("/hub/properties/admin", f), adminOptsHQ+"&notice=hubopt.saved")
	if v, _ := fakeOptValue(e, "allow_hub_admin_change_option"); v != 0 {
		t.Errorf("allow_hub_admin_change_option %d", v)
	}
	if v, _ := fakeOptValue(e, "max_users"); v != 6 {
		t.Errorf("max_users %d after the confirmation", v)
	}
	// Now read only.
	wantBody(t, hub.get(adminOptsHQ), e.tr("hubopt.readonly"))

	// The server administrator never has to confirm.
	wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "allow_hub_admin_change_option", "1")), adminOptsHQ+"&notice=hubopt.saved")
	g := optsForm(server)
	g.Del("opt_allow_hub_admin_change_option")
	wantRedirect(t, server.post("/hub/properties/admin", g), adminOptsHQ+"&notice=hubopt.saved")
	// A form that keeps the right needs no confirmation either, and a repeated confirm is a bad form.
	wantRedirect(t, server.post("/hub/properties/admin", optsForm(server, "allow_hub_admin_change_option", "1")), adminOptsHQ+"&notice=hubopt.saved")
	h := optsForm(hub)
	h.Add("confirm", "yes")
	h.Add("confirm", "yes")
	if r := hub.post("/hub/properties/admin", h); r.Code != http.StatusBadRequest {
		t.Errorf("repeated confirm: code %d", r.Code)
	}
}

// A switch the server lists after the page was read has no box on the form: a
// save does not turn it off.
func TestHubAdminOptionsSwitchNotOnForm(t *testing.T) {
	e, server, _ := propsEnv(t)
	f := optsForm(server, "max_users", "4")
	e.fake.AddHubAdminOptionRaw("HQ", "no_xyz", 1)
	e.fake.AddHubAdminOptionRaw("HQ", "deny_xyz", 0)
	wantRedirect(t, server.post("/hub/properties/admin", f), adminOptsHQ+"&notice=hubopt.saved")
	if v, ok := fakeOptValue(e, "no_xyz"); !ok || v != 1 {
		t.Errorf("no_xyz %d (%v), want 1", v, ok)
	}
	if _, sent := lastAdminOptions(t, e); sent["no_xyz"] != 1 || sent["max_users"] != 4 {
		t.Errorf("sent %v", sent)
	}
	// With its marker an unchecked box is off.
	g := optsForm(server)
	g.Del("opt_no_xyz")
	wantRedirect(t, server.post("/hub/properties/admin", g), adminOptsHQ+"&notice=hubopt.saved")
	if v, _ := fakeOptValue(e, "no_xyz"); v != 0 {
		t.Errorf("no_xyz %d, want 0", v)
	}
	// The page carries one marker per switch.
	r := server.get(adminOptsHQ)
	if n, m := strings.Count(r.Body.String(), `name="optsw_`), strings.Count(r.Body.String(), `role="switch"`); n != m || n == 0 {
		t.Errorf("%d markers for %d switches", n, m)
	}
	// A repeated marker is a bad form.
	h := optsForm(server)
	h.Add("optsw_no_offline", "1")
	if r := server.post("/hub/properties/admin", h); r.Code != http.StatusBadRequest {
		t.Errorf("repeated marker: code %d", r.Code)
	}
}

func TestHubAdminOptionsInvalid(t *testing.T) {
	e, server, _ := propsEnv(t)
	e.fake.SetHubAdminOption("HQ", "max_sessions", 20)
	for _, v := range []string{"-1", "x", "4294967296", "", "1e3", "+5", "1.5"} {
		n := e.fake.MethodCount("SetHubAdminOptions")
		r := server.post("/hub/properties/admin", optsForm(server, "max_users", v, "max_groups", "8"))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("%q: code %d\n%s", v, r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("hubopt.number_invalid"), `aria-invalid="true"`, `name="opt_max_groups"`, `value="8"`,
			`id="opt_max_users-e"`)
		if strings.Count(body, `aria-invalid="true"`) != 1 {
			t.Errorf("%q: more than one field in error", v)
		}
		if e.fake.MethodCount("SetHubAdminOptions") != n {
			t.Errorf("%q: SetHubAdminOptions called", v)
		}
	}
	if v, _ := fakeOptValue(e, "max_groups"); v != 0 {
		t.Errorf("max_groups %d", v)
	}
	// A form this page did not make.
	for name, mod := range map[string]func(url.Values){
		"repeated number": func(f url.Values) { f.Add("opt_max_users", "2") },
		"repeated box":    func(f url.Values) { f.Set("opt_no_offline", "1"); f.Add("opt_no_offline", "1") },
		"box not 1":       func(f url.Values) { f.Set("opt_no_offline", "yes") },
		"number missing":  func(f url.Values) { f.Del("opt_max_users") },
		"confirm not yes": func(f url.Values) { f.Set("confirm", "no") },
	} {
		f := optsForm(server)
		mod(f)
		n := e.fake.MethodCount("SetHubAdminOptions")
		if r := server.post("/hub/properties/admin", f); r.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d", name, r.Code)
		}
		if e.fake.MethodCount("SetHubAdminOptions") != n {
			t.Errorf("%s: SetHubAdminOptions called", name)
		}
	}
	// The Hub in the query of a POST is refused by the guard.
	if r := server.post("/hub/properties/admin?hub=HQ", optsForm(server)); r.Code != http.StatusBadRequest {
		t.Errorf("hub in the query: code %d", r.Code)
	}
}

func TestParseAdminOpts(t *testing.T) {
	read := []rpcapi.AdminOption{
		{Name: "no_offline", Value: 1}, {Name: "no_online", Value: 0}, {Name: "max_users", Value: 7},
		{Name: "no_cascade", Value: 5}, {Name: "future_opt", Value: 3},
	}
	got, errs := parseAdminOpts(url.Values{"opt_no_online": {"1"}, "optsw_no_online": {"1"}, "optsw_no_offline": {"1"}, "opt_max_users": {" 9 "},
		"opt_no_cascade": {"1"}, "optsw_no_cascade": {"1"}, "opt_future_opt": {"0"}, "opt_other": {"4"}}, read)
	if len(errs) != 0 {
		t.Fatalf("errors %v", errs)
	}
	want := []rpcapi.AdminOption{{Name: "no_offline", Value: 0}, {Name: "no_online", Value: 1}, {Name: "max_users", Value: 9}, {Name: "no_cascade", Value: 5}, {Name: "future_opt", Value: 0}}
	if len(got) != len(want) {
		t.Fatalf("%d options, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Value != want[i].Value {
			t.Errorf("option %d: %s=%d, want %s=%d", i, got[i].Name, got[i].Value, want[i].Name, want[i].Value)
		}
	}
	if read[0].Value != 1 {
		t.Error("the list read was changed")
	}
	_, errs = parseAdminOpts(url.Values{"opt_max_users": {"-1"}, "opt_future_opt": {"x"}}, read)
	if len(errs) != 2 || errs["opt_max_users"] == "" || errs["opt_future_opt"] == "" {
		t.Errorf("errors %v", errs)
	}
	_, errs = parseAdminOpts(url.Values{"opt_max_users": {"1"}}, read)
	if len(errs) != 1 || errs["opt_future_opt"] == "" {
		t.Errorf("errors %v", errs)
	}
	// A switch without its marker is not on the form: it keeps the value read,
	// box or not; a repeated or odd marker is a form this page did not make.
	got, errs = parseAdminOpts(url.Values{"opt_max_users": {"1"}, "opt_future_opt": {"1"}, "opt_no_online": {"1"}}, read)
	if len(errs) != 0 || got[0].Value != 1 || got[1].Value != 0 || got[3].Value != 5 {
		t.Errorf("switches without marker: %v %v", got, errs)
	}
	for _, m := range [][]string{{"1", "1"}, {"0"}, {""}} {
		_, errs = parseAdminOpts(url.Values{"opt_max_users": {"1"}, "opt_future_opt": {"1"}, "optsw_no_offline": m}, read)
		if errs["opt_no_offline"] != badOptForm {
			t.Errorf("marker %q: errors %v", m, errs)
		}
	}
}

// The 41 Admin Options of the server have their description in both catalogs,
// SoftEther's own text in English; the names of the options are the server's.
func TestHubOptCatalog(t *testing.T) {
	e, _, _ := propsEnv(t)
	opts := e.fake.HubAdminOptions("HQ")
	if len(opts) != 41 {
		t.Fatalf("%d options on the fake", len(opts))
	}
	for _, lang := range []string{"en", "it"} {
		for _, o := range opts {
			key := "hubopt." + o.Name
			text, ok := e.cat[lang][key]
			if !ok || strings.TrimSpace(text) == "" {
				t.Errorf("%s: no %s", lang, key)
				continue
			}
			if strings.ContainsAny(text, "\r\n\t") || text != strings.TrimSpace(text) {
				t.Errorf("%s %s: stray white space: %q", lang, key, text)
			}
			if lang == "it" && text == e.cat["en"][key] {
				t.Errorf("it %s is not translated", key)
			}
		}
	}
	// The English texts are the ones of the server (the fake carries them).
	served, err := e.srv.d.API.GetHubAdminOptions(t.Context(), rpcCredServer(), rpcapi.RpcAdminOption{HubName: "HQ"})
	if err != nil || len(served.AdminOptionList) != 41 {
		t.Fatalf("GetHubAdminOptions: %v, %d options", err, len(served.AdminOptionList))
	}
	for _, o := range served.AdminOptionList {
		want := o.Descrption
		if o.Name == "max_bitrates_upload" {
			// SoftEther's text says "Download Bandwidth" here, a typo upstream
			// (the option limits the upload): the catalog says Upload.
			want = strings.Replace(want, "Download Bandwidth", "Upload Bandwidth", 1)
		}
		if got := e.cat["en"]["hubopt."+o.Name]; got != want {
			t.Errorf("hubopt.%s = %q, want the server's %q", o.Name, got, o.Descrption)
		}
	}
	if got := e.cat["it"]["hubopt.allow_hub_admin_change_option"]; !strings.Contains(got, "Virtual Hub") || !strings.Contains(got, "VPN Server") {
		t.Errorf("SoftEther terms in Italian: %q", got)
	}
}

const extOptsHQ = "/hub/properties/ext?hub=HQ"

// extForm is the form of the Extended Options tab as a browser posts it for the
// Hub HQ as the fake has it now: a number for every option, with the changes of
// set (name, value) applied.
func extForm(b *browser, set ...string) url.Values {
	b.e.t.Helper()
	f := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}}
	for _, o := range b.e.fake.HubExtOptions("HQ") {
		f.Set("opt_"+o.Name, strconv.FormatUint(uint64(o.Value), 10))
	}
	for i := 0; i < len(set); i += 2 {
		f.Set("opt_"+set[i], set[i+1])
	}
	return f
}

// lastExtOptions is the request of the latest SetHubExtOptions.
func lastExtOptions(t *testing.T, e *env) rpcapi.RpcAdminOption {
	t.Helper()
	raw := e.fake.LastParams("SetHubExtOptions")
	if raw == nil {
		t.Fatal("SetHubExtOptions was not called")
	}
	var p rpcapi.RpcAdminOption
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeExtValue is the value of the Extended Option name of HQ on the fake.
func fakeExtValue(t *testing.T, e *env, name string) uint32 {
	t.Helper()
	for _, o := range e.fake.HubExtOptions("HQ") {
		if o.Name == name {
			return o.Value
		}
	}
	t.Fatalf("no Extended Option %s on the fake", name)
	return 0
}

func TestHubExtOptionsPage(t *testing.T) {
	e, server, hub := propsEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get("/hub/properties/ext?hub=hq")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, "<h1><bdi>HQ</bdi></h1>",
				`href="/hub/properties/ext?hub=HQ" aria-current="page">`+e.tr("hubprops.tab_ext"),
				`<form method="post" action="/hub/properties/ext">`, `name="hub" value="HQ"`, `name="csrf"`,
				`name="opt_VlanTypeId"`, e.tr("hubext.title"), e.tr("hubext.FilterIPv6"), e.tr("hubopt.col_desc"))
			// Every option is a number, with the value the server has; no markers of switches.
			if n := strings.Count(body, `name="opt_`); n != 61 {
				t.Errorf("%d option fields, want 61", n)
			}
			if strings.Contains(body, `role="switch"`) || strings.Contains(body, "optsw_") {
				t.Error("a switch on the Extended Options tab")
			}
			if !regexp.MustCompile(`<input class="input opt-num"[^>]* name="opt_VlanTypeId" value="33024"`).MatchString(body) {
				t.Errorf("VlanTypeId field:\n%s", body)
			}
			if !regexp.MustCompile(`<input class="input opt-num"[^>]* name="opt_NoMacAddressLog" value="1"`).MatchString(body) {
				t.Errorf("NoMacAddressLog field:\n%s", body)
			}
		})
	}
	// Review Focus 2: another Hub, before any call.
	before := e.fake.Requests()
	if r := hub.get("/hub/properties/ext?hub=Branch"); r.Code != http.StatusForbidden {
		t.Fatalf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}
	if r := server.get("/hub/properties/ext?hub=GHOST"); r.Code != http.StatusNotFound {
		t.Fatalf("GHOST: code %d", r.Code)
	}
	// The tabs of the other pages lead here.
	wantBody(t, server.get(adminOptsHQ), `href="/hub/properties/ext?hub=HQ"`)
}

func TestHubExtOptionsSave(t *testing.T) {
	e, server, _ := propsEnv(t)
	flushes := e.fake.MethodCount("Flush")
	// One option changed: one option sent, and the others untouched.
	wantRedirect(t, server.post("/hub/properties/ext", extForm(server, "FilterIPv6", "1")), extOptsHQ+"&notice=hubext.saved")
	p := lastExtOptions(t, e)
	if p.HubName != "HQ" || len(p.AdminOptionList) != 1 || p.AdminOptionList[0].Name != "FilterIPv6" || p.AdminOptionList[0].Value != 1 {
		t.Errorf("request %+v", p)
	}
	if fakeExtValue(t, e, "FilterIPv6") != 1 || fakeExtValue(t, e, "VlanTypeId") != 33024 {
		t.Error("the options on the server are not the ones asked for")
	}
	if e.fake.MethodCount("Flush") != flushes+1 {
		t.Error("no Flush after the write of the server administrator")
	}
	if !auditLine(e, `"action":"hub_ext_options_saved"`, `"role":"server_admin"`, `"hub":"HQ"`, `"method":"SetHubExtOptions"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	if strings.Contains(e.audit.String(), "FilterIPv6") {
		t.Errorf("an option in the audit:\n%s", e.audit.String())
	}
	wantBody(t, server.get(extOptsHQ+"&notice=hubext.saved"), e.tr("hubext.saved"), `name="opt_FilterIPv6" value="1"`)

	// Nothing changed: no call, and a notice that says so.
	n := e.fake.MethodCount("SetHubExtOptions")
	wantRedirect(t, server.post("/hub/properties/ext", extForm(server)), extOptsHQ+"&notice=hubext.nothing_changed")
	if e.fake.MethodCount("SetHubExtOptions") != n {
		t.Error("SetHubExtOptions called with nothing changed")
	}
	wantBody(t, server.get(extOptsHQ+"&notice=hubext.nothing_changed"), e.tr("hubext.nothing_changed"))
	// A value typed with spaces around it, and an option left out of the form, which is not changed.
	f := extForm(server, "MaxLoggedPacketsPerMinute", " 120 ")
	f.Del("opt_NoIpTable")
	wantRedirect(t, server.post("/hub/properties/ext", f), extOptsHQ+"&notice=hubext.saved")
	if p := lastExtOptions(t, e); len(p.AdminOptionList) != 1 || p.AdminOptionList[0].Name != "MaxLoggedPacketsPerMinute" || p.AdminOptionList[0].Value != 120 {
		t.Errorf("request %+v", p)
	}

	// An option another changed is not written back: only the changed ones are sent.
	if _, err := e.srv.d.API.SetHubExtOptions(t.Context(), rpcCredServer(), rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{{Name: "DetectDormantSessionInterval", Value: 60}}}); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, server.post("/hub/properties/ext", extForm(server, "AdjustTcpMssValue", "1300")), extOptsHQ+"&notice=hubext.saved")
	if p := lastExtOptions(t, e); len(p.AdminOptionList) != 1 || p.AdminOptionList[0].Name != "AdjustTcpMssValue" {
		t.Errorf("request %+v", p)
	}
	if fakeExtValue(t, e, "DetectDormantSessionInterval") != 60 || fakeExtValue(t, e, "AdjustTcpMssValue") != 1300 {
		t.Error("the options on the server are not the ones asked for")
	}

	// A flag the server keeps as 0 or 1: a larger number is not a failure to apply.
	wantRedirect(t, server.post("/hub/properties/ext", extForm(server, "FilterOSPF", "5")), extOptsHQ+"&notice=hubext.saved")
	if fakeExtValue(t, e, "FilterOSPF") != 1 {
		t.Error("FilterOSPF is not 1")
	}
	// The server answers OK but the options read back are others.
	e.fake.ReplyOnce("SetHubExtOptions", rpcapi.RpcAdminOption{HubName: "HQ"})
	wantRedirect(t, server.post("/hub/properties/ext", extForm(server, "AdjustTcpMssValue", "1200")), extOptsHQ+"&notice=hubext.not_applied")
	wantBody(t, server.get(extOptsHQ+"&notice=hubext.not_applied"), e.tr("hubext.not_applied"), `class="alert warn"`)
	// A notice that is not in the list is not shown as text.
	if r := server.get(extOptsHQ + "&notice=hub.password_changed%20x"); strings.Contains(r.Body.String(), "!hub.password") {
		t.Error("a notice outside the list")
	}

	// Uncertain: never repeated; the page says what the changed options are now.
	e.fake.DropAfter("SetHubExtOptions")
	n = e.fake.MethodCount("SetHubExtOptions")
	r := server.post("/hub/properties/ext", extForm(server, "FilterIPv4", "1"))
	wantBody(t, r, e.tr("write.uncertain"), "FilterIPv4=1")
	if e.fake.MethodCount("SetHubExtOptions") != n+1 {
		t.Error("SetHubExtOptions retried")
	}
	// Refused: the error page leads back to the tab, with the Hub.
	e.fake.RefuseOnce("SetHubExtOptions", 58)
	wantErrorPage(t, server.post("/hub/properties/ext", extForm(server, "FilterBPDU", "1")), extOptsHQ)
	// A Hub deleted meanwhile.
	e.fake.RefuseOnce("SetHubExtOptions", 8)
	if r := server.post("/hub/properties/ext", extForm(server, "FilterBPDU", "1")); r.Code != http.StatusNotFound {
		t.Errorf("deleted Hub: code %d", r.Code)
	}
}

func TestHubExtOptionsInvalid(t *testing.T) {
	e, server, _ := propsEnv(t)
	// 4294967295 is "not set" to the server, which would skip it (ruling R3).
	for _, v := range []string{"-1", "x", "4294967295", "4294967296", "", "1e3", "+5", "1.5"} {
		n := e.fake.MethodCount("SetHubExtOptions")
		r := server.post("/hub/properties/ext", extForm(server, "VlanTypeId", v, "FilterIPv6", "1"))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("%q: code %d\n%s", v, r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("hubext.number_invalid"), `aria-invalid="true"`, `id="opt_VlanTypeId-e"`, `name="opt_FilterIPv6" value="1"`)
		if strings.Count(body, `aria-invalid="true"`) != 1 {
			t.Errorf("%q: more than one field in error", v)
		}
		if e.fake.MethodCount("SetHubExtOptions") != n {
			t.Errorf("%q: SetHubExtOptions called", v)
		}
	}
	if fakeExtValue(t, e, "FilterIPv6") != 0 {
		t.Error("FilterIPv6 written by a refused form")
	}
	// The largest value that is a value.
	wantRedirect(t, server.post("/hub/properties/ext", extForm(server, "AdjustTcpMssValue", "4294967294")), extOptsHQ+"&notice=hubext.saved")
	// A form this page did not make: a repeated field.
	f := extForm(server)
	f.Add("opt_FilterIPv6", "1")
	n := e.fake.MethodCount("SetHubExtOptions")
	if r := server.post("/hub/properties/ext", f); r.Code != http.StatusBadRequest {
		t.Errorf("repeated number: code %d", r.Code)
	}
	if e.fake.MethodCount("SetHubExtOptions") != n {
		t.Error("SetHubExtOptions called")
	}
	// The Hub in the query of a POST is refused by the guard.
	if r := server.post("/hub/properties/ext?hub=HQ", extForm(server)); r.Code != http.StatusBadRequest {
		t.Errorf("hub in the query: code %d", r.Code)
	}
}

func TestHubExtOptionsHubAdmin(t *testing.T) {
	e, server, hub := propsEnv(t)
	flushes := e.fake.MethodCount("Flush")
	// Free to change them: a form, and a save without a Flush.
	wantBody(t, hub.get(extOptsHQ), `name="opt_VlanTypeId"`)
	wantRedirect(t, hub.post("/hub/properties/ext", extForm(hub, "FilterIPv6", "1")), extOptsHQ+"&notice=hubext.saved")
	if fakeExtValue(t, e, "FilterIPv6") != 1 {
		t.Error("FilterIPv6 not saved")
	}
	if e.fake.MethodCount("Flush") != flushes {
		t.Error("Flush for the Virtual Hub Administrator")
	}
	if !auditLine(e, `"action":"hub_ext_options_saved"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	// The server's 52 names the option.
	e.fake.RefuseOnce("SetHubExtOptions", 52)
	r := hub.post("/hub/properties/ext", extForm(hub, "FilterIPv6", "0"))
	wantErrorPage(t, r, extOptsHQ)
	wantBody(t, r, e.tr("hub.denied_option", "deny_hub_admin_change_ext_option"))

	// Forbidden by the server administrator: the values without a form, with the reason.
	e.fake.SetHubAdminOption("HQ", "deny_hub_admin_change_ext_option", 1)
	r = hub.get(extOptsHQ)
	body := r.Body.String()
	wantBody(t, r, e.tr("hubext.readonly"), "VlanTypeId", "33024", e.tr("hubext.VlanTypeId"))
	if strings.Contains(body, `name="opt_`) || strings.Contains(body, `action="/hub/properties/ext"`) {
		t.Errorf("the page can be filled in:\n%s", body)
	}
	// A form made by hand is refused before the call.
	n := e.fake.MethodCount("SetHubExtOptions")
	r = hub.post("/hub/properties/ext", extForm(hub, "FilterIPv6", "0"))
	if r.Code != http.StatusForbidden {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantErrorPage(t, r, extOptsHQ)
	wantBody(t, r, e.tr("hub.denied_option", "deny_hub_admin_change_ext_option"))
	if e.fake.MethodCount("SetHubExtOptions") != n || fakeExtValue(t, e, "FilterIPv6") != 1 {
		t.Error("written despite the Admin Option")
	}
	// The server administrator is not bound by it.
	wantBody(t, server.get(extOptsHQ), `name="opt_VlanTypeId"`)
	wantRedirect(t, server.post("/hub/properties/ext", extForm(server, "FilterIPv6", "0")), extOptsHQ+"&notice=hubext.saved")
	// Another Hub in the form: refused before any call (Review Focus 2).
	other := extForm(hub)
	other.Set("hub", "Branch")
	before := e.fake.Requests()
	if r := hub.post("/hub/properties/ext", other); r.Code != http.StatusForbidden {
		t.Errorf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}
}

func TestParseExtOpts(t *testing.T) {
	read := []rpcapi.AdminOption{
		{Name: "FilterIPv6", Value: 0}, {Name: "VlanTypeId", Value: 33024}, {Name: "NoMacAddressLog", Value: 1}, {Name: "FutureOpt", Value: 7},
	}
	form := url.Values{"opt_FilterIPv6": {"1"}, "opt_VlanTypeId": {" 33024 "}, "opt_NoMacAddressLog": {"0"}, "opt_Other": {"4"}}
	changed, errs := parseExtOpts(form, read)
	if len(errs) != 0 {
		t.Fatalf("errors %v", errs)
	}
	// Only the options whose value differs from the one read, in the order read;
	// a name the list has not and an option the form lacks are not changes.
	want := []rpcapi.AdminOption{{Name: "FilterIPv6", Value: 1}, {Name: "NoMacAddressLog", Value: 0}}
	if len(changed) != len(want) {
		t.Fatalf("%v, want %v", changed, want)
	}
	for i := range want {
		if changed[i].Name != want[i].Name || changed[i].Value != want[i].Value {
			t.Errorf("change %d: %s=%d, want %s=%d", i, changed[i].Name, changed[i].Value, want[i].Name, want[i].Value)
		}
	}
	if read[0].Value != 0 {
		t.Error("the list read was changed")
	}
	if c, errs := parseExtOpts(url.Values{}, read); len(c) != 0 || len(errs) != 0 {
		t.Errorf("an empty form: %v %v", c, errs)
	}
	for _, v := range []string{"", "x", "-1", "4294967295", "4294967296", "1.5"} {
		_, errs = parseExtOpts(url.Values{"opt_VlanTypeId": {v}}, read)
		if len(errs) != 1 || errs["opt_VlanTypeId"] != "hubext.number_invalid" {
			t.Errorf("%q: errors %v", v, errs)
		}
	}
	_, errs = parseExtOpts(url.Values{"opt_VlanTypeId": {"1", "2"}}, read)
	if errs["opt_VlanTypeId"] != badOptForm {
		t.Errorf("repeated field: errors %v", errs)
	}
}

// The 61 Extended Options have their description in both catalogs: the text of
// SoftEther in English (the server's, for the two it has no text for, replaced
// by one written from the source); the Italian is translated.
func TestHubExtCatalog(t *testing.T) {
	e, _, _ := propsEnv(t)
	served, err := e.srv.d.API.GetHubExtOptions(t.Context(), rpcCredServer(), rpcapi.RpcAdminOption{HubName: "HQ"})
	if err != nil || len(served.AdminOptionList) != 61 {
		t.Fatalf("GetHubExtOptions: %v, %d options", err, len(served.AdminOptionList))
	}
	noText := map[string]bool{"DisableIpRawModeSecureNAT": true, "DhcpDiscoverTimeoutMs": true}
	for _, lang := range []string{"en", "it"} {
		for _, o := range served.AdminOptionList {
			key := "hubext." + o.Name
			text, ok := e.cat[lang][key]
			if !ok || strings.TrimSpace(text) == "" {
				t.Errorf("%s: no %s", lang, key)
				continue
			}
			if strings.ContainsAny(text, "\r\n\t") || text != strings.TrimSpace(text) {
				t.Errorf("%s %s: stray white space: %q", lang, key, text)
			}
			if lang == "it" && text == e.cat["en"][key] {
				t.Errorf("it %s is not translated", key)
			}
			if lang == "en" {
				if noText[o.Name] {
					if text == o.Descrption || strings.Contains(text, "was not found") {
						t.Errorf("en %s: the text of the server is kept: %q", key, text)
					}
				} else if !strings.HasPrefix(text, o.Descrption) {
					// The server cuts its text at a limit: the catalog has the whole of it.
					t.Errorf("en %s = %q, want the server's %q", key, text, o.Descrption)
				}
			}
		}
	}
	for _, key := range []string{"hubext.title", "hubext.lead", "hubext.readonly", "hubext.saved", "hubext.not_applied", "hubext.nothing_changed", "hubext.number_invalid", "hubext.current"} {
		for _, lang := range []string{"en", "it"} {
			if strings.TrimSpace(e.cat[lang][key]) == "" {
				t.Errorf("%s: no %s", lang, key)
			}
		}
	}
	for _, name := range []string{"DisableKernelModeSecureNAT", "NoAddressPollingIPv4", "UseHubNameAsRadiusNasId"} {
		if got := e.cat["it"]["hubext."+name]; !strings.Contains(got, "Virtual Hub") && !strings.Contains(got, "SecureNAT") {
			t.Errorf("SoftEther terms in Italian: %s = %q", name, got)
		}
	}
}
