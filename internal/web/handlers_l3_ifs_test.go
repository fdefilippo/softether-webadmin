// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// lastL3If is the interface the last call of method sent.
func lastL3If(t *testing.T, e *env, method string) rpcapi.L3If {
	t.Helper()
	var in rpcapi.L3If
	if err := json.Unmarshal(e.fake.LastParams(method), &in); err != nil {
		t.Fatalf("%s params: %v", method, err)
	}
	return in
}

// noMissingL3Key fails when the page shows a catalog key that is missing.
func noMissingL3Key(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	if strings.Contains(r.Body.String(), "!l3.") {
		t.Errorf("a catalog key is missing\n%s", r.Body.String())
	}
}

// l3Switch is the switch called name on the fake server.
func l3Switch(t *testing.T, e *env, name string) rpctest.FakeL3Switch {
	t.Helper()
	for _, s := range e.fake.L3Switches() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no switch %q", name)
	return rpctest.FakeL3Switch{}
}

func TestL3IfAdd(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core"})
	// The form of the tab.
	r := b.get("/l3switches/interfaces?name=core")
	wantBody(t, r, `action="/l3switches/interfaces/add"`, `<option value="DEFAULT"`, `name="ip"`, `name="mask"`, e.tr("l3.if_add"))
	noMissingL3Key(t, r)
	if strings.Contains(r.Body.String(), `name="restart"`) {
		t.Error("a stopped switch asks for a restart")
	}
	r = l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "DEFAULT", "ip", "10.1.0.1", "mask", "/24")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.if_added")
	in := lastL3If(t, e, "AddL3If")
	if in.Name != "core" || in.HubName != "DEFAULT" || in.IpAddress != "10.1.0.1" || in.SubnetMask != "255.255.255.0" {
		t.Errorf("AddL3If %+v", in)
	}
	if sw := l3Switch(t, e, "core"); len(sw.Ifs) != 1 || sw.Active {
		t.Errorf("switch %+v", sw)
	}
	if n := e.fake.MethodCount("StopL3Switch") + e.fake.MethodCount("StartL3Switch"); n != 0 {
		t.Errorf("a stopped switch was stopped or started (%d calls)", n)
	}
	wantAudit(t, e, `"action":"l3_interface_added"`, `"hub":"DEFAULT"`, `"object":"core"`, `"address":"10.1.0.1/24"`, `"method":"AddL3If"`, `"result":"ok"`)
	if strings.Contains(e.audit.String(), `"detail":"restart"`) {
		t.Error("a restart audited for a stopped switch")
	}
	// The mask in its other forms; the Hub as the server writes it.
	e.fake.SetHubs("DEFAULT", "H2")
	r = l3Post(b, "/l3switches/interfaces/add", "name", "CORE", "hub", "h2", "ip", " 10.2.0.1 ", "mask", "255.255.0.0")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.if_added")
	if in := lastL3If(t, e, "AddL3If"); in.HubName != "H2" || in.SubnetMask != "255.255.0.0" || in.Name != "core" {
		t.Errorf("AddL3If %+v", in)
	}
}

func TestL3IfAddInvalid(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core"})
	for _, c := range []struct{ ip, mask, field, key string }{
		{"abc", "24", "ip", "l3.if_ip_invalid"},
		{"10.1.0.0", "24", "ip", "l3.if_ip_network"},
		{"10.1.0.255", "/24", "ip", "l3.if_ip_broadcast"},
		{"127.0.0.1", "8", "ip", "l3.if_ip_unicast"},
		{"10.1.0.1", "/31", "mask", "l3.if_mask_range"},
		{"10.1.0.1", "255.0.255.0", "mask", "l3.if_mask_invalid"},
		{"10.1.0.1", "", "mask", "l3.if_mask_invalid"},
	} {
		r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "DEFAULT", "ip", c.ip, "mask", c.mask)
		if r.Code != http.StatusBadRequest {
			t.Errorf("%s %s: %d", c.ip, c.mask, r.Code)
		}
		// The form again, with what was sent and the reason under the field.
		wantBody(t, r, `action="/l3switches/interfaces/add"`, `value="`+c.ip+`"`, `value="`+c.mask+`"`, `id="`+c.field+`-e">`+e.tr(c.key)+`<`)
		noMissingL3Key(t, r)
		if tag := tabTag(r.Body.String(), "/l3switches/interfaces?name=core"); !strings.Contains(tag, `aria-current="page"`) {
			t.Errorf("interfaces tab: %q", tag)
		}
	}
	if r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "DEFAULT", "ip", "10.1.0.1", "ip", "10.1.0.2", "mask", "24"); r.Code != http.StatusBadRequest {
		t.Errorf("repeated ip: %d", r.Code)
	}
	if r := l3Post(b, "/l3switches/interfaces/add", "hub", "DEFAULT", "ip", "10.1.0.1", "mask", "24"); r.Code != http.StatusBadRequest {
		t.Errorf("no switch: %d", r.Code)
	}
	if n := e.fake.MethodCount("AddL3If"); n != 0 {
		t.Errorf("AddL3If called %d times", n)
	}
	// A switch that is not there.
	if r := l3Post(b, "/l3switches/interfaces/add", "name", "ghost", "hub", "DEFAULT", "ip", "10.1.0.1", "mask", "24"); r.Code != http.StatusNotFound {
		t.Errorf("ghost: %d", r.Code)
	}
}

func TestL3IfAddChecks(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	seedDynamicHub(t, e, "CLUSTER")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Ifs: []rpctest.FakeL3If{{Hub: "default", IP: "10.1.0.1", Mask: "255.255.255.0"}}})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "edge", Ifs: []rpctest.FakeL3If{{Hub: "h2", IP: "10.9.0.1", Mask: "255.255.255.0"}}})
	for _, c := range []struct{ hub, ip, mask, field, want string }{
		{"GHOST", "10.2.0.1", "24", "hub", e.tr("l3.if_hub_unknown")},
		{"CLUSTER", "10.2.0.1", "24", "hub", e.tr("l3.if_hub_unknown")},
		// Registered as "default": the same Hub for the server.
		{"DEFAULT", "10.2.0.1", "24", "hub", e.tr("l3.if_hub_taken")},
		{"H2", "10.1.0.200", "25", "ip", e.tr("l3.if_overlap", "10.1.0.1/24", isolate("default"))},
		{"H2", "10.9.0.1", "16", "ip", e.tr("l3.if_same_ip_other", isolate("edge"))},
	} {
		r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", c.hub, "ip", c.ip, "mask", c.mask)
		if r.Code != http.StatusConflict {
			t.Errorf("%s %s/%s: %d", c.hub, c.ip, c.mask, r.Code)
		}
		wantBody(t, r, `id="`+c.field+`-e">`+c.want+`<`)
		noMissingL3Key(t, r)
	}
	if n := e.fake.MethodCount("AddL3If"); n != 0 {
		t.Errorf("AddL3If called %d times", n)
	}
	// The dynamic Hub is not in the menu.
	r := b.get("/l3switches/interfaces?name=core")
	if strings.Contains(r.Body.String(), `<option value="CLUSTER"`) {
		t.Error("a dynamic Hub is offered")
	}
}

func TestL3IfAddWarnings(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e) // offline
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "edge", Ifs: []rpctest.FakeL3If{{Hub: "lab", IP: "10.5.0.1", Mask: "255.255.255.0"}}})
	add := func(kv ...string) *httptest.ResponseRecorder {
		return l3Post(b, "/l3switches/interfaces/add", append([]string{"name", "core", "hub", "LAB", "ip", "10.5.0.2", "mask", "24", "restart", "yes"}, kv...)...)
	}
	wantWarnings := func(r *httptest.ResponseRecorder) {
		t.Helper()
		if r.Code != 200 {
			t.Errorf("%d", r.Code)
		}
		wantBody(t, r, e.tr("l3.warn_overlap_other", isolate("edge"), "10.5.0.1/24"), e.tr("l3.warn_hub_offline", isolate("LAB")), e.tr("l3.warn_stops_routing"),
			`name="confirm_key" value="LAB|10.5.0.2/24"`, `name="confirm" value="yes"`, e.tr("l3.add_anyway"), e.tr("l3.warn_confirm"))
		noMissingL3Key(t, r)
	}
	// Every warning in one pass, and nothing written.
	wantWarnings(add())
	// "Add anyway" for other values warns again.
	wantWarnings(add("confirm", "yes", "confirm_key", "LAB|10.5.0.3/24"))
	wantWarnings(add("confirm", "yes"))
	if n := e.fake.MethodCount("AddL3If") + e.fake.MethodCount("StopL3Switch"); n != 0 {
		t.Errorf("%d writes", n)
	}
	// For these values it adds.
	r := add("confirm", "yes", "confirm_key", "LAB|10.5.0.2/24")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.if_added")
	if sw := l3Switch(t, e, "core"); len(sw.Ifs) != 2 || !sw.Active {
		t.Errorf("switch %+v", sw)
	}
	// The offline warning alone, on a stopped switch: without the line about
	// the routing that stops.
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "idle"})
	r = l3Post(b, "/l3switches/interfaces/add", "name", "idle", "hub", "LAB", "ip", "10.7.0.1", "mask", "24")
	wantBody(t, r, e.tr("l3.warn_hub_offline", isolate("LAB")))
	if strings.Contains(r.Body.String(), e.tr("l3.warn_stops_routing")) {
		t.Error("a stopped switch warned that routing stops")
	}
}

func TestL3IfDelete(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{
		{Hub: "default", IP: "10.1.0.1", Mask: "255.255.255.0"},
		{Hub: "", IP: "10.2.0.1", Mask: "255.255.255.0"},
		{Hub: "H2", IP: "10.3.0.1", Mask: "255.255.255.0"},
	}})
	// The table has a Delete for each interface, with the Hub as registered.
	r := b.get("/l3switches/interfaces?name=core")
	wantBody(t, r, `action="/l3switches/interfaces/delete"`, `name="hub" value="default"`, `name="hub" value=""`)
	// The confirmation, with the restart.
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "default")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("l3.if_delete_head", "10.1.0.1/24", isolate("default")), e.tr("l3.confirm_if_delete"), e.tr("l3.restart_needed"), e.tr("l3.restart_button"),
		`name="restart" value="yes"`, `name="confirm" value="yes"`, `action="/l3switches/interfaces/delete"`)
	noMissingL3Key(t, r)
	if n := e.fake.MethodCount("DelL3If") + e.fake.MethodCount("StopL3Switch"); n != 0 {
		t.Errorf("%d writes before the confirmation", n)
	}
	// Confirmed without the restart (the form of a stopped switch): asked again.
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "default", "confirm", "yes")
	wantBody(t, r, e.tr("l3.restart_needed"), `name="restart" value="yes"`)
	if n := e.fake.MethodCount("DelL3If") + e.fake.MethodCount("StopL3Switch"); n != 0 {
		t.Errorf("%d writes without the restart", n)
	}
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "default", "confirm", "yes", "restart", "yes")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.if_deleted")
	if in := lastL3If(t, e, "DelL3If"); in.HubName != "default" || in.Name != "core" {
		t.Errorf("DelL3If %+v", in)
	}
	wantAudit(t, e, `"action":"l3_interface_deleted"`, `"hub":"default"`, `"address":"10.1.0.1/24"`, `"method":"DelL3If"`)
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "", "confirm", "yes", "restart", "yes")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.if_deleted")
	if in := lastL3If(t, e, "DelL3If"); in.HubName != "" {
		t.Errorf("DelL3If %+v", in)
	}
	if sw := l3Switch(t, e, "core"); len(sw.Ifs) != 1 || !sw.Active {
		t.Errorf("switch %+v", sw)
	}
	// The last interface of a started switch: not started again.
	starts := e.fake.MethodCount("StartL3Switch")
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "H2", "confirm", "yes", "restart", "yes")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	if n := e.fake.MethodCount("StartL3Switch"); n != starts {
		t.Errorf("StartL3Switch called with no interfaces")
	}
	wantBody(t, r, e.tr("l3.outcome_applied"), e.tr("l3.outcome_left_stopped"), e.tr("l3.left_no_interfaces"))
	noMissingL3Key(t, r)
	// No Start button in the outcome for a switch without interfaces: only
	// the one of the page, disabled.
	if n := strings.Count(r.Body.String(), `action="/l3switches/start"`); n != 1 {
		t.Errorf("%d Start buttons for a switch without interfaces", n)
	}
	if sw := l3Switch(t, e, "core"); len(sw.Ifs) != 0 || sw.Active {
		t.Errorf("switch %+v", sw)
	}
	// Gone meanwhile.
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "H2")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.item_gone")
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "H2", "confirm", "yes")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.item_gone")
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "ghost", "hub", "H2", "confirm", "yes")
	wantRedirect(t, r, "/l3switches?notice=l3.already_deleted")
}

func TestL3IfDeleteRoutesNote(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core",
		Ifs: []rpctest.FakeL3If{{Hub: "DEFAULT", IP: "10.1.0.1", Mask: "255.255.255.0"}, {Hub: "H2", IP: "10.2.0.1", Mask: "255.255.255.0"}},
		Routes: []rpctest.FakeL3Route{
			{Network: "192.168.0.0", Mask: "255.255.0.0", Gateway: "10.1.0.254", Metric: 1},
			{Network: "172.16.0.0", Mask: "255.240.0.0", Gateway: "10.2.0.254", Metric: 1},
		}})
	r := l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "DEFAULT")
	wantBody(t, r, e.tr("l3.if_delete_routes", "192.168.0.0/16", "10.1.0.254"))
	noMissingL3Key(t, r)
	if strings.Contains(r.Body.String(), "172.16.0.0/12") {
		t.Error("a route through another interface is listed")
	}
	// A stopped switch: no restart.
	if strings.Contains(r.Body.String(), `name="restart"`) || strings.Contains(r.Body.String(), e.tr("l3.restart_needed")) {
		t.Error("a stopped switch asks for a restart")
	}
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "DEFAULT", "confirm", "yes")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.if_deleted")
	if sw := l3Switch(t, e, "core"); len(sw.Routes) != 2 || len(sw.Ifs) != 1 {
		t.Errorf("switch %+v", sw)
	}
}

func TestL3IfOddName(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "a,b"})
	r := l3Post(b, "/l3switches/interfaces/add", "name", "A,B", "hub", "DEFAULT", "ip", "10.1.0.1", "mask", "24")
	wantRedirect(t, r, "/l3switches/interfaces?name=a%2Cb&notice=l3.if_added")
	if in := lastL3If(t, e, "AddL3If"); in.Name != "a,b" {
		t.Errorf("AddL3If %+v", in)
	}
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "a,b", "hub", "DEFAULT", "confirm", "yes")
	wantRedirect(t, r, "/l3switches/interfaces?name=a%2Cb&notice=l3.if_deleted")
	if in := lastL3If(t, e, "DelL3If"); in.Name != "a,b" {
		t.Errorf("DelL3If %+v", in)
	}
	if sw := l3Switch(t, e, "a,b"); len(sw.Ifs) != 0 {
		t.Errorf("switch %+v", sw)
	}
}

func TestL3IfDeleteLast(t *testing.T) {
	// The last interface of a started switch: the confirmation says it stays
	// stopped, with the plain confirm button, and still sends restart=yes.
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	r := l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "DEFAULT")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("l3.if_delete_last"), e.tr("confirm.submit"), `name="restart" value="yes"`, `name="confirm" value="yes"`)
	noMissingL3Key(t, r)
	for _, k := range []string{"l3.restart_needed", "l3.restart_button"} {
		if strings.Contains(r.Body.String(), e.tr(k)) {
			t.Errorf("the confirmation says %s", k)
		}
	}
	r = l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "DEFAULT", "confirm", "yes", "restart", "yes")
	wantBody(t, r, e.tr("l3.outcome_applied"), e.tr("l3.outcome_left_stopped"), e.tr("l3.left_no_interfaces"))
	if sw := l3Switch(t, e, "core"); len(sw.Ifs) != 0 || sw.Active {
		t.Errorf("switch %+v", sw)
	}
}

func TestL3IfDeleteLastUnread(t *testing.T) {
	// The deletion of the last interface has no answer and the switch cannot
	// be read after it: the panel sends Start all the same, since the
	// interface may still be there.
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	e.fake.DropBefore("DelL3If")
	e.fake.RefuseAfter("EnumL3Switch", 1, 52) // the read after DelL3If
	r := l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "DEFAULT", "confirm", "yes", "restart", "yes")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	if n := e.fake.MethodCount("StartL3Switch"); n != 1 {
		t.Errorf("StartL3Switch called %d times", n)
	}
	wantBody(t, r, e.tr("l3.outcome_uncertain"), e.tr("l3.outcome_state", e.tr("l3.state_running")))
	noMissingL3Key(t, r)
	if strings.Contains(r.Body.String(), e.tr("l3.left_no_interfaces")) {
		t.Error("the page says the switch has no interfaces left")
	}
	if sw := l3Switch(t, e, "core"); len(sw.Ifs) != 1 || !sw.Active {
		t.Errorf("switch %+v", sw)
	}
}
