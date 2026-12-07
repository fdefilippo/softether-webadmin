// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// lastL3Route is the route the last call of method sent.
func lastL3Route(t *testing.T, e *env, method string) rpcapi.L3Table {
	t.Helper()
	var in rpcapi.L3Table
	if err := json.Unmarshal(e.fake.LastParams(method), &in); err != nil {
		t.Fatalf("%s params: %v", method, err)
	}
	return in
}

// routeSwitch is a switch with the interface 10.1.0.1/24, started or not.
func routeSwitch(name string, active bool, routes ...rpctest.FakeL3Route) rpctest.FakeL3Switch {
	sw := oneIf(name, active)
	sw.Routes = routes
	return sw
}

func TestL3RouteAdd(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(routeSwitch("core", false))
	// The form of the tab, with the metric 1 and the note of the default route.
	r := b.get("/l3switches/routes?name=core")
	wantBody(t, r, `action="/l3switches/routes/add"`, `name="network"`, `name="mask"`, `name="gateway"`, `name="metric" value="1"`,
		e.tr("l3.route_default_note"), e.tr("l3.route_add"))
	noMissingL3Key(t, r)
	if strings.Contains(r.Body.String(), `name="restart"`) {
		t.Error("a stopped switch asks for a restart")
	}
	// The default route, the mask as 0.
	r = l3Post(b, "/l3switches/routes/add", "name", "core", "network", "0.0.0.0", "mask", "0", "gateway", "10.1.0.254", "metric", "1")
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.route_added")
	in := lastL3Route(t, e, "AddL3Table")
	if in.Name != "core" || in.NetworkAddress != "0.0.0.0" || in.SubnetMask != "0.0.0.0" || in.GatewayAddress != "10.1.0.254" || in.Metric != 1 {
		t.Errorf("AddL3Table %+v", in)
	}
	wantAudit(t, e, `"action":"l3_route_added"`, `"object":"core"`, `"address":"0.0.0.0/0 via 10.1.0.254 metric 1"`, `"method":"AddL3Table"`, `"result":"ok"`)
	if n := e.fake.MethodCount("StopL3Switch") + e.fake.MethodCount("StartL3Switch"); n != 0 {
		t.Errorf("a stopped switch was stopped or started (%d calls)", n)
	}
	// Other forms of the mask, spaces, the name as the server spells it.
	r = l3Post(b, "/l3switches/routes/add", "name", "CORE", "network", " 192.168.0.0 ", "mask", "/16", "gateway", " 10.1.0.253", "metric", " 20 ")
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.route_added")
	in = lastL3Route(t, e, "AddL3Table")
	if in.Name != "core" || in.NetworkAddress != "192.168.0.0" || in.SubnetMask != "255.255.0.0" || in.GatewayAddress != "10.1.0.253" || in.Metric != 20 {
		t.Errorf("AddL3Table %+v", in)
	}
	wantAudit(t, e, `"address":"192.168.0.0/16 via 10.1.0.253 metric 20"`)
	if sw := l3Switch(t, e, "core"); len(sw.Routes) != 2 {
		t.Errorf("switch %+v", sw)
	}
	// The highest metric.
	r = l3Post(b, "/l3switches/routes/add", "name", "core", "network", "172.16.0.0", "mask", "255.240.0.0", "gateway", "10.1.0.254", "metric", "4294967295")
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.route_added")
	if in := lastL3Route(t, e, "AddL3Table"); in.Metric != 4294967295 {
		t.Errorf("AddL3Table %+v", in)
	}
}

func TestL3RouteInvalid(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(routeSwitch("core", false))
	for _, c := range []struct {
		network, mask, gateway, metric string
		status                         int
		field, key                     string
	}{
		{"10.0.0.1", "/8", "10.1.0.254", "1", 400, "network", "l3.route_net_invalid"},
		{"abc", "/8", "10.1.0.254", "1", 400, "network", "l3.route_net_invalid"},
		{"10.0.0.0", "255.0.255.0", "10.1.0.254", "1", 400, "mask", "l3.if_mask_invalid"},
		{"10.0.0.0", "/33", "10.1.0.254", "1", 400, "mask", "l3.if_mask_invalid"},
		{"10.0.0.0", "/8", "abc", "1", 400, "gateway", "l3.route_gw_invalid"},
		{"10.0.0.0", "/8", "10.3.0.1", "1", 409, "gateway", "l3.route_gw_invalid"},
		{"10.0.0.0", "/8", "10.1.0.1", "1", 409, "gateway", "l3.route_gw_invalid"},
		{"10.0.0.0", "/8", "10.1.0.255", "1", 409, "gateway", "l3.route_gw_invalid"},
		{"10.0.0.0", "/8", "0.0.0.0", "1", 409, "gateway", "l3.route_gw_invalid"},
		{"10.0.0.0", "/8", "10.1.0.254", "0", 400, "metric", "l3.route_metric_invalid"},
		{"10.0.0.0", "/8", "10.1.0.254", "-1", 400, "metric", "l3.route_metric_invalid"},
		{"10.0.0.0", "/8", "10.1.0.254", "4294967296", 400, "metric", "l3.route_metric_invalid"},
		{"10.0.0.0", "/8", "10.1.0.254", "x", 400, "metric", "l3.route_metric_invalid"},
		{"10.0.0.0", "/8", "10.1.0.254", "", 400, "metric", "l3.route_metric_invalid"},
	} {
		r := l3Post(b, "/l3switches/routes/add", "name", "core", "network", c.network, "mask", c.mask, "gateway", c.gateway, "metric", c.metric)
		if r.Code != c.status {
			t.Errorf("%+v: %d", c, r.Code)
		}
		// The form again, with what was sent and the reason under the field.
		wantBody(t, r, `action="/l3switches/routes/add"`, `value="`+c.network+`"`, `id="`+c.field+`-e">`+e.tr(c.key), `<span class="err" id="`+c.field+`-e">`)
		noMissingL3Key(t, r)
		if tag := tabTag(r.Body.String(), "/l3switches/routes?name=core"); !strings.Contains(tag, `aria-current="page"`) {
			t.Errorf("routes tab: %q", tag)
		}
	}
	// The reason of the gateway is told too.
	r := l3Post(b, "/l3switches/routes/add", "name", "core", "network", "10.0.0.0", "mask", "/8", "gateway", "10.1.0.1", "metric", "1")
	wantBody(t, r, e.tr("l3.route_gw_reserved"))
	r = l3Post(b, "/l3switches/routes/add", "name", "core", "network", "10.0.0.0", "mask", "/8", "gateway", "10.3.0.1", "metric", "1")
	wantBody(t, r, e.tr("l3.route_gw_outside"))
	// Sent twice, or without a switch.
	if r := l3Post(b, "/l3switches/routes/add", "name", "core", "network", "10.0.0.0", "network", "10.0.0.0", "mask", "8", "gateway", "10.1.0.254", "metric", "1"); r.Code != http.StatusBadRequest {
		t.Errorf("repeated network: %d", r.Code)
	}
	if r := l3Post(b, "/l3switches/routes/add", "network", "10.0.0.0", "mask", "8", "gateway", "10.1.0.254", "metric", "1"); r.Code != http.StatusBadRequest {
		t.Errorf("no switch: %d", r.Code)
	}
	if r := l3Post(b, "/l3switches/routes/add", "name", "ghost", "network", "10.0.0.0", "mask", "8", "gateway", "10.1.0.254", "metric", "1"); r.Code != http.StatusNotFound {
		t.Errorf("ghost: %d", r.Code)
	}
	// A switch without interfaces: the gateway has nowhere to be.
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "idle"})
	r = l3Post(b, "/l3switches/routes/add", "name", "idle", "network", "10.0.0.0", "mask", "8", "gateway", "10.1.0.254", "metric", "1")
	if r.Code != http.StatusConflict {
		t.Errorf("no interfaces: %d", r.Code)
	}
	wantBody(t, r, e.tr("l3.route_no_interfaces"), `href="/l3switches/interfaces?name=idle"`)
	noMissingL3Key(t, r)
	if n := e.fake.MethodCount("AddL3Table"); n != 0 {
		t.Errorf("AddL3Table called %d times", n)
	}
}

func TestL3RouteExists(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(routeSwitch("core", false, rpctest.FakeL3Route{Network: "192.168.0.0", Mask: "255.255.0.0", Gateway: "10.1.0.254", Metric: 1}))
	add := func(metric string) string {
		r := l3Post(b, "/l3switches/routes/add", "name", "core", "network", "192.168.0.0", "mask", "16", "gateway", "10.1.0.254", "metric", metric)
		if metric == "1" {
			if r.Code != http.StatusConflict {
				t.Errorf("exact duplicate: %d", r.Code)
			}
			wantBody(t, r, e.tr("l3.route_exists"))
			noMissingL3Key(t, r)
			if n := e.fake.MethodCount("AddL3Table"); n != 0 {
				t.Errorf("AddL3Table called %d times", n)
			}
		}
		return r.Header().Get("Location")
	}
	add("1")
	// The same network with another metric, or another gateway, is a route.
	if loc := add("2"); loc != "/l3switches/routes?name=core&notice=l3.route_added" {
		t.Errorf("Location %q", loc)
	}
	r := l3Post(b, "/l3switches/routes/add", "name", "core", "network", "192.168.0.0", "mask", "16", "gateway", "10.1.0.253", "metric", "1")
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.route_added")
	if sw := l3Switch(t, e, "core"); len(sw.Routes) != 3 {
		t.Errorf("switch %+v", sw)
	}
}

func TestL3RouteRunning(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(routeSwitch("core", true))
	// The form of a started switch says it restarts it.
	r := b.get("/l3switches/routes?name=core")
	wantBody(t, r, e.tr("l3.restart_needed"), e.tr("l3.restart_button"), `name="restart" value="yes"`)
	noMissingL3Key(t, r)
	form := []string{"name", "core", "network", "10.9.0.0", "mask", "16", "gateway", "10.1.0.254", "metric", "3"}
	// Without the confirmation of the restart (started since the form was
	// loaded): the form again, nothing written.
	r = l3Post(b, "/l3switches/routes/add", form...)
	if r.Code != 200 {
		t.Errorf("%d", r.Code)
	}
	wantBody(t, r, e.tr("l3.restart_needed"), `name="restart" value="yes"`, `value="10.9.0.0"`)
	noMissingL3Key(t, r)
	for _, m := range []string{"StopL3Switch", "AddL3Table", "StartL3Switch"} {
		if n := e.fake.MethodCount(m); n != 0 {
			t.Errorf("%s called %d times without the restart", m, n)
		}
	}
	// With it: stop, add, start.
	r = l3Post(b, "/l3switches/routes/add", append(form, "restart", "yes")...)
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.route_added")
	for _, m := range []string{"StopL3Switch", "AddL3Table", "StartL3Switch"} {
		if n := e.fake.MethodCount(m); n != 1 {
			t.Errorf("%s called %d times", m, n)
		}
	}
	wantAuditOrder(t, e, "l3_switch_stopped", "l3_route_added", "l3_switch_started")
	if n := strings.Count(e.audit.String(), `"detail":"restart"`); n != 2 {
		t.Errorf("%d restart details\n%s", n, e.audit.String())
	}
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Routes) != 1 {
		t.Errorf("switch %+v", sw)
	}
	// The switch refuses the route: the outcome says so, the switch runs again.
	r = l3Post(b, "/l3switches/routes/add", append(form, "restart", "yes")...)
	if r.Code != http.StatusConflict {
		t.Errorf("duplicate on a started switch: %d", r.Code)
	}
	if n := e.fake.MethodCount("StopL3Switch"); n != 1 {
		t.Errorf("StopL3Switch called %d times", n)
	}
}

func TestL3RouteDelete(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(routeSwitch("core", false,
		rpctest.FakeL3Route{Network: "192.168.0.0", Mask: "255.255.0.0", Gateway: "10.1.0.254", Metric: 7},
		rpctest.FakeL3Route{Network: "0.0.0.0", Mask: "0.0.0.0", Gateway: "10.1.0.253", Metric: 1}))
	// The table has a Delete for each route with the four fields.
	r := b.get("/l3switches/routes?name=core")
	wantBody(t, r, `action="/l3switches/routes/delete"`, `name="network" value="192.168.0.0"`, `name="mask" value="255.255.0.0"`, `name="gateway" value="10.1.0.254"`, `name="metric" value="7"`)
	del := []string{"name", "core", "network", "192.168.0.0", "mask", "255.255.0.0", "gateway", "10.1.0.254", "metric", "7"}
	// The confirmation.
	r = l3Post(b, "/l3switches/routes/delete", del...)
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("l3.route_delete_head", "192.168.0.0/16", "10.1.0.254"), e.tr("l3.confirm_route_delete"), `name="confirm" value="yes"`, `action="/l3switches/routes/delete"`, `name="metric" value="7"`)
	noMissingL3Key(t, r)
	if strings.Contains(r.Body.String(), `name="restart"`) {
		t.Error("a stopped switch asks for a restart")
	}
	if n := e.fake.MethodCount("DelL3Table"); n != 0 {
		t.Errorf("%d deletions before the confirmation", n)
	}
	r = l3Post(b, "/l3switches/routes/delete", append(del, "confirm", "yes")...)
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.route_deleted")
	in := lastL3Route(t, e, "DelL3Table")
	if in.Name != "core" || in.NetworkAddress != "192.168.0.0" || in.SubnetMask != "255.255.0.0" || in.GatewayAddress != "10.1.0.254" || in.Metric != 7 {
		t.Errorf("DelL3Table %+v", in)
	}
	wantAudit(t, e, `"action":"l3_route_deleted"`, `"address":"192.168.0.0/16 via 10.1.0.254 metric 7"`, `"method":"DelL3Table"`, `"result":"ok"`)
	if sw := l3Switch(t, e, "core"); len(sw.Routes) != 1 {
		t.Errorf("switch %+v", sw)
	}
	// Gone meanwhile: a notice, nothing sent.
	r = l3Post(b, "/l3switches/routes/delete", del...)
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.item_gone")
	r = l3Post(b, "/l3switches/routes/delete", append(del, "confirm", "yes")...)
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.item_gone")
	if n := e.fake.MethodCount("DelL3Table"); n != 1 {
		t.Errorf("DelL3Table called %d times", n)
	}
	r = l3Post(b, "/l3switches/routes/delete", "name", "ghost", "network", "0.0.0.0", "mask", "0.0.0.0", "gateway", "10.1.0.253", "metric", "1", "confirm", "yes")
	wantRedirect(t, r, "/l3switches?notice=l3.already_deleted")
	// Not the four fields of a route: a bad request.
	for _, kv := range [][]string{
		{"name", "core", "network", "0.0.0.0", "mask", "0.0.0.0", "gateway", "10.1.0.253"},
		{"name", "core", "network", "0.0.0.0", "mask", "0.0.0.0", "gateway", "10.1.0.253", "metric", "x"},
		{"name", "core", "network", "0.0.0.0", "mask", "0.0.0.0", "gateway", "10.1.0.253", "metric", "-1"},
	} {
		if r := l3Post(b, "/l3switches/routes/delete", append(kv, "confirm", "yes")...); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", kv, r.Code)
		}
	}
}

func TestL3RouteDeleteRunning(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(routeSwitch("core", true, rpctest.FakeL3Route{Network: "192.168.0.0", Mask: "255.255.0.0", Gateway: "10.1.0.254", Metric: 1}))
	del := []string{"name", "core", "network", "192.168.0.0", "mask", "255.255.0.0", "gateway", "10.1.0.254", "metric", "1"}
	r := l3Post(b, "/l3switches/routes/delete", del...)
	wantBody(t, r, e.tr("l3.restart_needed"), e.tr("l3.restart_button"), `name="restart" value="yes"`)
	// Confirmed without the restart: asked again, nothing written.
	r = l3Post(b, "/l3switches/routes/delete", append(del, "confirm", "yes")...)
	wantBody(t, r, e.tr("l3.restart_needed"), `name="restart" value="yes"`)
	for _, m := range []string{"StopL3Switch", "DelL3Table", "StartL3Switch"} {
		if n := e.fake.MethodCount(m); n != 0 {
			t.Errorf("%s called %d times without the restart", m, n)
		}
	}
	r = l3Post(b, "/l3switches/routes/delete", append(del, "confirm", "yes", "restart", "yes")...)
	wantRedirect(t, r, "/l3switches/routes?name=core&notice=l3.route_deleted")
	wantAuditOrder(t, e, "l3_switch_stopped", "l3_route_deleted", "l3_switch_started")
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Routes) != 0 {
		t.Errorf("switch %+v", sw)
	}
}

func TestL3RouteOddName(t *testing.T) {
	e, b := listenerBrowser(t)
	sw := routeSwitch("a,b", false)
	e.fake.AddL3SwitchRaw(sw)
	r := l3Post(b, "/l3switches/routes/add", "name", "A,B", "network", "10.0.0.0", "mask", "8", "gateway", "10.1.0.254", "metric", "1")
	wantRedirect(t, r, "/l3switches/routes?name=a%2Cb&notice=l3.route_added")
	if in := lastL3Route(t, e, "AddL3Table"); in.Name != "a,b" {
		t.Errorf("AddL3Table %+v", in)
	}
	r = l3Post(b, "/l3switches/routes/delete", "name", "a,b", "network", "10.0.0.0", "mask", "255.0.0.0", "gateway", "10.1.0.254", "metric", "1", "confirm", "yes")
	wantRedirect(t, r, "/l3switches/routes?name=a%2Cb&notice=l3.route_deleted")
	if in := lastL3Route(t, e, "DelL3Table"); in.Name != "a,b" {
		t.Errorf("DelL3Table %+v", in)
	}
}
