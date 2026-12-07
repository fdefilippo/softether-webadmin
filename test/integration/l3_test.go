// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// l3WaitLimit bounds the waits for a switch to change state: the server
// follows a Hub going online or offline within about 100 ms, so this is
// generous, and the polls end as soon as the state is the one wanted.
const l3WaitLimit = 20 * time.Second

// l3T is what the subtests of TestRealL3 use: the daemon, the generated API
// and the helpers, all bound to one *testing.T (see hubsT).
type l3T struct {
	t    *testing.T
	d    *daemon
	api  rpcapi.API
	cred rpc.Credential
}

func (l l3T) at(t *testing.T) l3T {
	l.t, l.d = t, l.d.with(t)
	return l
}

func (l l3T) ctx() context.Context {
	l.t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	l.t.Cleanup(cancel)
	return c
}

func (l l3T) get(path string) string {
	l.t.Helper()
	rec := l.d.do("GET", path, nil)
	if rec.Code != http.StatusOK {
		l.t.Fatalf("GET %s: %s", path, brief(rec))
	}
	return rec.Body.String()
}

// post sends a form of the page `from`, with its CSRF token.
func (l l3T) post(from, action string, f url.Values) *httptest.ResponseRecorder {
	l.t.Helper()
	f.Set("csrf", l.d.csrf(from))
	return l.d.do("POST", action, f)
}

// wantRedirect checks that rec sends the browser to the location.
func (l l3T) wantRedirect(rec *httptest.ResponseRecorder, what, location string) {
	l.t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != location {
		l.t.Fatalf("%s: %s; want 303 %s", what, brief(rec), location)
	}
}

// switchItem is the switch as EnumL3Switch lists it, if the server has it.
func (l l3T) switchItem(name string) (rpcapi.EnumL3SwItem, bool) {
	l.t.Helper()
	list, err := l.api.EnumL3Switch(l.ctx(), l.cred)
	if err != nil {
		l.t.Fatalf("EnumL3Switch: %v", err)
	}
	for _, it := range list.L3SWList {
		if it.Name == name {
			return it, true
		}
	}
	return rpcapi.EnumL3SwItem{}, false
}

// wait polls until the switch is there and ok accepts it, for at most
// l3WaitLimit, and returns it. It is never a fixed sleep.
func (l l3T) wait(name, what string, ok func(rpcapi.EnumL3SwItem) bool) rpcapi.EnumL3SwItem {
	l.t.Helper()
	deadline := time.Now().Add(l3WaitLimit)
	for {
		it, found := l.switchItem(name)
		if found && ok(it) {
			return it
		}
		if !time.Now().Before(deadline) {
			l.t.Fatalf("switch %s: not %s after %s (present %v: active %v, online %v)", name, what, l3WaitLimit, found, it.Active, it.Online)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (l l3T) waitRunning(name string) rpcapi.EnumL3SwItem {
	l.t.Helper()
	return l.wait(name, "running", func(it rpcapi.EnumL3SwItem) bool { return it.Active && it.Online })
}

// ifs reads the interfaces of the switch, as "hub ip/mask" lines sorted.
func (l l3T) ifs(name string) []string {
	l.t.Helper()
	got, err := l.api.EnumL3If(l.ctx(), l.cred, rpcapi.EnumL3If{Name: name})
	if err != nil {
		l.t.Fatalf("EnumL3If %s: %v", name, err)
	}
	var out []string
	for _, i := range got.L3IFList {
		out = append(out, i.HubName+" "+i.IpAddress+"/"+i.SubnetMask)
	}
	slices.Sort(out)
	return out
}

// routes reads the routing table of the switch, as "net/mask via gw metric"
// lines sorted.
func (l l3T) routes(name string) []string {
	l.t.Helper()
	got, err := l.api.EnumL3Table(l.ctx(), l.cred, rpcapi.EnumL3Table{Name: name})
	if err != nil {
		l.t.Fatalf("EnumL3Table %s: %v", name, err)
	}
	var out []string
	for _, r := range got.L3Table {
		out = append(out, r.NetworkAddress+"/"+r.SubnetMask+" via "+r.GatewayAddress+" "+strconv.FormatUint(uint64(r.Metric), 10))
	}
	slices.Sort(out)
	return out
}

// wantList checks a list read from the server.
func (l l3T) wantList(what string, got []string, want ...string) {
	l.t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		l.t.Errorf("%s = %q; want %q", what, got, want)
	}
}

// createHub makes a Hub from the page.
func (l l3T) createHub(name string) {
	l.t.Helper()
	form := formFromPage(l.t, l.get("/hubs/new"), "/hubs/new")
	form.Set("name", name)
	form.Set("password", "HubSegreta9!")
	l.wantRedirect(l.d.do("POST", "/hubs/new", form), "create Hub "+name, "/hubs?notice=hubs.created")
}

// addIf posts the form of a new interface and checks that it is added.
func (l l3T) addIf(sw, hub, ip, mask string, restart bool) {
	l.t.Helper()
	f := url.Values{"name": {sw}, "hub": {hub}, "ip": {ip}, "mask": {mask}}
	if restart {
		f.Set("restart", "yes")
	}
	l.wantRedirect(l.post("/l3switches/interfaces?name="+sw, "/l3switches/interfaces/add", f),
		"add the interface "+hub, "/l3switches/interfaces?name="+sw+"&notice=l3.if_added")
}

// addRoute posts the form of a new route and checks that it is added.
func (l l3T) addRoute(sw, network, mask, gateway string, restart bool) {
	l.t.Helper()
	f := url.Values{"name": {sw}, "network": {network}, "mask": {mask}, "gateway": {gateway}, "metric": {"1"}}
	if restart {
		f.Set("restart", "yes")
	}
	l.wantRedirect(l.post("/l3switches/routes?name="+sw, "/l3switches/routes/add", f),
		"add the route "+network, "/l3switches/routes?name="+sw+"&notice=l3.route_added")
}

// wantState checks that the Status tab and the list show the state, and not
// the other ones.
func (l l3T) wantState(sw, state string) {
	l.t.Helper()
	states := []string{"l3.state_stopped", "l3.state_running", "l3.state_error"}
	for _, page := range []string{"/l3switches/status?name=" + sw, "/l3switches"} {
		body := l.get(page)
		for _, s := range states {
			has := strings.Contains(body, ">"+template.HTMLEscapeString(catalogText(l.t, s))+"<")
			if has != (s == state) {
				l.t.Errorf("%s shows %s: %v; want the state %s", page, s, has, state)
			}
		}
	}
}

// TestRealL3 drives the Virtual Layer 3 Switch pages against the real server:
// the switch is made, started and changed from the panel, the Hubs it routes
// between go offline and are deleted, the server crashes, and what the server
// lists is compared with what the page says.
func TestRealL3(t *testing.T) {
	srv, _ := StartVPNServerNamed(t)
	d := newDaemon(t, srv.APIURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	root := l3T{t: t, d: d, api: d.prober.API, cred: rpc.Credential{Password: adminPassword}}

	const sw = "core"
	// needSwitch skips a subtest whose predecessor did not leave the switch.
	needSwitch := func(l l3T) {
		l.t.Helper()
		if _, ok := l.switchItem(sw); !ok {
			l.t.Skipf("switch %s is missing: an earlier subtest did not leave it", sw)
		}
	}

	t.Run("create and run", func(t *testing.T) {
		l := root.at(t)
		l.createHub("A")
		l.createHub("B")
		l.wantRedirect(l.post("/l3switches/new", "/l3switches/new", url.Values{"name": {sw}}),
			"create the switch", "/l3switches/interfaces?name="+sw+"&notice=l3.created")
		if it, ok := l.switchItem(sw); !ok || it.Active || it.Online {
			t.Fatalf("EnumL3Switch after the creation: present %v, active %v, online %v; want present and stopped", ok, it.Active, it.Online)
		}
		l.wantState(sw, "l3.state_stopped")

		l.addIf(sw, "A", "10.1.0.1", "255.255.255.0", false)
		l.addIf(sw, "B", "10.2.0.1", "255.255.255.0", false)
		l.addRoute(sw, "0.0.0.0", "0.0.0.0", "10.1.0.254", false)
		l.wantList("EnumL3If", l.ifs(sw), "A 10.1.0.1/255.255.255.0", "B 10.2.0.1/255.255.255.0")
		l.wantList("EnumL3Table", l.routes(sw), "0.0.0.0/0.0.0.0 via 10.1.0.254 1")

		l.wantRedirect(l.post("/l3switches", "/l3switches/start", url.Values{"name": {sw}, "back": {"/l3switches"}}),
			"start", "/l3switches?notice=l3.started")
		it := l.waitRunning(sw)
		if it.NumInterfaces != 2 || it.NumTables != 1 {
			t.Errorf("EnumL3Switch: %d interfaces, %d routes; want 2 and 1", it.NumInterfaces, it.NumTables)
		}
		l.wantState(sw, "l3.state_running")
	})

	t.Run("change while running", func(t *testing.T) {
		l := root.at(t)
		needSwitch(l)
		// Without the agreement to the restart the page asks and writes nothing.
		f := url.Values{"name": {sw}, "network": {"10.9.0.0"}, "mask": {"255.255.0.0"}, "gateway": {"10.2.0.254"}, "metric": {"1"}}
		rec := l.post("/l3switches/routes?name="+sw, "/l3switches/routes/add", f)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "l3.restart_needed"))) {
			t.Fatalf("add a route to a started switch without the restart: %s; want the page that asks for it", brief(rec))
		}
		l.wantList("EnumL3Table", l.routes(sw), "0.0.0.0/0.0.0.0 via 10.1.0.254 1")

		l.addRoute(sw, "10.9.0.0", "255.255.0.0", "10.2.0.254", true)
		l.wantList("EnumL3Table", l.routes(sw), "0.0.0.0/0.0.0.0 via 10.1.0.254 1", "10.9.0.0/255.255.0.0 via 10.2.0.254 1")
		l.waitRunning(sw)
		l.wantState(sw, "l3.state_running")
	})

	t.Run("hub offline", func(t *testing.T) {
		l := root.at(t)
		needSwitch(l)
		off := url.Values{"hub": {"B"}, "online": {"0"}}
		// The confirmation names the started switch that goes without routing.
		rec := l.post("/hubs", "/hubs/online", off)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), sw) {
			t.Fatalf("offline without confirmation: %s; want the confirmation, naming %s", brief(rec), sw)
		}
		off.Set("confirm", "yes")
		l.wantRedirect(l.post("/hubs", "/hubs/online", off), "offline", "/hubs?notice=hubs.offline_done")
		l.wait(sw, "started and not running", func(it rpcapi.EnumL3SwItem) bool { return it.Active && !it.Online })
		l.wantState(sw, "l3.state_error")
		if page := l.get("/l3switches/status?name=" + sw); !strings.Contains(page, "<bdi>B</bdi>") ||
			!strings.Contains(page, template.HTMLEscapeString(catalogText(t, "l3.hub_offline"))) {
			t.Error("the Status tab does not say that the Hub B is offline")
		}

		l.wantRedirect(l.post("/hubs", "/hubs/online", url.Values{"hub": {"B"}, "online": {"1"}}), "online", "/hubs?notice=hubs.online_done")
		l.waitRunning(sw)
		l.wantState(sw, "l3.state_running")
	})

	t.Run("hub delete", func(t *testing.T) {
		l := root.at(t)
		needSwitch(l)
		del := url.Values{"hub": {"B"}}
		rec := l.post("/hubs", "/hubs/delete", del)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "hubs.open_l3"))) {
			t.Fatalf("delete without confirmation: %s; want the confirmation, with the note on the Layer 3 interfaces", brief(rec))
		}
		l.wantList("EnumL3If", l.ifs(sw), "A 10.1.0.1/255.255.255.0", "B 10.2.0.1/255.255.255.0")
		del.Set("confirm", "yes")
		l.wantRedirect(l.post("/hubs", "/hubs/delete", del), "delete the Hub", "/hubs?notice=hubs.deleted")
		l.wantList("EnumL3If", l.ifs(sw), "A 10.1.0.1/255.255.255.0")
		// Started again with what is left, not left stopped.
		l.waitRunning(sw)
		l.wantState(sw, "l3.state_running")
	})

	t.Run("crash", func(t *testing.T) {
		l := root.at(t)
		needSwitch(l)
		// The panel flushed every change above: the server comes back with them.
		wantIfs, wantRoutes := l.ifs(sw), l.routes(sw)
		CrashVPNServer(t, srv)
		l.wantList("EnumL3If after the crash", l.ifs(sw), wantIfs...)
		l.wantList("EnumL3Table after the crash", l.routes(sw), wantRoutes...)
		it := l.waitRunning(sw)
		if it.NumInterfaces != 1 || it.NumTables != 2 {
			t.Errorf("EnumL3Switch after the crash: %d interfaces, %d routes; want 1 and 2", it.NumInterfaces, it.NumTables)
		}
		l.wantState(sw, "l3.state_running")
	})

	t.Run("delete", func(t *testing.T) {
		l := root.at(t)
		needSwitch(l)
		f := url.Values{"name": {sw}}
		rec := l.post("/l3switches", "/l3switches/delete", f)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/l3switches/delete") {
			t.Fatalf("delete without confirmation: %s; want the confirmation page", brief(rec))
		}
		if _, ok := l.switchItem(sw); !ok {
			t.Fatal("the switch was deleted before the confirmation")
		}
		f.Set("confirm", "yes")
		l.wantRedirect(l.post("/l3switches", "/l3switches/delete", f), "delete", "/l3switches?notice=l3.deleted")
		if _, ok := l.switchItem(sw); ok {
			t.Error("EnumL3Switch still lists the switch")
		}
	})
}
