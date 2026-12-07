// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// seedDynamicHub makes a dynamic Hub of a cluster, online, and leaves the
// server stand-alone again: a Local Bridge on it is never active (spec 3.13).
func seedDynamicHub(t *testing.T, e *env, name string) {
	t.Helper()
	e.fake.SetServerType(rpcapi.ServerTypeFarmController)
	defer e.fake.SetServerType(rpcapi.ServerTypeStandalone)
	in := rpcapi.CreateHub{HubName: name, Online: true, HubType: rpcapi.HubTypeFarmDynamic}
	if _, err := e.srv.d.API.CreateHub(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
}

// tableRows are the <tr> of the body of the first table of the page.
func tableRows(body string) []string {
	tb := regexp.MustCompile(`(?s)<tbody>.*?</tbody>`).FindString(body)
	return regexp.MustCompile(`(?s)<tr>.*?</tr>`).FindAllString(tb, -1)
}

// bridgeRowOf is the row that shows the Hub and the adapter, or "".
func bridgeRowOf(body, hub, device string) string {
	for _, r := range tableRows(body) {
		if strings.Contains(r, "<bdi>"+hub+"</bdi>") && strings.Contains(r, "<bdi>"+device+"</bdi>") {
			return r
		}
	}
	return ""
}

func TestBridgesNav(t *testing.T) {
	_, b := listenerBrowser(t)
	for path, want := range map[string]string{"/bridges": `aria-current="page"`, "/bridges/new": `aria-current="true"`} {
		r := b.get(path)
		if r.Code != 200 {
			t.Fatalf("%s: %d", path, r.Code)
		}
		body := r.Body.String()
		side := regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(body)
		group := regexp.MustCompile(`(?s)<div class="nav-group"><h2>Virtual network</h2>.*?</div>`).FindString(side)
		item := regexp.MustCompile(`<a href="/bridges"[^>]*>`).FindString(group)
		if item == "" || !strings.Contains(item, want) {
			t.Errorf("%s: menu item %q, want %s in the Virtual network group", path, item, want)
		}
		if strings.Index(group, `href="/cascades"`) > strings.Index(group, `href="/bridges"`) {
			t.Errorf("%s: the bridges item is not after the cascades one", path)
		}
		if !strings.Contains(body, "Local Bridge") {
			t.Errorf("%s: no title", path)
		}
	}
	for p, want := range map[string]string{
		"/bridges": "/bridges", "/bridges/new": "/bridges/new", "/bridges/delete": "/bridges",
	} {
		if got := backPath(p); got != want {
			t.Errorf("backPath(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestBridgesList(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedLab(t, e)
			seedDynamicHub(t, e, "CLUSTER")
			// Registered in an order that is not the display order.
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth1"})               // Hub offline
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "GHOST", Device: "eth0"})             // no such Hub
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "nosuch0"})        // no such adapter
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "lab", Tap: true}) // a TAP that works
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "bad name!", Tap: true})
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "CLUSTER", Device: "eth0"}) // dynamic Hub: off
			r := b.get("/bridges")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			if strings.Contains(body, "!bridges.") {
				t.Error("a catalog key is missing")
			}
			type want struct{ hub, dev, state, tap string }
			cases := []want{
				{"CLUSTER", "eth0", "bridges.state_off", ""},
				{"DEFAULT", "bad name!", "bridges.state_error_tap", "tap_bad name!"},
				{"DEFAULT", "eth0", "bridges.state_running", ""},
				{"DEFAULT", "lab", "bridges.state_running", "tap_lab"},
				{"DEFAULT", "nosuch0", "bridges.state_error_device", ""},
				{"GHOST", "eth0", "bridges.state_hub_missing", ""},
				{"LAB", "eth1", "bridges.state_hub_offline", ""},
			}
			last := -1
			for _, c := range cases {
				row := bridgeRowOf(body, c.hub, c.dev)
				if row == "" {
					t.Errorf("no row for %s / %s\n%s", c.hub, c.dev, body)
					continue
				}
				// The state text is the content of its pill.
				if pill := ">" + e.trLang(lang, c.state) + "<"; !strings.Contains(row, pill) {
					t.Errorf("%s / %s: no %s in\n%s", c.hub, c.dev, pill, row)
				}
				if c.tap != "" && !strings.Contains(row, c.tap) {
					t.Errorf("%s / %s: no interface %s in\n%s", c.hub, c.dev, c.tap, row)
				}
				if c.tap == "" && strings.Contains(row, "tap_") {
					t.Errorf("%s / %s: an interface on a physical adapter\n%s", c.hub, c.dev, row)
				}
				if i := strings.Index(body, row); i < last {
					t.Errorf("%s / %s is out of order", c.hub, c.dev)
				} else {
					last = i
				}
				kind := "bridges.type_physical"
				if c.tap != "" {
					kind = "bridges.type_tap"
				}
				if !strings.Contains(row, ">"+e.trLang(lang, kind)+"<") {
					t.Errorf("%s / %s: no type %s in\n%s", c.hub, c.dev, kind, row)
				}
				// The delete form carries the Hub and the adapter as the server writes them.
				if !strings.Contains(row, `action="/bridges/delete"`) ||
					!strings.Contains(row, `name="hub" value="`+c.hub+`"`) ||
					!strings.Contains(row, `name="device" value="`+c.dev+`"`) {
					t.Errorf("%s / %s: no delete form in\n%s", c.hub, c.dev, row)
				}
				tapVal := "0"
				if c.tap != "" {
					tapVal = "1"
				}
				if !strings.Contains(row, `name="tap" value="`+tapVal+`"`) {
					t.Errorf("%s / %s: tap should be %s in\n%s", c.hub, c.dev, tapVal, row)
				}
			}
			if n := len(tableRows(body)); n != len(cases) {
				t.Errorf("%d rows, want %d", n, len(cases))
			}
			seen := map[string]string{}
			for _, k := range []string{"running", "error_device", "hub_offline", "hub_missing", "off"} {
				txt := e.trLang(lang, "bridges.state_"+k)
				if prev, ok := seen[txt]; ok {
					t.Errorf("%s and %s read the same: %q", prev, k, txt)
				}
				seen[txt] = k
			}
			// The two Error rows say what failed, in different words.
			if e.trLang(lang, "bridges.state_error_device_hint") == e.trLang(lang, "bridges.state_error_tap_hint") {
				t.Error("the two error hints read the same")
			}
			if !strings.Contains(bridgeRowOf(body, "DEFAULT", "nosuch0"), html.EscapeString(e.trLang(lang, "bridges.state_error_device_hint"))) ||
				!strings.Contains(bridgeRowOf(body, "DEFAULT", "bad name!"), html.EscapeString(e.trLang(lang, "bridges.state_error_tap_hint"))) ||
				!strings.Contains(bridgeRowOf(body, "GHOST", "eth0"), html.EscapeString(e.trLang(lang, "bridges.state_hub_missing_hint"))) {
				t.Errorf("a hint is missing\n%s", body)
			}
			// The tabs: the list is current, the form is the other.
			if tag := tabTag(body, "/bridges"); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("list tab: %q", tag)
			}
			if tag := tabTag(body, "/bridges/new"); tag == "" || strings.Contains(tag, "aria-current") {
				t.Errorf("new tab: %q", tag)
			}
			// The table is in a scrolling wrapper, with the Actions column.
			if !strings.Contains(body, `<div class="table-wrap"><table class="data">`) || !strings.Contains(body, `class="act-end"`) {
				t.Error("no table wrapper or actions column")
			}
		})
	}
}

// A bridge registered with the Hub spelled otherwise (vpncmd does not fold the
// name) belongs to the Hub that exists: its real state, not "no such Hub".
func TestBridgesHubSpelling(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "default", Device: "eth0"})
	r := b.get("/bridges")
	row := bridgeRowOf(r.Body.String(), "default", "eth0")
	if row == "" {
		t.Fatalf("no row\n%s", r.Body.String())
	}
	if !strings.Contains(row, ">"+e.tr("bridges.state_running")+"<") {
		t.Errorf("not running: %s", row)
	}
	if strings.Contains(row, e.tr("bridges.state_hub_missing")) {
		t.Errorf("shown as a missing Hub: %s", row)
	}
}

func TestBridgeState(t *testing.T) {
	hubs := []rpcapi.EnumHubItem{{HubName: "UP", Online: true}, {HubName: "DOWN"}}
	for _, c := range []struct {
		b    rpcapi.LocalBridge
		want string
	}{
		{rpcapi.LocalBridge{HubNameLB: "UP", Online: true, Active: true}, "bridges.state_running"},
		{rpcapi.LocalBridge{HubNameLB: "UP", Online: true, Active: true, TapMode: true}, "bridges.state_running"},
		{rpcapi.LocalBridge{HubNameLB: "UP", Online: true}, "bridges.state_error_device"},
		{rpcapi.LocalBridge{HubNameLB: "UP", Online: true, TapMode: true}, "bridges.state_error_tap"},
		{rpcapi.LocalBridge{HubNameLB: "DOWN"}, "bridges.state_hub_offline"},
		{rpcapi.LocalBridge{HubNameLB: "up"}, "bridges.state_off"},
		{rpcapi.LocalBridge{HubNameLB: "NONE"}, "bridges.state_hub_missing"},
		{rpcapi.LocalBridge{HubNameLB: "DOWN", Online: false, TapMode: true}, "bridges.state_hub_offline"},
	} {
		if got := bridgeState(c.b, hubs); got != c.want {
			t.Errorf("%+v: %s, want %s", c.b, got, c.want)
		}
	}
	if capsBool(rpcapi.Capslist{CapsList: []rpcapi.Caps{{CapsName: "a", CapsValue: 1}, {CapsName: "b", CapsValue: 0}}}, "a") != true ||
		capsBool(rpcapi.Capslist{CapsList: []rpcapi.Caps{{CapsName: "b", CapsValue: 0}}}, "b") ||
		capsBool(rpcapi.Capslist{}, "c") {
		t.Error("capsBool")
	}
}

func TestBridgesUnsupported(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.SetBridgeSupported(false)
			for _, path := range []string{"/bridges", "/bridges/new"} {
				before := e.fake.MethodCount("EnumHub")
				r := b.get(path)
				if r.Code != 200 {
					t.Fatalf("%s: %d", path, r.Code)
				}
				body := r.Body.String()
				wantBody(t, r, e.trLang(lang, "bridges.unsupported"), "NET_RAW,NET_ADMIN", "/dev/net/tun")
				if strings.Contains(body, "<table") || strings.Contains(body, `action="/bridges/new"`) || strings.Contains(body, `action="/bridges/delete"`) {
					t.Errorf("%s: a table or a form on a server without Local Bridge\n%s", path, body)
				}
				if e.fake.MethodCount("EnumHub") != before {
					t.Errorf("%s: EnumHub called on a server without Local Bridge", path)
				}
			}
		})
	}
}

func TestBridgesNewTab(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/bridges/new")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	body := r.Body.String()
	if tag := tabTag(body, "/bridges/new"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("new tab: %q", tag)
	}
	if strings.Contains(body, "<table") || strings.Contains(body, e.tr("bridges.unsupported")) {
		t.Error("the list or the notice on a supported server")
	}
}

func TestBridgesEmpty(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/bridges")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	if !strings.Contains(r.Body.String(), e.tr("bridges.empty")+` <a href="/bridges/new">`+e.tr("bridges.empty_link")+`</a>`) {
		t.Errorf("no empty text with a link to the form\n%s", r.Body.String())
	}
	e.fake.SetHubs()
	r = b.get("/bridges")
	body := r.Body.String()
	if !strings.Contains(body, e.tr("bridges.no_hubs")+` <a href="/hubs">`+e.tr("bridges.no_hubs_link")+`</a>`) {
		t.Errorf("no text with a link to the Hubs page\n%s", body)
	}
}

func TestBridgesReadFailed(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("EnumHub", 52)
	r := b.get("/bridges")
	if r.Code != http.StatusBadGateway {
		t.Errorf("a failed EnumHub: %d\n%s", r.Code, r.Body.String())
	}
	if strings.Contains(r.Body.String(), "<table") {
		t.Error("a table on a failed read")
	}
	e.fake.RefuseOnce("EnumLocalBridge", 52)
	if r := b.get("/bridges"); r.Code != http.StatusBadGateway {
		t.Errorf("a failed EnumLocalBridge: %d", r.Code)
	}
	e.fake.MalformedAfter("EnumLocalBridge")
	if r := b.get("/bridges"); r.Code == 200 {
		t.Error("a malformed reply was shown as a page")
	}
}

func TestBridgesNotice(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, k := range []string{"bridges.created", "bridges.deleted", "bridges.already_deleted", "bridges.deleted_other"} {
		r := b.get("/bridges?notice=" + k)
		wantBody(t, r, e.tr(k))
	}
	r := b.get("/bridges?notice=cascades.deleted")
	if strings.Contains(r.Body.String(), e.tr("cascades.deleted")) {
		t.Error("a notice outside the closed set is shown")
	}
}
