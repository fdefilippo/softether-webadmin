// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"cmp"
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// bridgeStartLimit bounds the waits for a bridge to change state: the server
// starts one in about half a second, so this is generous, and the polls end as
// soon as the state is the one wanted.
const bridgeStartLimit = 20 * time.Second

var rowRe = regexp.MustCompile(`(?s)<tr>.*?</tr>`)

// bridgesT is what the subtests of TestRealBridges use: the daemon, the
// generated API and the helpers, all bound to one *testing.T (see hubsT).
// eth is the network adapter the server lists, the one the physical bridges
// use.
type bridgesT struct {
	t    *testing.T
	d    *daemon
	api  rpcapi.API
	cred rpc.Credential
	eth  string
}

func (b bridgesT) at(t *testing.T) bridgesT {
	b.t, b.d = t, b.d.with(t)
	return b
}

func (b bridgesT) ctx() context.Context {
	b.t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	b.t.Cleanup(cancel)
	return c
}

func (b bridgesT) get(path string) string {
	b.t.Helper()
	rec := b.d.do("GET", path, nil)
	if rec.Code != http.StatusOK {
		b.t.Fatalf("GET %s: %s", path, brief(rec))
	}
	return rec.Body.String()
}

// bridges reads the Local Bridges of the server.
func (b bridgesT) bridges() []rpcapi.LocalBridge {
	b.t.Helper()
	l, err := b.api.EnumLocalBridge(b.ctx(), b.cred)
	if err != nil {
		b.t.Fatalf("EnumLocalBridge: %v", err)
	}
	return l.LocalBridgeList
}

// find is the bridge of the Hub and name (names compared as the server does),
// if the server has it.
func (b bridgesT) find(hub, dev string) (rpcapi.LocalBridge, bool) {
	b.t.Helper()
	for _, x := range b.bridges() {
		if softether.SameBridgeName(x.HubNameLB, hub) && softether.SameBridgeName(x.DeviceName, dev) {
			return x, true
		}
	}
	return rpcapi.LocalBridge{}, false
}

// wait polls until the bridge is there and ok accepts it, for at most
// bridgeStartLimit, and returns it. It is never a fixed sleep.
func (b bridgesT) wait(hub, dev, what string, ok func(rpcapi.LocalBridge) bool) rpcapi.LocalBridge {
	b.t.Helper()
	deadline := time.Now().Add(bridgeStartLimit)
	for {
		x, found := b.find(hub, dev)
		if found && ok(x) {
			return x
		}
		if !time.Now().Before(deadline) {
			b.t.Fatalf("bridge %s/%s: not %s after %s (present %v: online %v, active %v)", hub, dev, what, bridgeStartLimit, found, x.Online, x.Active)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (b bridgesT) waitActive(hub, dev string) rpcapi.LocalBridge {
	b.t.Helper()
	return b.wait(hub, dev, "active", func(x rpcapi.LocalBridge) bool { return x.Active })
}

// create posts the creation form as a browser does and returns the response.
func (b bridgesT) create(hub, kind, device, other, tap string, confirm bool) *httptest.ResponseRecorder {
	b.t.Helper()
	f := url.Values{
		"csrf": {b.d.csrf("/bridges/new")}, "hub": {hub}, "type": {kind},
		"device": {device}, "device_other": {other}, "tap_name": {tap},
	}
	if confirm {
		// "Create anyway" echoes the name the warnings were about.
		f.Set("confirm", "yes")
		f.Set("confirm_device", cmp.Or(device, other))
	}
	return b.d.do("POST", "/bridges/new", f)
}

// wantCreated checks the redirect of a creation to the list with its notice.
func (b bridgesT) wantCreated(rec *httptest.ResponseRecorder, what string) {
	b.t.Helper()
	b.wantNotice(rec, what, "bridges.created")
}

func (b bridgesT) wantNotice(rec *httptest.ResponseRecorder, what, notice string) {
	b.t.Helper()
	want := "/bridges?notice=" + notice
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		b.t.Fatalf("%s: %s; want 303 %s", what, brief(rec), want)
	}
	page := b.get(want)
	if !strings.Contains(page, template.HTMLEscapeString(catalogText(b.t, notice))) {
		b.t.Errorf("%s: the list does not show the notice %s", what, notice)
	}
}

// row is the table row of the list for the Hub and name.
func (b bridgesT) row(page, hub, dev string) string {
	b.t.Helper()
	for _, r := range rowRe.FindAllString(page, -1) {
		if strings.Contains(r, "<bdi>"+hub+"</bdi>") && strings.Contains(r, "<bdi>"+dev+"</bdi>") {
			return r
		}
	}
	b.t.Fatalf("the list has no row for %s/%s", hub, dev)
	return ""
}

// wantState checks the state the list shows for the bridge.
func (b bridgesT) wantState(hub, dev, state string) string {
	b.t.Helper()
	row := b.row(b.get("/bridges"), hub, dev)
	if !strings.Contains(row, template.HTMLEscapeString(catalogText(b.t, state))) {
		b.t.Errorf("the list shows %s/%s as %q; want %s (%q)", hub, dev, tagRe.ReplaceAllString(row, " "), state, catalogText(b.t, state))
	}
	return row
}

// remove posts the deletion form with the confirmation.
func (b bridgesT) remove(hub, dev string, tap bool, confirm bool) *httptest.ResponseRecorder {
	b.t.Helper()
	f := url.Values{"csrf": {b.d.csrf("/bridges")}, "hub": {hub}, "device": {dev}, "tap": {"0"}}
	if tap {
		f.Set("tap", "1")
	}
	if confirm {
		f.Set("confirm", "yes")
	}
	return b.d.do("POST", "/bridges/delete", f)
}

// TestRealBridges drives the Local Bridge page against a real server that
// runs with the permissions the Local Bridge needs: NET_RAW alone is not
// enough (spec 3.15, 3.17), the TAP interface needs NET_ADMIN and /dev/net/tun.
func TestRealBridges(t *testing.T) {
	apiURL, _ := StartVPNServerArgs(t, "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun")
	d := newDaemon(t, apiURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api := d.prober.API
	cred := rpc.Credential{Password: adminPassword}

	const hub = "DEFAULT"
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	eth, err := api.EnumEthernet(ctx, cred)
	if err != nil {
		t.Fatalf("EnumEthernet: %v", err)
	}
	if len(eth.EthList) == 0 {
		t.Fatal("EnumEthernet lists no network adapter: the container has none to bridge")
	}
	root := bridgesT{t: t, d: d, api: api, cred: cred, eth: eth.EthList[0].DeviceName}
	if got := root.bridges(); len(got) != 0 {
		t.Fatalf("a fresh server has %d Local Bridges, want none", len(got))
	}

	// The form offers the adapters the server lists, and the TAP type.
	t.Run("form", func(t *testing.T) {
		b := root.at(t)
		page := b.get("/bridges/new")
		if !strings.Contains(page, `<option value="`+template.HTMLEscapeString(b.eth)+`"`) {
			t.Errorf("the form does not offer the adapter %s", b.eth)
		}
		if !strings.Contains(page, `value="tap"`) {
			t.Error("the form does not offer the TAP type: the server reports b_tap_supported off")
		}
		if !strings.Contains(b.get("/bridges"), template.HTMLEscapeString(catalogText(t, "bridges.empty"))) {
			t.Error("the empty list does not say so")
		}
	})

	t.Run("physical", func(t *testing.T) {
		b := root.at(t)
		b.wantCreated(b.create(hub, "physical", b.eth, "", "", false), "create")
		x := b.waitActive(hub, b.eth)
		if x.TapMode || !x.Online {
			t.Errorf("EnumLocalBridge: TapMode %v, Online %v; want a physical bridge, online", x.TapMode, x.Online)
		}
		row := b.wantState(hub, b.eth, "bridges.state_running")
		if !strings.Contains(row, template.HTMLEscapeString(catalogText(t, "bridges.type_physical"))) {
			t.Error("the row does not show the physical type")
		}
	})

	t.Run("tap", func(t *testing.T) {
		b := root.at(t)
		b.wantCreated(b.create(hub, "tap", "", "", "lab", false), "create")
		x := b.waitActive(hub, "lab")
		if !x.TapMode {
			t.Error("EnumLocalBridge: the bridge is not a TAP one")
		}
		row := b.wantState(hub, "lab", "bridges.state_running")
		if !strings.Contains(row, "tap_lab") {
			t.Error("the row does not show the Linux interface tap_lab")
		}
	})

	t.Run("unlisted", func(t *testing.T) {
		b := root.at(t)
		// An adapter the server does not list: a warning first, nothing written.
		rec := b.create(hub, "physical", "", "nonesiste", "", false)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "bridges.warn_unlisted", "\u2068nonesiste\u2069"))) {
			t.Fatalf("create without confirmation: %s; want the warning that the adapter is not detected", brief(rec))
		}
		if _, ok := b.find(hub, "nonesiste"); ok {
			t.Fatal("the bridge was created before the confirmation")
		}
		b.wantCreated(b.create(hub, "physical", "", "nonesiste", "", true), "create anyway")
		x := b.wait(hub, "nonesiste", "online", func(x rpcapi.LocalBridge) bool { return x.Online })
		if x.Active {
			t.Error("a bridge to an adapter that does not exist is active")
		}
		b.wantState(hub, "nonesiste", "bridges.state_error_device")
	})

	t.Run("hub offline", func(t *testing.T) {
		b := root.at(t)
		csrf := b.d.csrf("/hubs")
		offline := b.d.do("POST", "/hubs/online", url.Values{"csrf": {csrf}, "hub": {hub}, "online": {"0"}, "confirm": {"yes"}})
		if offline.Code != http.StatusSeeOther || offline.Header().Get("Location") != "/hubs?notice=hubs.offline_done" {
			t.Fatalf("offline: %s", brief(offline))
		}
		// Every bridge of the Hub goes offline in its own time: wait for all of
		// them before asserting any, as the online leg below does.
		for _, x := range b.bridges() {
			if softether.SameBridgeName(x.HubNameLB, hub) {
				b.wait(hub, x.DeviceName, "offline", func(x rpcapi.LocalBridge) bool { return !x.Online })
			}
		}
		b.wantState(hub, b.eth, "bridges.state_hub_offline")
		b.wantState(hub, "lab", "bridges.state_hub_offline")

		online := b.d.do("POST", "/hubs/online", url.Values{"csrf": {csrf}, "hub": {hub}, "online": {"1"}})
		if online.Code != http.StatusSeeOther || online.Header().Get("Location") != "/hubs?notice=hubs.online_done" {
			t.Fatalf("online: %s", brief(online))
		}
		b.waitActive(hub, b.eth)
		b.waitActive(hub, "lab")
		b.wantState(hub, b.eth, "bridges.state_running")
		b.wantState(hub, "lab", "bridges.state_running")
	})

	t.Run("duplicate", func(t *testing.T) {
		b := root.at(t)
		before := len(b.bridges())
		// The same adapter, spelled in another case: the server compares ignoring it.
		rec := b.create(strings.ToLower(hub), "physical", strings.ToUpper(b.eth), "", "", false)
		if rec.Code != http.StatusConflict || !strings.Contains(brief(rec), catalogText(t, "bridges.exists")) {
			t.Fatalf("create the same adapter: %s; want 409 \"already exists\"", brief(rec))
		}
		// A TAP named like the existing TAP lab, in another case: the server compares by name.
		rec = b.create(hub, "tap", "", "", "LAB", false)
		if rec.Code != http.StatusConflict {
			t.Fatalf("create the same TAP: %s; want 409", brief(rec))
		}
		if after := len(b.bridges()); after != before {
			t.Errorf("EnumLocalBridge has %d bridges, was %d", after, before)
		}
	})

	t.Run("delete", func(t *testing.T) {
		b := root.at(t)
		for _, c := range []struct {
			dev string
			tap bool
		}{{b.eth, false}, {"lab", true}, {"nonesiste", false}} {
			// The question changes nothing, the answer does.
			rec := b.remove(hub, c.dev, c.tap, false)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/bridges/delete") {
				t.Fatalf("delete %s without confirmation: %s; want the confirmation page", c.dev, brief(rec))
			}
			if _, ok := b.find(hub, c.dev); !ok {
				t.Fatalf("%s was deleted before the confirmation", c.dev)
			}
			b.wantNotice(b.remove(hub, c.dev, c.tap, true), "delete "+c.dev, "bridges.deleted")
			if _, ok := b.find(hub, c.dev); ok {
				t.Errorf("EnumLocalBridge still lists %s", c.dev)
			}
		}
		if got := b.bridges(); len(got) != 0 {
			t.Errorf("EnumLocalBridge has %d bridges after the deletions, want none", len(got))
		}
		// Again: already gone.
		b.wantNotice(b.remove(hub, "lab", true, true), "delete again", "bridges.already_deleted")
	})

	t.Run("hub delete", func(t *testing.T) {
		b := root.at(t)
		const sede = "Sede"
		if _, err := b.api.CreateHub(b.ctx(), b.cred, rpcapi.CreateHub{HubName: sede, Online: true}); err != nil {
			t.Fatalf("CreateHub: %v", err)
		}
		b.wantCreated(b.create(sede, "physical", b.eth, "", "", false), "create physical")
		b.wantCreated(b.create(sede, "tap", "", "", "labs", false), "create tap")
		b.waitActive(sede, b.eth)
		b.waitActive(sede, "labs")
		// A bridge of the Hub that another tool registered with the Hub spelled
		// otherwise: the server compares ignoring case, so it is the Hub's.
		if _, err := b.api.AddLocalBridge(b.ctx(), b.cred, rpcapi.LocalBridge{HubNameLB: "sede", DeviceName: "altra", TapMode: false}); err != nil {
			t.Fatalf("AddLocalBridge sede/altra: %v", err)
		}
		// A bridge of another Hub stays.
		if _, err := b.api.AddLocalBridge(b.ctx(), b.cred, rpcapi.LocalBridge{HubNameLB: hub, DeviceName: "resta", TapMode: false}); err != nil {
			t.Fatalf("AddLocalBridge DEFAULT/resta: %v", err)
		}

		csrf := b.d.csrf("/hubs")
		rec := b.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {sede}})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `href="/bridges"`) {
			t.Fatalf("delete confirmation: %s; want the confirmation page, with the note on the Local Bridges", brief(rec))
		}
		if len(b.bridges()) != 4 {
			t.Fatalf("EnumLocalBridge has %d bridges before the deletion, want 4", len(b.bridges()))
		}
		rec = b.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {sede}, "confirm": {"yes"}})
		want := "/hubs?notice=hubs.deleted"
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Fatalf("delete the Hub: %s; want 303 %s", brief(rec), want)
		}
		for _, x := range b.bridges() {
			if softether.SameBridgeName(x.HubNameLB, sede) {
				t.Errorf("EnumLocalBridge still has a bridge of the deleted Hub: %s/%s", x.HubNameLB, x.DeviceName)
			}
		}
		if _, ok := b.find(hub, "resta"); !ok {
			t.Error("the bridge of another Hub went with the deleted one")
		}
	})
}

// TestRealBridgesUnsupported runs the page against a server whose container
// lacks the permissions: it answers 84 (not supported), and the page says so
// and writes nothing.
func TestRealBridgesUnsupported(t *testing.T) {
	// Docker grants NET_RAW by default, podman does not: drop it explicitly.
	apiURL, _ := StartVPNServerArgs(t, "--cap-drop", "NET_RAW")
	d := newDaemon(t, apiURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	b := bridgesT{t: t, d: d, api: d.prober.API, cred: rpc.Credential{Password: adminPassword}}

	// The server answers the code the page relies on.
	_, err := b.api.EnumLocalBridge(b.ctx(), b.cred)
	var apiErr *rpc.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != 84 {
		t.Fatalf("EnumLocalBridge on a container without permissions: err = %v; want the SoftEther error 84", err)
	}

	notice := template.HTMLEscapeString(catalogText(t, "bridges.unsupported"))
	for _, path := range []string{"/bridges", "/bridges/new"} {
		if page := b.get(path); !strings.Contains(page, notice) {
			t.Errorf("%s does not show the notice that Local Bridge is unsupported", path)
		}
	}
	rec := b.create("DEFAULT", "physical", "", "eth0", "", true)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), notice) {
		t.Errorf("create on an unsupported server: %s; want the unsupported notice", brief(rec))
	}
	// Deleting a Hub there leaves no note on bridges.
	csrf := d.csrf("/hubs")
	rec = d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {"DEFAULT"}, "confirm": {"yes"}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/hubs?notice=hubs.deleted" {
		t.Errorf("delete the Hub: %s; want 303 /hubs?notice=hubs.deleted", brief(rec))
	}
}
