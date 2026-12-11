// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

const wgNetPath = "/server/protocols/wireguard/network"

var wgNetVerRE = regexp.MustCompile(`name="ver" value="([^"]+)"`)

// wgNetGet opens the network form of hub and returns the page and its ver.
func wgNetGet(t *testing.T, b *browser, hub string) (body, ver string) {
	t.Helper()
	r := b.get(wgNetPath + "?hub=" + url.QueryEscape(hub))
	if r.Code != 200 {
		t.Fatalf("GET: %d\n%s", r.Code, r.Body.String())
	}
	m := wgNetVerRE.FindStringSubmatch(r.Body.String())
	if m == nil {
		t.Fatalf("no ver in the page\n%s", r.Body.String())
	}
	return r.Body.String(), m[1]
}

// wgNetForm is the form a browser sends from the page of hub.
func wgNetForm(b *browser, hub, ver, gw, mask, start, end string) url.Values {
	return url.Values{"csrf": {b.sessionCSRF()}, "hub": {hub}, "ver": {ver},
		"gateway": {gw}, "mask": {mask}, "pool_start": {start}, "pool_end": {end}}
}

// wgNetHub is a DEFAULT with 192.168.30.1/255.255.255.0, a session limit, NoEnum
// and no pool: what the form changes, and what it must leave.
func wgNetHub(t *testing.T, e *env) {
	t.Helper()
	e.fake.SetHubDefaults("DEFAULT", 0x011ea8c0, 0x00ffffff)
	cred := rpc.Credential{Password: adminPassword}
	h, err := e.srv.d.API.GetHub(context.Background(), cred, rpcapi.CreateHub{HubName: "DEFAULT"})
	if err != nil {
		t.Fatal(err)
	}
	h.MaxSession, h.NoEnum = 7, true
	if _, err := e.srv.d.API.SetHub(context.Background(), cred, h); err != nil {
		t.Fatal(err)
	}
}

// wgFakeHub is the DEFAULT Hub of the fake server.
func wgFakeHub(e *env) rpctest.FakeHub {
	for _, h := range e.fake.Hubs() {
		if h.Name == "DEFAULT" {
			return h
		}
	}
	panic("no DEFAULT Hub")
}

// setHubCalls is how many SetHub the panel sent: wgNetHub sent one of its own.
func setHubCalls(e *env) int { return e.fake.MethodCount("SetHub") - 1 }

func wgNetInput(t *testing.T, body, id string) string {
	t.Helper()
	m := regexp.MustCompile(`value="([^"]*)"`).FindStringSubmatch(inputByID(t, body, id))
	if m == nil {
		t.Fatalf("input %s has no value", id)
	}
	return m[1]
}

func TestWireGuardNetworkProposal(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang+"/SecureNAT on", func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.SetHubs("DEFAULT", "HQ")
			e.fake.SetHubDefaults("DEFAULT", 0x011ea8c0, 0x00ffffff)
			e.fake.SetSecureNAT("DEFAULT", true)
			// Two keys of DEFAULT without an entry, one with, one of HQ without.
			seedWgkAt(t, e, wgKeyOf('A'), "DEFAULT", "alice")
			seedWgkAt(t, e, wgKeyOf('B'), "DEFAULT", "bob")
			seedWgkAt(t, e, wgKeyOf('C'), "default", "carol")
			seedWgkAt(t, e, wgKeyOf('D'), "HQ", "dave")
			writeWgReg(t, e, wireguard.State{Clients: map[string]wireguard.Client{
				wgKeyOf('C'): {Hub: "DEFAULT", Address: addr("192.168.30.230")},
			}})
			body, _ := wgNetGet(t, b, "DEFAULT")
			T := func(key string, args ...any) string { return e.cat.T(lang, key, args...) }
			for id, want := range map[string]string{"gateway": "192.168.30.1", "mask": "255.255.255.0", "pool_start": "192.168.30.201", "pool_end": "192.168.30.250"} {
				if got := wgNetInput(t, body, id); got != want {
					t.Errorf("%s = %q, want %q", id, got, want)
				}
			}
			for _, w := range []string{T("wireguard.net_next_session"), T("wireguard.net_warn_unregistered", 2)} {
				if !strings.Contains(body, strings.ReplaceAll(strings.ReplaceAll(w, "'", "&#39;"), "\"", "&#34;")) && !strings.Contains(body, w) {
					t.Errorf("page lacks %q", w)
				}
			}
			if lang == "it" && !strings.Contains(body, "prossimo collegamento") {
				t.Error("no 'prossimo collegamento'")
			}
			// The gateway is SecureNAT's own: no gateway warning.
			if strings.Contains(body, T("wireguard.net_warn_gateway")) {
				t.Error("gateway warning")
			}
			// Nothing was written to look at it.
			if n := e.fake.MethodCount("SetHub"); n != 0 {
				t.Errorf("SetHub called %d times", n)
			}
		})
	}
	t.Run("SecureNAT off", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubDefaults("DEFAULT", 0x0101a8c0, 0x00ffffff)
		body, _ := wgNetGet(t, b, "DEFAULT")
		for id, want := range map[string]string{"gateway": "192.168.1.1", "mask": "255.255.255.0", "pool_start": "", "pool_end": ""} {
			if got := wgNetInput(t, body, id); got != want {
				t.Errorf("%s = %q, want %q", id, got, want)
			}
		}
		if strings.Contains(body, e.tr("wireguard.net_warn_unregistered", 0)) {
			t.Error("warning about no key")
		}
	})
	t.Run("pool set", func(t *testing.T) {
		// A pool in the registry is shown as it is, with the gateway and mask
		// of the Hub; no proposal, no warning about keys.
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		e.fake.SetSecureNAT("DEFAULT", true)
		seedWgkAt(t, e, wgKeyOf('A'), "DEFAULT", "alice")
		wgReady(t, e, func(st *wireguard.State) { st.SetPool("DEFAULT", wgPool("192.168.30.100", "192.168.30.120")) })
		body, _ := wgNetGet(t, b, "DEFAULT")
		for id, want := range map[string]string{"gateway": "192.168.30.1", "pool_start": "192.168.30.100", "pool_end": "192.168.30.120"} {
			if got := wgNetInput(t, body, id); got != want {
				t.Errorf("%s = %q, want %q", id, got, want)
			}
		}
		if strings.Contains(body, e.tr("wireguard.net_warn_unregistered", 1)) {
			t.Error("warning about keys with a pool")
		}
	})
	t.Run("gateway warning", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		e.fake.SetSecureNAT("DEFAULT", true)
		e.fake.SetHubDefaults("DEFAULT", 0x0207a8c0, 0x00ffffff) // 192.168.7.2
		wgReady(t, e, nil)
		body, _ := wgNetGet(t, b, "DEFAULT")
		wantBody(t, b.lastRec, e.tr("wireguard.net_warn_gateway"))
		_ = body
	})
}

// Item 7 of the final review: an address registered outside the pool
// (Register address) that a new gateway or mask leaves outside the network
// is a warning, on the form and on the Client tab after the save; the save
// goes through.
func TestWireGuardNetworkOutsideWarning(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNetHub(t, e)
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	wgReady(t, e, func(st *wireguard.State) {
		st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Name: "old laptop", Address: addr("192.168.30.50")}
	})
	warn := e.tr("wireguard.net_warn_outside", "old laptop")
	body, ver := wgNetGet(t, b, "DEFAULT")
	if strings.Contains(body, html.EscapeString(warn)) {
		t.Fatal("warning while the address is inside the network")
	}
	// A form with an error shows the warning for the network it holds.
	r := b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.4.50"))
	if r.Code != 400 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, warn)
	wantRedirect(t, b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50")), wgClients("DEFAULT", "wireguard.network_saved"))
	wantBody(t, b.get(wgClients("DEFAULT", "wireguard.network_saved")), warn)
	wgNetGet(t, b, "DEFAULT")
	wantBody(t, b.lastRec, warn)
}

func TestWireGuardNetworkSave(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNetHub(t, e)
	before := wgFakeHub(e)
	_, ver := wgNetGet(t, b, "DEFAULT")
	f := wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50")
	wantRedirect(t, b.post(wgNetPath, f), wgClients("DEFAULT", "wireguard.network_saved"))
	if n := setHubCalls(e); n != 1 {
		t.Fatalf("SetHub called %d times", n)
	}
	var sent rpcapi.CreateHub
	if err := json.Unmarshal(e.fake.LastParams("SetHub"), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.DefaultGateway != 0x0100000a || sent.DefaultSubnet != 0x0000ffff {
		t.Errorf("sent gateway %#x, mask %#x", sent.DefaultGateway, sent.DefaultSubnet)
	}
	if sent.AdminPasswordPlainText != "" || sent.HubName != "DEFAULT" {
		t.Errorf("sent %+v", sent)
	}
	got := wgFakeHub(e)
	if got.DefaultGateway != 0x0100000a || got.DefaultSubnet != 0x0000ffff {
		t.Errorf("Hub gateway %#x, mask %#x", got.DefaultGateway, got.DefaultSubnet)
	}
	if got.Online != before.Online || got.Type != before.Type || got.MaxSession != 7 || !got.NoEnum || got.Password != before.Password {
		t.Errorf("Hub %+v, was %+v", got, before)
	}
	if p, ok := readWgReg(t, e).Pool("DEFAULT"); !ok || p != wgPool("10.0.5.10", "10.0.5.50") {
		t.Errorf("pool in the registry = %+v, %v", p, ok)
	}
	if !auditLine(e, `"action":"wireguard_network_saved"`, `"method":"SetHub"`, `"result":"ok"`, `"hub":"DEFAULT"`) {
		t.Errorf("audit\n%s", e.audit.String())
	}
	for _, v := range []string{"10.0.5", "10.0.0.1", "255.255"} {
		if strings.Contains(e.audit.String(), v) {
			t.Errorf("the audit holds %q", v)
		}
	}
	// The Client tab says so and shows the network.
	wantBody(t, b.get(wgClients("DEFAULT", "wireguard.network_saved")), e.tr("wireguard.network_saved"), "10.0.5.10", "10.0.5.50", "255.255.0.0")
	// The form now shows the saved values, with a ver that changed.
	body, ver2 := wgNetGet(t, b, "DEFAULT")
	if ver2 == ver || wgNetInput(t, body, "pool_start") != "10.0.5.10" || wgNetInput(t, body, "gateway") != "10.0.0.1" {
		t.Errorf("form after the save: ver %s -> %s\n%s", ver, ver2, body)
	}
}

func TestWireGuardNetworkSaveHubCase(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNetHub(t, e)
	_, ver := wgNetGet(t, b, "DEFAULT")
	wantRedirect(t, b.post(wgNetPath, wgNetForm(b, "default", ver, "192.168.30.1", "255.255.255.0", "192.168.30.201", "192.168.30.250")), wgClients("DEFAULT", "wireguard.network_saved"))
	if _, ok := readWgReg(t, e).Hubs["default"]; !ok {
		t.Errorf("registry: %+v", readWgReg(t, e).Hubs)
	}
}

func TestWireGuardNetworkSavePoolOnly(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNetHub(t, e)
	_, ver := wgNetGet(t, b, "DEFAULT")
	wantRedirect(t, b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "192.168.30.1", "255.255.255.0", "192.168.30.201", "192.168.30.250")), wgClients("DEFAULT", "wireguard.network_saved"))
	if n := setHubCalls(e); n != 0 {
		t.Errorf("SetHub called %d times", n)
	}
	if p, ok := readWgReg(t, e).Pool("DEFAULT"); !ok || p != wgPool("192.168.30.201", "192.168.30.250") {
		t.Errorf("pool = %+v, %v", p, ok)
	}
	if !auditLine(e, `"action":"wireguard_network_saved"`, `"result":"ok"`) || strings.Contains(e.audit.String(), `"method":"SetHub"`) {
		t.Errorf("audit\n%s", e.audit.String())
	}

	// A form that changes nothing writes nothing.
	_, ver = wgNetGet(t, b, "DEFAULT")
	file := readWgRegFile(t, e)
	wantRedirect(t, b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "192.168.30.1", "255.255.255.0", "192.168.30.201", "192.168.30.250")), wgClients("DEFAULT", "wireguard.net_unchanged"))
	if !bytes.Equal(readWgRegFile(t, e), file) || setHubCalls(e) != 0 {
		t.Error("something was written")
	}

	// Only the gateway: SetHub, the registry as it is.
	_, ver = wgNetGet(t, b, "DEFAULT")
	file = readWgRegFile(t, e)
	wantRedirect(t, b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "192.168.30.2", "255.255.255.0", "192.168.30.201", "192.168.30.250")), wgClients("DEFAULT", "wireguard.network_saved"))
	if setHubCalls(e) != 1 || !bytes.Equal(readWgRegFile(t, e), file) {
		t.Errorf("SetHub %d times, registry %s", setHubCalls(e), readWgRegFile(t, e))
	}
}

func TestWireGuardNetworkInvalid(t *testing.T) {
	assigned := wgKeyOf('A')
	named := wgKeyOf('B')
	cases := map[string]struct {
		snat                 string // "", "dhcp" or "nodhcp": SecureNAT off, on with DHCP, on without
		gw, mask, start, end string
		field, msg           string
		args                 []any
		want                 []string
	}{
		"mask":           {"", "192.168.30.1", "255.0.255.0", "192.168.30.201", "192.168.30.250", "mask", "wireguard.net_mask_bad", nil, nil},
		"mask /31":       {"", "192.168.30.1", "255.255.255.254", "192.168.30.201", "192.168.30.250", "mask", "wireguard.net_mask_bad", nil, nil},
		"gateway":        {"", "0.0.0.0", "255.255.255.0", "192.168.30.201", "192.168.30.250", "gateway", "wireguard.net_gateway_bad", nil, nil},
		"gateway edge":   {"", "192.168.30.0", "255.255.255.0", "192.168.30.201", "192.168.30.250", "gateway", "wireguard.net_gateway_bad", nil, nil},
		"no pool":        {"", "192.168.30.1", "255.255.255.0", "", "", "pool_start", "wireguard.net_pool_missing", nil, nil},
		"no end":         {"", "192.168.30.1", "255.255.255.0", "192.168.30.201", "", "pool_end", "wireguard.net_pool_missing", nil, nil},
		"outside start":  {"", "192.168.30.1", "255.255.255.0", "192.168.29.201", "192.168.30.250", "pool_start", "wireguard.net_pool_outside", nil, nil},
		"order":          {"", "192.168.30.1", "255.255.255.0", "192.168.30.250", "192.168.30.201", "pool_end", "wireguard.net_pool_order", nil, nil},
		"gateway in":     {"", "192.168.30.1", "255.255.255.0", "192.168.30.1", "192.168.30.50", "pool_start", "wireguard.net_pool_gateway", nil, nil},
		"edge":           {"", "192.168.30.100", "255.255.255.0", "192.168.30.0", "192.168.30.10", "pool_start", "wireguard.net_pool_edge", nil, nil},
		"broadcast":      {"", "192.168.30.100", "255.255.255.0", "192.168.30.250", "192.168.30.255", "pool_start", "wireguard.net_pool_edge", nil, nil},
		"dhcp":           {"dhcp", "192.168.30.1", "255.255.255.0", "192.168.30.150", "192.168.30.250", "pool_start", "wireguard.net_pool_dhcp", nil, nil},
		"host":           {"nodhcp", "192.168.30.254", "255.255.255.0", "192.168.30.1", "192.168.30.20", "pool_start", "wireguard.net_pool_host", nil, nil},
		"assigned":       {"", "192.168.30.1", "255.255.255.0", "192.168.30.201", "192.168.30.230", "pool_start", "wireguard.net_pool_assigned", []any{"telefono Mario, " + named[:8] + "…"}, []string{"telefono Mario", named[:8]}},
		"not an address": {"", "abc", "255.255.255.0", "192.168.30.201", "192.168.30.250", "gateway", "wireguard.net_addr_bad", nil, nil},
		"IPv6":           {"", "192.168.30.1", "255.255.255.0", "fe80::1", "192.168.30.250", "pool_start", "wireguard.net_addr_bad", nil, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			wgNetHub(t, e)
			switch tc.snat {
			case "dhcp":
				e.fake.SetSecureNAT("DEFAULT", true)
			case "nodhcp":
				e.fake.SetSecureNAT("DEFAULT", true)
				o := e.fake.SecureNATOption("DEFAULT")
				o.UseDhcp = false
				e.fake.PutSecureNATOption("DEFAULT", o)
			}
			seedWgkAt(t, e, assigned, "DEFAULT", "alice")
			seedWgkAt(t, e, named, "DEFAULT", "bob")
			wgReady(t, e, func(st *wireguard.State) {
				st.Clients[assigned] = wireguard.Client{Hub: "DEFAULT", Name: "telefono Mario", Address: addr("192.168.30.240")}
				st.Clients[named] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.241")}
			})
			file := readWgRegFile(t, e)
			_, ver := wgNetGet(t, b, "DEFAULT")
			r := b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, tc.gw, tc.mask, tc.start, tc.end))
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, tc.field, e.tr(tc.msg, tc.args...))
			for _, w := range tc.want {
				wantBody(t, r, w)
			}
			// The form shows what was sent.
			if got := wgNetInput(t, r.Body.String(), "gateway"); got != tc.gw {
				t.Errorf("gateway shown again as %q", got)
			}
			if n := setHubCalls(e); n != 0 {
				t.Errorf("SetHub called %d times", n)
			}
			if got := readWgRegFile(t, e); !bytes.Equal(got, file) {
				t.Errorf("the registry changed: %s", got)
			}
			if strings.Count(r.Body.String(), `class="err"`) != 1 {
				t.Errorf("not exactly one error: %d", strings.Count(r.Body.String(), `class="err"`))
			}
		})
	}
}

// ver covers the gateway and mask the form read and the pool of the registry.
func TestWireGuardNetworkConflict(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, e *env){
		"gateway": func(t *testing.T, e *env) { e.fake.SetHubDefaults("DEFAULT", 0x0207a8c0, 0x00ffffff) },
		"mask":    func(t *testing.T, e *env) { e.fake.SetHubDefaults("DEFAULT", 0x011ea8c0, 0x0000ffff) },
		"pool": func(t *testing.T, e *env) {
			writeWgReg(t, e, wireguard.State{Hubs: map[string]wireguard.Pool{"default": wgPool("192.168.30.100", "192.168.30.120")}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			wgNetHub(t, e)
			_, ver := wgNetGet(t, b, "DEFAULT")
			change(t, e)
			file := readWgRegFile(t, e)
			hub := wgFakeHub(e)
			gw, mask := hub.DefaultGateway, hub.DefaultSubnet
			r := b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50"))
			if r.Code != 409 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("wireguard.net_conflict"), `disabled aria-describedby="wg-net-conflict"`, `name="ver" value="`+ver+`"`)
			// What was sent is shown again.
			if wgNetInput(t, r.Body.String(), "gateway") != "10.0.0.1" || wgNetInput(t, r.Body.String(), "pool_end") != "10.0.5.50" {
				t.Error("the form does not show what was sent")
			}
			wantBody(t, r, `href="`+wgNetPath+`?hub=DEFAULT"`)
			if setHubCalls(e) != 0 || !bytes.Equal(readWgRegFile(t, e), file) || wgFakeHub(e).DefaultGateway != gw || wgFakeHub(e).DefaultSubnet != mask {
				t.Error("something was written")
			}
		})
	}
}

func TestWireGuardNetworkRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNetHub(t, e)
	_, ver := wgNetGet(t, b, "DEFAULT")
	e.fake.RefuseOnce("SetHub", 52)
	r := b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50"))
	if r.Code != 502 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	if _, ok := readWgReg(t, e).Pool("DEFAULT"); ok {
		t.Error("the pool was saved")
	}
	if setHubCalls(e) != 1 {
		t.Errorf("SetHub called %d times", setHubCalls(e))
	}
	if !auditLine(e, `"action":"wireguard_network_saved"`, `"method":"SetHub"`, `"result":"refused"`) {
		t.Errorf("audit\n%s", e.audit.String())
	}
}

func TestWireGuardNetworkUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		_, ver := wgNetGet(t, b, "DEFAULT")
		e.fake.DropAfter("SetHub")
		wantRedirect(t, b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50")), wgClients("DEFAULT", "wireguard.network_saved"))
		if setHubCalls(e) != 1 {
			t.Errorf("SetHub called %d times", setHubCalls(e))
		}
		if p, ok := readWgReg(t, e).Pool("DEFAULT"); !ok || p != wgPool("10.0.5.10", "10.0.5.50") {
			t.Errorf("pool = %+v, %v", p, ok)
		}
		if h := wgFakeHub(e); h.DefaultGateway != 0x0100000a {
			t.Errorf("gateway %#x", h.DefaultGateway)
		}
		if !auditLine(e, `"action":"wireguard_network_saved"`, `"method":"SetHub"`, `"result":"uncertain"`) {
			t.Errorf("audit\n%s", e.audit.String())
		}
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		_, ver := wgNetGet(t, b, "DEFAULT")
		e.fake.DropBefore("SetHub")
		r := b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50"))
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("wireguard.net_current", "192.168.30.1", "255.255.255.0"))
		if setHubCalls(e) != 1 {
			t.Errorf("SetHub called %d times", setHubCalls(e))
		}
		if _, ok := readWgReg(t, e).Pool("DEFAULT"); ok {
			t.Error("the pool was saved")
		}
		if h := wgFakeHub(e); h.DefaultGateway != 0x011ea8c0 {
			t.Errorf("gateway %#x", h.DefaultGateway)
		}
	})
}

func TestWireGuardNetworkUnknownHub(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNetHub(t, e)
	for name, r := range map[string]func() int{
		"GET":       func() int { return b.get(wgNetPath + "?hub=NOPE").Code },
		"GET empty": func() int { return b.get(wgNetPath).Code },
		"POST": func() int {
			return b.post(wgNetPath, wgNetForm(b, "NOPE", "x", "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50")).Code
		},
	} {
		if code := r(); code != 404 {
			t.Errorf("%s: %d", name, code)
		}
	}
	wantErrorPage(t, b.lastRec, "/server/protocols/wireguard/clients")
	wantBody(t, b.lastRec, e.tr("protocols.hub_unknown"))
	if setHubCalls(e) != 0 || readWgRegFile(t, e) != nil {
		t.Error("something was written")
	}
}

func TestWireGuardNetworkBadForm(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNetHub(t, e)
	_, ver := wgNetGet(t, b, "DEFAULT")
	gets := e.fake.MethodCount("GetHub")
	good := func() url.Values {
		return wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50")
	}
	for name, mod := range map[string]func(url.Values){
		"repeated gateway": func(v url.Values) { v.Add("gateway", "10.0.0.2") },
		"repeated hub":     func(v url.Values) { v.Add("hub", "HQ") },
		"repeated ver":     func(v url.Values) { v.Add("ver", ver) },
		"no gateway":       func(v url.Values) { v.Del("gateway") },
		"no mask":          func(v url.Values) { v.Del("mask") },
		"no pool_start":    func(v url.Values) { v.Del("pool_start") },
		"no pool_end":      func(v url.Values) { v.Del("pool_end") },
		"no ver":           func(v url.Values) { v.Del("ver") },
		"no hub":           func(v url.Values) { v.Del("hub") },
	} {
		v := good()
		mod(v)
		if r := b.post(wgNetPath, v); r.Code != 400 {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	if r := b.post(wgNetPath, url.Values{"gateway": {"10.0.0.1"}}); r.Code == 303 || r.Code == 200 {
		t.Errorf("no CSRF: %d", r.Code)
	}
	if setHubCalls(e) != 0 || e.fake.MethodCount("GetHub") != gets || readWgRegFile(t, e) != nil {
		t.Error("a call was made")
	}
}

func TestWireGuardNetworkRegistryBroken(t *testing.T) {
	t.Run("broken file", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		breakWgReg(t, e)
		file := readWgRegFile(t, e)
		r := b.get(wgNetPath + "?hub=DEFAULT")
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("wireguard.registry_broken"), `disabled aria-describedby="wg-registry"`)
		ver := wgNetVerRE.FindStringSubmatch(r.Body.String())[1]
		r = b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50"))
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("wireguard.registry_broken"))
		wantErrorPage(t, r, "/server/protocols/wireguard/clients?hub=DEFAULT")
		if setHubCalls(e) != 0 || !bytes.Equal(readWgRegFile(t, e), file) {
			t.Error("something was written")
		}
		if !auditLine(e, `"action":"wireguard_network_saved"`, `"result":"error"`) {
			t.Errorf("audit\n%s", e.audit.String())
		}
	})
	t.Run("no state directory", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		e.srv.d.Cfg.StateDir = ""
		e.srv = NewServer(e.srv.d)
		r := b.get(wgNetPath + "?hub=DEFAULT")
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("wireguard.registry_broken"))
		ver := wgNetVerRE.FindStringSubmatch(r.Body.String())[1]
		if r := b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50")); r.Code != 409 {
			t.Fatal(r.Code)
		}
		if setHubCalls(e) != 0 {
			t.Error("SetHub was called")
		}
	})
}

// The registry that cannot be written after SetHub: the gateway and the mask
// are saved, the pool is not, and the page says so; with only the pool to save
// it is an error page.
func TestWireGuardNetworkRegistryNotSaved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions")
	}
	if os.Geteuid() == 0 {
		t.Skip("a directory cannot be made unwritable for root")
	}
	setup := func(t *testing.T) (*env, *browser, string) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		writeWgReg(t, e, wireguard.State{Endpoint: "vpn.example.org:51820"})
		_, ver := wgNetGet(t, b, "DEFAULT")
		if err := os.Chmod(e.cfg.StateDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(e.cfg.StateDir, 0o700) })
		return e, b, ver
	}
	t.Run("after SetHub", func(t *testing.T) {
		e, b, ver := setup(t)
		wantRedirect(t, b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "10.0.0.1", "255.255.0.0", "10.0.5.10", "10.0.5.50")), wgClients("DEFAULT", "wireguard.registry_not_saved"))
		if h := wgFakeHub(e); h.DefaultGateway != 0x0100000a {
			t.Errorf("gateway %#x", h.DefaultGateway)
		}
		if _, ok := readWgReg(t, e).Pool("DEFAULT"); ok {
			t.Error("the pool was saved")
		}
		wantBody(t, b.get(wgClients("DEFAULT", "wireguard.registry_not_saved")), e.tr("wireguard.registry_not_saved"))
		if !auditLine(e, `"action":"wireguard_network_saved"`, `"method":"SetHub"`, `"result":"error"`) {
			t.Errorf("audit\n%s", e.audit.String())
		}
	})
	t.Run("pool only", func(t *testing.T) {
		e, b, ver := setup(t)
		r := b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "192.168.30.1", "255.255.255.0", "192.168.30.201", "192.168.30.250"))
		if r.Code != 500 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("wireguard.net_pool_not_saved"))
		wantErrorPage(t, r, "/server/protocols/wireguard/clients?hub=DEFAULT")
		if setHubCalls(e) != 0 {
			t.Error("SetHub was called")
		}
	})
}

// A page and a save of another Hub do not mix: the form of HQ carries HQ.
func TestWireGuardNetworkOtherHub(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "HQ")
	e.fake.SetHubDefaults("DEFAULT", 0x011ea8c0, 0x00ffffff)
	e.fake.SetHubDefaults("HQ", 0x0101a8c0, 0x00ffffff)
	body, ver := wgNetGet(t, b, "HQ")
	wantBody(t, b.lastRec, `name="hub" value="HQ"`, `href="/server/protocols/wireguard/clients?hub=HQ"`)
	if wgNetInput(t, body, "gateway") != "192.168.1.1" {
		t.Error("gateway of another Hub")
	}
	wantRedirect(t, b.post(wgNetPath, wgNetForm(b, "HQ", ver, "192.168.1.1", "255.255.255.0", "192.168.1.100", "192.168.1.200")), wgClients("HQ", "wireguard.network_saved"))
	if p, ok := readWgReg(t, e).Pool("HQ"); !ok || p != wgPool("192.168.1.100", "192.168.1.200") {
		t.Errorf("pool of HQ = %+v, %v", p, ok)
	}
	if _, ok := readWgReg(t, e).Pool("DEFAULT"); ok {
		t.Error("a pool for DEFAULT")
	}
}

func TestWireGuardNetworkPage(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			wgNetHub(t, e)
			r := b.get(wgNetPath + "?hub=DEFAULT")
			T := func(key string, args ...any) string { return e.cat.T(lang, key, args...) }
			wantBody(t, r, T("wireguard.net_title"), T("wireguard.gateway"), T("wireguard.mask"), T("wireguard.pool_start"), T("wireguard.pool_end"),
				T("wireguard.net_next_session"), T("hub.save"), `name="csrf"`, `method="post"`, `action="/server/protocols/wireguard/network"`)
			for _, bad := range []string{"<style", " style=", " onclick=", " onchange=", " onsubmit="} {
				if strings.Contains(r.Body.String(), bad) {
					t.Errorf("page has %q", bad)
				}
			}
			for _, tag := range regexp.MustCompile(`<script[^>]*>`).FindAllString(r.Body.String(), -1) {
				if !strings.Contains(tag, " src=") {
					t.Errorf("inline script %s", tag)
				}
			}
		})
	}
}

// The warning of the SecureNAT settings (spec 6.11): the pool of the Hub in
// the registry that the DHCP range, as saved or as sent, touches. It does not
// stop the save.
func TestSecureNATSettingsWireGuardPool(t *testing.T) {
	const settings = "/hub/securenat/settings?hub=DEFAULT"
	warn := func(e *env) string { return e.tr("hubsnat.wg_pool_overlap", "192.168.30.150–192.168.30.250") }
	t.Run("saved range", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetSecureNAT("DEFAULT", true)
		wgReady(t, e, func(st *wireguard.State) { st.SetPool("DEFAULT", wgPool("192.168.30.150", "192.168.30.250")) })
		r := b.get(settings)
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, warn(e), `id="snat-wg-pool"`)
		// Above the DHCP section.
		if i, j := strings.Index(r.Body.String(), `id="snat-wg-pool"`), strings.Index(r.Body.String(), `id="snat-dhcp"`); i < 0 || j < i {
			t.Errorf("the warning is at %d, the DHCP section at %d", i, j)
		}
	})
	t.Run("no overlap", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetSecureNAT("DEFAULT", true)
		wgReady(t, e, nil) // .201-.250: outside .10-.200
		if strings.Contains(b.get(settings).Body.String(), "snat-wg-pool") {
			t.Error("warning without an overlap")
		}
	})
	t.Run("no pool", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetSecureNAT("DEFAULT", true)
		if strings.Contains(b.get(settings).Body.String(), "snat-wg-pool") {
			t.Error("warning without a pool")
		}
	})
	t.Run("registry broken", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetSecureNAT("DEFAULT", true)
		breakWgReg(t, e)
		r := b.get(settings)
		if r.Code != 200 || strings.Contains(r.Body.String(), "snat-wg-pool") {
			t.Errorf("%d, with a warning: %v", r.Code, strings.Contains(r.Body.String(), "snat-wg-pool"))
		}
	})
	t.Run("another Hub's pool", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs("DEFAULT", "HQ")
		e.fake.SetSecureNAT("DEFAULT", true)
		wgReady(t, e, func(st *wireguard.State) { st.SetPool("HQ", wgPool("192.168.30.150", "192.168.30.250")) })
		if strings.Contains(b.get(settings).Body.String(), "snat-wg-pool") {
			t.Error("the pool of HQ warns on DEFAULT")
		}
	})
	t.Run("range sent", func(t *testing.T) {
		// The saved range does not touch the pool; the one sent does, and
		// the form is rejected for another reason: the warning is on that page.
		e, b := listenerBrowser(t)
		e.fake.SetSecureNAT("DEFAULT", true)
		wgReady(t, e, func(st *wireguard.State) { st.SetPool("DEFAULT", wgPool("192.168.30.210", "192.168.30.250")) })
		_, form := snatSettingsGet(t, b, settings)
		if strings.Contains(form, "snat-wg-pool") {
			t.Fatal("warning before")
		}
		v := snatSubmitted(form)
		v.Set("dhcp_end", "192.168.30.230")
		v.Set("mtu", "abc") // refused for another reason
		v.Set("hub", "DEFAULT")
		r := b.post("/hub/securenat/settings", func() url.Values { v.Set("csrf", b.sessionCSRF()); return v }())
		wantBody(t, r, e.tr("hubsnat.wg_pool_overlap", "192.168.30.210–192.168.30.250"))
		if e.fake.MethodCount("SetSecureNATOption") != 0 {
			t.Error("the form was saved")
		}
	})
	t.Run("does not block", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetSecureNAT("DEFAULT", true)
		wgReady(t, e, func(st *wireguard.State) { st.SetPool("DEFAULT", wgPool("192.168.30.150", "192.168.30.250")) })
		_, form := snatSettingsGet(t, b, settings)
		v := snatSubmitted(form)
		v.Set("mtu", "1400")
		v.Set("csrf", b.sessionCSRF())
		r := b.post("/hub/securenat/settings", v)
		if r.Code != 303 || e.fake.MethodCount("SetSecureNATOption") != 1 {
			t.Errorf("%d, SetSecureNATOption called %d times", r.Code, e.fake.MethodCount("SetSecureNATOption"))
		}
	})
}
