// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"html"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The exit of a Virtual Hub for its WireGuard clients (Hub exit design, 3):
// a Local Bridge, a cascade connection, an interface of a Virtual Layer 3
// Switch or SecureNAT. Without one the WireGuard pages warn; nothing is
// blocked.

// wgNoExitBridges is the link of the warning to the Local Bridge page.
const wgNoExitBridges = `<a class="btn" href="/bridges">`

// wantNoText fails when body holds text, as it is or escaped.
func wantNoText(t *testing.T, body, what, text string) {
	t.Helper()
	if strings.Contains(body, text) || strings.Contains(body, html.EscapeString(text)) {
		t.Errorf("%s: the page has %q", what, text)
	}
}

// wgCascade adds a cascade connection, offline, to hub.
func wgCascade(t *testing.T, e *env, hub string) {
	t.Helper()
	in := rpcapi.CreateLink{HubName_Ex: hub, AccountName: "uscita", Hostname: "vpn.b.example.it", Port: 443,
		HubName: "SEDE", Username: "u", AuthType: rpcapi.ClientAuthTypeAnonymous}
	if _, err := e.srv.d.API.CreateLink(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
}

// wgL3 adds a stopped Virtual Layer 3 Switch named name with the interface
// ip/mask on hub.
func wgL3(e *env, name, hub, ip, mask string) {
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: name, Ifs: []rpctest.FakeL3If{{Hub: hub, IP: ip, Mask: mask}}})
}

func TestWireGuardClientsExit(t *testing.T) {
	noExit := func(e *env) string { return e.tr("wireguard.net_warn_no_exit") }
	factory := func(e *env) string { return e.tr("wireguard.net_warn_factory") }

	t.Run("no exit", func(t *testing.T) {
		for _, lang := range []string{"en", "it"} {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			wgReady(t, e, nil)
			r := b.get(wgClients("DEFAULT", ""))
			if r.Code != 200 {
				t.Fatalf("%s: %d", lang, r.Code)
			}
			wantBody(t, r, e.trLang(lang, "wireguard.net_warn_no_exit"), wgNoExitBridges+html.EscapeString(e.trLang(lang, "hubs.open_bridges"))+`</a>`)
			// A warning, not a block: New client stays.
			wantBody(t, r, `href="/server/protocols/wireguard/new?hub=DEFAULT"`)
			wantNoText(t, r.Body.String(), lang, e.trLang(lang, "wireguard.net_warn_factory"))
		}
	})
	t.Run("no exit, no pool yet", func(t *testing.T) {
		e, b := listenerBrowser(t)
		r := b.get(wgClients("DEFAULT", ""))
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, noExit(e), wgNoExitBridges)
	})
	t.Run("bridge, Hub spelled otherwise", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgReady(t, e, nil)
		e.fake.SetHubDefaults("DEFAULT", 0x0101a8c0, wgHub30Mask) // 192.168.1.1
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "default", Device: "eth0"})
		body := b.get(wgClients("DEFAULT", "")).Body.String()
		wantNoText(t, body, "bridge", noExit(e))
		wantNoText(t, body, "bridge", factory(e))
		if strings.Contains(body, wgNoExitBridges) {
			t.Error("bridge: link to the Local Bridges")
		}
	})
	t.Run("bridge of another Hub", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs("DEFAULT", "HQ")
		wgReady(t, e, nil)
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "HQ", Device: "eth0"})
		wantBody(t, b.get(wgClients("DEFAULT", "")), noExit(e))
	})
	t.Run("bridge and the factory gateway", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgReady(t, e, nil) // DEFAULT on 192.168.30.1/24
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
		r := b.get(wgClients("DEFAULT", ""))
		wantBody(t, r, factory(e))
		wantNoText(t, r.Body.String(), "factory", noExit(e))
	})
	// The factory gateway is worth its warning before a pool is saved too.
	t.Run("bridge and the factory gateway, no pool", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubDefaults("DEFAULT", wgHub30Gateway, wgHub30Mask)
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
		r := b.get(wgClients("DEFAULT", ""))
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, factory(e))
		wantNoText(t, r.Body.String(), "factory, no pool", noExit(e))
	})
	// SecureNAT's gateway warning waits for a pool, as before.
	t.Run("SecureNAT gateway, no pool", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetSecureNAT("DEFAULT", true)
		e.fake.SetHubDefaults("DEFAULT", 0xfe1ea8c0, wgHub30Mask) // 192.168.30.254
		wantNoText(t, b.get(wgClients("DEFAULT", "")).Body.String(), "no pool", e.tr("wireguard.net_warn_gateway"))
	})
	t.Run("cascade", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgReady(t, e, nil)
		wgCascade(t, e, "DEFAULT")
		r := b.get(wgClients("DEFAULT", ""))
		wantNoText(t, r.Body.String(), "cascade", noExit(e))
		wantBody(t, r, factory(e)) // still 192.168.30.1/24
	})
	t.Run("Layer 3 Switch", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgReady(t, e, nil) // the factory gateway: a Layer 3 interface is no bridge
		wgL3(e, "core", "Default", "192.168.30.1", "255.255.255.0")
		body := b.get(wgClients("DEFAULT", "")).Body.String()
		wantNoText(t, body, "Layer 3", noExit(e))
		wantNoText(t, body, "Layer 3", factory(e))
	})
	t.Run("SecureNAT", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgReady(t, e, nil)
		e.fake.SetSecureNAT("DEFAULT", true)
		body := b.get(wgClients("DEFAULT", "")).Body.String()
		wantNoText(t, body, "SecureNAT", noExit(e))
		wantNoText(t, body, "SecureNAT", factory(e))
	})
	// "Local Bridge not supported" (84) is no bridge, not a failure.
	t.Run("bridges unsupported", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgReady(t, e, nil)
		e.fake.SetBridgeSupported(false)
		r := b.get(wgClients("DEFAULT", ""))
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, noExit(e))
	})
	// "Not supported" (33) to a read of the exit is none of that kind.
	for _, method := range []string{"EnumLink", "EnumL3Switch", "EnumL3If"} {
		t.Run(method+" not supported", func(t *testing.T) {
			e, b := listenerBrowser(t)
			wgReady(t, e, nil)
			if method == "EnumL3If" {
				wgL3(e, "core", "DEFAULT", "10.8.0.1", "255.255.0.0")
			}
			e.fake.RefuseOnce(method, rpc.CodeNotSupported)
			r := b.get(wgClients("DEFAULT", ""))
			if r.Code != 200 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			if n := e.fake.MethodCount(method); n != 1 {
				t.Fatalf("%s called %d times", method, n)
			}
			wantBody(t, r, noExit(e), wgNoExitBridges)
		})
	}
	// Any other failure of a read of the exit is the tab's read failure.
	for _, method := range []string{"EnumLocalBridge", "EnumLink", "EnumL3Switch"} {
		t.Run(method+" refused", func(t *testing.T) {
			e, b := listenerBrowser(t)
			wgReady(t, e, nil)
			e.fake.RefuseOnce("GetHub", 52)
			want := b.get(wgClients("DEFAULT", ""))
			e.fake.RefuseOnce(method, 52)
			got := b.get(wgClients("DEFAULT", ""))
			if want.Code == 200 || got.Code != want.Code {
				t.Fatalf("%s refused: %d, GetHub refused: %d", method, got.Code, want.Code)
			}
		})
	}
}

func TestWireGuardNetworkExit(t *testing.T) {
	t.Run("Layer 3 proposal", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		wgL3(e, "zeta", "DEFAULT", "172.16.9.1", "255.255.255.0")
		wgL3(e, "core", "default", "10.8.0.1", "255.255.0.0")
		body, _ := wgNetGet(t, b, "DEFAULT")
		for id, want := range map[string]string{"gateway": "10.8.0.1", "mask": "255.255.0.0", "pool_start": "", "pool_end": ""} {
			if got := wgNetInput(t, body, id); got != want {
				t.Errorf("%s = %q, want %q", id, got, want)
			}
		}
		wantNoText(t, body, "Layer 3", e.tr("wireguard.net_warn_no_exit"))
		wantNoText(t, body, "Layer 3", e.tr("wireguard.net_warn_factory"))
		// Nothing was written to propose it.
		if n := setHubCalls(e); n != 0 {
			t.Errorf("SetHub called %d times", n)
		}
	})
	t.Run("SecureNAT wins over Layer 3", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		e.fake.SetSecureNAT("DEFAULT", true)
		wgL3(e, "core", "DEFAULT", "10.8.0.1", "255.255.0.0")
		body, _ := wgNetGet(t, b, "DEFAULT")
		if got := wgNetInput(t, body, "gateway"); got != "192.168.30.1" {
			t.Errorf("gateway = %q", got)
		}
	})
	t.Run("no exit", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		wgNetGet(t, b, "DEFAULT")
		wantBody(t, b.lastRec, e.tr("wireguard.net_warn_no_exit"), wgNoExitBridges)
		// The proposal is the Hub's own, as before.
		if got := wgNetInput(t, b.lastRec.Body.String(), "gateway"); got != "192.168.30.1" {
			t.Errorf("gateway = %q", got)
		}
	})
	t.Run("bridge and the factory gateway", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNetHub(t, e)
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
		body, ver := wgNetGet(t, b, "DEFAULT")
		wantBody(t, b.lastRec, e.tr("wireguard.net_warn_factory"))
		wantNoText(t, body, "bridge", e.tr("wireguard.net_warn_no_exit"))
		// The warning does not stop the save.
		r := b.post(wgNetPath, wgNetForm(b, "DEFAULT", ver, "192.168.30.1", "255.255.255.0", "192.168.30.201", "192.168.30.250"))
		wantRedirect(t, r, wgClients("DEFAULT", "wireguard.network_saved"))
	})
}

func TestWireGuardNewExit(t *testing.T) {
	t.Run("no exit", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		body, _ := wgNewGet(t, b, "DEFAULT")
		warn := escapedText(e.tr("wireguard.full_no_exit"))
		i, j := strings.Index(body, warn), strings.Index(body, `id="traffic-full"`)
		if i < 0 {
			t.Fatalf("no warning\n%s", body)
		}
		// Next to the choice of the traffic, in its fieldset.
		if k := strings.Index(body, "</fieldset>"); j < 0 || i < j || i > k {
			t.Errorf("warning at %d, full tunnel at %d, end of the choice at %d", i, j, k)
		}
		// Not a block: the full tunnel creates the client.
		r := wgNewPost(t, b)
		if r.Code != 200 {
			t.Fatalf("POST: %d\n%s", r.Code, r.Body.String())
		}
		if conf := wgConf(t, r.Body.String()); wgConfValue(conf, "AllowedIPs") != "0.0.0.0/0, ::/0" {
			t.Errorf("AllowedIPs = %q", wgConfValue(conf, "AllowedIPs"))
		}
		if n := len(serverWgk(t, e)); n != 1 {
			t.Errorf("%d keys on the server", n)
		}
	})
	t.Run("with an exit", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
		body, _ := wgNewGet(t, b, "DEFAULT")
		wantNoText(t, body, "bridge", e.tr("wireguard.full_no_exit"))
	})
}
