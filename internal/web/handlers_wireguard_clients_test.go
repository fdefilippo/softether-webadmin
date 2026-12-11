// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"html"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

// wgClients is the Client tab of hub ("" for the first Hub) with notice ("" for
// none), as the handlers build it.
func wgClients(hub, notice string) string {
	v := url.Values{}
	if hub != "" {
		v.Set("hub", hub)
	}
	if notice != "" {
		v.Set("notice", notice)
	}
	if len(v) == 0 {
		return "/server/protocols/wireguard/clients"
	}
	return "/server/protocols/wireguard/clients?" + v.Encode()
}

func wgRegPath(e *env) string { return filepath.Join(e.cfg.StateDir, "wireguard.json") }

// readWgReg loads the registry file as the panel reads it.
func readWgReg(t *testing.T, e *env) wireguard.State {
	t.Helper()
	st, err := wireguard.OpenRegistry(wgRegPath(e)).Load()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// readWgRegFile returns the bytes of the registry file (nil when absent).
func readWgRegFile(t *testing.T, e *env) []byte {
	t.Helper()
	b, err := os.ReadFile(wgRegPath(e))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return b
}

// writeWgReg replaces the registry with st.
func writeWgReg(t *testing.T, e *env, st wireguard.State) {
	t.Helper()
	if err := wireguard.OpenRegistry(wgRegPath(e)).Update(func(s *wireguard.State) error {
		*s = st
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// breakWgReg makes the registry a file that is not JSON.
func breakWgReg(t *testing.T, e *env) {
	t.Helper()
	if err := os.WriteFile(wgRegPath(e), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// seedWgkAt adds a client key of hub and user to the fake server.
func seedWgkAt(t *testing.T, e *env, key, hub, user string) {
	t.Helper()
	l := softether.EncodeWgk(softether.WireGuardKey{Key: key, Hub: hub, User: user})
	if _, err := e.srv.d.API.AddWgk(context.Background(), rpc.Credential{Password: adminPassword}, l); err != nil {
		t.Fatal(err)
	}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// wgPool is the pool start-end of a registry.
func wgPool(start, end string) wireguard.Pool {
	return wireguard.Pool{Start: addr(start), End: addr(end)}
}

// wgReady is a registry with which DEFAULT can create clients: an endpoint and
// the pool .201-.250, plus the user alice on the fake.
func wgReady(t *testing.T, e *env, mod func(*wireguard.State)) {
	t.Helper()
	st := wireguard.State{Endpoint: "vpn.example.org:51820", Clients: map[string]wireguard.Client{}}
	st.SetPool("DEFAULT", wgPool("192.168.30.201", "192.168.30.250"))
	if mod != nil {
		mod(&st)
	}
	writeWgReg(t, e, st)
	e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "alice"})
	// The network SoftEther gives every new Hub, which holds the pool, unless
	// the test gave the Hub another one.
	for _, h := range e.fake.Hubs() {
		if h.Name == "DEFAULT" && h.DefaultGateway == 0 && h.DefaultSubnet == 0 {
			e.fake.SetHubDefaults("DEFAULT", wgHub30Gateway, wgHub30Mask)
		}
	}
}

// The gateway 192.168.30.1 and the mask 255.255.255.0 as SoftEther keeps them
// (DefaultGateway, DefaultSubnet).
const (
	wgHub30Gateway = 0x011ea8c0
	wgHub30Mask    = 0x00ffffff
)

func TestWireGuardClientsTab(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.SetHubs("DEFAULT", "HQ")
			e.fake.SetHubDefaults("DEFAULT", 0x011ea8c0, 0x00ffffff)
			named, bare, other := wgKeyOf('A'), wgKeyOf('B'), wgKeyOf('C')
			seedWgkAt(t, e, named, "DEFAULT", "alice")
			seedWgkAt(t, e, bare, "DEFAULT", "bob")
			seedWgkAt(t, e, other, "HQ", "carol")
			wgReady(t, e, func(st *wireguard.State) {
				st.Clients[named] = wireguard.Client{Hub: "DEFAULT", Name: "telefono Mario", Address: addr("192.168.30.201")}
			})
			r := b.get("/server/protocols/wireguard/clients")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			T := func(key string, args ...any) string { return e.cat.T(lang, key, args...) }
			wantBody(t, r,
				// The tabs, the Client tab current.
				`<a href="/server/protocols/wireguard">`+T("wireguard.tab_server")+`</a>`,
				`<a href="/server/protocols/wireguard/clients" aria-current="page">`+T("wireguard.tab_clients")+`</a>`,
				// The Hubs as GET links, the first one shown.
				`<a href="/server/protocols/wireguard/clients?hub=DEFAULT" aria-current="page"><bdi>DEFAULT</bdi></a>`,
				`<a href="/server/protocols/wireguard/clients?hub=HQ"><bdi>HQ</bdi></a>`,
				// The network of the Hub.
				T("wireguard.net_title"), "192.168.30.201", "192.168.30.250", "192.168.30.1", "255.255.255.0",
				`href="/server/protocols/wireguard/network?hub=DEFAULT"`,
				// The rows of DEFAULT, from the server with the name and address of the registry.
				`<div class="table-wrap">`, `title="`+named+`"`, `<span class="sr-only">`+named+`</span>`,
				`<bdi>telefono Mario</bdi>`, `<bdi>alice</bdi>`, `<bdi>bob</bdi>`,
				`<td>—</td>`, T("wireguard.no_address"),
				`href="/server/protocols/wireguard/register?`+url.Values{"key": {bare}}.Encode()+`"`,
				`action="/server/protocols/wireguard/delete"`, `name="key" value="`+named+`"`, `name="key" value="`+bare+`"`,
				// New client is available, Import key as today.
				`href="/server/protocols/wireguard/new?hub=DEFAULT"`, T("wireguard.new"),
				T("wireguard.import_title"), `action="/server/protocols/wireguard/add"`,
			)
			if strings.Contains(body, other) {
				t.Error("a key of HQ is in the tab of DEFAULT")
			}
			if strings.Contains(body, `register?`+url.Values{"key": {named}}.Encode()) {
				t.Error("a registered key offers Register address")
			}
			if strings.Contains(body, "orphans=1") {
				t.Error("an orphans entry with no orphan key")
			}
			for _, key := range []string{"wireguard.registry_broken", "wireguard.dhcp_overlap", "wireguard.need_endpoint"} {
				if strings.Contains(body, T(key)) {
					t.Errorf("%s shown", key)
				}
			}
			wantNoWireGuardSecrets(t, e, body)

			// The other Hub.
			r = b.get("/server/protocols/wireguard/clients?hub=HQ")
			wantBody(t, r, `<a href="/server/protocols/wireguard/clients?hub=HQ" aria-current="page"><bdi>HQ</bdi></a>`, `title="`+other+`"`, T("wireguard.net_unset"))
			if strings.Contains(r.Body.String(), named) {
				t.Error("a key of DEFAULT is in the tab of HQ")
			}
		})
	}
}

// Review Focus 5: a key whose Hub is written in another case is under the Hub
// as EnumHub spells it, not among the missing Hubs, and the pool is found.
func TestWireGuardClientsHubCase(t *testing.T) {
	e, b := listenerBrowser(t)
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "default", "alice")
	wgReady(t, e, func(st *wireguard.State) {
		st.Clients[key] = wireguard.Client{Hub: "default", Name: "pc", Address: addr("192.168.30.210")}
	})
	for _, q := range []string{"", "?hub=default", "?hub=DEFAULT"} {
		r := b.get("/server/protocols/wireguard/clients" + q)
		if r.Code != 200 {
			t.Fatalf("%q: %d", q, r.Code)
		}
		wantBody(t, r, `aria-current="page"><bdi>DEFAULT</bdi></a>`, `title="`+key+`"`, "192.168.30.210", "192.168.30.201", "192.168.30.250",
			`href="/server/protocols/wireguard/new?hub=DEFAULT"`)
		if strings.Contains(r.Body.String(), "orphans=1") || strings.Contains(r.Body.String(), e.tr("wireguard.net_unset")) {
			t.Errorf("%q: the key is an orphan or the pool is not found", q)
		}
	}
}

func TestWireGuardClientsUnknownHub(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/server/protocols/wireguard/clients?hub=NOPE")
	if r.Code != 404 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("protocols.hub_unknown"))
	wantErrorPage(t, r, "/server/protocols/wireguard/clients")
}

func TestWireGuardClientsOrphans(t *testing.T) {
	e, b := listenerBrowser(t)
	mine, gone := wgKeyOf('A'), wgKeyOf('G')
	seedWgkAt(t, e, mine, "DEFAULT", "alice")
	seedWgkAt(t, e, gone, "GONE", "bob")
	wgReady(t, e, nil)
	r := b.get("/server/protocols/wireguard/clients")
	wantBody(t, r, `<a href="/server/protocols/wireguard/clients?orphans=1">`+e.tr("wireguard.orphans", 1)+`</a>`)
	if strings.Contains(r.Body.String(), gone) {
		t.Error("the orphan key is in the tab of DEFAULT")
	}
	for _, q := range []string{"?orphans=1", "?hub=DEFAULT&orphans=1"} {
		r := b.get("/server/protocols/wireguard/clients" + q)
		if r.Code != 200 {
			t.Fatalf("%q: %d", q, r.Code)
		}
		body := r.Body.String()
		wantBody(t, r, `<a href="/server/protocols/wireguard/clients?orphans=1" aria-current="page">`, e.tr("wireguard.orphans_lead"),
			`title="`+gone+`"`, `<bdi>bob</bdi>`, "GONE", `name="key" value="`+gone+`"`, `action="/server/protocols/wireguard/delete"`)
		for _, absent := range []string{mine, "/server/protocols/wireguard/register?", "/server/protocols/wireguard/new?", `action="/server/protocols/wireguard/add"`, e.tr("wireguard.net_title")} {
			if strings.Contains(body, absent) {
				t.Errorf("%q: the orphans view has %q", q, absent)
			}
		}
	}

	// Its deletion returns to the orphans view.
	wantRedirect(t, b.post("/server/protocols/wireguard/delete", url.Values{"csrf": {b.sessionCSRF()}, "key": {gone}, "confirm": {"yes"}}),
		"/server/protocols/wireguard/clients?orphans=1&notice=wireguard.deleted")
	if got := e.fake.Wgk(); len(got.Key) != 1 || got.Key[0] != mine {
		t.Fatalf("fake has %+v", got)
	}

	// No Hub at all: the tab says so and still lists the orphans.
	e.fake.SetHubs()
	r = b.get("/server/protocols/wireguard/clients")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("wireguard.no_hubs"), `title="`+mine+`"`)
}

// The entries of the registry whose key is no longer on the server (deleted
// with vpncmd) go at the next read of the tab, and only after a good read of
// the keys.
func TestWireGuardClientsCleanup(t *testing.T) {
	e, b := listenerBrowser(t)
	kept, stale, staleGone := wgKeyOf('A'), wgKeyOf('S'), wgKeyOf('T')
	seedWgkAt(t, e, kept, "DEFAULT", "alice")
	wgReady(t, e, func(st *wireguard.State) {
		st.Clients[kept] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
		st.Clients[stale] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.202")}
		st.Clients[staleGone] = wireguard.Client{Hub: "GONE", Address: addr("10.0.0.2")}
	})
	before := readWgRegFile(t, e)
	e.fake.RefuseOnce("EnumWgk", 52)
	if r := b.get("/server/protocols/wireguard/clients"); r.Code == 200 {
		t.Fatal("the tab rendered without the keys")
	}
	if got := readWgRegFile(t, e); !bytes.Equal(got, before) {
		t.Fatalf("the registry changed after a failed read: %s", got)
	}
	if r := b.get("/server/protocols/wireguard/clients"); r.Code != 200 {
		t.Fatal(r.Code)
	}
	st := readWgReg(t, e)
	if _, ok := st.Clients[stale]; ok {
		t.Error("the stale entry of DEFAULT is still there")
	}
	if _, ok := st.Clients[staleGone]; ok {
		t.Error("the stale entry of a missing Hub is still there")
	}
	if c, ok := st.Clients[kept]; !ok || c.Address != addr("192.168.30.201") {
		t.Errorf("the entry of a key on the server changed: %+v %v", c, ok)
	}
	if st.Endpoint != "vpn.example.org:51820" {
		t.Errorf("endpoint %q", st.Endpoint)
	}
	if strings.Contains(e.audit.String(), stale) {
		t.Error("the log holds a key")
	}
}

// Each reason that turns New client off is shown with the button off, its
// text and, where there is one, the page that fixes it.
func TestWireGuardClientsNewBlocked(t *testing.T) {
	key := wgKeyOf('A')
	for name, tc := range map[string]struct {
		setup    func(t *testing.T, e *env)
		reason   string
		link     string
		linkText string
	}{
		"endpoint": {func(t *testing.T, e *env) {
			wgReady(t, e, func(st *wireguard.State) { st.Endpoint = "" })
		}, "wireguard.need_endpoint", `href="/server/protocols/wireguard"`, "wireguard.open_server"},
		// Item 3 of the final review: the Client tab and New client agree.
		"server key": {func(t *testing.T, e *env) {
			wgReady(t, e, nil)
			e.fake.SetProtoOptionsRaw("WireGuard", softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{
				softether.NewBoolOption("Enabled", true), softether.NewStringOption("PresharedKey", ""), softether.NewStringOption("PrivateKey", "garbage"),
			}))
		}, "wireguard.need_server_key", `href="/server/protocols/wireguard"`, "wireguard.open_server"},
		"server pre-shared key": {func(t *testing.T, e *env) {
			wgReady(t, e, nil)
			e.fake.SetProtoOptionsRaw("WireGuard", softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{
				softether.NewBoolOption("Enabled", true), softether.NewStringOption("PresharedKey", "not a key"), softether.NewStringOption("PrivateKey", fakeSecret(t, e, "PrivateKey")),
			}))
		}, "wireguard.need_server_key", `href="/server/protocols/wireguard"`, "wireguard.open_server"},
		"network": {func(t *testing.T, e *env) {
			wgReady(t, e, func(st *wireguard.State) { st.Hubs = nil })
		}, "wireguard.need_network", `href="/server/protocols/wireguard/network?hub=DEFAULT"`, "wireguard.net_set"},
		// Item 6 of the final review: the Hub's network moved away from the
		// pool (SecureNAT moved, SetHub from vpncmd, the Hub created again).
		"pool outside the network": {func(t *testing.T, e *env) {
			wgReady(t, e, nil)
			e.fake.SetHubDefaults("DEFAULT", 0x0100090a, 0x0000ffff) // 10.9.0.1/16
		}, "wireguard.pool_outside_net", `href="/server/protocols/wireguard/network?hub=DEFAULT"`, "wireguard.net_edit"},
		"no network": {func(t *testing.T, e *env) {
			wgReady(t, e, nil)
			e.fake.SetHubDefaults("DEFAULT", 0, 0)
		}, "wireguard.pool_outside_net", `href="/server/protocols/wireguard/network?hub=DEFAULT"`, "wireguard.net_edit"},
		"pool full": {func(t *testing.T, e *env) {
			// .201 in the registry, .202 in the IP table, .203 in a note.
			seedWgkAt(t, e, key, "DEFAULT", "alice")
			wgReady(t, e, func(st *wireguard.State) {
				st.SetPool("DEFAULT", wgPool("192.168.30.201", "192.168.30.203"))
				st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
			})
			e.fake.AddIP("DEFAULT", rpcapi.EnumIpTableItem{Key: 1, IpAddress: "192.168.30.202", SessionName: "SID-X"})
			e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "noted", Note: "IPv4: 192.168.30.203"})
		}, "wireguard.pool_full", `href="/server/protocols/wireguard/network?hub=DEFAULT"`, "wireguard.net_edit"},
		"users": {func(t *testing.T, e *env) {
			wgReady(t, e, nil)
			e.fake.SetHubs("DEFAULT") // without alice
			e.fake.SetHubDefaults("DEFAULT", wgHub30Gateway, wgHub30Mask)
		}, "wireguard.need_users", `href="/hub/users?hub=DEFAULT"`, "wireguard.open_users"},
		"registry": {func(t *testing.T, e *env) {
			e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "alice"})
			breakWgReg(t, e)
		}, "wireguard.registry_broken", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			tc.setup(t, e)
			r := b.get("/server/protocols/wireguard/clients")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, `disabled aria-describedby="wg-new-why"`, `<p class="muted" id="wg-new-why">`+html.EscapeString(e.tr(tc.reason)))
			if tc.link != "" {
				wantBody(t, r, ` <a `+tc.link+`>`+html.EscapeString(e.tr(tc.linkText))+`</a>`)
			}
			if strings.Contains(r.Body.String(), "/server/protocols/wireguard/new?") {
				t.Error("the New client link is there")
			}
		})
	}
	// Item 3: the WireGuard options are read like the rest of the tab; a
	// failed read is the tab's read failure.
	t.Run("options unreadable", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgReady(t, e, nil)
		e.fake.RefuseOnce("GetHub", 52)
		want := b.get("/server/protocols/wireguard/clients")
		e.fake.RefuseOnce("GetProtoOptions", 52)
		got := b.get("/server/protocols/wireguard/clients")
		if want.Code == 200 || got.Code != want.Code {
			t.Fatalf("GetProtoOptions refused: %d, GetHub refused: %d", got.Code, want.Code)
		}
	})
	t.Run("one more free address", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedWgkAt(t, e, key, "DEFAULT", "alice")
		wgReady(t, e, func(st *wireguard.State) {
			st.SetPool("DEFAULT", wgPool("192.168.30.201", "192.168.30.204"))
			st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
		})
		e.fake.AddIP("DEFAULT", rpcapi.EnumIpTableItem{Key: 1, IpAddress: "192.168.30.202", SessionName: "SID-X"})
		e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "noted", Note: "IPv4: 192.168.30.203"})
		wantBody(t, b.get("/server/protocols/wireguard/clients"), `href="/server/protocols/wireguard/new?hub=DEFAULT"`)
	})
}

// The DHCP range of SecureNAT that touches the pool is a warning, only with
// SecureNAT on.
func TestWireGuardClientsDHCPOverlap(t *testing.T) {
	e, b := listenerBrowser(t)
	wgReady(t, e, func(st *wireguard.State) { st.SetPool("DEFAULT", wgPool("192.168.30.150", "192.168.30.250")) })
	warn := e.tr("wireguard.dhcp_overlap", "192.168.30.10", "192.168.30.200")
	if strings.Contains(b.get("/server/protocols/wireguard/clients").Body.String(), warn) {
		t.Fatal("warning with SecureNAT off")
	}
	e.fake.SetSecureNAT("DEFAULT", true)
	wantBody(t, b.get("/server/protocols/wireguard/clients"), warn)
	// DHCP off: no warning.
	o := e.fake.SecureNATOption("DEFAULT")
	o.UseDhcp = false
	e.fake.PutSecureNATOption("DEFAULT", o)
	if strings.Contains(b.get("/server/protocols/wireguard/clients").Body.String(), warn) {
		t.Fatal("warning with the DHCP off")
	}
}

// Review Focus 4: a broken registry is shown, turns New client and Register
// address off, and is never rewritten; Delete still works.
func TestWireGuardClientsRegistryBroken(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "alice"})
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	breakWgReg(t, e)
	before := readWgRegFile(t, e)
	r := b.get("/server/protocols/wireguard/clients")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `<div class="alert warn"`, e.tr("wireguard.registry_broken"), `disabled aria-describedby="wg-new-why"`, `title="`+key+`"`, `action="/server/protocols/wireguard/delete"`)
	// Item 1 of the final review: Import is refused with a broken registry
	// (Ruling 10), so its form is not offered either.
	for _, absent := range []string{"/server/protocols/wireguard/register?", "/server/protocols/wireguard/new?", `action="/server/protocols/wireguard/add"`} {
		if strings.Contains(r.Body.String(), absent) {
			t.Errorf("%q with a broken registry", absent)
		}
	}
	if body := r.Body.String(); strings.Count(body, html.EscapeString(e.tr("wireguard.registry_broken"))) < 3 {
		t.Error("the Import card does not say why it is off")
	}
	wantRedirect(t, b.post("/server/protocols/wireguard/delete", url.Values{"csrf": {b.sessionCSRF()}, "key": {key}, "confirm": {"yes"}}), wgClients("DEFAULT", "wireguard.registry_not_saved"))
	if len(e.fake.Wgk().Key) != 0 {
		t.Fatal("not deleted")
	}
	wantBody(t, b.get(wgClients("DEFAULT", "wireguard.registry_not_saved")), e.tr("wireguard.registry_not_saved"))
	if got := readWgRegFile(t, e); !bytes.Equal(got, before) {
		t.Fatalf("the registry was rewritten: %s", got)
	}
}

// With no state directory there is no registry: the tab says so as for a
// broken file.
func TestWireGuardClientsNoStateDir(t *testing.T) {
	e, b := listenerBrowser(t)
	e.srv.d.Cfg.StateDir = ""
	e.srv = NewServer(e.srv.d)
	r := b.get("/server/protocols/wireguard/clients")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("wireguard.registry_broken"), `disabled aria-describedby="wg-new-why"`)
	if r := b.post("/server/protocols/wireguard/endpoint", wgEndpointForm(b, "vpn.example.org", "51820")); r.Code != 409 {
		t.Fatal(r.Code)
	}
}

func TestWireGuardDeleteRegistry(t *testing.T) {
	del := func(b *browser, key string) url.Values {
		return url.Values{"csrf": {b.sessionCSRF()}, "key": {key}, "confirm": {"yes"}}
	}
	t.Run("ok", func(t *testing.T) {
		e, b := listenerBrowser(t)
		key, other := wgKeyOf('A'), wgKeyOf('B')
		seedWgkAt(t, e, key, "default", "alice")
		seedWgkAt(t, e, other, "DEFAULT", "bob")
		wgReady(t, e, func(st *wireguard.State) {
			st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
			st.Clients[other] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.202")}
		})
		// The confirmation returns to the tab of the Hub as EnumHub spells it.
		r := b.post("/server/protocols/wireguard/delete", url.Values{"csrf": {b.sessionCSRF()}, "key": {key}})
		wantBody(t, r, `href="/server/protocols/wireguard/clients?hub=DEFAULT"`, `action="/server/protocols/wireguard/delete"`)
		wantRedirect(t, b.post("/server/protocols/wireguard/delete", del(b, key)), wgClients("DEFAULT", "wireguard.deleted"))
		st := readWgReg(t, e)
		if _, ok := st.Clients[key]; ok {
			t.Error("the entry is still in the registry")
		}
		if _, ok := st.Clients[other]; !ok {
			t.Error("another entry went")
		}
	})
	t.Run("not found", func(t *testing.T) {
		e, b := listenerBrowser(t)
		key := wgKeyOf('A')
		seedWgkAt(t, e, key, "DEFAULT", "alice")
		wgReady(t, e, func(st *wireguard.State) {
			st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
		})
		e.fake.RefuseOnce("DeleteWgk", errNotFound)
		wantRedirect(t, b.post("/server/protocols/wireguard/delete", del(b, key)), wgClients("DEFAULT", "wireguard.already_deleted"))
		if _, ok := readWgReg(t, e).Clients[key]; ok {
			t.Error("the entry is still in the registry")
		}
	})
	t.Run("gone from the server, known to the registry", func(t *testing.T) {
		e, b := listenerBrowser(t)
		key := wgKeyOf('A')
		wgReady(t, e, func(st *wireguard.State) {
			st.Clients[key] = wireguard.Client{Hub: "default", Address: addr("192.168.30.201")}
		})
		wantRedirect(t, b.post("/server/protocols/wireguard/delete", del(b, key)), wgClients("DEFAULT", "wireguard.already_deleted"))
		if _, ok := readWgReg(t, e).Clients[key]; ok {
			t.Error("the entry is still in the registry")
		}
	})
	t.Run("uncertain, deleted", func(t *testing.T) {
		e, b := listenerBrowser(t)
		key := wgKeyOf('A')
		seedWgkAt(t, e, key, "DEFAULT", "alice")
		wgReady(t, e, func(st *wireguard.State) {
			st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
		})
		e.fake.DropAfter("DeleteWgk")
		r := b.post("/server/protocols/wireguard/delete", del(b, key))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("wireguard.current_absent", key))
		if _, ok := readWgReg(t, e).Clients[key]; ok {
			t.Error("the entry is still in the registry")
		}
	})
	t.Run("uncertain, not deleted", func(t *testing.T) {
		e, b := listenerBrowser(t)
		key := wgKeyOf('A')
		seedWgkAt(t, e, key, "DEFAULT", "alice")
		wgReady(t, e, func(st *wireguard.State) {
			st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
		})
		e.fake.DropBefore("DeleteWgk")
		r := b.post("/server/protocols/wireguard/delete", del(b, key))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("wireguard.current_present", key))
		if e.fake.MethodCount("DeleteWgk") != 1 {
			t.Fatal("retried")
		}
		if _, ok := readWgReg(t, e).Clients[key]; !ok {
			t.Error("the entry of a key still on the server went")
		}
	})
	t.Run("refused, error page back to the tab", func(t *testing.T) {
		e, b := listenerBrowser(t)
		key := wgKeyOf('A')
		seedWgkAt(t, e, key, "DEFAULT", "alice")
		e.fake.RefuseOnce("DeleteWgk", 38)
		r := b.post("/server/protocols/wireguard/delete", del(b, key))
		if r.Code != 502 {
			t.Fatal(r.Code)
		}
		wantErrorPage(t, r, "/server/protocols/wireguard/clients?hub=DEFAULT")
	})
}

// takenAddresses: the addresses of the registry for the Hub (any case), of
// its IP table and of the IPv4 notes of its users.
func TestWireGuardTakenAddresses(t *testing.T) {
	var s Server
	st := wireguard.State{Clients: map[string]wireguard.Client{
		"k1": {Hub: "hq", Address: addr("10.0.0.1")},
		"k2": {Hub: "OTHER", Address: addr("10.0.0.2")},
		"k3": {Hub: "HQ"},
	}}
	taken := s.takenAddresses(st, "HQ",
		[]hubTableRow{{Addr: "10.0.0.3"}, {Addr: "fe80::1"}, {Addr: "garbage"}},
		[]rpcapi.EnumUserItem{{Name: "u", Note: "pc IPv4:10.0.0.4 (desk)"}, {Name: "v", Note: "nothing"}})
	for a, want := range map[string]bool{"10.0.0.1": true, "10.0.0.2": false, "10.0.0.3": true, "10.0.0.4": true, "10.0.0.5": false} {
		if got := taken(addr(a)); got != want {
			t.Errorf("%s: %v, want %v", a, got, want)
		}
	}
}

func TestWireGuardResolveHub(t *testing.T) {
	var s Server
	hubs := []string{"DEFAULT", "HQ"}
	for in, want := range map[string]string{"hq": "HQ", "HQ": "HQ", "default": "DEFAULT"} {
		if got, ok := s.resolveWGHub(hubs, in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	if _, ok := s.resolveWGHub(hubs, "NOPE"); ok {
		t.Error("an unknown Hub resolved")
	}
	if _, ok := s.resolveWGHub(hubs, ""); ok {
		t.Error("the empty name resolved")
	}
	if got := clientsURL("H Q&x"); got != "/server/protocols/wireguard/clients?hub=H+Q%26x" {
		t.Errorf("clientsURL: %s", got)
	}
	if got := orphansURL(); got != "/server/protocols/wireguard/clients?orphans=1" {
		t.Errorf("orphansURL: %s", got)
	}
}

// With no Virtual Hub on the server, a Hub named by the request is unknown:
// the tab answers 404 and Import key refuses the Hub (404), with no call.
func TestWireGuardNoHubsUnknownHub(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs()
	r := b.get("/server/protocols/wireguard/clients?hub=NOPE")
	if r.Code != 404 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, "/server/protocols/wireguard/clients")
	for _, hub := range []string{"DEFAULT", ""} {
		r = b.post("/server/protocols/wireguard/add", wgAddForm(b, wgKeyOf('A'), hub, "bob"))
		if r.Code != 404 {
			t.Fatalf("%q: %d", hub, r.Code)
		}
		wantErrorPage(t, r, "/server/protocols/wireguard/clients")
	}
	if n := e.fake.MethodCount("AddWgk"); n != 0 {
		t.Fatalf("AddWgk called %d times", n)
	}
}

// Item 10 of the final review: a registry entry of another Hub for a key (the
// key deleted and added again to another Hub with vpncmd) is not the key's
// name and address in this Hub; Register address replaces it.
func TestWireGuardClientsOtherHubEntry(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "HQ")
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	wgReady(t, e, func(st *wireguard.State) {
		st.Clients[key] = wireguard.Client{Hub: "HQ", Name: "old phone", Address: addr("192.168.30.77")}
	})
	r := b.get(wgClients("DEFAULT", ""))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	body := r.Body.String()
	if strings.Contains(body, "old phone") || strings.Contains(body, "192.168.30.77") {
		t.Fatal("the entry of HQ is shown in DEFAULT")
	}
	reg := `href="/server/protocols/wireguard/register?` + url.Values{"key": {key}}.Encode() + `"`
	wantBody(t, r, `<td>—</td>`, reg)
	r = b.get("/server/protocols/wireguard/register?" + url.Values{"key": {key}}.Encode())
	if r.Code != 200 {
		t.Fatalf("Register address: %d\n%s", r.Code, r.Body.String())
	}
	wantRedirect(t, b.post(wgRegisterURL, wgRegForm(b, key, "address", "192.168.30.20", "name", "pc")), wgClients("DEFAULT", "wireguard.address_registered"))
	if got := readWgReg(t, e).Clients[key]; got != (wireguard.Client{Hub: "DEFAULT", Name: "pc", Address: addr("192.168.30.20")}) {
		t.Fatalf("entry = %+v", got)
	}
}

// Items 6 and 7 of the final review: the warnings of the network are on the
// Client tab too: the gateway or mask that is not SecureNAT's, and the
// clients whose registered address is outside the network of the Hub.
func TestWireGuardClientsNetworkWarnings(t *testing.T) {
	e, b := listenerBrowser(t)
	inside, outside := wgKeyOf('A'), wgKeyOf('B')
	seedWgkAt(t, e, inside, "DEFAULT", "alice")
	seedWgkAt(t, e, outside, "DEFAULT", "alice")
	wgReady(t, e, func(st *wireguard.State) {
		st.Clients[inside] = wireguard.Client{Hub: "DEFAULT", Name: "pc", Address: addr("192.168.30.201")}
		st.Clients[outside] = wireguard.Client{Hub: "DEFAULT", Name: "old laptop", Address: addr("10.0.0.7")}
	})
	gwWarn := e.tr("wireguard.net_warn_gateway")
	r := b.get(wgClients("DEFAULT", ""))
	wantBody(t, r, e.tr("wireguard.net_warn_outside", "old laptop"))
	if strings.Contains(r.Body.String(), html.EscapeString(gwWarn)) {
		t.Error("gateway warning with SecureNAT off")
	}
	// SecureNAT on 192.168.30.1/24 and the Hub on .254: the gateway warning.
	e.fake.SetSecureNAT("DEFAULT", true)
	e.fake.SetHubDefaults("DEFAULT", 0xfe1ea8c0, wgHub30Mask)
	wantBody(t, b.get(wgClients("DEFAULT", "")), gwWarn)
	// The same network as SecureNAT and every address inside it: no warning.
	e.fake.SetHubDefaults("DEFAULT", wgHub30Gateway, wgHub30Mask)
	st := readWgReg(t, e)
	delete(st.Clients, outside)
	writeWgReg(t, e, st)
	body := b.get(wgClients("DEFAULT", "")).Body.String()
	if strings.Contains(body, html.EscapeString(gwWarn)) || strings.Contains(body, "old laptop") {
		t.Error("a warning with nothing to warn about")
	}
}
