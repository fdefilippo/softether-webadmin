// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/base64"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

const wgNewURL = "/server/protocols/wireguard/new"

var (
	wgOnceRE     = regexp.MustCompile(`name="once" value="([^"]+)"`)
	wgPreRE      = regexp.MustCompile(`(?s)<pre[^>]*>(.*?)</pre>`)
	wgDownloadRE = regexp.MustCompile(`href="data:text/plain;charset=utf-8;base64,([^"]*)"`)
)

// wgNewReady is wgReady with DEFAULT on 192.168.30.1/255.255.255.0.
func wgNewReady(t *testing.T, e *env, mod func(*wireguard.State)) {
	t.Helper()
	e.fake.SetHubDefaults("DEFAULT", 0x011ea8c0, 0x00ffffff)
	wgReady(t, e, mod)
}

// wgNewGet opens the New client form of hub and returns the page and its
// token.
func wgNewGet(t *testing.T, b *browser, hub string) (body, once string) {
	t.Helper()
	r := b.get(wgNewURL + "?hub=" + url.QueryEscape(hub))
	if r.Code != 200 {
		t.Fatalf("GET: %d\n%s", r.Code, r.Body.String())
	}
	m := wgOnceRE.FindStringSubmatch(r.Body.String())
	if m == nil {
		t.Fatalf("no once in the page\n%s", r.Body.String())
	}
	return r.Body.String(), m[1]
}

// wgNewForm is the form of DEFAULT for alice, "telefono Mario", the full
// tunnel and no DNS, with the fields kv changes.
func wgNewForm(b *browser, once string, kv ...string) url.Values {
	v := url.Values{"csrf": {b.sessionCSRF()}, "once": {once}, "hub": {"DEFAULT"}, "user": {"alice"},
		"name": {"telefono Mario"}, "traffic": {"full"}, "dns": {""}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// wgNewPost opens the form of DEFAULT and sends it.
func wgNewPost(t *testing.T, b *browser, kv ...string) *httptest.ResponseRecorder {
	t.Helper()
	_, once := wgNewGet(t, b, "DEFAULT")
	return b.post(wgNewURL, wgNewForm(b, once, kv...))
}

// wgConf is the text of the configuration shown in body.
func wgConf(t *testing.T, body string) string {
	t.Helper()
	m := wgPreRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no <pre> in the page\n%s", body)
	}
	return html.UnescapeString(m[1])
}

// wgConfValue is the value of the line "key = value" of conf, "" when there
// is none.
func wgConfValue(conf, key string) string {
	for line := range strings.SplitSeq(conf, "\n") {
		if k, v, ok := strings.Cut(line, " = "); ok && k == key {
			return v
		}
	}
	return ""
}

// wgConfKey is the public key of the configuration's private key.
func wgConfKey(t *testing.T, conf string) string {
	t.Helper()
	pub, ok := softether.WireGuardPublicKey(wgConfValue(conf, "PrivateKey"))
	if !ok {
		t.Fatalf("no valid PrivateKey in\n%s", conf)
	}
	return pub
}

// serverWgk are the client keys of the fake server.
func serverWgk(t *testing.T, e *env) []softether.WireGuardKey {
	t.Helper()
	keys, err := softether.DecodeWgk(e.fake.Wgk())
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// wantNoAddWgk fails when the panel sent an AddWgk.
func wantNoAddWgk(t *testing.T, e *env) {
	t.Helper()
	if n := e.fake.MethodCount("AddWgk"); n != 0 {
		t.Errorf("AddWgk called %d times", n)
	}
}

// escapedText is text as html/template writes it in an element.
func escapedText(s string) string { return html.EscapeString(s) }

func TestWireGuardNewForm(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			wgNewReady(t, e, nil)
			e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "bob"})
			e.fake.SetSecureNAT("DEFAULT", true)
			o := e.fake.SecureNATOption("DEFAULT")
			o.DhcpDnsServerAddress = "192.168.30.53"
			e.fake.PutSecureNATOption("DEFAULT", o)
			body, _ := wgNewGet(t, b, "DEFAULT")
			T := func(key string, args ...any) string { return e.cat.T(lang, key, args...) }
			r := b.lastRec
			wantBody(t, r,
				`<form method="post" action="/server/protocols/wireguard/new">`,
				`name="hub" value="DEFAULT"`,
				`<option value="alice"`, `<option value="bob"`,
				`id="name" name="name" value=""`,
				`name="traffic" value="full" checked`, `name="traffic" value="split"`,
				escapedText(T("wireguard.split_warn")), "192.168.30.0/24",
				`id="dns" name="dns" value="192.168.30.53"`,
			)
			if lang == "it" && !strings.Contains(body, escapedText("Con lo split tunnel il dispositivo è collegato insieme alla VPN e a un'altra rete e può fare da ponte tra le due: usalo solo per dispositivi fidati.")) {
				t.Error("not the split tunnel text of the spec")
			}
			if strings.Contains(body, `value="split" checked`) {
				t.Error("split is checked")
			}
			for _, key := range []string{"wireguard.warn_disabled", "wireguard.warn_no_ports"} {
				if strings.Contains(body, escapedText(T(key))) {
					t.Errorf("%s shown", key)
				}
			}
			wantNoWireGuardSecrets(t, e, body)
			wantNoAddWgk(t, e)
		})
	}
	t.Run("SecureNAT off", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		wgNewGet(t, b, "DEFAULT")
		wantBody(t, b.lastRec, `id="dns" name="dns" value=""`)
	})
	// Item 2 of the final review: 0.0.0.0 is SoftEther's "no DNS", not an
	// address to propose.
	for _, dns := range []string{"0.0.0.0", "255.255.255.255", ""} {
		t.Run("SecureNAT DNS "+dns, func(t *testing.T) {
			e, b := listenerBrowser(t)
			wgNewReady(t, e, nil)
			e.fake.SetSecureNAT("DEFAULT", true)
			o := e.fake.SecureNATOption("DEFAULT")
			o.DhcpDnsServerAddress = dns
			e.fake.PutSecureNATOption("DEFAULT", o)
			wgNewGet(t, b, "DEFAULT")
			wantBody(t, b.lastRec, `id="dns" name="dns" value=""`)
		})
	}
	t.Run("a new token each time", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		_, a := wgNewGet(t, b, "DEFAULT")
		_, c := wgNewGet(t, b, "default")
		if a == c {
			t.Fatal("same token twice")
		}
		// The Hub as EnumHub spells it.
		wantBody(t, b.lastRec, `name="hub" value="DEFAULT"`)
	})
}

func TestWireGuardNewWarnings(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNewReady(t, e, nil)
	ctx, cred := context.Background(), rpc.Credential{Password: adminPassword}
	if _, err := e.srv.d.API.SetProtoOptions(ctx, cred, softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewBoolOption("Enabled", false)})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.d.API.SetPortsUDP(ctx, cred, rpcapi.UDPPorts{Ports: []uint32{}}); err != nil {
		t.Fatal(err)
	}
	// Warnings: the form stays.
	wgNewGet(t, b, "DEFAULT")
	wantBody(t, b.lastRec, escapedText(e.tr("wireguard.warn_disabled")), escapedText(e.tr("wireguard.warn_no_ports")), `<form method="post" action="/server/protocols/wireguard/new">`,
		`<a class="btn" href="/server/listeners">`+e.tr("wireguard.open_listeners")+`</a>`)
}

func TestWireGuardNewBlocked(t *testing.T) {
	for name, tc := range map[string]struct {
		setup          func(t *testing.T, e *env)
		reason         string
		link, linkText string
	}{
		"endpoint": {func(t *testing.T, e *env) {
			wgNewReady(t, e, func(st *wireguard.State) { st.Endpoint = "" })
		}, "wireguard.need_endpoint", "/server/protocols/wireguard", "wireguard.open_server"},
		"network": {func(t *testing.T, e *env) {
			wgNewReady(t, e, func(st *wireguard.State) { st.Hubs = nil })
		}, "wireguard.need_network", "/server/protocols/wireguard/network?hub=DEFAULT", "wireguard.net_set"},
		"registry": {func(t *testing.T, e *env) {
			e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "alice"})
			breakWgReg(t, e)
		}, "wireguard.registry_broken", "", ""},
		// Item 3 of the final review: the reason links to the Server tab.
		"server key": {func(t *testing.T, e *env) {
			wgNewReady(t, e, nil)
			e.fake.SetProtoOptionsRaw("WireGuard", softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{
				softether.NewBoolOption("Enabled", true), softether.NewStringOption("PresharedKey", ""), softether.NewStringOption("PrivateKey", "garbage"),
			}))
		}, "wireguard.need_server_key", "/server/protocols/wireguard", "wireguard.open_server"},
		// Item 6 of the final review.
		"pool outside the network": {func(t *testing.T, e *env) {
			wgNewReady(t, e, nil)
			e.fake.SetHubDefaults("DEFAULT", 0x0100090a, 0x0000ffff) // 10.9.0.1/16
		}, "wireguard.pool_outside_net", "/server/protocols/wireguard/network?hub=DEFAULT", "wireguard.net_edit"},
	} {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			tc.setup(t, e)
			r := b.get(wgNewURL + "?hub=DEFAULT")
			if r.Code != 200 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, escapedText(e.tr(tc.reason)), `href="/server/protocols/wireguard/clients?hub=DEFAULT"`)
			if tc.link != "" {
				wantBody(t, r, `<a class="btn" href="`+tc.link+`">`+escapedText(e.tr(tc.linkText))+`</a>`)
			}
			if body := r.Body.String(); strings.Contains(body, `name="once"`) || strings.Contains(body, `action="/server/protocols/wireguard/new"`) {
				t.Error("the form is there")
			}
		})
	}
	t.Run("unknown Hub", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		for _, target := range []string{wgNewURL + "?hub=NOPE", wgNewURL} {
			if r := b.get(target); r.Code != http.StatusNotFound {
				t.Errorf("%s: %d", target, r.Code)
			}
		}
	})
}

func TestWireGuardNewCreate(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			wgNewReady(t, e, nil)
			r := wgNewPost(t, b, "dns", "192.168.30.1")
			if r.Code != 200 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			if cc := r.Header().Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q", cc)
			}
			if loc := r.Header().Get("Location"); loc != "" {
				t.Errorf("Location = %q", loc)
			}
			if c := r.Result().Cookies(); len(c) != 0 {
				t.Errorf("cookies set: %v", c)
			}
			body := r.Body.String()
			conf := wgConf(t, body)
			serverPub, _ := softether.WireGuardPublicKey(fakeSecret(t, e, "PrivateKey"))
			for key, want := range map[string]string{
				"Address":             "192.168.30.201/32",
				"DNS":                 "192.168.30.1",
				"PublicKey":           serverPub,
				"PresharedKey":        fakeSecret(t, e, "PresharedKey"),
				"Endpoint":            "vpn.example.org:51820",
				"AllowedIPs":          "0.0.0.0/0, ::/0",
				"PersistentKeepalive": "25",
			} {
				if got := wgConfValue(conf, key); got != want {
					t.Errorf("%s = %q, want %q", key, got, want)
				}
			}
			T := func(key string, args ...any) string { return e.cat.T(lang, key, args...) }
			wantBody(t, r, `<img class="wg-qr" src="data:image/png;base64,`, `download="telefono_Mario.conf"`, `href="data:text/plain;charset=utf-8;base64,`,
				escapedText(T("wireguard.conf_once")), `href="/server/protocols/wireguard/clients?hub=DEFAULT"`)
			if lang == "it" && !strings.Contains(body, escapedText("Questa configurazione contiene la chiave privata del client e non verrà mostrata di nuovo.")) {
				t.Error("not the text of the spec")
			}
			// The download is the same text.
			m := wgDownloadRE.FindStringSubmatch(body)
			if m == nil {
				t.Fatal("no download link")
			}
			if got, err := base64.StdEncoding.DecodeString(html.UnescapeString(m[1])); err != nil || string(got) != conf {
				t.Errorf("download = %q, %v", got, err)
			}
			// The key on the server is the public key of the configuration.
			pub := wgConfKey(t, conf)
			if !slices.Contains(serverWgk(t, e), softether.WireGuardKey{Key: pub, Hub: "DEFAULT", User: "alice"}) {
				t.Errorf("key not on the server: %v", serverWgk(t, e))
			}
			if got := readWgReg(t, e).Clients[pub]; got != (wireguard.Client{Hub: "DEFAULT", Name: "telefono Mario", Address: addr("192.168.30.201")}) {
				t.Errorf("registry entry = %+v", got)
			}
			wantAudit(t, e, `"action":"wireguard_client_created"`, `"hub":"DEFAULT"`, `"method":"AddWgk"`, `"result":"ok"`)
			if strings.Contains(body, escapedText(T("wireguard.conf_not_registered", "192.168.30.201"))) {
				t.Error("registry warning")
			}
		})
	}
	t.Run("no pre-shared key, user's file name", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		if _, err := e.srv.d.API.SetProtoOptions(context.Background(), rpc.Credential{Password: adminPassword}, softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewStringOption("PresharedKey", "")})); err != nil {
			t.Fatal(err)
		}
		r := wgNewPost(t, b, "name", "")
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		conf := wgConf(t, r.Body.String())
		if strings.Contains(conf, "PresharedKey") || strings.Contains(conf, "DNS") {
			t.Errorf("PresharedKey or DNS line:\n%s", conf)
		}
		wantBody(t, r, `download="alice.conf"`)
		if c := readWgReg(t, e).Clients[wgConfKey(t, conf)]; c.Name != "" || c.Address != addr("192.168.30.201") {
			t.Errorf("registry entry = %+v", c)
		}
	})
	t.Run("name of 64 characters, user spelled otherwise", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		name := strings.Repeat("è", 64)
		r := wgNewPost(t, b, "name", name, "user", "ALICE", "hub", "default")
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		pub := wgConfKey(t, wgConf(t, r.Body.String()))
		if !slices.Contains(serverWgk(t, e), softether.WireGuardKey{Key: pub, Hub: "DEFAULT", User: "alice"}) {
			t.Errorf("not the server's spelling: %v", serverWgk(t, e))
		}
		if c := readWgReg(t, e).Clients[pub]; c.Name != name || c.Hub != "DEFAULT" {
			t.Errorf("registry entry = %+v", c)
		}
	})
}

func TestWireGuardNewAddressTaken(t *testing.T) {
	e, b := listenerBrowser(t)
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	wgNewReady(t, e, func(st *wireguard.State) {
		st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
	})
	e.fake.AddIP("DEFAULT", rpcapi.EnumIpTableItem{Key: 1, IpAddress: "192.168.30.202", SessionName: "SID-X"})
	e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "noted", Note: "IPv4: 192.168.30.203"})
	r := wgNewPost(t, b)
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	if got := wgConfValue(wgConf(t, r.Body.String()), "Address"); got != "192.168.30.204/32" {
		t.Fatalf("Address = %q", got)
	}
}

func TestWireGuardNewTrafficAndDNS(t *testing.T) {
	t.Run("split", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		r := wgNewPost(t, b, "traffic", "split")
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		if got := wgConfValue(wgConf(t, r.Body.String()), "AllowedIPs"); got != "192.168.30.0/24" {
			t.Fatalf("AllowedIPs = %q", got)
		}
	})
	// Item 2 of the final review: addresses no DNS server has.
	for _, dns := range []string{"dns.example.org", "2001:db8::1", "192.168.30", "0.0.0.0", "255.255.255.255", "224.0.0.251", "169.254.1.1", "127.0.0.1"} {
		t.Run("DNS "+dns, func(t *testing.T) {
			e, b := listenerBrowser(t)
			wgNewReady(t, e, nil)
			r := wgNewPost(t, b, "dns", dns)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, escapedText(e.tr("wireguard.dns_bad")), `value="`+dns+`"`)
			wantNoAddWgk(t, e)
		})
	}
}

func TestWireGuardNewInvalid(t *testing.T) {
	for name, tc := range map[string]struct {
		kv  []string
		key string
	}{
		"user of another Hub": {[]string{"user", "mallory"}, "wireguard.user_not_in_hub"},
		"name of 65":          {[]string{"name", strings.Repeat("è", 65)}, "wireguard.name_bad"},
		"name with a control": {[]string{"name", "telefono\x01Mario"}, "wireguard.name_bad"},
		"name not UTF-8":      {[]string{"name", "telefono\xffMario"}, "wireguard.name_bad"},
		"traffic":             {[]string{"traffic", "all"}, "wireguard.traffic_bad"},
	} {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.fake.SetHubs("DEFAULT", "HQ")
			wgNewReady(t, e, nil)
			e.fake.AddUser("HQ", rpcapi.SetUser{Name: "mallory"})
			_, once := wgNewGet(t, b, "DEFAULT")
			r := b.post(wgNewURL, wgNewForm(b, once, tc.kv...))
			if r.Code != http.StatusBadRequest {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, escapedText(e.tr(tc.key)), `aria-invalid="true"`)
			wantNoAddWgk(t, e)
			// A fresh token: the corrected form goes through.
			m := wgOnceRE.FindStringSubmatch(r.Body.String())
			if m == nil || m[1] == once {
				t.Fatalf("no fresh token in the form")
			}
			if r := b.post(wgNewURL, wgNewForm(b, m[1])); r.Code != 200 {
				t.Fatalf("corrected form: %d\n%s", r.Code, r.Body.String())
			}
		})
	}
	t.Run("unknown Hub", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		_, once := wgNewGet(t, b, "DEFAULT")
		if r := b.post(wgNewURL, wgNewForm(b, once, "hub", "NOPE")); r.Code != http.StatusNotFound {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantNoAddWgk(t, e)
	})
	t.Run("malformed", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		for _, mod := range []func(url.Values){
			func(v url.Values) { v.Del("once") },
			func(v url.Values) { v.Add("once", "x") },
			func(v url.Values) { v.Del("traffic") },
			func(v url.Values) { v.Add("user", "bob") },
			func(v url.Values) { v.Del("dns") },
			func(v url.Values) { v.Del("hub") },
		} {
			_, once := wgNewGet(t, b, "DEFAULT")
			v := wgNewForm(b, once)
			mod(v)
			if r := b.post(wgNewURL, v); r.Code != http.StatusBadRequest {
				t.Errorf("%v: %d", v, r.Code)
			}
		}
		wantNoAddWgk(t, e)
	})
}

func TestWireGuardNewBlockedAtPost(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(t *testing.T, e *env)
		reason string
	}{
		"endpoint removed": {func(t *testing.T, e *env) {
			st := readWgReg(t, e)
			st.Endpoint = ""
			writeWgReg(t, e, st)
		}, "wireguard.need_endpoint"},
		"pool full": {func(t *testing.T, e *env) {
			e.fake.AddIP("DEFAULT", rpcapi.EnumIpTableItem{Key: 1, IpAddress: "192.168.30.201", SessionName: "SID-X"})
		}, "wireguard.pool_full"},
		// Item 6 of the final review: the Hub moved after the form was opened.
		"network moved": {func(t *testing.T, e *env) {
			e.fake.SetHubDefaults("DEFAULT", 0x0100090a, 0x0000ffff) // 10.9.0.1/16
		}, "wireguard.pool_outside_net"},
	} {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			wgNewReady(t, e, func(st *wireguard.State) { st.SetPool("DEFAULT", wgPool("192.168.30.201", "192.168.30.201")) })
			_, once := wgNewGet(t, b, "DEFAULT")
			tc.change(t, e)
			r := b.post(wgNewURL, wgNewForm(b, once))
			if r.Code != http.StatusConflict {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, escapedText(e.tr(tc.reason)))
			wantNoAddWgk(t, e)
		})
	}
}

// Review Focus 1: the form sent again (a refresh of the configuration page)
// creates no second client.
func TestWireGuardNewSentTwice(t *testing.T) {
	e, b := listenerBrowser(t)
	wgNewReady(t, e, nil)
	_, once := wgNewGet(t, b, "DEFAULT")
	form := wgNewForm(b, once)
	if r := b.post(wgNewURL, form); r.Code != 200 {
		t.Fatalf("first: %d\n%s", r.Code, r.Body.String())
	}
	back := withNotice(clientsURL("DEFAULT"), "wireguard.form_used")
	wantRedirect(t, b.post(wgNewURL, form), back)
	if n := e.fake.MethodCount("AddWgk"); n != 1 {
		t.Fatalf("AddWgk called %d times", n)
	}
	if n := len(readWgReg(t, e).Clients); n != 1 {
		t.Fatalf("%d registry entries", n)
	}
	r := b.get(back)
	wantBody(t, r, escapedText(e.tr("wireguard.form_used")))
	// A token of another session does not work either.
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	_, once2 := wgNewGet(t, b2, "DEFAULT")
	wantRedirect(t, b.post(wgNewURL, wgNewForm(b, once2)), back)
	if n := e.fake.MethodCount("AddWgk"); n != 1 {
		t.Fatalf("AddWgk called %d times", n)
	}
}

// debugBrowser is listenerBrowser with the log at debug level.
func debugBrowser(t *testing.T) (*env, *browser) {
	t.Helper()
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e := newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	e.fake.SetPassword(adminPassword)
	e.writeAdminIP("127.0.0.1/32\n::1/128\n")
	e.srv.ProbeOnce(context.Background())
	b := e.browser()
	b.mustLogin(adminPassword)
	return e, b
}

// Review Focus 2: the private key of the client and the pre-shared key are
// in the configuration page alone.
func TestWireGuardNewSecrets(t *testing.T) {
	e, b := debugBrowser(t)
	wgNewReady(t, e, nil)
	psk := fakeSecret(t, e, "PresharedKey")
	var locations []string
	keep := func(r *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		if l := r.Header().Get("Location"); l != "" {
			locations = append(locations, l)
		}
		return r
	}
	form, once := wgNewGet(t, b, "DEFAULT")
	wantNoWireGuardSecrets(t, e, form)
	sent := wgNewForm(b, once)
	r := keep(b.post(wgNewURL, sent))
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	conf := wgConf(t, r.Body.String())
	priv := wgConfValue(conf, "PrivateKey")
	if wgConfValue(conf, "PresharedKey") != psk {
		t.Fatal("the configuration lacks the pre-shared key")
	}
	again := keep(b.post(wgNewURL, sent))
	tab := keep(b.get(again.Header().Get("Location")))
	tab2 := keep(b.get(clientsURL("DEFAULT")))
	for _, secret := range []string{priv, psk} {
		if leaksInLog(e.audit.String(), secret) {
			t.Error("a secret in the log")
		}
		if leaksInLog(string(readWgRegFile(t, e)), secret) {
			t.Error("a secret in the registry")
		}
		for _, l := range locations {
			if leaksInLog(l, secret) {
				t.Error("a secret in a Location")
			}
		}
		for _, page := range []*httptest.ResponseRecorder{again, tab, tab2} {
			wantNoSecret(t, page.Body.String(), secret)
		}
	}
	if len(locations) == 0 {
		t.Fatal("no Location seen")
	}
}

// Review Focus 3: two New client at the same time on the same Hub get
// different addresses; the second waits for the first.
func TestWireGuardNewConcurrent(t *testing.T) {
	e, b1 := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	wgNewReady(t, e, nil)
	_, once1 := wgNewGet(t, b1, "DEFAULT")
	_, once2 := wgNewGet(t, b2, "DEFAULT")
	f1, f2 := wgNewForm(b1, once1, "name", "uno"), wgNewForm(b2, once2, "name", "due")
	arrived, release := e.fake.HoldMethod("AddWgk")
	defer release()
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- b1.post(wgNewURL, f1) }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the first AddWgk did not arrive")
	}
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() { second <- b2.post(wgNewURL, f2) }()
	select {
	case <-second:
		t.Fatal("the second finished while the first held the Hub")
	case <-time.After(150 * time.Millisecond):
	}
	if n := e.fake.MethodCount("AddWgk"); n != 1 {
		t.Fatalf("AddWgk reached %d times while the Hub was held", n)
	}
	release()
	var got []string
	for i, c := range []chan *httptest.ResponseRecorder{first, second} {
		select {
		case r := <-c:
			if r.Code != 200 {
				t.Fatalf("%d: %d\n%s", i+1, r.Code, r.Body.String())
			}
			got = append(got, wgConfValue(wgConf(t, r.Body.String()), "Address"))
		case <-time.After(5 * time.Second):
			t.Fatalf("New client %d did not finish", i+1)
		}
	}
	if got[0] != "192.168.30.201/32" || got[1] != "192.168.30.202/32" {
		t.Fatalf("addresses %v", got)
	}
	st := readWgReg(t, e)
	if len(st.Clients) != 2 {
		t.Fatalf("registry: %+v", st.Clients)
	}
}

func TestWireGuardNewWriteOutcomes(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		e.fake.RefuseOnce("AddWgk", 7)
		r := wgNewPost(t, b)
		if r.Code == 200 || strings.Contains(r.Body.String(), "PrivateKey") || strings.Contains(r.Body.String(), "data:image/png") {
			t.Fatalf("configuration shown: %d\n%s", r.Code, r.Body.String())
		}
		if n := len(readWgReg(t, e).Clients); n != 0 {
			t.Fatalf("%d registry entries", n)
		}
		wantAudit(t, e, `"action":"wireguard_client_created"`, `"result":"refused"`)
	})
	t.Run("uncertain, applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		e.fake.DropAfter("AddWgk")
		r := wgNewPost(t, b)
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		pub := wgConfKey(t, wgConf(t, r.Body.String()))
		if c, ok := readWgReg(t, e).Clients[pub]; !ok || c.Address != addr("192.168.30.201") {
			t.Fatalf("registry entry = %+v, %v", c, ok)
		}
		if n := e.fake.MethodCount("AddWgk"); n != 1 {
			t.Fatalf("AddWgk called %d times", n)
		}
		wantAudit(t, e, `"action":"wireguard_client_created"`, `"result":"uncertain"`)
	})
	t.Run("uncertain, not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgNewReady(t, e, nil)
		e.fake.DropBefore("AddWgk")
		r := wgNewPost(t, b)
		body := r.Body.String()
		if strings.Contains(body, "PrivateKey") || strings.Contains(body, "data:image/png") {
			t.Fatalf("configuration shown\n%s", body)
		}
		if !strings.Contains(body, "currently absent") {
			t.Fatalf("no reconciliation text\n%s", body)
		}
		if n := len(readWgReg(t, e).Clients); n != 0 {
			t.Fatalf("%d registry entries", n)
		}
		if n := e.fake.MethodCount("AddWgk"); n != 1 {
			t.Fatalf("AddWgk called %d times", n)
		}
	})
}

// The key is on the server and the registry cannot be written: the
// configuration is shown, with the warning.
func TestWireGuardNewRegistryNotSaved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes in a read-only directory")
	}
	e, b := listenerBrowser(t)
	wgNewReady(t, e, nil)
	_, once := wgNewGet(t, b, "DEFAULT")
	if err := os.Chmod(e.cfg.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(e.cfg.StateDir, 0o700) })
	r := b.post(wgNewURL, wgNewForm(b, once))
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	// Item 5 of the final review: the warning says the address is not
	// registered and points to Register address.
	wantBody(t, r, escapedText(e.tr("wireguard.conf_not_registered", "192.168.30.201")), escapedText(e.tr("wireguard.conf_once")))
	if strings.Contains(r.Body.String(), escapedText(e.tr("wireguard.registry_not_saved"))) {
		t.Error("the generic warning on the configuration page")
	}
	pub := wgConfKey(t, wgConf(t, r.Body.String()))
	if !slices.ContainsFunc(serverWgk(t, e), func(k softether.WireGuardKey) bool { return k.Key == pub }) {
		t.Fatal("key not on the server")
	}
	if _, ok := readWgReg(t, e).Clients[pub]; ok {
		t.Fatal("entry written")
	}
}

// The values that hold the pre-shared key or a configuration do not show them
// when printed or logged by mistake.
func TestWireGuardNewRedacted(t *testing.T) {
	var logged strings.Builder
	p := wgPeer{Public: "PUB", PSK: "PSK-SECRET"}
	d := wgConfData{Hub: "DEFAULT", Conf: "PrivateKey = CONF-SECRET", Download: "data:text/plain;base64,Q09ORi1TRUNSRVQ=", FileName: "x.conf"}
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "peer", p, "conf", d)
	for _, out := range []string{fmt.Sprintf("%v %+v %#v %s", p, p, p, &p), fmt.Sprintf("%v %+v %#v %s", d, d, d, &d), logged.String()} {
		if strings.Contains(out, "SECRET") || strings.Contains(out, "Q09ORi1TRUNSRVQ") || !strings.Contains(out, "<redacted>") {
			t.Errorf("not redacted: %q", out)
		}
	}
}
