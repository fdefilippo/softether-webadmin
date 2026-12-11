// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

// wgKeyOf returns a valid WireGuard key of 32 times the byte c: base64 of a
// repeated letter has neither "+" nor "/", so it shows as is in a page.
func wgKeyOf(c byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, 32))
}

// seedWgk adds a client key (Hub DEFAULT, user alice) to the fake server.
func seedWgk(t *testing.T, e *env, key string) {
	t.Helper()
	l := softether.EncodeWgk(softether.WireGuardKey{Key: key, Hub: "DEFAULT", User: "alice"})
	if _, err := e.srv.d.API.AddWgk(context.Background(), rpc.Credential{Password: adminPassword}, l); err != nil {
		t.Fatal(err)
	}
}

func wgAddForm(b *browser, key, hub, user string) url.Values {
	return url.Values{"csrf": {b.sessionCSRF()}, "key": {key}, "hub": {hub}, "user": {user}}
}

func wgPSKForm(b *browser, psk string, remove bool) url.Values {
	v := url.Values{"csrf": {b.sessionCSRF()}, "psk": {psk}}
	if remove {
		v.Set("psk_remove", "1")
	}
	return v
}

// wantNoWireGuardSecrets checks that neither the server's private key nor its
// pre-shared key (when one is set) is in body.
func wantNoWireGuardSecrets(t *testing.T, e *env, body string) {
	t.Helper()
	wantNoSecret(t, body, fakeSecret(t, e, "PrivateKey"))
	if _, v, _ := e.fake.ProtoOption("WireGuard", "PresharedKey"); len(v) > 1 {
		wantNoSecret(t, body, string(v[:len(v)-1]))
	}
}

// addHubUsers adds users to the Hub DEFAULT of the fake server.
func addHubUsers(e *env, names ...string) {
	for _, n := range names {
		e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: n})
	}
}

// inputByID returns the <input> tag with the given id.
func inputByID(t *testing.T, body, id string) string {
	t.Helper()
	m := regexp.MustCompile(`<input [^>]*id="` + id + `"[^>]*>`).FindString(body)
	if m == "" {
		t.Fatalf("no input with id %q", id)
	}
	return m
}

func TestWireGuardPage(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			client := wgKeyOf('A')
			seedWgk(t, e, client)
			r := b.get("/server/protocols/wireguard")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			wantBody(t, r, `action="/server/protocols/wireguard/psk"`, `action="/server/protocols/wireguard/endpoint"`,
				`<nav class="tabs"`, `<a href="/server/protocols/wireguard" aria-current="page">`+e.cat.T(lang, "wireguard.tab_server")+`</a>`,
				`<a href="/server/protocols/wireguard/clients">`+e.cat.T(lang, "wireguard.tab_clients")+`</a>`,
				`<a href="/server/protocols">`, e.cat.T(lang, "wireguard.psk_is_set"), e.cat.T(lang, "wireguard.psk_shared"),
				e.cat.T(lang, "wireguard.endpoint_lead"), b.sessionCSRF())
			// The client keys are in the Client tab now.
			for _, gone := range []string{client, `<table class="data">`, `action="/server/protocols/wireguard/add"`, `action="/server/protocols/wireguard/delete"`} {
				if strings.Contains(body, gone) {
					t.Errorf("the Server tab still has %q", gone)
				}
			}
			// No endpoint yet: the port proposed is the first UDP port of the server.
			if tag := inputByID(t, body, "endpoint_host"); !strings.Contains(tag, `name="endpoint_host"`) || !strings.Contains(tag, `value=""`) {
				t.Errorf("endpoint_host: %s", tag)
			}
			if tag := inputByID(t, body, "endpoint_port"); !strings.Contains(tag, `name="endpoint_port"`) || !strings.Contains(tag, `value="`+strconv.Itoa(int(e.fake.PortsUDP()[0]))+`"`) {
				t.Errorf("endpoint_port: %s", tag)
			}
			for _, key := range []string{"wireguard.warn_disabled", "wireguard.warn_no_ports", "wireguard.registry_broken"} {
				if strings.Contains(body, e.cat.T(lang, key)) {
					t.Errorf("%s shown", key)
				}
			}
			pub, ok := softether.WireGuardPublicKey(fakeSecret(t, e, "PrivateKey"))
			if !ok {
				t.Fatal("fake private key invalid")
			}
			// html/template escapes "+" in base64, which wantBody does not try.
			if want := strings.ReplaceAll(pub, "+", "&#43;"); !strings.Contains(body, want) {
				t.Errorf("public key %q not in the page", pub)
			}
			wantNoWireGuardSecrets(t, e, body)
			if tag := inputByID(t, body, "psk"); !strings.Contains(tag, `type="password"`) || !strings.Contains(tag, `autocomplete="new-password"`) || !strings.Contains(tag, `value=""`) {
				t.Errorf("psk: %s", tag)
			}
			if tag := inputByID(t, body, "psk_remove"); !strings.Contains(tag, `type="checkbox"`) || !strings.Contains(tag, `value="1"`) {
				t.Errorf("psk_remove: %s", tag)
			}
		})
	}
}

// The Server tab warns, as the UDP card of the Listeners page, when OpenVPN
// and WireGuard are both on and the server listens on some UDP port.
func TestWireGuardUDPShared(t *testing.T) {
	for _, tc := range []struct {
		name               string
		openVPN, wireGuard bool
		ports              []uint32
		want               bool
	}{
		{"both", true, true, []uint32{1194, 51820}, true},
		{"openvpn off", false, true, []uint32{51820}, false},
		{"wireguard off", true, false, []uint32{1194}, false},
		{"empty list", true, true, []uint32{}, false},
	} {
		for _, lang := range []string{"en", "it"} {
			t.Run(tc.name+" "+lang, func(t *testing.T) {
				e, b := listenerBrowser(t)
				b.cookies[LangCookie] = lang
				setUDPUsers(t, e, tc.openVPN, tc.wireGuard, tc.ports)
				r := b.get("/server/protocols/wireguard")
				if r.Code != 200 {
					t.Fatal(r.Code)
				}
				text := e.cat.T(lang, "listeners.udp_shared")
				if got := strings.Contains(r.Body.String(), text); got != tc.want {
					t.Fatalf("warning shown %v, want %v", got, tc.want)
				}
				if tc.want {
					wantBody(t, r, `<div><p>`+text+`</p><div class="actions"><a class="btn" href="/server/protocols">`+e.cat.T(lang, "wireguard.open_protocols")+`</a>`, `<div class="alert warn" role="status">`)
				}
			})
		}
	}
}

// A read of the OpenVPN state that the server answers with a refusal or a
// reply that does not decode only drops the shared-ports warning: the Server
// tab is shown (as the UDP card of the Listeners page keeps the TCP card).
func TestWireGuardUDPSharedReadFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		arm  func(e *env)
	}{
		{"refused", func(e *env) { e.fake.RefuseOnce("GetOpenVpnSstpConfig", 38) }},
		{"malformed", func(e *env) { e.fake.MalformedAfter("GetOpenVpnSstpConfig") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			setUDPUsers(t, e, true, true, []uint32{51820})
			tc.arm(e)
			r := b.get("/server/protocols/wireguard")
			if r.Code != 200 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, `action="/server/protocols/wireguard/psk"`, `action="/server/protocols/wireguard/endpoint"`)
			if strings.Contains(r.Body.String(), e.tr("listeners.udp_shared")) {
				t.Error("the shared-ports warning is shown without the OpenVPN state")
			}
		})
	}
}

// An authentication failure of that read still ends the session, as on any
// page.
func TestWireGuardUDPSharedReadUnauthorized(t *testing.T) {
	e, b := listenerBrowser(t)
	setUDPUsers(t, e, true, true, []uint32{51820})
	arrived, release := e.fake.HoldMethod("GetPortsUDP")
	defer release()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- b.get("/server/protocols/wireguard") }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no GetPortsUDP")
	}
	e.fake.SetPassword("changed elsewhere")
	release()
	wantRedirect(t, <-done, "/login?notice="+noticeSessionExpired)
}

func TestWireGuardPublicUnavailable(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetProtoOptionsRaw("WireGuard", softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{
		softether.NewBoolOption("Enabled", true), softether.NewStringOption("PresharedKey", ""), softether.NewStringOption("PrivateKey", "garbage"),
	}))
	r := b.get("/server/protocols/wireguard")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("wireguard.public_unavailable"), e.tr("wireguard.psk_is_unset"))
}

func TestWireGuardMalformed(t *testing.T) {
	e, b := listenerBrowser(t)
	raw := softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewBoolOption("Enabled", true)})
	raw.Type = nil // parallel arrays of different lengths
	e.fake.SetProtoOptionsRaw("WireGuard", raw)
	r := b.get("/server/protocols/wireguard")
	if r.Code != 502 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("error.upstream"))
	wantErrorPage(t, r, "/server/protocols/wireguard")
	for path, form := range map[string]url.Values{
		"/server/protocols/wireguard/psk": wgPSKForm(b, wgKeyOf('C'), false),
	} {
		r := b.post(path, form)
		if r.Code != 502 {
			t.Fatalf("%s: %d", path, r.Code)
		}
		wantErrorPage(t, r, "/server/protocols/wireguard")
	}
	if e.fake.MethodCount("SetProtoOptions") != 0 {
		t.Fatal("a write was made")
	}
}

func TestWireGuardAddKey(t *testing.T) {
	e, b := listenerBrowser(t)
	addHubUsers(e, "bob", "carol")
	key := wgKeyOf('A')
	// The Hub is written as EnumHub spells it.
	wantRedirect(t, b.post("/server/protocols/wireguard/add", wgAddForm(b, "  "+key+"\t", "default", "bob")), wgClients("DEFAULT", "wireguard.added"))
	got := e.fake.Wgk()
	if len(got.Key) != 1 || got.Key[0] != key || got.Hub[0] != "DEFAULT" || got.User[0] != "bob" {
		t.Fatalf("fake has %+v", got)
	}
	wantBody(t, b.get(wgClients("DEFAULT", "wireguard.added")), e.tr("wireguard.added"), key)

	// Not a key.
	r := b.post("/server/protocols/wireguard/add", wgAddForm(b, "xyz", "DEFAULT", "bob"))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "key", e.tr("wireguard.key_bad"))
	if tag := inputByID(t, r.Body.String(), "key"); !strings.Contains(tag, `value="xyz"`) {
		t.Errorf("key: %s", tag)
	}
	wantNoWireGuardSecrets(t, e, r.Body.String())
	if n := e.fake.MethodCount("AddWgk"); n != 1 {
		t.Errorf("AddWgk called %d times", n)
	}

	// Already there.
	r = b.post("/server/protocols/wireguard/add", wgAddForm(b, key, "DEFAULT", "carol"))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "key", e.tr("wireguard.exists"))
	if n := e.fake.MethodCount("AddWgk"); n != 1 {
		t.Errorf("AddWgk called %d times", n)
	}
	if got := e.fake.Wgk(); len(got.Key) != 1 || got.User[0] != "bob" {
		t.Fatalf("fake has %+v", got)
	}
	for _, want := range []string{`"action":"wireguard_key_added"`, `"method":"AddWgk"`, `"result":"ok"`, `"hub":"DEFAULT"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func TestWireGuardAddValidation(t *testing.T) {
	e, b := listenerBrowser(t)
	long := strings.Repeat("u", 255)
	addHubUsers(e, "bob", long)
	key := wgKeyOf('B')
	for name, tc := range map[string]struct {
		form  url.Values
		field string
	}{
		"short key":     {wgAddForm(b, base64.StdEncoding.EncodeToString([]byte("short")), "DEFAULT", "bob"), "key"},
		"empty key":     {wgAddForm(b, "  ", "DEFAULT", "bob"), "key"},
		"empty user":    {wgAddForm(b, key, "DEFAULT", ""), "user"},
		"user too long": {wgAddForm(b, key, "DEFAULT", strings.Repeat("u", 256)), "user"},
		"user control":  {wgAddForm(b, key, "DEFAULT", "a\x01"), "user"},
	} {
		t.Run(name, func(t *testing.T) {
			r := b.post("/server/protocols/wireguard/add", tc.form)
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, tc.field, "")
			wantNoWireGuardSecrets(t, e, r.Body.String())
		})
	}
	if e.fake.MethodCount("AddWgk") != 0 {
		t.Fatal("a write was made")
	}
	wantRedirect(t, b.post("/server/protocols/wireguard/add", wgAddForm(b, key, "DEFAULT", long)), wgClients("DEFAULT", "wireguard.added"))
}

func TestWireGuardAddBadRequest(t *testing.T) {
	_, b := listenerBrowser(t)
	r := b.post("/server/protocols/wireguard/add", url.Values{"csrf": {b.sessionCSRF()}, "key": {wgKeyOf('A')}, "hub": {"DEFAULT"}})
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
}

func TestWireGuardNoHubs(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs()
	r := b.get("/server/protocols/wireguard/clients")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("wireguard.no_hubs"))
	if strings.Contains(r.Body.String(), `action="/server/protocols/wireguard/add"`) {
		t.Error("the add form is shown with no Hub")
	}
}

func TestWireGuardDeleteKey(t *testing.T) {
	e, b := listenerBrowser(t)
	key := wgKeyOf('A')
	seedWgk(t, e, key)
	del := func(confirm bool) url.Values {
		v := url.Values{"csrf": {b.sessionCSRF()}, "key": {key}}
		if confirm {
			v.Set("confirm", "yes")
		}
		return v
	}
	r := b.post("/server/protocols/wireguard/delete", del(false))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `btn danger`, `name="key" value="`+key+`"`, `href="/server/protocols/wireguard/clients?hub=DEFAULT"`, key)
	if len(e.fake.Wgk().Key) != 1 || e.fake.MethodCount("DeleteWgk") != 0 {
		t.Fatal("deleted without confirmation")
	}
	wantRedirect(t, b.post("/server/protocols/wireguard/delete", del(true)), wgClients("DEFAULT", "wireguard.deleted"))
	if len(e.fake.Wgk().Key) != 0 {
		t.Fatal("not deleted")
	}
	for _, want := range []string{`"action":"wireguard_key_deleted"`, `"method":"DeleteWgk"`, `"result":"ok"`, `"hub":"DEFAULT"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	// The key is gone and the registry does not know it: the first Hub.
	wantRedirect(t, b.post("/server/protocols/wireguard/delete", del(true)), wgClients("", "wireguard.already_deleted"))
	if !strings.Contains(e.audit.String(), `"result":"refused"`) {
		t.Error("no refused audit for the second delete")
	}
	wantBody(t, b.get(wgClients("", "wireguard.already_deleted")), e.tr("wireguard.already_deleted"))
}

func TestWireGuardDeleteBadKey(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, key := range []string{"", "xyz", "a\x01"} {
		r := b.post("/server/protocols/wireguard/delete", url.Values{"csrf": {b.sessionCSRF()}, "key": {key}, "confirm": {"yes"}})
		if r.Code != 400 {
			t.Errorf("%q: %d", key, r.Code)
		}
	}
	if e.fake.MethodCount("DeleteWgk") != 0 {
		t.Fatal("a write was made")
	}
}

func TestWireGuardPSK(t *testing.T) {
	e, b := listenerBrowser(t)
	priv := fakeSecret(t, e, "PrivateKey")
	oldPSK := fakeSecret(t, e, "PresharedKey")
	newPSK := wgKeyOf('C')

	wantRedirect(t, b.post("/server/protocols/wireguard/psk", wgPSKForm(b, "  "+newPSK+" ", false)), "/server/protocols/wireguard?notice=wireguard.psk_saved")
	if _, v, _ := e.fake.ProtoOption("WireGuard", "PresharedKey"); string(v) != newPSK+"\x00" {
		t.Fatalf("PresharedKey = %q", v)
	}
	if fakeSecret(t, e, "PrivateKey") != priv {
		t.Fatal("PrivateKey changed")
	}
	if p := string(e.fake.LastParams("SetProtoOptions")); strings.Contains(p, "PrivateKey") {
		t.Errorf("the replace carried PrivateKey: %s", p)
	}
	r := b.get("/server/protocols/wireguard?notice=wireguard.psk_saved")
	wantBody(t, r, e.tr("wireguard.psk_saved"), e.tr("wireguard.psk_is_set"))
	wantNoSecret(t, r.Body.String(), newPSK)
	wantNoSecret(t, r.Body.String(), oldPSK)

	// Removal.
	wantRedirect(t, b.post("/server/protocols/wireguard/psk", wgPSKForm(b, "", true)), "/server/protocols/wireguard?notice=wireguard.psk_removed")
	if _, v, _ := e.fake.ProtoOption("WireGuard", "PresharedKey"); string(v) != "\x00" {
		t.Fatalf("PresharedKey = %q", v)
	}
	r = b.get("/server/protocols/wireguard")
	wantBody(t, r, e.tr("wireguard.psk_is_unset"))
	if fakeSecret(t, e, "PrivateKey") != priv {
		t.Fatal("PrivateKey changed")
	}

	// Nothing typed, nothing ticked: no write.
	n := e.fake.MethodCount("SetProtoOptions")
	wantRedirect(t, b.post("/server/protocols/wireguard/psk", wgPSKForm(b, "", false)), "/server/protocols/wireguard?notice=wireguard.psk_unchanged")
	if e.fake.MethodCount("SetProtoOptions") != n {
		t.Error("a write was made")
	}

	// A typed value that is not a key is not shown again.
	typed := "NotAKey+secret/value="
	r = b.post("/server/protocols/wireguard/psk", wgPSKForm(b, typed, false))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "psk", e.tr("wireguard.key_bad"))
	wantNoSecret(t, r.Body.String(), typed)
	wantNoWireGuardSecrets(t, e, r.Body.String())
	if tag := inputByID(t, r.Body.String(), "psk"); !strings.Contains(tag, `value=""`) {
		t.Errorf("psk: %s", tag)
	}

	// A valid key together with the box.
	r = b.post("/server/protocols/wireguard/psk", wgPSKForm(b, newPSK, true))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "psk", e.tr("wireguard.psk_both"))
	wantNoSecret(t, r.Body.String(), newPSK)
	if _, v, _ := e.fake.ProtoOption("WireGuard", "PresharedKey"); string(v) != "\x00" {
		t.Fatalf("PresharedKey = %q", v)
	}

	if p := string(e.fake.LastParams("SetProtoOptions")); strings.Contains(p, "PrivateKey") {
		t.Errorf("SetProtoOptions carried PrivateKey: %s", p)
	}
	for _, want := range []string{`"action":"wireguard_psk_changed"`, `"method":"SetProtoOptions"`, `"result":"ok"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func TestWireGuardPSKBadRequest(t *testing.T) {
	_, b := listenerBrowser(t)
	for name, v := range map[string]url.Values{
		"two psk":    {"csrf": {b.sessionCSRF()}, "psk": {"a", "b"}},
		"bad remove": {"csrf": {b.sessionCSRF()}, "psk": {""}, "psk_remove": {"yes"}},
	} {
		if r := b.post("/server/protocols/wireguard/psk", v); r.Code != 400 {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
}

func TestWireGuardUncertain(t *testing.T) {
	t.Run("psk", func(t *testing.T) {
		e, b := listenerBrowser(t)
		newPSK := wgKeyOf('C')
		e.fake.DropAfter("SetProtoOptions")
		r := b.post("/server/protocols/wireguard/psk", wgPSKForm(b, newPSK, false))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("wireguard.psk_current_set"))
		wantNoSecret(t, r.Body.String(), newPSK)
		wantNoWireGuardSecrets(t, e, r.Body.String())
		if e.fake.MethodCount("SetProtoOptions") != 1 || !strings.Contains(e.audit.String(), `"result":"uncertain"`) {
			t.Fatal("retry or audit")
		}
		if strings.Contains(e.audit.String(), newPSK) {
			t.Fatal("audit holds the key")
		}
	})
	t.Run("psk removal, not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.StopAfter("SetProtoOptions")
		r := b.post("/server/protocols/wireguard/psk", wgPSKForm(b, "", true))
		wantBody(t, r, e.tr("write.uncertain"))
		wantNoWireGuardSecrets(t, e, r.Body.String())
	})
	t.Run("add, present", func(t *testing.T) {
		e, b := listenerBrowser(t)
		addHubUsers(e, "bob")
		key := wgKeyOf('A')
		e.fake.DropAfter("AddWgk")
		r := b.post("/server/protocols/wireguard/add", wgAddForm(b, key, "DEFAULT", "bob"))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("wireguard.current_present", key))
		if e.fake.MethodCount("AddWgk") != 1 || !strings.Contains(e.audit.String(), `"result":"uncertain"`) {
			t.Fatal("retry or audit")
		}
	})
	t.Run("delete, absent", func(t *testing.T) {
		e, b := listenerBrowser(t)
		key := wgKeyOf('A')
		seedWgk(t, e, key)
		e.fake.DropAfter("DeleteWgk")
		r := b.post("/server/protocols/wireguard/delete", url.Values{"csrf": {b.sessionCSRF()}, "key": {key}, "confirm": {"yes"}})
		wantBody(t, r, e.tr("write.uncertain"), e.tr("wireguard.current_absent", key))
		if e.fake.MethodCount("DeleteWgk") != 1 {
			t.Fatal("retried")
		}
	})
}

func TestWireGuardRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("SetProtoOptions", 38)
	newPSK := wgKeyOf('C')
	r := b.post("/server/protocols/wireguard/psk", wgPSKForm(b, newPSK, false))
	if r.Code == 200 || r.Code == 303 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, "/server/protocols/wireguard")
	wantNoSecret(t, r.Body.String(), newPSK)
	wantNoWireGuardSecrets(t, e, r.Body.String())
	if !strings.Contains(e.audit.String(), `"result":"refused"`) {
		t.Fatal("audit")
	}
	t.Run("add", func(t *testing.T) {
		e, b := listenerBrowser(t)
		addHubUsers(e, "bob")
		e.fake.RefuseOnce("AddWgk", 38)
		r := b.post("/server/protocols/wireguard/add", wgAddForm(b, wgKeyOf('A'), "DEFAULT", "bob"))
		if r.Code != 502 {
			t.Fatal(r.Code)
		}
		wantErrorPage(t, r, "/server/protocols/wireguard/clients?hub=DEFAULT")
	})
}

func TestWireGuardAudit(t *testing.T) {
	e, b := listenerBrowser(t)
	addHubUsers(e, "bobuser")
	key, psk := wgKeyOf('A'), wgKeyOf('C')
	wantRedirect(t, b.post("/server/protocols/wireguard/add", wgAddForm(b, key, "DEFAULT", "bobuser")), wgClients("DEFAULT", "wireguard.added"))
	wantRedirect(t, b.post("/server/protocols/wireguard/psk", wgPSKForm(b, psk, false)), "/server/protocols/wireguard?notice=wireguard.psk_saved")
	wantRedirect(t, b.post("/server/protocols/wireguard/delete", url.Values{"csrf": {b.sessionCSRF()}, "key": {key}, "confirm": {"yes"}}), wgClients("DEFAULT", "wireguard.deleted"))
	log := e.audit.String()
	for _, want := range []string{"wireguard_key_added", "wireguard_psk_changed", "wireguard_key_deleted"} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	for i, secret := range []string{key, psk, "bobuser", fakeSecret(t, e, "PrivateKey")} {
		if leaksInLog(log, secret) {
			t.Errorf("audit contains secret #%d", i)
		}
	}
}

// A write reads only what it needs: a failing Hub list or client key list
// does not stop the pre-shared key write or a delete. The fake's refusal is
// one-shot, so it stays armed when the method is not called.
func TestWireGuardWritesReadOnlyWhatTheyNeed(t *testing.T) {
	t.Run("psk, EnumHub refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("EnumHub", 52)
		wantRedirect(t, b.post("/server/protocols/wireguard/psk", wgPSKForm(b, wgKeyOf('C'), false)), "/server/protocols/wireguard?notice=wireguard.psk_saved")
		if e.fake.MethodCount("EnumHub")+e.fake.MethodCount("EnumWgk") != 0 {
			t.Errorf("EnumHub %d, EnumWgk %d calls", e.fake.MethodCount("EnumHub"), e.fake.MethodCount("EnumWgk"))
		}
	})
	t.Run("psk, EnumWgk refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("EnumWgk", 52)
		wantRedirect(t, b.post("/server/protocols/wireguard/psk", wgPSKForm(b, "", true)), "/server/protocols/wireguard?notice=wireguard.psk_removed")
	})
	t.Run("psk uncertain, reconciled from the options alone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("SetProtoOptions")
		e.fake.RefuseOnce("EnumHub", 52)
		r := b.post("/server/protocols/wireguard/psk", wgPSKForm(b, wgKeyOf('C'), false))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("wireguard.psk_current_set"))
	})
	t.Run("delete, EnumHub refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		key := wgKeyOf('A')
		seedWgk(t, e, key)
		e.fake.RefuseOnce("EnumHub", 52)
		// Without the Hub list the tab of the key's own Hub is the way back.
		wantRedirect(t, b.post("/server/protocols/wireguard/delete", url.Values{"csrf": {b.sessionCSRF()}, "key": {key}, "confirm": {"yes"}}), wgClients("DEFAULT", "wireguard.deleted"))
		if !strings.Contains(e.audit.String(), `"hub":"DEFAULT"`) {
			t.Errorf("audit lacks the Hub of the reread row: %s", e.audit.String())
		}
		if len(e.fake.Wgk().Key) != 0 {
			t.Fatal("not deleted")
		}
	})
	t.Run("an invalid psk is shown with the whole page", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedWgk(t, e, wgKeyOf('A'))
		r := b.post("/server/protocols/wireguard/psk", wgPSKForm(b, "xyz", false))
		if r.Code != 400 {
			t.Fatal(r.Code)
		}
		wantFieldError(t, r, "psk", e.tr("wireguard.key_bad"))
		wantBody(t, r, `action="/server/protocols/wireguard/endpoint"`, `<nav class="tabs"`)
	})
}

// The Server tab warns when WireGuard is off or the server listens on no UDP
// port: the clients could not connect.
func TestWireGuardServerWarnings(t *testing.T) {
	e, b := listenerBrowser(t)
	ctx, cred := context.Background(), rpc.Credential{Password: adminPassword}
	if _, err := e.srv.d.API.SetProtoOptions(ctx, cred, softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewBoolOption("Enabled", false)})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.d.API.SetPortsUDP(ctx, cred, rpcapi.UDPPorts{Ports: []uint32{}}); err != nil {
		t.Fatal(err)
	}
	r := b.get("/server/protocols/wireguard")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("wireguard.warn_disabled"), e.tr("wireguard.warn_no_ports"), `href="/server/protocols"`,
		e.tr("wireguard.warn_no_ports")+`</p><div class="actions"><a class="btn" href="/server/listeners">`+e.tr("wireguard.open_listeners")+`</a>`)
	// No UDP port: nothing to propose.
	if tag := inputByID(t, r.Body.String(), "endpoint_port"); !strings.Contains(tag, `value=""`) {
		t.Errorf("endpoint_port: %s", tag)
	}
}

func wgEndpointForm(b *browser, host, port string) url.Values {
	return url.Values{"csrf": {b.sessionCSRF()}, "endpoint_host": {host}, "endpoint_port": {port}}
}

func TestWireGuardEndpoint(t *testing.T) {
	e, b := listenerBrowser(t)
	wantRedirect(t, b.post("/server/protocols/wireguard/endpoint", wgEndpointForm(b, " VPN.Example.org ", "51820")), "/server/protocols/wireguard?notice=wireguard.endpoint_saved")
	if st := readWgReg(t, e); st.Endpoint != "vpn.example.org:51820" {
		t.Fatalf("endpoint in the registry = %q", st.Endpoint)
	}
	if !strings.Contains(e.audit.String(), `"action":"wireguard_endpoint_saved"`) || !strings.Contains(e.audit.String(), `"result":"ok"`) {
		t.Errorf("audit: %s", e.audit.String())
	}
	if strings.Contains(strings.ToLower(e.audit.String()), "vpn.example.org") || strings.Contains(e.audit.String(), "51820") {
		t.Error("the audit holds the value")
	}
	// The tab shows the value saved, not the proposed port.
	r := b.get("/server/protocols/wireguard?notice=wireguard.endpoint_saved")
	wantBody(t, r, e.tr("wireguard.endpoint_saved"))
	if tag := inputByID(t, r.Body.String(), "endpoint_host"); !strings.Contains(tag, `value="vpn.example.org"`) {
		t.Errorf("endpoint_host: %s", tag)
	}
	if tag := inputByID(t, r.Body.String(), "endpoint_port"); !strings.Contains(tag, `value="51820"`) {
		t.Errorf("endpoint_port: %s", tag)
	}

	// Both empty: the removal.
	wantRedirect(t, b.post("/server/protocols/wireguard/endpoint", wgEndpointForm(b, "", " ")), "/server/protocols/wireguard?notice=wireguard.endpoint_removed")
	if st := readWgReg(t, e); st.Endpoint != "" {
		t.Fatalf("endpoint in the registry = %q", st.Endpoint)
	}
	wantBody(t, b.get("/server/protocols/wireguard?notice=wireguard.endpoint_removed"), e.tr("wireguard.endpoint_removed"))
}

// Host and port of the public address have hints of different heights:
// their row lines up at the top, so the two inputs stay level.
func TestWireGuardEndpointFieldsAligned(t *testing.T) {
	_, b := listenerBrowser(t)
	body := b.get("/server/protocols/wireguard").Body.String()
	i := strings.Index(body, `id="endpoint_host"`)
	if i < 0 {
		t.Fatal("no endpoint_host")
	}
	if row := body[strings.LastIndex(body[:i], "<div class=\"input-inline"):i]; !strings.HasPrefix(row, `<div class="input-inline top">`) {
		t.Errorf("the endpoint row is %q", row)
	}
}

func TestWireGuardEndpointInvalid(t *testing.T) {
	e, b := listenerBrowser(t)
	writeWgReg(t, e, wireguard.State{Endpoint: "vpn.example.org:51820"})
	before := readWgRegFile(t, e)
	for name, tc := range map[string]struct{ host, port, field, msg string }{
		"bad host":   {"bad_host!", "51820", "endpoint_host", "wireguard.endpoint_host_bad"},
		"no host":    {"", "51820", "endpoint_host", "wireguard.endpoint_host_bad"},
		"ipv6":       {"2001:db8::1", "51820", "endpoint_host", "wireguard.endpoint_host_bad"},
		"bad port":   {"vpn.example.org", "70000", "endpoint_port", "wireguard.endpoint_port_bad"},
		"empty port": {"vpn.example.org", "", "endpoint_port", "wireguard.endpoint_port_bad"},
	} {
		t.Run(name, func(t *testing.T) {
			r := b.post("/server/protocols/wireguard/endpoint", wgEndpointForm(b, tc.host, tc.port))
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, tc.field, e.tr(tc.msg))
			if tag := inputByID(t, r.Body.String(), "endpoint_host"); !strings.Contains(tag, `value="`+html.EscapeString(tc.host)+`"`) {
				t.Errorf("endpoint_host: %s", tag)
			}
			if tag := inputByID(t, r.Body.String(), "endpoint_port"); !strings.Contains(tag, `value="`+tc.port+`"`) {
				t.Errorf("endpoint_port: %s", tag)
			}
		})
	}
	for name, v := range map[string]url.Values{
		"no port field": {"csrf": {b.sessionCSRF()}, "endpoint_host": {"vpn.example.org"}},
		"two hosts":     {"csrf": {b.sessionCSRF()}, "endpoint_host": {"a.example", "b.example"}, "endpoint_port": {"1"}},
	} {
		if r := b.post("/server/protocols/wireguard/endpoint", v); r.Code != 400 {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	if got := readWgRegFile(t, e); !bytes.Equal(got, before) {
		t.Fatalf("the registry changed: %s", got)
	}
}

func TestWireGuardEndpointRegistryBroken(t *testing.T) {
	e, b := listenerBrowser(t)
	breakWgReg(t, e)
	before := readWgRegFile(t, e)
	r := b.post("/server/protocols/wireguard/endpoint", wgEndpointForm(b, "vpn.example.org", "51820"))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("wireguard.registry_broken"))
	wantErrorPage(t, r, "/server/protocols/wireguard")
	if got := readWgRegFile(t, e); !bytes.Equal(got, before) {
		t.Fatalf("the registry changed: %s", got)
	}
	if !strings.Contains(e.audit.String(), `"action":"wireguard_endpoint_saved"`) || !strings.Contains(e.audit.String(), `"result":"error"`) {
		t.Errorf("audit: %s", e.audit.String())
	}
	// The Server tab says so too.
	wantBody(t, b.get("/server/protocols/wireguard"), e.tr("wireguard.registry_broken"))
}

// Item 5 of the final review: the registry that cannot be written when the
// public address is saved is not "done on SoftEther": nothing was sent there.
func TestWireGuardEndpointNotSaved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes in a read-only directory")
	}
	e, b := listenerBrowser(t)
	if err := os.Chmod(e.cfg.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(e.cfg.StateDir, 0o700) })
	r := b.post("/server/protocols/wireguard/endpoint", wgEndpointForm(b, "vpn.example.org", "51820"))
	if r.Code != 500 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("wireguard.registry_write_failed"))
	wantErrorPage(t, r, "/server/protocols/wireguard")
	if strings.Contains(r.Body.String(), html.EscapeString(e.tr("wireguard.registry_not_saved"))) {
		t.Error("the page says something was done on SoftEther")
	}
}

// A registry endpoint without a port (a file edited by hand) is shown as the
// host, not a crash.
func TestWireGuardEndpointWithoutPort(t *testing.T) {
	e, b := listenerBrowser(t)
	writeWgReg(t, e, wireguard.State{Endpoint: "vpn.example.org"})
	r := b.get("/server/protocols/wireguard")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	if tag := inputByID(t, r.Body.String(), "endpoint_host"); !strings.Contains(tag, `value="vpn.example.org"`) {
		t.Errorf("endpoint_host: %s", tag)
	}
}

// On the Stable Edition the public address answers as the Server tab does,
// and the registry is not created.
func TestWireGuardEndpointStableEdition(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AsStableEdition()
	want := b.get("/server/protocols/wireguard").Code
	r := b.post("/server/protocols/wireguard/endpoint", wgEndpointForm(b, "vpn.example.org", "51820"))
	if r.Code != want || want != http.StatusNotImplemented {
		t.Fatalf("POST %d, GET %d", r.Code, want)
	}
	if got := readWgRegFile(t, e); got != nil {
		t.Fatalf("the registry was written: %s", got)
	}
}
