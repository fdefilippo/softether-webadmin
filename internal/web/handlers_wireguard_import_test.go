// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

const (
	wgAddURL      = "/server/protocols/wireguard/add"
	wgRegisterURL = "/server/protocols/wireguard/register"
)

// wgAddedAddress is where Import key sends the browser when it gave key an
// address.
func wgAddedAddress(hub, key string) string {
	return wgClients(hub, "wireguard.added_address") + "&key=" + url.QueryEscape(key)
}

// wgImportReady is wgNewReady with the user bob next to alice.
func wgImportReady(t *testing.T, e *env, mod func(*wireguard.State)) {
	t.Helper()
	wgNewReady(t, e, mod)
	e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "bob"})
}

// wantNoSoftEtherWrites fails when the panel changed something on the server
// but for AddWgk, which the tests count themselves (they seed keys with it).
func wantNoSoftEtherWrites(t *testing.T, e *env) {
	t.Helper()
	for _, m := range []string{"DeleteWgk", "SetHub", "SetProtoOptions", "SetUser", "CreateUser"} {
		if n := e.fake.MethodCount(m); n != 0 {
			t.Errorf("%s called %d times", m, n)
		}
	}
}

// The card of the Client tab: the Hub is fixed, the user is one of the Hub.
func TestWireGuardImportCard(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.SetHubs("DEFAULT", "HQ")
			wgImportReady(t, e, nil)
			r := b.get(wgClients("DEFAULT", ""))
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			form := body[strings.Index(body, `action="/server/protocols/wireguard/add"`):]
			form = form[:strings.Index(form, "</form>")]
			wantBody(t, r, e.trLang(lang, "wireguard.import_title"))
			for _, want := range []string{
				`<input type="hidden" name="hub" value="DEFAULT">`,
				`<select class="input" id="user" name="user"`,
				`<option value="alice"`, `<option value="bob"`,
			} {
				if !strings.Contains(form, want) {
					t.Errorf("the card lacks %q\n%s", want, form)
				}
			}
			if strings.Contains(form, `id="hub"`) || strings.Contains(form, `<option value="HQ"`) {
				t.Errorf("the Hub is not fixed\n%s", form)
			}
			// A Hub without users has nothing to import into.
			r = b.get(wgClients("HQ", ""))
			if strings.Contains(r.Body.String(), `action="/server/protocols/wireguard/add"`) {
				t.Error("the card is shown for a Hub with no users")
			}
			wantBody(t, r, e.trLang(lang, "wireguard.need_users"))
		})
	}
}

func TestWireGuardImportValidation(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	key := wgKeyOf('B')
	for name, tc := range map[string]struct {
		form  url.Values
		field string
	}{
		"short key":      {wgAddForm(b, "c2hvcnQ=", "DEFAULT", "bob"), "key"},
		"empty key":      {wgAddForm(b, "  ", "DEFAULT", "bob"), "key"},
		"empty user":     {wgAddForm(b, key, "DEFAULT", ""), "user"},
		"user too long":  {wgAddForm(b, key, "DEFAULT", strings.Repeat("u", 256)), "user"},
		"user control":   {wgAddForm(b, key, "DEFAULT", "bob\x01"), "user"},
		"not of the Hub": {wgAddForm(b, key, "DEFAULT", "mallory"), "user"},
	} {
		t.Run(name, func(t *testing.T) {
			r := b.post(wgAddURL, tc.form)
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, tc.field, "")
			wantNoWireGuardSecrets(t, e, r.Body.String())
		})
	}
	r := b.post(wgAddURL, wgAddForm(b, key, "DEFAULT", "mallory"))
	wantFieldError(t, r, "user", e.tr("wireguard.user_not_in_hub"))
	if !strings.Contains(r.Body.String(), `value="`+key+`"`) {
		t.Error("the key is not shown again")
	}
	if e.fake.MethodCount("AddWgk") != 0 || len(readWgRegFile(t, e)) != 0 && len(readWgReg(t, e).Clients) != 0 {
		t.Fatal("a write was made")
	}
}

func TestWireGuardImportBadRequest(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	base := wgAddForm(b, wgKeyOf('A'), "DEFAULT", "bob")
	for name, f := range map[string]url.Values{
		"no user":   {"csrf": base["csrf"], "key": base["key"], "hub": base["hub"]},
		"no hub":    {"csrf": base["csrf"], "key": base["key"], "user": base["user"]},
		"no key":    {"csrf": base["csrf"], "hub": base["hub"], "user": base["user"]},
		"two users": {"csrf": base["csrf"], "key": base["key"], "hub": base["hub"], "user": {"alice", "bob"}},
		"two hubs":  {"csrf": base["csrf"], "key": base["key"], "hub": {"DEFAULT", "DEFAULT"}, "user": base["user"]},
		"two keys":  {"csrf": base["csrf"], "key": {wgKeyOf('A'), wgKeyOf('B')}, "hub": base["hub"], "user": base["user"]},
	} {
		if r := b.post(wgAddURL, f); r.Code != 400 {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	wantNoSoftEtherWrites(t, e)
	wantNoAddWgk(t, e)
}

// An unknown Hub, and no Hub at all, are refused with no call.
func TestWireGuardImportUnknownHub(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	for _, hub := range []string{"NOPE", ""} {
		r := b.post(wgAddURL, wgAddForm(b, wgKeyOf('A'), hub, "bob"))
		if r.Code != 404 {
			t.Fatalf("%q: %d", hub, r.Code)
		}
		wantErrorPage(t, r, "/server/protocols/wireguard/clients")
	}
	wantNoSoftEtherWrites(t, e)
	wantNoAddWgk(t, e)
}

func TestWireGuardImportExists(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	r := b.post(wgAddURL, wgAddForm(b, key, "DEFAULT", "bob"))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "key", e.tr("wireguard.exists"))
	if e.fake.MethodCount("AddWgk") != 1 { // the seed
		t.Errorf("AddWgk called %d times", e.fake.MethodCount("AddWgk"))
	}
	if got := serverWgk(t, e); len(got) != 1 || got[0].User != "alice" {
		t.Fatalf("server has %+v", got)
	}
	if len(readWgReg(t, e).Clients) != 0 {
		t.Fatal("an entry was written")
	}
}

// With a pool the panel gives the key the first free address, registers it
// with no name and says it in the notice.
func TestWireGuardImportWithPool(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			other := wgKeyOf('C')
			wgImportReady(t, e, func(st *wireguard.State) {
				st.Clients[other] = wireguard.Client{Hub: "DEFAULT", Name: "other", Address: addr("192.168.30.201")}
			})
			key := wgKeyOf('A')
			// The user is written as the server spells it, the Hub too.
			wantRedirect(t, b.post(wgAddURL, wgAddForm(b, "  "+key+"\t", "default", "BOB")), wgAddedAddress("DEFAULT", key))
			got := serverWgk(t, e)
			if len(got) != 1 || got[0].Key != key || got[0].Hub != "DEFAULT" || got[0].User != "bob" {
				t.Fatalf("server has %+v", got)
			}
			c, ok := readWgReg(t, e).Clients[key]
			if !ok || c.Hub != "DEFAULT" || c.Name != "" || c.Address != addr("192.168.30.202") {
				t.Fatalf("entry %+v, %v", c, ok)
			}
			wantBody(t, b.get(wgAddedAddress("DEFAULT", key)), e.trLang(lang, "wireguard.added_address", "192.168.30.202"))
			// The notice reads the address of the registry, whatever the URL.
			for _, l := range []string{`"action":"wireguard_key_added"`, `"method":"AddWgk"`, `"hub":"DEFAULT"`} {
				if !strings.Contains(e.audit.String(), l) {
					t.Errorf("audit lacks %s", l)
				}
			}
			for _, secret := range []string{"192.168.30.202", "bob"} {
				if leaksInLog(e.audit.String(), secret) {
					t.Errorf("audit holds %q", secret)
				}
			}
		})
	}
}

// The address comes after the registry, the IP table and the user notes.
func TestWireGuardImportSkipsTakenAddresses(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, func(st *wireguard.State) {
		// Out of the pool, and of another Hub: only the Hub's own count.
		st.Clients[wgKeyOf('C')] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
		st.Clients[wgKeyOf('D')] = wireguard.Client{Hub: "HQ", Address: addr("192.168.30.202")}
	})
	e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "carol", Note: "IPv4: 192.168.30.202"})
	key := wgKeyOf('A')
	wantRedirect(t, b.post(wgAddURL, wgAddForm(b, key, "DEFAULT", "bob")), wgAddedAddress("DEFAULT", key))
	if c := readWgReg(t, e).Clients[key]; c.Address != addr("192.168.30.203") {
		t.Fatalf("address %v", c.Address)
	}
}

// The notice shows the address of the registry for the key of the URL, in the
// Hub shown; anything else is the plain notice.
func TestWireGuardAddedAddressNotice(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "HQ")
	key, bare, other := wgKeyOf('A'), wgKeyOf('B'), wgKeyOf('C')
	wgImportReady(t, e, func(st *wireguard.State) {
		st.Clients[key] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.77")}
		st.Clients[other] = wireguard.Client{Hub: "HQ", Address: addr("10.9.9.9")}
	})
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	seedWgkAt(t, e, bare, "DEFAULT", "bob")
	seedWgkAt(t, e, other, "HQ", "carol")
	for name, tc := range map[string]struct {
		url         string
		want, avoid string
	}{
		"entry":     {wgClients("DEFAULT", "wireguard.added_address") + "&key=" + url.QueryEscape(key), e.tr("wireguard.added_address", "192.168.30.77"), ""},
		"no entry":  {wgClients("DEFAULT", "wireguard.added_address") + "&key=" + url.QueryEscape(bare), e.tr("wireguard.added"), "192.168.30"},
		"other hub": {wgClients("DEFAULT", "wireguard.added_address") + "&key=" + url.QueryEscape(other), e.tr("wireguard.added"), "10.9.9.9"},
		"not a key": {wgClients("DEFAULT", "wireguard.added_address") + "&key=xyz", e.tr("wireguard.added"), "192.168.30.77"},
		"no key":    {wgClients("DEFAULT", "wireguard.added_address"), e.tr("wireguard.added"), "192.168.30.77"},
		"two keys":  {wgClients("DEFAULT", "wireguard.added_address") + "&key=" + url.QueryEscape(key) + "&key=" + url.QueryEscape(bare), e.tr("wireguard.added"), "%!"},
		"other tab": {wgClients("HQ", "wireguard.added_address") + "&key=" + url.QueryEscape(key), e.tr("wireguard.added"), "192.168.30.77"},
	} {
		t.Run(name, func(t *testing.T) {
			r := b.get(tc.url)
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, tc.want)
			// Only the notice is checked: the table lists the address of its own rows.
			notice := regexp.MustCompile(`(?s)<div class="alert ok" role="status">.*?</div>`).FindString(r.Body.String())
			if tc.avoid != "" && strings.Contains(notice, tc.avoid) {
				t.Errorf("the notice has %q: %s", tc.avoid, notice)
			}
			if strings.Contains(r.Body.String(), "%!") {
				t.Error("a format error in the page")
			}
		})
	}
}

// With no pool the key is added with no address and no entry.
func TestWireGuardImportNoPool(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, func(st *wireguard.State) { st.Hubs = nil })
	key := wgKeyOf('A')
	wantRedirect(t, b.post(wgAddURL, wgAddForm(b, key, "DEFAULT", "bob")), wgClients("DEFAULT", "wireguard.added"))
	if len(serverWgk(t, e)) != 1 {
		t.Fatal("not added")
	}
	if _, ok := readWgReg(t, e).Clients[key]; ok {
		t.Fatal("an entry was written")
	}
	// No registry file at all is the same.
	e2, b2 := listenerBrowser(t)
	e2.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "bob"})
	wantRedirect(t, b2.post(wgAddURL, wgAddForm(b2, key, "DEFAULT", "bob")), wgClients("DEFAULT", "wireguard.added"))
	if len(readWgRegFile(t, e2)) != 0 {
		t.Fatal("the registry was created")
	}
}

// A registry that cannot be used is not touched, and nothing is added: the
// address could not be given.
func TestWireGuardImportRegistryBroken(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	breakWgReg(t, e)
	before := readWgRegFile(t, e)
	r := b.post(wgAddURL, wgAddForm(b, wgKeyOf('A'), "DEFAULT", "bob"))
	if r.Code != 409 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("wireguard.registry_broken"))
	wantErrorPage(t, r, wgClients("DEFAULT", ""))
	wantNoAddWgk(t, e)
	if string(readWgRegFile(t, e)) != string(before) {
		t.Fatal("the registry was rewritten")
	}
}

func TestWireGuardImportPoolFull(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, func(st *wireguard.State) {
		st.SetPool("DEFAULT", wgPool("192.168.30.201", "192.168.30.201"))
		st.Clients[wgKeyOf('C')] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.201")}
	})
	before := readWgRegFile(t, e)
	r := b.post(wgAddURL, wgAddForm(b, wgKeyOf('A'), "DEFAULT", "bob"))
	if r.Code != 409 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("wireguard.pool_full"))
	wantNoAddWgk(t, e)
	if string(readWgRegFile(t, e)) != string(before) {
		t.Fatal("the registry was rewritten")
	}
}

// Item 6 of the final review: a pool the Hub's network no longer holds gives
// no address to an imported key either.
func TestWireGuardImportPoolOutsideNetwork(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	e.fake.SetHubDefaults("DEFAULT", 0x0100090a, 0x0000ffff) // 10.9.0.1/16
	before := readWgRegFile(t, e)
	r := b.post(wgAddURL, wgAddForm(b, wgKeyOf('A'), "DEFAULT", "bob"))
	if r.Code != 409 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("wireguard.pool_outside_net"))
	wantNoAddWgk(t, e)
	if string(readWgRegFile(t, e)) != string(before) {
		t.Fatal("the registry was rewritten")
	}
}

func TestWireGuardImportRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	before := readWgRegFile(t, e)
	e.fake.RefuseOnce("AddWgk", 38)
	r := b.post(wgAddURL, wgAddForm(b, wgKeyOf('A'), "DEFAULT", "bob"))
	if r.Code != 502 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, wgClients("DEFAULT", ""))
	if string(readWgRegFile(t, e)) != string(before) {
		t.Fatal("an entry was written")
	}
}

// An outcome that is not known is read again, never sent again: the key is
// there and gets its address, or it is not and nothing is registered.
func TestWireGuardImportUncertain(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgImportReady(t, e, nil)
		key := wgKeyOf('A')
		e.fake.DropAfter("AddWgk")
		wantRedirect(t, b.post(wgAddURL, wgAddForm(b, key, "DEFAULT", "bob")), wgAddedAddress("DEFAULT", key))
		if n := e.fake.MethodCount("AddWgk"); n != 1 {
			t.Fatalf("AddWgk called %d times", n)
		}
		if c := readWgReg(t, e).Clients[key]; c.Address != addr("192.168.30.201") || c.Hub != "DEFAULT" {
			t.Fatalf("entry %+v", c)
		}
		if !auditLine(e, `"action":"wireguard_key_added"`, `"result":"uncertain"`) {
			t.Error("audit")
		}
	})
	t.Run("absent", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wgImportReady(t, e, nil)
		before := readWgRegFile(t, e)
		e.fake.StopAfter("AddWgk")
		r := b.post(wgAddURL, wgAddForm(b, wgKeyOf('A'), "DEFAULT", "bob"))
		wantBody(t, r, e.tr("write.uncertain"))
		if n := e.fake.MethodCount("AddWgk"); n != 1 {
			t.Fatalf("AddWgk called %d times", n)
		}
		if string(readWgRegFile(t, e)) != string(before) {
			t.Fatal("an entry was written")
		}
	})
	t.Run("no pool, present", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.AddUser("DEFAULT", rpcapi.SetUser{Name: "bob"})
		key := wgKeyOf('A')
		e.fake.DropAfter("AddWgk")
		r := b.post(wgAddURL, wgAddForm(b, key, "DEFAULT", "bob"))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("wireguard.current_present", key))
		if len(readWgRegFile(t, e)) != 0 {
			t.Fatal("the registry was created")
		}
	})
}

// The key is on the server and the registry cannot be written: the Client
// tab says the address was not reserved.
func TestWireGuardImportRegistryNotSaved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes in a read-only directory")
	}
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	key := wgKeyOf('A')
	if err := os.Chmod(e.cfg.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(e.cfg.StateDir, 0o700) })
	wantRedirect(t, b.post(wgAddURL, wgAddForm(b, key, "DEFAULT", "bob")), wgClients("DEFAULT", "wireguard.registry_not_saved"))
	if len(serverWgk(t, e)) != 1 {
		t.Fatal("the key is not on the server")
	}
	if _, ok := readWgReg(t, e).Clients[key]; ok {
		t.Fatal("entry written")
	}
}

// The Register form of a key with no entry: address and name.
func TestWireGuardRegisterForm(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			wgImportReady(t, e, nil)
			key := wgKeyOf('A')
			seedWgkAt(t, e, key, "DEFAULT", "alice")
			r := b.get(wgRegisterURL + "?key=" + url.QueryEscape(key))
			if r.Code != 200 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, `action="/server/protocols/wireguard/register"`, `name="key" value="`+key+`"`,
				`name="address"`, `name="name"`, `name="csrf"`, e.trLang(lang, "wireguard.reg_title"), e.trLang(lang, "wireguard.reg_lead"),
				`href="`+wgClients("DEFAULT", "")+`"`, `<bdi>DEFAULT</bdi>`, "192.168.30.0/24")
		})
	}
}

func TestWireGuardRegisterGetRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	key, known, gone := wgKeyOf('A'), wgKeyOf('B'), wgKeyOf('C')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	seedWgkAt(t, e, known, "DEFAULT", "bob")
	seedWgkAt(t, e, wgKeyOf('D'), "NOPE", "bob")
	writeWgReg(t, e, wireguard.State{Clients: map[string]wireguard.Client{known: {Hub: "DEFAULT", Address: addr("192.168.30.5")}}})
	q := func(k string) string { return wgRegisterURL + "?key=" + url.QueryEscape(k) }

	// Already registered: the Client tab says so.
	wantRedirect(t, b.get(q(known)), wgClients("DEFAULT", "wireguard.already_registered"))
	wantBody(t, b.get(wgClients("DEFAULT", "wireguard.already_registered")), e.tr("wireguard.already_registered"))
	// Not on the server, of a Hub that does not exist, not a key.
	for name, k := range map[string]string{"absent": gone, "orphan": wgKeyOf('D')} {
		if r := b.get(q(k)); r.Code != 404 {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	for name, path := range map[string]string{"invalid": q("xyz"), "no key": wgRegisterURL, "two keys": q(key) + "&key=" + url.QueryEscape(known)} {
		if r := b.get(path); r.Code != 400 {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	// A registry that cannot be used: no form.
	breakWgReg(t, e)
	r := b.get(q(key))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("wireguard.registry_broken"))
	wantNoSoftEtherWrites(t, e)
}

// wgRegForm is the Register form of key, for 192.168.30.77 and no name, with
// the fields kv changed.
func wgRegForm(b *browser, key string, kv ...string) url.Values {
	v := url.Values{"csrf": {b.sessionCSRF()}, "key": {key}, "address": {"192.168.30.77"}, "name": {""}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

func TestWireGuardRegisterSave(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT")
	wgImportReady(t, e, nil)
	inPool, outPool := wgKeyOf('A'), wgKeyOf('B')
	seedWgkAt(t, e, inPool, "DEFAULT", "alice")
	seedWgkAt(t, e, outPool, "default", "bob") // the server spells the Hub as it was sent
	seeds := e.fake.MethodCount("AddWgk")
	// Outside the pool (a device configured before), the name as typed.
	wantRedirect(t, b.post(wgRegisterURL, wgRegForm(b, outPool, "address", " 192.168.30.77 ", "name", "  telefono Mario ")), wgClients("DEFAULT", "wireguard.address_registered"))
	// Inside the pool.
	wantRedirect(t, b.post(wgRegisterURL, wgRegForm(b, inPool, "address", "192.168.30.205")), wgClients("DEFAULT", "wireguard.address_registered"))
	st := readWgReg(t, e)
	if c := st.Clients[outPool]; c.Hub != "DEFAULT" || c.Name != "telefono Mario" || c.Address != addr("192.168.30.77") {
		t.Errorf("out of the pool: %+v", c)
	}
	if c := st.Clients[inPool]; c.Hub != "DEFAULT" || c.Name != "" || c.Address != addr("192.168.30.205") {
		t.Errorf("in the pool: %+v", c)
	}
	if st.Endpoint != "vpn.example.org:51820" {
		t.Errorf("the rest of the registry changed: %+v", st)
	}
	if n := e.fake.MethodCount("AddWgk"); n != seeds {
		t.Errorf("AddWgk called %d times more", n-seeds)
	}
	wantNoSoftEtherWrites(t, e)
	if !auditLine(e, `"action":"wireguard_address_registered"`, `"hub":"DEFAULT"`, `"result":"ok"`) {
		t.Errorf("audit: %s", e.audit.String())
	}
	for _, line := range strings.Split(e.audit.String(), "\n") {
		if strings.Contains(line, "wireguard_address_registered") {
			for _, bad := range []string{`"method"`, "192.168.30", "telefono", outPool, inPool} {
				if strings.Contains(line, bad) {
					t.Errorf("audit line has %q: %s", bad, line)
				}
			}
		}
	}
	// A key with an entry is not registered again.
	wantRedirect(t, b.post(wgRegisterURL, wgRegForm(b, inPool, "address", "192.168.30.99")), wgClients("DEFAULT", "wireguard.already_registered"))
	if c := readWgReg(t, e).Clients[inPool]; c.Address != addr("192.168.30.205") {
		t.Errorf("entry changed: %+v", c)
	}
}

func TestWireGuardRegisterErrors(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, func(st *wireguard.State) {
		st.Clients[wgKeyOf('C')] = wireguard.Client{Hub: "DEFAULT", Address: addr("192.168.30.50")}
		st.Clients[wgKeyOf('D')] = wireguard.Client{Hub: "HQ", Address: addr("192.168.30.60")}
	})
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	seeds := e.fake.MethodCount("AddWgk")
	before := readWgRegFile(t, e)
	for name, tc := range map[string]struct {
		kv    []string
		field string
		msg   string
	}{
		"outside the network":   {[]string{"address", "192.168.31.5"}, "address", "wireguard.reg_outside"},
		"the network address":   {[]string{"address", "192.168.30.0"}, "address", "wireguard.reg_outside"},
		"the broadcast address": {[]string{"address", "192.168.30.255"}, "address", "wireguard.reg_outside"},
		"the gateway":           {[]string{"address", "192.168.30.1"}, "address", "wireguard.reg_gateway"},
		"taken":                 {[]string{"address", "192.168.30.50"}, "address", "wireguard.reg_taken"},
		"not an address":        {[]string{"address", "abc"}, "address", "wireguard.reg_bad"},
		"empty":                 {[]string{"address", ""}, "address", "wireguard.reg_bad"},
		"with a mask":           {[]string{"address", "192.168.30.5/24"}, "address", "wireguard.reg_bad"},
		"IPv6":                  {[]string{"address", "fd00::5"}, "address", "wireguard.reg_bad"},
		"IPv4 in IPv6":          {[]string{"address", "::ffff:192.168.30.5"}, "address", "wireguard.reg_bad"},
		"0.0.0.0":               {[]string{"address", "0.0.0.0"}, "address", "wireguard.reg_bad"},
		"name too long":         {[]string{"name", strings.Repeat("n", 65)}, "name", "wireguard.name_bad"},
		"name control":          {[]string{"name", "a\x07b"}, "name", "wireguard.name_bad"},
		"name not UTF-8":        {[]string{"name", "a\xffb"}, "name", "wireguard.name_bad"},
	} {
		t.Run(name, func(t *testing.T) {
			r := b.post(wgRegisterURL, wgRegForm(b, key, tc.kv...))
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, tc.field, e.tr(tc.msg))
			if string(readWgRegFile(t, e)) != string(before) {
				t.Fatal("the registry changed")
			}
		})
	}
	// The address of another Hub's entry does not count, 64 multibyte
	// characters are a valid name.
	name := strings.Repeat("è", 64)
	wantRedirect(t, b.post(wgRegisterURL, wgRegForm(b, key, "address", "192.168.30.60", "name", name)), wgClients("DEFAULT", "wireguard.address_registered"))
	if c := readWgReg(t, e).Clients[key]; c.Name != name {
		t.Errorf("name %q", c.Name)
	}
	if n := e.fake.MethodCount("AddWgk"); n != seeds {
		t.Errorf("AddWgk called %d times more", n-seeds)
	}
	wantNoSoftEtherWrites(t, e)
}

// A form that shows the typed values again with the error.
func TestWireGuardRegisterErrorKeepsInput(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	r := b.post(wgRegisterURL, wgRegForm(b, key, "address", "192.168.31.5", "name", "telefono"))
	wantFieldError(t, r, "address", e.tr("wireguard.reg_outside"))
	if tag := inputByID(t, r.Body.String(), "address"); !strings.Contains(tag, `value="192.168.31.5"`) {
		t.Errorf("address: %s", tag)
	}
	if tag := inputByID(t, r.Body.String(), "name"); !strings.Contains(tag, `value="telefono"`) {
		t.Errorf("name: %s", tag)
	}
}

func TestWireGuardRegisterSaveRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	key, gone := wgKeyOf('A'), wgKeyOf('B')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	before := readWgRegFile(t, e)
	// The key left the server between the form and its save.
	if r := b.post(wgRegisterURL, wgRegForm(b, gone)); r.Code != 404 {
		t.Errorf("absent: %d", r.Code)
	}
	seedWgkAt(t, e, wgKeyOf('D'), "NOPE", "bob")
	if r := b.post(wgRegisterURL, wgRegForm(b, wgKeyOf('D'))); r.Code != 404 {
		t.Errorf("orphan: %d", r.Code)
	}
	if r := b.post(wgRegisterURL, wgRegForm(b, "xyz")); r.Code != 400 {
		t.Errorf("invalid: %d", r.Code)
	}
	base := wgRegForm(b, key)
	for name, f := range map[string]url.Values{
		"no address":    {"csrf": base["csrf"], "key": base["key"], "name": base["name"]},
		"no name":       {"csrf": base["csrf"], "key": base["key"], "address": base["address"]},
		"no key":        {"csrf": base["csrf"], "address": base["address"], "name": base["name"]},
		"two addresses": {"csrf": base["csrf"], "key": base["key"], "address": {"192.168.30.5", "192.168.30.6"}, "name": base["name"]},
		"two names":     {"csrf": base["csrf"], "key": base["key"], "address": base["address"], "name": {"a", "b"}},
		"two keys":      {"csrf": base["csrf"], "key": {key, key}, "address": base["address"], "name": base["name"]},
	} {
		if r := b.post(wgRegisterURL, f); r.Code != 400 {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	if string(readWgRegFile(t, e)) != string(before) {
		t.Fatal("the registry changed")
	}
	// A registry that cannot be used is never rewritten.
	breakWgReg(t, e)
	broken := readWgRegFile(t, e)
	r := b.post(wgRegisterURL, wgRegForm(b, key))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("wireguard.registry_broken"))
	if string(readWgRegFile(t, e)) != string(broken) {
		t.Fatal("the broken registry was rewritten")
	}
	if !auditLine(e, `"action":"wireguard_address_registered"`, `"result":"error"`) {
		t.Errorf("audit: %s", e.audit.String())
	}
}

func TestWireGuardRegisterNotSaved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes in a read-only directory")
	}
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	if err := os.Chmod(e.cfg.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(e.cfg.StateDir, 0o700) })
	r := b.post(wgRegisterURL, wgRegForm(b, key))
	if r.Code != 500 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	// Item 5 of the final review: nothing was sent to SoftEther.
	wantBody(t, r, e.tr("wireguard.registry_write_failed"))
	if !auditLine(e, `"action":"wireguard_address_registered"`, `"result":"error"`) {
		t.Errorf("audit: %s", e.audit.String())
	}
}

// The key of the form is read as the server holds it: a Hub with no network
// has no address that is "inside the network".
func TestWireGuardRegisterHubWithoutNetwork(t *testing.T) {
	e, b := listenerBrowser(t)
	wgImportReady(t, e, nil)
	e.fake.SetHubDefaults("DEFAULT", 0, 0)
	key := wgKeyOf('A')
	seedWgkAt(t, e, key, "DEFAULT", "alice")
	r := b.post(wgRegisterURL, wgRegForm(b, key))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "address", e.tr("wireguard.reg_outside"))
}
