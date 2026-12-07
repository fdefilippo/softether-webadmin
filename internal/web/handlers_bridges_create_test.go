// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// bridgePost sends the creation form: by default a physical bridge from DEFAULT
// to eth0, changed by kv (name, value pairs).
func bridgePost(b *browser, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	form := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"DEFAULT"}, "type": {"physical"}, "device": {"eth0"}}
	for i := 0; i < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	return b.post("/bridges/new", form)
}

// fastBridgeWait shortens the wait for a new bridge to start, for the tests
// that create one that never starts.
func fastBridgeWait(t *testing.T, wait, poll time.Duration) {
	t.Helper()
	w, p := bridgeStartWait, bridgeStartPoll
	bridgeStartWait, bridgeStartPoll = wait, poll
	t.Cleanup(func() { bridgeStartWait, bridgeStartPoll = w, p })
}

// sentBridge is the last AddLocalBridge request.
func sentBridge(t *testing.T, e *env) rpcapi.LocalBridge {
	t.Helper()
	var p rpcapi.LocalBridge
	if err := json.Unmarshal(e.fake.LastParams("AddLocalBridge"), &p); err != nil {
		t.Fatalf("no AddLocalBridge request: %v", err)
	}
	return p
}

// selectOf is the <select> named name, or "".
func selectOf(body, name string) string {
	return regexp.MustCompile(`(?s)<select [^>]*name="` + name + `".*?</select>`).FindString(body)
}

func noBridgeAdded(t *testing.T, e *env) {
	t.Helper()
	if n := e.fake.MethodCount("AddLocalBridge"); n != 0 {
		t.Errorf("AddLocalBridge called %d times", n)
	}
}

func TestBridgesNewForm(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedLab(t, e)
			r := b.get("/bridges/new")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			if strings.Contains(body, "!bridges.") {
				t.Error("a catalog key is missing")
			}
			if !strings.Contains(body, `<form method="post" action="/bridges/new">`) || !strings.Contains(body, `name="csrf" value="`+b.sessionCSRF()+`"`) {
				t.Errorf("no creation form\n%s", body)
			}
			hubs := selectOf(body, "hub")
			if !strings.Contains(hubs, `<option value="DEFAULT" selected>DEFAULT</option>`) || !strings.Contains(hubs, `<option value="LAB">LAB</option>`) {
				t.Errorf("hub menu: %s", hubs)
			}
			devs := selectOf(body, "device")
			other := `<option value="">` + e.trLang(lang, "bridges.other_device") + `</option>`
			if !strings.Contains(devs, `<option value="eth0" selected>eth0</option>`) || !strings.Contains(devs, `<option value="eth1">eth1</option>`) ||
				!strings.HasSuffix(strings.TrimSuffix(devs, "</select>"), other) {
				t.Errorf("adapter menu: %s", devs)
			}
			// The free field is always there, and says when it counts.
			wantBody(t, r, `name="device_other"`, e.trLang(lang, "bridges.new_device_other_hint"),
				`name="type" value="physical"`, `name="type" value="tap"`, `name="tap_name"`,
				e.trLang(lang, "bridges.note_physical"))
			if strings.Contains(body, e.trLang(lang, "bridges.note_vm")) || strings.Contains(body, e.trLang(lang, "bridges.no_adapters")) {
				t.Error("the VM note or the no-adapter note on a server that needs neither")
			}
			if strings.Contains(body, `name="confirm"`) {
				t.Error("a confirmation on a fresh form")
			}
		})
	}
	t.Run("no TAP, in a VM", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetCaps("b_tap_supported", 0)
		e.fake.SetCaps("b_is_in_vm", 1)
		r := b.get("/bridges/new")
		body := r.Body.String()
		if strings.Contains(body, `value="tap"`) || strings.Contains(body, `name="tap_name"`) {
			t.Errorf("a TAP choice on a server without TAP\n%s", body)
		}
		wantBody(t, r, e.tr("bridges.note_vm"), `name="type" value="physical"`)
	})
	t.Run("no adapters", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetEthernet()
		r := b.get("/bridges/new")
		devs := selectOf(r.Body.String(), "device")
		if n := strings.Count(devs, "<option"); n != 1 || !strings.Contains(devs, `<option value="" selected>`+e.tr("bridges.other_device")+`</option>`) {
			t.Errorf("adapter menu: %s", devs)
		}
		wantBody(t, r, e.tr("bridges.no_adapters"))
	})
	t.Run("no Hub", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs()
		wantRedirect(t, b.get("/bridges/new"), "/bridges")
		wantRedirect(t, bridgePost(b), "/bridges")
		noBridgeAdded(t, e)
	})
	t.Run("read fails", func(t *testing.T) {
		e, b := listenerBrowser(t)
		for _, m := range []string{"EnumEthernet", "GetCaps"} {
			e.fake.RefuseOnce(m, 52)
			r := b.get("/bridges/new")
			if r.Code != http.StatusBadGateway || strings.Contains(r.Body.String(), `action="/bridges/new"`) {
				t.Errorf("a failed %s: %d\n%s", m, r.Code, r.Body.String())
			}
		}
	})
}

func TestBridgesCreatePhysical(t *testing.T) {
	e, b := listenerBrowser(t)
	wantRedirect(t, bridgePost(b), "/bridges?notice=bridges.created")
	p := sentBridge(t, e)
	if p.DeviceName != "eth0" || p.HubNameLB != "DEFAULT" || p.TapMode {
		t.Errorf("sent %+v", p)
	}
	if got := e.fake.Bridges(); len(got) != 1 || got[0] != (rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"}) {
		t.Errorf("bridges %+v", got)
	}
	wantAudit(t, e, `"action":"bridge_created"`, `"hub":"DEFAULT"`, `"object":"eth0"`, `"detail":"physical"`, `"method":"AddLocalBridge"`, `"result":"ok"`)
	// An adapter chosen from the menu, the free field empty.
	e2, b2 := listenerBrowser(t)
	wantRedirect(t, bridgePost(b2, "device", "eth1"), "/bridges?notice=bridges.created")
	if p := sentBridge(t, e2); p.DeviceName != "eth1" {
		t.Errorf("sent %+v", p)
	}
}

// A field that is filled and does not count is an error, never silently
// ignored: the bridge would be made on another adapter than the one typed
// (spec 5.3, final review I-1).
func TestBridgesCreateIgnoredField(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			for _, c := range []struct {
				name  string
				kv    []string
				field string
				key   string
				shown string
			}{
				{"adapter typed with another chosen", []string{"device", "eth0", "device_other", "dummyhi"}, "device_other", "bridges.other_ignored", "dummyhi"},
				{"TAP name typed for a physical bridge", []string{"tap_name", "lab"}, "tap_name", "bridges.tap_ignored", "lab"},
				{"TAP name typed with the other adapter chosen", []string{"device", "", "device_other", "dummyhi", "tap_name", "lab"}, "tap_name", "bridges.tap_ignored", "lab"},
			} {
				r := bridgePost(b, c.kv...)
				if r.Code != http.StatusBadRequest {
					t.Errorf("%s: %d\n%s", c.name, r.Code, r.Body.String())
					continue
				}
				wantFieldError(t, r, c.field, e.trLang(lang, c.key))
				if !strings.Contains(r.Body.String(), `value="`+c.shown+`"`) {
					t.Errorf("%s: the typed name is not shown again", c.name)
				}
			}
			noBridgeAdded(t, e)
		})
	}
	// Texts of the two errors differ, and both are in both catalogs.
	e, _ := listenerBrowser(t)
	for _, lang := range []string{"en", "it"} {
		if e.trLang(lang, "bridges.other_ignored") == e.trLang(lang, "bridges.tap_ignored") {
			t.Errorf("%s: the same text for both", lang)
		}
	}
	// What does not count for a TAP is not an error: it makes a new interface.
	e2, b2 := listenerBrowser(t)
	wantRedirect(t, bridgePost(b2, "type", "tap", "device", "eth0", "device_other", "zzz", "tap_name", "lab"), "/bridges?notice=bridges.created")
	if p := sentBridge(t, e2); p.DeviceName != "lab" || !p.TapMode {
		t.Errorf("sent %+v", p)
	}
}

// An adapter of the menu that the server no longer lists, with the free field
// filled too: the typed name is what the form shows again, with its error, not
// the adapter that is moved there when nothing else is wrong.
func TestBridgesCreateUnlistedWithOther(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			r := bridgePost(b, "device", "eth9", "device_other", "dummyhi")
			if r.Code != http.StatusBadRequest {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, "device_other", e.trLang(lang, "bridges.other_ignored"))
			body := r.Body.String()
			if !regexp.MustCompile(`name="device_other" value="dummyhi"`).MatchString(body) {
				t.Errorf("the typed name is not shown again\n%s", body)
			}
			if strings.Contains(body, `value="eth9"`) {
				t.Errorf("the adapter of the menu overwrote the typed name\n%s", body)
			}
			noBridgeAdded(t, e)
		})
	}
}

// A TAP name sent for a physical bridge to a server without TAP: the form has
// no TAP field, so the error is shown on its own.
func TestBridgesCreateTapNameWithoutTap(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.SetCaps("b_tap_supported", 0)
			r := bridgePost(b, "tap_name", "x")
			if r.Code != http.StatusBadRequest {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.trLang(lang, "bridges.tap_ignored"), `role="alert"`)
			if strings.Contains(r.Body.String(), `name="tap_name"`) {
				t.Error("a TAP field on a server without TAP")
			}
			noBridgeAdded(t, e)
		})
	}
}

// M-1: the Hub of a creation is checked before it becomes the key of a lock.
func TestBridgesCreateHubNameChecked(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, hub := range []string{"", "bad/hub", strings.Repeat("h", 300), " lead"} {
		r := bridgePost(b, "hub", hub)
		if r.Code != http.StatusBadRequest {
			t.Errorf("hub %.20q: %d", hub, r.Code)
			continue
		}
		wantFieldError(t, r, "hub", e.tr("bridges.hub_unknown"))
	}
	noBridgeAdded(t, e)
	for k := range e.srv.objects.locks {
		if strings.HasPrefix(k, "hub:") {
			t.Errorf("a lock for the rejected Hub: %q", k)
		}
	}
}

func TestBridgesCreateTap(t *testing.T) {
	e, b := listenerBrowser(t)
	wantRedirect(t, bridgePost(b, "type", "tap", "device", "", "tap_name", "lab"), "/bridges?notice=bridges.created")
	p := sentBridge(t, e)
	if p.DeviceName != "lab" || p.HubNameLB != "DEFAULT" || !p.TapMode {
		t.Errorf("sent %+v", p)
	}
	wantAudit(t, e, `"action":"bridge_created"`, `"object":"lab"`, `"detail":"tap"`)
	// A TAP form ignores the adapter fields.
	e2, b2 := listenerBrowser(t)
	wantRedirect(t, bridgePost(b2, "type", "tap", "device", "eth0", "device_other", "a/b", "tap_name", "lab2"), "/bridges?notice=bridges.created")
	if p := sentBridge(t, e2); p.DeviceName != "lab2" || !p.TapMode {
		t.Errorf("sent %+v", p)
	}
}

func TestBridgesCreateHubCase(t *testing.T) {
	e, b := listenerBrowser(t)
	wantRedirect(t, bridgePost(b, "hub", "default"), "/bridges?notice=bridges.created")
	if p := sentBridge(t, e); p.HubNameLB != "DEFAULT" {
		t.Errorf("sent the Hub as %q", p.HubNameLB)
	}
	wantAudit(t, e, `"hub":"DEFAULT"`)
}

func TestBridgesCreateBadRequest(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, kv := range [][]string{
		{"type", "bogus"},
		{"type", ""},
		{"confirm", "no"},
	} {
		if r := bridgePost(b, kv...); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", kv, r.Code)
		}
	}
	form := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"DEFAULT", "LAB"}, "type": {"physical"}, "device": {"eth0"}}
	if r := b.post("/bridges/new", form); r.Code != http.StatusBadRequest {
		t.Errorf("a repeated field: %d", r.Code)
	}
	// TAP on a server that has none.
	e.fake.SetCaps("b_tap_supported", 0)
	if r := bridgePost(b, "type", "tap", "tap_name", "lab"); r.Code != http.StatusBadRequest {
		t.Errorf("TAP without TAP support: %d", r.Code)
	}
	// An invalid TAP name on such a server: not a form whose TAP field, and its
	// error, are hidden.
	if r := bridgePost(b, "type", "tap", "tap_name", "a b"); r.Code != http.StatusBadRequest || strings.Contains(r.Body.String(), `action="/bridges/new"`) {
		t.Errorf("invalid TAP without TAP support: %d\n%s", r.Code, r.Body.String())
	}
	noBridgeAdded(t, e)
}

func TestBridgesCreateInvalid(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, c := range []struct {
		kv    []string
		field string
		key   string
	}{
		{[]string{"type", "tap", "tap_name", "abcdefghijkl"}, "tap_name", "bridges.tap_invalid"},
		{[]string{"type", "tap", "tap_name", "a b"}, "tap_name", "bridges.tap_invalid"},
		{[]string{"type", "tap", "tap_name", ""}, "tap_name", "bridges.tap_invalid"},
		{[]string{"device", "", "device_other", "a/b"}, "device_other", "bridges.device_invalid"},
		{[]string{"device", "", "device_other", "abcdefghijklmnop"}, "device_other", "bridges.device_invalid"},
		{[]string{"device", "", "device_other", ""}, "device_other", "bridges.device_invalid"},
		// A menu value the server does not list counts as written by hand.
		{[]string{"device", "a:b"}, "device_other", "bridges.device_invalid"},
	} {
		r := bridgePost(b, c.kv...)
		if r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", c.kv, r.Code)
			continue
		}
		wantFieldError(t, r, c.field, e.tr(c.key))
		// The fields are shown again.
		if v := c.kv[len(c.kv)-1]; v != "" && !strings.Contains(r.Body.String(), `value="`+v+`"`) {
			t.Errorf("%v: the value is not shown again\n%s", c.kv, r.Body.String())
		}
	}
	noBridgeAdded(t, e)
}

func TestBridgesCreateExists(t *testing.T) {
	for _, c := range []struct {
		name     string
		existing rpctest.FakeBridge
		kv       []string
		field    string
	}{
		{"physical", rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"}, nil, "device"},
		{"other spelling", rpctest.FakeBridge{Hub: "default", Device: "ETH0"}, nil, "device"},
		{"posted otherwise", rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"}, []string{"hub", "default", "device", "", "device_other", "ETH0"}, "device_other"},
		{"as a TAP", rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0", Tap: true}, nil, "device"},
		{"TAP over a physical one", rpctest.FakeBridge{Hub: "DEFAULT", Device: "lab"}, []string{"type", "tap", "tap_name", "LAB"}, "tap_name"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.fake.AddBridgeRaw(c.existing)
			r := bridgePost(b, c.kv...)
			if r.Code != http.StatusConflict {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, c.field, e.tr("bridges.exists"))
			noBridgeAdded(t, e)
		})
	}
}

// Review Focus 3: a TAP name that differs only in case from the TAP of
// another Hub gives the same interface.
func TestBridgesCreateTapTaken(t *testing.T) {
	for _, c := range []struct{ existing, posted string }{{"LAB", "lab"}, {"abcdefghijkX", "abcdefghijk"}} {
		e, b := listenerBrowser(t)
		seedLab(t, e)
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: c.existing, Tap: true})
		r := bridgePost(b, "type", "tap", "tap_name", c.posted)
		if r.Code != http.StatusConflict {
			t.Fatalf("%s: %d\n%s", c.posted, r.Code, r.Body.String())
		}
		wantFieldError(t, r, "tap_name", e.tr("bridges.tap_taken"))
		noBridgeAdded(t, e)
	}
	// A physical adapter of the same name on another Hub is no TAP.
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "lab"})
	wantRedirect(t, bridgePost(b, "type", "tap", "tap_name", "lab"), "/bridges?notice=bridges.created")
}

// Review Focus 4: the Hub of the form is gone when the form is sent.
func TestBridgesCreateHubGone(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	if !strings.Contains(selectOf(b.get("/bridges/new").Body.String(), "hub"), `value="LAB"`) {
		t.Fatal("LAB is not offered")
	}
	if _, err := e.srv.d.API.DeleteHub(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.DeleteHub{HubName: "LAB"}); err != nil {
		t.Fatal(err)
	}
	r := bridgePost(b, "hub", "LAB")
	if r.Code != http.StatusConflict {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantFieldError(t, r, "hub", e.tr("bridges.hub_unknown"))
	noBridgeAdded(t, e)
}

// Review Focus 2: an adapter the server does not list when the form is sent,
// chosen from the menu or written by hand, asks for a confirmation.
func TestBridgesCreateUnlisted(t *testing.T) {
	for _, kv := range [][]string{{"device", "eth9"}, {"device", "", "device_other", "dummyhi"}} {
		e, b := listenerBrowser(t)
		fastBridgeWait(t, 20*time.Millisecond, 5*time.Millisecond)
		dev := kv[len(kv)-1]
		r := bridgePost(b, kv...)
		if r.Code != 200 {
			t.Fatalf("%v: %d\n%s", kv, r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("bridges.warn_unlisted", isolate(dev)), e.tr("bridges.create_anyway"), `name="confirm" value="yes"`, `name="confirm_device" value="`+dev+`"`)
		if strings.Contains(body, e.tr("bridges.warn_vpn", isolate(dev))) {
			t.Error("a VPN warning for an ordinary name")
		}
		noBridgeAdded(t, e)
		// Shown again as written by hand: "Create anyway" sends that adapter, not the
		// first of the menu.
		if devs := selectOf(body, "device"); !strings.Contains(devs, `<option value="" selected>`) {
			t.Errorf("%v: the other entry is not chosen: %s", kv, devs)
		}
		if !regexp.MustCompile(`name="device_other" value="` + dev + `"`).MatchString(body) {
			t.Errorf("%v: the adapter is not in the free field\n%s", kv, body)
		}
		wantRedirect(t, bridgePost(b, "device", "", "device_other", dev, "confirm", "yes", "confirm_device", dev), "/bridges?notice=bridges.created")
		if p := sentBridge(t, e); p.DeviceName != dev || p.TapMode {
			t.Errorf("sent %+v", p)
		}
		wantRedirect(t, func() *httptest.ResponseRecorder {
			// The same with the menu value, as the browser sends it.
			e.fake.SetHubs("DEFAULT", "B")
			return bridgePost(b, append(kv, "hub", "B", "confirm", "yes", "confirm_device", dev)...)
		}(), "/bridges?notice=bridges.created")
	}
	t.Run("both warnings", func(t *testing.T) {
		e, b := listenerBrowser(t)
		r := bridgePost(b, "device", "", "device_other", "mytap0")
		if r.Code != 200 {
			t.Fatalf("%d", r.Code)
		}
		wantBody(t, r, e.tr("bridges.warn_unlisted", isolate("mytap0")), e.tr("bridges.warn_vpn", isolate("mytap0")), `name="confirm" value="yes"`, `name="confirm_device" value="mytap0"`)
		noBridgeAdded(t, e)
	})
	// "Create anyway" is bound to the name that was warned about.
	t.Run("confirmation bound to the name", func(t *testing.T) {
		e, b := listenerBrowser(t)
		fastBridgeWait(t, 20*time.Millisecond, 5*time.Millisecond)
		for _, kv := range [][]string{
			{"device", "", "device_other", "dummyhi", "confirm", "yes"},                              // no echo
			{"device", "", "device_other", "dummyhi", "confirm", "yes", "confirm_device", "dummyho"}, // another name
			{"device", "", "device_other", "dummyhi", "confirm", "yes", "confirm_device", "DUMMYHI"}, // not the same
			{"device", "", "device_other", "dummyhi", "confirm", "yes", "confirm_device", ""},
		} {
			r := bridgePost(b, kv...)
			if r.Code != 200 {
				t.Fatalf("%v: %d\n%s", kv, r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("bridges.warn_unlisted", isolate("dummyhi")), `name="confirm_device" value="dummyhi"`)
			noBridgeAdded(t, e)
		}
		// A repeated echo is a bad request.
		form := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"DEFAULT"}, "type": {"physical"}, "device": {""}, "device_other": {"dummyhi"}, "confirm": {"yes"}, "confirm_device": {"dummyhi", "dummyhi"}}
		if r := b.post("/bridges/new", form); r.Code != http.StatusBadRequest {
			t.Errorf("a repeated confirm_device: %d", r.Code)
		}
		noBridgeAdded(t, e)
		// The name warned about goes through; without warnings the echo is not needed.
		wantRedirect(t, bridgePost(b, "device", "", "device_other", "dummyhi", "confirm", "yes", "confirm_device", "dummyhi"), "/bridges?notice=bridges.created")
		wantRedirect(t, bridgePost(b, "device", "eth1", "confirm", "yes"), "/bridges?notice=bridges.created")
	})
	t.Run("listed VPN adapter", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetEthernet("eth0", "tun0")
		r := bridgePost(b, "device", "tun0")
		wantBody(t, r, e.tr("bridges.warn_vpn", isolate("tun0")))
		if strings.Contains(r.Body.String(), e.tr("bridges.warn_unlisted", isolate("tun0"))) {
			t.Error("a listed adapter is reported as unlisted")
		}
		if devs := selectOf(r.Body.String(), "device"); !strings.Contains(devs, `<option value="tun0" selected>`) {
			t.Errorf("the adapter is not chosen: %s", devs)
		}
		noBridgeAdded(t, e)
	})
}

// Review Focus 5: a server that cannot use Local Bridges is never asked to
// create one.
func TestBridgesCreateUnsupported(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetBridgeSupported(false)
	r := bridgePost(b)
	wantBody(t, r, e.tr("bridges.unsupported"))
	if strings.Contains(r.Body.String(), `action="/bridges/new"`) {
		t.Error("a form on a server without Local Bridge")
	}
	noBridgeAdded(t, e)
	// Invalid fields on such a server: the notice, not the form.
	r = bridgePost(b, "device", "", "device_other", "a/b")
	wantBody(t, r, e.tr("bridges.unsupported"))
	noBridgeAdded(t, e)
	// 84 to the write itself.
	e2, b2 := listenerBrowser(t)
	e2.fake.RefuseOnce("AddLocalBridge", errBridgeUnsupported)
	r = bridgePost(b2)
	wantBody(t, r, e2.tr("bridges.unsupported"))
	if strings.Contains(r.Body.String(), `action="/bridges/new"`) {
		t.Error("a form after a refusal with 84")
	}
	if e2.fake.MethodCount("AddLocalBridge") != 1 {
		t.Error("AddLocalBridge repeated")
	}
	wantAudit(t, e2, `"action":"bridge_created"`, `"result":"refused"`)
}

func TestBridgesCreateRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("AddLocalBridge", 52)
	r := bridgePost(b)
	if r.Code != http.StatusBadGateway {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, softetherErrorText("en", 52))
	if e.fake.MethodCount("AddLocalBridge") != 1 {
		t.Error("AddLocalBridge repeated")
	}
}

func TestBridgesCreateWaitsActive(t *testing.T) {
	e, b := listenerBrowser(t)
	fastBridgeWait(t, 2*time.Second, 5*time.Millisecond)
	e.fake.SetBridgeStartDelay(2)
	before := e.fake.MethodCount("EnumLocalBridge")
	wantRedirect(t, bridgePost(b), "/bridges?notice=bridges.created")
	// One read for the checks, then until the bridge is active (the third).
	if n := e.fake.MethodCount("EnumLocalBridge") - before; n != 4 {
		t.Errorf("%d EnumLocalBridge, want 1 + 3", n)
	}
	// A bridge that does not start in time: the redirect all the same.
	e, b = listenerBrowser(t)
	fastBridgeWait(t, 40*time.Millisecond, 5*time.Millisecond)
	e.fake.SetBridgeStartDelay(1000)
	start := time.Now()
	wantRedirect(t, bridgePost(b), "/bridges?notice=bridges.created")
	if d := time.Since(start); d < 40*time.Millisecond || d > 2*time.Second {
		t.Errorf("waited %v", d)
	}
	if n := e.fake.MethodCount("EnumLocalBridge"); n < 3 {
		t.Errorf("%d EnumLocalBridge", n)
	}
	// A bridge on an offline Hub cannot start: no wait.
	e, b = listenerBrowser(t)
	fastBridgeWait(t, 2*time.Second, 5*time.Millisecond)
	seedLab(t, e)
	before = e.fake.MethodCount("EnumLocalBridge")
	wantRedirect(t, bridgePost(b, "hub", "LAB"), "/bridges?notice=bridges.created")
	if n := e.fake.MethodCount("EnumLocalBridge") - before; n != 2 {
		t.Errorf("%d EnumLocalBridge for an offline Hub, want 1 + 1", n)
	}
}

func TestBridgesCreateUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("AddLocalBridge")
		r := bridgePost(b)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("bridges.current_exists", isolate("DEFAULT"), isolate("eth0")))
		if e.fake.MethodCount("AddLocalBridge") != 1 || len(e.fake.Bridges()) != 1 {
			t.Error("retried, or not there")
		}
		wantAudit(t, e, `"action":"bridge_created"`, `"result":"uncertain"`)
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropBefore("AddLocalBridge")
		r := bridgePost(b, "type", "tap", "tap_name", "lab")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("bridges.current_absent", isolate("DEFAULT"), isolate("lab")))
		if e.fake.MethodCount("AddLocalBridge") != 1 || len(e.fake.Bridges()) != 0 {
			t.Error("retried, or created")
		}
	})
}

func TestBridgesCreateReadFails(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, m := range []string{"EnumEthernet", "EnumLocalBridge", "EnumHub", "GetCaps"} {
		e.fake.RefuseOnce(m, 52)
		if r := bridgePost(b); r.Code != http.StatusBadGateway {
			t.Errorf("a failed %s: %d\n%s", m, r.Code, r.Body.String())
		}
	}
	noBridgeAdded(t, e)
}

func TestHubLock(t *testing.T) {
	if hubLock("Default") != "hub:default" || bridgesLock != "bridges" {
		t.Error(hubLock("Default"), bridgesLock)
	}
}
