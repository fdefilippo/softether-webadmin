// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
)

// l3If is an interface of a fake switch, with a /24 mask.
func l3If(hub, ip string) rpctest.FakeL3If {
	return rpctest.FakeL3If{Hub: hub, IP: ip, Mask: "255.255.255.0"}
}

// seedHubL3 registers the switches the tests of the deletion of DEFAULT use:
// core, started, on DEFAULT and B; solo, started, with its only interface on
// DEFAULT registered as "default" (Review Focus 2 and 5); fermo, stopped, on
// DEFAULT; bonly, started, on B only.
func seedHubL3(e *env) {
	e.fake.SetHubs("DEFAULT", "B")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.1.0.1"), l3If("B", "10.2.0.1")}})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "solo", Active: true, Ifs: []rpctest.FakeL3If{l3If("default", "10.3.0.1")}})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "fermo", Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.4.0.1"), l3If("B", "10.5.0.1")}})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "bonly", Active: true, Ifs: []rpctest.FakeL3If{l3If("B", "10.6.0.1")}})
}

// noMissingHubsKey fails when the page shows a catalog key that is missing.
func noMissingHubsKey(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	if strings.Contains(r.Body.String(), "!hubs.") {
		t.Errorf("a catalog key is missing\n%s", r.Body.String())
	}
}

func TestHubDeleteConfirmL3(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedHubL3(e)
			r := b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT"))
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			ifs := isolate("core") + ": 10.1.0.1/24, " + isolate("fermo") + ": 10.4.0.1/24, " + isolate("solo") + ": 10.3.0.1/24"
			want := e.trLang(lang, "hubs.orphans_l3", 3, ifs) + " " + e.trLang(lang, "hubs.orphans_l3_restart", isolate("core")) + " " + e.trLang(lang, "hubs.orphans_l3_stays", isolate("solo"))
			wantBody(t, r, want, `href="/l3switches"`, e.trLang(lang, "hubs.open_l3"))
			noMissingHubsKey(t, r)
			if strings.Contains(r.Body.String(), "bonly") || strings.Contains(r.Body.String(), "10.2.0.1") {
				t.Error("an interface on another Hub is listed")
			}
			// One note for the switches, next to the IPsec one of DEFAULT.
			if n := strings.Count(confirmList(r.Body.String()), `href="/l3switches"`); n != 1 {
				t.Errorf("%d switch notes, want 1\n%s", n, r.Body.String())
			}
			if n := e.fake.MethodCount("DeleteHub") + e.fake.MethodCount("StopL3Switch") + e.fake.MethodCount("DelL3If"); n != 0 {
				t.Fatalf("%d writes without confirmation", n)
			}
		})
	}
	// A stopped switch only: listed, neither restarted nor left stopped.
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "fermo", Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.4.0.1")}})
	r := b.post("/hubs/delete", hubForm(b, "hub", "default"))
	wantBody(t, r, e.tr("hubs.orphans_l3", 1, isolate("fermo")+": 10.4.0.1/24"))
	for _, key := range []string{"hubs.orphans_l3_restart", "hubs.orphans_l3_stays"} {
		if lead, _, _ := strings.Cut(e.tr(key, "X"), ":"); strings.Contains(r.Body.String(), lead) {
			t.Errorf("unexpected %s\n%s", key, r.Body.String())
		}
	}
	// A Hub without interfaces has no such note.
	seedLab(t, e)
	if r := b.post("/hubs/delete", hubForm(b, "hub", "LAB")); strings.Contains(r.Body.String(), e.tr("hubs.open_l3")) {
		t.Error("an L3 note for a Hub without interfaces")
	}
	// Unreadable: the note says so, and the deletion can go ahead.
	for _, method := range []string{"EnumL3Switch", "EnumL3If"} {
		e.fake.RefuseOnce(method, 1)
		r := b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT"))
		wantBody(t, r, e.tr("hubs.refs_unknown"), `action="/hubs/delete"`)
		if strings.Contains(r.Body.String(), e.tr("hubs.open_l3")) {
			t.Errorf("%s: interfaces listed although unreadable", method)
		}
		wantAudit(t, e, `"method":"`+method+`"`)
	}
}

func TestHubDeleteRemovesL3(t *testing.T) {
	e, b := listenerBrowser(t)
	seedHubL3(e)
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT", "confirm", "yes")), "/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_stopped&l3n=1")
	// core: stopped, interface removed, started again.
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 1 || sw.Ifs[0].Hub != "B" {
		t.Errorf("core %+v", sw)
	}
	// solo: its only interface removed, left stopped (Review Focus 5).
	if sw := l3Switch(t, e, "solo"); sw.Active || len(sw.Ifs) != 0 {
		t.Errorf("solo %+v", sw)
	}
	// fermo: interface removed, not started.
	if sw := l3Switch(t, e, "fermo"); sw.Active || len(sw.Ifs) != 1 || sw.Ifs[0].Hub != "B" {
		t.Errorf("fermo %+v", sw)
	}
	// bonly: untouched.
	if sw := l3Switch(t, e, "bonly"); !sw.Active || len(sw.Ifs) != 1 {
		t.Errorf("bonly %+v", sw)
	}
	for m, want := range map[string]int{"StopL3Switch": 2, "DelL3If": 3, "StartL3Switch": 1} {
		if n := e.fake.MethodCount(m); n != want {
			t.Errorf("%s called %d times, want %d", m, n, want)
		}
	}
	wantAuditOrder(t, e, "hub_deleted", "l3_switch_stopped", "l3_interface_deleted", "l3_switch_started", "l3_interface_deleted", "l3_switch_stopped", "l3_interface_deleted")
	wantAudit(t, e, `"action":"l3_interface_deleted"`, `"object":"core"`, `"hub":"DEFAULT"`, `"address":"10.1.0.1/24"`, `"hub":"default"`, `"object":"solo"`, `"address":"10.3.0.1/24"`, `"method":"DelL3If"`)
	if n := strings.Count(e.audit.String(), `"detail":"restart"`); n != 3 {
		t.Errorf("%d restart details, want 3\n%s", n, e.audit.String())
	}
	// The interface goes as the server registered it.
	if in := lastL3If(t, e, "DelL3If"); in.Name != "solo" || in.HubName != "default" || in.IpAddress != "10.3.0.1" {
		t.Errorf("DelL3If %+v", in)
	}
	// The page shows both notices.
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		r := b.get("/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_stopped&l3n=1")
		wantBody(t, r, e.trLang(lang, "hubs.deleted"), e.trLang(lang, "hubs.deleted_l3_stopped", 1), `class="alert ok"`, `class="alert warn"`, `href="/l3switches"`, e.trLang(lang, "hubs.open_l3"))
		noMissingHubsKey(t, r)
	}
	// Clean when no switch is left stopped: the plain notice.
	e, b = listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "B")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.1.0.1"), l3If("B", "10.2.0.1")}})
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT", "confirm", "yes")), "/hubs?notice=hubs.deleted")
}

func TestHubDeleteL3Left(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "B")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.1.0.1"), l3If("B", "10.2.0.1")}})
	e.fake.RefuseOnce("DelL3If", 96)
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT", "confirm", "yes")), "/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_left&l3n=1")
	// Started again all the same, nothing repeated.
	if n := e.fake.MethodCount("StartL3Switch"); n != 1 {
		t.Errorf("StartL3Switch called %d times", n)
	}
	if n := e.fake.MethodCount("DelL3If"); n != 1 {
		t.Errorf("DelL3If called %d times", n)
	}
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 2 {
		t.Errorf("core %+v", sw)
	}
	wantAudit(t, e, `"action":"l3_interface_deleted"`, `"result":"refused"`, `"action":"l3_switch_started"`)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		r := b.get("/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_left&l3n=1")
		wantBody(t, r, e.trLang(lang, "hubs.deleted_l3_left", 1), `class="alert warn"`, `href="/l3switches"`)
		noMissingHubsKey(t, r)
	}
	// The number is a number; the key is one of the set.
	for _, q := range []string{"l3=hubs.deleted_l3_left", "l3=hubs.deleted_l3_left&l3n=0", "l3=hubs.deleted_l3_left&l3n=x", "l3=hubs.deleted_l3_stopped&l3n=99999999999", "l3=hubs.deleted&l3n=1", "l3=<b>&l3n=1"} {
		if r := b.get("/hubs?" + q); strings.Contains(r.Body.String(), `class="alert`) {
			t.Errorf("%s: a notice", q)
		}
	}
}

// Interfaces left and a switch left stopped: both notices (fix round 1, I-1).
func TestHubDeleteL3LeftAndStopped(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "B")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "aaa", Active: true, Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.1.0.1"), l3If("B", "10.2.0.1")}})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "solo", Active: true, Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.3.0.1")}})
	e.fake.RefuseOnce("DelL3If", 96) // the first switch reached: aaa
	loc := "/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_left&l3n=1&l3s=hubs.deleted_l3_stopped&l3sn=1"
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT", "confirm", "yes")), loc)
	if sw := l3Switch(t, e, "aaa"); !sw.Active || len(sw.Ifs) != 2 {
		t.Errorf("aaa %+v", sw)
	}
	if sw := l3Switch(t, e, "solo"); sw.Active || len(sw.Ifs) != 0 {
		t.Errorf("solo %+v", sw)
	}
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		r := b.get(loc)
		wantBody(t, r, e.trLang(lang, "hubs.deleted"), e.trLang(lang, "hubs.deleted_l3_left", 1), e.trLang(lang, "hubs.deleted_l3_stopped", 1))
		noMissingHubsKey(t, r)
		if n := strings.Count(r.Body.String(), `class="alert warn"`); n != 2 {
			t.Errorf("%d warnings, want 2\n%s", n, r.Body.String())
		}
	}
	// The second pair takes only the stopped notice, with a number.
	for _, q := range []string{"l3s=hubs.deleted_l3_stopped", "l3s=hubs.deleted_l3_stopped&l3sn=0", "l3s=hubs.deleted_l3_left&l3sn=1", "l3s=hubs.deleted_l3_unknown&l3sn=1"} {
		if r := b.get("/hubs?" + q); strings.Contains(r.Body.String(), `class="alert`) {
			t.Errorf("%s: a notice", q)
		}
	}
}

// Start is sent even after a deletion whose outcome is not known.
func TestHubDeleteL3Uncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "B")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.1.0.1"), l3If("B", "10.2.0.1")}})
	e.fake.DropAfter("DelL3If") // applied, the answer lost
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT", "confirm", "yes")), "/hubs?notice=hubs.deleted")
	if n := e.fake.MethodCount("DelL3If"); n != 1 {
		t.Errorf("DelL3If called %d times", n)
	}
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 1 {
		t.Errorf("core %+v", sw)
	}
	wantAudit(t, e, `"action":"l3_interface_deleted"`, `"result":"uncertain"`, `"action":"l3_switch_started"`)
}

func TestHubDeleteL3Unreadable(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	e.fake.RefuseOnce("EnumL3Switch", 1) // the first read after DeleteHub
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT", "confirm", "yes")), "/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_unknown")
	if n := e.fake.MethodCount("StopL3Switch") + e.fake.MethodCount("DelL3If"); n != 0 {
		t.Errorf("%d writes without the list", n)
	}
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		r := b.get("/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_unknown")
		wantBody(t, r, e.trLang(lang, "hubs.deleted"), e.trLang(lang, "hubs.deleted_l3_unknown"), `class="alert warn"`, `href="/l3switches"`)
		noMissingHubsKey(t, r)
	}
}

func TestHubDeleteBridgesAndL3(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{l3If("LAB", "10.1.0.1")}})
	e.fake.RefuseOnce("DeleteLocalBridge", 1)
	loc := "/hubs?notice=hubs.deleted_bridges_left&n=1&l3=hubs.deleted_l3_stopped&l3n=1"
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "LAB", "confirm", "yes")), loc)
	r := b.get(loc)
	wantBody(t, r, e.tr("hubs.deleted_bridges_left", 1), `href="/bridges"`, e.tr("hubs.deleted_l3_stopped", 1), `href="/l3switches"`)
	if n := strings.Count(r.Body.String(), `class="alert warn"`); n != 2 {
		t.Errorf("%d warnings, want 2\n%s", n, r.Body.String())
	}
	// The confirmation lists both.
	e, b = listenerBrowser(t)
	seedLab(t, e)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "eth0"})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Ifs: []rpctest.FakeL3If{l3If("lab", "10.1.0.1")}})
	r = b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
	if n := strings.Count(confirmList(r.Body.String()), "<li"); n != 2 {
		t.Errorf("%d notes, want 2\n%s", n, r.Body.String())
	}
}

func TestHubDeleteRefusedKeepsL3(t *testing.T) {
	for _, arm := range []func(e *env){
		func(e *env) { e.fake.RefuseOnce("DeleteHub", 52) },
		func(e *env) { e.fake.DropAfter("DeleteHub") },
	} {
		e, b := listenerBrowser(t)
		e.fake.AddL3SwitchRaw(oneIf("core", true))
		arm(e)
		if r := b.post("/hubs/delete", hubForm(b, "hub", "DEFAULT", "confirm", "yes")); r.Code == 303 {
			t.Fatalf("redirected to %s", r.Header().Get("Location"))
		}
		for _, m := range []string{"EnumL3Switch", "StopL3Switch", "DelL3If"} {
			if n := e.fake.MethodCount(m); n != 0 {
				t.Errorf("%s called %d times after a DeleteHub that did not go through", m, n)
			}
		}
		if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 1 {
			t.Errorf("core %+v", sw)
		}
	}
}

// The cleanup does not follow the cancellation of the browser's request.
func TestHubDeleteL3SurvivesCancel(t *testing.T) {
	e := configured(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{l3If("LAB", "10.1.0.1"), l3If("B", "10.2.0.1")}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "/hubs/delete", nil).WithContext(ctx)
	left, stopped, err := e.srv.deleteHubL3(r, &Session{Cred: rpc.Credential{Password: adminPassword}}, "lab")
	if err != nil || left != 0 || stopped != 0 {
		t.Errorf("left %d, stopped %d, err %v", left, stopped, err)
	}
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 1 {
		t.Errorf("core %+v", sw)
	}
}

func TestHubOfflineL3Note(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedHubL3(e)
			r := b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "0"))
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, e.trLang(lang, "hubs.offline_l3", isolate("core")+", "+isolate("solo")), `href="/l3switches"`, e.trLang(lang, "hubs.open_l3"), `action="/hubs/online"`)
			noMissingHubsKey(t, r)
			for _, name := range []string{"fermo", "bonly"} {
				if strings.Contains(confirmList(r.Body.String()), name) {
					t.Errorf("%s listed", name)
				}
			}
			if e.fake.MethodCount("SetHubOnline") != 0 {
				t.Fatal("written without confirmation")
			}
		})
	}
	// No started switch on the Hub: no note.
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "B")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "fermo", Ifs: []rpctest.FakeL3If{l3If("DEFAULT", "10.4.0.1")}})
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "bonly", Active: true, Ifs: []rpctest.FakeL3If{l3If("B", "10.6.0.1")}})
	r := b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "0"))
	if confirmList(r.Body.String()) != "" {
		t.Errorf("a notes list without notes\n%s", r.Body.String())
	}
	// Unreadable: the note says so.
	for _, method := range []string{"EnumL3Switch", "EnumL3If"} {
		e.fake.RefuseOnce(method, 1)
		r := b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "0"))
		wantBody(t, r, e.tr("hubs.offline_l3_unknown"), `action="/hubs/online"`)
		noMissingHubsKey(t, r)
	}
	// Going online, or the confirmed offline, reads no switch.
	n := e.fake.MethodCount("EnumL3Switch")
	wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "0", "confirm", "yes")), "/hubs?notice=hubs.offline_done")
	wantRedirect(t, b.post("/hubs/online", hubForm(b, "hub", "DEFAULT", "online", "1")), "/hubs?notice=hubs.online_done")
	if got := e.fake.MethodCount("EnumL3Switch"); got != n {
		t.Errorf("EnumL3Switch called %d more times", got-n)
	}
	if sw := l3Switch(t, e, "bonly"); !sw.Active {
		t.Error("a switch was changed")
	}
}

func TestSaveBackDropsL3(t *testing.T) {
	for in, want := range map[string]string{
		"/hubs?l3=hubs.deleted_l3_left&l3n=1":                                    "/hubs",
		"/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_stopped&l3n=2":             "/hubs",
		"/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_unknown&flush=fail":        "/hubs",
		"/hubs?l3=hubs.deleted_l3_left&l3n=1&l3s=hubs.deleted_l3_stopped&l3sn=1": "/hubs",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := saveBack(u); got != want {
			t.Errorf("saveBack(%q) = %q, want %q", in, got, want)
		}
	}
	// The language switch does not carry them either.
	_, b := unsavedBrowser(t)
	r := b.get("/hubs?notice=hubs.deleted&l3=hubs.deleted_l3_left&l3n=1&l3s=hubs.deleted_l3_stopped&l3sn=1")
	m := langNextRe.FindStringSubmatch(r.Body.String())
	if m == nil {
		t.Fatalf("no language link (%d)", r.Code)
	}
	if got, _ := url.QueryUnescape(strings.ReplaceAll(m[1], "&amp;", "&")); got != "/hubs" {
		t.Errorf("language link next=%q", got)
	}
}
