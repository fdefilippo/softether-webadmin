// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
)

// l3Post sends a form to path with the CSRF token of the session.
func l3Post(b *browser, path string, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	form := url.Values{"csrf": {b.sessionCSRF()}}
	for i := 0; i < len(kv); i += 2 {
		form.Add(kv[i], kv[i+1])
	}
	return b.post(path, form)
}

// oneIf is a switch with an interface, so that it can be started.
func oneIf(name string, active bool) rpctest.FakeL3Switch {
	return rpctest.FakeL3Switch{Name: name, Active: active, Ifs: []rpctest.FakeL3If{{Hub: "DEFAULT", IP: "10.1.0.1", Mask: "255.255.255.0"}}}
}

func TestL3NewForm(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/l3switches/new")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("l3.new_title"), e.tr("l3.warning"), e.tr("l3.create"), `<form method="post" action="/l3switches/new">`, `name="csrf" value="`+b.sessionCSRF()+`"`)
	if tag := tabTag(r.Body.String(), "/l3switches/new"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("new tab: %q", tag)
	}
	if strings.Contains(r.Body.String(), "!l3.") {
		t.Errorf("a catalog key is missing\n%s", r.Body.String())
	}
}

func TestL3Create(t *testing.T) {
	e, b := listenerBrowser(t)
	r := l3Post(b, "/l3switches/new", "name", "core")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.created")
	sw := e.fake.L3Switches()
	if len(sw) != 1 || sw[0].Name != "core" || sw[0].Active {
		t.Errorf("switches %+v", sw)
	}
	wantAudit(t, e, `"action":"l3_switch_created"`, `"object":"core"`, `"method":"AddL3Switch"`, `"result":"ok"`)
	// The tab the redirect leads to says what to do next.
	r = b.get("/l3switches/interfaces?name=core&notice=l3.created")
	wantBody(t, r, e.tr("l3.created"))
}

func TestL3CreateInvalid(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, name := range []string{"a/b", " x", "x.", "", strings.Repeat("a", 256)} {
		r := l3Post(b, "/l3switches/new", "name", name)
		if r.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", name, r.Code)
		}
		wantBody(t, r, `<form method="post" action="/l3switches/new">`)
	}
	if r := l3Post(b, "/l3switches/new", "name", "a", "name", "b"); r.Code != http.StatusBadRequest {
		t.Errorf("repeated name: %d", r.Code)
	}
	if n := e.fake.MethodCount("AddL3Switch"); n != 0 {
		t.Errorf("AddL3Switch called %d times", n)
	}
	// The form shows what was typed and the reason.
	r := l3Post(b, "/l3switches/new", "name", "a/b")
	wantBody(t, r, `value="a/b"`, e.tr("l3.name_chars"))
}

func TestL3CreateTaken(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "CORE"})
	for _, name := range []string{"core", "CORE", "Core"} {
		r := l3Post(b, "/l3switches/new", "name", name)
		if r.Code != http.StatusConflict {
			t.Errorf("%q: %d", name, r.Code)
		}
		wantBody(t, r, e.tr("l3.name_taken"), `value="`+name+`"`)
	}
	if n := e.fake.MethodCount("AddL3Switch"); n != 0 {
		t.Errorf("AddL3Switch called %d times", n)
	}
	// The server saying it exists (created meanwhile) reads the same.
	e.fake.RefuseOnce("AddL3Switch", 92)
	if r := l3Post(b, "/l3switches/new", "name", "other"); r.Code != http.StatusConflict {
		t.Errorf("92: %d", r.Code)
	} else {
		wantBody(t, r, e.tr("l3.name_taken"))
	}
}

func TestL3CreateUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("AddL3Switch")
		r := l3Post(b, "/l3switches/new", "name", "core")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("l3.current_stopped", isolate("core")))
		if e.fake.MethodCount("AddL3Switch") != 1 || len(e.fake.L3Switches()) != 1 {
			t.Error("retried, or not there")
		}
		wantAudit(t, e, `"action":"l3_switch_created"`, `"result":"uncertain"`)
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropBefore("AddL3Switch")
		r := l3Post(b, "/l3switches/new", "name", "core")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("l3.current_absent", isolate("core")))
		if e.fake.MethodCount("AddL3Switch") != 1 || len(e.fake.L3Switches()) != 0 {
			t.Error("retried, or created")
		}
	})
}

func TestL3CreateLimit(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("AddL3Switch", 23)
	r := l3Post(b, "/l3switches/new", "name", "core")
	if r.Code != http.StatusBadGateway {
		t.Errorf("%d", r.Code)
	}
	wantBody(t, r, "23")
	wantAudit(t, e, `"result":"refused"`)
}

func TestL3StartStop(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("core", false))
	// Start asks nothing and leads back to the page it came from.
	r := l3Post(b, "/l3switches/start", "name", "core", "back", "/l3switches/status?name=core")
	wantRedirect(t, r, "/l3switches/status?name=core&notice=l3.started")
	if sw := e.fake.L3Switches(); !sw[0].Active {
		t.Error("not started")
	}
	wantAudit(t, e, `"action":"l3_switch_started"`, `"object":"core"`, `"method":"StartL3Switch"`, `"result":"ok"`)
	// Stop without the confirmation shows the page and writes nothing.
	r = l3Post(b, "/l3switches/stop", "name", "core", "back", "/l3switches/interfaces?name=core")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("l3.stop_head", isolate("core")), e.tr("l3.confirm_stop"), `action="/l3switches/stop"`, `name="back" value="/l3switches/interfaces?name=core"`, `name="confirm" value="yes"`)
	if n := e.fake.MethodCount("StopL3Switch"); n != 0 || !e.fake.L3Switches()[0].Active {
		t.Errorf("StopL3Switch called %d times", n)
	}
	// With it, stopped, and back to the Interfaces tab.
	r = l3Post(b, "/l3switches/stop", "name", "core", "confirm", "yes", "back", "/l3switches/interfaces?name=core")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.stopped")
	if e.fake.L3Switches()[0].Active {
		t.Error("not stopped")
	}
	wantAudit(t, e, `"action":"l3_switch_stopped"`, `"method":"StopL3Switch"`)
	// The notice of the page that follows.
	wantBody(t, b.get("/l3switches/interfaces?name=core&notice=l3.stopped"), e.tr("l3.stopped"))
}

func TestL3StartStopBack(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("a,b", false))
	for _, c := range []struct{ back, want string }{
		{"", "/l3switches?notice=l3.started"},
		{"/l3switches", "/l3switches?notice=l3.started"},
		{"https://evil.example/x", "/l3switches?notice=l3.started"},
		{"//evil.example/x", "/l3switches?notice=l3.started"},
		{"/\\evil.example", "/l3switches?notice=l3.started"},
		{"/%2Fevil.example", "/l3switches?notice=l3.started"},
		{"/%2F%2Fevil.example", "/l3switches?notice=l3.started"},
		{"/dashboard", "/l3switches?notice=l3.started"},
		{"/config/flush", "/l3switches?notice=l3.started"},
		{"/hubs", "/l3switches?notice=l3.started"},
		{"/l3switches/start", "/l3switches?notice=l3.started"},
		{"/l3switches/status?name=a%2Cb&notice=l3.created&flush=failed", "/l3switches/status?name=a%2Cb&notice=l3.started"},
		{"/l3switches/routes?name=a%2Cb", "/l3switches/routes?name=a%2Cb&notice=l3.started"},
	} {
		r := l3Post(b, "/l3switches/start", "name", "a,b", "back", c.back)
		wantRedirect(t, r, c.want)
	}
	if r := l3Post(b, "/l3switches/start", "name", "a,b", "back", "/l3switches", "back", "/l3switches/status"); r.Code != http.StatusBadRequest {
		t.Errorf("repeated back: %d", r.Code)
	}
}

func TestL3StartNoInterfaces(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "empty"})
	r := l3Post(b, "/l3switches/start", "name", "empty", "back", "/l3switches")
	wantRedirect(t, r, "/l3switches?notice=l3.no_interfaces")
	if n := e.fake.MethodCount("StartL3Switch"); n != 0 {
		t.Errorf("StartL3Switch called %d times", n)
	}
	wantBody(t, b.get("/l3switches?notice=l3.no_interfaces"), e.tr("l3.no_interfaces"))
	// The server answering 102 (the interfaces went meanwhile) reads the same.
	e.fake.AddL3SwitchRaw(oneIf("other", false))
	e.fake.RefuseOnce("StartL3Switch", 102)
	wantRedirect(t, l3Post(b, "/l3switches/start", "name", "other"), "/l3switches?notice=l3.no_interfaces")
}

func TestL3StartStopGone(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, c := range []struct{ path, kv string }{{"/l3switches/start", ""}, {"/l3switches/stop", "yes"}, {"/l3switches/stop", ""}} {
		r := l3Post(b, c.path, "name", "ghost", "confirm", c.kv)
		wantRedirect(t, r, "/l3switches?notice=l3.already_deleted")
	}
	// Deleted between the check and the write: the server's 93.
	e.fake.AddL3SwitchRaw(oneIf("core", false))
	e.fake.RefuseOnce("StartL3Switch", 93)
	wantRedirect(t, l3Post(b, "/l3switches/start", "name", "core"), "/l3switches?notice=l3.already_deleted")
	if n := e.fake.MethodCount("StopL3Switch"); n != 0 {
		t.Errorf("StopL3Switch called %d times", n)
	}
}

func TestL3StartStopUncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("core", false))
	e.fake.DropAfter("StartL3Switch")
	r := l3Post(b, "/l3switches/start", "name", "core")
	wantBody(t, r, e.tr("write.uncertain"), e.tr("l3.current_started", isolate("core")))
	if n := e.fake.MethodCount("StartL3Switch"); n != 1 {
		t.Errorf("StartL3Switch called %d times", n)
	}
	e.fake.DropBefore("StopL3Switch")
	r = l3Post(b, "/l3switches/stop", "name", "core", "confirm", "yes")
	wantBody(t, r, e.tr("write.uncertain"), e.tr("l3.current_started", isolate("core")))
	if n := e.fake.MethodCount("StopL3Switch"); n != 1 {
		t.Errorf("StopL3Switch called %d times", n)
	}
	wantAudit(t, e, `"action":"l3_switch_stopped"`, `"result":"uncertain"`)
}

func TestL3Delete(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "idle"})
	// A started switch: the confirmation says what stops, nothing is written.
	r := l3Post(b, "/l3switches/delete", "name", "core")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("l3.delete_head", isolate("core")), e.tr("l3.confirm_delete"), e.tr("l3.delete_running_note"), `action="/l3switches/delete"`, `name="confirm" value="yes"`)
	if !strings.Contains(r.Body.String(), "danger") {
		t.Error("the confirmation is not a danger one")
	}
	if n := e.fake.MethodCount("DelL3Switch"); n != 0 {
		t.Errorf("DelL3Switch called %d times", n)
	}
	// A stopped one has no such note.
	r = l3Post(b, "/l3switches/delete", "name", "idle")
	if strings.Contains(r.Body.String(), e.tr("l3.delete_running_note")) {
		t.Error("the note of a started switch on a stopped one")
	}
	// Confirmed: deleted, though started.
	r = l3Post(b, "/l3switches/delete", "name", "core", "confirm", "yes")
	wantRedirect(t, r, "/l3switches?notice=l3.deleted")
	if sw := e.fake.L3Switches(); len(sw) != 1 || sw[0].Name != "idle" {
		t.Errorf("switches %+v", sw)
	}
	wantAudit(t, e, `"action":"l3_switch_deleted"`, `"object":"core"`, `"method":"DelL3Switch"`, `"result":"ok"`)
	wantBody(t, b.get("/l3switches?notice=l3.deleted"), e.tr("l3.deleted"))
	// Already gone: a notice and no write, with or without the confirmation.
	before := e.fake.MethodCount("DelL3Switch")
	for _, c := range []string{"", "yes"} {
		wantRedirect(t, l3Post(b, "/l3switches/delete", "name", "core", "confirm", c), "/l3switches?notice=l3.already_deleted")
	}
	if n := e.fake.MethodCount("DelL3Switch"); n != before {
		t.Errorf("DelL3Switch called %d times more", n-before)
	}
	// Gone between the read and the write: the server's 93.
	e.fake.RefuseOnce("DelL3Switch", 93)
	wantRedirect(t, l3Post(b, "/l3switches/delete", "name", "idle", "confirm", "yes"), "/l3switches?notice=l3.already_deleted")
}

func TestL3DeleteUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core"})
		e.fake.DropAfter("DelL3Switch")
		r := l3Post(b, "/l3switches/delete", "name", "core", "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("l3.current_absent", isolate("core")))
		if e.fake.MethodCount("DelL3Switch") != 1 {
			t.Error("retried")
		}
		wantAudit(t, e, `"action":"l3_switch_deleted"`, `"result":"uncertain"`)
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core"})
		e.fake.DropBefore("DelL3Switch")
		r := l3Post(b, "/l3switches/delete", "name", "core", "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("l3.current_stopped", isolate("core")))
		if e.fake.MethodCount("DelL3Switch") != 1 || len(e.fake.L3Switches()) != 1 {
			t.Error("retried, or deleted")
		}
	})
}

// A switch made outside the panel with a name CheckHubName refuses: Start,
// Stop and Delete work on it all the same (Review Focus 1).
func TestL3OddNameActions(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("a,b", false))
	back := "/l3switches/status?name=a%2Cb"
	wantRedirect(t, l3Post(b, "/l3switches/start", "name", "a,b", "back", back), back+"&notice=l3.started")
	if !e.fake.L3Switches()[0].Active {
		t.Fatal("not started")
	}
	r := l3Post(b, "/l3switches/stop", "name", "A,B", "back", back)
	wantBody(t, r, e.tr("l3.stop_head", isolate("a,b")), `name="name" value="a,b"`, `name="back" value="`+back+`"`)
	wantRedirect(t, l3Post(b, "/l3switches/stop", "name", "a,b", "confirm", "yes", "back", back), back+"&notice=l3.stopped")
	if e.fake.L3Switches()[0].Active {
		t.Fatal("not stopped")
	}
	r = l3Post(b, "/l3switches/delete", "name", "a,b")
	wantBody(t, r, e.tr("l3.delete_head", isolate("a,b")))
	wantRedirect(t, l3Post(b, "/l3switches/delete", "name", "a,b", "confirm", "yes"), "/l3switches?notice=l3.deleted")
	if len(e.fake.L3Switches()) != 0 {
		t.Error("not deleted")
	}
	// The page forms of the list carry the name as the server writes it and the page they are on.
	e.fake.AddL3SwitchRaw(oneIf("a,b", false))
	r = b.get("/l3switches/interfaces?name=a%2Cb")
	wantBody(t, r, `name="back" value="/l3switches/interfaces?name=a%2Cb"`)
	r = b.get("/l3switches")
	wantBody(t, r, `name="back" value="/l3switches"`)
}

func TestL3BadForms(t *testing.T) {
	_, b := listenerBrowser(t)
	for _, p := range []string{"/l3switches/start", "/l3switches/stop", "/l3switches/delete"} {
		for _, kv := range [][]string{{}, {"name", ""}, {"name", "a", "name", "b"}, {"name", "a", "confirm", "maybe"}} {
			if r := l3Post(b, p, kv...); r.Code != http.StatusBadRequest {
				t.Errorf("%s %v: %d", p, kv, r.Code)
			}
		}
	}
}

func TestL3CSRF(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("core", false))
	for _, p := range []string{"/l3switches/new", "/l3switches/start", "/l3switches/stop", "/l3switches/delete"} {
		form := url.Values{"name": {"core"}, "confirm": {"yes"}}
		if r := b.post(p, form); r.Code != http.StatusForbidden {
			t.Errorf("%s without a token: %d", p, r.Code)
		}
		form.Set("csrf", "wrong")
		if r := b.post(p, form); r.Code != http.StatusForbidden {
			t.Errorf("%s with a wrong token: %d", p, r.Code)
		}
	}
	for _, m := range []string{"AddL3Switch", "StartL3Switch", "StopL3Switch", "DelL3Switch"} {
		if n := e.fake.MethodCount(m); n != 0 {
			t.Errorf("%s called %d times", m, n)
		}
	}
	if sw := e.fake.L3Switches(); len(sw) != 1 || sw[0].Active {
		t.Errorf("switches %+v", sw)
	}
}

func TestL3ReadFails(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(oneIf("core", false))
	for _, c := range []struct{ path, method string }{
		{"/l3switches/new", "AddL3Switch"}, {"/l3switches/start", "StartL3Switch"}, {"/l3switches/stop", "StopL3Switch"}, {"/l3switches/delete", "DelL3Switch"},
	} {
		e.fake.RefuseOnce("EnumL3Switch", 52)
		if r := l3Post(b, c.path, "name", "x", "confirm", "yes"); r.Code != http.StatusBadGateway {
			t.Errorf("%s: %d", c.path, r.Code)
		}
		if n := e.fake.MethodCount(c.method); n != 0 {
			t.Errorf("%s called %d times", c.method, n)
		}
	}
}
