// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
)

// wantAuditOrder checks that the audit has the actions in this order.
func wantAuditOrder(t *testing.T, e *env, actions ...string) {
	t.Helper()
	log, at := e.audit.String(), 0
	for _, a := range actions {
		i := strings.Index(log[at:], `"action":"`+a+`"`)
		if i < 0 {
			t.Errorf("no %s after the previous actions\n%s", a, log)
			return
		}
		at += i + 1
	}
}

// addH2 adds an interface on H2 to the switch core, started with an interface
// on DEFAULT.
func addH2(t *testing.T, kv ...string) (*env, *browser, *httptest.ResponseRecorder) {
	t.Helper()
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	return e, b, l3Post(b, "/l3switches/interfaces/add", append([]string{"name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24"}, kv...)...)
}

func TestL3ApplyRunning(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	// The form of a started switch says it restarts it.
	r := b.get("/l3switches/interfaces?name=core")
	wantBody(t, r, e.tr("l3.restart_needed"), e.tr("l3.restart_button"), `name="restart" value="yes"`)
	noMissingL3Key(t, r)
	r = l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.if_added")
	for _, m := range []string{"StopL3Switch", "AddL3If", "StartL3Switch"} {
		if n := e.fake.MethodCount(m); n != 1 {
			t.Errorf("%s called %d times", m, n)
		}
	}
	wantAuditOrder(t, e, "l3_switch_stopped", "l3_interface_added", "l3_switch_started")
	if n := strings.Count(e.audit.String(), `"detail":"restart"`); n != 2 {
		t.Errorf("%d restart details\n%s", n, e.audit.String())
	}
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 2 {
		t.Errorf("switch %+v", sw)
	}
	wantBody(t, b.get("/l3switches/status?name=core"), e.tr("l3.state_running"))
}

func TestL3ApplyNeedsRestart(t *testing.T) {
	// Started by somebody else after the form was loaded: no restart=yes.
	e, _, r := addH2(t)
	if r.Code != 200 {
		t.Errorf("%d", r.Code)
	}
	wantBody(t, r, e.tr("l3.restart_needed"), `name="restart" value="yes"`, `value="10.2.0.1"`)
	noMissingL3Key(t, r)
	for _, m := range []string{"StopL3Switch", "AddL3If", "StartL3Switch"} {
		if n := e.fake.MethodCount(m); n != 0 {
			t.Errorf("%s called %d times", m, n)
		}
	}
}

func TestL3ApplyWriteRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	e.fake.RefuseOnce("AddL3If", 95)
	r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
	if r.Code != http.StatusBadGateway {
		t.Errorf("%d", r.Code)
	}
	wantBody(t, r, e.tr("l3.outcome_not_applied"), e.tr("l3.rejected_running"), e.tr("error.api", 95), e.tr("l3.outcome_state", e.tr("l3.state_running")))
	noMissingL3Key(t, r)
	if n := e.fake.MethodCount("StartL3Switch"); n != 1 {
		t.Errorf("StartL3Switch called %d times", n)
	}
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 1 {
		t.Errorf("switch %+v", sw)
	}
	wantAudit(t, e, `"action":"l3_interface_added"`, `"result":"refused"`)
	// The tab of the switch, with its table.
	if tag := tabTag(r.Body.String(), "/l3switches/interfaces?name=core"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("interfaces tab: %q", tag)
	}
}

func TestL3ApplyStartRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	e.fake.RefuseOnce("StartL3Switch", 102)
	r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
	if r.Code != 200 {
		t.Errorf("%d", r.Code)
	}
	wantBody(t, r, e.tr("l3.outcome_applied"), e.tr("l3.outcome_left_stopped"), e.tr("error.api", 102),
		`action="/l3switches/start"`, `name="back" value="/l3switches/interfaces?name=core"`)
	noMissingL3Key(t, r)
	if sw := l3Switch(t, e, "core"); sw.Active || len(sw.Ifs) != 2 {
		t.Errorf("switch %+v", sw)
	}
	wantAudit(t, e, `"action":"l3_switch_started"`, `"result":"refused"`)
	// The Start button leads back to this tab.
	r = l3Post(b, "/l3switches/start", "name", "core", "back", "/l3switches/interfaces?name=core")
	wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.started")
}

func TestL3ApplyStopRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	e.fake.RefuseOnce("StopL3Switch", 52)
	r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
	wantBody(t, r, e.tr("l3.outcome_not_applied"), e.tr("l3.stop_failed"), e.tr("error.api", 52))
	noMissingL3Key(t, r)
	if n := e.fake.MethodCount("AddL3If") + e.fake.MethodCount("StartL3Switch"); n != 0 {
		t.Errorf("%d writes after a refused Stop", n)
	}
	if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 1 {
		t.Errorf("switch %+v", sw)
	}
	wantAudit(t, e, `"action":"l3_switch_stopped"`, `"detail":"restart"`, `"result":"refused"`)
}

func TestL3ApplyStopUncertain(t *testing.T) {
	t.Run("stopped", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs("DEFAULT", "H2")
		e.fake.AddL3SwitchRaw(oneIf("core", true))
		e.fake.DropAfter("StopL3Switch")
		r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
		wantRedirect(t, r, "/l3switches/interfaces?name=core&notice=l3.if_added")
		for _, m := range []string{"StopL3Switch", "AddL3If", "StartL3Switch"} {
			if n := e.fake.MethodCount(m); n != 1 {
				t.Errorf("%s called %d times", m, n)
			}
		}
		if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 2 {
			t.Errorf("switch %+v", sw)
		}
		wantAudit(t, e, `"action":"l3_switch_stopped"`, `"result":"uncertain"`)
	})
	t.Run("not stopped", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs("DEFAULT", "H2")
		e.fake.AddL3SwitchRaw(oneIf("core", true))
		e.fake.DropBefore("StopL3Switch")
		r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
		if r.Code != 200 {
			t.Errorf("%d", r.Code)
		}
		wantBody(t, r, e.tr("l3.outcome_not_applied"), e.tr("l3.stop_uncertain"))
		noMissingL3Key(t, r)
		if n := e.fake.MethodCount("StopL3Switch"); n != 1 {
			t.Errorf("StopL3Switch called %d times", n)
		}
		if n := e.fake.MethodCount("AddL3If") + e.fake.MethodCount("StartL3Switch"); n != 0 {
			t.Errorf("%d writes after an uncertain Stop", n)
		}
		if sw := l3Switch(t, e, "core"); !sw.Active || len(sw.Ifs) != 1 {
			t.Errorf("switch %+v", sw)
		}
	})
}

func TestL3ApplyWriteUncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	e.fake.DropAfter("AddL3If")
	r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
	if r.Code != 200 {
		t.Errorf("%d", r.Code)
	}
	// Started again all the same; the table shows what the server has.
	wantBody(t, r, e.tr("l3.outcome_uncertain"), e.tr("l3.outcome_state", e.tr("l3.state_running")), ">10.2.0.1<")
	noMissingL3Key(t, r)
	if n := e.fake.MethodCount("AddL3If"); n != 1 {
		t.Errorf("AddL3If called %d times", n)
	}
	if n := e.fake.MethodCount("StartL3Switch"); n != 1 {
		t.Errorf("StartL3Switch called %d times", n)
	}
	if sw := l3Switch(t, e, "core"); !sw.Active {
		t.Errorf("switch %+v", sw)
	}
}

func TestL3ApplyServerGone(t *testing.T) {
	// The server goes after the change, before the panel starts the switch
	// again: the page says the panel stopped it and to start it, instead of
	// leaving the state pages to hide that it is stopped (spec 2, 5.7).
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.SetHubs("DEFAULT", "H2")
			e.fake.AddL3SwitchRaw(oneIf("core", true))
			e.fake.StopAfter("AddL3If")
			r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
			if r.Code != http.StatusBadGateway {
				t.Fatalf("%d, Location %q\n%s", r.Code, r.Header().Get("Location"), r.Body.String())
			}
			wantBody(t, r, html.EscapeString(e.trLang(lang, "l3.outcome_unread", isolate("core"))),
				html.EscapeString(e.trLang(lang, "l3.outcome_uncertain_short")),
				`href="/l3switches/interfaces?name=core"`)
			noMissingL3Key(t, r)
			wantAuditOrder(t, e, "l3_switch_stopped", "l3_interface_added", "l3_switch_started")
			// The state pages take over from the next request.
			wantRedirect(t, b.get("/l3switches"), "/unreachable")
			e.fake.Start()
			if sw := l3Switch(t, e, "core"); sw.Active {
				t.Errorf("switch %+v", sw)
			}
		})
	}
}

func TestL3ApplyUnauthorizedAfterStop(t *testing.T) {
	// The password changes while the switch is stopped: the session ends, and
	// the page still says the panel stopped the switch.
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(oneIf("core", true))
	arrived, release := e.fake.HoldMethod("AddL3If")
	go func() {
		<-arrived
		e.fake.SetPassword("changed elsewhere")
		release()
	}()
	r := l3Post(b, "/l3switches/interfaces/add", "name", "core", "hub", "H2", "ip", "10.2.0.1", "mask", "24", "restart", "yes")
	if r.Code != http.StatusBadGateway {
		t.Fatalf("%d, Location %q\n%s", r.Code, r.Header().Get("Location"), r.Body.String())
	}
	wantBody(t, r, e.tr("l3.outcome_unread", isolate("core")), e.tr("l3.outcome_applied"), `href="/l3switches/interfaces?name=core"`)
	noMissingL3Key(t, r)
	if _, ok := b.cookies[SessionCookie]; ok {
		t.Error("the session cookie is still set")
	}
	wantAudit(t, e, `"action":"session_expired_unauthorized"`)
	wantRedirect(t, b.get("/l3switches/interfaces?name=core"), "/login")
	if sw := l3Switch(t, e, "core"); sw.Active || len(sw.Ifs) != 2 {
		t.Errorf("switch %+v", sw)
	}
}

func TestL3ApplyStoppedOffersStart(t *testing.T) {
	// The Stop went through but its answer was lost and the read after it
	// failed: the change is not made, and the page, which reads the switch
	// stopped, offers Start.
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{
		{Hub: "DEFAULT", IP: "10.1.0.1", Mask: "255.255.255.0"},
		{Hub: "H2", IP: "10.2.0.1", Mask: "255.255.255.0"},
	}})
	e.fake.DropAfter("StopL3Switch")
	e.fake.RefuseAfter("EnumL3Switch", 1, 52) // the read after the Stop
	r := l3Post(b, "/l3switches/interfaces/delete", "name", "core", "hub", "H2", "confirm", "yes", "restart", "yes")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("l3.outcome_not_applied"), e.tr("l3.stop_uncertain"), e.tr("l3.outcome_left_stopped"),
		`name="back" value="/l3switches/interfaces?name=core"`)
	noMissingL3Key(t, r)
	if n := strings.Count(r.Body.String(), `action="/l3switches/start"`); n != 2 {
		t.Errorf("%d Start buttons, want the page's and the outcome's", n)
	}
	if n := e.fake.MethodCount("DelL3If") + e.fake.MethodCount("StartL3Switch"); n != 0 {
		t.Errorf("%d writes after an uncertain Stop", n)
	}
}

func TestL3RerenderStartStopBack(t *testing.T) {
	// A form shown again by a POST: Stop in the header leads back to the tab,
	// not to the list.
	_, _, r := addH2(t)
	stop := regexp.MustCompile(`(?s)<form method="post" action="/l3switches/stop">.*?</form>`).FindString(r.Body.String())
	if !strings.Contains(stop, `name="back" value="/l3switches/interfaces?name=core"`) {
		t.Errorf("header Stop: %q", stop)
	}
}
