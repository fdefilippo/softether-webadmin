// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

func listenerBrowser(t *testing.T) (*env, *browser) {
	e := configured(t)
	b := e.browser()
	b.mustLogin(adminPassword)
	return e, b
}
func listenerPost(b *browser, action, port string) int {
	return b.post("/server/listeners/"+action, url.Values{"csrf": {b.sessionCSRF()}, "port": {port}, "confirm": {"yes"}}).Code
}
func TestListenersPageShowsAllAndProtected(t *testing.T) {
	e, b := listenerBrowser(t)
	e.srv.d.Cfg.SoftEtherURL = "https://127.0.0.1:5555"
	e.srv = NewServer(e.srv.d)
	e.srv.ProbeOnce(context.Background())
	r := b.get("/server/listeners")
	if r.Code != 200 {
		t.Fatalf("status %d", r.Code)
	}
	wantBody(t, r, "443", "992", "1194", "5555", e.tr("listeners.protected"), `action="/server/listeners/create"`, b.sessionCSRF())
}
func TestCreateListener(t *testing.T) {
	e, b := listenerBrowser(t)
	if c := listenerPost(b, "create", "8888"); c != 303 {
		t.Fatalf("status %d: %s", c, b.lastRec.Body.String())
	}
	l, err := e.srv.d.API.EnumListener(context.Background(), rpc.Credential{Password: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range l.ListenerList {
		if v.Ports == 8888 && v.Enables {
			found = true
		}
	}
	if !found {
		t.Fatal("listener missing or disabled")
	}
}
func TestCreateDuplicateShowsAPIError(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		if c := listenerPost(b, "create", "443"); c != 502 {
			t.Fatalf("status %d", c)
		}
		wantBody(t, b.lastRec, e.cat.T(lang, "error.api", 54))
	}
}
func TestDisableEnableListener(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, a := range []string{"disable", "enable"} {
		if c := listenerPost(b, a, "992"); c != 303 {
			t.Fatal(c)
		}
		l, _ := e.srv.d.API.EnumListener(context.Background(), rpc.Credential{Password: adminPassword})
		for _, v := range l.ListenerList {
			if v.Ports == 992 && v.Enables != (a == "enable") {
				t.Fatal("wrong state")
			}
		}
	}
}
func TestDeleteNeedsConfirmation(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.post("/server/listeners/delete", url.Values{"csrf": {b.sessionCSRF()}, "port": {"00992"}})
	if r.Code != 200 || e.fake.MethodCount("DeleteListener") != 0 {
		t.Fatal("unconfirmed write")
	}
	wantBody(t, r, `name="port" value="992"`, `name="confirm" value="yes"`, `<a class="btn" href="/server/listeners">`+e.tr("confirm.cancel"))
	if c := listenerPost(b, "delete", "992"); c != 303 {
		t.Fatal(c)
	}
	if e.fake.MethodCount("DeleteListener") != 1 {
		t.Fatal("write count")
	}
}
func TestProtectedListenerRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.srv.d.Cfg.SoftEtherURL = "https://127.0.0.1:5555"
	e.srv = NewServer(e.srv.d)
	e.srv.ProbeOnce(context.Background())
	for _, a := range []string{"disable", "delete"} {
		if c := listenerPost(b, a, "5555"); c != 409 {
			t.Fatal(c)
		}
	}
	if e.fake.MethodCount("EnableListener")+e.fake.MethodCount("DeleteListener") != 0 {
		t.Fatal("protected write")
	}
}
func TestBadPortRejected(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, p := range []string{"abc", "0", "65536", "-1", "", "+1", " 443", "443 ", "1.0", "0x1", "9999999999999999999999999", "１２"} {
		for _, a := range []string{"create", "enable", "disable", "delete"} {
			if c := listenerPost(b, a, p); c != 400 {
				t.Fatalf("%s %q: %d", a, p, c)
			}
		}
	}
	if e.fake.MethodCount("CreateListener")+e.fake.MethodCount("EnableListener")+e.fake.MethodCount("DeleteListener") != 0 {
		t.Fatal("invalid write")
	}
}
func TestListenerActionsRequireCSRF(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, a := range []string{"create", "enable", "disable", "delete"} {
		r := b.post("/server/listeners/"+a, url.Values{"port": {"992"}, "confirm": {"yes"}})
		if r.Code != 403 {
			t.Fatal(r.Code)
		}
	}
	if e.fake.MethodCount("CreateListener")+e.fake.MethodCount("EnableListener")+e.fake.MethodCount("DeleteListener") != 0 {
		t.Fatal("csrf write")
	}
}
func TestListenerNoticeWhitelist(t *testing.T) {
	_, b := listenerBrowser(t)
	r := b.get("/server/listeners?notice=setup.title")
	if strings.Contains(r.Body.String(), "First access:") {
		t.Fatal("arbitrary catalog key")
	}
}

func TestListenerProtectedEndpointPorts(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		port     string
	}{{"https://localhost:5555", "5555"}, {"https://localhost:8443", "8443"}, {"https://localhost", "443"}, {"https://[::1]:9443", "9443"}, {"https://[::1]", "443"}} {
		t.Run(tc.endpoint, func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.srv.d.Cfg.SoftEtherURL = tc.endpoint
			e.srv = NewServer(e.srv.d)
			e.srv.ProbeOnce(context.Background())
			for _, a := range []string{"disable", "delete"} {
				if c := listenerPost(b, a, tc.port); c != 409 {
					t.Fatal(c)
				}
			}
			if e.fake.MethodCount("EnableListener")+e.fake.MethodCount("DeleteListener") != 0 {
				t.Fatal("protected write")
			}
		})
	}
}
func TestListenerInvalidEndpointFailsClosed(t *testing.T) {
	for _, endpoint := range []string{"https://host:0", "https://host:65536", "https://host:", "https://host:abc", "https://", "https://user:secret@host:5555"} {
		t.Run(endpoint, func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.srv.d.Cfg.SoftEtherURL = endpoint
			e.srv = NewServer(e.srv.d)
			e.srv.ProbeOnce(context.Background())
			if r := b.get("/server/listeners"); r.Code != 503 {
				t.Fatal(r.Code)
			}
			for _, a := range []string{"create", "enable", "disable", "delete"} {
				if c := listenerPost(b, a, "992"); c != 503 {
					t.Fatal(c)
				}
			}
			if strings.Contains(b.lastRec.Body.String(), "secret") {
				t.Fatal("credential leak")
			}
			if e.fake.MethodCount("CreateListener")+e.fake.MethodCount("EnableListener")+e.fake.MethodCount("DeleteListener") != 0 {
				t.Fatal("invalid endpoint write")
			}
		})
	}
}
func TestListenerUncertainRereadsWithoutRetry(t *testing.T) {
	for _, mode := range []string{"before", "after", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			e, b := listenerBrowser(t)
			switch mode {
			case "before":
				e.fake.DropBefore("CreateListener")
			case "after":
				e.fake.DropAfter("CreateListener")
			default:
				e.fake.MalformedAfter("CreateListener")
			}
			if c := listenerPost(b, "create", "8888"); c != 200 {
				t.Fatalf("%d: %s", c, b.lastRec.Body.String())
			}
			key := "listeners.current_enabled"
			if mode == "before" {
				key = "listeners.current_absent"
			}
			wantBody(t, b.lastRec, e.tr("write.uncertain"), e.tr(key, 8888))
			if e.fake.MethodCount("CreateListener") != 1 {
				t.Fatal("retried")
			}
			for _, v := range []string{`"action":"listener_created"`, `"result":"uncertain"`, `"action":"write_uncertain"`} {
				if !strings.Contains(e.audit.String(), v) {
					t.Fatal("missing audit", v)
				}
			}
		})
	}
}
func TestListenerAuditActions(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, a := range []string{"create", "disable", "enable", "delete"} {
		if c := listenerPost(b, a, "8888"); c != 303 {
			t.Fatal(c)
		}
	}
	for _, a := range []string{"created", "disabled", "enabled", "deleted"} {
		if !strings.Contains(e.audit.String(), `"action":"listener_`+a+`"`) {
			t.Fatal("audit", a)
		}
	}
}
func TestListenerProtectedRowHasNoActions(t *testing.T) {
	e, b := listenerBrowser(t)
	e.srv.protectedPort = 5555
	r := b.get("/server/listeners")
	rows := strings.Split(r.Body.String(), "<tr>")
	for _, row := range rows {
		if strings.HasPrefix(row, "<td><strong>5555</strong></td>") && strings.Contains(strings.Split(row, "</tr>")[0], "<form") {
			t.Fatal("protected form")
		}
	}
}
func TestListenerActionsRequireSessionAndRole(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, a := range []string{"create", "enable", "disable", "delete"} {
		r := e.browser().post("/server/listeners/"+a, url.Values{"port": {"8888"}})
		if r.Code != 303 || r.Header().Get("Location") != "/login" {
			t.Fatal("unauthenticated", r.Code)
		}
	}
	sess, _ := e.srv.d.Sessions.Get(b.cookies[SessionCookie])
	sess.Cred.Username = "hub"
	sess = e.srv.d.Sessions.Create(sess.Cred, "en")
	b.cookies[SessionCookie] = sess.ID
	for _, a := range []string{"create", "enable", "disable", "delete"} {
		if c := listenerPost(b, a, "8888"); c != 403 {
			t.Fatal("role", c)
		}
	}
	if e.fake.MethodCount("CreateListener")+e.fake.MethodCount("EnableListener")+e.fake.MethodCount("DeleteListener") != 0 {
		t.Fatal("unauthorized write")
	}
}
func TestListenerNoticesAndProtectedPortComputedOnce(t *testing.T) {
	e, b := listenerBrowser(t)
	protected := e.srv.protectedPort
	e.srv.d.Cfg.SoftEtherURL = "https://localhost:1"
	if c := listenerPost(b, "disable", strconv.FormatUint(uint64(protected), 10)); c != 409 {
		t.Fatal("protected port changed", c)
	}
	for _, tc := range []struct{ a, n string }{{"create", "created"}, {"disable", "disabled"}, {"enable", "enabled"}, {"delete", "deleted"}} {
		r := b.post("/server/listeners/"+tc.a, url.Values{"csrf": {b.sessionCSRF()}, "port": {"8888"}, "confirm": {"yes"}})
		wantRedirect(t, r, "/server/listeners?notice=listeners."+tc.n)
		wantBody(t, b.get(r.Header().Get("Location")), e.tr("listeners."+tc.n))
	}
}
func TestListenerUncertainUnreadable(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.StopAfter("CreateListener")
	if c := listenerPost(b, "create", "8888"); c != 200 {
		t.Fatal(c)
	}
	wantBody(t, b.lastRec, e.tr("write.uncertain_unreadable"))
	if e.fake.MethodCount("CreateListener") != 1 {
		t.Fatal("retried")
	}
}
func TestListenerLockCoversReconciliation(t *testing.T) {
	e, b := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	e.fake.DropAfter("CreateListener")
	arrived, release := e.fake.HoldMethod("EnumListener")
	defer release()
	done1 := make(chan int, 1)
	go func() { done1 <- listenerPost(b, "create", "8888") }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no reread")
	}
	done2 := make(chan int, 1)
	started := make(chan struct{})
	go func() { close(started); done2 <- listenerPost(b2, "disable", "8888") }()
	<-started
	select {
	case c := <-done2:
		t.Fatalf("same port write bypassed reconciliation: %d", c)
	case <-time.After(100 * time.Millisecond):
	}
	if e.fake.MethodCount("EnableListener") != 0 {
		t.Fatal("write during reread")
	}
	release()
	if c := <-done1; c != 200 {
		t.Fatal(c)
	}
	if c := <-done2; c != 303 {
		t.Fatal(c)
	}
}
func TestListenerUncertainUnreadableReread(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.DropAfter("CreateListener")
	e.fake.MalformedAfter("EnumListener")
	if c := listenerPost(b, "create", "8888"); c != 200 {
		t.Fatal(c)
	}
	wantBody(t, b.lastRec, e.tr("write.uncertain_unreadable"))
	if e.fake.MethodCount("CreateListener") != 1 || e.fake.MethodCount("EnumListener") != 1 {
		t.Fatal("unexpected retry or missing reread")
	}
}

func TestListenersTableWrapped(t *testing.T) {
	_, b := listenerBrowser(t)
	r := b.get("/server/listeners")
	wantBody(t, r, `class="table-wrap"`, `class="data"`)
}

func TestListenerProtectedRowIsFound(t *testing.T) {
	// The row split of TestListenerProtectedRowHasNoActions must keep matching.
	e, b := listenerBrowser(t)
	e.srv.protectedPort = 5555
	r := b.get("/server/listeners")
	wantBody(t, r, "<td><strong>5555</strong></td>")
}

func TestConfirmDangerButton(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.post("/server/listeners/delete", url.Values{"csrf": {b.sessionCSRF()}, "port": {"992"}})
	wantBody(t, r, `class="btn danger"`)
	if strings.Contains(r.Body.String(), `class="btn primary"`) {
		t.Fatal("delete confirmation must not be primary")
	}
	// A confirmation that is not destructive keeps the primary button.
	w := httptest.NewRecorder()
	e.srv.confirm(w, httptest.NewRequest("GET", "/", nil), ConfirmData{TitleKey: "cipher.title", BodyKey: "cipher.saved", Action: "/server/cipher"})
	wantBody(t, w, `class="btn primary"`)
	if strings.Contains(w.Body.String(), `class="btn danger"`) {
		t.Fatal("non-destructive confirmation must not be danger")
	}
	// Certificate replacement is destructive too.
	v := url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {"x"}, "cn": {"generated.example"}}
	r = b.post("/server/certificate/generate", v)
	wantBody(t, r, `class="btn danger"`)
}
func udpPortsForm(b *browser, ports, orig string) url.Values {
	return url.Values{"csrf": {b.sessionCSRF()}, "ports": {ports}, "orig_ports": {orig}}
}

func TestListenersUDPSave(t *testing.T) {
	const orig = "443,992,1194,5555"
	t.Run("one port", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/listeners/udp", udpPortsForm(b, "1194", orig)), "/server/listeners?notice=listeners.udp_saved")
		if got := e.fake.PortsUDP(); len(got) != 1 || got[0] != 1194 {
			t.Fatal(got)
		}
		for _, want := range []string{`"action":"udp_ports_changed"`, `"method":"SetPortsUDP"`, `"result":"ok"`} {
			if !strings.Contains(e.audit.String(), want) {
				t.Errorf("audit lacks %s", want)
			}
		}
		if strings.Contains(e.audit.String(), "1194") {
			t.Error("a port value is in the audit")
		}
	})
	t.Run("empty list is sent as [] never null", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/listeners/udp", udpPortsForm(b, "", orig)), "/server/listeners?notice=listeners.udp_saved")
		params := string(e.fake.LastParams("SetPortsUDP"))
		if !strings.Contains(params, `"Ports_u32":[]`) || strings.Contains(params, "null") {
			t.Fatal(params)
		}
		if len(e.fake.PortsUDP()) != 0 {
			t.Fatal(e.fake.PortsUDP())
		}
		// The empty list reads back and shows as an empty field.
		r := b.get("/server/listeners")
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, `name="orig_ports" value=""`)
	})
	t.Run("sorted", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/listeners/udp", udpPortsForm(b, "5555 1194", orig)), "/server/listeners?notice=listeners.udp_saved")
		if got := e.fake.PortsUDP(); len(got) != 2 || got[0] != 1194 || got[1] != 5555 {
			t.Fatal(got)
		}
	})
	t.Run("same list is not written", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/listeners/udp", udpPortsForm(b, "5555, 1194 992 443", orig)), "/server/listeners?notice=listeners.udp_unchanged")
		if e.fake.MethodCount("SetPortsUDP") != 0 {
			t.Fatal("a write was made")
		}
	})
	for _, lang := range []string{"en", "it"} {
		for _, tc := range []struct{ in, key string }{
			{"70000", "protocols.ports_bad"}, {"a", "protocols.ports_bad"}, {"1194,1194", "protocols.ports_duplicate"},
		} {
			t.Run(lang+" "+tc.in, func(t *testing.T) {
				e, b := listenerBrowser(t)
				b.cookies[LangCookie] = lang
				r := b.post("/server/listeners/udp", udpPortsForm(b, tc.in, orig))
				if r.Code != 400 {
					t.Fatal(r.Code)
				}
				wantFieldError(t, r, "ports", e.cat.T(lang, tc.key))
				wantBody(t, r, `value="`+tc.in+`"`, `name="orig_ports" value="`+orig+`"`)
				if e.fake.MethodCount("SetPortsUDP") != 0 {
					t.Fatal("a write was made")
				}
			})
		}
	}
	t.Run("too long is not shown again", func(t *testing.T) {
		e, b := listenerBrowser(t)
		long := strings.Repeat("9", 300)
		r := b.post("/server/listeners/udp", udpPortsForm(b, long, orig))
		if r.Code != 400 {
			t.Fatal(r.Code)
		}
		wantFieldError(t, r, "ports", e.tr("protocols.ports_bad"))
		if strings.Contains(r.Body.String(), long) {
			t.Error("the long input is shown again")
		}
	})
	t.Run("malformed form", func(t *testing.T) {
		_, b := listenerBrowser(t)
		f := udpPortsForm(b, "1194", orig)
		f.Del("orig_ports")
		if r := b.post("/server/listeners/udp", f); r.Code != 400 {
			t.Fatal(r.Code)
		}
		f = udpPortsForm(b, "1194", orig)
		f.Add("ports", "5555")
		if r := b.post("/server/listeners/udp", f); r.Code != 400 {
			t.Fatal(r.Code)
		}
	})
}

func TestListenersUDPConflict(t *testing.T) {
	const orig = "443,992,1194,5555"
	e, b := listenerBrowser(t)
	form := udpPortsForm(b, "1194", orig)
	wantRedirect(t, b.post("/server/listeners/udp", form), "/server/listeners?notice=listeners.udp_saved")
	// The same, stale form again, with a different value.
	form.Set("ports", "8000")
	r := b.post("/server/listeners/udp", form)
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `<div class="alert danger" role="alert">`, e.tr("protocols.ports_conflict", "1194"), `name="orig_ports" value="1194"`)
	if e.fake.MethodCount("SetPortsUDP") != 1 {
		t.Fatalf("%d writes", e.fake.MethodCount("SetPortsUDP"))
	}
	if got := e.fake.PortsUDP(); len(got) != 1 || got[0] != 1194 {
		t.Fatal(got)
	}
	// A typed value is not carried over a conflict: the page shows the server's.
	if strings.Contains(r.Body.String(), `value="8000"`) {
		t.Error("stale input shown")
	}
}

func TestListenersUDPUncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.StopAfter("SetPortsUDP")
	r := b.post("/server/listeners/udp", udpPortsForm(b, "1194", "443,992,1194,5555"))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("write.uncertain"))
	if e.fake.MethodCount("SetPortsUDP") != 1 || !strings.Contains(e.audit.String(), `"action":"udp_ports_changed"`) {
		t.Fatal("retry or audit")
	}
	// The connection drops after the write is applied: the reread works and
	// the page says what the ports are now.
	for _, tc := range []struct{ name, ports, shown string }{{"one port", "1194", "1194"}, {"empty", "", ""}} {
		t.Run("reconciled, "+tc.name, func(t *testing.T) {
			for _, lang := range []string{"en", "it"} {
				e, b := listenerBrowser(t)
				b.cookies[LangCookie] = lang
				e.fake.DropAfter("SetPortsUDP")
				r := b.post("/server/listeners/udp", udpPortsForm(b, tc.ports, "443,992,1194,5555"))
				if r.Code != 200 {
					t.Fatal(r.Code)
				}
				shown := tc.shown
				if shown == "" {
					shown = e.cat.T(lang, "protocols.ports_none")
				}
				wantBody(t, r, e.cat.T(lang, "write.uncertain"), e.cat.T(lang, "protocols.ports_current", shown))
				if e.fake.MethodCount("SetPortsUDP") != 1 {
					t.Fatal("retry")
				}
			}
		})
	}
}

func TestListenersUDPKeepsSubmittedOrig(t *testing.T) {
	const orig = "443,992,1194,5555"
	e, b := listenerBrowser(t)
	if _, err := e.srv.d.API.SetPortsUDP(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.UDPPorts{Ports: []uint32{8000}}); err != nil {
		t.Fatal(err)
	}
	r := b.post("/server/listeners/udp", udpPortsForm(b, "70000", orig))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `name="orig_ports" value="`+orig+`"`)
	r = b.post("/server/listeners/udp", udpPortsForm(b, "1194", orig))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	if got := e.fake.PortsUDP(); len(got) != 1 || got[0] != 8000 {
		t.Fatal(got)
	}
	t.Run("malformed orig", func(t *testing.T) {
		for _, bad := range []string{"a", "1194\n", strings.Repeat("1,", 200)} {
			if r := b.post("/server/listeners/udp", udpPortsForm(b, "1194", bad)); r.Code != 400 {
				t.Errorf("%q: %d", bad, r.Code)
			}
		}
	})
}

// setUDPUsers sets on the fake whether OpenVPN and WireGuard are on and the
// UDP port list, as the Listeners page reads them.
func setUDPUsers(t *testing.T, e *env, openVPN, wireGuard bool, ports []uint32) {
	t.Helper()
	cred, ctx := rpc.Credential{Password: adminPassword}, context.Background()
	if _, err := e.srv.d.API.SetOpenVpnSstpConfig(ctx, cred, rpcapi.OpenVpnSstpConfig{EnableOpenVPN: openVPN, EnableSSTP: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.d.API.SetProtoOptions(ctx, cred, softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewBoolOption("Enabled", wireGuard)})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.d.API.SetPortsUDP(ctx, cred, rpcapi.UDPPorts{Ports: ports}); err != nil {
		t.Fatal(err)
	}
}

// The Listeners page has two cards, TCP and UDP; the UDP one carries the
// port form that was on the Protocols page.
func TestListenersUDPCard(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			r := b.get("/server/listeners")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r,
				"<h1>"+e.cat.T(lang, "listeners.title")+"</h1>", "<h2>TCP</h2>", "<h2>UDP</h2>",
				`action="/server/listeners/create"`, `action="/server/listeners/udp"`,
				`name="orig_ports" value="443,992,1194,5555"`, `value="443,992,1194,5555"`,
				e.cat.T(lang, "protocols.ports_hint"), e.cat.T(lang, "listeners.udp_used_both"))
			// The field is described by the "used by" line and its hint.
			wantBody(t, r, `<p id="ports-u">`+e.cat.T(lang, "listeners.udp_used_both")+`</p>`)
			if !strings.Contains(inputTag(t, r.Body.String(), "ports"), `aria-describedby="ports-u ports-h"`) {
				t.Error("the ports field is not described by the used-by line and its hint")
			}
		})
	}
	// The page name is not "TCP listeners" any more.
	e, b := listenerBrowser(t)
	if got := e.tr("listeners.title"); strings.Contains(got, "TCP") {
		t.Errorf("listeners.title = %q", got)
	}
	b.cookies[LangCookie] = "it"
	if strings.Contains(b.get("/server/listeners").Body.String(), "<h1>Listener TCP</h1>") {
		t.Error("the Italian title still says TCP")
	}
}

// The UDP card says which protocols use the ports now (spec §4).
func TestListenersUDPUsedBy(t *testing.T) {
	keys := []string{"listeners.udp_used_both", "listeners.udp_used_openvpn", "listeners.udp_used_wireguard", "listeners.udp_used_none", "listeners.udp_empty"}
	for _, tc := range []struct {
		name               string
		openVPN, wireGuard bool
		ports              []uint32
		want               string
	}{
		{"both", true, true, []uint32{1194}, "listeners.udp_used_both"},
		{"openvpn", true, false, []uint32{1194}, "listeners.udp_used_openvpn"},
		{"wireguard", false, true, []uint32{51820}, "listeners.udp_used_wireguard"},
		{"none on", false, false, []uint32{1194}, "listeners.udp_used_none"},
		{"empty list, both on", true, true, []uint32{}, "listeners.udp_empty"},
		{"empty list, both off", false, false, []uint32{}, "listeners.udp_empty"},
	} {
		for _, lang := range []string{"en", "it"} {
			t.Run(tc.name+" "+lang, func(t *testing.T) {
				e, b := listenerBrowser(t)
				b.cookies[LangCookie] = lang
				setUDPUsers(t, e, tc.openVPN, tc.wireGuard, tc.ports)
				r := b.get("/server/listeners")
				if r.Code != 200 {
					t.Fatal(r.Code)
				}
				wantBody(t, r, e.cat.T(lang, tc.want))
				for _, k := range keys {
					if k != tc.want && strings.Contains(r.Body.String(), e.cat.T(lang, k)) {
						t.Errorf("the page also says %s", k)
					}
				}
			})
		}
	}
}

// OpenVPN and WireGuard both on, on a list that is not empty: the UDP card
// warns that SoftEther sometimes takes a WireGuard client for OpenVPN (bead
// r3s; test/integration/wireguard_openvpn_test.go).
func TestListenersUDPShared(t *testing.T) {
	for _, tc := range []struct {
		name               string
		openVPN, wireGuard bool
		ports              []uint32
		want               bool
	}{
		{"both", true, true, []uint32{1194, 51820}, true},
		{"openvpn", true, false, []uint32{1194}, false},
		{"wireguard", false, true, []uint32{51820}, false},
		{"none on", false, false, []uint32{1194}, false},
		{"empty list, both on", true, true, []uint32{}, false},
	} {
		for _, lang := range []string{"en", "it"} {
			t.Run(tc.name+" "+lang, func(t *testing.T) {
				e, b := listenerBrowser(t)
				b.cookies[LangCookie] = lang
				setUDPUsers(t, e, tc.openVPN, tc.wireGuard, tc.ports)
				r := b.get("/server/listeners")
				if r.Code != 200 {
					t.Fatal(r.Code)
				}
				text := e.cat.T(lang, "listeners.udp_shared")
				body := r.Body.String()
				if got := strings.Contains(body, text); got != tc.want {
					t.Fatalf("warning shown %v, want %v", got, tc.want)
				}
				if !tc.want {
					return
				}
				// In the UDP card, as a warning, before its form field.
				card := body[strings.Index(body, `action="/server/listeners/udp"`):]
				if !strings.Contains(card, `<div class="alert warn" role="status">`) || strings.Index(card, text) > strings.Index(card, `id="ports"`) {
					t.Errorf("the warning is not a warning of the UDP card before the field:\n%s", card)
				}
				// With the way to OpenVPN's switch.
				if !strings.Contains(card, text+`</p><div class="actions"><a class="btn" href="/server/protocols">`+e.cat.T(lang, "wireguard.open_protocols")+`</a>`) {
					t.Errorf("the warning has no button to the Protocols page:\n%s", card)
				}
			})
		}
	}
}

func TestListenersUDPNotices(t *testing.T) {
	for _, n := range []string{"listeners.udp_saved", "listeners.udp_unchanged"} {
		for _, lang := range []string{"en", "it"} {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			wantBody(t, b.get("/server/listeners?notice="+n), `<div class="alert ok" role="status">`, e.cat.T(lang, n))
		}
	}
}

// A field error shows the whole Listeners page again: the TCP card too.
func TestListenersUDPFieldErrorKeepsTCPCard(t *testing.T) {
	_, b := listenerBrowser(t)
	r := b.post("/server/listeners/udp", udpPortsForm(b, "70000", "443,992,1194,5555"))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `action="/server/listeners/create"`, "<td><strong>992</strong></td>", `action="/server/listeners/udp"`)
}

func TestListenersUDPRequiresCSRFSessionAndRole(t *testing.T) {
	e, b := listenerBrowser(t)
	f := udpPortsForm(b, "1194", "443,992,1194,5555")
	f.Del("csrf")
	if r := b.post("/server/listeners/udp", f); r.Code != 403 {
		t.Fatal("csrf", r.Code)
	}
	if r := e.browser().post("/server/listeners/udp", f); r.Code != 303 || r.Header().Get("Location") != "/login" {
		t.Fatal("unauthenticated", r.Code)
	}
	sess, _ := e.srv.d.Sessions.Get(b.cookies[SessionCookie])
	sess.Cred.Username = "hub"
	sess = e.srv.d.Sessions.Create(sess.Cred, "en")
	b.cookies[SessionCookie] = sess.ID
	if r := b.post("/server/listeners/udp", udpPortsForm(b, "1194", "443,992,1194,5555")); r.Code != 403 {
		t.Fatal("role", r.Code)
	}
	if e.fake.MethodCount("SetPortsUDP") != 0 {
		t.Fatal("a write was made")
	}
}

// The Listeners page fails closed with an invalid endpoint; so does its UDP
// form, which shows that page again on an error.
func TestListenersUDPInvalidEndpointFailsClosed(t *testing.T) {
	e, b := listenerBrowser(t)
	e.srv.d.Cfg.SoftEtherURL = "https://host:0"
	e.srv = NewServer(e.srv.d)
	e.srv.ProbeOnce(context.Background())
	if r := b.post("/server/listeners/udp", udpPortsForm(b, "1194", "443,992,1194,5555")); r.Code != 503 {
		t.Fatal(r.Code)
	}
	if e.fake.MethodCount("SetPortsUDP") != 0 {
		t.Fatal("a write was made")
	}
}

// The form left the Protocols page: its old route is gone.
func TestProtocolsPortsRouteGone(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.post("/server/protocols/ports", udpPortsForm(b, "1194", "443,992,1194,5555"))
	if r.Code != 404 && r.Code != 405 {
		t.Fatal(r.Code)
	}
	if e.fake.MethodCount("SetPortsUDP") != 0 {
		t.Fatal("a write was made")
	}
}

// The Listeners page is the recovery tool: a failed read of the UDP card
// (OpenVPN, WireGuard, UDP ports) leaves the TCP card working and says so in
// the UDP card, which has no form then.
func TestListenersUDPReadFailureKeepsTCP(t *testing.T) {
	for _, tc := range []struct {
		name, method string
		arm          func(e *env)
	}{
		{"openvpn refused", "GetOpenVpnSstpConfig", func(e *env) { e.fake.RefuseOnce("GetOpenVpnSstpConfig", 38) }},
		{"wireguard refused", "GetProtoOptions", func(e *env) { e.fake.RefuseOnce("GetProtoOptions", 38) }},
		{"wireguard malformed", "GetProtoOptions", func(e *env) {
			raw := softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewBoolOption("Enabled", true)})
			raw.Type = nil // parallel arrays of different lengths
			e.fake.SetProtoOptionsRaw("WireGuard", raw)
		}},
		{"ports refused", "GetPortsUDP", func(e *env) { e.fake.RefuseOnce("GetPortsUDP", 38) }},
		{"ports malformed", "GetPortsUDP", func(e *env) { e.fake.MalformedAfter("GetPortsUDP") }},
	} {
		for _, lang := range []string{"en", "it"} {
			t.Run(tc.name+" "+lang, func(t *testing.T) {
				e, b := listenerBrowser(t)
				b.cookies[LangCookie] = lang
				tc.arm(e)
				r := b.get("/server/listeners")
				if r.Code != 200 {
					t.Fatalf("%d\n%s", r.Code, r.Body.String())
				}
				wantBody(t, r, "<td><strong>992</strong></td>", `action="/server/listeners/create"`, `action="/server/listeners/disable"`,
					"<h2>UDP</h2>", `<div class="alert danger" role="alert">`, e.cat.T(lang, "listeners.udp_read_failed", tc.method))
				for _, absent := range []string{`action="/server/listeners/udp"`, `name="ports"`, `id="ports-u"`} {
					if strings.Contains(r.Body.String(), absent) {
						t.Errorf("page has %q", absent)
					}
				}
			})
		}
	}
	// A TCP action shown again with its error keeps working too.
	t.Run("tcp action re-render", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("GetPortsUDP", 38)
		if c := listenerPost(b, "create", "0"); c != 400 {
			t.Fatal(c)
		}
		wantBody(t, b.lastRec, e.tr("listeners.bad_port"), "<td><strong>992</strong></td>", e.tr("listeners.udp_read_failed", "GetPortsUDP"))
	})
	// The UDP form needs the current list (orig_ports): its POST still fails
	// as a whole.
	t.Run("udp post", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("GetPortsUDP", 38)
		r := b.post("/server/listeners/udp", udpPortsForm(b, "1194", "443,992,1194,5555"))
		if r.Code != 502 {
			t.Fatal(r.Code)
		}
		if e.fake.MethodCount("SetPortsUDP") != 0 {
			t.Fatal("a write was made")
		}
	})
}

// An authentication failure of a UDP card read is not shown in the card: it
// ends the session as on any page.
func TestListenersUDPReadUnauthorized(t *testing.T) {
	e, b := listenerBrowser(t)
	arrived, release := e.fake.HoldMethod("EnumListener")
	defer release()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- b.get("/server/listeners") }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no EnumListener")
	}
	e.fake.SetPassword("changed elsewhere")
	release()
	r := <-done
	wantRedirect(t, r, "/login?notice="+noticeSessionExpired)
	if !strings.Contains(e.audit.String(), `"action":"session_expired_unauthorized"`) {
		t.Error("no session_expired_unauthorized audit")
	}
}
