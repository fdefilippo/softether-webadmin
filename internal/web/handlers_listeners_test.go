// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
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
