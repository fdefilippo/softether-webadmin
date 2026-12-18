// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// internetEnv is a server administrator's browser and a Virtual Hub
// Administrator's on the fake, with a short wait for the restart.
func internetEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = propsEnv(t)
	fastRestart(e, 5*time.Second)
	return e, server, hub
}

// internetExternal is the line of the services that contact external
// servers.
func internetExternal(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<p id="external">(.*?)</p>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no line of the external services:\n%s", body)
	}
	return m[1]
}

// internetSwitch is the checkbox name of the Panoramica form, "" if absent.
func internetSwitch(body, name string) string {
	return regexp.MustCompile(`<input class="switch" type="checkbox"[^>]* name="` + name + `"[^>]*>`).FindString(body)
}

// internetPost posts the switches of the Panoramica with b's CSRF token; a
// name given twice is sent twice.
func internetPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	f := url.Values{"csrf": {b.sessionCSRF()}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return b.post(internetPath, f)
}

// internetConfirm posts the confirmation of the change, as its page does.
func internetConfirm(b *browser, kv ...string) *httptest.ResponseRecorder {
	f := url.Values{"csrf": {b.sessionCSRF()}, "confirm": {"yes"}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return b.post(internetPath+"/apply", f)
}

// turnNattOff turns NAT traversal off in the fake's configuration, as a
// change with a restart does.
func turnNattOff(t *testing.T, e *env, b *browser) {
	t.Helper()
	sess, ok := e.srv.d.Sessions.Get(b.cookies[SessionCookie])
	if !ok {
		t.Fatal("no session")
	}
	if res, err := runEdits(e, sess, nil, editNattOff); err != nil || res.Outcome != editDone {
		t.Fatalf("NAT traversal not turned off: %+v %v", res, err)
	}
}

func TestInternetPage(t *testing.T) {
	t.Run("new server", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := server.get(internetPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		// The menu item, after Protocols.
		item := `<a href="/server/internet" aria-current="page"><svg`
		if !strings.Contains(body, item) {
			t.Fatal("menu item missing or not current")
		}
		if p, i, l := strings.Index(body, `<a href="/server/protocols"`), strings.Index(body, item), strings.Index(body, `<a href="/server/log"`); p < 0 || p > i || i > l {
			t.Errorf("menu item not right after Protocols: %d %d %d", p, i, l)
		}
		wantBody(t, r, e.tr("nav.internet"))
		nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
		if strings.Count(nav, "<a ") != 4 ||
			!strings.Contains(nav, `href="/server/internet" aria-current="page">`+e.tr("internet.tab_overview")) ||
			!strings.Contains(nav, `href="/server/internet/ddns">`+e.tr("internet.tab_ddns")) ||
			!strings.Contains(nav, `href="/server/internet/azure">`+e.tr("internet.tab_azure")) ||
			!strings.Contains(nav, `href="/server/internet/keep">`+e.tr("internet.tab_keep")) {
			t.Errorf("tabs:\n%s", nav)
		}
		ext := internetExternal(t, body)
		if !strings.Contains(ext, "Dynamic DNS") || !strings.Contains(ext, "NAT Traversal") || strings.Contains(ext, "VPN Azure") || strings.Contains(ext, "Keep Alive") {
			t.Errorf("external services: %s", ext)
		}
		if strings.Contains(ext, e.tr("internet.external_none")) {
			t.Errorf("external services: %s", ext)
		}
		for _, name := range []string{"ddns", "natt"} {
			if sw := internetSwitch(body, name); !strings.Contains(sw, `value="on"`) || !strings.Contains(sw, " checked") {
				t.Errorf("switch %s: %q", name, sw)
			}
		}
		if !strings.Contains(body, `<form method="post" action="/server/internet">`) {
			t.Error("no form of the switches")
		}
		wantBody(t, r, e.fake.DDnsHostname()+".softether.net", e.tr("internet.restart_note"), e.tr("internet.apply"),
			e.tr("internet.azure_off"), e.tr("internet.keep_off"))
		if strings.Contains(body, e.tr("internet.config_unreadable")) || strings.Contains(body, e.tr("internet.natt_cluster")) {
			t.Error("warning on a new server")
		}
	})

	// The names of the services and the sentence of the hostname are catalog
	// texts, not Go or template literals: in the overview and in the VPN
	// Azure and Keep Alive tabs.
	t.Run("names and sentences come from the catalog", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		fqdn := e.fake.DDnsHostname() + ".softether.net"
		for _, lang := range []string{"en", "it"} {
			hdr := map[string]string{"Accept-Language": lang}
			onHost := strings.TrimSuffix(e.trLang(lang, "internet.on_host", "\x00"), "\x00") // the text before the host
			r := server.do("GET", internetPath, nil, hdr)
			wantBody(t, r, `<html lang="`+lang+`">`,
				"<strong>"+e.trLang(lang, "internet.svc_ddns")+"</strong>", "<strong>"+e.trLang(lang, "internet.svc_natt")+"</strong>",
				"<strong>"+e.trLang(lang, "internet.svc_azure")+"</strong>", "<strong>"+e.trLang(lang, "internet.svc_keep_name")+"</strong>",
				onHost+"<code><bdi>"+fqdn+"</bdi></code>")
			if strings.Contains(r.Body.String(), "!internet.") {
				t.Errorf("%s: a catalog key is missing", lang)
			}
			for _, tab := range []string{"/azure", "/keep"} {
				r := server.do("GET", internetPath+tab, nil, hdr)
				key := map[string]string{"/azure": "internet.svc_azure", "/keep": "internet.svc_keep_name"}[tab]
				wantBody(t, r, "<h2>"+e.trLang(lang, key)+"</h2>")
			}
		}
	})

	t.Run("nothing external", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetDDnsEnabled(false)
		turnNattOff(t, e, server)
		r := server.get(internetPath)
		body := r.Body.String()
		ext := internetExternal(t, body)
		if !strings.Contains(ext, e.tr("internet.external_none")) || strings.Contains(ext, "Dynamic DNS") || strings.Contains(ext, "NAT Traversal") {
			t.Errorf("external services: %s", ext)
		}
		for _, name := range []string{"ddns", "natt"} {
			if sw := internetSwitch(body, name); sw == "" || strings.Contains(sw, " checked") {
				t.Errorf("switch %s: %q", name, sw)
			}
		}
		// Without DDNS there is no VPN Azure.
		wantBody(t, r, e.tr("internet.azure_absent"))
	})

	t.Run("keep-alive and azure on", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		cred := rpc.Credential{Password: adminPassword}
		if _, err := e.srv.d.API.SetKeep(context.Background(), cred, rpcapi.Keep{UseKeepConnect: true, KeepConnectHost: "keep.example.net", KeepConnectPort: 80, KeepConnectProtocol: rpcapi.KeepAliveProtocolTCP, KeepConnectInterval: 50}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.d.API.SetAzureStatus(context.Background(), cred, rpcapi.AzureStatus{IsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		r := server.get(internetPath)
		ext := internetExternal(t, r.Body.String())
		for _, w := range []string{"Dynamic DNS", "NAT Traversal", "VPN Azure", "Keep Alive", "<bdi>keep.example.net</bdi>"} {
			if !strings.Contains(ext, w) {
				t.Errorf("external services lack %q: %s", w, ext)
			}
		}
		wantBody(t, r, e.tr("internet.azure_connected"))
	})

	t.Run("cluster controller", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		r := server.get(internetPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		if internetSwitch(body, "natt") != "" {
			t.Error("a NAT traversal switch on a cluster controller")
		}
		if internetSwitch(body, "ddns") == "" {
			t.Error("no DDNS switch")
		}
		wantBody(t, r, e.tr("internet.natt_cluster"))
		if strings.Contains(internetExternal(t, body), "NAT Traversal") {
			t.Error("NAT traversal listed on a cluster controller")
		}
	})

	t.Run("configuration unreadable", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.ReplyOnce("GetConfig", rpcapi.Config{FileName: "$vpn_server.config", FileData: []byte("hello\r\n")})
		r := server.get(internetPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		if internetSwitch(body, "ddns") != "" || internetSwitch(body, "natt") != "" || strings.Contains(body, `action="/server/internet"`) {
			t.Error("switches without a readable configuration")
		}
		wantBody(t, r, e.tr("internet.config_unreadable"), e.fake.DDnsHostname()+".softether.net", e.tr("internet.azure_off"), e.tr("internet.keep_off"))
		if ext := internetExternal(t, body); !strings.Contains(ext, "Dynamic DNS") {
			t.Errorf("external services: %s", ext)
		}
	})

	// NAT traversal is in the file only: unread, it may be on, and the line
	// must not say that nothing contacts external servers.
	t.Run("configuration unreadable, DDNS off", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetDDnsEnabled(false)
		e.fake.ReplyOnce("GetConfig", rpcapi.Config{FileName: "$vpn_server.config", FileData: []byte("hello\r\n")})
		r := server.get(internetPath)
		ext := internetExternal(t, r.Body.String())
		if strings.Contains(ext, e.tr("internet.external_none")) || !strings.Contains(ext, e.tr("internet.svc_natt_unknown")) {
			t.Errorf("external services: %s", ext)
		}
	})

	t.Run("notice", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := server.get(withNotice(internetPath, "internet.outcome.not_applied"))
		if !strings.Contains(r.Body.String(), `<div class="alert warn" role="status">`) {
			t.Error("the notice is not a warning")
		}
		wantBody(t, r, e.tr("internet.outcome.not_applied"))
		r = server.get(withNotice(internetPath, "error.forbidden"))
		if strings.Contains(r.Body.String(), e.tr("error.forbidden")) {
			t.Error("a notice that is not the page's is shown")
		}
	})

	t.Run("hub admin", func(t *testing.T) {
		_, _, hub := internetEnv(t)
		if r := hub.get(internetPath); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
	})
}

func TestInternetApply(t *testing.T) {
	t.Run("unchanged", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, internetPost(server, "ddns", "on", "natt", "on"), withNotice(internetPath, "internet.unchanged"))
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
		r := server.get(withNotice(internetPath, "internet.unchanged"))
		wantBody(t, r, e.tr("internet.unchanged"))
	})

	t.Run("bad form", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		for _, kv := range [][]string{
			{"ddns", "on", "ddns", "on", "natt", "on"},
			{"ddns", "yes", "natt", "on"},
			{"ddns", "on", "natt", ""},
		} {
			if r := internetPost(server, kv...); r.Code != http.StatusBadRequest {
				t.Errorf("%v: code %d", kv, r.Code)
			}
		}
		for _, kv := range [][]string{
			{"ddns", "off", "ddns", "off"},
			{"ddns", "no"},
			{},
		} {
			if r := internetConfirm(server, kv...); r.Code != http.StatusBadRequest {
				t.Errorf("confirm %v: code %d", kv, r.Code)
			}
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
	})

	t.Run("confirmation", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		host := e.fake.DDnsHostname() + ".softether.net"
		r := internetPost(server)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		if !strings.Contains(body, `action="/server/internet/apply"`) {
			t.Fatalf("not the confirmation:\n%s", body)
		}
		for _, f := range []string{`name="ddns" value="off"`, `name="natt" value="off"`} {
			if !strings.Contains(body, f) {
				t.Errorf("no hidden field %s", f)
			}
		}
		on, off := e.tr("internet.on"), e.tr("internet.off")
		wantBody(t, r, e.tr("internet.confirm_title"), e.tr("internet.confirm_restart"),
			e.tr("internet.change", "Dynamic DNS", on, off), e.tr("internet.change", "NAT Traversal", on, off),
			e.tr("internet.ddns_off_hostname", isolate(host)), e.tr("internet.ddns_off_proxy"), e.tr("internet.ddns_off_azure"),
			e.tr("internet.confirm_backup"), e.tr("internet.download"), e.tr("internet.confirm_submit"))
		if !strings.Contains(body, `<a href="/server/config/download">`) || !strings.Contains(body, `class="btn danger"`) {
			t.Error("no download link or not a dangerous confirmation")
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}

		// NAT traversal alone: no warning about the DDNS.
		r = internetPost(server, "ddns", "on")
		body = r.Body.String()
		if !strings.Contains(body, `name="natt" value="off"`) || strings.Contains(body, `name="ddns"`) {
			t.Errorf("hidden fields of NAT traversal alone:\n%s", body)
		}
		if strings.Contains(body, e.tr("internet.ddns_off_proxy")) {
			t.Error("DDNS warning when the DDNS does not change")
		}
	})

	t.Run("refused without a copy", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := internetConfirm(server, "ddns", "off", "natt", "off")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.need_backup"))

		downloadConfig(t, server)
		e.fake.BumpConfigRevision()
		r = internetConfirm(server, "ddns", "off", "natt", "off")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.backup_stale"))
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
		if !e.fake.DDnsEnabled() || !e.fake.NatTraversal() {
			t.Error("the server changed")
		}
		if got := configAudit(e, "internet_services_set"); len(got) != 0 {
			t.Errorf("audit %q", got)
		}
	})

	t.Run("done", func(t *testing.T) {
		e, server, hub := internetEnv(t)
		other := e.browser()
		other.mustLogin(adminPassword)
		downloadConfig(t, server)
		wantRedirect(t, internetConfirm(server, "ddns", "off", "natt", "off"), withNotice(internetPath, "internet.outcome.done"))
		if e.fake.DDnsEnabled() || e.fake.NatTraversal() {
			t.Errorf("DDNS %v, NAT traversal %v", e.fake.DDnsEnabled(), e.fake.NatTraversal())
		}
		if n, rs := e.fake.MethodCount("SetConfig"), e.fake.Restarts(); n != 1 || rs != 1 {
			t.Errorf("%d SetConfig, %d restarts", n, rs)
		}
		got := configAudit(e, "internet_services_set")
		if len(got) != 1 {
			t.Fatalf("audit %q", got)
		}
		for _, w := range []string{`"method":"SetConfig"`, `"detail":"ddns:on->off,natt:on->off"`, `"result":"done"`, `"role":"` + roleServerAdmin + `"`} {
			if !strings.Contains(got[0], w) {
				t.Errorf("audit %s lacks %s", got[0], w)
			}
		}
		if !sessionLive(e, server) || !sessionLive(e, other) || !sessionLive(e, hub) {
			t.Error("a session of the panel was closed")
		}
		r := server.get(withNotice(internetPath, "internet.outcome.done"))
		wantBody(t, r, e.tr("internet.outcome.done"))
		if ext := internetExternal(t, r.Body.String()); !strings.Contains(ext, e.tr("internet.external_none")) {
			t.Errorf("external services: %s", ext)
		}

		// The copy was of the configuration before the change.
		if r := internetConfirm(server, "ddns", "on", "natt", "on"); r.Code != http.StatusConflict {
			t.Errorf("a second change with the same copy: code %d", r.Code)
		}
		downloadConfig(t, server)
		wantRedirect(t, internetConfirm(server, "ddns", "on", "natt", "on"), withNotice(internetPath, "internet.outcome.done"))
		if !e.fake.DDnsEnabled() || !e.fake.NatTraversal() {
			t.Errorf("DDNS %v, NAT traversal %v", e.fake.DDnsEnabled(), e.fake.NatTraversal())
		}
		got = configAudit(e, "internet_services_set")
		if len(got) != 2 || !strings.Contains(got[1], `"detail":"ddns:off->on,natt:off->on"`) || !strings.Contains(got[1], `"result":"done"`) {
			t.Errorf("audit %q", got)
		}
	})

	// The configuration says DDNS on, the restarted server has no DDNS
	// (b_support_ddns): not applied.
	t.Run("caps disagree", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetDDnsEnabled(false)
		e.fake.SetCaps("b_support_ddns", 0)
		downloadConfig(t, server)
		wantRedirect(t, internetConfirm(server, "ddns", "on"), withNotice(internetPath, "internet.outcome.not_applied"))
		got := configAudit(e, "internet_services_set")
		if len(got) != 1 || !strings.Contains(got[0], `"detail":"ddns:off->on"`) || !strings.Contains(got[0], `"result":"not_applied"`) {
			t.Errorf("audit %q", got)
		}
	})

	t.Run("refused", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		downloadConfig(t, server)
		e.fake.RefuseOnce("SetConfig", 9)
		r := internetConfirm(server, "natt", "off")
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.outcome.failed"), e.tr("error.api", 9))
		got := configAudit(e, "internet_services_set")
		if len(got) != 1 || !strings.Contains(got[0], `"detail":"natt:on->off"`) || !strings.Contains(got[0], `"result":"failed"`) {
			t.Errorf("audit %q", got)
		}
		if !e.fake.NatTraversal() || e.fake.Restarts() != 0 {
			t.Error("the server changed")
		}
	})

	t.Run("configuration unreadable", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.ReplyOnce("GetConfig", rpcapi.Config{FileName: "$vpn_server.config", FileData: []byte("hello\r\n")})
		r := internetPost(server)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.config_unreadable"))
	})

	// The restarted server keeps the ConfigRevision of the file: a change
	// by one session leaves no other session's copy valid.
	t.Run("another session's change", func(t *testing.T) {
		e, a, _ := internetEnv(t)
		b := e.browser()
		b.mustLogin(adminPassword)
		downloadConfig(t, a)
		downloadConfig(t, b)
		wantRedirect(t, internetConfirm(b, "natt", "off"), withNotice(internetPath, "internet.outcome.done"))
		r := internetConfirm(a, "ddns", "off")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.need_backup"))
		if !e.fake.DDnsEnabled() || e.fake.Restarts() != 1 {
			t.Error("the server changed again")
		}
	})

	t.Run("restore after another session's change", func(t *testing.T) {
		e, a, _ := internetEnv(t)
		b := e.browser()
		b.mustLogin(adminPassword)
		sum := readyRestore(t, e, a, downloadConfig(t, a))
		downloadConfig(t, b)
		wantRedirect(t, internetConfirm(b, "natt", "off"), withNotice(internetPath, "internet.outcome.done"))
		if p, ok := pendingOf(e, a); !ok || p.BackupDone() {
			t.Fatalf("restore %+v %v", p, ok)
		}
		r := a.post("/server/config/restore/apply", applyForm(a, sum))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.need_backup"))
		if n := e.fake.MethodCount("SetConfig"); n != 1 {
			t.Errorf("%d SetConfig", n)
		}
	})

	t.Run("unverified", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		fastRestart(e, 300*time.Millisecond)
		release := make(chan struct{})
		defer close(release)
		e.fake.OnRestart(func() { <-release })
		downloadConfig(t, server)
		wantRedirect(t, internetConfirm(server, "natt", "off"), withNotice(internetPath, "internet.outcome.unverified"))
		got := configAudit(e, "internet_services_set")
		if len(got) != 1 || !strings.Contains(got[0], `"detail":"natt:on->off"`) || !strings.Contains(got[0], `"result":"unverified"`) {
			t.Errorf("audit %q", got)
		}
		if !sessionLive(e, server) {
			t.Error("the session was closed")
		}
	})

	// SetConfig refused other than by SoftEther: the password changed while
	// the change was under way. The attempt is recorded, then failRPC ends
	// the session.
	t.Run("refused unauthorized", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		downloadConfig(t, server)
		arrived, release := e.fake.HoldMethod("GetServerStatus")
		go func() {
			<-arrived
			e.fake.SetPassword("another-password")
			release()
		}()
		internetConfirm(server, "natt", "off")
		log := e.audit.String()
		set, expired := strings.Index(log, `"action":"internet_services_set"`), strings.Index(log, `"action":"session_expired_unauthorized"`)
		if set < 0 || expired < 0 || set > expired {
			t.Fatalf("audit order %d %d\n%s", set, expired, log)
		}
		got := configAudit(e, "internet_services_set")
		if len(got) != 1 || !strings.Contains(got[0], `"result":"failed"`) {
			t.Errorf("audit %q", got)
		}
		if sessionLive(e, server) {
			t.Error("the session survived a password it no longer holds")
		}
		if n := e.fake.MethodCount("SetConfig"); n != 1 {
			t.Errorf("%d SetConfig", n)
		}
	})

	// The three ways the restarted server can turn out not to take the
	// session's password (the restart's wait, the reread of the
	// configuration, b_support_ddns) all end the session after the change is
	// recorded with the outcome that is known: unverified for the first two.
	// A session that already holds another password is left alone (not
	// tested here: expireSession's own tests cover it).
	t.Run("restarted server refuses the password", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		downloadConfig(t, server)
		e.fake.OnRestart(func() { e.fake.SetPassword("another-password") })
		r := internetConfirm(server, "natt", "off")
		wantRedirect(t, r, "/login?notice="+noticeSessionExpired)
		if sessionLive(e, server) {
			t.Error("the session survived a password the restarted server refuses")
		}
		got := configAudit(e, "internet_services_set")
		if len(got) != 1 || !strings.Contains(got[0], `"result":"unverified"`) {
			t.Errorf("audit %q", got)
		}
		if !strings.Contains(e.audit.String(), `"action":"session_expired_unauthorized"`) || !strings.Contains(e.audit.String(), `"method":"GetServerStatus"`) {
			t.Errorf("no audit of the session that ended\n%s", e.audit.String())
		}
	})

	t.Run("reread of the configuration unauthorized", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		downloadConfig(t, server)
		// The first answer of the restarted server to GetServerStatus is held
		// after its authentication; the password changes there, so the status
		// shows the restart and the reread that follows is refused with 401.
		e.fake.OnRestart(func() {
			arrived, release := e.fake.HoldMethod("GetServerStatus")
			go func() {
				<-arrived
				e.fake.SetPassword("another-password")
				release()
			}()
		})
		r := internetConfirm(server, "natt", "off")
		wantRedirect(t, r, "/login?notice="+noticeSessionExpired)
		if sessionLive(e, server) {
			t.Error("the session survived a password the restarted server refuses")
		}
		got := configAudit(e, "internet_services_set")
		if len(got) != 1 || !strings.Contains(got[0], `"result":"unverified"`) {
			t.Errorf("audit %q", got)
		}
		if !strings.Contains(e.audit.String(), `"action":"session_expired_unauthorized"`) || !strings.Contains(e.audit.String(), `"method":"GetConfig"`) {
			t.Errorf("no audit of the session that ended\n%s", e.audit.String())
		}
	})

	// The change is done and verified, then b_support_ddns is read with a
	// password the server no longer accepts: the change is recorded as done
	// and the session ends, as for any other read.
	t.Run("caps unauthorized", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		downloadConfig(t, server)
		// Hold the second GetConfig of the request, the reread of the
		// restarted server, and change the password there: the caps read
		// that follows is refused with 401.
		first, releaseFirst := e.fake.HoldMethod("GetConfig")
		go func() {
			<-first
			second, releaseSecond := e.fake.HoldMethod("GetConfig") // releases the first
			releaseFirst()
			<-second
			e.fake.SetPassword("another-password")
			releaseSecond()
		}()
		r := internetConfirm(server, "ddns", "off")
		wantRedirect(t, r, "/login?notice="+noticeSessionExpired)
		if sessionLive(e, server) {
			t.Error("the session survived a password it no longer holds")
		}
		if e.fake.DDnsEnabled() {
			t.Error("the change did not happen")
		}
		if n := e.fake.MethodCount("GetCaps"); n != 1 {
			t.Errorf("%d GetCaps, want 1", n)
		}
		log := e.audit.String()
		set, expired := strings.Index(log, `"action":"internet_services_set"`), strings.Index(log, `"action":"session_expired_unauthorized"`)
		if set < 0 || expired < 0 || set > expired {
			t.Fatalf("audit order %d %d\n%s", set, expired, log)
		}
		got := configAudit(e, "internet_services_set")
		if len(got) != 1 || !strings.Contains(got[0], `"detail":"ddns:on->off"`) || !strings.Contains(got[0], `"result":"done"`) {
			t.Errorf("audit %q", got)
		}
	})

	// A read that fails before anything is written is shown with its own
	// method.
	t.Run("read fails", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		downloadConfig(t, server)
		e.fake.RefuseOnce("GetServerStatus", 33)
		r := internetConfirm(server, "natt", "off")
		wantBody(t, r, e.tr("error.not_supported", "GetServerStatus"))
		if got := configAudit(e, "internet_services_set"); len(got) != 0 {
			t.Errorf("audit %q", got)
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
	})

	t.Run("logout drops the copy", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		id := server.cookies[SessionCookie]
		downloadConfig(t, server)
		if rev, ok := e.srv.backups.Revision(id); !ok || rev != e.fake.ConfigRevision() {
			t.Fatalf("copy %d %v, revision %d", rev, ok, e.fake.ConfigRevision())
		}
		server.post("/logout", url.Values{"csrf": {server.sessionCSRF()}})
		if _, ok := e.srv.backups.Revision(id); ok {
			t.Error("the copy outlived the session")
		}
	})
}

func TestBackupMarks(t *testing.T) {
	var m backupMarks
	if _, ok := m.Revision("a"); ok {
		t.Fatal("a copy in an empty store")
	}
	m.Mark("a", 7)
	m.Mark("b", 9)
	m.Mark("a", 8)
	if rev, ok := m.Revision("a"); !ok || rev != 8 {
		t.Errorf("a: %d %v", rev, ok)
	}
	m.Sweep(func(id string) bool { return id == "a" })
	if _, ok := m.Revision("b"); ok {
		t.Error("the copy of a dead session survived the sweep")
	}
	m.Drop("a")
	if _, ok := m.Revision("a"); ok {
		t.Error("dropped copy still there")
	}
	m.Mark("a", 1)
	m.Mark("b", 2)
	m.Reset()
	if _, ok := m.Revision("a"); ok {
		t.Error("a copy survived the reset")
	}
	if _, ok := m.Revision("b"); ok {
		t.Error("a copy survived the reset")
	}
}
