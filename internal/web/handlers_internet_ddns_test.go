// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const ddnsTabPath = "/server/internet/ddns"

// ddnsPost posts to a route of the DDNS tab with b's CSRF token; a name given
// twice is sent twice.
func ddnsPost(b *browser, route string, kv ...string) *httptest.ResponseRecorder {
	f := url.Values{"csrf": {b.sessionCSRF()}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return b.post(ddnsTabPath+route, f)
}

// presetDDnsProxy sets the proxy of the fake's DDNS client through its RPC.
func presetDDnsProxy(t *testing.T, e *env, in rpcapi.InternetSetting) {
	t.Helper()
	if _, err := e.srv.d.API.SetDDnsInternetSetting(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
}

// presetStableProxy sets the proxy through the 4.x spelling of the methods,
// the only one a Stable Edition server answers.
func presetStableProxy(t *testing.T, e *env, in rpcapi.InternetSetting) {
	t.Helper()
	if _, err := e.srv.d.API.SetDDnsInternetSettng(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
}

// noProxyMethods makes the fake a Stable server that answers 33 to both
// spellings of the proxy methods.
func noProxyMethods(e *env) {
	e.fake.AsStableEdition()
	e.fake.Unsupported("GetDDnsInternetSettng", "SetDDnsInternetSettng")
}

// ddnsSaved is the DDNS tab with the notice key.
func ddnsSaved(key string) string { return withNotice(ddnsTabPath, key) }

const ddnsProxyHeader = "X-A: 1"

func segretaProxy() rpcapi.InternetSetting {
	return rpcapi.InternetSetting{
		ProxyType: rpcapi.ProxyTypeHTTP, ProxyHostName: "proxy.example.net", ProxyPort: 3128,
		ProxyUsername: "bob", ProxyPassword: "segreta", CustomHttpHeader: ddnsProxyHeader,
	}
}

func TestDDnsTab(t *testing.T) {
	t.Run("on", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := server.get(ddnsTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
		if !strings.Contains(nav, `href="/server/internet/ddns" aria-current="page">`+e.tr("internet.tab_ddns")) {
			t.Errorf("tabs:\n%s", nav)
		}
		host := e.fake.DDnsHostname()
		wantBody(t, r, host+".softether.net", "203.0.113.10",
			`action="/server/internet/ddns/hostname"`, `action="/server/internet/ddns/proxy"`)
		if m := regexp.MustCompile(`<input[^>]* name="hostname"[^>]*>`).FindString(body); !strings.Contains(m, `value="`+host+`"`) {
			t.Errorf("hostname field: %q", m)
		}
		if strings.Contains(body, `id="ddns-error"`) {
			t.Error("an error on a client without one")
		}
	})
	t.Run("error of the client", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.ReplyOnce("GetDDnsClientStatus", rpcapi.DDnsClientStatus{
			CurrentHostName: "abc", CurrentFqdn: "abc.softether.net", DnsSuffix: ".softether.net",
			Err_IPv4: 1, ErrStr_IPv4: "server text that the catalog replaces",
			Err_IPv6: 99999, ErrStr_IPv6: "cannot connect to <the> service",
		})
		r := server.get(ddnsTabPath)
		// A code the tables know is shown in their words, one they do not in
		// the server's.
		wantBody(t, r, `id="ddns-error"`, "IPv4: "+softetherErrorText("en", 1), "IPv6: cannot connect to <the> service", "abc.softether.net")
		body := r.Body.String()
		if strings.Contains(body, "server text that the catalog replaces") || strings.Contains(body, "cannot connect to <the>") {
			t.Error("server text of a known code, or text not escaped")
		}
		// In Italian too.
		e.fake.ReplyOnce("GetDDnsClientStatus", rpcapi.DDnsClientStatus{CurrentHostName: "abc", CurrentFqdn: "abc.softether.net", Err_IPv4: 1})
		r = server.do(http.MethodGet, ddnsTabPath, nil, map[string]string{"Accept-Language": "it"})
		wantBody(t, r, "IPv4: "+softetherErrorText("it", 1))
	})
	t.Run("error with a code only", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.ReplyOnce("GetDDnsClientStatus", rpcapi.DDnsClientStatus{CurrentHostName: "abc", CurrentFqdn: "abc.softether.net", Err_IPv4: 99998})
		wantBody(t, server.get(ddnsTabPath), "IPv4: 99998")
	})
	t.Run("no suffix", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.ReplyOnce("GetDDnsClientStatus", rpcapi.DDnsClientStatus{CurrentHostName: "abc", CurrentFqdn: "abc"})
		r := server.get(ddnsTabPath)
		wantBody(t, r, e.tr("internet.ddns_hostname_hint_plain"))
		if strings.Contains(r.Body.String(), "the service adds the suffix") {
			t.Error("a suffix that is not there")
		}
	})
	t.Run("proxy unreadable", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("GetDDnsInternetSetting", 50)
		r := server.get(ddnsTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.fake.DDnsHostname()+".softether.net", `action="/server/internet/ddns/hostname"`, e.tr("internet.ddns_proxy_read_failed"))
		if strings.Contains(body, `action="/server/internet/ddns/proxy"`) || strings.Contains(body, e.tr("internet.ddns_proxy_unavailable")) {
			t.Error("proxy form, or the version message, for a proxy that failed to read")
		}
	})
	t.Run("proxy secrets never in the page", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		presetDDnsProxy(t, e, segretaProxy())
		r := server.get(ddnsTabPath)
		body := r.Body.String()
		for _, secret := range []string{"segreta", "X-A"} {
			if strings.Contains(body, secret) {
				t.Errorf("%q in the page", secret)
			}
		}
		wantBody(t, r, "proxy.example.net", "3128", "bob", e.tr("internet.ddns_proxy_pw_set"))
		pw := regexp.MustCompile(`<input[^>]* name="proxy_password"[^>]*>`).FindString(body)
		if pw == "" || strings.Contains(pw, "value=") || !strings.Contains(pw, `type="password"`) || !strings.Contains(pw, `autocomplete="new-password"`) {
			t.Errorf("password field: %q", pw)
		}
		if !strings.Contains(body, `name="proxy_clear"`) {
			t.Error("no way to clear the password")
		}
		if !strings.Contains(body, `<option value="1" selected>`) {
			t.Error("proxy type not selected")
		}
	})
	t.Run("no password set", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := server.get(ddnsTabPath)
		if strings.Contains(r.Body.String(), e.tr("internet.ddns_proxy_pw_set")) || strings.Contains(r.Body.String(), `name="proxy_clear"`) {
			t.Error("a password the server does not hold")
		}
	})
	t.Run("off", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetDDnsEnabled(false)
		r := server.get(ddnsTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("internet.ddns_off_page"), `href="/server/internet"`)
		if strings.Contains(body, `action="/server/internet/ddns/`) {
			t.Error("a form without the DDNS client")
		}
	})
	t.Run("stable edition has the proxy form, through the 4.x names", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.AsStableEdition()
		presetStableProxy(t, e, rpcapi.InternetSetting{ProxyType: rpcapi.ProxyTypeHTTP, ProxyHostName: "stable-proxy.example.net", ProxyPort: 3128, ProxyPassword: "segreta"})
		r := server.get(ddnsTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, `action="/server/internet/ddns/hostname"`, `action="/server/internet/ddns/proxy"`, `name="proxy_host"`, "stable-proxy.example.net", e.fake.DDnsHostname())
		if strings.Contains(body, e.tr("internet.ddns_proxy_unavailable")) || strings.Contains(body, "segreta") {
			t.Error("the unavailable text, or the password, in the page")
		}
		if e.fake.MethodCount("GetDDnsInternetSettng") != 1 || e.fake.MethodCount("GetDDnsInternetSetting") != 1 {
			t.Errorf("reads: 5.x %d, 4.x %d", e.fake.MethodCount("GetDDnsInternetSetting"), e.fake.MethodCount("GetDDnsInternetSettng"))
		}
	})
	t.Run("a server with neither spelling has no proxy form", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		noProxyMethods(e)
		r := server.get(ddnsTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("internet.ddns_proxy_unavailable"), `action="/server/internet/ddns/hostname"`, e.fake.DDnsHostname())
		if strings.Contains(body, `action="/server/internet/ddns/proxy"`) || strings.Contains(body, `name="proxy_host"`) {
			t.Error("proxy form on a server that cannot set it")
		}
	})
	t.Run("developer edition does not try the 4.x name", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		server.get(ddnsTabPath)
		if e.fake.MethodCount("GetDDnsInternetSettng") != 0 {
			t.Error("the 4.x name was tried on a server that answers the 5.x one")
		}
	})
	t.Run("notices", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		for key, warn := range ddnsNotices {
			r := server.get(ddnsSaved(key))
			cls := "alert ok"
			if warn {
				cls = "alert warn"
			}
			wantBody(t, r, `class="`+cls+`"`, e.tr(key))
		}
		r := server.get(ddnsSaved("evil.key"))
		if strings.Contains(r.Body.String(), "evil.key") || strings.Contains(r.Body.String(), `class="alert`) {
			t.Error("a notice that is not on the list")
		}
	})
	t.Run("read fails", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("GetDDnsClientStatus", 50)
		r := server.get(ddnsTabPath)
		if r.Code == http.StatusOK {
			t.Errorf("code %d", r.Code)
		}
	})
}

func TestDDnsHostname(t *testing.T) {
	name31 := strings.Repeat("a", 31)
	calls := func(e *env) int { return e.fake.MethodCount("ChangeDDnsClientHostname") }

	t.Run("field errors", func(t *testing.T) {
		cases := []struct{ name, host, key string }{
			{"empty", "", "internet.ddns_hostname_required"},
			{"blank", "   ", "internet.ddns_hostname_required"},
			{"32 characters", strings.Repeat("a", 32), "internet.ddns_hostname_long"},
			{"32 bytes of 16 characters", strings.Repeat("è", 16), "internet.ddns_hostname_long"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				e, server, _ := internetEnv(t)
				for _, confirm := range []string{"", "yes"} {
					r := ddnsPost(server, "/hostname", "hostname", c.host, "confirm", confirm)
					if r.Code != http.StatusBadRequest {
						t.Fatalf("code %d\n%s", r.Code, r.Body.String())
					}
					wantFieldError(t, r, "hostname", e.tr(c.key))
					if calls(e) != 0 {
						t.Fatal("ChangeDDnsClientHostname called")
					}
				}
			})
		}
	})
	t.Run("repeated field", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := ddnsPost(server, "/hostname", "hostname", name31, "hostname", "bbb", "confirm", "yes")
		if r.Code != http.StatusBadRequest || calls(e) != 0 {
			t.Errorf("code %d, calls %d", r.Code, calls(e))
		}
		r = ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes", "confirm", "yes")
		if r.Code != http.StatusBadRequest || calls(e) != 0 {
			t.Errorf("code %d, calls %d", r.Code, calls(e))
		}
		r = ddnsPost(server, "/hostname", "hostname", name31, "confirm", "maybe")
		if r.Code != http.StatusBadRequest || calls(e) != 0 {
			t.Errorf("code %d, calls %d", r.Code, calls(e))
		}
	})
	t.Run("31 characters, confirmed", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		old := e.fake.DDnsHostname()
		r := ddnsPost(server, "/hostname", "hostname", name31)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.ddns_hostname_confirm", isolate(name31)), `action="/server/internet/ddns/hostname"`,
			`name="hostname" value="`+name31+`"`, `name="confirm" value="yes"`, e.tr("internet.ddns_hostname_old", isolate(old)))
		if !strings.Contains(e.tr("internet.ddns_hostname_old", ""), "VPN Azure") {
			t.Error("the confirmation does not say VPN Azure stops too")
		}
		if calls(e) != 0 || e.fake.DDnsHostname() != old {
			t.Fatal("changed without confirmation")
		}
		r = ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes")
		wantRedirect(t, r, ddnsSaved("internet.ddns_hostname_saved"))
		if e.fake.DDnsHostname() != name31 || calls(e) != 1 {
			t.Errorf("hostname %q, %d calls", e.fake.DDnsHostname(), calls(e))
		}
		if !auditLine(e, `"action":"ddns_hostname_set"`, `"role":"server_admin"`, `"object":"`+name31+`"`, `"method":"ChangeDDnsClientHostname"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		wantBody(t, server.get(ddnsSaved("internet.ddns_hostname_saved")), name31+".softether.net", e.tr("internet.ddns_hostname_saved"))
		if n := e.fake.MethodCount("GetDDnsInternetSetting"); n != 1 { // the one of the GET just above
			t.Errorf("the hostname change read the proxy: %d reads", n)
		}
	})
	t.Run("surrounding spaces are cut", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, ddnsPost(server, "/hostname", "hostname", "  vpn-home \t", "confirm", "yes"), ddnsSaved("internet.ddns_hostname_saved"))
		if e.fake.DDnsHostname() != "vpn-home" {
			t.Errorf("hostname %q", e.fake.DDnsHostname())
		}
	})
	t.Run("reserved name", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		old := e.fake.DDnsHostname()
		e.fake.ReserveDDnsHostname("taken")
		r := ddnsPost(server, "/hostname", "hostname", "taken", "confirm", "yes")
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("error.api", 133), softetherErrorText("en", 133))
		if e.fake.DDnsHostname() != old {
			t.Error("hostname changed")
		}
		if !auditLine(e, `"action":"ddns_hostname_set"`, `"object":"taken"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	// The VPN Server can not reach the DDNS service: 139, with its text in
	// both languages (the catalog of the SoftEther errors).
	t.Run("service unreachable", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		old := e.fake.DDnsHostname()
		e.fake.SetDDnsOffline(true)
		for _, lang := range []string{"en", "it"} {
			r := server.do("POST", ddnsTabPath+"/hostname", url.Values{"csrf": {server.sessionCSRF()}, "hostname": {"branch-1"}, "confirm": {"yes"}},
				map[string]string{"Accept-Language": lang})
			if r.Code != http.StatusBadGateway {
				t.Fatalf("%s: code %d\n%s", lang, r.Code, r.Body.String())
			}
			text := softetherErrorText(lang, 139)
			if text == "" {
				t.Fatalf("%s: no text of error 139 in the catalog", lang)
			}
			wantBody(t, r, e.trLang(lang, "error.api", 139), text)
		}
		if e.fake.DDnsHostname() != old {
			t.Error("hostname changed")
		}
		if !auditLine(e, `"action":"ddns_hostname_set"`, `"object":"branch-1"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("refused by the service", func(t *testing.T) {
		for code, name := range map[int]string{134: "bad_name", 137: "ab"} {
			e, server, _ := internetEnv(t)
			r := ddnsPost(server, "/hostname", "hostname", name, "confirm", "yes")
			wantBody(t, r, e.tr("error.api", code), softetherErrorText("en", code))
		}
	})
	// The service takes longer than the default deadline of a call: only the
	// deadline the handler gives the change (ddnsChangeTimeout) lets it end,
	// so the test fails if the call went out with the default one. Parallel,
	// as the wait is real.
	t.Run("slow service, answered in time", func(t *testing.T) {
		t.Parallel()
		e, server, _ := internetEnv(t)
		delay := rpc.DefaultCallTimeout + time.Second
		e.srv.ddnsChangeTimeout = delay + 30*time.Second
		e.fake.SetDDnsDelay(delay)
		start := time.Now()
		r := ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes")
		if d := time.Since(start); d < delay {
			t.Errorf("answered after %v, before the service did (%v)", d, delay)
		}
		wantRedirect(t, r, ddnsSaved("internet.ddns_hostname_saved"))
		if e.fake.DDnsHostname() != name31 {
			t.Errorf("hostname %q", e.fake.DDnsHostname())
		}
	})
	t.Run("slow service, past the deadline", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		old := e.fake.DDnsHostname()
		e.srv.ddnsChangeTimeout = 100 * time.Millisecond
		e.fake.SetDDnsDelay(300 * time.Millisecond)
		r := ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("write.uncertain"))
		// The fake may apply the change after the client gave up, as a
		// service that answers late does: the page shows what was read.
		body := r.Body.String()
		if !strings.Contains(body, e.tr("internet.ddns_current", isolate(old))) && !strings.Contains(body, e.tr("internet.ddns_current", isolate(name31))) {
			t.Errorf("no hostname read back:\n%s", body)
		}
		if calls(e) != 1 {
			t.Errorf("%d calls, want 1", calls(e))
		}
		if !auditLine(e, `"action":"ddns_hostname_set"`, `"object":"`+name31+`"`, `"result":"uncertain"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("hostname not applied", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.ReplyOnce("ChangeDDnsClientHostname", rpcapi.Test{StrValue: name31})
		r := ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes")
		wantRedirect(t, r, ddnsSaved("internet.ddns_not_applied"))
	})
	t.Run("reread fails", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseAfter("GetDDnsClientStatus", 1, 1)
		r := ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes")
		wantRedirect(t, r, ddnsSaved("internet.ddns_unverified"))
		if e.fake.DDnsHostname() != name31 {
			t.Error("not changed")
		}
	})
	t.Run("proxy unreadable does not stop the change", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("GetDDnsInternetSetting", 50)
		wantRedirect(t, ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes"), ddnsSaved("internet.ddns_hostname_saved"))
		if e.fake.DDnsHostname() != name31 {
			t.Error("not changed")
		}
	})
	t.Run("an exclusive operation is not held up by a slow change", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.srv.ddnsChangeTimeout = 10 * time.Second
		const delay = 2 * time.Second
		e.fake.SetDDnsDelay(delay)
		// A browser of its own for the page: a browser is not for two requests at once.
		other := e.browser()
		other.mustLogin(adminPassword)
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes") }()
		deadline := time.Now().Add(5 * time.Second)
		for calls(e) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the change never reached the server")
			}
			time.Sleep(5 * time.Millisecond)
		}
		start := time.Now()
		if err := e.srv.exclusiveRPC(context.Background(), func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > delay/4 {
			t.Errorf("exclusive operation waited %v for the change in flight", d)
		}
		// Other pages are not held up either.
		start = time.Now()
		if r := other.get(ddnsTabPath); r.Code != http.StatusOK {
			t.Errorf("code %d", r.Code)
		}
		if d := time.Since(start); d > delay/4 {
			t.Errorf("a page waited %v", d)
		}
		wantRedirect(t, <-done, ddnsSaved("internet.ddns_hostname_saved"))
	})
	// A second click, or a second administrator, waits for the lock of the
	// change in flight and then asks for the name the DDNS client already has.
	t.Run("double submit", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.srv.ddnsChangeTimeout = 5 * time.Second
		e.fake.SetDDnsDelay(300 * time.Millisecond)
		other := e.browser()
		other.mustLogin(adminPassword)
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes") }()
		deadline := time.Now().Add(5 * time.Second)
		for calls(e) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the change never reached the server")
			}
			time.Sleep(5 * time.Millisecond)
		}
		wantRedirect(t, ddnsPost(other, "/hostname", "hostname", name31, "confirm", "yes"), ddnsSaved("internet.ddns_hostname_saved"))
		wantRedirect(t, <-done, ddnsSaved("internet.ddns_hostname_saved"))
		if n := calls(e); n != 1 {
			t.Errorf("%d ChangeDDnsClientHostname calls, want 1", n)
		}
		if n := len(configAudit(e, "ddns_hostname_set")); n != 1 {
			t.Errorf("%d audit events, want 1", n)
		}
		// The names are the same whatever the case, as the service takes them.
		wantRedirect(t, ddnsPost(server, "/hostname", "hostname", strings.ToUpper(name31), "confirm", "yes"), ddnsSaved("internet.ddns_hostname_saved"))
		if n := calls(e); n != 1 {
			t.Errorf("%d calls after a second submit in other case, want 1", n)
		}
	})
	t.Run("DDNS off", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetDDnsEnabled(false)
		r := ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes")
		if r.Code != http.StatusConflict || calls(e) != 0 {
			t.Errorf("code %d, calls %d\n%s", r.Code, calls(e), r.Body.String())
		}
	})
	t.Run("hub administrator", func(t *testing.T) {
		e, _, hub := internetEnv(t)
		r := ddnsPost(hub, "/hostname", "hostname", name31, "confirm", "yes")
		if r.Code != http.StatusForbidden || calls(e) != 0 {
			t.Errorf("code %d, calls %d", r.Code, calls(e))
		}
	})
}

func TestDDnsProxy(t *testing.T) {
	// proxyKV is a valid form, with the pairs of kv in place of its own and
	// the ones it does not have added.
	proxyKV := func(kv ...string) []string {
		out := []string{"proxy_type", "1", "proxy_host", "proxy.example.net", "proxy_port", "8080", "proxy_user", "bob", "proxy_password", ""}
	next:
		for i := 0; i+1 < len(kv); i += 2 {
			for j := 0; j < len(out); j += 2 {
				if out[j] == kv[i] {
					out[j+1] = kv[i+1]
					continue next
				}
			}
			out = append(out, kv[i], kv[i+1])
		}
		return out
	}
	sets := func(e *env) int { return e.fake.MethodCount("SetDDnsInternetSetting") }

	t.Run("host and port, password and header kept", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		presetDDnsProxy(t, e, segretaProxy())
		r := ddnsPost(server, "/proxy", proxyKV()...)
		wantRedirect(t, r, ddnsSaved("internet.ddns_proxy_saved"))
		got := e.fake.DDnsInternetSetting()
		want := rpcapi.InternetSetting{
			ProxyType: rpcapi.ProxyTypeHTTP, ProxyHostName: "proxy.example.net", ProxyPort: 8080,
			ProxyUsername: "bob", ProxyPassword: "segreta", CustomHttpHeader: ddnsProxyHeader,
		}
		if got != want {
			t.Errorf("proxy %+v, want %+v", got, want)
		}
		if !auditLine(e, `"action":"ddns_proxy_set"`, `"role":"server_admin"`, `"object":"type=1 host=proxy.example.net port=8080"`, `"method":"SetDDnsInternetSetting"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("new password", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		presetDDnsProxy(t, e, segretaProxy())
		wantRedirect(t, ddnsPost(server, "/proxy", "proxy_type", "2", "proxy_host", "s.example.net", "proxy_port", "1080", "proxy_user", "", "proxy_password", "nuova"), ddnsSaved("internet.ddns_proxy_saved"))
		got := e.fake.DDnsInternetSetting()
		if got.ProxyPassword != "nuova" || got.ProxyType != rpcapi.ProxyTypeSOCKS || got.ProxyUsername != "" || got.CustomHttpHeader != ddnsProxyHeader {
			t.Errorf("proxy %+v", got)
		}
	})
	t.Run("clear the password", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		presetDDnsProxy(t, e, segretaProxy())
		wantRedirect(t, ddnsPost(server, "/proxy", proxyKV("proxy_clear", "on")...), ddnsSaved("internet.ddns_proxy_saved"))
		got := e.fake.DDnsInternetSetting()
		if got.ProxyPassword != "" || got.CustomHttpHeader != ddnsProxyHeader || got.ProxyHostName != "proxy.example.net" {
			t.Errorf("proxy %+v", got)
		}
	})
	t.Run("password and clear together", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		presetDDnsProxy(t, e, segretaProxy())
		before := sets(e)
		r := ddnsPost(server, "/proxy", "proxy_type", "1", "proxy_host", "h", "proxy_port", "80", "proxy_user", "", "proxy_password", "x", "proxy_clear", "on")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "proxy_password", e.tr("internet.ddns_proxy_pw_both"))
		if sets(e) != before {
			t.Error("written")
		}
	})
	t.Run("direct", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		presetDDnsProxy(t, e, segretaProxy())
		// The other fields are ignored: whatever they hold is cleared.
		wantRedirect(t, ddnsPost(server, "/proxy", proxyKV("proxy_type", "0", "proxy_port", "x")...), ddnsSaved("internet.ddns_proxy_saved"))
		got := e.fake.DDnsInternetSetting()
		if got.ProxyType != rpcapi.ProxyTypeDirect || got.ProxyHostName != "" || got.ProxyPort != 0 || got.ProxyUsername != "" || got.ProxyPassword != "" || got.CustomHttpHeader != ddnsProxyHeader {
			t.Errorf("proxy %+v", got)
		}
	})
	t.Run("field errors", func(t *testing.T) {
		cases := []struct {
			name, field, key string
			kv               []string
		}{
			{"port 0", "proxy_port", "internet.ddns_proxy_port_bad", proxyKV("proxy_port", "0")},
			{"port 65536", "proxy_port", "internet.ddns_proxy_port_bad", proxyKV("proxy_port", "65536")},
			{"port abc", "proxy_port", "internet.ddns_proxy_port_bad", proxyKV("proxy_port", "abc")},
			{"port empty", "proxy_port", "internet.ddns_proxy_port_bad", proxyKV("proxy_port", "")},
			{"host empty", "proxy_host", "internet.ddns_proxy_host_bad", proxyKV("proxy_host", " ")},
			{"host space", "proxy_host", "internet.ddns_proxy_host_bad", proxyKV("proxy_host", "a b")},
			{"host long", "proxy_host", "internet.ddns_proxy_host_bad", proxyKV("proxy_host", strings.Repeat("a", 256))},
			{"user control", "proxy_user", "internet.ddns_proxy_user_bad", proxyKV("proxy_user", "a\x01")},
			{"user long", "proxy_user", "internet.ddns_proxy_user_bad", proxyKV("proxy_user", strings.Repeat("u", 256))},
			{"password long", "proxy_password", "internet.ddns_proxy_password_bad", proxyKV("proxy_password", strings.Repeat("p", 256))},
			{"type", "proxy_type", "internet.ddns_proxy_type_bad", proxyKV("proxy_type", "3")},
			{"type empty", "proxy_type", "internet.ddns_proxy_type_bad", proxyKV("proxy_type", "")},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				e, server, _ := internetEnv(t)
				presetDDnsProxy(t, e, segretaProxy())
				before := sets(e)
				r := ddnsPost(server, "/proxy", c.kv...)
				if r.Code != http.StatusBadRequest {
					t.Fatalf("code %d\n%s", r.Code, r.Body.String())
				}
				wantBody(t, r, `aria-invalid="true"`, `id="`+c.field+`-e"`, e.tr(c.key))
				if n := strings.Count(r.Body.String(), `class="err"`); n != 1 {
					t.Errorf("%d errors, want 1", n)
				}
				if sets(e) != before || e.fake.DDnsInternetSetting() != segretaProxy() {
					t.Error("proxy written")
				}
				if strings.Contains(r.Body.String(), "segreta") {
					t.Error("password in the page")
				}
			})
		}
	})
	t.Run("a typed password is not sent back", func(t *testing.T) {
		_, server, _ := internetEnv(t)
		r := ddnsPost(server, "/proxy", "proxy_type", "1", "proxy_host", "h", "proxy_port", "0", "proxy_user", "", "proxy_password", "digitata")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		if strings.Contains(r.Body.String(), "digitata") {
			t.Error("the typed password is in the page")
		}
	})
	t.Run("repeated field", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := ddnsPost(server, "/proxy", append(proxyKV(), "proxy_host", "other")...)
		if r.Code != http.StatusBadRequest || sets(e) != 0 {
			t.Errorf("code %d, sets %d", r.Code, sets(e))
		}
		r = ddnsPost(server, "/proxy", append(proxyKV(), "proxy_clear", "on", "proxy_clear", "on")...)
		if r.Code != http.StatusBadRequest || sets(e) != 0 {
			t.Errorf("code %d, sets %d", r.Code, sets(e))
		}
		r = ddnsPost(server, "/proxy", proxyKV("proxy_clear", "yes")...)
		if r.Code != http.StatusBadRequest || sets(e) != 0 {
			t.Errorf("code %d, sets %d", r.Code, sets(e))
		}
	})
	t.Run("only the first field in error is focused", func(t *testing.T) {
		_, server, _ := internetEnv(t)
		r := ddnsPost(server, "/proxy", proxyKV("proxy_host", "", "proxy_port", "0", "proxy_user", "a\x01")...)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		if n := strings.Count(r.Body.String(), "autofocus"); n != 1 {
			t.Errorf("%d fields with autofocus", n)
		}
		if m := regexp.MustCompile(`<input[^>]* name="proxy_host"[^>]*>`).FindString(r.Body.String()); !strings.Contains(m, "autofocus") {
			t.Errorf("not the host: %s", m)
		}
	})
	t.Run("secret never in the audit or the log", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		presetDDnsProxy(t, e, segretaProxy())
		ddnsPost(server, "/proxy", proxyKV()...)
		ddnsPost(server, "/proxy", "proxy_type", "1", "proxy_host", "h", "proxy_port", "80", "proxy_user", "", "proxy_password", "nuova-segreta")
		server.get(ddnsTabPath)
		for _, secret := range []string{"segreta", "nuova-segreta", "X-A"} {
			if strings.Contains(e.audit.String(), secret) {
				t.Errorf("%q in the audit:\n%s", secret, e.audit.String())
			}
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		presetDDnsProxy(t, e, segretaProxy())
		e.fake.DropAfter("SetDDnsInternetSetting")
		r := ddnsPost(server, "/proxy", proxyKV()...)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("internet.ddns_proxy_current", e.tr("internet.ddns_proxy_type_1"), isolate("proxy.example.net"), 8080))
		if strings.Contains(r.Body.String(), "segreta") {
			t.Error("password in the page")
		}
		if sets(e) != 2 { // the preset and this one
			t.Errorf("%d sets", sets(e))
		}
		if !auditLine(e, `"action":"ddns_proxy_set"`, `"result":"uncertain"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("not applied", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.ReplyOnce("SetDDnsInternetSetting", segretaProxy())
		wantRedirect(t, ddnsPost(server, "/proxy", proxyKV()...), ddnsSaved("internet.ddns_not_applied"))
	})
	t.Run("reread fails", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseAfter("GetDDnsInternetSetting", 1, 1)
		wantRedirect(t, ddnsPost(server, "/proxy", proxyKV()...), ddnsSaved("internet.ddns_unverified"))
		if e.fake.DDnsInternetSetting().ProxyHostName != "proxy.example.net" {
			t.Error("not written")
		}
	})
	t.Run("refused", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("SetDDnsInternetSetting", 52)
		r := ddnsPost(server, "/proxy", proxyKV()...)
		wantBody(t, r, e.tr("error.api", 52))
		if !auditLine(e, `"action":"ddns_proxy_set"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("a server with neither spelling", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		noProxyMethods(e)
		r := ddnsPost(server, "/proxy", proxyKV()...)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.ddns_proxy_unavailable"))
		if sets(e) != 0 || e.fake.MethodCount("SetDDnsInternetSettng") != 0 {
			t.Error("a Set method was called")
		}
	})
	// The hostname change holds the lock of the DDNS for as long as the
	// service takes: a save of the proxy does not wait for it.
	t.Run("busy during a change of the hostname", func(t *testing.T) {
		name31 := strings.Repeat("a", 31)
		calls := func(e *env) int { return e.fake.MethodCount("ChangeDDnsClientHostname") }
		e, server, _ := internetEnv(t)
		e.srv.ddnsChangeTimeout = 10 * time.Second
		const delay = 1500 * time.Millisecond
		e.fake.SetDDnsDelay(delay)
		other := e.browser()
		other.mustLogin(adminPassword)
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- ddnsPost(server, "/hostname", "hostname", name31, "confirm", "yes") }()
		deadline := time.Now().Add(5 * time.Second)
		for calls(e) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the change never reached the server")
			}
			time.Sleep(5 * time.Millisecond)
		}
		start := time.Now()
		r := ddnsPost(other, "/proxy", proxyKV()...)
		if d := time.Since(start); d > delay/3 {
			t.Errorf("the save waited %v for the change in flight", d)
		}
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.ddns_busy"), `href="`+ddnsTabPath+`"`)
		if sets(e) != 0 || e.fake.MethodCount("GetDDnsInternetSetting") != 0 {
			t.Errorf("the proxy was touched: %d sets, %d reads", sets(e), e.fake.MethodCount("GetDDnsInternetSetting"))
		}
		if auditLine(e, `"action":"ddns_proxy_set"`) {
			t.Errorf("audit of a save that did not happen:\n%s", e.audit.String())
		}
		wantRedirect(t, <-done, ddnsSaved("internet.ddns_hostname_saved"))
		// Once the change is over the save goes through.
		wantRedirect(t, ddnsPost(other, "/proxy", proxyKV()...), ddnsSaved("internet.ddns_proxy_saved"))
		if sets(e) != 1 || e.fake.DDnsInternetSetting().ProxyPort != 8080 {
			t.Errorf("%d sets, proxy %+v", sets(e), e.fake.DDnsInternetSetting())
		}
	})
	// The lock is for the change, not for the page that asks for it: while a
	// hostname request waits on the server (held at its first read, whatever
	// the reason it waits), the lock is taken only if the request is a
	// confirmed change of a valid name.
	t.Run("the lock is held by a confirmed change only", func(t *testing.T) {
		for _, c := range []struct {
			name string
			kv   []string
			held bool
		}{
			{"confirmation page", []string{"hostname", "branch-1"}, false},
			{"invalid name", []string{"hostname", "ab" + strings.Repeat("c", 40), "confirm", "yes"}, false},
			{"confirmed change", []string{"hostname", "branch-1", "confirm", "yes"}, true},
		} {
			t.Run(c.name, func(t *testing.T) {
				e, server, _ := internetEnv(t)
				arrived, release := e.fake.HoldMethod("GetDDnsClientStatus")
				defer release()
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- ddnsPost(server, "/hostname", c.kv...) }()
				select {
				case <-arrived:
				case <-time.After(5 * time.Second):
					t.Fatal("the request never reached the server")
				}
				unlock, free := e.srv.objects.TryLock("ddns")
				if free {
					unlock()
				}
				if free == c.held {
					t.Errorf("lock free = %v while the request waits, want %v", free, !c.held)
				}
				release()
				<-done
			})
		}
	})
	t.Run("DDNS off", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetDDnsEnabled(false)
		r := ddnsPost(server, "/proxy", proxyKV()...)
		if r.Code != http.StatusConflict || sets(e) != 0 {
			t.Errorf("code %d, sets %d", r.Code, sets(e))
		}
	})
	t.Run("hub administrator", func(t *testing.T) {
		e, _, hub := internetEnv(t)
		r := ddnsPost(hub, "/proxy", proxyKV()...)
		if r.Code != http.StatusForbidden || sets(e) != 0 {
			t.Errorf("code %d, sets %d", r.Code, sets(e))
		}
	})
}

// The proxy of a Stable 4.x server, which spells the methods ...Settng and
// has no CustomHttpHeader.
func TestDDnsProxyStable(t *testing.T) {
	stable := func(t *testing.T) (*env, *browser) {
		e, server, _ := internetEnv(t)
		e.fake.AsStableEdition()
		presetStableProxy(t, e, rpcapi.InternetSetting{
			ProxyType: rpcapi.ProxyTypeHTTP, ProxyHostName: "proxy.example.net", ProxyPort: 3128,
			ProxyUsername: "bob", ProxyPassword: "segreta"})
		return e, server
	}
	kv := []string{"proxy_type", "1", "proxy_host", "proxy.example.net", "proxy_port", "8080", "proxy_user", "bob", "proxy_password", ""}
	set4 := func(e *env) int { return e.fake.MethodCount("SetDDnsInternetSettng") }

	t.Run("saved through the 4.x name, password kept", func(t *testing.T) {
		e, server := stable(t)
		presets := set4(e)
		r := ddnsPost(server, "/proxy", kv...)
		wantRedirect(t, r, ddnsSaved("internet.ddns_proxy_saved"))
		want := rpcapi.InternetSetting{ProxyType: rpcapi.ProxyTypeHTTP, ProxyHostName: "proxy.example.net", ProxyPort: 8080, ProxyUsername: "bob", ProxyPassword: "segreta"}
		if got := e.fake.DDnsInternetSetting(); got != want {
			t.Errorf("proxy %+v, want %+v", got, want)
		}
		if set4(e) != presets+1 || e.fake.MethodCount("SetDDnsInternetSetting") != 0 {
			t.Errorf("4.x sets %d (preset %d), 5.x sets %d", set4(e), presets, e.fake.MethodCount("SetDDnsInternetSetting"))
		}
		if !auditLine(e, `"action":"ddns_proxy_set"`, `"object":"type=1 host=proxy.example.net port=8080"`, `"method":"SetDDnsInternetSettng"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		if strings.Contains(e.audit.String(), "segreta") {
			t.Error("the password is in the audit")
		}
	})
	t.Run("direct clears the fields", func(t *testing.T) {
		e, server := stable(t)
		wantRedirect(t, ddnsPost(server, "/proxy", "proxy_type", "0", "proxy_host", "x", "proxy_port", "x", "proxy_user", "", "proxy_password", ""), ddnsSaved("internet.ddns_proxy_saved"))
		if got := e.fake.DDnsInternetSetting(); got != (rpcapi.InternetSetting{}) {
			t.Errorf("proxy %+v", got)
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server := stable(t)
		e.fake.DropAfter("SetDDnsInternetSettng")
		r := ddnsPost(server, "/proxy", kv...)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("internet.ddns_proxy_current", e.tr("internet.ddns_proxy_type_1"), isolate("proxy.example.net"), 8080))
		if !auditLine(e, `"action":"ddns_proxy_set"`, `"method":"SetDDnsInternetSettng"`, `"result":"uncertain"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("not applied", func(t *testing.T) {
		e, server := stable(t)
		e.fake.ReplyOnce("SetDDnsInternetSettng", rpcapi.InternetSetting{})
		wantRedirect(t, ddnsPost(server, "/proxy", kv...), ddnsSaved("internet.ddns_not_applied"))
	})
	t.Run("reread fails", func(t *testing.T) {
		e, server := stable(t)
		e.fake.RefuseAfter("GetDDnsInternetSettng", 1, 1)
		wantRedirect(t, ddnsPost(server, "/proxy", kv...), ddnsSaved("internet.ddns_unverified"))
		if e.fake.DDnsInternetSetting().ProxyPort != 8080 {
			t.Error("not written")
		}
	})
	t.Run("refused, audited with the 4.x name", func(t *testing.T) {
		e, server := stable(t)
		e.fake.RefuseOnce("SetDDnsInternetSettng", 52)
		r := ddnsPost(server, "/proxy", kv...)
		wantBody(t, r, e.tr("error.api", 52))
		if !auditLine(e, `"action":"ddns_proxy_set"`, `"method":"SetDDnsInternetSettng"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("a failed read names the 4.x method", func(t *testing.T) {
		e, server := stable(t)
		e.fake.RefuseOnce("GetDDnsInternetSettng", 50)
		r := ddnsPost(server, "/proxy", kv...)
		if r.Code == http.StatusOK || r.Code == http.StatusSeeOther {
			t.Fatalf("code %d", r.Code)
		}
		if !strings.Contains(e.audit.String(), `"msg":"rpc call failed","method":"GetDDnsInternetSettng"`) {
			t.Errorf("log:\n%s", e.audit.String())
		}
	})
}

// Every catalog key of the "internet." family that the DDNS tab uses, in its
// template and in its handler, has a text in both languages: found in the
// sources, so that a key added later without a text fails here, one language
// at a time (a missing text would fall back to English in silence, see
// Catalog.T). The notices are checked by name too, in case a source stops
// quoting them.
func TestDDnsCatalog(t *testing.T) {
	e, _, _ := internetEnv(t)
	tpl, err := assetsFS.ReadFile("assets/templates/server_internet_ddns.html")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := os.ReadFile("handlers_internet_ddns.go")
	if err != nil {
		t.Fatal(err)
	}
	quoted := regexp.MustCompile(`"(internet\.[A-Za-z0-9_.]+)"`)
	keys := map[string]bool{}
	for key := range ddnsNotices {
		keys[key] = true
	}
	for _, src := range [][]byte{tpl, handler} {
		for _, m := range quoted.FindAllSubmatch(src, -1) {
			key := string(m[1])
			if strings.HasSuffix(key, "_") {
				// A key completed at run time: the types of proxy.
				for n := 0; n <= int(ddnsProxyTypeMax); n++ {
					keys[key+strconv.Itoa(n)] = true
				}
				continue
			}
			keys[key] = true
		}
	}
	if len(keys) < 40 {
		t.Fatalf("only %d keys found in the sources: %v", len(keys), keys)
	}
	for _, must := range []string{"internet.ddns_busy", "internet.ddns_proxy_unavailable", "internet.ddns_hostname_required", "internet.ddns_proxy_type_2"} {
		if !keys[must] {
			t.Errorf("key %s not found in the sources: the scan is wrong", must)
		}
	}
	for _, lang := range []string{"en", "it"} {
		for key := range keys {
			if text, ok := e.cat[lang][key]; !ok || strings.TrimSpace(text) == "" {
				t.Errorf("%s: no text for %s", lang, key)
			}
		}
	}
}

// The response of a slow change of the hostname arrives whole from a real
// HTTP server whose WriteTimeout is shorter than the change: the handler
// moves the deadline of the connection, through whatever wraps the writer.
func TestDDnsHostnameWriteDeadline(t *testing.T) {
	e, server, _ := internetEnv(t)
	e.srv.ddnsChangeTimeout = 5 * time.Second
	const delay = 700 * time.Millisecond
	e.fake.SetDDnsDelay(delay)

	ts := httptest.NewUnstartedServer(e.srv)
	ts.Config.WriteTimeout = 200 * time.Millisecond
	ts.Start()
	defer ts.Close()

	form := url.Values{"csrf": {server.sessionCSRF()}, "hostname": {strings.Repeat("a", 31)}, "confirm": {"yes"}}
	req, err := http.NewRequest("POST", ts.URL+ddnsTabPath+"/hostname", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: server.cookies[SessionCookie]})
	client := &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("no response after %v: %v", time.Since(start), err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("response cut: %v", err)
	}
	if d := time.Since(start); d < delay {
		t.Fatalf("answered in %v, before the change (%v) could end", d, delay)
	}
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != ddnsSaved("internet.ddns_hostname_saved") {
		t.Errorf("got %d Location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if e.fake.DDnsHostname() != strings.Repeat("a", 31) {
		t.Errorf("hostname %q", e.fake.DDnsHostname())
	}
}
