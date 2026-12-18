// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const (
	azureTabPath = "/server/internet/azure"
	keepTabPath  = "/server/internet/keep"
)

// miscPost posts to a route with b's CSRF token; a name given twice is sent
// twice.
func miscPost(b *browser, route string, kv ...string) *httptest.ResponseRecorder {
	f := url.Values{"csrf": {b.sessionCSRF()}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return b.post(route, f)
}

// tabNav is the tab strip of body.
func tabNav(body string) string {
	return regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
}

func TestAzureTab(t *testing.T) {
	t.Run("ddns off", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetDDnsEnabled(false)
		r := server.get(azureTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.azure_needs_ddns"), `href="/server/internet"`)
		if body := r.Body.String(); strings.Contains(body, `action="/server/internet/azure"`) || strings.Contains(body, `name="enabled"`) {
			t.Errorf("a form on a server without DDNS:\n%s", body)
		}
	})
	t.Run("cluster", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		r := server.get(azureTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.azure_standalone_only"))
		if strings.Contains(r.Body.String(), `name="enabled"`) {
			t.Error("a form on a cluster")
		}
	})
	t.Run("off", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := server.get(azureTabPath)
		wantBody(t, r, e.tr("internet.azure_off"), `action="/server/internet/azure"`)
		body := r.Body.String()
		if !strings.Contains(tabNav(body), `href="/server/internet/azure" aria-current="page">`+e.tr("internet.tab_azure")) {
			t.Errorf("tabs:\n%s", tabNav(body))
		}
		if strings.Contains(body, "vpnazure.net") {
			t.Error("an Azure hostname on a service that is off")
		}
		if m := regexp.MustCompile(`<input[^>]* name="enabled"[^>]*>`).FindString(body); m == "" || strings.Contains(m, "checked") {
			t.Errorf("switch: %q", m)
		}
	})
	t.Run("on and connected", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, miscPost(server, azureTabPath, "enabled", "on"), withNotice(azureTabPath, "internet.saved"))
		r := server.get(azureTabPath)
		wantBody(t, r, e.tr("internet.azure_connected"), "<code>"+e.fake.DDnsHostname()+".vpnazure.net</code>")
		if m := regexp.MustCompile(`<input[^>]* name="enabled"[^>]*>`).FindString(r.Body.String()); !strings.Contains(m, "checked") {
			t.Errorf("switch: %q", m)
		}
	})
	t.Run("save", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := miscPost(server, azureTabPath, "enabled", "on")
		wantRedirect(t, r, withNotice(azureTabPath, "internet.saved"))
		if !e.fake.Azure().IsEnabled {
			t.Error("Azure not enabled")
		}
		if !auditLine(e, `"action":"azure_set"`, `"role":"server_admin"`, `"object":"on"`, `"method":"SetAzureStatus"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		wantBody(t, server.get(withNotice(azureTabPath, "internet.saved")), `class="alert ok"`, e.tr("internet.saved"))
		// Off again.
		wantRedirect(t, miscPost(server, azureTabPath), withNotice(azureTabPath, "internet.saved"))
		if e.fake.Azure().IsEnabled {
			t.Error("Azure still enabled")
		}
		if !auditLine(e, `"action":"azure_set"`, `"object":"off"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("not available", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetDDnsEnabled(false)
		r := miscPost(server, azureTabPath, "enabled", "on")
		if r.Code != http.StatusConflict || e.fake.MethodCount("SetAzureStatus") != 0 {
			t.Errorf("code %d, sets %d", r.Code, e.fake.MethodCount("SetAzureStatus"))
		}
		wantBody(t, r, e.tr("internet.azure_needs_ddns"))
	})
	t.Run("cluster member", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
		r := miscPost(server, azureTabPath, "enabled", "on")
		if r.Code != http.StatusConflict || e.fake.MethodCount("SetAzureStatus") != 0 {
			t.Errorf("code %d, sets %d", r.Code, e.fake.MethodCount("SetAzureStatus"))
		}
		wantBody(t, r, e.tr("internet.azure_standalone_only"))
		if strings.Contains(e.audit.String(), "azure_set") {
			t.Errorf("audit of a write not made:\n%s", e.audit.String())
		}
	})
	t.Run("bad form", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		for _, kv := range [][]string{{"enabled", "on", "enabled", "on"}, {"enabled", "yes"}} {
			if r := miscPost(server, azureTabPath, kv...); r.Code != http.StatusBadRequest {
				t.Errorf("%v: code %d", kv, r.Code)
			}
		}
		if e.fake.MethodCount("SetAzureStatus") != 0 {
			t.Error("SetAzureStatus called")
		}
	})
	t.Run("not applied", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		// The server answers the request and keeps what it had.
		e.fake.ReplyOnce("SetAzureStatus", rpcapi.AzureStatus{IsEnabled: true})
		wantRedirect(t, miscPost(server, azureTabPath, "enabled", "on"), withNotice(azureTabPath, "internet.not_applied"))
		if e.fake.Azure().IsEnabled {
			t.Error("Azure enabled")
		}
		wantBody(t, server.get(withNotice(azureTabPath, "internet.not_applied")), `class="alert warn"`, e.tr("internet.not_applied"))
	})
	t.Run("refused", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("SetAzureStatus", 33)
		r := miscPost(server, azureTabPath, "enabled", "on")
		if r.Code != http.StatusConflict {
			t.Errorf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("internet.azure_absent"))
		if !auditLine(e, `"action":"azure_set"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.DropAfter("SetAzureStatus")
		r := miscPost(server, azureTabPath, "enabled", "on")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("internet.azure_current", e.tr("internet.azure_connected")))
		if e.fake.MethodCount("SetAzureStatus") != 1 {
			t.Error("SetAzureStatus retried")
		}
		if !auditLine(e, `"action":"azure_set"`, `"result":"uncertain"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("unverified", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseAfter("GetAzureStatus", 1, 1)
		wantRedirect(t, miscPost(server, azureTabPath, "enabled", "on"), withNotice(azureTabPath, "internet.unverified"))
		if !e.fake.Azure().IsEnabled {
			t.Error("not saved")
		}
	})
	t.Run("hub administrator", func(t *testing.T) {
		e, _, hub := internetEnv(t)
		if r := hub.get(azureTabPath); r.Code != http.StatusForbidden {
			t.Errorf("GET code %d", r.Code)
		}
		if r := miscPost(hub, azureTabPath, "enabled", "on"); r.Code != http.StatusForbidden || e.fake.MethodCount("SetAzureStatus") != 0 {
			t.Errorf("code %d, sets %d", r.Code, e.fake.MethodCount("SetAzureStatus"))
		}
	})
}

// keepKV is a valid keep-alive form, with the pairs of kv in place of its own
// and the ones it does not have added.
func keepKV(kv ...string) []string {
	out := []string{"enabled", "on", "host", "keepalive.example", "port", "80", "protocol", "0", "interval", "60"}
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

// keepOff is keepKV for a keep-alive that is off.
func keepOff(kv ...string) []string { return keepWithout("enabled", kv...) }

// keepWithout is keepKV(over...) without the field name.
func keepWithout(name string, over ...string) []string {
	var out []string
	kv := keepKV(over...)
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i] != name {
			out = append(out, kv[i], kv[i+1])
		}
	}
	return out
}

func TestKeepTab(t *testing.T) {
	t.Run("values of the server", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := server.get(keepTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		if !strings.Contains(tabNav(body), `href="/server/internet/keep" aria-current="page">`+e.tr("internet.tab_keep")) {
			t.Errorf("tabs:\n%s", tabNav(body))
		}
		wantBody(t, r, `action="/server/internet/keep"`, `action="/server/internet/special"`)
		k := e.fake.Keep()
		for name, want := range map[string]string{"host": k.KeepConnectHost, "port": "80", "interval": "50"} {
			if m := regexp.MustCompile(`<input[^>]* name="` + name + `"[^>]*>`).FindString(body); !strings.Contains(m, `value="`+want+`"`) {
				t.Errorf("%s field: %q", name, m)
			}
		}
		if k.KeepConnectProtocol != rpcapi.KeepAliveProtocolUDP {
			t.Fatalf("fake protocol %d", k.KeepConnectProtocol)
		}
		if m := regexp.MustCompile(`<option value="1"[^>]*>`).FindString(body); !strings.Contains(m, "selected") {
			t.Errorf("UDP not selected: %q", m)
		}
		if m := regexp.MustCompile(`<input[^>]* name="enabled"[^>]*>`).FindString(body); m == "" || strings.Contains(m, "checked") {
			t.Errorf("enabled: %q", m)
		}
	})
	t.Run("save on", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, miscPost(server, keepTabPath, keepKV()...), withNotice(keepTabPath, "internet.saved"))
		want := rpcapi.Keep{UseKeepConnect: true, KeepConnectHost: "keepalive.example", KeepConnectPort: 80, KeepConnectProtocol: rpcapi.KeepAliveProtocolTCP, KeepConnectInterval: 60}
		if got := e.fake.Keep(); got != want {
			t.Errorf("keep %+v, want %+v", got, want)
		}
		if !auditLine(e, `"action":"keep_set"`, `"role":"server_admin"`, `"object":"on host=keepalive.example port=80 proto=tcp interval=60"`, `"method":"SetKeep"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		wantBody(t, server.get(withNotice(keepTabPath, "internet.saved")), `class="alert ok"`, e.tr("internet.saved"))
	})
	t.Run("save off keeps the fields", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, miscPost(server, keepTabPath, keepWithout("enabled")...), withNotice(keepTabPath, "internet.saved"))
		want := rpcapi.Keep{KeepConnectHost: "keepalive.example", KeepConnectPort: 80, KeepConnectProtocol: rpcapi.KeepAliveProtocolTCP, KeepConnectInterval: 60}
		if got := e.fake.Keep(); got != want {
			t.Errorf("keep %+v, want %+v", got, want)
		}
		if !auditLine(e, `"action":"keep_set"`, `"object":"off host=keepalive.example port=80 proto=tcp interval=60"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("off with an empty host", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, miscPost(server, keepTabPath, "host", "", "port", "443", "protocol", "1", "interval", "5"), withNotice(keepTabPath, "internet.saved"))
		if got := e.fake.Keep(); got.UseKeepConnect || got.KeepConnectHost != "" || got.KeepConnectPort != 443 || got.KeepConnectInterval != 5 {
			t.Errorf("keep %+v", got)
		}
	})
	t.Run("host trimmed", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, miscPost(server, keepTabPath, keepKV("host", " keepalive.example ")...), withNotice(keepTabPath, "internet.saved"))
		if got := e.fake.Keep().KeepConnectHost; got != "keepalive.example" {
			t.Errorf("host %q", got)
		}
	})
	for _, c := range []struct {
		name, field, key string
		kv               []string
	}{
		{"empty host while on", "host", "internet.keep_host_required", keepKV("host", "")},
		{"host with a space", "host", "internet.keep_host_bad", keepKV("host", "a b")},
		{"host with a control character", "host", "internet.keep_host_bad", keepKV("host", "a\x01b")},
		{"host too long", "host", "internet.keep_host_bad", keepKV("host", strings.Repeat("h", 256))},
		{"port 0", "port", "internet.keep_port_bad", keepKV("port", "0")},
		{"port 65536", "port", "internet.keep_port_bad", keepKV("port", "65536")},
		{"port text", "port", "internet.keep_port_bad", keepKV("port", "http")},
		{"port empty", "port", "internet.keep_port_bad", keepKV("port", "")},
		{"port 0 while off", "port", "internet.keep_port_bad", keepOff("port", "0")},
		{"interval 4", "interval", "internet.keep_interval_bad", keepKV("interval", "4")},
		{"interval 601", "interval", "internet.keep_interval_bad", keepKV("interval", "601")},
		{"interval text", "interval", "internet.keep_interval_bad", keepKV("interval", "x")},
		{"interval 4 while off", "interval", "internet.keep_interval_bad", keepOff("interval", "4")},
		{"protocol 2", "protocol", "internet.keep_protocol_bad", keepKV("protocol", "2")},
		{"protocol text", "protocol", "internet.keep_protocol_bad", keepKV("protocol", "tcp")},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, server, _ := internetEnv(t)
			before := e.fake.Keep()
			r := miscPost(server, keepTabPath, c.kv...)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, c.field, e.tr(c.key))
			if strings.Count(r.Body.String(), " autofocus") != 1 {
				t.Errorf("%d autofocus", strings.Count(r.Body.String(), " autofocus"))
			}
			if e.fake.MethodCount("SetKeep") != 0 || e.fake.Keep() != before {
				t.Errorf("SetKeep called (%d), keep %+v", e.fake.MethodCount("SetKeep"), e.fake.Keep())
			}
			// The form comes back as it was typed.
			if c.field == "host" && c.name == "host with a space" && !strings.Contains(r.Body.String(), `value="a b"`) {
				t.Error("typed host lost")
			}
		})
	}
	t.Run("first error takes the focus", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		r := miscPost(server, keepTabPath, keepKV("host", "", "port", "0", "interval", "4")...)
		wantFieldError(t, r, "host", e.tr("internet.keep_host_required"))
		wantFieldError(t, r, "port", e.tr("internet.keep_port_bad"))
		wantFieldError(t, r, "interval", e.tr("internet.keep_interval_bad"))
		if m := regexp.MustCompile(`<input[^>]* name="host"[^>]*>`).FindString(r.Body.String()); !strings.Contains(m, "autofocus") {
			t.Errorf("host: %q", m)
		}
		if strings.Count(r.Body.String(), " autofocus") != 1 {
			t.Errorf("%d autofocus", strings.Count(r.Body.String(), " autofocus"))
		}
	})
	t.Run("repeated field", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		for _, name := range []string{"enabled", "host", "port", "protocol", "interval"} {
			kv := append(keepKV(), name, "x")
			if r := miscPost(server, keepTabPath, kv...); r.Code != http.StatusBadRequest {
				t.Errorf("%s repeated: code %d", name, r.Code)
			}
		}
		if e.fake.MethodCount("SetKeep") != 0 {
			t.Error("SetKeep called")
		}
	})
	t.Run("enabled with another value", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		if r := miscPost(server, keepTabPath, keepKV("enabled", "yes")...); r.Code != http.StatusBadRequest || e.fake.MethodCount("SetKeep") != 0 {
			t.Errorf("code %d", r.Code)
		}
	})
	t.Run("not applied", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		// The server answers the request and keeps what it had.
		e.fake.ReplyOnce("SetKeep", rpcapi.Keep{})
		wantRedirect(t, miscPost(server, keepTabPath, keepKV()...), withNotice(keepTabPath, "internet.not_applied"))
		if e.fake.Keep().UseKeepConnect {
			t.Error("keep-alive on")
		}
	})
	t.Run("unverified", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("GetKeep", 1)
		wantRedirect(t, miscPost(server, keepTabPath, keepKV()...), withNotice(keepTabPath, "internet.unverified"))
		if !e.fake.Keep().UseKeepConnect {
			t.Error("not saved")
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.DropAfter("SetKeep")
		r := miscPost(server, keepTabPath, keepKV()...)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("internet.keep_current", e.tr("internet.on"), isolate("keepalive.example"), 80))
		if e.fake.MethodCount("SetKeep") != 1 {
			t.Error("SetKeep retried")
		}
		if !auditLine(e, `"action":"keep_set"`, `"result":"uncertain"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("refused by the server", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("SetKeep", 38)
		r := miscPost(server, keepTabPath, keepKV()...)
		wantBody(t, r, e.tr("error.api", 38))
		if !auditLine(e, `"action":"keep_set"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("hub administrator", func(t *testing.T) {
		e, _, hub := internetEnv(t)
		if r := hub.get(keepTabPath); r.Code != http.StatusForbidden {
			t.Errorf("GET code %d", r.Code)
		}
		if r := miscPost(hub, keepTabPath, keepKV()...); r.Code != http.StatusForbidden || e.fake.MethodCount("SetKeep") != 0 {
			t.Errorf("code %d", r.Code)
		}
	})
}

func TestSpecialListener(t *testing.T) {
	t.Run("explanation and state", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		body := server.get(keepTabPath).Body.String()
		for _, want := range []string{html.EscapeString(e.tr("internet.special_help")), "VPN over ICMP", "VPN over DNS"} {
			if !strings.Contains(body, want) {
				t.Errorf("no %q", want)
			}
		}
		for _, name := range []string{"icmp", "dns"} {
			if m := regexp.MustCompile(`<input[^>]* name="` + name + `"[^>]*>`).FindString(body); m == "" || strings.Contains(m, "checked") {
				t.Errorf("%s: %q", name, m)
			}
		}
	})
	t.Run("state shown", func(t *testing.T) {
		_, server, _ := internetEnv(t)
		wantRedirect(t, miscPost(server, "/server/internet/special", "icmp", "on", "dns", "on"), withNotice(keepTabPath, "internet.saved"))
		body := server.get(keepTabPath).Body.String()
		for _, name := range []string{"icmp", "dns"} {
			if m := regexp.MustCompile(`<input[^>]* name="` + name + `"[^>]*>`).FindString(body); !strings.Contains(m, "checked") {
				t.Errorf("%s: %q", name, m)
			}
		}
	})
	t.Run("icmp on", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, miscPost(server, "/server/internet/special", "icmp", "on"), withNotice(keepTabPath, "internet.saved"))
		if got := e.fake.SpecialListener(); got != (rpcapi.SpecialListener{VpnOverIcmpListener: true}) {
			t.Errorf("listeners %+v", got)
		}
		if !auditLine(e, `"action":"special_listener_set"`, `"role":"server_admin"`, `"object":"icmp=on dns=off"`, `"method":"SetSpecialListener"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		wantRedirect(t, miscPost(server, "/server/internet/special"), withNotice(keepTabPath, "internet.saved"))
		if got := e.fake.SpecialListener(); got != (rpcapi.SpecialListener{}) {
			t.Errorf("listeners %+v", got)
		}
	})
	t.Run("port 53 busy", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.FailSpecialListener(141)
		r := miscPost(server, "/server/internet/special", "dns", "on")
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("error.api", 141), softetherErrorText("en", 141), `href="`+keepTabPath+`"`)
		if got := e.fake.SpecialListener(); got != (rpcapi.SpecialListener{}) {
			t.Errorf("listeners %+v", got)
		}
		if !auditLine(e, `"action":"special_listener_set"`, `"object":"icmp=off dns=on"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("icmp socket", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.FailSpecialListener(140)
		r := miscPost(server, "/server/internet/special", "icmp", "on")
		wantBody(t, r, e.tr("error.api", 140), softetherErrorText("en", 140))
	})
	t.Run("bad form", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		for _, kv := range [][]string{{"icmp", "on", "icmp", "on"}, {"dns", "yes"}} {
			if r := miscPost(server, "/server/internet/special", kv...); r.Code != http.StatusBadRequest {
				t.Errorf("%v: code %d", kv, r.Code)
			}
		}
		if e.fake.MethodCount("SetSpecialListener") != 0 {
			t.Error("SetSpecialListener called")
		}
	})
	t.Run("not supported", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("GetSpecialListener", 33)
		r := server.get(keepTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("internet.special_unsupported"), `action="/server/internet/keep"`)
		if strings.Contains(r.Body.String(), `action="/server/internet/special"`) {
			t.Error("form of a function the server does not have")
		}
	})
	t.Run("not supported on write", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("SetSpecialListener", 33)
		r := miscPost(server, "/server/internet/special", "icmp", "on")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("internet.special_unsupported"), `href="`+keepTabPath+`"`)
		if !auditLine(e, `"action":"special_listener_set"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.DropAfter("SetSpecialListener")
		r := miscPost(server, "/server/internet/special", "icmp", "on")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("internet.special_current", e.tr("internet.on"), e.tr("internet.off")))
		if !auditLine(e, `"action":"special_listener_set"`, `"result":"uncertain"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("unverified", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		e.fake.RefuseOnce("GetSpecialListener", 1)
		wantRedirect(t, miscPost(server, "/server/internet/special", "icmp", "on"), withNotice(keepTabPath, "internet.unverified"))
		if got := e.fake.SpecialListener(); got != (rpcapi.SpecialListener{VpnOverIcmpListener: true}) {
			t.Errorf("listeners %+v", got)
		}
	})
	t.Run("hub administrator", func(t *testing.T) {
		e, _, hub := internetEnv(t)
		if r := miscPost(hub, "/server/internet/special", "icmp", "on"); r.Code != http.StatusForbidden || e.fake.MethodCount("SetSpecialListener") != 0 {
			t.Errorf("code %d", r.Code)
		}
	})
}

func TestInternetMiscCatalog(t *testing.T) {
	e, _, _ := internetEnv(t)
	for key := range miscNotices {
		if got := e.tr(key); got == key || got == "" {
			t.Errorf("notice %q has no text", key)
		}
	}
}
