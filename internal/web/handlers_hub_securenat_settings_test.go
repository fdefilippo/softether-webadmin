// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/snat"
)

const (
	snatSettingsPath = "/hub/securenat/settings"
	snatSettingsHQ   = snatSettingsPath + "?hub=HQ"
)

var (
	snatFormRE     = regexp.MustCompile(`(?s)<form class="snat-form[^"]*" method="post" action="/hub/securenat/settings">.*?</form>`)
	snatTextareaRE = regexp.MustCompile(`(?s)<textarea\b([^>]*)>\n?(.*?)</textarea>`)
	// lockedRE is a control that is disabled or read only.
	lockedRE = regexp.MustCompile(`<(?:input|textarea|select)\b[^>]*\s(?:disabled|readonly)\b`)
)

// snatFormOf is the form of the Settings tab in body, or "" when there is none.
func snatFormOf(body string) string { return snatFormRE.FindString(body) }

// snatSettingsGet opens the Settings tab as b, which must answer 200, and
// returns the page and its form.
func snatSettingsGet(t *testing.T, b *browser, path string) (body, form string) {
	t.Helper()
	r := b.get(path)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body = r.Body.String()
	return body, snatFormOf(body)
}

// snatSubmitted is what a browser sends from form: submitted (the controls
// that are not disabled, the boxes only when checked) plus the text areas.
func snatSubmitted(form string) url.Values {
	v := submitted(form)
	for _, m := range snatTextareaRE.FindAllStringSubmatch(form, -1) {
		a := tagAttrs(m[1])
		if has(a, "disabled") || a["name"] == "" {
			continue
		}
		v.Add(a["name"], html.UnescapeString(m[2]))
	}
	return v
}

// snatSend posts v to the Settings tab with a fresh csrf.
func snatSend(b *browser, v url.Values) *httptest.ResponseRecorder {
	v.Set("csrf", b.sessionCSRF())
	return b.post(snatSettingsPath, v)
}

// snatNoWrite fails if SetSecureNATOption was called.
func snatNoWrite(t *testing.T, e *env) {
	t.Helper()
	if n := e.fake.MethodCount("SetSecureNATOption"); n != 0 {
		t.Errorf("SetSecureNATOption called %d times", n)
	}
}

// snatSent is the SetSecureNATOption the fake got last.
func snatSent(t *testing.T, e *env) rpcapi.VhOption {
	t.Helper()
	raw := e.fake.LastParams("SetSecureNATOption")
	if raw == nil {
		t.Fatal("SetSecureNATOption was not called")
	}
	var o rpcapi.VhOption
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

// snatOnlyDiffers fails unless got is want in each of the 19 settings of
// VhOption, compared one by one in the canonical form.
func snatOnlyDiffers(t *testing.T, got, want rpcapi.VhOption) {
	t.Helper()
	g, w := reflect.ValueOf(snat.Canonical(got)), reflect.ValueOf(snat.Canonical(want))
	typ := g.Type()
	n := 0
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if name == "RpcHubName" {
			continue
		}
		n++
		if !reflect.DeepEqual(g.Field(i).Interface(), w.Field(i).Interface()) {
			t.Errorf("%s is %v, want %v", name, g.Field(i).Interface(), w.Field(i).Interface())
		}
	}
	// The 19 settings: the 20th field of the structure is the name of the
	// Hub, which the server does not keep with them.
	if n != 19 {
		t.Errorf("compared %d fields, want 19", n)
	}
}

// withField returns o with the field name set to v.
func withField(o rpcapi.VhOption, name string, v any) rpcapi.VhOption {
	reflect.ValueOf(&o).Elem().FieldByName(name).Set(reflect.ValueOf(v))
	return o
}

func TestHubSnatSettingsPage(t *testing.T) {
	for _, role := range []string{"server", "hub"} {
		t.Run(role, func(t *testing.T) {
			e, server, hub := propsEnv(t)
			b, path := server, snatSettingsPath+"?hub=hq"
			if role == "hub" {
				b, path = hub, snatSettingsPath
			}
			r := b.get(path)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			form := snatFormOf(body)
			if form == "" {
				t.Fatalf("no form\n%s", body)
			}
			wantBody(t, r, e.tr("nav.hub_securenat"), e.tr("hubsnat.tab_settings"),
				e.tr("hubsnat.group_host"), e.tr("hubsnat.group_nat"), e.tr("hubsnat.group_dhcp"), e.tr("hubsnat.group_clients"), e.tr("hubsnat.group_routes"),
				e.tr("hubsnat.f_mac"), e.tr("hubsnat.f_ip"), e.tr("hubsnat.f_mask"), e.tr("hubsnat.f_use_nat"), e.tr("hubsnat.f_mtu"),
				e.tr("hubsnat.f_tcp_timeout"), e.tr("hubsnat.f_udp_timeout"), e.tr("hubsnat.f_save_log"), e.tr("hubsnat.f_use_dhcp"),
				e.tr("hubsnat.f_dhcp_start"), e.tr("hubsnat.f_dhcp_end"), e.tr("hubsnat.f_dhcp_mask"), e.tr("hubsnat.f_lease"),
				e.tr("hubsnat.f_gateway"), e.tr("hubsnat.f_dns1"), e.tr("hubsnat.f_dns2"), e.tr("hubsnat.f_domain"),
				e.tr("hubsnat.routes_help_1"), e.tr("hubsnat.routes_help_2"), e.tr("hubsnat.routes_help_3"), e.tr("hubsnat.routes_help_4"),
				e.tr("hubsnat.routes_help_5"), e.tr("hubsnat.routes_help_6"), e.tr("hubsnat.routes_help_7"), e.tr("hubsnat.routes_example"),
				e.tr("hub.save"))
			v := snatSubmitted(form)
			want := map[string]string{
				"hub": "HQ", "ver": snat.Ver(e.fake.SecureNATOption("HQ")),
				"mac": "5E-C4-D4-37-5D-86", "ip": "192.168.30.1", "mask": "255.255.255.0",
				"use_nat": "on", "mtu": "1500", "tcp_timeout": "1800", "udp_timeout": "60", "save_log": "on",
				"use_dhcp": "on", "dhcp_start": "192.168.30.10", "dhcp_end": "192.168.30.200", "dhcp_mask": "255.255.255.0",
				"lease": "7200", "gateway": "192.168.30.1", "dns1": "192.168.30.1", "dns2": "", "domain": "", "routes": "",
			}
			for k, w := range want {
				if got, ok := v[k]; !ok || len(got) != 1 || got[0] != w {
					t.Errorf("%s is %q, want %q", k, got, w)
				}
			}
			for _, f := range snat.Fields {
				if len(v[f]) != 1 {
					t.Errorf("the form sends %s %d times", f, len(v[f]))
				}
			}
			if lockedRE.MatchString(form) {
				t.Errorf("a control is locked\n%s", form)
			}
			if strings.Contains(body, "<style") || strings.Contains(body, " style=") || strings.Contains(body, "<script>") || regexp.MustCompile(`\son[a-z]+=`).MatchString(body) {
				t.Error("style or script in the page")
			}
			if n := e.fake.MethodCount("SetSecureNATOption"); n != 0 {
				t.Errorf("SetSecureNATOption called %d times", n)
			}
		})
	}
	t.Run("not supported", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.SetCaps("b_support_securenat", 0)
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			r := b.get(snatSettingsHQ)
			wantBody(t, r, e.tr("hubsnat.unsupported"))
			if snatFormOf(r.Body.String()) != "" || strings.Contains(r.Body.String(), `action="/hub/securenat/settings"`) {
				t.Errorf("%s: a form on an unsupported server", name)
			}
		}
		if n := e.fake.MethodCount("GetSecureNATOption"); n != 0 {
			t.Errorf("GetSecureNATOption called %d times", n)
		}
	})
	t.Run("notices", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		for key, warn := range map[string]bool{"hubsnat.saved": false, "hubsnat.not_applied": true, "hubsnat.uncertain": true, "hubsnat.nothing_changed": false} {
			body := server.get(snatSettingsHQ + "&notice=" + key).Body.String()
			class := "alert ok"
			if warn {
				class = "alert warn"
			}
			if !strings.Contains(body, `<div class="`+class+`" role="status">`) || !strings.Contains(body, e.tr(key)) {
				t.Errorf("notice %s", key)
			}
		}
		body := server.get(snatSettingsHQ + "&notice=hubsnat.state_uncertain").Body.String()
		if strings.Contains(body, `role="status"`) {
			t.Error("a notice that is not in the list")
		}
	})
}

func TestHubSnatSettingsSaveOneField(t *testing.T) {
	for _, role := range []string{"server", "hub"} {
		t.Run(role, func(t *testing.T) {
			e, server, hub := propsEnv(t)
			b := server
			if role == "hub" {
				b = hub
			}
			before := e.fake.SecureNATOption("HQ")
			_, form := snatSettingsGet(t, b, snatSettingsHQ)
			v := snatSubmitted(form)
			v.Set("mtu", "1400")
			wantRedirect(t, snatSend(b, v), snatSettingsHQ+"&notice=hubsnat.saved")
			if n := e.fake.MethodCount("SetSecureNATOption"); n != 1 {
				t.Errorf("SetSecureNATOption called %d times", n)
			}
			snatOnlyDiffers(t, e.fake.SecureNATOption("HQ"), withField(before, "Mtu", uint32(1400)))
			sent := snatSent(t, e)
			if sent.RpcHubName != "HQ" || !sent.ApplyDhcpPushRoutes || sent.Mtu != 1400 {
				t.Errorf("sent %+v", sent)
			}
			if !auditLine(e, `"action":"hub_securenat_saved"`, `"detail":"nat"`, `"method":"SetSecureNATOption"`, `"result":"ok"`, `"hub":"HQ"`) {
				t.Errorf("audit\n%s", e.audit.String())
			}
			if flushes := e.fake.MethodCount("Flush"); (role == "server") != (flushes == 1) {
				t.Errorf("%d flushes for the %s", flushes, role)
			}
		})
	}
	t.Run("the other groups", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		for _, tc := range []struct {
			field, value, name string
			want               any
			detail             string
		}{
			{"mac", "5e:c4:d4:37:5d:99", "MacAddress", []byte{0x5e, 0xc4, 0xd4, 0x37, 0x5d, 0x99}, "host"},
			{"ip", "192.168.30.2", "Ip", "192.168.30.2", "host"},
			{"lease", "3600", "DhcpExpireTimeSpan", uint32(3600), "dhcp"},
			{"dns2", "9.9.9.9", "DhcpDnsServerAddress2", "9.9.9.9", "dhcp"},
			{"gateway", "", "DhcpGatewayAddress", "0.0.0.0", "dhcp"},
			{"domain", "example.org", "DhcpDomainName", "example.org", "dhcp"},
			{"save_log", "", "SaveLog", false, "log"},
		} {
			before := e.fake.SecureNATOption("HQ")
			_, form := snatSettingsGet(t, server, snatSettingsHQ)
			v := snatSubmitted(form)
			if tc.field == "save_log" {
				v.Del("save_log")
			} else {
				v.Set(tc.field, tc.value)
			}
			wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.saved")
			snatOnlyDiffers(t, e.fake.SecureNATOption("HQ"), withField(before, tc.name, tc.want))
			if !auditLine(e, `"action":"hub_securenat_saved"`, `"detail":"`+tc.detail+`"`) {
				t.Errorf("%s: audit\n%s", tc.field, e.audit.String())
			}
		}
	})
	t.Run("nothing changed", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		_, form := snatSettingsGet(t, server, snatSettingsHQ)
		wantRedirect(t, snatSend(server, snatSubmitted(form)), snatSettingsHQ+"&notice=hubsnat.nothing_changed")
		snatNoWrite(t, e)
		if e.auditHas(`"action":"hub_securenat_saved"`) || !e.auditHas(`"reason":"unchanged"`) {
			t.Errorf("audit or log\n%s", e.audit.String())
		}
	})
	t.Run("an empty address in other spellings", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		_, form := snatSettingsGet(t, server, snatSettingsHQ)
		v := snatSubmitted(form)
		v.Set("dns2", "0.0.0.0")
		wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.nothing_changed")
		snatNoWrite(t, e)
	})
}

// Review Focus 1: the values read that the Server Manager would not accept
// (made with vpncmd) are kept by a save that is about something else.
func TestHubSnatSettingsKeepsOutOfRange(t *testing.T) {
	e, server, _ := propsEnv(t)
	o := e.fake.SecureNATOption("HQ")
	o.UseNat, o.Mtu, o.NatTcpTimeout, o.NatUdpTimeout = false, 9000, 1, 999999999
	e.fake.PutSecureNATOption("HQ", o)
	before := e.fake.SecureNATOption("HQ")
	_, form := snatSettingsGet(t, server, snatSettingsHQ)
	v := snatSubmitted(form)
	if v.Get("mtu") != "9000" || v.Get("tcp_timeout") != "1" {
		t.Fatalf("the form shows %q, %q", v.Get("mtu"), v.Get("tcp_timeout"))
	}
	v.Set("domain", "example.org")
	wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.saved")
	got := e.fake.SecureNATOption("HQ")
	if got.Mtu != 9000 || got.NatTcpTimeout != 1 || got.NatUdpTimeout != 999999999 || got.UseNat {
		t.Errorf("the NAT group changed: %+v", got)
	}
	snatOnlyDiffers(t, got, withField(before, "DhcpDomainName", "example.org"))
	if !auditLine(e, `"action":"hub_securenat_saved"`, `"detail":"dhcp"`) {
		t.Errorf("audit\n%s", e.audit.String())
	}
	// The same with the Hub that holds a DHCP range reversed and a lease of 1 s while DHCP is off.
	o = e.fake.SecureNATOption("HQ")
	o.UseDhcp, o.DhcpExpireTimeSpan, o.DhcpLeaseIPStart, o.DhcpLeaseIPEnd = false, 1, "192.168.30.200", "192.168.30.10"
	e.fake.PutSecureNATOption("HQ", o)
	before = e.fake.SecureNATOption("HQ")
	_, form = snatSettingsGet(t, server, snatSettingsHQ)
	v = snatSubmitted(form)
	v.Set("mac", "5E-C4-D4-37-5D-77")
	wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.saved")
	snatOnlyDiffers(t, e.fake.SecureNATOption("HQ"), withField(before, "MacAddress", []byte{0x5e, 0xc4, 0xd4, 0x37, 0x5d, 0x77}))
}

// Review Focus 3.
func TestHubSnatSettingsRoutes(t *testing.T) {
	const typed = "10.0.0.0/8/192.168.30.254\n192.168.5.7/24/192.168.30.253\n"
	const stored = "10.0.0.0/255.0.0.0/192.168.30.254, 192.168.5.0/255.255.255.0/192.168.30.253"
	e, server, _ := propsEnv(t)
	_, form := snatSettingsGet(t, server, snatSettingsHQ)
	v := snatSubmitted(form)
	v.Set("routes", typed)
	wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.saved")
	if got := e.fake.SecureNATOption("HQ").DhcpPushRoutes; got != stored {
		t.Errorf("routes %q", got)
	}
	if sent := snatSent(t, e); sent.DhcpPushRoutes != stored || !sent.ApplyDhcpPushRoutes {
		t.Errorf("sent %q apply %v", sent.DhcpPushRoutes, sent.ApplyDhcpPushRoutes)
	}
	if !auditLine(e, `"action":"hub_securenat_saved"`, `"detail":"routes"`) || e.auditHas("192.168.5") || e.auditHas("10.0.0.0") {
		t.Errorf("audit\n%s", e.audit.String())
	}
	// The page read again, and sent as it is: no change, no write.
	body, form := snatSettingsGet(t, server, snatSettingsHQ)
	if !strings.Contains(body, "10.0.0.0/255.0.0.0/192.168.30.254\n192.168.5.0/255.255.255.0/192.168.30.253</textarea>") {
		t.Errorf("the routes are not one per line\n%s", form)
	}
	n := e.fake.MethodCount("SetSecureNATOption")
	wantRedirect(t, snatSend(server, snatSubmitted(form)), snatSettingsHQ+"&notice=hubsnat.nothing_changed")
	// The same, as a browser sends a text area (CRLF), in the forms the user typed, with commas, blanks and a last empty line.
	for _, text := range []string{
		"10.0.0.0/255.0.0.0/192.168.30.254\r\n192.168.5.0/255.255.255.0/192.168.30.253",
		typed,
		"  10.0.0.7/8/192.168.30.254 ,, 192.168.5.7/24/192.168.30.253 \r\n\r\n",
		stored,
	} {
		v := snatSubmitted(form)
		v.Set("routes", text)
		wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.nothing_changed")
	}
	if got := e.fake.MethodCount("SetSecureNATOption"); got != n {
		t.Errorf("SetSecureNATOption called %d times, want %d", got, n)
	}
	// An error of the form, with no call.
	before := e.fake.MethodCount("SetSecureNATOption")
	v = snatSubmitted(form)
	v.Set("routes", "garbage")
	r := snatSend(server, v)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	wantBody(t, r, e.tr("hubsnat.err_routes"), `id="routes-e"`, ">\ngarbage</textarea>")
	if got := e.fake.MethodCount("SetSecureNATOption"); got != before {
		t.Errorf("SetSecureNATOption called %d times", got-before)
	}
	// Empty: the table is cleared.
	v = snatSubmitted(form)
	v.Set("routes", "")
	wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.saved")
	if got := e.fake.SecureNATOption("HQ").DhcpPushRoutes; got != "" {
		t.Errorf("routes %q", got)
	}
}

func TestHubSnatSettingsInvalid(t *testing.T) {
	e, server, _ := propsEnv(t)
	_, form := snatSettingsGet(t, server, snatSettingsHQ)
	v := snatSubmitted(form)
	v.Set("mtu", "1501")
	v.Set("domain", "typed.example.org")
	r := snatSend(server, v)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("hubsnat.err_mtu"), `id="mtu-e"`, `aria-invalid="true"`)
	again := snatSubmitted(snatFormOf(body))
	if again.Get("mtu") != "1501" || again.Get("domain") != "typed.example.org" || again.Get("ver") != v.Get("ver") {
		t.Errorf("the form shows mtu %q, domain %q, ver %q", again.Get("mtu"), again.Get("domain"), again.Get("ver"))
	}
	if !strings.Contains(snatFormOf(body), `aria-describedby="mtu-h mtu-e"`) {
		t.Error("the error is not tied to its field")
	}
	if e.fake.MethodCount("GetSecureNATOption") == 0 {
		t.Error("the option was not read under the lock")
	}
	snatNoWrite(t, e)
	if e.auditHas(`"action":"hub_securenat_saved"`) || !e.auditHas(`"reason":"invalid"`) {
		t.Errorf("audit or log\n%s", e.audit.String())
	}
	t.Run("a group off", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		_, form := snatSettingsGet(t, server, snatSettingsHQ)
		v := snatSubmitted(form)
		v.Del("use_nat")
		v.Set("mtu", "1400")
		r := snatSend(server, v)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("hubsnat.err_group_off_nat"))
		snatNoWrite(t, e)
	})
}

// Review Focus 2.
func TestHubSnatSettingsConflict(t *testing.T) {
	e, server, _ := propsEnv(t)
	_, form := snatSettingsGet(t, server, snatSettingsHQ)
	v := snatSubmitted(form)
	other := e.fake.SecureNATOption("HQ")
	other.Mtu = 1200
	e.fake.PutSecureNATOption("HQ", other)
	v.Set("domain", "mine.example.org")
	r := snatSend(server, v)
	if r.Code != http.StatusConflict {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("hubsnat.conflict"), `<div class="alert warn" role="status">`)
	snatNoWrite(t, e)
	again := snatSubmitted(snatFormOf(body))
	if again.Get("domain") != "mine.example.org" || again.Get("mtu") != "1500" {
		t.Errorf("the form shows domain %q, mtu %q: not the values sent", again.Get("domain"), again.Get("mtu"))
	}
	// The form keeps the fingerprint of the page that was opened, not the
	// current one: forcing the Save button on gets a conflict again.
	if again.Get("ver") != v.Get("ver") || again.Get("ver") == snat.Ver(other) {
		t.Errorf("ver %q, want the one sent (%q), not the current %q", again.Get("ver"), v.Get("ver"), snat.Ver(other))
	}
	if !strings.Contains(body, `href="`+snatSettingsHQ+`"`) {
		t.Error("no link to the current settings")
	}
	if !strings.Contains(body, `id="snat-conflict"`) || !strings.Contains(body, `<button class="btn primary" disabled aria-describedby="snat-conflict">`) {
		t.Errorf("the Save button is not off, tied to the notice\n%s", body)
	}
	if !e.auditHas(`"reason":"conflict"`) || e.auditHas(`"action":"hub_securenat_saved"`) {
		t.Errorf("audit or log\n%s", e.audit.String())
	}
	// A forced POST of that form writes nothing, whatever the button says.
	r = snatSend(server, again)
	if r.Code != http.StatusConflict {
		t.Fatalf("re-POST: code %d\n%s", r.Code, r.Body.String())
	}
	snatNoWrite(t, e)
	if got := e.fake.SecureNATOption("HQ"); got.Mtu != 1200 || got.DhcpDomainName == "mine.example.org" {
		t.Errorf("the other admin's change was reverted: mtu %d domain %q", got.Mtu, got.DhcpDomainName)
	}
	if !strings.Contains(r.Body.String(), `<button class="btn primary" disabled`) {
		t.Error("the second conflict form has Save on")
	}
}

// Review Focus 4.
func TestHubSnatSettingsUncertain(t *testing.T) {
	t.Run("reply lost, applied", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		_, form := snatSettingsGet(t, server, snatSettingsHQ)
		v := snatSubmitted(form)
		v.Set("mtu", "1400")
		e.fake.DropAfter("SetSecureNATOption")
		wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.saved")
		if n := e.fake.MethodCount("SetSecureNATOption"); n != 1 {
			t.Errorf("SetSecureNATOption called %d times", n)
		}
		if got := e.fake.SecureNATOption("HQ").Mtu; got != 1400 {
			t.Errorf("mtu %d", got)
		}
		wantAudit(t, e, `"action":"hub_securenat_saved"`, `"result":"uncertain"`)
	})
	t.Run("request lost, not applied", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		_, form := snatSettingsGet(t, server, snatSettingsHQ)
		v := snatSubmitted(form)
		v.Set("mtu", "1400")
		e.fake.DropBefore("SetSecureNATOption")
		wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.not_applied")
		if n := e.fake.MethodCount("SetSecureNATOption"); n != 1 {
			t.Errorf("SetSecureNATOption called %d times", n)
		}
		if got := e.fake.SecureNATOption("HQ").Mtu; got != 1500 {
			t.Errorf("mtu %d", got)
		}
	})
	t.Run("the server refuses", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		_, form := snatSettingsGet(t, server, snatSettingsHQ)
		v := snatSubmitted(form)
		v.Set("mtu", "1400")
		e.fake.RefuseOnce("SetSecureNATOption", 38)
		r := snatSend(server, v)
		if r.Code == http.StatusSeeOther {
			t.Errorf("a refusal redirects to %s", r.Header().Get("Location"))
		}
		if n := e.fake.MethodCount("SetSecureNATOption"); n != 1 {
			t.Errorf("SetSecureNATOption called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_securenat_saved"`, `"result":"refused"`)
	})
}

func TestHubSnatSettingsAdmin(t *testing.T) {
	t.Run("no_securenat", func(t *testing.T) {
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_securenat", 1)
		body, form := snatSettingsGet(t, hub, snatSettingsPath)
		if form == "" {
			t.Fatalf("no form\n%s", body)
		}
		if strings.Contains(form, `class="btn primary"`) {
			t.Error("a Save button")
		}
		if !strings.Contains(body, e.tr("hub.blocked_by", "no_securenat")) {
			t.Errorf("no reason\n%s", body)
		}
		v := snatSubmitted(form)
		for _, f := range snat.Fields {
			switch f {
			case "use_nat", "save_log", "use_dhcp":
				continue
			}
			if !has(controlOfAny(t, form, f), "readonly") {
				t.Errorf("%s is not readonly", f)
			}
		}
		for _, f := range []string{"use_nat", "save_log", "use_dhcp"} {
			if !has(controlOf(t, form, f), "disabled") {
				t.Errorf("%s is not disabled", f)
			}
			if _, ok := v[f]; !ok {
				t.Errorf("%s: no hidden twin", f)
			}
		}
		if v.Get("use_nat") != "on" || v.Get("save_log") != "on" || v.Get("use_dhcp") != "on" {
			t.Errorf("the twins do not carry the values: %v", v)
		}
		// What the form sends is refused, and so is anything else.
		for name, edit := range map[string]func(url.Values){
			"as it is": func(url.Values) {},
			"a field":  func(v url.Values) { v.Set("mtu", "1400") },
			"a box":    func(v url.Values) { v.Set("save_log", "") },
		} {
			w := snatSubmitted(form)
			edit(w)
			r := snatSend(hub, w)
			if r.Code != http.StatusForbidden {
				t.Errorf("%s: code %d", name, r.Code)
			}
			wantBody(t, r, e.tr("hub.denied_option", "no_securenat"))
		}
		snatNoWrite(t, e)
		if e.auditHas(`"action":"hub_securenat_saved"`) || !e.auditHas(`"reason":"denied"`) {
			t.Errorf("audit or log\n%s", e.audit.String())
		}
	})
	t.Run("no_securenat does not bind the administrator of the server", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_securenat", 1)
		_, form := snatSettingsGet(t, server, snatSettingsHQ)
		if !strings.Contains(form, `class="btn primary"`) || lockedRE.MatchString(form) {
			t.Error("the form of the administrator of the server is locked")
		}
	})
	t.Run("no_securenat_enablenat, NAT off", func(t *testing.T) {
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_securenat_enablenat", 1)
		o := e.fake.SecureNATOption("HQ")
		o.UseNat = false
		e.fake.PutSecureNATOption("HQ", o)
		body, form := snatSettingsGet(t, hub, snatSettingsPath)
		if !has(controlOf(t, form, "use_nat"), "disabled") {
			t.Error("the NAT box is not disabled")
		}
		if v := snatSubmitted(form); len(v["use_nat"]) != 1 || v.Get("use_nat") != "" {
			t.Errorf("use_nat is %q", v["use_nat"])
		}
		if !strings.Contains(body, e.tr("hub.blocked_by", "no_securenat_enablenat")) {
			t.Errorf("no reason\n%s", body)
		}
		if strings.Contains(body, e.tr("hubsnat.nat_once")) {
			t.Error("the note of a NAT that is on")
		}
		if has(controlOf(t, form, "use_dhcp"), "disabled") {
			t.Error("the DHCP box is disabled")
		}
		// Review Focus 5: a form made to turn it on.
		v := snatSubmitted(form)
		v.Set("use_nat", "on")
		r := snatSend(hub, v)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubsnat.err_nat_locked"), e.tr("hub.blocked_by", "no_securenat_enablenat"))
		again := snatSubmitted(snatFormOf(r.Body.String()))
		if len(again["use_nat"]) != 1 || again.Get("use_nat") != "" {
			t.Errorf("the form sends use_nat %q again", again["use_nat"])
		}
		snatNoWrite(t, e)
		if e.fake.SecureNATOption("HQ").UseNat {
			t.Error("the NAT was turned on")
		}
		if !e.auditHas(`"reason":"invalid"`) || e.auditHas(`"action":"hub_securenat_saved"`) {
			t.Errorf("audit or log\n%s", e.audit.String())
		}
		// Another field saves as it is.
		v = snatSubmitted(form)
		v.Set("domain", "example.org")
		wantRedirect(t, snatSend(hub, v), snatSettingsHQ+"&notice=hubsnat.saved")
		if e.fake.SecureNATOption("HQ").UseNat {
			t.Error("the NAT is on")
		}
		if n := e.fake.MethodCount("Flush"); n != 0 {
			t.Errorf("the Virtual Hub Administrator flushed %d times", n)
		}
	})
	t.Run("no_securenat_enablenat, NAT on", func(t *testing.T) {
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_securenat_enablenat", 1)
		body, form := snatSettingsGet(t, hub, snatSettingsPath)
		if has(controlOf(t, form, "use_nat"), "disabled") {
			t.Error("the NAT box is disabled")
		}
		if !strings.Contains(body, e.tr("hubsnat.nat_once")) {
			t.Error("no note that it cannot be turned on again")
		}
		v := snatSubmitted(form)
		v.Del("use_nat")
		wantRedirect(t, snatSend(hub, v), snatSettingsHQ+"&notice=hubsnat.saved")
		if e.fake.SecureNATOption("HQ").UseNat || e.fake.MethodCount("SetSecureNATOption") != 1 {
			t.Error("the NAT is not off")
		}
		if !auditLine(e, `"action":"hub_securenat_saved"`, `"detail":"nat"`) {
			t.Errorf("audit\n%s", e.audit.String())
		}
		// Now it is off, and it stays.
		_, form = snatSettingsGet(t, hub, snatSettingsPath)
		if !has(controlOf(t, form, "use_nat"), "disabled") {
			t.Error("the NAT box is not disabled")
		}
	})
	t.Run("no_securenat_enabledhcp", func(t *testing.T) {
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_securenat_enabledhcp", 1)
		body, form := snatSettingsGet(t, hub, snatSettingsPath)
		if has(controlOf(t, form, "use_dhcp"), "disabled") || !strings.Contains(body, e.tr("hubsnat.dhcp_once")) {
			t.Error("DHCP on: the box or its note")
		}
		v := snatSubmitted(form)
		v.Del("use_dhcp")
		wantRedirect(t, snatSend(hub, v), snatSettingsHQ+"&notice=hubsnat.saved")
		body, form = snatSettingsGet(t, hub, snatSettingsPath)
		if !has(controlOf(t, form, "use_dhcp"), "disabled") || !strings.Contains(body, e.tr("hub.blocked_by", "no_securenat_enabledhcp")) {
			t.Error("DHCP off: the box or its reason")
		}
		before := e.fake.MethodCount("SetSecureNATOption")
		v = snatSubmitted(form)
		v.Set("use_dhcp", "on")
		r := snatSend(hub, v)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("hubsnat.err_dhcp_locked"))
		if got := e.fake.MethodCount("SetSecureNATOption"); got != before {
			t.Errorf("SetSecureNATOption called %d times", got-before)
		}
	})
}

// controlOfAny is controlOf for a text area as well.
func controlOfAny(t *testing.T, form, name string) map[string]string {
	t.Helper()
	for _, m := range snatTextareaRE.FindAllStringSubmatch(form, -1) {
		if a := tagAttrs(m[1]); a["name"] == name {
			return a
		}
	}
	return controlOf(t, form, name)
}

func TestHubSnatSettingsCaps(t *testing.T) {
	t.Run("no Virtual NAT", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetCaps("b_virtual_nat_disabled", 1)
		body, form := snatSettingsGet(t, server, snatSettingsHQ)
		if c := controlOf(t, form, "use_nat"); !has(c, "disabled") || has(c, "checked") {
			t.Errorf("the NAT box: %v", c)
		}
		if v := snatSubmitted(form); len(v["use_nat"]) != 1 || v.Get("use_nat") != "" {
			t.Errorf("use_nat %q", v["use_nat"])
		}
		if !strings.Contains(body, e.tr("hubsnat.nat_cluster")) {
			t.Error("no reason")
		}
		// The settings as they are: the NAT of the server is not touched.
		wantRedirect(t, snatSend(server, snatSubmitted(form)), snatSettingsHQ+"&notice=hubsnat.nothing_changed")
		snatNoWrite(t, e)
		v := snatSubmitted(form)
		v.Set("domain", "example.org")
		wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.saved")
		if sent := snatSent(t, e); sent.UseNat {
			t.Error("UseNat sent true")
		}
		if e.fake.SecureNATOption("HQ").UseNat {
			t.Error("the NAT is on")
		}
		// A form made to turn it on.
		_, form = snatSettingsGet(t, server, snatSettingsHQ)
		v = snatSubmitted(form)
		v.Set("use_nat", "on")
		before := e.fake.MethodCount("SetSecureNATOption")
		wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.nothing_changed")
		if got := e.fake.MethodCount("SetSecureNATOption"); got != before {
			t.Errorf("%d writes", got-before)
		}
	})
	t.Run("routes read only", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		o := e.fake.SecureNATOption("HQ")
		o.DhcpPushRoutes = "10.0.0.0/255.0.0.0/192.168.30.254"
		e.fake.PutSecureNATOption("HQ", o)
		e.fake.SetCaps("b_suppport_push_route_config", 0)
		body, form := snatSettingsGet(t, server, snatSettingsHQ)
		if !has(controlOfAny(t, form, "routes"), "readonly") {
			t.Error("the routes are not readonly")
		}
		if !strings.Contains(body, e.tr("hubsnat.routes_ro")) {
			t.Error("no reason")
		}
		v := snatSubmitted(form)
		v.Set("domain", "example.org")
		wantRedirect(t, snatSend(server, v), snatSettingsHQ+"&notice=hubsnat.saved")
		raw := e.fake.LastParams("SetSecureNATOption")
		if !strings.Contains(string(raw), `"ApplyDhcpPushRoutes_bool":false`) {
			t.Errorf("params %s", raw)
		}
		if got := e.fake.SecureNATOption("HQ").DhcpPushRoutes; got != o.DhcpPushRoutes {
			t.Errorf("routes %q", got)
		}
		// A form made to change them.
		_, form = snatSettingsGet(t, server, snatSettingsHQ)
		v = snatSubmitted(form)
		v.Set("routes", "10.1.0.0/255.255.0.0/192.168.30.254")
		before := e.fake.MethodCount("SetSecureNATOption")
		r := snatSend(server, v)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("hubsnat.err_locked"))
		if got := e.fake.MethodCount("SetSecureNATOption"); got != before {
			t.Errorf("%d writes", got-before)
		}
	})
	t.Run("routes restricted", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetCaps("b_suppport_push_route", 0)
		body, _ := snatSettingsGet(t, server, snatSettingsHQ)
		if strings.Contains(body, html.EscapeString(e.tr("hubsnat.routes_restricted"))) {
			t.Error("the note with no routes")
		}
		o := e.fake.SecureNATOption("HQ")
		o.DhcpPushRoutes = "10.0.0.0/255.0.0.0/192.168.30.254"
		e.fake.PutSecureNATOption("HQ", o)
		body, form := snatSettingsGet(t, server, snatSettingsHQ)
		if !strings.Contains(body, html.EscapeString(e.tr("hubsnat.routes_restricted"))) {
			t.Error("no note")
		}
		if has(controlOfAny(t, form, "routes"), "readonly") || !strings.Contains(form, `class="btn primary"`) {
			t.Error("the routes or Save are locked")
		}
	})
}

func TestHubSnatSettingsBadForm(t *testing.T) {
	e, server, _ := propsEnv(t)
	_, form := snatSettingsGet(t, server, snatSettingsHQ)
	reads := e.fake.MethodCount("GetSecureNATOption")
	for name, edit := range map[string]func(url.Values){
		"no ver":           func(v url.Values) { v.Del("ver") },
		"mtu twice":        func(v url.Values) { v.Add("mtu", "1400") },
		"no mtu":           func(v url.Values) { v.Del("mtu") },
		"no routes":        func(v url.Values) { v.Del("routes") },
		"no domain":        func(v url.Values) { v.Del("domain") },
		"no mac":           func(v url.Values) { v.Del("mac") },
		"use_nat twice":    func(v url.Values) { v.Add("use_nat", "on") },
		"save_log twice":   func(v url.Values) { v.Add("save_log", "on") },
		"use_dhcp twice":   func(v url.Values) { v.Add("use_dhcp", "") },
		"use_nat=yes":      func(v url.Values) { v.Set("use_nat", "yes") },
		"use_dhcp=1":       func(v url.Values) { v.Set("use_dhcp", "1") },
		"hub twice":        func(v url.Values) { v.Add("hub", "HQ") },
		"ver twice":        func(v url.Values) { v.Add("ver", v.Get("ver")) },
		"routes twice":     func(v url.Values) { v.Add("routes", "") },
		"domain twice":     func(v url.Values) { v.Add("domain", "x") },
		"a box and a twin": func(v url.Values) { v.Add("save_log", "") },
	} {
		v := snatSubmitted(form)
		edit(v)
		r := snatSend(server, v)
		if r.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d", name, r.Code)
		}
	}
	snatNoWrite(t, e)
	if n := e.fake.MethodCount("GetSecureNATOption"); n != reads {
		t.Errorf("GetSecureNATOption called %d times after the page", n-reads)
	}
	// An empty ver is a ver that does not match the settings: the page says so.
	v := snatSubmitted(form)
	v.Set("ver", "")
	if r := snatSend(server, v); r.Code != http.StatusConflict {
		t.Errorf("an empty ver: code %d", r.Code)
	}
	snatNoWrite(t, e)
}

func TestHubSnatSettingsNotSupported(t *testing.T) {
	e, server, _ := propsEnv(t)
	_, form := snatSettingsGet(t, server, snatSettingsHQ)
	e.fake.SetCaps("b_support_securenat", 0)
	wantRedirect(t, snatSend(server, snatSubmitted(form)), snatSettingsHQ)
	snatNoWrite(t, e)
}

func TestHubSnatSettingsHubGone(t *testing.T) {
	e, server, _ := propsEnv(t)
	_, form := snatSettingsGet(t, server, snatSettingsHQ)
	v := snatSubmitted(form)
	v.Set("hub", "NOPE")
	if r := snatSend(server, v); r.Code != http.StatusNotFound {
		t.Errorf("code %d", r.Code)
	}
	snatNoWrite(t, e)
}

// Every catalog key the form of internal/snat can answer is in both catalogs.
func TestHubSnatErrorKeysInCatalogs(t *testing.T) {
	src, err := os.ReadFile("../snat/form.go")
	if err != nil {
		t.Fatal(err)
	}
	keys := regexp.MustCompile(`"(hubsnat\.err_[a-z_0-9]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(keys) < 15 {
		t.Fatalf("found %d keys", len(keys))
	}
	e := newEnv(t)
	for _, m := range keys {
		for _, lang := range []string{"en", "it"} {
			if got, ok := e.cat[lang][m[1]]; !ok || got == "" {
				t.Errorf("%s has no text in %s", m[1], lang)
			}
		}
	}
}
