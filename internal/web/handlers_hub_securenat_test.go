// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const snatHQ = "/hub/securenat?hub=HQ"

// snatPost posts to path the fields given in pairs after csrf and hub.
func snatPost(b *browser, path string, kv ...string) *httptest.ResponseRecorder {
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return b.post(path, v)
}

// snatOffline puts HQ offline, with the credential of the server
// administrator's browser.
func snatOffline(t *testing.T, e *env, server *browser) {
	t.Helper()
	if _, err := e.srv.d.API.SetHubOnline(context.Background(), server.session().Cred, rpcapi.SetHubOnline{HubName: "HQ", Online: false}); err != nil {
		t.Fatal(err)
	}
}

func TestHubSecureNATStatus(t *testing.T) {
	for _, role := range []string{"server", "hub"} {
		t.Run(role, func(t *testing.T) {
			e, server, hub := propsEnv(t)
			b, path := server, "/hub/securenat?hub=hq"
			if role == "hub" {
				b, path = hub, "/hub/securenat"
			}
			t.Run("off", func(t *testing.T) {
				r := b.get(path)
				if r.Code != http.StatusOK {
					t.Fatalf("code %d\n%s", r.Code, r.Body.String())
				}
				body := r.Body.String()
				wantBody(t, r, e.tr("nav.hub_securenat"), e.tr("hubsnat.tab_status"), e.tr("hubsnat.tab_settings"), e.tr("hubsnat.tab_nat"), e.tr("hubsnat.tab_dhcp"),
					e.tr("hubsnat.intro", isolate("HQ")), e.tr("hubsnat.warning_head"), e.tr("hubsnat.warning"), e.tr("hubsnat.warning_more"),
					e.tr("hubsnat.state_off"), e.tr("hubsnat.enable"), `action="/hub/securenat/enable"`, e.tr("hubsnat.ext_link"), e.tr("hubsnat.refresh"),
					`id="securenat-refresh" href="`+path+`"`)
				for _, link := range []string{"/hub/securenat/settings?hub=HQ", "/hub/securenat/nat?hub=HQ", "/hub/securenat/dhcp?hub=HQ", "/hub/properties/ext?hub=HQ"} {
					if !slices.Contains(hrefs(body), link) {
						t.Errorf("no link %s in %q", link, hrefs(body))
					}
				}
				for _, k := range []string{"hubsnat.st_tcp", "hubsnat.st_udp", "hubsnat.st_icmp", "hubsnat.st_dns", "hubsnat.st_dhcp", "hubsnat.st_kernel", "hubsnat.st_raw", "hubsnat.disable", "hubsnat.disable_note"} {
					if strings.Contains(body, e.tr(k)) {
						t.Errorf("SecureNAT is off, and the page has %s", k)
					}
				}
				if strings.Contains(body, " disabled aria-describedby=") {
					t.Error("a disabled control")
				}
				if n := e.fake.MethodCount("GetSecureNATStatus"); n != 0 {
					t.Errorf("GetSecureNATStatus called %d times", n)
				}
			})
			t.Run("on", func(t *testing.T) {
				e.fake.SetSecureNAT("HQ", true)
				e.fake.SetNatStatus("HQ", rpcapi.NatStatus{NumTcpSessions: 3, NumUdpSessions: 17, IsKernelMode: true})
				r := b.get(path)
				body := r.Body.String()
				wantBody(t, r, e.tr("hubsnat.state_on"), e.tr("hubsnat.disable"), e.tr("hubsnat.disable_note"), `action="/hub/securenat/disable"`,
					e.tr("hubsnat.st_tcp"), e.tr("hubsnat.st_udp"), e.tr("hubsnat.st_icmp"), e.tr("hubsnat.st_dns"), e.tr("hubsnat.st_dhcp"),
					e.tr("hubsnat.st_kernel"), e.tr("hubsnat.st_raw"), "<dd>3</dd>", "<dd>17</dd>", "<dd>"+e.tr("hubsnat.yes")+"</dd>", "<dd>"+e.tr("hubsnat.no")+"</dd>")
				if strings.Contains(body, `action="/hub/securenat/enable"`) {
					t.Error("SecureNAT is on, and the page has Enable")
				}
				if n := e.fake.MethodCount("GetSecureNATStatus"); n != 1 {
					t.Errorf("GetSecureNATStatus called %d times", n)
				}
			})
			t.Run("on, Hub offline", func(t *testing.T) {
				snatOffline(t, e, server)
				before := e.fake.MethodCount("GetSecureNATStatus")
				r := b.get(path)
				body := r.Body.String()
				wantBody(t, r, e.tr("hubsnat.state_waiting_pill"), e.tr("hubsnat.state_waiting"), e.tr("hubsnat.disable"), `action="/hub/securenat/disable"`)
				if !slices.Contains(hrefs(body), "/hub/status?hub=HQ") {
					t.Errorf("no link to the Status of the Hub in %q", hrefs(body))
				}
				if strings.Contains(body, e.tr("hubsnat.st_tcp")) {
					t.Error("the counters of a SecureNAT that does not run")
				}
				if n := e.fake.MethodCount("GetSecureNATStatus"); n != before {
					t.Errorf("GetSecureNATStatus called while the Hub is offline")
				}
			})
		})
	}
	t.Run("not supported", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.SetCaps("b_support_securenat", 0)
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			r := b.get(snatHQ)
			body := r.Body.String()
			if r.Code != http.StatusOK {
				t.Fatalf("%s: code %d", name, r.Code)
			}
			wantBody(t, r, e.tr("hubsnat.unsupported"))
			if strings.Contains(body, `action="/hub/securenat/`) || strings.Contains(body, e.tr("hubsnat.enable")) || strings.Contains(body, e.tr("hubsnat.state_off")) {
				t.Errorf("%s: a button or a state on an unsupported server\n%s", name, body)
			}
		}
		for _, m := range []string{"GetHubStatus", "GetSecureNATStatus", "GetSecureNATOption"} {
			if n := e.fake.MethodCount(m); n != 0 {
				t.Errorf("%s called %d times", m, n)
			}
		}
	})
	t.Run("notices", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		for key, warn := range map[string]bool{"hubsnat.enabled": false, "hubsnat.disabled": false, "hubsnat.already_on": false,
			"hubsnat.already_off": false, "hubsnat.state_not_applied": true} {
			body := server.get(snatHQ + "&notice=" + key).Body.String()
			class := "alert ok"
			if warn {
				class = "alert warn"
			}
			if !strings.Contains(body, `<div class="`+class+`" role="status">`) || !strings.Contains(body, e.tr(key)) {
				t.Errorf("notice %s", key)
			}
		}
		body := server.get(snatHQ + "&notice=hubsnat.no_such_key").Body.String()
		if strings.Contains(body, "hubsnat.no_such_key") || strings.Contains(body, `role="status"`) {
			t.Error("a notice that is not in the list")
		}
	})
}

func TestHubSecureNATEnable(t *testing.T) {
	for _, role := range []string{"server", "hub"} {
		t.Run(role, func(t *testing.T) {
			e, server, hub := propsEnv(t)
			b := server
			if role == "hub" {
				b = hub
			}
			t.Run("confirmation", func(t *testing.T) {
				r := snatPost(b, "/hub/securenat/enable")
				if r.Code != http.StatusOK {
					t.Fatalf("code %d\n%s", r.Code, r.Body.String())
				}
				body := r.Body.String()
				wantBody(t, r, e.tr("hubsnat.enable_head"), e.tr("hubsnat.enable_body"), "192.168.30.1", "255.255.255.0",
					e.tr("hubsnat.sum_nat_on"), "192.168.30.10", "192.168.30.200", e.tr("hubsnat.tab_settings"),
					`action="/hub/securenat/enable"`, `name="confirm" value="yes"`, `name="hub" value="HQ"`, e.tr("hubsnat.enable"))
				if !slices.Contains(hrefs(body), "/hub/securenat/settings?hub=HQ") || !slices.Contains(hrefs(body), snatHQ) {
					t.Errorf("no link to Settings or back to Status in %q", hrefs(body))
				}
				if n := e.fake.MethodCount("EnableSecureNAT"); n != 0 || e.fake.SecureNATOn("HQ") {
					t.Errorf("EnableSecureNAT called %d times", n)
				}
			})
			t.Run("confirmation with NAT and DHCP off", func(t *testing.T) {
				o := e.fake.SecureNATOption("HQ")
				o.UseNat, o.UseDhcp = false, false
				e.fake.PutSecureNATOption("HQ", o)
				r := snatPost(b, "/hub/securenat/enable")
				wantBody(t, r, e.tr("hubsnat.sum_nat_off"), e.tr("hubsnat.sum_dhcp_off"))
				if strings.Contains(r.Body.String(), "192.168.30.200") {
					t.Error("the range of a Virtual DHCP Server that is off")
				}
				e.fake.PutSecureNATOption("HQ", func() rpcapi.VhOption { o.UseNat, o.UseDhcp = true, true; return o }())
			})
			t.Run("confirmed", func(t *testing.T) {
				wantRedirect(t, snatPost(b, "/hub/securenat/enable", "confirm", "yes"), snatHQ+"&notice=hubsnat.enabled")
				if !e.fake.SecureNATOn("HQ") || e.fake.MethodCount("EnableSecureNAT") != 1 {
					t.Errorf("SecureNAT on %v, EnableSecureNAT called %d times", e.fake.SecureNATOn("HQ"), e.fake.MethodCount("EnableSecureNAT"))
				}
				if !auditLine(e, `"action":"hub_securenat_enabled"`, `"method":"EnableSecureNAT"`, `"result":"ok"`, `"hub":"HQ"`) {
					t.Errorf("audit\n%s", e.audit.String())
				}
			})
			t.Run("already on", func(t *testing.T) {
				wantRedirect(t, snatPost(b, "/hub/securenat/enable", "confirm", "yes"), snatHQ+"&notice=hubsnat.already_on")
				wantRedirect(t, snatPost(b, "/hub/securenat/enable"), snatHQ+"&notice=hubsnat.already_on")
				if n := e.fake.MethodCount("EnableSecureNAT"); n != 1 {
					t.Errorf("EnableSecureNAT called %d times", n)
				}
				if !e.auditHas(`"action":"hub_securenat_enabled"`) || strings.Count(e.audit.String(), `"action":"hub_securenat_enabled"`) != 1 {
					t.Error("a write the panel stopped is in the audit")
				}
				if !e.auditHas(`"msg":"securenat not written"`) || !e.auditHas(`"reason":"already"`) {
					t.Errorf("no line in the log\n%s", e.audit.String())
				}
			})
		})
	}
	t.Run("a bad form", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		for name, r := range map[string]*httptest.ResponseRecorder{
			"confirm=maybe":   snatPost(server, "/hub/securenat/enable", "confirm", "maybe"),
			"confirm twice":   snatPost(server, "/hub/securenat/enable", "confirm", "yes", "confirm", "yes"),
			"no Hub":          server.post("/hub/securenat/enable", url.Values{"csrf": {server.sessionCSRF()}, "confirm": {"yes"}}),
			"hub twice":       snatPost(server, "/hub/securenat/enable", "hub", "HQ", "confirm", "yes"),
			"confirm=YES":     snatPost(server, "/hub/securenat/enable", "confirm", "YES"),
			"confirm no":      snatPost(server, "/hub/securenat/enable", "confirm", "no"),
			"confirm with sp": snatPost(server, "/hub/securenat/enable", "confirm", "yes "),
		} {
			if r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		if n := e.fake.MethodCount("EnableSecureNAT"); n != 0 {
			t.Errorf("EnableSecureNAT called %d times", n)
		}
	})
	t.Run("not supported", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetCaps("b_support_securenat", 0)
		wantRedirect(t, snatPost(server, "/hub/securenat/enable", "confirm", "yes"), snatHQ)
		wantRedirect(t, snatPost(server, "/hub/securenat/disable"), snatHQ)
		if n := e.fake.MethodCount("EnableSecureNAT") + e.fake.MethodCount("DisableSecureNAT"); n != 0 {
			t.Errorf("%d writes", n)
		}
	})
	t.Run("a Hub that is not there", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		r := server.post("/hub/securenat/enable", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"NOPE"}, "confirm": {"yes"}})
		if r.Code != http.StatusNotFound {
			t.Errorf("code %d", r.Code)
		}
		if n := e.fake.MethodCount("EnableSecureNAT"); n != 0 {
			t.Errorf("EnableSecureNAT called %d times", n)
		}
	})
	t.Run("the server refuses", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("EnableSecureNAT", 46)
		r := snatPost(server, "/hub/securenat/enable", "confirm", "yes")
		if r.Code == http.StatusSeeOther {
			t.Errorf("a refusal redirects to %s", r.Header().Get("Location"))
		}
		if n := e.fake.MethodCount("EnableSecureNAT"); n != 1 {
			t.Errorf("EnableSecureNAT called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_securenat_enabled"`, `"result":"refused"`)
	})
}

func TestHubSecureNATDisable(t *testing.T) {
	for _, role := range []string{"server", "hub"} {
		t.Run(role, func(t *testing.T) {
			e, server, hub := propsEnv(t)
			b := server
			if role == "hub" {
				b = hub
			}
			e.fake.SetSecureNAT("HQ", true)
			wantRedirect(t, snatPost(b, "/hub/securenat/disable"), snatHQ+"&notice=hubsnat.disabled")
			if e.fake.SecureNATOn("HQ") || e.fake.MethodCount("DisableSecureNAT") != 1 {
				t.Errorf("SecureNAT on %v, DisableSecureNAT called %d times", e.fake.SecureNATOn("HQ"), e.fake.MethodCount("DisableSecureNAT"))
			}
			if !auditLine(e, `"action":"hub_securenat_disabled"`, `"method":"DisableSecureNAT"`, `"result":"ok"`, `"hub":"HQ"`) {
				t.Errorf("audit\n%s", e.audit.String())
			}
			wantRedirect(t, snatPost(b, "/hub/securenat/disable"), snatHQ+"&notice=hubsnat.already_off")
			if n := e.fake.MethodCount("DisableSecureNAT"); n != 1 {
				t.Errorf("DisableSecureNAT called %d times", n)
			}
		})
	}
	t.Run("a bad form", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetSecureNAT("HQ", true)
		for name, r := range map[string]*httptest.ResponseRecorder{
			"no Hub":    server.post("/hub/securenat/disable", url.Values{"csrf": {server.sessionCSRF()}}),
			"hub twice": snatPost(server, "/hub/securenat/disable", "hub", "HQ"),
		} {
			if r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		if n := e.fake.MethodCount("DisableSecureNAT"); n != 0 {
			t.Errorf("DisableSecureNAT called %d times", n)
		}
	})
}

func TestHubSecureNATUncertain(t *testing.T) {
	t.Run("Enable", func(t *testing.T) {
		t.Run("reply lost, applied", func(t *testing.T) {
			e, server, _ := propsEnv(t)
			e.fake.DropAfter("EnableSecureNAT")
			wantRedirect(t, snatPost(server, "/hub/securenat/enable", "confirm", "yes"), snatHQ+"&notice=hubsnat.enabled")
			if n := e.fake.MethodCount("EnableSecureNAT"); n != 1 {
				t.Errorf("EnableSecureNAT called %d times", n)
			}
			wantAudit(t, e, `"action":"hub_securenat_enabled"`, `"result":"uncertain"`)
		})
		t.Run("request lost, not applied", func(t *testing.T) {
			e, server, _ := propsEnv(t)
			e.fake.DropBefore("EnableSecureNAT")
			wantRedirect(t, snatPost(server, "/hub/securenat/enable", "confirm", "yes"), snatHQ+"&notice=hubsnat.state_not_applied")
			if n := e.fake.MethodCount("EnableSecureNAT"); n != 1 {
				t.Errorf("EnableSecureNAT called %d times", n)
			}
			if e.fake.SecureNATOn("HQ") {
				t.Error("SecureNAT is on")
			}
		})
		t.Run("reply lost and the state cannot be read", func(t *testing.T) {
			e, server, _ := propsEnv(t)
			e.fake.DropAfter("EnableSecureNAT")
			e.fake.RefuseAfter("GetHubStatus", 1, 52) // the read under the lock passes, the check does not
			r := snatPost(server, "/hub/securenat/enable", "confirm", "yes")
			wantBody(t, r, e.tr("write.uncertain"))
			if n := e.fake.MethodCount("EnableSecureNAT"); n != 1 {
				t.Errorf("EnableSecureNAT called %d times", n)
			}
		})
	})
	t.Run("Disable", func(t *testing.T) {
		t.Run("reply lost, applied", func(t *testing.T) {
			e, server, _ := propsEnv(t)
			e.fake.SetSecureNAT("HQ", true)
			e.fake.DropAfter("DisableSecureNAT")
			wantRedirect(t, snatPost(server, "/hub/securenat/disable"), snatHQ+"&notice=hubsnat.disabled")
			if n := e.fake.MethodCount("DisableSecureNAT"); n != 1 {
				t.Errorf("DisableSecureNAT called %d times", n)
			}
			wantAudit(t, e, `"action":"hub_securenat_disabled"`, `"result":"uncertain"`)
		})
		t.Run("request lost, not applied", func(t *testing.T) {
			e, server, _ := propsEnv(t)
			e.fake.SetSecureNAT("HQ", true)
			e.fake.DropBefore("DisableSecureNAT")
			wantRedirect(t, snatPost(server, "/hub/securenat/disable"), snatHQ+"&notice=hubsnat.state_not_applied")
			if n := e.fake.MethodCount("DisableSecureNAT"); n != 1 {
				t.Errorf("DisableSecureNAT called %d times", n)
			}
		})
	})
}

func TestHubSecureNATDenied(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_securenat", 1)
	for _, on := range []bool{false, true} {
		e.fake.SetSecureNAT("HQ", on)
		body := hub.get("/hub/securenat").Body.String()
		action, key := "/hub/securenat/enable", "hubsnat.enable"
		if on {
			action, key = "/hub/securenat/disable", "hubsnat.disable"
		}
		form := formOf(body, action)
		if form == "" || !strings.Contains(form, " disabled aria-describedby=") || !strings.Contains(form, e.tr(key)) {
			t.Errorf("SecureNAT on %v: the button is not off\n%s", on, form)
			continue
		}
		if id, txt := reasonOf(body, form); id == "" || !strings.Contains(txt, e.tr("hub.blocked_by", "no_securenat")) {
			t.Errorf("SecureNAT on %v: the reason is %q (%q)", on, id, txt)
		}
	}
	e.fake.SetSecureNAT("HQ", false)
	for name, r := range map[string]*httptest.ResponseRecorder{
		"enable":         snatPost(hub, "/hub/securenat/enable", "confirm", "yes"),
		"enable, asking": snatPost(hub, "/hub/securenat/enable"),
	} {
		if r.Code != http.StatusForbidden {
			t.Errorf("%s: code %d", name, r.Code)
		}
		wantBody(t, r, e.tr("hub.denied_option", "no_securenat"))
	}
	e.fake.SetSecureNAT("HQ", true)
	r := snatPost(hub, "/hub/securenat/disable")
	if r.Code != http.StatusForbidden {
		t.Errorf("disable: code %d", r.Code)
	}
	wantBody(t, r, e.tr("hub.denied_option", "no_securenat"))
	if n := e.fake.MethodCount("EnableSecureNAT") + e.fake.MethodCount("DisableSecureNAT"); n != 0 {
		t.Errorf("%d writes", n)
	}
	if !e.fake.SecureNATOn("HQ") {
		t.Error("SecureNAT was turned off")
	}
	if e.auditHas(`"action":"hub_securenat_`) || !e.auditHas(`"reason":"denied"`) {
		t.Errorf("audit or log\n%s", e.audit.String())
	}
	// The administrator of the server is not bound by the Admin Option.
	body := server.get(snatHQ).Body.String()
	if strings.Contains(body, " disabled aria-describedby=") {
		t.Error("a disabled button for the administrator of the server")
	}
	wantRedirect(t, snatPost(server, "/hub/securenat/disable"), snatHQ+"&notice=hubsnat.disabled")
	wantRedirect(t, snatPost(server, "/hub/securenat/enable", "confirm", "yes"), snatHQ+"&notice=hubsnat.enabled")
}

func TestHubSecureNATLinks(t *testing.T) {
	e, server, hub := sessionsEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_securenat", 1) // the link stays, the page says why
	for name, tc := range map[string]struct {
		b    *browser
		path string
	}{"server": {server, "/hub/sessions?hub=HQ"}, "hub": {hub, "/hub/sessions"}} {
		body := tc.b.get(tc.path).Body.String()
		_, rest, ok := strings.Cut(body, `id="why-securenat">`)
		if !ok {
			t.Fatalf("%s: no why-securenat note", name)
		}
		note, _, _ := strings.Cut(rest, "</p>")
		if !strings.Contains(note, `<a href="/hub/securenat?hub=HQ">`+e.tr("hubsess.link_securenat")+`</a>`) {
			t.Errorf("%s: the note has no link\n%s", name, note)
		}
	}
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		body := b.get("/hub/status?hub=HQ").Body.String()
		if !strings.Contains(body, `<dd><a href="/hub/securenat?hub=HQ">`) {
			t.Errorf("%s: the SecureNAT row of the Status of the Hub is not a link\n%s", name, body)
		}
	}
	// The menu has the item, after the Access List and before the Cascade
	// Connections.
	body := server.get(snatHQ).Body.String()
	wantBody(t, server.get(snatHQ), `href="/hub/securenat?hub=HQ" aria-current="page"><svg`, e.tr("nav.hub_securenat"))
	a, s, c := strings.Index(body, `href="/hub/access?hub=HQ"`), strings.Index(body, `href="/hub/securenat?hub=HQ"`), strings.Index(body, `href="/cascades?hub=HQ"`)
	if !(a >= 0 && a < s && s < c) {
		t.Errorf("menu order: access %d, securenat %d, cascades %d", a, s, c)
	}
}
