// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/snat"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// SecureNAT of a Virtual Hub against a real vpnserver, on both editions (spec
// 3, 5): the switch with its confirmation, the waiting state of an offline
// Hub, the Settings form (one field per group changed, and every other field
// as the server had it), settings the Server Manager would not accept left
// alone, the Virtual Hub Administrator with the Admin Options of spec 3.5, and
// the NAT and DHCP tables.

const snatHub = "Rete"

// snatDomain and snatRoutes are what the form writes; the server normalizes
// the routes to network/mask/gateway.
const (
	snatDomain      = "lab.example.test"
	snatDomain2     = "altro.example.test"
	snatRoutesForm  = "10.0.0.0/8/192.168.30.254"
	snatRoutesStore = "10.0.0.0/255.0.0.0/192.168.30.254"
)

func TestRealSecureNAT(t *testing.T) {
	t.Run("5.2.5189", func(t *testing.T) {
		srv, _ := startImage(t, engine(t), defaultVPNServerImage)
		runSecureNAT(t, srv.APIURL)
	})
	t.Run("4.42", func(t *testing.T) {
		apiURL, _ := StartStableVPNServer(t)
		runSecureNAT(t, apiURL)
	})
}

// snatOpt is VhOption in the form the panel compares it: empty addresses as
// "0.0.0.0", the routes normalized, the flag of the routes on.
func snatOpt(o rpcapi.VhOption) rpcapi.VhOption { return snat.Canonical(o) }

func runSecureNAT(t *testing.T, apiURL string) {
	log := &logBuffer{}
	admin := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := admin.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	admin.wantRedirect(admin.setupPassword(adminPassword), "/dashboard")
	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	tr := func(key string, args ...any) string { return cat.T("en", key, args...) }
	api, cred := admin.prober.API, rpc.Credential{Password: adminPassword}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	hubPw := randomPassword(t)
	if _, err := api.CreateHub(ctx, cred, rpcapi.CreateHub{HubName: snatHub, AdminPasswordPlainText: hubPw, Online: true}); err != nil {
		t.Fatalf("CreateHub %s: %v", snatHub, err)
	}

	caps, err := api.GetCaps(ctx, cred)
	if err != nil {
		t.Fatalf("GetCaps: %v", err)
	}
	capVal := func(name string) string {
		for _, c := range caps.CapsList {
			if c.CapsName == name {
				return jsonNumber(c.CapsValue)
			}
		}
		return "absent"
	}
	// The routes can be written only when the server has the push of the
	// routes (spec 3.7): the form says so itself, and the test follows it.
	routesWritable := capVal("b_suppport_push_route_config") != "absent" && capVal("b_suppport_push_route_config") != "0"
	t.Logf("capabilities: b_support_securenat=%s b_suppport_push_route_config=%s b_suppport_push_route=%s b_virtual_nat_disabled=%s",
		capVal("b_support_securenat"), capVal("b_suppport_push_route_config"), capVal("b_suppport_push_route"), capVal("b_virtual_nat_disabled"))
	if capVal("b_support_securenat") == "absent" || capVal("b_support_securenat") == "0" {
		t.Fatalf("the server does not support SecureNAT (b_support_securenat=%s)", capVal("b_support_securenat"))
	}

	status := func() rpcapi.HubStatus {
		t.Helper()
		got, err := api.GetHubStatus(ctx, cred, rpcapi.HubStatus{HubName: snatHub})
		if err != nil {
			t.Fatalf("GetHubStatus: %v", err)
		}
		return got
	}
	option := func() rpcapi.VhOption {
		t.Helper()
		got, err := api.GetSecureNATOption(ctx, cred, rpcapi.VhOption{RpcHubName: snatHub})
		if err != nil {
			t.Fatalf("GetSecureNATOption: %v", err)
		}
		return got
	}
	// natSessions are the sessions of SecureNAT of the Hub; the session is
	// made by the server in the background, so the test waits for it.
	natSessions := func() []string {
		t.Helper()
		got, err := api.EnumSession(ctx, cred, rpcapi.EnumSession{HubName: snatHub})
		if err != nil {
			t.Fatalf("EnumSession: %v", err)
		}
		var names []string
		for _, it := range got.SessionList {
			if strings.HasPrefix(it.Name, "SID-SECURENAT-") {
				names = append(names, it.Name)
			}
		}
		return names
	}
	waitSessions := func(what string, want bool) {
		t.Helper()
		var names []string
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(250 * time.Millisecond) {
			if names = natSessions(); (len(names) > 0) == want || !time.Now().Before(end) {
				break
			}
		}
		if (len(names) > 0) != want {
			t.Errorf("%s: SID-SECURENAT-* sessions = %v, want some: %v", what, names, want)
		} else if want {
			t.Logf("%s: SecureNAT sessions %v", what, names)
		}
	}
	setOnline := func(online bool) {
		t.Helper()
		if _, err := api.SetHubOnline(ctx, cred, rpcapi.SetHubOnline{HubName: snatHub, Online: online}); err != nil {
			t.Fatalf("SetHubOnline %v: %v", online, err)
		}
	}

	statusPage := hubPath("/hub/securenat", snatHub)
	settingsPage := hubPath("/hub/securenat/settings", snatHub)
	get := func(d *daemon, path string) string {
		t.Helper()
		return getOK(d.with(t), path)
	}
	redirected := func(d *daemon, what string, rec *httptest.ResponseRecorder, want string) {
		t.Helper()
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Fatalf("%s: %s; want 303 %s", what, brief(rec), want)
		}
		get(d, want)
	}

	// --- 0. what a fresh Hub reads --------------------------------------------
	first := option()
	t.Logf("first GetSecureNATOption: ip=%q mask=%q dhcp %q-%q mask %q gw %q dns %q %q mtu=%d tcp=%d udp=%d lease=%d domain=%q routes=%q apply=%v nat=%v dhcp=%v log=%v",
		first.Ip, first.Mask, first.DhcpLeaseIPStart, first.DhcpLeaseIPEnd, first.DhcpSubnetMask, first.DhcpGatewayAddress,
		first.DhcpDnsServerAddress, first.DhcpDnsServerAddress2, first.Mtu, first.NatTcpTimeout, first.NatUdpTimeout,
		first.DhcpExpireTimeSpan, first.DhcpDomainName, first.DhcpPushRoutes, first.ApplyDhcpPushRoutes, first.UseNat, first.UseDhcp, first.SaveLog)
	if status().SecureNATEnabled {
		t.Fatal("a fresh Hub has SecureNAT enabled")
	}

	// --- 1. enable with the confirmation, disable -----------------------------
	page := get(admin, statusPage)
	mustContain(t, "the Status tab of a Hub with SecureNAT off", page, tr("hubsnat.state_off"))
	rec := admin.do("POST", "/hub/securenat/enable", formFromPage(t, page, "/hub/securenat/enable"))
	if rec.Code != http.StatusOK {
		t.Fatalf("enable, first POST: %s; want the confirmation", brief(rec))
	}
	mustContain(t, "the confirmation", rec.Body.String(), tr("hubsnat.enable_head"))
	if status().SecureNATEnabled {
		t.Fatal("SecureNAT is enabled by the POST that asks for the confirmation")
	}
	answer := formFromPage(t, rec.Body.String(), "/hub/securenat/enable")
	if answer.Get("confirm") != "yes" {
		t.Fatalf("the confirmation has confirm = %q", answer.Get("confirm"))
	}
	redirected(admin, "enable", admin.do("POST", "/hub/securenat/enable", answer), withNoticeKey(statusPage, "hubsnat.enabled"))
	if !status().SecureNATEnabled {
		t.Error("after the enable GetHubStatus.SecureNATEnabled is false")
	}
	waitSessions("after the enable", true)
	page = get(admin, statusPage)
	mustContain(t, "the Status tab of a Hub with SecureNAT on", page, tr("hubsnat.state_on"))
	mustContain(t, "the Status tab of a Hub with SecureNAT on", page, tr("hubsnat.counters_title"))
	mustContain(t, "the Status tab of a Hub with SecureNAT on", page, `action="/hub/securenat/disable"`)

	redirected(admin, "disable", admin.do("POST", "/hub/securenat/disable", formFromPage(t, page, "/hub/securenat/disable")), withNoticeKey(statusPage, "hubsnat.disabled"))
	if status().SecureNATEnabled {
		t.Error("after the disable GetHubStatus.SecureNATEnabled is true")
	}
	waitSessions("after the disable", false)
	// Once more: SecureNAT is already off, the panel writes nothing.
	redirected(admin, "disable again", admin.do("POST", "/hub/securenat/disable", formFromPage(t, page, "/hub/securenat/disable")), withNoticeKey(statusPage, "hubsnat.already_off"))

	// --- 2. the offline Hub: enabled, but waiting -----------------------------
	setOnline(false)
	page = get(admin, statusPage)
	rec = admin.do("POST", "/hub/securenat/enable", formFromPage(t, page, "/hub/securenat/enable"))
	if rec.Code != http.StatusOK {
		t.Fatalf("enable on the offline Hub, first POST: %s; want the confirmation", brief(rec))
	}
	redirected(admin, "enable on the offline Hub", admin.do("POST", "/hub/securenat/enable", formFromPage(t, rec.Body.String(), "/hub/securenat/enable")), withNoticeKey(statusPage, "hubsnat.enabled"))
	if hs := status(); !hs.SecureNATEnabled || hs.Online {
		t.Errorf("offline Hub: SecureNATEnabled = %v, Online = %v; want true, false", hs.SecureNATEnabled, hs.Online)
	}
	page = get(admin, statusPage)
	mustContain(t, "the Status tab of the offline Hub", page, tr("hubsnat.state_waiting_pill"))
	mustContain(t, "the Status tab of the offline Hub", page, tr("hubsnat.state_waiting"))
	mustNotContain(t, "the Status tab of the offline Hub", page, tr("hubsnat.counters_title"))
	if names := natSessions(); len(names) > 0 {
		t.Errorf("the Hub is offline and has the SecureNAT sessions %v", names)
	}
	// The tables say why they are empty, and do not ask the server.
	mustContain(t, "the NAT table of the offline Hub", get(admin, hubPath("/hub/securenat/nat", snatHub)), tr("hubsnat.hub_offline"))
	setOnline(true)
	if hs := status(); !hs.SecureNATEnabled || !hs.Online {
		t.Errorf("online again: SecureNATEnabled = %v, Online = %v; want true, true", hs.SecureNATEnabled, hs.Online)
	}
	waitSessions("the Hub online again", true)
	mustContain(t, "the Status tab of the Hub online again", get(admin, statusPage), tr("hubsnat.state_on"))

	// --- 3. the tables of SecureNAT that runs: empty lists --------------------
	for _, c := range []struct{ path, empty string }{
		{"/hub/securenat/nat", "hubsnat.nat_empty"},
		{"/hub/securenat/dhcp", "hubsnat.dhcp_empty"},
	} {
		body := get(admin, hubPath(c.path, snatHub))
		mustContain(t, c.path, body, tr(c.empty))
		mustContain(t, c.path, body, `class="table-wrap"`)
	}

	// SecureNAT off for the settings, from the panel.
	page = get(admin, statusPage)
	redirected(admin, "disable", admin.do("POST", "/hub/securenat/disable", formFromPage(t, page, "/hub/securenat/disable")), withNoticeKey(statusPage, "hubsnat.disabled"))

	// --- 4. the Settings: one field per group ----------------------------------
	before := option()
	saveLog := !before.SaveLog
	f := pageForm(t, get(admin, settingsPage), "/hub/securenat/settings")
	if f.Get("ver") == "" || f.Get("mtu") != jsonNumber(before.Mtu) || f.Get("lease") != jsonNumber(before.DhcpExpireTimeSpan) {
		t.Fatalf("the form of the settings: ver %q, mtu %q, lease %q; the server has mtu %d, lease %d", f.Get("ver"), f.Get("mtu"), f.Get("lease"), before.Mtu, before.DhcpExpireTimeSpan)
	}
	if before.UseNat != (f.Get("use_nat") == "on") || before.UseDhcp != (f.Get("use_dhcp") == "on") {
		t.Errorf("the form shows use_nat %q, use_dhcp %q; the server has %v, %v", f.Get("use_nat"), f.Get("use_dhcp"), before.UseNat, before.UseDhcp)
	}
	f.Set("mtu", "1400")
	f.Set("lease", "3600")
	f.Set("domain", snatDomain)
	if saveLog {
		f.Set("save_log", "on")
	} else {
		f.Del("save_log")
	}
	if routesWritable {
		f.Set("routes", snatRoutesForm)
	}
	off := log.mark()
	savedURL := withNoticeKey(settingsPage, "hubsnat.saved")
	redirected(admin, "save the settings", admin.do("POST", "/hub/securenat/settings", f), savedURL)
	after := option()
	want := snatOpt(before)
	want.Mtu, want.DhcpExpireTimeSpan, want.DhcpDomainName, want.SaveLog = 1400, 3600, snatDomain, saveLog
	if routesWritable {
		want.DhcpPushRoutes = snatRoutesStore
	}
	if d := diffStruct(want, snatOpt(after)); len(d) > 0 {
		t.Errorf("after the save the server differs from the settings read before in %v beyond mtu, lease, domain, log and routes:\nwant %+v\ngot  %+v", d, want, snatOpt(after))
	}
	if routesWritable && after.DhcpPushRoutes != snatRoutesStore {
		t.Errorf("the routes the server reads = %q, want %q", after.DhcpPushRoutes, snatRoutesStore)
	}
	t.Logf("after the save: routes=%q apply=%v (before %q, %v)", after.DhcpPushRoutes, after.ApplyDhcpPushRoutes, before.DhcpPushRoutes, before.ApplyDhcpPushRoutes)
	wantGroups := "nat,dhcp,log"
	if routesWritable {
		wantGroups = "nat,dhcp,routes,log"
	}
	audited := false
	for _, l := range log.since(t, off) {
		if l["action"] == "hub_securenat_saved" {
			audited = true
			if l["detail"] != wantGroups || l["method"] != "SetSecureNATOption" || l["result"] != "ok" || l["hub"] != snatHub {
				t.Errorf("audit of the save: %v; want detail %q", l, wantGroups)
			}
		}
	}
	if !audited {
		t.Error("the save is not in the audit")
	}
	noSecret(t, "the panel's log", log.String(), snatDomain)
	noSecret(t, "the panel's log", log.String(), "192.168.30.254")

	// The same form again: nothing to save, nothing written.
	redirected(admin, "save again", admin.do("POST", "/hub/securenat/settings", pageForm(t, get(admin, settingsPage), "/hub/securenat/settings")), withNoticeKey(settingsPage, "hubsnat.nothing_changed"))
	if again := option(); diffStruct(after, again) != nil {
		t.Errorf("a save that changes nothing changed the server in %v", diffStruct(after, again))
	}

	// --- 5. settings outside the Server Manager's limits stay as they are -----
	odd := snatOpt(after)
	odd.RpcHubName = snatHub
	odd.Mtu, odd.UseNat = 9000, false
	if _, err := api.SetSecureNATOption(ctx, cred, odd); err != nil {
		t.Fatalf("SetSecureNATOption with Mtu 9000 and the NAT off: %v", err)
	}
	if got := option(); got.Mtu != 9000 || got.UseNat {
		t.Fatalf("the server reads mtu %d, use_nat %v after the write; want 9000, false", got.Mtu, got.UseNat)
	}
	base := option()
	f = pageForm(t, get(admin, settingsPage), "/hub/securenat/settings")
	if f.Get("mtu") != "9000" {
		t.Errorf("the form shows mtu %q; the server has 9000", f.Get("mtu"))
	}
	f.Set("domain", snatDomain2)
	redirected(admin, "save the domain alone", admin.do("POST", "/hub/securenat/settings", f), savedURL)
	got := option()
	want = snatOpt(base)
	want.DhcpDomainName = snatDomain2
	if d := diffStruct(want, snatOpt(got)); len(d) > 0 {
		t.Errorf("after the save of the domain the server differs in %v:\nwant %+v\ngot  %+v", d, want, snatOpt(got))
	}
	if got.Mtu != 9000 || got.UseNat {
		t.Errorf("after the save of the domain mtu = %d, use_nat = %v; want 9000, false", got.Mtu, got.UseNat)
	}

	// --- 6. the Virtual Hub Administrator -------------------------------------
	hub := admin.fresh()
	hub.wantRedirect(hub.loginHub(snatHub, hubPw), "/hub/status?hub="+snatHub)

	// no_securenat: the buttons are off, and a forced POST is refused.
	setHubOptions(t, ctx, api, cred, snatHub, map[string]uint32{"no_securenat": 1})
	page = get(hub, statusPage)
	if !regexp.MustCompile(`<button class="btn primary" disabled`).MatchString(page) || !strings.Contains(page, `id="securenat-why"`) {
		t.Error("the Status tab of the Virtual Hub Administrator with no_securenat has the enable button on")
	}
	off = log.mark()
	rec = hub.do("POST", "/hub/securenat/enable", url.Values{"csrf": {hub.csrf(statusPage)}, "hub": {snatHub}, "confirm": {"yes"}})
	if rec.Code != http.StatusForbidden {
		t.Errorf("enable by the Virtual Hub Administrator with no_securenat: %s; want 403", brief(rec))
	}
	if status().SecureNATEnabled {
		t.Error("SecureNAT was enabled by the Virtual Hub Administrator with no_securenat")
	}
	if rec := hub.do("POST", "/hub/securenat/settings", pageForm(t, get(hub, settingsPage), "/hub/securenat/settings")); rec.Code != http.StatusForbidden {
		t.Errorf("save by the Virtual Hub Administrator with no_securenat: %s; want 403", brief(rec))
	}
	if d := diffStruct(got, option()); d != nil {
		t.Errorf("the settings changed after the refused writes in %v", d)
	}
	stopped := map[string]bool{}
	for _, l := range log.since(t, off) {
		if l["msg"] == "securenat not written" {
			stopped[l["reason"]] = true
		}
		if l["action"] == "hub_securenat_enabled" || l["action"] == "hub_securenat_saved" {
			t.Errorf("a refused write is in the audit: %v", l)
		}
	}
	if !stopped["denied"] {
		t.Error("the panel did not log the writes it stopped (reason denied)")
	}
	setHubOptions(t, ctx, api, cred, snatHub, map[string]uint32{"no_securenat": 0})

	// no_securenat_enablenat with the NAT off: the box is off, and a form
	// that turns it on is not written.
	setHubOptions(t, ctx, api, cred, snatHub, map[string]uint32{"no_securenat_enablenat": 1})
	page = get(hub, settingsPage)
	box := regexp.MustCompile(`<input type="checkbox" id="use_nat"[^>]*>`).FindString(page)
	if box == "" || !strings.Contains(box, " disabled") || strings.Contains(box, " checked") {
		t.Errorf("the box of the Virtual NAT with no_securenat_enablenat and the NAT off: %q; want it disabled and off", box)
	}
	f = pageForm(t, page, "/hub/securenat/settings")
	f.Set("use_nat", "on")
	f.Set("mtu", "1500")
	if rec := hub.do("POST", "/hub/securenat/settings", f); rec.Code == http.StatusSeeOther {
		t.Errorf("a form that turns the NAT on, no_securenat_enablenat: %s; want it refused", brief(rec))
	}
	if o := option(); o.UseNat || diffStruct(got, o) != nil {
		t.Errorf("the settings changed after the form that turns the NAT on: use_nat %v, differing in %v", o.UseNat, diffStruct(got, o))
	}
	setHubOptions(t, ctx, api, cred, snatHub, map[string]uint32{"no_securenat_enablenat": 0})

	// --- 7. the capabilities as the Virtual Hub Administrator gets them -------
	hubCaps, err := api.GetCaps(ctx, rpc.Credential{Username: snatHub, Password: hubPw})
	if err != nil {
		t.Fatalf("GetCaps by the Virtual Hub Administrator: %v", err)
	}
	for _, name := range []string{"b_support_securenat", "b_suppport_push_route_config", "b_suppport_push_route", "b_virtual_nat_disabled"} {
		for _, c := range hubCaps.CapsList {
			if c.CapsName == name {
				t.Logf("GetCaps by the Virtual Hub Administrator: %s=%d", name, c.CapsValue)
			}
		}
	}
	noSecret(t, "the panel's log", log.String(), hubPw)
}
