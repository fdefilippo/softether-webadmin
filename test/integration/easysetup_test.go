// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

var (
	easyTaskRe  = regexp.MustCompile(`<section class="card" id="task-([a-z]+)">`)
	easyAuditRe = regexp.MustCompile(`(?m)^.*"action":"easy_setup_applied".*$`)
)

// easyT is what the Easy Setup tests use of one server: the daemon, its log,
// the generated API.
type easyT struct {
	t    *testing.T
	d    *daemon
	log  *logBuffer
	api  rpcapi.API
	cred rpc.Credential
}

// newEasyT starts a server of image with the container arguments extra, and a
// daemon whose administrator has just set the password.
func newEasyT(t *testing.T, image string, extra ...string) easyT {
	t.Helper()
	srv, _ := startImage(t, engine(t), image, extra...)
	log := &logBuffer{}
	d := newDaemonLog(t, srv.APIURL, audit.NewWithLevel(log, slog.LevelDebug))
	t.Cleanup(func() {
		if t.Failed() {
			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			t.Logf("log of the panel (tail):\n%s", strings.Join(lines[max(len(lines)-40, 0):], "\n"))
		}
	})
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	return easyT{t: t, d: d, log: log, api: d.prober.API, cred: rpc.Credential{Password: adminPassword}}
}

func (e easyT) ctx() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	e.t.Cleanup(cancel)
	return ctx
}

func (e easyT) page(path string) string {
	e.t.Helper()
	rec := e.d.do("GET", path, nil)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("GET %s: %s", path, brief(rec))
	}
	return rec.Body.String()
}

// objects are the names of the Virtual Hubs, of the Virtual Layer 3 Switches
// and of the Local Bridges of the server; a server that cannot use Local
// Bridges has none.
func (e easyT) objects() (hubs, l3, bridges []string) {
	e.t.Helper()
	hl, err := e.api.EnumHub(e.ctx(), e.cred)
	if err != nil {
		e.t.Fatalf("EnumHub: %v", err)
	}
	for _, h := range hl.HubList {
		hubs = append(hubs, h.HubName)
	}
	sl, err := e.api.EnumL3Switch(e.ctx(), e.cred)
	if err != nil {
		e.t.Fatalf("EnumL3Switch: %v", err)
	}
	for _, s := range sl.L3SWList {
		l3 = append(l3, s.Name)
	}
	bl, err := e.api.EnumLocalBridge(e.ctx(), e.cred)
	var apiErr *rpc.APIError
	if err != nil && !(errors.As(err, &apiErr) && apiErr.Code == 84) {
		e.t.Fatalf("EnumLocalBridge: %v", err)
	}
	for _, b := range bl.LocalBridgeList {
		bridges = append(bridges, b.HubNameLB+"/"+b.DeviceName)
	}
	return hubs, l3, bridges
}

// confirm sends the form of Easy Setup with fields and returns the form of
// the confirmation page, as a browser would send it without ticking the box.
func (e easyT) confirm(fields url.Values) (page string, form url.Values) {
	e.t.Helper()
	f := formFromPage(e.t, e.page("/server/easysetup"), "/server/easysetup")
	for name, v := range fields {
		f[name] = v
	}
	rec := e.d.do("POST", "/server/easysetup", f)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("the form did not lead to the confirmation: %s", brief(rec))
	}
	return rec.Body.String(), formFromPage(e.t, rec.Body.String(), "/server/easysetup/apply")
}

func (e easyT) apply(form url.Values, ack bool) *httptest.ResponseRecorder {
	e.t.Helper()
	f := url.Values{}
	for k, v := range form {
		f[k] = slices.Clone(v)
	}
	if ack {
		f.Set("ack", "1")
	}
	return e.d.do("POST", "/server/easysetup/apply", f)
}

// refused checks that the confirmation was refused with the catalog text key
// and nothing was changed, and returns the form of the confirmation shown
// again.
func (e easyT) refused(rec *httptest.ResponseRecorder, key string) url.Values {
	e.t.Helper()
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(e.t, key))) {
		e.t.Fatalf("want the confirmation refused with %s: %s\n%s", key, brief(rec), rec.Body.String())
	}
	if easyAuditRe.MatchString(e.log.String()) {
		e.t.Fatalf("an easy_setup_applied event for a run that was refused")
	}
	return formFromPage(e.t, rec.Body.String(), "/server/easysetup/apply")
}

// lastAudit is the last easy_setup_applied event of the log.
func (e easyT) lastAudit() string {
	e.t.Helper()
	all := easyAuditRe.FindAllString(e.log.String(), -1)
	if len(all) == 0 {
		e.t.Fatalf("no easy_setup_applied event in the log")
	}
	return all[len(all)-1]
}

func (e easyT) tasks(body string) []string {
	var out []string
	for _, m := range easyTaskRe.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

var easyEditions = []struct{ name, image string }{
	{"developer", vpnserverImage},
	{"stable", stableVPNServerImage},
}

// Easy Setup on a server that can use Local Bridges (NET_RAW, NET_ADMIN and
// /dev/net/tun): a server that is new is offered it; one with two Virtual
// Hubs, a started Virtual Layer 3 Switch and two Local Bridges is wiped only
// with the acknowledgement and the download of its configuration, and is left
// with the Virtual Hub asked for and nothing else.
func TestRealEasySetup(t *testing.T) {
	for _, edition := range easyEditions {
		t.Run(edition.name, func(t *testing.T) { testRealEasySetup(t, edition.image) })
	}
}

func testRealEasySetup(t *testing.T, image string) {
	e := newEasyT(t, image, "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun")
	started := time.Now()

	// The facts the pages rely on, on this server.
	sup, err := e.api.GetBridgeSupport(e.ctx(), e.cred)
	if err != nil || !sup.IsBridgeSupportedOs || sup.IsWinPcapNeeded {
		t.Fatalf("GetBridgeSupport with NET_RAW = %+v, %v; want supported, no capture driver needed", sup, err)
	}
	if hubs, l3, bridges := e.objects(); !slices.Equal(hubs, []string{"DEFAULT"}) || len(l3)+len(bridges) != 0 {
		t.Fatalf("a fresh server has hubs %v, switches %v, bridges %v", hubs, l3, bridges)
	}

	// A fresh server "is new": the dashboard offers Easy Setup.
	if page := e.page("/dashboard"); !strings.Contains(page, `id="easysetup-offer"`) {
		t.Errorf("the dashboard of a fresh server does not offer Easy Setup")
	}
	if page := e.page("/server/easysetup"); !strings.Contains(page, `id="easysetup-new"`) {
		t.Errorf("the page does not say that a fresh server is new")
	}
	if page := e.page("/hubs"); !strings.Contains(page, `id="easysetup-link"`) {
		t.Errorf("the Virtual Hubs page has no link to Easy Setup")
	}

	// A server in use: a user, a second Virtual Hub, a started Virtual Layer 3
	// Switch with two interfaces, a Local Bridge to a TAP device and one from
	// the network adapter to a Virtual Hub that is not there, which the server
	// keeps as it keeps those of a deleted Virtual Hub. (The adapter is not
	// bridged to a Virtual Hub of the switch: in the container that bridge,
	// once active, makes the server lose connections to its own API now and
	// then, with or without the panel.)
	eth, err := e.api.EnumEthernet(e.ctx(), e.cred)
	if err != nil || len(eth.EthList) == 0 {
		t.Fatalf("EnumEthernet: %v, %d adapters", err, len(eth.EthList))
	}
	nic := eth.EthList[0].DeviceName
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err = e.api.CreateUser(e.ctx(), e.cred, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", AuthType: rpcapi.UserAuthTypeAnonymous})
	must("CreateUser", err)
	if page := e.page("/dashboard"); strings.Contains(page, `id="easysetup-offer"`) {
		t.Errorf("Easy Setup offered to a server whose DEFAULT has a user")
	}
	_, err = e.api.CreateHub(e.ctx(), e.cred, rpcapi.CreateHub{HubName: "Second", Online: true, AdminPasswordPlainText: usersHubPwd})
	must("CreateHub", err)
	_, err = e.api.AddL3Switch(e.ctx(), e.cred, rpcapi.L3Sw{Name: "core"})
	must("AddL3Switch", err)
	_, err = e.api.AddL3If(e.ctx(), e.cred, rpcapi.L3If{Name: "core", HubName: "DEFAULT", IpAddress: "192.168.10.1", SubnetMask: "255.255.255.0"})
	must("AddL3If DEFAULT", err)
	_, err = e.api.AddL3If(e.ctx(), e.cred, rpcapi.L3If{Name: "core", HubName: "Second", IpAddress: "192.168.20.1", SubnetMask: "255.255.255.0"})
	must("AddL3If Second", err)
	_, err = e.api.StartL3Switch(e.ctx(), e.cred, rpcapi.L3Sw{Name: "core"})
	must("StartL3Switch", err)
	_, err = e.api.AddLocalBridge(e.ctx(), e.cred, rpcapi.LocalBridge{HubNameLB: "Ghost", DeviceName: nic})
	must("AddLocalBridge", err)
	_, err = e.api.AddLocalBridge(e.ctx(), e.cred, rpcapi.LocalBridge{HubNameLB: "Second", DeviceName: "easy", TapMode: true})
	must("AddLocalBridge TAP", err)
	// A Virtual Hub Administrator of Second is signed in to the panel.
	hubAdmin := e.d.fresh()
	hubAdmin.wantRedirect(hubAdmin.loginHub("Second", usersHubPwd), "/hub/status?hub=Second")

	if page := e.page("/server/easysetup"); !strings.Contains(page, `id="easysetup-not-new"`) {
		t.Errorf("the page does not say that the server is not new")
	}
	page, form := e.confirm(url.Values{"remote": {"1"}, "site": {"1"}, "role": {"center"}, "hub": {"VPN"}})
	for _, want := range []string{"<bdi>DEFAULT</bdi>", "<bdi>Second</bdi>", "<bdi>core</bdi>",
		"<bdi>Ghost</bdi> / <bdi>" + template.HTMLEscapeString(nic) + "</bdi>", "<bdi>Second</bdi> / <bdi>easy</bdi>",
		`name="ack"`, `href="/server/config/download"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the confirmation lacks %s", want)
		}
	}
	if strings.Contains(page, template.HTMLEscapeString(catalogText(t, "easysetup.confirm_securenat"))) {
		t.Errorf("the confirmation promises SecureNAT on a server that can use Local Bridges")
	}

	// Refused without the acknowledgement, then without the download.
	form = e.refused(e.apply(form, false), "easysetup.need_ack")
	form = e.refused(e.apply(form, true), "easysetup.need_backup")
	if hubs, l3, bridges := e.objects(); len(hubs) != 2 || len(l3) != 1 || len(bridges) != 2 {
		t.Fatalf("after the refusals the server has hubs %v, switches %v, bridges %v", hubs, l3, bridges)
	}
	if rec := e.d.do("GET", "/server/config/download", nil); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("download of the configuration: %s", brief(rec))
	}
	at := time.Now()
	rec := e.apply(form, true)
	e.d.wantRedirect(rec, "/server/easysetup/tasks?hub=VPN&remote=1&site=center&notice=easysetup.done")
	t.Logf("Easy Setup applied in %s (2 Virtual Hubs, 1 started Virtual Layer 3 Switch, 2 Local Bridges)", time.Since(at).Round(time.Millisecond))

	// The server has the Virtual Hub asked for, online, and nothing else.
	if hubs, l3, bridges := e.objects(); !slices.Equal(hubs, []string{"VPN"}) || len(l3)+len(bridges) != 0 {
		t.Fatalf("after Easy Setup the server has hubs %v, switches %v, bridges %v; want VPN alone", hubs, l3, bridges)
	}
	st, err := e.api.GetHubStatus(e.ctx(), e.cred, rpcapi.HubStatus{HubName: "VPN"})
	if err != nil || !st.Online || st.SecureNATEnabled || st.NumUsers != 0 {
		t.Errorf("the new Virtual Hub: %+v, %v; want online, without SecureNAT and users", st, err)
	}
	line := e.lastAudit()
	for _, want := range []string{`"hub":"VPN"`, `"detail":"type=remote+center l3=1/1 hubs=2/2 bridges=2/2 created=true"`, `"result":"done"`, `"method":"CreateHub"`} {
		if !strings.Contains(line, want) {
			t.Errorf("the audit event lacks %s: %s", want, line)
		}
	}
	// The Virtual Hub Administrator of a deleted Virtual Hub is signed out.
	if rec := hubAdmin.do("GET", "/hub/status?hub=Second", nil); rec.Code == http.StatusOK {
		t.Errorf("the Virtual Hub Administrator of a deleted Hub still has a session: %s", brief(rec))
	}

	// The tasks read the real state.
	body := e.page(rec.Header().Get("Location"))
	if got, want := e.tasks(body), []string{"ddns", "ipsec", "azure", "users", "bridge"}; !slices.Equal(got, want) {
		t.Errorf("tasks of a Remote Access VPN Server at the center: %v, want %v", got, want)
	}
	for _, want := range []string{template.HTMLEscapeString(catalogText(t, "easysetup.done")), `href="/hub/users/new?hub=VPN"`, `href="/bridges/new?hub=VPN"`,
		template.HTMLEscapeString(catalogText(t, "easysetup.state_no_bridge")), template.HTMLEscapeString(catalogText(t, "easysetup.state_users", 0))} {
		if !strings.Contains(body, want) {
			t.Errorf("the tasks lack %s", want)
		}
	}
	if strings.Contains(body, template.HTMLEscapeString(catalogText(t, "easysetup.state_unknown"))) {
		t.Errorf("a task whose state the real server did not give:\n%s", body)
	}
	// The link of the Local Bridge task opens the form with the Hub chosen.
	if form := e.page("/bridges/new?hub=VPN"); !strings.Contains(form, `<option value="VPN" selected`) {
		t.Errorf("the Local Bridge form does not preselect the Virtual Hub of the task")
	}
	// A Virtual Hub that is not DEFAULT: the server is not new any more.
	if page := e.page("/dashboard"); strings.Contains(page, `id="easysetup-offer"`) {
		t.Errorf("Easy Setup still offered after it was applied")
	}

	// A second run: the copy downloaded before is of another configuration.
	_, form = e.confirm(url.Values{"remote": {""}, "site": {"1"}, "role": {"edge"}, "hub": {"Sede"}})
	seen := len(easyAuditRe.FindAllString(e.log.String(), -1))
	rec = e.apply(form, true)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "easysetup.backup_stale"))) {
		t.Fatalf("a second run with the old download: %s; want it refused as stale", brief(rec))
	}
	if n := len(easyAuditRe.FindAllString(e.log.String(), -1)); n != seen {
		t.Fatalf("an audit event for the refused second run")
	}
	form = formFromPage(t, rec.Body.String(), "/server/easysetup/apply")
	if rec := e.d.do("GET", "/server/config/download", nil); rec.Code != http.StatusOK {
		t.Fatalf("second download: %s", brief(rec))
	}
	rec = e.apply(form, true)
	e.d.wantRedirect(rec, "/server/easysetup/tasks?hub=Sede&site=edge&notice=easysetup.done")
	if hubs, _, _ := e.objects(); !slices.Equal(hubs, []string{"Sede"}) {
		t.Fatalf("after the second run the server has %v", hubs)
	}
	if line := e.lastAudit(); !strings.Contains(line, `"detail":"type=edge l3=0/0 hubs=1/1 bridges=0/0 created=true"`) {
		t.Errorf("the audit event of the second run: %s", line)
	}
	if got, want := e.tasks(e.page(rec.Header().Get("Location"))), []string{"cascade", "bridge"}; !slices.Equal(got, want) {
		t.Errorf("tasks of an edge: %v, want %v", got, want)
	}
	// The confirmation does not go twice.
	if rec := e.apply(form, true); rec.Code != http.StatusConflict {
		t.Errorf("a confirmation sent twice: %s", brief(rec))
	}
	t.Logf("done in %s", time.Since(started).Round(time.Millisecond))
}

// On a container without NET_RAW the server cannot use Local Bridges:
// GetBridgeSupport says so, Easy Setup turns SecureNAT on in the new Virtual
// Hub and its tasks lead to SecureNAT. The same server, being Linux, answers
// "not supported" to the VLAN methods: the Local Bridge page offers no VLAN
// tab, and the page itself says why.
func TestRealEasySetupWithoutLocalBridge(t *testing.T) {
	for _, edition := range easyEditions {
		t.Run(edition.name, func(t *testing.T) { testRealEasySetupWithoutLocalBridge(t, edition.image) })
	}
}

func testRealEasySetupWithoutLocalBridge(t *testing.T, image string) {
	// Docker grants NET_RAW by default, podman does not: drop it explicitly.
	e := newEasyT(t, image, "--cap-drop", "NET_RAW")

	sup, err := e.api.GetBridgeSupport(e.ctx(), e.cred)
	if err != nil || sup.IsBridgeSupportedOs || sup.IsWinPcapNeeded {
		t.Fatalf("GetBridgeSupport without NET_RAW = %+v, %v; want not supported", sup, err)
	}
	info, err := e.api.GetServerInfo(e.ctx(), e.cred)
	if err != nil || info.OsType != rpcapi.OsTypeLINUX {
		t.Fatalf("GetServerInfo: OsType %d, %v; want Linux (%d)", info.OsType, err, rpcapi.OsTypeLINUX)
	}
	// The VLAN Transparency Setting is of Windows: 33 on both editions.
	var apiErr *rpc.APIError
	if _, err := e.api.EnumEthVLan(e.ctx(), e.cred); !errors.As(err, &apiErr) || apiErr.Code != 33 {
		t.Fatalf("EnumEthVLan on Linux: %v; want the SoftEther error 33", err)
	}
	if _, err := e.api.SetEnableEthVLan(e.ctx(), e.cred, rpcapi.Test{StrValue: "eth0", IntValue: 1}); !errors.As(err, &apiErr) || apiErr.Code != 33 {
		t.Fatalf("SetEnableEthVLan on Linux: %v; want the SoftEther error 33", err)
	}
	for _, path := range []string{"/bridges", "/bridges/new"} {
		page := e.page(path)
		if strings.Contains(page, `href="/bridges/vlan"`) {
			t.Errorf("%s offers the VLAN tab on a Linux server", path)
		}
		if !strings.Contains(page, template.HTMLEscapeString(catalogText(t, "bridges.unsupported"))) {
			t.Errorf("%s does not say that Local Bridge is unsupported", path)
		}
	}
	if page := e.page("/bridges/vlan"); !strings.Contains(page, `id="vlan-unsupported"`) || strings.Contains(page, "<table") {
		t.Errorf("the VLAN page on a Linux server does not say that the tool is not there")
	}
	csrf := e.d.csrf("/server/easysetup")
	if rec := e.d.do("POST", "/bridges/vlan", url.Values{"csrf": {csrf}, "device": {"eth0"}, "enable": {"1"}, "confirm": {"yes"}}); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/bridges/vlan" {
		t.Errorf("a VLAN form sent to a Linux server: %s; want 303 /bridges/vlan", brief(rec))
	}
	if strings.Contains(e.log.String(), `"action":"vlan_transparency_changed"`) {
		t.Errorf("an audit event for a VLAN change that was not attempted")
	}

	// A new server: no download and no acknowledgement.
	if page := e.page("/dashboard"); !strings.Contains(page, `id="easysetup-offer"`) {
		t.Errorf("the dashboard of a fresh server does not offer Easy Setup")
	}
	page, form := e.confirm(url.Values{"remote": {"1"}, "hub": {"VPN"}})
	if !strings.Contains(page, template.HTMLEscapeString(catalogText(t, "easysetup.confirm_securenat"))) || strings.Contains(page, `name="ack"`) {
		t.Errorf("the confirmation of a new server without Local Bridges: no SecureNAT note, or an acknowledgement asked")
	}
	rec := e.apply(form, false)
	e.d.wantRedirect(rec, "/server/easysetup/tasks?hub=VPN&remote=1&notice=easysetup.done")
	if hubs, l3, bridges := e.objects(); !slices.Equal(hubs, []string{"VPN"}) || len(l3)+len(bridges) != 0 {
		t.Fatalf("after Easy Setup the server has hubs %v, switches %v, bridges %v", hubs, l3, bridges)
	}
	st, err := e.api.GetHubStatus(e.ctx(), e.cred, rpcapi.HubStatus{HubName: "VPN"})
	if err != nil || !st.Online || !st.SecureNATEnabled {
		t.Errorf("the new Virtual Hub: online %v, SecureNAT %v, %v; want both on", st.Online, st.SecureNATEnabled, err)
	}
	if line := e.lastAudit(); !strings.Contains(line, `"detail":"type=remote l3=0/0 hubs=1/1 bridges=0/0 created=true securenat=on"`) || !strings.Contains(line, `"result":"done"`) {
		t.Errorf("the audit event: %s", line)
	}
	body := e.page(rec.Header().Get("Location"))
	if got, want := e.tasks(body), []string{"ddns", "ipsec", "azure", "users", "securenat"}; !slices.Equal(got, want) {
		t.Errorf("tasks without Local Bridges: %v, want %v", got, want)
	}
	card := regexp.MustCompile(`(?s)<section class="card" id="task-securenat">.*?</section>`).FindString(body)
	if !strings.Contains(card, `<span class="pill ok">`) || !strings.Contains(card, `href="/hub/securenat?hub=VPN"`) {
		t.Errorf("the SecureNAT task does not show SecureNAT on, or lacks its link:\n%s", card)
	}
}
