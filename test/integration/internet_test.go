// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// TestRealInternetServices drives the Internet services page of the server
// (Dynamic DNS, NAT Traversal, VPN Azure, Keep Alive, VPN over ICMP and DNS)
// against the real server, on the Developer Edition 5.2.5189 and the Stable
// Edition 4.42.
//
// The subtests share the server and run in this order: overview,
// ddns_proxy, switch_off, switch_on, azure, keep, special, hostname_too_long,
// revision, audit. Most of them leave the server as they found it, but not
// all: switch_on needs the DDNS that switch_off turned off, and audit reads
// the log the others wrote (it skips, with a message, when one of them did
// not run, as when it is selected alone with -run). revision needs nothing
// of the others and leaves ConfigRevision at 41, so it stays after those
// that look at the revision.
//
// Never done here: ChangeDDnsClientHostname with a valid name (it would
// register a name on the real DDNS service of SoftEther). Only a name of 33
// characters through the API (refused by the server before it contacts the
// service, error 135) and one of 32 through the panel (refused by the panel)
// are sent. Turning the DDNS on makes the server register a random hostname
// by itself; VPN Azure is switched on and off, and its IsConnected is never
// looked at; the keep-alive points at 127.0.0.1.
//
// What the real servers do (observed with this test and a probe of the same
// calls, in podman containers with no way out to the Internet worth the name,
// so the DDNS hostname stays empty and is not compared):
//
//   - ConfigRevision: a server that restarts after SetConfig keeps the
//     ConfigRevision of the file it was sent (2 before, 2 after the switch
//     off on both editions; the "revision" subtest sends a file with 41 and
//     gets 41).
//     The panel forgets every downloaded copy before SetConfig, and a second
//     change without a new download is refused with 409.
//
//   - GetCaps b_support_ddns is already consistent with DDnsClient/Disabled
//     on the first answer that shows the new StartTime (0 after the switch
//     off, 1 after the switch on), and so is b_support_azure; the panel
//     verifies it itself (outcome done).
//
//   - Stable 4.42 has the DDnsClient folder (Disabled, Key, LocalHostname and
//     the proxy fields) but not CustomHttpHeader. GetDDnsInternetSetting and
//     SetDDnsInternetSetting answer 33; the spelling of 4.x,
//     GetDDnsInternetSettng and SetDDnsInternetSettng, is answered, and the
//     panel falls back on it: the DDNS tab of 4.x has the proxy form and
//     saves through the 4.x names (the "ddns_proxy" subtest). The Developer
//     Edition has CustomHttpHeader and the 5.x names.
//
//   - Switching DDNS off leaves the folder as `bool Disabled true` alone (the
//     Key and the proxy are gone); switching it on again writes a new Key
//     (a new hostname) and VPN Azure, which was on, comes back off.
//
//   - GetDDnsClientStatus, GetAzureStatus, ChangeDDnsClientHostname answer 33
//     while DDNS is off.
//
//     CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealInternetServices
func TestRealInternetServices(t *testing.T) {
	for _, edition := range []struct {
		name      string
		start     func(*testing.T) (VPNServer, func())
		hasHeader bool // the 5.x names and CustomHttpHeader exist (Developer only)
	}{
		{"developer", func(t *testing.T) (VPNServer, func()) { return StartVPNServerNamed(t) }, true},
		{"stable", func(t *testing.T) (VPNServer, func()) { return StartStableVPNServerNamed(t) }, false},
	} {
		t.Run(edition.name, func(t *testing.T) {
			testRealInternetServices(t, edition.start, edition.hasHeader)
		})
	}
}

func testRealInternetServices(t *testing.T, start func(*testing.T) (VPNServer, func()), hasHeader bool) {
	srv, _ := start(t)
	log := &logBuffer{}
	d := newDaemonLog(t, srv.APIURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api := d.prober.API
	cred := rpc.Credential{Password: adminPassword}
	start0 := log.mark()
	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	tr := func(key string, args ...any) string { return cat.T("en", key, args...) }

	// config is the configuration the server has now.
	config := func(t *testing.T) []byte {
		t.Helper()
		got, err := api.GetConfig(callCtx(t), cred)
		if err != nil {
			t.Fatalf("GetConfig: %v", err)
		}
		return bytes.TrimRight(got.FileData, "\x00")
	}
	// item is an item of the configuration, ok false when it is not there.
	item := func(t *testing.T, file []byte, path []string, name string) (softcfg.Item, bool) {
		t.Helper()
		it, ok, err := softcfg.Lookup(file, path, name)
		if err != nil {
			t.Fatalf("softcfg.Lookup %v %s: %v", path, name, err)
		}
		return it, ok
	}
	// getProxy reads the proxy of the DDNS with the names of this edition.
	getProxy := func(t *testing.T) (rpcapi.InternetSetting, error) {
		t.Helper()
		if hasHeader {
			return api.GetDDnsInternetSetting(callCtx(t), cred)
		}
		return api.GetDDnsInternetSettng(callCtx(t), cred)
	}
	revision := func(t *testing.T, file []byte) uint32 {
		t.Helper()
		_, _, _, s, refusals := softcfg.Read(file)
		if len(refusals) > 0 {
			t.Fatalf("the configuration of the server is not readable: %v", refusals)
		}
		return s.Revision
	}
	// ddnsCaps are b_support_ddns and b_support_azure of GetCaps.
	ddnsCaps := func(t *testing.T) (ddns, azure bool) {
		t.Helper()
		caps, err := api.GetCaps(callCtx(t), cred)
		if err != nil {
			t.Fatalf("GetCaps: %v", err)
		}
		for _, c := range caps.CapsList {
			switch c.CapsName {
			case "b_support_ddns":
				ddns = c.CapsValue != 0
			case "b_support_azure":
				azure = c.CapsValue != 0
			}
		}
		return ddns, azure
	}
	azureStatus := func(t *testing.T) rpcapi.AzureStatus {
		t.Helper()
		st, err := api.GetAzureStatus(callCtx(t), cred)
		if err != nil {
			t.Fatalf("GetAzureStatus: %v", err)
		}
		return st
	}
	wantNotSupported := func(t *testing.T, what string, err error) {
		t.Helper()
		if !rpc.IsNotSupported(err) {
			t.Errorf("%s: %v; want error 33", what, err)
		}
	}
	// startTime is the StartTime of the server now.
	startTime := func(t *testing.T) time.Time {
		t.Helper()
		st, err := api.GetServerStatus(callCtx(t), cred)
		if err != nil {
			t.Fatalf("GetServerStatus: %v", err)
		}
		return st.StartTime.Time
	}
	// page is a GET that must answer 200.
	page := func(t *testing.T, d *daemon, path string) string {
		t.Helper()
		rec := d.do("GET", path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %s", path, brief(rec))
		}
		return rec.Body.String()
	}
	// download is the copy of the configuration the confirmation asks for.
	download := func(t *testing.T, d *daemon) {
		t.Helper()
		if rec := d.do("GET", "/server/config/download", nil); rec.Code != http.StatusOK {
			t.Fatalf("download: %s", brief(rec))
		}
	}
	// wantRedirectTo checks a 303 to the page with the notice.
	wantRedirectTo := func(t *testing.T, rec *httptest.ResponseRecorder, to string) {
		t.Helper()
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != to {
			t.Fatalf("%s; want 303 %q", brief(rec), to)
		}
	}
	// switches posts the two switches of the Panoramica as the page shows them
	// changed, and returns the answer (the confirmation, or the notice that
	// nothing changes).
	switches := func(t *testing.T, d *daemon, ddns, natt bool) *httptest.ResponseRecorder {
		t.Helper()
		form := formFromPage(t, page(t, d, "/server/internet"), "/server/internet")
		for name, on := range map[string]bool{"ddns": ddns, "natt": natt} {
			if on {
				form.Set(name, "on")
			} else {
				form.Del(name)
			}
		}
		return d.do("POST", "/server/internet", form)
	}

	const (
		overviewPath = "/server/internet"
		donePath     = "/server/internet?notice=internet.outcome.done"
	)
	ddnsPath := []string{"DDnsClient"}
	var keyBefore string
	// ran records the subtests that began, for the ones that read what the
	// others left (audit).
	ran := map[string]bool{}

	t.Run("overview", func(t *testing.T) {
		d := d.with(t)
		body := page(t, d, overviewPath)
		form := formFromPage(t, body, overviewPath)
		if form.Get("ddns") != "on" || form.Get("natt") != "on" {
			t.Errorf("the switches are ddns=%q natt=%q; want both on, the default of the server", form.Get("ddns"), form.Get("natt"))
		}
		// The summary names the services that contact the Internet.
		for _, svc := range []string{"internet.svc_ddns", "internet.svc_natt"} {
			if !strings.Contains(body, tr(svc)) {
				t.Errorf("the page does not list %q among the services in use", tr(svc))
			}
		}
		if ddns, azure := ddnsCaps(t); !ddns || !azure {
			t.Errorf("GetCaps: b_support_ddns %v, b_support_azure %v; want both true", ddns, azure)
		}
		file := config(t)
		if v, ok := item(t, file, ddnsPath, "Disabled"); !ok || v.Value != "false" {
			t.Errorf("DDnsClient/Disabled = %q (present %v), want false", v.Value, ok)
		}
		key, ok := item(t, file, ddnsPath, "Key")
		if !ok || key.Value == "" {
			t.Fatalf("DDnsClient/Key is not in the configuration of a running DDNS client")
		}
		keyBefore = key.Value
		_, hasHeaderItem := item(t, file, ddnsPath, "CustomHttpHeader")
		t.Logf("revision %d; CustomHttpHeader in DDnsClient: %v", revision(t, file), hasHeaderItem)
		if hasHeaderItem != hasHeader {
			t.Errorf("CustomHttpHeader in DDnsClient = %v, want %v for this edition", hasHeaderItem, hasHeader)
		}
		// The proxy of the DDNS: the Developer Edition answers the 5.x names,
		// 4.x answers 33 to them and has its own spelling.
		_, err := api.GetDDnsInternetSetting(callCtx(t), cred)
		if hasHeader && err != nil {
			t.Errorf("GetDDnsInternetSetting: %v", err)
		}
		if !hasHeader {
			wantNotSupported(t, "GetDDnsInternetSetting", err)
			_, err = api.SetDDnsInternetSetting(callCtx(t), cred, rpcapi.InternetSetting{})
			wantNotSupported(t, "SetDDnsInternetSetting", err)
		}
		if _, err := getProxy(t); err != nil {
			t.Errorf("the proxy of the DDNS, read with the names of this edition: %v", err)
		}
		tab := page(t, d, "/server/internet/ddns")
		if !strings.Contains(tab, `action="/server/internet/ddns/proxy"`) {
			t.Errorf("the DDNS tab has no proxy form")
		}
		if !strings.Contains(tab, `action="/server/internet/ddns/hostname"`) {
			t.Errorf("the DDNS tab has no form for the hostname")
		}
	})
	if keyBefore == "" {
		t.Fatal("no DDNS key read: the next subtests need it")
	}

	t.Run("ddns_proxy", func(t *testing.T) {
		d := d.with(t)
		const route = "/server/internet/ddns/proxy"
		post := func(f map[string]string) *httptest.ResponseRecorder {
			t.Helper()
			form := formFromPage(t, page(t, d, "/server/internet/ddns"), route)
			for k, v := range f {
				form.Set(k, v)
			}
			return d.do("POST", route, form)
		}
		// Whatever happens, the proxy is direct at the end.
		t.Cleanup(func() {
			if rec := post(map[string]string{"proxy_type": "0"}); rec.Code != http.StatusSeeOther {
				t.Errorf("proxy direct at the end: %s", brief(rec))
			}
		})
		// Only local values: nothing listens on the port, and the DDNS service
		// is not reachable from the containers anyway.
		rec := post(map[string]string{"proxy_type": "1", "proxy_host": "127.0.0.1", "proxy_port": "3128", "proxy_user": "bob", "proxy_password": "segreta"})
		wantRedirectTo(t, rec, "/server/internet/ddns?notice=internet.ddns_proxy_saved")
		set, err := getProxy(t)
		want := rpcapi.InternetSetting{ProxyType: rpcapi.ProxyTypeHTTP, ProxyHostName: "127.0.0.1", ProxyPort: 3128, ProxyUsername: "bob", ProxyPassword: "segreta"}
		if err != nil || set != want {
			t.Errorf("the proxy read back = %+v, %v; want %+v", set, err, want)
		}
		// The page shows it, without the password.
		tab := page(t, d, "/server/internet/ddns")
		if f := formFromPage(t, tab, route); f.Get("proxy_host") != "127.0.0.1" || f.Get("proxy_port") != "3128" || f.Get("proxy_type") != "1" {
			t.Errorf("the form shows %v", f)
		}
		if strings.Contains(tab, "segreta") {
			t.Errorf("the password of the proxy is in the page")
		}
		// A save that keeps the password does not lose it.
		rec = post(map[string]string{"proxy_port": "3129", "proxy_password": ""})
		wantRedirectTo(t, rec, "/server/internet/ddns?notice=internet.ddns_proxy_saved")
		want.ProxyPort = 3129
		if set, err := getProxy(t); err != nil || set != want {
			t.Errorf("the proxy after a save with no password = %+v, %v; want %+v", set, err, want)
		}
		// Direct clears the fields.
		rec = post(map[string]string{"proxy_type": "0"})
		wantRedirectTo(t, rec, "/server/internet/ddns?notice=internet.ddns_proxy_saved")
		if set, err := getProxy(t); err != nil || set != (rpcapi.InternetSetting{}) {
			t.Errorf("the proxy after direct = %+v, %v; want it empty", set, err)
		}
		// The audit names the method of this edition and has no secret.
		method := "SetDDnsInternetSettng"
		if hasHeader {
			method = "SetDDnsInternetSetting"
		}
		saves := 0
		for _, l := range log.since(t, start0) {
			if l["msg"] != "audit" || l["action"] != "ddns_proxy_set" {
				continue
			}
			saves++
			if l["method"] != method || l["result"] != "ok" || strings.Contains(l["object"], "segreta") {
				t.Errorf("audit of a proxy save: %v", l)
			}
		}
		if saves != 3 {
			t.Errorf("%d audit lines of proxy saves, want 3", saves)
		}
	})

	t.Run("switch_off", func(t *testing.T) {
		ran["switch_off"] = true
		d := d.with(t)
		// VPN Azure is turned on below: whatever happens, it is off at the
		// end. Once the DDNS is off the server answers 33 (VPN Azure is not
		// there), which is the state wanted: not an error.
		t.Cleanup(func() {
			if _, err := api.SetAzureStatus(callCtx(t), cred, rpcapi.AzureStatus{IsEnabled: false}); err != nil && !rpc.IsNotSupported(err) {
				t.Errorf("SetAzureStatus off at the end of switch_off: %v", err)
			}
		})
		// VPN Azure on, to see what the switch does to it (spec 4).
		if _, err := api.SetAzureStatus(callCtx(t), cred, rpcapi.AzureStatus{IsEnabled: true}); err != nil {
			t.Fatalf("SetAzureStatus on: %v", err)
		}
		if !azureStatus(t).IsEnabled {
			t.Fatalf("VPN Azure is not on after SetAzureStatus")
		}
		before := startTime(t)
		revBefore := revision(t, config(t))

		confirm := switches(t, d, false, false)
		if confirm.Code != http.StatusOK {
			t.Fatalf("POST %s: %s", overviewPath, brief(confirm))
		}
		body := confirm.Body.String()
		for _, note := range []string{"internet.confirm_restart", "internet.ddns_off_proxy", "internet.ddns_off_azure", "internet.confirm_backup"} {
			if !strings.Contains(body, tr(note)) {
				t.Errorf("the confirmation lacks %q", tr(note))
			}
		}
		if !strings.Contains(body, `href="/server/config/download"`) {
			t.Errorf("the confirmation has no link to the download")
		}
		form := formFromPage(t, body, "/server/internet/apply")
		if form.Get("ddns") != "off" || form.Get("natt") != "off" {
			t.Fatalf("the confirmation form has ddns=%q natt=%q; want off, off", form.Get("ddns"), form.Get("natt"))
		}

		// Without the copy, the confirmation is refused and nothing changes.
		if rec := d.do("POST", "/server/internet/apply", form); rec.Code != http.StatusConflict {
			t.Fatalf("apply before the copy: %s; want 409", brief(rec))
		}
		if !startTime(t).Equal(before) {
			t.Fatalf("a refused confirmation restarted the server")
		}
		download(t, d)
		rec := d.do("POST", "/server/internet/apply", form)
		wantRedirectTo(t, rec, donePath)
		after := startTime(t)
		t.Logf("StartTime before %s, after %s", before.Format(time.RFC3339Nano), after.Format(time.RFC3339Nano))
		if after.Equal(before) {
			t.Errorf("StartTime did not change")
		}

		// The server, not the panel, says what it holds now.
		ddns, azure := ddnsCaps(t)
		if ddns || azure {
			t.Errorf("GetCaps after the switch off: b_support_ddns %v, b_support_azure %v; want both false", ddns, azure)
		}
		_, err := api.GetDDnsClientStatus(callCtx(t), cred)
		wantNotSupported(t, "GetDDnsClientStatus", err)
		_, err = api.ChangeDDnsClientHostname(callCtx(t), cred, rpcapi.Test{StrValue: strings.Repeat("a", 33)})
		wantNotSupported(t, "ChangeDDnsClientHostname", err)
		_, err = api.GetAzureStatus(callCtx(t), cred)
		wantNotSupported(t, "GetAzureStatus", err)
		file := config(t)
		if v, ok := item(t, file, ddnsPath, "Disabled"); !ok || v.Value != "true" {
			t.Errorf("DDnsClient/Disabled = %q (present %v), want true", v.Value, ok)
		}
		if v, ok := item(t, file, []string{"ServerConfiguration"}, "DisableNatTraversal"); !ok || v.Value != "true" {
			t.Errorf("ServerConfiguration/DisableNatTraversal = %q (present %v), want true", v.Value, ok)
		}
		// The folder is reduced to Disabled: the key and the proxy are lost.
		for _, name := range []string{"Key", "LocalHostname", "ProxyType", "ProxyHostName", "CustomHttpHeader"} {
			if _, ok := item(t, file, ddnsPath, name); ok {
				t.Errorf("DDnsClient/%s is still in the configuration after the switch off", name)
			}
		}
		t.Logf("ConfigRevision %d before, %d after", revBefore, revision(t, file))

		// The page says so, and the switches show off.
		form = formFromPage(t, page(t, d, overviewPath), overviewPath)
		if form.Get("ddns") != "" || form.Get("natt") != "" {
			t.Errorf("the switches after the restart are ddns=%q natt=%q; want both off", form.Get("ddns"), form.Get("natt"))
		}
		if tab := page(t, d, "/server/internet/ddns"); strings.Contains(tab, `action="/server/internet/ddns/hostname"`) {
			t.Errorf("the DDNS tab of a server without DDNS has the form of the hostname")
		}
		if tab := page(t, d, "/server/internet/azure"); !strings.Contains(tab, tr("internet.azure_needs_ddns")) {
			t.Errorf("the VPN Azure tab does not say that it needs DDNS")
		}
		// The panel's session lives through the restart.
		if rec := d.do("GET", "/dashboard", nil); rec.Code != http.StatusOK {
			t.Errorf("dashboard after the restart: %s", brief(rec))
		}
	})

	t.Run("switch_on", func(t *testing.T) {
		if !ran["switch_off"] {
			t.Skip("switch_on turns on the DDNS that switch_off turned off: run the whole test, not this subtest alone")
		}
		ran["switch_on"] = true
		d := d.with(t)
		before := startTime(t)
		confirm := switches(t, d, true, true)
		if confirm.Code != http.StatusOK {
			t.Fatalf("POST %s: %s", overviewPath, brief(confirm))
		}
		form := formFromPage(t, confirm.Body.String(), "/server/internet/apply")
		if form.Get("ddns") != "on" || form.Get("natt") != "on" {
			t.Fatalf("the confirmation form has ddns=%q natt=%q; want on, on", form.Get("ddns"), form.Get("natt"))
		}
		// The restart made the copy of the last change stale: the panel forgot
		// it, whatever ConfigRevision the server has.
		if rec := d.do("POST", "/server/internet/apply", form); rec.Code != http.StatusConflict {
			t.Fatalf("apply with no copy of the configuration of the restarted server: %s; want 409", brief(rec))
		}
		download(t, d)
		rec := d.do("POST", "/server/internet/apply", form)
		wantRedirectTo(t, rec, donePath)
		if !startTime(t).After(before) {
			t.Errorf("StartTime did not move forward")
		}

		if ddns, _ := ddnsCaps(t); !ddns {
			t.Errorf("GetCaps after the switch on: b_support_ddns false")
		}
		st, err := api.GetDDnsClientStatus(callCtx(t), cred)
		if err != nil {
			t.Fatalf("GetDDnsClientStatus after the switch on: %v", err)
		}
		t.Logf("the DDNS hostname after the switch on: %q (the server chose it)", st.CurrentHostName)
		file := config(t)
		if v, ok := item(t, file, ddnsPath, "Disabled"); !ok || v.Value != "false" {
			t.Errorf("DDnsClient/Disabled = %q (present %v), want false", v.Value, ok)
		}
		if v, ok := item(t, file, []string{"ServerConfiguration"}, "DisableNatTraversal"); !ok || v.Value != "false" {
			t.Errorf("ServerConfiguration/DisableNatTraversal = %q (present %v), want false", v.Value, ok)
		}
		// A new client has a new key, so a new hostname, and no proxy.
		key, ok := item(t, file, ddnsPath, "Key")
		if !ok || key.Value == "" {
			t.Fatalf("DDnsClient/Key is not in the configuration of the new DDNS client")
		}
		if key.Value == keyBefore {
			t.Errorf("the DDNS key is the same as before the switch off")
		}
		if set, err := getProxy(t); err != nil || set.ProxyType != rpcapi.ProxyTypeDirect || set.ProxyHostName != "" {
			t.Errorf("proxy of the new DDNS client: %+v, %v; want direct and empty", set, err)
		}
		// VPN Azure, which was on, is off and stays so until it is switched on.
		if az := azureStatus(t); az.IsEnabled {
			t.Errorf("VPN Azure is on after the DDNS went off and on again; the spec says it stays off")
		}
		// And the unchanged request needs no restart.
		confirm = switches(t, d, true, true)
		wantRedirectTo(t, confirm, "/server/internet?notice=internet.unchanged")
	})

	t.Run("azure", func(t *testing.T) {
		ran["azure"] = true
		d := d.with(t)
		// Whatever happens, VPN Azure is off at the end.
		t.Cleanup(func() {
			if _, err := api.SetAzureStatus(callCtx(t), cred, rpcapi.AzureStatus{IsEnabled: false}); err != nil {
				t.Errorf("SetAzureStatus off at the end: %v", err)
			}
		})
		set := func(on bool) {
			t.Helper()
			form := formFromPage(t, page(t, d, "/server/internet/azure"), "/server/internet/azure")
			if on {
				form.Set("enabled", "on")
			} else {
				form.Del("enabled")
			}
			wantRedirectTo(t, d.do("POST", "/server/internet/azure", form), "/server/internet/azure?notice=internet.saved")
			if got := azureStatus(t).IsEnabled; got != on {
				t.Errorf("GetAzureStatus.IsEnabled = %v after the save of %v", got, on)
			}
		}
		set(true)
		set(false)
	})

	t.Run("keep", func(t *testing.T) {
		ran["keep"] = true
		d := d.with(t)
		keep := func() rpcapi.Keep {
			t.Helper()
			k, err := api.GetKeep(callCtx(t), cred, rpcapi.Keep{})
			if err != nil {
				t.Fatalf("GetKeep: %v", err)
			}
			return k
		}
		post := func(f map[string]string) *httptest.ResponseRecorder {
			t.Helper()
			form := formFromPage(t, page(t, d, "/server/internet/keep"), "/server/internet/keep")
			for k, v := range f {
				if v == "" {
					form.Del(k)
				} else {
					form.Set(k, v)
				}
			}
			return d.do("POST", "/server/internet/keep", form)
		}
		t.Cleanup(func() {
			// Off, whatever the test did.
			k := keep()
			k.UseKeepConnect = false
			if _, err := api.SetKeep(callCtx(t), cred, k); err != nil {
				t.Errorf("SetKeep off at the end: %v", err)
			}
		})
		// Nothing leaves the machine: the packets go to the loopback.
		rec := post(map[string]string{"enabled": "on", "host": "127.0.0.1", "port": "8", "protocol": "1", "interval": "30"})
		wantRedirectTo(t, rec, "/server/internet/keep?notice=internet.saved")
		want := rpcapi.Keep{UseKeepConnect: true, KeepConnectHost: "127.0.0.1", KeepConnectPort: 8, KeepConnectProtocol: rpcapi.KeepAliveProtocolUDP, KeepConnectInterval: 30}
		if got := keep(); got != want {
			t.Errorf("GetKeep = %+v, want %+v", got, want)
		}
		// The page shows what is saved.
		form := formFromPage(t, page(t, d, "/server/internet/keep"), "/server/internet/keep")
		for k, v := range map[string]string{"enabled": "on", "host": "127.0.0.1", "port": "8", "protocol": "1", "interval": "30"} {
			if form.Get(k) != v {
				t.Errorf("the form shows %s=%q, want %q", k, form.Get(k), v)
			}
		}
		// The Overview lists the keep-alive among the services in use.
		if body := page(t, d, overviewPath); !strings.Contains(body, strings.Replace(tr("internet.svc_keep", "\x00"), "\x00", "<bdi>127.0.0.1</bdi>", 1)) {
			t.Errorf("the Overview does not list the keep-alive with its host")
		}

		// Values out of range: an error on the field, no call.
		for field, bad := range map[string]string{"port": "0", "interval": "4", "host": "a b"} {
			rec := post(map[string]string{"enabled": "on", "host": "127.0.0.1", "port": "8", "protocol": "1", "interval": "30", field: bad})
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `id="`+field+`-e"`) {
				t.Errorf("%s=%q: %s; want 400 with an error on the field", field, bad, brief(rec))
			}
		}
		if got := keep(); got != want {
			t.Errorf("GetKeep after the refused saves = %+v, want %+v", got, want)
		}

		// Off.
		rec = post(map[string]string{"enabled": "", "host": "127.0.0.1", "port": "8", "protocol": "1", "interval": "30"})
		wantRedirectTo(t, rec, "/server/internet/keep?notice=internet.saved")
		if got := keep(); got.UseKeepConnect {
			t.Errorf("the keep-alive is still on")
		}
	})

	t.Run("special", func(t *testing.T) {
		ran["special"] = true
		d := d.with(t)
		listeners := func() rpcapi.SpecialListener {
			t.Helper()
			l, err := api.GetSpecialListener(callCtx(t), cred)
			if err != nil {
				t.Fatalf("GetSpecialListener: %v", err)
			}
			return l
		}
		save := func(icmp, dns bool) *httptest.ResponseRecorder {
			t.Helper()
			form := formFromPage(t, page(t, d, "/server/internet/keep"), "/server/internet/special")
			form.Del("icmp")
			form.Del("dns")
			if icmp {
				form.Set("icmp", "on")
			}
			if dns {
				form.Set("dns", "on")
			}
			return d.do("POST", "/server/internet/special", form)
		}
		t.Cleanup(func() {
			if _, err := api.SetSpecialListener(callCtx(t), cred, rpcapi.SpecialListener{}); err != nil {
				t.Errorf("SetSpecialListener off at the end: %v", err)
			}
		})
		// Each is saved alone: the container may have no raw socket for ICMP
		// or no port 53 for DNS (errors 140 and 141, which the page shows),
		// and the one that works must not be hidden by the other.
		for _, c := range []struct {
			name      string
			icmp, dns bool
			errCode   string
			on        func(rpcapi.SpecialListener) bool
		}{
			{"icmp", true, false, "140", func(l rpcapi.SpecialListener) bool { return l.VpnOverIcmpListener }},
			{"dns", false, true, "141", func(l rpcapi.SpecialListener) bool { return l.VpnOverDnsListener }},
		} {
			rec := save(c.icmp, c.dns)
			switch {
			case rec.Code == http.StatusSeeOther:
				wantRedirectTo(t, rec, "/server/internet/keep?notice=internet.saved")
				if !c.on(listeners()) {
					t.Errorf("%s: saved, but GetSpecialListener says off", c.name)
				}
				t.Logf("%s: on", c.name)
			case rec.Code == http.StatusBadGateway && strings.Contains(rec.Body.String(), tr("error.api", mustAtoi(t, c.errCode))):
				if c.on(listeners()) {
					t.Errorf("%s: refused with %s, but the listener is on", c.name, c.errCode)
				}
				t.Logf("%s: refused with error %s, shown by the page (%s)", c.name, c.errCode, brief(rec))
			default:
				t.Errorf("%s on: %s; want a save or error %s", c.name, brief(rec), c.errCode)
			}
			// Off, always possible.
			wantRedirectTo(t, save(false, false), "/server/internet/keep?notice=internet.saved")
			if l := listeners(); l.VpnOverIcmpListener || l.VpnOverDnsListener {
				t.Errorf("after the save of both off: %+v", l)
			}
		}
	})

	// hostname_too_long sends no valid hostname, ever: only a name of 33
	// characters through the API (the server refuses it with 135 before it
	// contacts the DDNS service) and one of 32 through the panel (the panel
	// refuses it itself). In this sandbox the server has no way to the DDNS
	// service, so its CurrentHostName is "" before and after, and "the
	// hostname did not change" proves little by itself; what proves that no
	// change was sent is the error 135 (a name that reached the service
	// would not get it), the panel's refusal, and the absence of a
	// ddns_hostname_set audit event in the log (which the audit subtest also
	// checks for the whole run).
	t.Run("hostname_too_long", func(t *testing.T) {
		d := d.with(t)
		mark := log.mark()
		host := func() string {
			t.Helper()
			st, err := api.GetDDnsClientStatus(callCtx(t), cred)
			if err != nil {
				t.Fatalf("GetDDnsClientStatus: %v", err)
			}
			return st.CurrentHostName
		}
		was := host()
		// Through the API: 33 characters. The server refuses before it
		// contacts the DDNS service, so the answer is at once.
		began := time.Now()
		_, err := api.ChangeDDnsClientHostname(callCtx(t), cred, rpcapi.Test{StrValue: strings.Repeat("a", 33)})
		var apiErr *rpc.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != 135 {
			t.Errorf("ChangeDDnsClientHostname with 33 characters: %v; want error 135", err)
		} else {
			t.Logf("the server's answer to 33 characters: %q", apiErr.Message)
			// "Error code 135: The length of the specified Dynamic DNS
			// hostname is too long...", the same on both editions.
			if !strings.Contains(apiErr.Message, "135") || !strings.Contains(apiErr.Message, "too long") {
				t.Errorf("the text of the answer 135 is %q", apiErr.Message)
			}
		}
		if took := time.Since(began); took > 10*time.Second {
			t.Errorf("the refusal took %s: the DDNS service was contacted?", took)
		}
		// Through the panel: 32 characters are refused by the panel itself.
		form := formFromPage(t, page(t, d, "/server/internet/ddns"), "/server/internet/ddns/hostname")
		form.Set("hostname", strings.Repeat("b", 32))
		rec := d.do("POST", "/server/internet/ddns/hostname", form)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tr("internet.ddns_hostname_long")) {
			t.Errorf("the hostname of 32 characters: %s; want 400 with %q", brief(rec), tr("internet.ddns_hostname_long"))
		}
		if got := host(); got != was {
			t.Errorf("the hostname changed from %q to %q", was, got)
		}
		for _, l := range log.since(t, mark) {
			if l["action"] == "ddns_hostname_set" {
				t.Errorf("the panel sent a hostname change (%q): none was to be sent", l["object"])
			}
		}
	})

	// SetConfig with a file whose ConfigRevision is another one: the
	// restarted server holds that one (the panel relies on it). It depends on
	// no other subtest (any state of the server will do) but leaves the
	// ConfigRevision at 41: it runs after the subtests that compare
	// revisions.
	t.Run("revision", func(t *testing.T) {
		file := config(t)
		const sent = 41
		next, err := softcfg.Apply(file, []softcfg.Edit{{Type: "uint", Name: "ConfigRevision", Value: "41"}})
		if err != nil {
			t.Fatalf("softcfg.Apply: %v", err)
		}
		before := startTime(t)
		if _, err := api.SetConfig(callCtx(t), cred, rpcapi.Config{FileData: next}); err != nil {
			t.Fatalf("SetConfig: %v", err)
		}
		deadline := time.Now().Add(90 * time.Second)
		for {
			st, err := api.GetServerStatus(callCtx(t), cred)
			if err == nil && !st.StartTime.Time.Equal(before) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the server did not restart in 90 s (last error %v)", err)
			}
			time.Sleep(250 * time.Millisecond)
		}
		if got := revision(t, config(t)); got != sent {
			t.Errorf("ConfigRevision after the restart = %d, the file had %d (the one before was %d)", got, sent, revision(t, file))
		}
	})

	// audit checks the log of the whole run: it depends on switch_off,
	// switch_on, azure, keep and special having run before it, in the same
	// run (the log is the one of this server), and skips if one did not.
	t.Run("audit", func(t *testing.T) {
		for _, name := range []string{"switch_off", "switch_on", "azure", "keep", "special"} {
			if !ran[name] {
				t.Skipf("audit needs the log of the %q subtest, which did not run: run the whole test, not this subtest alone", name)
			}
		}
		counts := map[string]int{}
		for _, l := range log.since(t, start0) {
			if l["msg"] != "audit" {
				continue
			}
			switch l["action"] {
			case "internet_services_set":
				if l["method"] == "SetConfig" && l["result"] == "done" {
					counts["set:"+l["detail"]]++
				}
			case "azure_set":
				if l["method"] == "SetAzureStatus" && l["result"] == "ok" {
					counts["azure:"+l["object"]]++
				}
			case "keep_set":
				if l["method"] == "SetKeep" && l["result"] == "ok" {
					counts["keep:"+l["object"]]++
				}
			case "special_listener_set":
				counts["special:"+l["object"]]++
			case "ddns_hostname_set":
				t.Errorf("the log has ddns_hostname_set (%q): no hostname was to be sent", l["object"])
			}
		}
		for _, want := range []string{
			"set:ddns:on->off,natt:on->off",
			"set:ddns:off->on,natt:off->on",
			"azure:on", "azure:off",
			"keep:on host=127.0.0.1 port=8 proto=udp interval=30",
			"keep:off host=127.0.0.1 port=8 proto=udp interval=30",
			"special:icmp=off dns=off",
		} {
			if counts[want] == 0 {
				t.Errorf("no audit event %q; have %v", want, counts)
			}
		}
		if n := counts["keep:on host=127.0.0.1 port=8 proto=udp interval=30"]; n != 1 {
			t.Errorf("keep on events = %d, want 1 (the refused saves are not audited)", n)
		}
		if strings.Contains(log.String(), adminPassword) {
			t.Errorf("the log has the administrator password")
		}
		if strings.Contains(log.String(), "segreta") {
			t.Errorf("the log has the password of the DDNS proxy")
		}
	})
}

// mustAtoi is the number in s, for a table of error codes.
func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("not a number: %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}
