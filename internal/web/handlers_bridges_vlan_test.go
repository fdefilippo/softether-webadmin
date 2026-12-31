// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// vlanAdapter is the adapter of the tests of the VLAN tab, as a Windows
// server lists it.
const vlanAdapter = "Intel(R) I350 Gigabit"

// vlanEnv is a server administrator's browser on a fake Windows server with
// two adapters the tool can set (the second already set) and one it cannot.
func vlanEnv(t *testing.T) (*env, *browser) {
	t.Helper()
	e, b := listenerBrowser(t)
	e.fake.SetOsType(rpcapi.OsTypeWINDOWS_SERVER_10)
	e.fake.SetEthVLan(
		rpcapi.EnumEthVLanItem{DeviceName: vlanAdapter, Guid: "{11111111-2222-3333-4444-555555555555}", DeviceInstanceId: `PCI\VEN_8086&DEV_1521`, DriverName: "e1r65x64.sys", DriverType: "Intel", Support: true},
		rpcapi.EnumEthVLanItem{DeviceName: "Broadcom NetXtreme", DriverName: "b57nd60a.sys", DriverType: "Broadcom", Support: true, Enabled: true},
		rpcapi.EnumEthVLanItem{DeviceName: "Realtek PCIe GbE", DriverType: "Other"},
	)
	return e, b
}

func vlanPost(b *browser, device, enable string, confirmed bool) *httptest.ResponseRecorder {
	f := url.Values{"csrf": {b.sessionCSRF()}, "device": {device}, "enable": {enable}}
	if confirmed {
		f.Set("confirm", "yes")
	}
	return b.post(bridgesVLanPath, f)
}

func TestOsIsWindows(t *testing.T) {
	for os, want := range map[rpcapi.OsType]bool{
		rpcapi.OsTypeLINUX: false, rpcapi.OsTypeUNIX_UNKNOWN: false, rpcapi.OsTypeCYGWIN: false, 0: false,
		rpcapi.OsTypeWINDOWS_95: true, rpcapi.OsTypeWINDOWS_NT_4_SERVER: true, rpcapi.OsTypeWINDOWS_10: true,
		rpcapi.OsTypeWINDOWS_SERVER_10: true, rpcapi.OsTypeWINDOWS_11: true,
	} {
		if got := osIsWindows(os); got != want {
			t.Errorf("osIsWindows(%d) = %v", os, got)
		}
	}
}

// The tab is offered by the system of the server alone; a server that is not
// Windows answers 33 to the page, which says so (as vpnserver 5.2.5189 and
// Stable 4.42 do on Linux).
func TestBridgesVLanTabOffered(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, path := range []string{"/bridges", "/bridges/new"} {
		r := b.get(path)
		if r.Code != 200 || tabTag(r.Body.String(), bridgesVLanPath) != "" {
			t.Errorf("%s on Linux: code %d, VLAN tab %q", path, r.Code, tabTag(r.Body.String(), bridgesVLanPath))
		}
	}
	r := b.get(bridgesVLanPath)
	if r.Code != 200 {
		t.Fatalf("the page on Linux: %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, `id="vlan-unsupported"`, e.tr("bridges.vlan_unsupported"))
	if strings.Contains(r.Body.String(), "<table") || strings.Contains(r.Body.String(), `action="/bridges/vlan"`) {
		t.Errorf("a list or a form on a server without the tool\n%s", r.Body.String())
	}
	// A form sent to such a server changes nothing and leads to the tab.
	wantRedirect(t, vlanPost(b, "eth0", "1", true), bridgesVLanPath)
	if n := e.fake.MethodCount("SetEnableEthVLan"); n != 0 {
		t.Errorf("SetEnableEthVLan called %d times", n)
	}

	e.fake.SetOsType(rpcapi.OsTypeWINDOWS_SERVER_10)
	for _, path := range []string{"/bridges", "/bridges/new", bridgesVLanPath} {
		r := b.get(path)
		if r.Code != 200 || tabTag(r.Body.String(), bridgesVLanPath) == "" {
			t.Errorf("%s on Windows: code %d, no VLAN tab", path, r.Code)
		}
	}
	// A server that does not say its system offers no tab, and the page of the
	// Local Bridges still works.
	e.fake.RefuseOnce("GetServerInfo", 52)
	if r := b.get("/bridges"); r.Code != 200 || tabTag(r.Body.String(), bridgesVLanPath) != "" {
		t.Errorf("without GetServerInfo: code %d", r.Code)
	}
}

func TestBridgesVLanList(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := vlanEnv(t)
			b.cookies[LangCookie] = lang
			r := b.get(bridgesVLanPath)
			if r.Code != 200 {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			if tag := tabTag(body, bridgesVLanPath); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("VLAN tab: %q", tag)
			}
			wantBody(t, r, e.trLang(lang, "bridges.vlan_title"), e.trLang(lang, "bridges.vlan_about"), vlanAdapter, "e1r65x64.sys", "Intel",
				"{11111111-2222-3333-4444-555555555555}", `PCI\VEN_8086&DEV_1521`, "Broadcom NetXtreme")
			if strings.Contains(body, "Realtek") {
				t.Error("an adapter the tool cannot set is listed")
			}
			rows := tableRows(body)
			if len(rows) != 2 {
				t.Fatalf("%d rows\n%s", len(rows), body)
			}
			if !strings.Contains(rows[0], e.trLang(lang, "bridges.vlan_no")) || !strings.Contains(rows[0], `name="enable" value="1"`) ||
				!strings.Contains(rows[0], ">"+e.trLang(lang, "bridges.vlan_enable")+"<") {
				t.Errorf("row of an adapter that is not set: %s", rows[0])
			}
			if !strings.Contains(rows[1], e.trLang(lang, "bridges.vlan_yes")) || !strings.Contains(rows[1], `name="enable" value="0"`) ||
				!strings.Contains(rows[1], ">"+e.trLang(lang, "bridges.vlan_disable")+"<") {
				t.Errorf("row of an adapter that is set: %s", rows[1])
			}
		})
	}

	t.Run("no adapter", func(t *testing.T) {
		e, b := vlanEnv(t)
		e.fake.SetEthVLan(rpcapi.EnumEthVLanItem{DeviceName: "Realtek PCIe GbE"})
		r := b.get(bridgesVLanPath)
		wantBody(t, r, e.tr("bridges.vlan_nothing"))
		if strings.Contains(r.Body.String(), `action="/bridges/vlan"`) {
			t.Error("a form without adapters")
		}
	})

	t.Run("read failed", func(t *testing.T) {
		e, b := vlanEnv(t)
		e.fake.RefuseOnce("EnumEthVLan", 52)
		if r := b.get(bridgesVLanPath); r.Code != http.StatusBadGateway || strings.Contains(r.Body.String(), "<table") {
			t.Errorf("a failed EnumEthVLan: %d", r.Code)
		}
	})

	t.Run("Windows without the capability", func(t *testing.T) {
		e, b := vlanEnv(t)
		e.fake.SetCaps("b_support_eth_vlan", 0)
		wantBody(t, b.get(bridgesVLanPath), `id="vlan-unsupported"`)
	})
}

func vlanAudit(t *testing.T, e *env) string {
	t.Helper()
	lines := configAudit(e, "vlan_transparency_changed")
	if len(lines) != 1 {
		t.Fatalf("audit lines: %q", lines)
	}
	return lines[0]
}

func TestBridgesVLanSet(t *testing.T) {
	t.Run("enable: confirmation, one call, audit, notice", func(t *testing.T) {
		e, b := vlanEnv(t)
		r := vlanPost(b, vlanAdapter, "1", false)
		if r.Code != 200 {
			t.Fatalf("confirmation: %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("bridges.vlan_enable_head", isolate(vlanAdapter)), e.tr("bridges.vlan_enable_body"),
			`name="confirm" value="yes"`, `name="enable" value="1"`, `action="/bridges/vlan"`)
		if n := e.fake.MethodCount("SetEnableEthVLan"); n != 0 || len(configAudit(e, "vlan_transparency_changed")) != 0 {
			t.Fatalf("before the confirmation: %d calls", n)
		}
		flushes := e.fake.MethodCount("Flush")
		r = vlanPost(b, vlanAdapter, "1", true)
		wantRedirect(t, r, vlanURL("bridges.vlan_enabled", vlanAdapter))
		if n := e.fake.MethodCount("SetEnableEthVLan"); n != 1 {
			t.Fatalf("SetEnableEthVLan called %d times", n)
		}
		var sent rpcapi.Test
		if err := json.Unmarshal(e.fake.LastParams("SetEnableEthVLan"), &sent); err != nil || sent.StrValue != vlanAdapter || sent.IntValue != 1 {
			t.Errorf("sent %+v, %v", sent, err)
		}
		if !e.fake.EthVLan()[0].Enabled {
			t.Error("the adapter is not set on the server")
		}
		// The setting is in the registry of Windows, not in the configuration.
		if n := e.fake.MethodCount("Flush"); n != flushes {
			t.Errorf("Flush called %d times after the change", n-flushes)
		}
		line := vlanAudit(t, e)
		for _, want := range []string{`"object":"` + vlanAdapter + `"`, `"detail":"on"`, `"result":"ok"`, `"method":"SetEnableEthVLan"`, `"role":"server_admin"`} {
			if !strings.Contains(line, want) {
				t.Errorf("audit line lacks %s: %s", want, line)
			}
		}
		to := r.Header().Get("Location")
		for _, lang := range []string{"en", "it"} {
			b.cookies[LangCookie] = lang
			r = b.get(to)
			wantBody(t, r, e.trLang(lang, "bridges.vlan_enabled", isolate(vlanAdapter)), e.trLang(lang, "bridges.vlan_enabled_jumbo"),
				e.trLang(lang, "bridges.vlan_enabled_limits"), e.trLang(lang, "bridges.vlan_reboot"))
		}
	})

	t.Run("disable", func(t *testing.T) {
		e, b := vlanEnv(t)
		r := vlanPost(b, "Broadcom NetXtreme", "0", false)
		wantBody(t, r, e.tr("bridges.vlan_disable_head", isolate("Broadcom NetXtreme")), e.tr("bridges.vlan_disable_body"))
		r = vlanPost(b, "Broadcom NetXtreme", "0", true)
		wantRedirect(t, r, vlanURL("bridges.vlan_disabled", "Broadcom NetXtreme"))
		if e.fake.EthVLan()[1].Enabled {
			t.Error("the adapter is still set on the server")
		}
		if line := vlanAudit(t, e); !strings.Contains(line, `"detail":"off"`) || !strings.Contains(line, `"result":"ok"`) {
			t.Errorf("audit: %s", line)
		}
		r = b.get(r.Header().Get("Location"))
		wantBody(t, r, e.tr("bridges.vlan_disabled", isolate("Broadcom NetXtreme")), e.tr("bridges.vlan_disabled_jumbo"), e.tr("bridges.vlan_reboot"))
		if strings.Contains(r.Body.String(), e.tr("bridges.vlan_enabled_limits")) {
			t.Error("the notes of an enabled adapter after disabling one")
		}
	})

	t.Run("already as asked", func(t *testing.T) {
		e, b := vlanEnv(t)
		for _, confirmed := range []bool{false, true} {
			r := vlanPost(b, "Broadcom NetXtreme", "1", confirmed)
			wantRedirect(t, r, vlanURL("bridges.vlan_unchanged", "Broadcom NetXtreme"))
			wantBody(t, b.get(r.Header().Get("Location")), e.tr("bridges.vlan_unchanged", isolate("Broadcom NetXtreme")))
		}
		if n := e.fake.MethodCount("SetEnableEthVLan"); n != 0 || len(configAudit(e, "vlan_transparency_changed")) != 0 {
			t.Errorf("SetEnableEthVLan called %d times", n)
		}
	})

	t.Run("an adapter that is not in the list", func(t *testing.T) {
		e, b := vlanEnv(t)
		for _, device := range []string{"nope", "Realtek PCIe GbE"} {
			r := vlanPost(b, device, "1", true)
			wantRedirect(t, r, withNotice(bridgesVLanPath, "bridges.vlan_gone"))
			wantBody(t, b.get(r.Header().Get("Location")), e.tr("bridges.vlan_gone"))
		}
		if n := e.fake.MethodCount("SetEnableEthVLan"); n != 0 {
			t.Errorf("SetEnableEthVLan called %d times", n)
		}
	})

	t.Run("refused", func(t *testing.T) {
		e, b := vlanEnv(t)
		e.fake.RefuseOnce("SetEnableEthVLan", 52)
		r := vlanPost(b, vlanAdapter, "1", true)
		if r.Code == http.StatusSeeOther || r.Code == http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		if e.fake.EthVLan()[0].Enabled || e.fake.MethodCount("SetEnableEthVLan") != 1 {
			t.Error("the refused change was applied or repeated")
		}
		if line := vlanAudit(t, e); !strings.Contains(line, `"result":"refused"`) || !strings.Contains(line, `"detail":"on"`) {
			t.Errorf("audit: %s", line)
		}
	})

	t.Run("outcome not known", func(t *testing.T) {
		e, b := vlanEnv(t)
		e.fake.DropAfter("SetEnableEthVLan")
		r := vlanPost(b, vlanAdapter, "1", true)
		// Never repeated; the page says what the server lists now.
		if n := e.fake.MethodCount("SetEnableEthVLan"); n != 1 {
			t.Errorf("SetEnableEthVLan called %d times", n)
		}
		wantBody(t, r, e.tr("write.uncertain"), e.tr("bridges.vlan_current_on", isolate(vlanAdapter)))
		if line := vlanAudit(t, e); !strings.Contains(line, `"result":"uncertain"`) {
			t.Errorf("audit: %s", line)
		}
	})

	t.Run("accepted but not applied", func(t *testing.T) {
		e, b := vlanEnv(t)
		// The server answers without an error and its list does not change.
		e.fake.ReplyOnce("SetEnableEthVLan", rpcapi.Test{StrValue: vlanAdapter, IntValue: 1})
		r := vlanPost(b, vlanAdapter, "1", true)
		wantRedirect(t, r, vlanURL("bridges.vlan_not_applied", vlanAdapter))
		r = b.get(r.Header().Get("Location"))
		wantBody(t, r, e.tr("bridges.vlan_not_applied", isolate(vlanAdapter)))
		if strings.Contains(r.Body.String(), e.tr("bridges.vlan_reboot")) {
			t.Error("the notes of a change that was applied")
		}
	})

	t.Run("accepted, list not read again", func(t *testing.T) {
		e, b := vlanEnv(t)
		e.fake.RefuseAfter("EnumEthVLan", 1, 52)
		r := vlanPost(b, vlanAdapter, "1", true)
		wantRedirect(t, r, vlanURL("bridges.vlan_unverified", vlanAdapter))
		wantBody(t, b.get(r.Header().Get("Location")), e.tr("bridges.vlan_unverified", isolate(vlanAdapter)))
	})

	t.Run("bad forms", func(t *testing.T) {
		e, b := vlanEnv(t)
		for name, f := range map[string]url.Values{
			"no device":       {"enable": {"1"}},
			"enable not 0/1":  {"device": {vlanAdapter}, "enable": {"yes"}},
			"no enable":       {"device": {vlanAdapter}},
			"confirm not yes": {"device": {vlanAdapter}, "enable": {"1"}, "confirm": {"1"}},
			"device twice":    {"device": {vlanAdapter, "x"}, "enable": {"1"}},
			"control char":    {"device": {"a\x00b"}, "enable": {"1"}},
			"device too long": {"device": {strings.Repeat("a", maxVLanDevice+1)}, "enable": {"1"}},
		} {
			f.Set("csrf", b.sessionCSRF())
			if r := b.post(bridgesVLanPath, f); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		if n := e.fake.MethodCount("SetEnableEthVLan"); n != 0 {
			t.Errorf("SetEnableEthVLan called %d times", n)
		}
	})

	t.Run("a notice names only an adapter of the server", func(t *testing.T) {
		e, b := vlanEnv(t)
		r := b.get(vlanURL("bridges.vlan_enabled", "<b>made up</b>"))
		if r.Code != 200 || strings.Contains(r.Body.String(), "made up") || strings.Contains(r.Body.String(), e.tr("bridges.vlan_reboot")) {
			t.Errorf("a notice about an adapter that is not there: %d\n%s", r.Code, r.Body.String())
		}
		r = b.get(vlanURL("bridges.deleted", vlanAdapter))
		if strings.Contains(r.Body.String(), e.tr("bridges.deleted")) {
			t.Error("a notice of another tab")
		}
	})

	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		e, _, hub := propsEnv(t)
		e.fake.SetOsType(rpcapi.OsTypeWINDOWS_SERVER_10)
		if r := hub.get(bridgesVLanPath); r.Code == 200 {
			t.Errorf("GET as a Virtual Hub Administrator: %d", r.Code)
		}
		if r := vlanPost(hub, vlanAdapter, "1", true); r.Code == 200 || r.Code == http.StatusSeeOther && strings.HasPrefix(r.Header().Get("Location"), bridgesVLanPath) {
			t.Errorf("POST as a Virtual Hub Administrator: %d", r.Code)
		}
		if n := e.fake.MethodCount("EnumEthVLan") + e.fake.MethodCount("SetEnableEthVLan"); n != 0 {
			t.Errorf("%d VLAN calls for a Virtual Hub Administrator", n)
		}
	})
}

// A Windows server without its capture driver answers 84 like a server without
// support: the notice tells the two apart with GetBridgeSupport.
func TestBridgesPcapNeeded(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		e, b := listenerBrowser(t)
		b.cookies[LangCookie] = lang
		e.fake.SetOsType(rpcapi.OsTypeWINDOWS_SERVER_10)
		e.fake.SetWinPcapNeeded(true)
		for _, path := range []string{"/bridges", "/bridges/new"} {
			r := b.get(path)
			if r.Code != 200 {
				t.Fatalf("%s: %d", path, r.Code)
			}
			wantBody(t, r, `id="bridges-unsupported"`, e.trLang(lang, "bridges.pcap_needed"))
			if strings.Contains(r.Body.String(), "NET_RAW") || strings.Contains(r.Body.String(), `action="/bridges/new"`) {
				t.Errorf("%s: the notice of a container, or a form\n%s", path, r.Body.String())
			}
			if tabTag(r.Body.String(), bridgesVLanPath) == "" {
				t.Errorf("%s: no VLAN tab on Windows", path)
			}
		}
	}
	// GetBridgeSupport is asked only after the 84, and its failure leaves the
	// general notice.
	e, b := listenerBrowser(t)
	if b.get("/bridges"); e.fake.MethodCount("GetBridgeSupport") != 0 {
		t.Error("GetBridgeSupport asked on a server that lists its Local Bridges")
	}
	e.fake.SetBridgeSupported(false)
	e.fake.RefuseOnce("GetBridgeSupport", 52)
	r := b.get("/bridges")
	if r.Code != 200 {
		t.Fatalf("code %d", r.Code)
	}
	wantBody(t, r, e.tr("bridges.unsupported"))
}

// The creation form takes the Virtual Hub from the address, as the tasks of
// Easy Setup send it.
func TestBridgesNewPreselectsHub(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "VPN")
	sel := selectOf(b.get("/bridges/new?hub=vpn").Body.String(), "hub")
	if !strings.Contains(sel, `<option value="VPN" selected`) {
		t.Errorf("the Hub of the address is not selected: %s", sel)
	}
	sel = selectOf(b.get("/bridges/new?hub=nope").Body.String(), "hub")
	if strings.Contains(sel, "nope") || strings.Contains(sel, `value="VPN" selected`) {
		t.Errorf("a Hub that is not there: %s", sel)
	}
}
