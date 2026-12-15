// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// logSettings is the log settings of a Hub as the tests compare them: the two
// boxes, the two rotation cycles and the 8 contents in use.
type logSettings struct {
	Sec, Pkt           bool
	SecCycle, PktCycle uint32
	Contents           [8]uint32
}

// TestRealHubLog drives the Log tab of a Virtual Hub against the real server:
// the settings of a new Hub as the tab shows them, a save by the server
// administrator, a save by the Virtual Hub Administrator, the rotation cycles
// that the Admin Option no_change_log_switch_type keeps as they are even when
// the form carries others, the whole tab refused under no_change_log_config,
// and one hub_log_set event for each write that went through. What the panel
// says is checked with GetHubLog.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealHubLog
func TestRealHubLog(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	log := &logBuffer{}
	d := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	root := usersT{t: t, admin: d, hubAdmin: d.fresh(), api: d.prober.API, cred: rpc.Credential{Password: adminPassword}, log: log}
	if _, err := root.api.CreateHub(root.ctx(), root.cred, rpcapi.CreateHub{HubName: usersHub, AdminPasswordPlainText: usersHubPwd, Online: true}); err != nil {
		t.Fatalf("CreateHub: %v", err)
	}
	tab := hubPath("/hub/properties/log", usersHub)
	const savePath = "/hub/properties/log"
	hubCred := rpc.Credential{Username: usersHub, Password: usersHubPwd}

	// read is GetHubLog as cred, checked to be what the panel sends: the real
	// server echoes the name of the Hub and keeps 16 contents.
	read := func(u usersT, cred rpc.Credential) logSettings {
		u.t.Helper()
		got, err := u.api.GetHubLog(u.ctx(), cred, rpcapi.HubLog{HubName: usersHub})
		if err != nil {
			u.t.Fatalf("GetHubLog: %v", err)
		}
		if got.HubName != usersHub || len(got.PacketLogConfig) != 16 {
			u.t.Fatalf("GetHubLog: HubName %q with %d contents, want %q with 16", got.HubName, len(got.PacketLogConfig), usersHub)
		}
		for i, c := range got.PacketLogConfig[8:] {
			if c != 0 {
				u.t.Errorf("GetHubLog: content %d is %d, want 0", i+8, c)
			}
		}
		s := logSettings{Sec: got.SaveSecurityLog, Pkt: got.SavePacketLog, SecCycle: uint32(got.SecurityLogSwitchType), PktCycle: uint32(got.PacketLogSwitchType)}
		for i := range s.Contents {
			s.Contents[i] = uint32(got.PacketLogConfig[i])
		}
		return s
	}
	// want checks the log settings of the Hub, as the server administrator
	// reads them.
	want := func(u usersT, what string, w logSettings) {
		u.t.Helper()
		if got := read(u, u.cred); got != w {
			u.t.Errorf("%s: GetHubLog = %+v, want %+v", what, got, w)
		}
	}
	// shown is what the form of the page has: the boxes, the cycles and the
	// contents, as a browser would send them. cycles is false when the form
	// has no menu of cycles.
	shown := func(t *testing.T, page string) (s logSettings, cycles bool) {
		t.Helper()
		f := formFromPage(t, page, savePath)
		s.Sec, s.Pkt = f.Get("sec") == "1", f.Get("pkt") == "1"
		_, cycles = f["sec_switch"]
		if _, p := f["pkt_switch"]; p != cycles {
			t.Errorf("the form has the menu of one cycle and not of the other")
		}
		num := func(name, v string) uint32 {
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				t.Fatalf("%s is %q in the form", name, v)
			}
			return uint32(n)
		}
		if cycles {
			s.SecCycle, s.PktCycle = num("sec_switch", f.Get("sec_switch")), num("pkt_switch", f.Get("pkt_switch"))
		}
		// formFromPage does not know the radio buttons: take the checked one of each row.
		radio := map[string]string{}
		for _, tag := range inputRe.FindAllString(page, -1) {
			a := attrs(tag)
			if a["type"] == "radio" && checkedRe.MatchString(tag) {
				radio[a["name"]] = a["value"]
			}
		}
		for i := range s.Contents {
			name := "pkt_" + strconv.Itoa(i)
			v, ok := radio[name]
			if !ok {
				t.Fatalf("no content checked for %s in the form", name)
			}
			s.Contents[i] = num(name, v)
		}
		return s, cycles
	}
	// post is the form a browser sends for the tab as it shows: csrf, Hub,
	// boxes, and the cycles when the tab has them, then the contents. The
	// cycles and the boxes are the ones of w; the cycles of w are left out
	// when the form has no menu, as a browser would.
	post := func(u usersT, d *daemon, w logSettings, extra url.Values) url.Values {
		u.t.Helper()
		f := formFromPage(u.t, u.get(d, tab), savePath)
		for _, k := range []string{"sec", "pkt", "sec_switch", "pkt_switch"} {
			f.Del(k)
		}
		if w.Sec {
			f.Set("sec", "1")
		}
		if w.Pkt {
			f.Set("pkt", "1")
		}
		if extra == nil || extra.Get("keep_cycles") == "" {
			f.Set("sec_switch", strconv.FormatUint(uint64(w.SecCycle), 10))
			f.Set("pkt_switch", strconv.FormatUint(uint64(w.PktCycle), 10))
		}
		for i, c := range w.Contents {
			f.Set("pkt_"+strconv.Itoa(i), strconv.FormatUint(uint64(c), 10))
		}
		for k, v := range extra {
			if k != "keep_cycles" {
				f[k] = v
			}
		}
		return f
	}
	// saved posts f as d and checks that the notice is "saved" and that the
	// page it leads to renders.
	saved := func(u usersT, d *daemon, what string, f url.Values) {
		u.t.Helper()
		u.wantLoc(d, d.do("POST", savePath, f), what, withNoticeKey(tab, "hublog.saved"))
	}
	// logAudits lists the objects of the hub_log_set events of role that went
	// through, from the log mark from on.
	logAudits := func(u usersT, from int, role string) (objects []string) {
		u.t.Helper()
		for _, l := range u.log.since(u.t, from) {
			if l["msg"] == "audit" && l["action"] == "hub_log_set" && l["role"] == role && l["hub"] == usersHub &&
				l["method"] == "SetHubLog" && l["result"] == "ok" {
				objects = append(objects, l["object"])
			}
		}
		return objects
	}
	wantObjects := func(u usersT, from int, role string, objects ...string) {
		u.t.Helper()
		if got := logAudits(u, from, role); !slices.Equal(got, objects) {
			u.t.Errorf("hub_log_set events of %s: %q, want %q", role, got, objects)
		}
	}
	start := log.mark()

	// The settings of a Hub the server has just created.
	newHub := logSettings{Sec: true, Pkt: true, SecCycle: 4, PktCycle: 4, Contents: [8]uint32{1, 0, 1, 0, 0, 0, 0, 0}}

	t.Run("defaults", func(t *testing.T) {
		u := root.at(t)
		want(u, "the new Hub", newHub)
		got, cycles := shown(t, u.get(u.admin, tab))
		if !cycles || got != newHub {
			t.Errorf("the tab of a new Hub: %+v (menus of the cycles %v), want %+v", got, cycles, newHub)
		}
	})

	t.Run("set", func(t *testing.T) {
		u := root.at(t)
		mark := u.log.mark()
		w := logSettings{Sec: false, Pkt: true, SecCycle: 1, PktCycle: 5, Contents: [8]uint32{2, 0, 1, 2, 0, 1, 2, 0}}
		saved(u, u.admin, "save", post(u, u.admin, w, nil))
		want(u, "after the save", w)
		wantObjects(u, mark, "server_admin", "sec=off/second pkt=on/month")
		// The tab shows what the server has.
		if got, _ := shown(t, u.get(u.admin, tab)); got != w {
			t.Errorf("the tab after the save: %+v, want %+v", got, w)
		}
	})

	t.Run("hub_admin", func(t *testing.T) {
		u := root.at(t)
		u.wantLoc(u.hubAdmin, u.hubAdmin.loginHub(usersHub, usersHubPwd), "sign in", "/hub/status?hub="+usersHub)
		mark := u.log.mark()
		w := logSettings{Sec: true, Pkt: true, SecCycle: 3, PktCycle: 2, Contents: [8]uint32{0, 1, 2, 0, 1, 2, 0, 1}}
		saved(u, u.hubAdmin, "save by the Virtual Hub Administrator", post(u, u.hubAdmin, w, nil))
		want(u, "after the save", w)
		if got := read(u, hubCred); got != w {
			t.Errorf("GetHubLog as the Virtual Hub Administrator = %+v, want %+v", got, w)
		}
		wantObjects(u, mark, "hub_admin", "sec=on/hour pkt=on/minute")
	})

	// With no_change_log_switch_type the form of the Virtual Hub Administrator
	// has no menu of cycles, and the cycles of a form made by hand are not
	// sent: the server keeps those it has.
	t.Run("switch_locked", func(t *testing.T) {
		u := root.at(t)
		u.setAdminOpts(map[string]uint32{"no_change_log_switch_type": 1})
		before := read(u, u.cred)
		mark := u.log.mark()
		page := u.get(u.hubAdmin, tab)
		if _, cycles := shown(t, page); cycles {
			t.Error("the form of the Virtual Hub Administrator has a menu of cycles under no_change_log_switch_type")
		}
		if !strings.Contains(page, "no_change_log_switch_type") {
			t.Error("the tab does not say the cycles are blocked by no_change_log_switch_type")
		}
		// What the page sends changes the contents and a box, not the cycles.
		w := before
		w.Pkt, w.Contents = false, [8]uint32{2, 2, 0, 1, 1, 0, 2, 2}
		saved(u, u.hubAdmin, "save without cycles", post(u, u.hubAdmin, w, url.Values{"keep_cycles": {"1"}}))
		want(u, "after the save without cycles", w)
		// A form made by hand with other cycles.
		hand := w
		hand.Sec, hand.Pkt, hand.SecCycle, hand.PktCycle = false, true, 1, 5
		hand.Contents = [8]uint32{1, 1, 1, 1, 1, 1, 1, 1}
		saved(u, u.hubAdmin, "save with cycles by hand", post(u, u.hubAdmin, hand, nil))
		hand.SecCycle, hand.PktCycle = before.SecCycle, before.PktCycle
		want(u, "after the save with cycles by hand", hand)
		wantObjects(u, mark, "hub_admin", "sec=on/hour pkt=off/minute", "sec=off/hour pkt=on/minute")
	})

	// With no_change_log_config the tab is read only and a POST is refused,
	// by the panel and by the server.
	t.Run("config_locked", func(t *testing.T) {
		u := root.at(t)
		u.setAdminOpts(map[string]uint32{"no_change_log_config": 1})
		before := read(u, u.cred)
		mark := u.log.mark()
		page := u.get(u.hubAdmin, tab)
		if strings.Contains(page, `action="`+savePath+`"`) {
			t.Error("the tab of the Virtual Hub Administrator has a form under no_change_log_config")
		}
		if !strings.Contains(page, "no_change_log_config") {
			t.Error("the tab does not say it is blocked by no_change_log_config")
		}
		w := before
		w.Sec, w.Pkt, w.SecCycle, w.Contents = !before.Sec, !before.Pkt, 2, [8]uint32{2, 2, 2, 2, 2, 2, 2, 2}
		f := post(u, u.admin, w, nil) // the form of the server administrator, whose tab stays editable
		f.Set("csrf", u.hubAdmin.csrf(hubPath("/hub/properties/radius", usersHub)))
		rec := u.hubAdmin.do("POST", savePath, f)
		if rec.Code != http.StatusForbidden {
			t.Errorf("save by the Virtual Hub Administrator with no_change_log_config: %s; want 403", brief(rec))
		} else if !strings.Contains(rec.Body.String(), "no_change_log_config") {
			// A 403 for another cause (CSRF, role) would pass the status alone.
			t.Errorf("the 403 does not name no_change_log_config: %s", brief(rec))
		}
		want(u, "after the refused save", before)
		_, err := u.api.SetHubLog(u.ctx(), hubCred, rpcapi.HubLog{HubName: usersHub, SaveSecurityLog: w.Sec, SavePacketLog: w.Pkt,
			SecurityLogSwitchType: 2, PacketLogSwitchType: 2, PacketLogConfig: make([]rpcapi.PacketLogSetting, 16)})
		if apiCode(err) != 52 {
			t.Errorf("SetHubLog by the Virtual Hub Administrator with no_change_log_config: err = %v, want 52", err)
		}
		want(u, "after the refused SetHubLog", before)
		wantObjects(u, mark, "hub_admin")
		// The server administrator is not bound by the Admin Options.
		saved(u, u.admin, "save by the server administrator", post(u, u.admin, w, nil))
		want(u, "after the save by the server administrator", w)
		wantObjects(u, mark, "server_admin", "sec="+onOff(w.Sec)+"/minute pkt="+onOff(w.Pkt)+"/minute")
	})

	// Every write of the panel that went through has its hub_log_set event.
	t.Run("audit", func(t *testing.T) {
		u := root.at(t)
		wantObjects(u, start, "server_admin", "sec=off/second pkt=on/month", "sec=on/minute pkt=off/minute")
		wantObjects(u, start, "hub_admin", "sec=on/hour pkt=on/minute", "sec=on/hour pkt=off/minute", "sec=off/hour pkt=on/minute")
	})
}

// onOff is a box as the audit says it.
func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}
