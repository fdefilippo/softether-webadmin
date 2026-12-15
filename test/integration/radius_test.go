// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The shared secrets of TestRealHubRADIUS. None of them may show in a page or
// in the log of the panel.
const (
	radiusSecret    = "s3cret"
	radiusHubSecret = "hub-s3cret!"
)

// TestRealHubRADIUS drives the RADIUS server of a Virtual Hub against the real
// server: the save with several hosts, the secret kept when its fields are
// left empty (also by the Virtual Hub Administrator, to whom the real
// GetHubRadius must give it), the interval the server clamps to its timeout,
// turning RADIUS off, and that the secret is in no page and no audit event.
// What the panel says is checked with GetHubRadius.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealHubRADIUS
func TestRealHubRADIUS(t *testing.T) {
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
	tab := hubPath("/hub/properties/radius", usersHub)
	const savePath = "/hub/properties/radius"
	hubCred := rpc.Credential{Username: usersHub, Password: usersHubPwd}

	// read is GetHubRadius as cred.
	read := func(u usersT, cred rpc.Credential) rpcapi.Radius {
		u.t.Helper()
		got, err := u.api.GetHubRadius(u.ctx(), cred, rpcapi.Radius{HubName: usersHub})
		if err != nil {
			u.t.Fatalf("GetHubRadius: %v", err)
		}
		return got
	}
	// want checks the RADIUS server of the Hub, as the server administrator
	// reads it. The server does not give the name of the Hub back.
	want := func(u usersT, what string, w rpcapi.Radius) {
		u.t.Helper()
		w.HubName = ""
		if got := read(u, u.cred); got != w {
			u.t.Errorf("%s: GetHubRadius = %+v, want %+v", what, got, w)
		}
	}
	// clean fails when the page has a shared secret of the test.
	clean := func(u usersT, what, page string) {
		u.t.Helper()
		for _, s := range []string{radiusSecret, radiusHubSecret} {
			if strings.Contains(page, s) {
				u.t.Errorf("%s shows a shared secret", what)
			}
		}
	}
	// notice reaches the redirect of rec, checks its notice and that the page
	// it leads to has no secret.
	notice := func(u usersT, d *daemon, rec *httptest.ResponseRecorder, what, key string) {
		u.t.Helper()
		r := rec.Result()
		if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != withNoticeKey(tab, key) {
			u.t.Fatalf("%s: status %d, Location %q; want 303 %s", what, r.StatusCode, r.Header.Get("Location"), withNoticeKey(tab, key))
		}
		clean(u, what, u.get(d, r.Header.Get("Location")))
	}
	// save posts the form of the tab as the page fills it, with the changes of
	// edit, and checks the notice. A checked box that edit leaves out of the
	// form is a box the user did not check.
	save := func(u usersT, d *daemon, what, key string, edit func(url.Values)) {
		u.t.Helper()
		page := u.get(d, tab)
		clean(u, "the tab before "+what, page)
		f := formFromPage(u.t, page, savePath)
		edit(f)
		notice(u, d, d.do("POST", savePath, f), what, key)
	}
	// off turns RADIUS off through the tab and the confirmation page.
	off := func(u usersT, d *daemon, what string) {
		u.t.Helper()
		page := u.get(d, tab)
		f := formFromPage(u.t, page, savePath)
		f.Del("use")
		rec := d.do("POST", savePath, f)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			u.t.Fatalf("%s without confirm: %s; want the confirmation page", what, brief(rec))
		}
		clean(u, what+": the confirmation page", rec.Body.String())
		if got := read(u, u.cred); got.RadiusServerName == "" {
			u.t.Fatalf("%s: RADIUS is off before the confirmation", what)
		}
		notice(u, d, d.do("POST", savePath, formFromPage(u.t, rec.Body.String(), savePath)), what, "hubradius.removed")
		want(u, what, rpcapi.Radius{})
	}
	// radiusAudits lists the objects of the hub_radius_set events of role
	// that went through, from the log mark from on.
	radiusAudits := func(u usersT, from int, role string) (objects []string) {
		u.t.Helper()
		for _, l := range u.log.since(u.t, from) {
			if l["msg"] == "audit" && l["action"] == "hub_radius_set" && l["role"] == role && l["hub"] == usersHub &&
				l["method"] == "SetHubRadius" && l["result"] == "ok" {
				objects = append(objects, l["object"])
			}
		}
		return objects
	}
	// wantObjects checks the audit events since from against the objects.
	wantObjects := func(u usersT, from int, role string, objects ...string) {
		u.t.Helper()
		if got := radiusAudits(u, from, role); strings.Join(got, "|") != strings.Join(objects, "|") {
			u.t.Errorf("hub_radius_set events of %s: %q, want %q", role, got, objects)
		}
	}
	start := log.mark()

	t.Run("initial", func(t *testing.T) {
		u := root.at(t)
		want(u, "the new Hub", rpcapi.Radius{})
		page := u.get(u.admin, tab)
		f := formFromPage(t, page, savePath)
		if f.Get("port") != "1812" || f.Get("interval") != "1000" || f.Get("use") != "" {
			t.Errorf("the form of a Hub without RADIUS: use %q, port %q, interval %q; want unchecked, 1812, 1000", f.Get("use"), f.Get("port"), f.Get("interval"))
		}
	})

	t.Run("set", func(t *testing.T) {
		u := root.at(t)
		mark := u.log.mark()
		save(u, u.admin, "save", "hubradius.saved", func(f url.Values) {
			f.Set("use", "1")
			f.Set("host", "r1.example;r2.example")
			f.Set("port", "1812")
			f.Set("secret", radiusSecret)
			f.Set("secret2", radiusSecret)
			f.Set("interval", "2000")
		})
		want(u, "after the save", rpcapi.Radius{RadiusServerName: "r1.example;r2.example", RadiusPort: 1812, RadiusSecret: radiusSecret, RadiusRetryInterval: 2000})
		wantObjects(u, mark, "server_admin", "r1.example;r2.example:1812")
		// The tab shows the settings and not the secret.
		page := u.get(u.admin, tab)
		clean(u, "the tab", page)
		f := formFromPage(t, page, savePath)
		if f.Get("use") != "1" || f.Get("host") != "r1.example;r2.example" || f.Get("port") != "1812" || f.Get("interval") != "2000" ||
			f.Get("secret") != "" || f.Get("secret2") != "" {
			t.Errorf("the tab after the save: %v", f)
		}
	})

	t.Run("keep_secret", func(t *testing.T) {
		u := root.at(t)
		mark := u.log.mark()
		save(u, u.admin, "save with the secret fields empty", "hubradius.saved", func(f url.Values) {
			f.Set("port", "1645")
		})
		want(u, "after the save", rpcapi.Radius{RadiusServerName: "r1.example;r2.example", RadiusPort: 1645, RadiusSecret: radiusSecret, RadiusRetryInterval: 2000})
		wantObjects(u, mark, "server_admin", "r1.example;r2.example:1645")
	})

	// The host is sent as typed, with ',' and ';' as separators, and read back
	// as sent.
	t.Run("separators", func(t *testing.T) {
		u := root.at(t)
		const hosts = "r1.example,r2.example;r3.example,10.0.0.4"
		save(u, u.admin, "save with several hosts", "hubradius.saved", func(f url.Values) {
			f.Set("host", " "+hosts+" ")
			f.Set("port", "1812")
		})
		want(u, "after the save", rpcapi.Radius{RadiusServerName: hosts, RadiusPort: 1812, RadiusSecret: radiusSecret, RadiusRetryInterval: 2000})
	})

	// The server, not the panel, gives the interval its upper bound: the panel
	// asks 1000 to 15000, and what the fake server does with the rest is
	// checked here with the real one.
	t.Run("interval_clamp", func(t *testing.T) {
		u := root.at(t)
		for _, c := range []struct{ asked, got uint32 }{{20000, 15000}, {15000, 15000}, {0, 0}, {1000, 1000}} {
			req := rpcapi.Radius{HubName: usersHub, RadiusServerName: "r1.example", RadiusPort: 1812, RadiusSecret: radiusSecret, RadiusRetryInterval: c.asked}
			if _, err := u.api.SetHubRadius(u.ctx(), u.cred, req); err != nil {
				t.Fatalf("SetHubRadius interval %d: %v", c.asked, err)
			}
			req.RadiusRetryInterval = c.got
			want(u, "interval asked "+strconv.FormatUint(uint64(c.asked), 10), req)
		}
	})

	t.Run("off", func(t *testing.T) {
		u := root.at(t)
		// Back to a RADIUS server the panel sets.
		save(u, u.admin, "save", "hubradius.saved", func(f url.Values) {
			f.Set("use", "1")
			f.Set("host", "r1.example")
			f.Set("port", "1812")
			f.Set("secret", radiusSecret)
			f.Set("secret2", radiusSecret)
			f.Set("interval", "1000")
		})
		mark := u.log.mark()
		off(u, u.admin, "turn off")
		wantObjects(u, mark, "server_admin", "off")
		// Once off, the tab shows the box not ticked and proposes again
		// port 1812 and interval 1000.
		page := u.get(u.admin, tab)
		f := formFromPage(t, page, savePath)
		if f.Get("use") != "" || f.Get("port") != "1812" || f.Get("interval") != "1000" {
			t.Errorf("the tab after turning off: %v", f)
		}
	})

	// The Virtual Hub Administrator sets and turns off the RADIUS server, and
	// the secret stays when it leaves the fields empty: the real GetHubRadius
	// gives it the secret, otherwise the panel would send an empty one.
	t.Run("hub_admin", func(t *testing.T) {
		u := root.at(t)
		u.wantLoc(u.hubAdmin, u.hubAdmin.loginHub(usersHub, usersHubPwd), "sign in", "/hub/status?hub="+usersHub)
		mark := u.log.mark()
		save(u, u.hubAdmin, "set by the Virtual Hub Administrator", "hubradius.saved", func(f url.Values) {
			f.Set("use", "1")
			f.Set("host", "hub.example")
			f.Set("port", "1812")
			f.Set("secret", radiusHubSecret)
			f.Set("secret2", radiusHubSecret)
			f.Set("interval", "3000")
		})
		want(u, "after the set", rpcapi.Radius{RadiusServerName: "hub.example", RadiusPort: 1812, RadiusSecret: radiusHubSecret, RadiusRetryInterval: 3000})
		if got := read(u, hubCred); got.RadiusSecret != radiusHubSecret {
			t.Errorf("GetHubRadius as the Virtual Hub Administrator: secret of %d bytes, want the secret of %d", len(got.RadiusSecret), len(radiusHubSecret))
		}

		// Only the port changes: the secret fields are empty and the secret stays.
		save(u, u.hubAdmin, "save with the secret fields empty", "hubradius.saved", func(f url.Values) {
			if f.Get("secret") != "" || f.Get("secret2") != "" {
				t.Errorf("the tab puts a secret in the form")
			}
			f.Set("port", "1646")
		})
		want(u, "after the port change", rpcapi.Radius{RadiusServerName: "hub.example", RadiusPort: 1646, RadiusSecret: radiusHubSecret, RadiusRetryInterval: 3000})

		off(u, u.hubAdmin, "turn off by the Virtual Hub Administrator")
		wantObjects(u, mark, "hub_admin", "hub.example:1812", "hub.example:1646", "off")
	})

	// Every write of the panel has its hub_radius_set event, with the host and
	// port or "off" as the object, and no secret is in the log.
	t.Run("audit", func(t *testing.T) {
		u := root.at(t)
		wantObjects(u, start, "server_admin", "r1.example;r2.example:1812", "r1.example;r2.example:1645",
			"r1.example,r2.example;r3.example,10.0.0.4:1812", "r1.example:1812", "off")
		if all := log.String(); strings.Contains(all, radiusSecret) || strings.Contains(all, radiusHubSecret) {
			t.Error("the log of the panel has a shared secret")
		}
	})
}
