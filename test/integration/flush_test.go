// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// TestRealFlush proves that what the panel writes is on the disk of the real
// server: the server is killed with SIGKILL (a crash, nothing is saved at
// exit) and restarted by its parent process, and it must still have the
// change. The control subtest shows that the crash really loses a change that
// was not flushed, so that the other subtests prove something.
func TestRealFlush(t *testing.T) {
	// listHubs reads the Hubs of the server by name.
	listHubs := func(t *testing.T, d *daemon, srv VPNServer) map[string]bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		l, err := d.prober.API.EnumHub(ctx, rpc.Credential{Password: adminPassword})
		if err != nil {
			t.Fatalf("EnumHub: %v", err)
		}
		m := map[string]bool{}
		for _, hub := range l.HubList {
			m[hub.HubName] = true
		}
		return m
	}

	srv, _ := StartVPNServerNamed(t)
	d := newDaemon(t, srv.APIURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	// The password is set by the panel, which flushes: the crashes below
	// start from a saved configuration with a password.
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")

	t.Run("control", func(t *testing.T) {
		d := d.with(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// Straight to the RPC: no Flush.
		if _, err := d.prober.API.CreateHub(ctx, rpc.Credential{Password: adminPassword}, rpcapi.CreateHub{
			HubName: "Unflushed", AdminPasswordPlainText: "HubSegreta9!", Online: true,
		}); err != nil {
			t.Fatalf("CreateHub: %v", err)
		}
		if !listHubs(t, d, srv)["Unflushed"] {
			t.Fatal("the Hub was not created")
		}
		CrashVPNServer(t, srv)
		if listHubs(t, d, srv)["Unflushed"] {
			t.Fatal("the Hub survived the crash without a Flush: the crash does not prove anything")
		}
	})

	t.Run("hub", func(t *testing.T) {
		d := d.with(t)
		form := formFromPage(t, d.do("GET", "/hubs/new", nil).Body.String(), "/hubs/new")
		form.Set("name", "Flushed")
		form.Set("password", "HubSegreta9!")
		rec := d.do("POST", "/hubs/new", form)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/hubs?notice=hubs.created" {
			t.Fatalf("create Hub: %s", brief(rec))
		}
		CrashVPNServer(t, srv)
		if !listHubs(t, d, srv)["Flushed"] {
			t.Fatal("the Hub made by the panel is gone after the crash")
		}
	})

	t.Run("setup", func(t *testing.T) {
		fresh, _ := StartVPNServerNamed(t)
		d := newDaemon(t, fresh.APIURL).with(t)
		if st := d.probe(); st != softether.StateEmptyPassword {
			t.Fatalf("initial probe = %v", st)
		}
		d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
		CrashVPNServer(t, fresh)
		if st := d.probe(); st != softether.StatePasswordSet {
			t.Fatalf("probe after the crash = %v, want password-set", st)
		}
		// The session of the setup is still valid; a new login shows that the
		// server takes the new password.
		d.wantRedirect(d.do("POST", "/logout", url.Values{"csrf": {d.csrf("/dashboard")}}), "/login")
		d.wantRedirect(d.login(adminPassword), "/dashboard")
	})

	t.Run("certificate", func(t *testing.T) {
		d := d.with(t)
		field := func(body, name string) string {
			t.Helper()
			m := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`).FindStringSubmatch(body)
			if m == nil {
				t.Fatalf("missing form field %s", name)
			}
			return html.UnescapeString(m[1])
		}
		pin := func() string {
			t.Helper()
			value, ok, err := d.pins.Load()
			if err != nil || !ok || value == "" {
				t.Fatalf("pin = %q, %v, %v", value, ok, err)
			}
			return value
		}
		page := d.do("GET", "/server/certificate", nil)
		if page.Code != http.StatusOK {
			t.Fatalf("certificate page = %d", page.Code)
		}
		before := pin()
		form := url.Values{"csrf": {field(page.Body.String(), "csrf")}, "orig_fp": {before}, "cn": {"flushed.integration.example"}}
		confirm := d.do("POST", "/server/certificate/generate", form)
		if confirm.Code != http.StatusOK {
			t.Fatalf("generate confirmation = %d", confirm.Code)
		}
		form.Set("csrf", field(confirm.Body.String(), "csrf"))
		form.Set("confirm", "yes")
		if rec := d.do("POST", "/server/certificate/generate", form); rec.Code != http.StatusOK {
			t.Fatalf("generate = %s", brief(rec))
		}
		after := pin()
		if after == before {
			t.Fatal("the pin did not change")
		}

		CrashVPNServer(t, srv)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// The explicit fingerprint rejects any other certificate.
		got, err := rpc.TrustServerCert(ctx, srv.APIURL, d.pins, after)
		if err != nil || got != after {
			t.Fatalf("certificate presented after the crash = %q, %v; want %s", got, err, after)
		}
		if st := d.probe(); st != softether.StatePasswordSet {
			t.Fatalf("probe after the crash = %v, want password-set", st)
		}
	})
}
