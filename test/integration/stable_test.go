// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"html"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// TestRealStableEdition runs softether-webadmin against SoftEther VPN Stable
// Edition 4.x, which answers the methods of the Developer Edition (WireGuard,
// protocol options, UDP ports, cipher list) with ERR_NOT_SUPPORTED: the pages
// built on the methods it has keep working, the others say what is missing.
func TestRealStableEdition(t *testing.T) {
	apiURL, _ := StartStableVPNServer(t)
	d := newDaemon(t, apiURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	tr := func(key string, args ...any) string { return cat.T("en", key, args...) }
	get := func(path string, code int) string {
		t.Helper()
		rec := d.do("GET", path, nil)
		if rec.Code != code {
			t.Fatalf("GET %s: %s, want %d", path, brief(rec), code)
		}
		return rec.Body.String()
	}

	if body := get("/dashboard", http.StatusOK); !strings.Contains(body, "4.42") {
		t.Errorf("dashboard does not show the server version 4.42")
	}

	t.Run("protocols page", func(t *testing.T) {
		body := get("/server/protocols", http.StatusOK)
		for _, want := range []string{`name="openvpn"`, `action="/server/protocols/ipsec"`} {
			if !strings.Contains(body, want) {
				t.Errorf("page lacks %q", want)
			}
		}
		for _, absent := range []string{`name="wireguard"`, `action="/server/protocols/ports"`} {
			if strings.Contains(body, absent) {
				t.Errorf("page has %q", absent)
			}
		}
	})

	t.Run("listeners page", func(t *testing.T) {
		body := html.UnescapeString(get("/server/listeners", http.StatusOK))
		for _, want := range []string{`action="/server/listeners/create"`, "<h2>UDP</h2>", tr("protocols.ports_unsupported")} {
			if !strings.Contains(body, want) {
				t.Errorf("page lacks %q", want)
			}
		}
		if strings.Contains(body, `action="/server/listeners/udp"`) {
			t.Error("the page has the UDP ports form")
		}
	})

	t.Run("compat keeps the OpenVPN UDP ports", func(t *testing.T) {
		form := formFromPage(t, get("/server/protocols", http.StatusOK), "/server/protocols/compat")
		form.Del("sstp") // switch MS-SSTP off
		rec := d.do("POST", "/server/protocols/compat", form)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/server/protocols?notice=protocols.saved" {
			t.Fatalf("POST compat: %s", brief(rec))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cfg, err := d.prober.API.GetOpenVpnSstpConfig(ctx, rpc.Credential{Password: adminPassword})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.EnableSSTP || !cfg.EnableOpenVPN || cfg.OpenVPNPortList != "1194" {
			t.Fatalf("after the write: OpenVPN %v, SSTP %v, ports %q; want true, false, 1194", cfg.EnableOpenVPN, cfg.EnableSSTP, cfg.OpenVPNPortList)
		}
	})

	t.Run("developer-only pages", func(t *testing.T) {
		for _, page := range []string{"/server/protocols/wireguard", "/server/protocols/openvpn", "/server/cipher"} {
			if body := get(page, http.StatusNotImplemented); !strings.Contains(body, "SoftEther VPN Developer Edition 5.x") {
				t.Errorf("%s does not explain the missing function", page)
			}
		}
	})

	t.Run("hub deletion notes", func(t *testing.T) {
		form := formFromPage(t, get("/hubs", http.StatusOK), "/hubs/delete")
		rec := d.do("POST", "/hubs/delete", form)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /hubs/delete: %s", brief(rec))
		}
		body := rec.Body.String()
		// The references were read (EnumWgk refused, the others answered).
		if strings.Contains(body, tr("hubs.refs_unknown")) {
			t.Error("the confirmation says the references are unknown")
		}
		if !strings.Contains(body, tr("hubs.confirm_delete")) {
			t.Errorf("not the deletion confirmation: %s", brief(rec))
		}
	})
}
