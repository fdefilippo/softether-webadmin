// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net/http"
	"strings"
	"testing"
)

// SoftEther VPN Stable Edition 4.x answers the JSON-RPC methods that only the
// Developer Edition has with ERR_NOT_SUPPORTED. The protocols page still
// manages what the Stable Edition has (OpenVPN, MS-SSTP, IPsec) and says what
// it lacks; the pages made only of such methods say so instead of showing an
// upstream error.

func TestStableEditionProtocolsPage(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AsStableEdition()
	r := b.get("/server/protocols")
	if r.Code != http.StatusOK {
		t.Fatalf("code = %d\n%s", r.Code, r.Body.String())
	}
	body := html.UnescapeString(r.Body.String())
	for _, want := range []string{
		`action="/server/protocols/compat"`, `name="openvpn"`, `name="sstp"`,
		`action="/server/protocols/ipsec"`,
		e.tr("protocols.wireguard_unsupported"), `<a href="/server/listeners">` + e.tr("protocols.ports_link") + `</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, absent := range []string{
		`name="wireguard"`, `action="/server/protocols/ports"`, `name="ports"`, `<span class="mono">`,
		`href="/server/protocols/wireguard"`, `href="/server/protocols/openvpn"`,
	} {
		if strings.Contains(body, absent) {
			t.Errorf("page has %q", absent)
		}
	}
	if !strings.Contains(body, `name="orig_wireguard" value="0"`) {
		t.Error("the compat form lost orig_wireguard")
	}
}

// The UDP card of the Listeners page says how the Stable Edition sets the
// OpenVPN UDP ports (vpncmd) instead of the form; the TCP card is unchanged.
func TestStableEditionListenersPage(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AsStableEdition()
	r := b.get("/server/listeners")
	if r.Code != http.StatusOK {
		t.Fatalf("code = %d\n%s", r.Code, r.Body.String())
	}
	body := html.UnescapeString(r.Body.String())
	for _, want := range []string{"<h2>UDP</h2>", e.tr("protocols.ports_unsupported"), "vpncmd", `action="/server/listeners/create"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, absent := range []string{`action="/server/listeners/udp"`, `name="ports"`, e.tr("listeners.udp_empty"), e.tr("listeners.udp_used_openvpn")} {
		if strings.Contains(body, absent) {
			t.Errorf("page has %q", absent)
		}
	}
}

func TestStableEditionCompatSave(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AsStableEdition()
	// As the page posts it: no WireGuard switch, orig_wireguard 0.
	r := b.post("/server/protocols/compat", compatForm(b, [2]bool{true, true}, [2]bool{false, true}, [2]bool{false, false}))
	wantRedirect(t, r, "/server/protocols?notice=protocols.saved")
	if e.fake.MethodCount("SetOpenVpnSstpConfig") != 1 || e.fake.MethodCount("SetProtoOptions") != 0 {
		t.Fatalf("calls: SetOpenVpnSstpConfig %d, SetProtoOptions %d", e.fake.MethodCount("SetOpenVpnSstpConfig"), e.fake.MethodCount("SetProtoOptions"))
	}
	// The Stable Edition takes the OpenVPN UDP ports from the same call and
	// empties them when the list is missing (seen on 4.42): the list just
	// read is sent back.
	if got := e.fake.OpenVPNPortList(); got != "1194" {
		t.Fatalf("OpenVPN UDP ports after the write = %q, want 1194", got)
	}
}

func TestStableEditionDeveloperOnlyPages(t *testing.T) {
	for _, page := range []string{"/server/protocols/wireguard", "/server/protocols/wireguard/clients", "/server/protocols/wireguard/new?hub=DEFAULT", "/server/protocols/openvpn", "/server/cipher"} {
		t.Run(page, func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.fake.AsStableEdition()
			r := b.get(page)
			if r.Code != http.StatusNotImplemented {
				t.Fatalf("code = %d, want %d\n%s", r.Code, http.StatusNotImplemented, r.Body.String())
			}
			body := html.UnescapeString(r.Body.String())
			if !strings.Contains(body, "SoftEther VPN Developer Edition 5.x") || strings.Contains(body, e.tr("error.upstream")) {
				t.Fatalf("body does not explain the missing function:\n%s", body)
			}
			if !strings.Contains(e.audit.String(), "not supported by the VPN server") {
				t.Fatalf("no log line:\n%s", e.audit.String())
			}
		})
	}
}

// Without WireGuard keys on the server (EnumWgk not supported), the other
// references of a Hub are still counted for the deletion confirmation.
func TestStableEditionHubDeleteNotes(t *testing.T) {
	e, b := listenerBrowser(t)
	seedLab(t, e)
	seedHubRefs(t, e, true, false, true)
	e.fake.AsStableEdition()
	r := b.post("/hubs/delete", hubForm(b, "hub", "LAB"))
	if r.Code != http.StatusOK {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("hubs.orphans_etherip", 1), e.tr("hubs.ipsec_default"))
	if strings.Contains(r.Body.String(), e.tr("hubs.refs_unknown")) {
		t.Error("references reported unknown")
	}
	if e.fake.MethodCount("DeleteHub") != 0 {
		t.Fatal("deleted without confirmation")
	}
}
