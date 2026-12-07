// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"reflect"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
)

func TestNavServerOnly(t *testing.T) {
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	got := View{Session: st.Create(rpc.Credential{}, "en")}.Nav()
	want := []NavGroup{{Key: "nav.group.server", Items: []NavItem{
		{Path: "/dashboard", Key: "nav.overview", Icon: "home"},
		{Path: "/server/listeners", Key: "nav.listeners", Icon: "plug"},
		{Path: "/server/certificate", Key: "nav.certificate", Icon: "cert"},
		{Path: "/server/cipher", Key: "nav.cipher", Icon: "lock"},
		{Path: "/server/protocols", Key: "nav.protocols", Icon: "layers"},
	}}, {Key: "nav.group.network", Items: []NavItem{
		{Path: "/hubs", Key: "nav.hubs", Icon: "hub"},
		{Path: "/cascades", Key: "nav.cascades", Icon: "link"},
		{Path: "/bridges", Key: "nav.bridges", Icon: "bridge"},
		{Path: "/l3switches", Key: "nav.l3switches", Icon: "router"},
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Nav() = %+v, want %+v", got, want)
	}
	if n := (View{}).Nav(); n != nil {
		t.Errorf("Nav() without session = %+v, want nil", n)
	}
}

// hubGroup is the menu group of the Virtual Hub hub.
func hubGroup(hub, esc string) NavGroup {
	return NavGroup{Key: "nav.group.hub", Hub: hub, Items: []NavItem{
		{Path: "/hub/status", Key: "nav.hub_status", Icon: "info", Href: "/hub/status?hub=" + esc},
		{Path: "/hub/properties", Key: "nav.hub_properties", Icon: "sliders", Href: "/hub/properties?hub=" + esc},
		{Path: "/hub/users", Key: "nav.hub_users", Icon: "user", Href: "/hub/users?hub=" + esc},
		{Path: "/hub/groups", Key: "nav.hub_groups", Icon: "users", Href: "/hub/groups?hub=" + esc},
		{Path: "/cascades", Key: "nav.cascades", Icon: "link", Href: "/cascades?hub=" + esc},
	}}
}

func TestNavHub(t *testing.T) {
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	server := st.Create(rpc.Credential{}, "en")
	hubAdmin := st.CreateWithHub(rpc.Credential{Username: "r&d", Password: "x"}, "R&D", "en")
	for _, tc := range []struct {
		name string
		v    View
		want []NavGroup
	}{
		{"server on a Hub page", View{Session: server, Path: "/hub/status", Hub: "R&D"}, append(append([]NavGroup{}, serverNav...), hubGroup("R&D", "R%26D"))},
		{"server on a cascade of a Hub", View{Session: server, Path: "/cascades/status", Hub: "R&D"}, append(append([]NavGroup{}, serverNav...), hubGroup("R&D", "R%26D"))},
		{"server on the cascades", View{Session: server, Path: "/cascades"}, serverNav},
		{"server on the Hubs", View{Session: server, Path: "/hubs", Hub: "R&D"}, serverNav},
		{"Virtual Hub Administrator", View{Session: hubAdmin, Path: "/hub/status", Hub: "R&D"}, []NavGroup{hubGroup("R&D", "R%26D")}},
		{"Virtual Hub Administrator elsewhere", View{Session: hubAdmin, Path: "/server/listeners"}, []NavGroup{hubGroup("R&D", "R%26D")}},
	} {
		if got := tc.v.Nav(); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: Nav() = %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if len(serverNav) != 2 {
		t.Fatal("Nav changed serverNav")
	}
	// The current item is in the Hub's group on the pages of the section, in
	// the server's elsewhere.
	hubG, netG := hubGroup("R&D", "R%26D"), serverNav[1]
	for _, tc := range []struct {
		v          View
		g          NavGroup
		path, want string
	}{
		{View{Session: server, Path: "/hub/status", Hub: "R&D"}, hubG, "/hub/status", "page"},
		{View{Session: server, Path: "/hub/properties/admin", Hub: "R&D"}, hubG, "/hub/properties", "true"},
		{View{Session: server, Path: "/cascades", Hub: "R&D"}, hubG, "/cascades", "page"},
		{View{Session: server, Path: "/cascades", Hub: "R&D"}, netG, "/cascades", ""},
		{View{Session: server, Path: "/cascades"}, netG, "/cascades", "page"},
		{View{Session: server, Path: "/cascades/status"}, hubG, "/cascades", ""},
		{View{Session: hubAdmin, Path: "/server/listeners"}, hubG, "/hub/status", ""},
	} {
		if got := tc.v.NavCurrent(tc.g, tc.path); got != tc.want {
			t.Errorf("%s (Hub %q), group %s: NavCurrent(%s) = %q, want %q", tc.v.Path, tc.v.Hub, tc.g.Key, tc.path, got, tc.want)
		}
	}
}

func TestBackPath(t *testing.T) {
	for p, want := range map[string]string{
		"/server/listeners":                    "/server/listeners",
		"/server/listeners/delete":             "/server/listeners",
		"/server/certificate/upload":           "/server/certificate",
		"/server/cipher":                       "/server/cipher",
		"/server/protocols/compat":             "/server/protocols",
		"/server/protocols/etherip":            "/server/protocols/etherip",
		"/server/protocols/etherip/add":        "/server/protocols/etherip",
		"/server/protocols/wireguard/psk":      "/server/protocols/wireguard",
		"/server/protocols/openvpn":            "/server/protocols/openvpn",
		"/server/protocols/openvpn/config.zip": "/server/protocols/openvpn",
		"/server/protocols/etheripx":           "/server/protocols",
		"/hubs":                                "/hubs",
		"/hubs/new":                            "/hubs/new",
		"/hubs/online":                         "/hubs",
		"/status":                              "/dashboard",
	} {
		if got := backPath(p); got != want {
			t.Errorf("backPath(%q) = %q, want %q", p, got, want)
		}
	}
}
