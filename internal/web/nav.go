// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"slices"
	"strings"
)

// NavGroup is one titled section of the sidebar menu. Hub is the Virtual Hub
// the group is about, formatted into its title (isolated with <bdi>); "" for
// the server's groups.
type NavGroup struct {
	Key   string // catalog key of the group title
	Hub   string
	Items []NavItem
}

// NavItem is one sidebar link: Path is the page, Key the catalog key of the
// label and Icon the name of an icon known to the icon template function.
// Href is the link when it needs more than the path (the query that names the
// Hub); empty, the link is Path. Which item is current is decided by Path.
type NavItem struct{ Path, Key, Icon, Href string }

// Nav is the sidebar menu for the session of the view, or nil when the page
// has no session: for the server administrator their groups, followed by the
// group of the Hub on the pages of a Hub's section; for a Virtual Hub
// Administrator the group of their Hub alone.
func (v View) Nav() []NavGroup {
	switch {
	case v.HubAdmin():
		return []NavGroup{hubNav(v.Session.Hub)}
	case !v.ServerAdmin():
		return nil
	case v.inHubSection():
		return append(slices.Clone(serverNav), hubNav(v.Hub))
	}
	return serverNav
}

// hubNavItems are the pages of the group of a Hub.
var hubNavItems = []NavItem{
	{Path: "/hub/status", Key: "nav.hub_status", Icon: "info"},
	{Path: "/hub/properties", Key: "nav.hub_properties", Icon: "sliders"},
	{Path: "/hub/users", Key: "nav.hub_users", Icon: "user"},
	{Path: "/hub/groups", Key: "nav.hub_groups", Icon: "users"},
	{Path: "/hub/sessions", Key: "nav.hub_sessions", Icon: "activity"},
	{Path: "/hub/access", Key: "nav.hub_access", Icon: "shield"},
	{Path: "/hub/certs", Key: "nav.hub_certs", Icon: "cert"},
	{Path: "/hub/securenat", Key: "nav.hub_securenat", Icon: "nat"},
	{Path: "/hub/logfiles", Key: "nav.hub_logfiles", Icon: "file"},
	{Path: "/cascades", Key: "nav.cascades", Icon: "link"},
}

// hubNav is the menu group of the Virtual Hub hub.
func hubNav(hub string) NavGroup {
	g := NavGroup{Key: "nav.group.hub", Hub: hub}
	for _, it := range hubNavItems {
		it.Href = hubURL(it.Path, hub)
		g.Items = append(g.Items, it)
	}
	return g
}

// inHubSection reports whether the page is one of the section of the Hub
// v.Hub: under /hub/, or a Cascade Connection page that names the Hub.
func (v View) inHubSection() bool {
	return v.Hub != "" && (strings.HasPrefix(v.Path, "/hub/") || underPath(v.Path, "/cascades"))
}

// underPath reports whether p is page or a path under it.
func underPath(p, page string) bool { return p == page || strings.HasPrefix(p, page+"/") }

// serverNav is the server administrator's menu.
var serverNav = []NavGroup{{
	Key: "nav.group.server",
	Items: []NavItem{
		{Path: "/dashboard", Key: "nav.overview", Icon: "home"},
		{Path: "/server/listeners", Key: "nav.listeners", Icon: "plug"},
		{Path: "/server/connections", Key: "nav.connections", Icon: "list"},
		{Path: "/server/certificate", Key: "nav.certificate", Icon: "cert"},
		{Path: "/server/cipher", Key: "nav.cipher", Icon: "lock"},
		{Path: "/server/protocols", Key: "nav.protocols", Icon: "layers"},
		{Path: "/server/internet", Key: "nav.internet", Icon: "globe"},
		{Path: clusterPath, Key: "nav.cluster", Icon: "cluster"},
		{Path: "/server/log", Key: "nav.log", Icon: "file"},
		{Path: "/server/config", Key: "nav.config", Icon: "archive"},
	},
}, {
	Key: "nav.group.network",
	Items: []NavItem{
		{Path: "/hubs", Key: "nav.hubs", Icon: "hub"},
		{Path: "/cascades", Key: "nav.cascades", Icon: "link"},
		{Path: "/bridges", Key: "nav.bridges", Icon: "bridge"},
		{Path: "/l3switches", Key: "nav.l3switches", Icon: "router"},
	},
}}

// hubFormPages are the paths the forms of a Hub's pages post to that are not
// under the page itself, by the page they belong to.
var hubFormPages = map[string]string{
	"/hub/online":   "/hub/properties",
	"/hub/settings": "/hub/properties",
	"/hub/password": "/hub/properties",
}

// menuPath is the menu item that request path p is, or is under, among the
// server's items and those of a Hub's group.
func menuPath(p string) (string, bool) {
	if page, ok := hubFormPages[p]; ok {
		p = page
	}
	// The pages of one user, group or session are under the list of them.
	switch {
	case underPath(p, "/hub/user"):
		p = "/hub/users"
	case underPath(p, "/hub/group"):
		p = "/hub/groups"
	case underPath(p, "/hub/session"):
		p = "/hub/sessions"
	}
	for _, g := range serverNav {
		for _, it := range g.Items {
			if underPath(p, it.Path) {
				return it.Path, true
			}
		}
	}
	for _, it := range hubNavItems {
		if underPath(p, it.Path) {
			return it.Path, true
		}
	}
	return "", false
}

// subPages are the pages under a menu item that have forms of their own.
var subPages = []string{"/server/log/syslog", "/server/protocols/etherip", "/server/protocols/wireguard", "/server/protocols/wireguard/clients", "/server/protocols/openvpn", "/server/internet/ddns", "/server/internet/azure", "/server/internet/keep", "/server/config/factory", clusterStatusPath, easySetupPath, easySetupTasksPath, bridgesVLanPath, "/hubs/new", "/hub/users/new", "/hub/groups/new", "/cascades/new", "/bridges/new", "/l3switches/new", "/hub/certs/crl", "/hub/certs/create", "/hub/properties/admin", "/hub/properties/ext", "/hub/properties/message", "/hub/properties/radius", "/hub/properties/log", "/hub/sessions/mac", "/hub/sessions/ip", "/hub/access/rule", "/hub/access/ip", "/hub/access/ip/rule", "/hub/securenat/settings", "/hub/securenat/nat", "/hub/securenat/dhcp"}

// backPath is the page that request path p belongs to (the page whose form
// sent a POST to p, or the page a GET shows or serves a download of): the
// longest menu item or sub-page that p is, or is under. It is the dashboard
// when p is under none.
func backPath(p string) string {
	best := ""
	for _, page := range subPages {
		if (p == page || strings.HasPrefix(p, page+"/")) && len(page) > len(best) {
			best = page
		}
	}
	if best != "" {
		return best
	}
	if m, ok := menuPath(p); ok {
		return m
	}
	return "/dashboard"
}

// backKey is the context key of the page a request leads back to (withBack).
type backKey struct{}

// withBack returns r leading back to target: its error pages and its "Save
// now" form return there instead of to backPath of its path. It is for the
// routes whose page is known only once the request is read: the WireGuard
// Client tab of the Virtual Hub of a key, whose forms post to paths that do
// not name the Hub.
func withBack(r *http.Request, target string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), backKey{}, target))
}

// backURL is backPath of the request with, on the pages of a Hub's section,
// the Hub they are about: without it the page would answer 400 to the server
// administrator. A request given its page by withBack leads there.
func backURL(r *http.Request) string {
	if target, ok := r.Context().Value(backKey{}).(string); ok {
		return target
	}
	p := backPath(r.URL.Path)
	if hub := hubFrom(r.Context()).Name; hub != "" && strings.HasPrefix(p, "/hub/") {
		return hubURL(p, hub)
	}
	return p
}

// NavCurrent is the aria-current value of the item at path of the menu group
// g: "page" on the item's own page, "true" on a page under it (a sub-page, or
// the page a POST renders), and "" otherwise, including on pages under no
// menu item. On the pages of a Hub's section the current item is in the
// Hub's group, elsewhere in the server's: /cascades is in both.
func (v View) NavCurrent(g NavGroup, path string) string {
	if (g.Hub != "") != v.inHubSection() {
		return ""
	}
	if v.Path == path {
		return "page"
	}
	if m, ok := menuPath(v.Path); ok && m == path {
		return "true"
	}
	return ""
}

// HubPageKey is the catalog key of the page of a Hub's section the request is
// for, the last element of its breadcrumb: the item of the Hub's group that
// the path is, or is under.
func (v View) HubPageKey() string {
	if m, ok := menuPath(v.Path); ok {
		for _, it := range hubNavItems {
			if it.Path == m {
				return it.Key
			}
		}
	}
	return "nav.hub_status"
}

// InHubSection reports whether the page is one of the section of a Hub (see
// inHubSection), for the templates.
func (v View) InHubSection() bool { return v.inHubSection() }

// CascadePage reports whether the page is a Cascade Connection page: its
// breadcrumb keeps the link to the list of stage 4b (spec 5.8), with the Hub
// in place of the menu group for the Virtual Hub Administrator, who has no
// such group.
func (v View) CascadePage() bool { return underPath(v.Path, "/cascades") }
