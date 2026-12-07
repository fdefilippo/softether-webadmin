// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// l3Lock is the name of the lock every write to a Virtual Layer 3 Switch
// takes (spec 5.10).
const l3Lock = "l3switches"

// SoftEther error codes of the Virtual Layer 3 Switch calls: the name is
// taken, the switch is not there, the Hub already has an interface in the
// switch, the switch has no interface to start with.
const (
	errL3Exists    = 92 // ERR_LAYER3_SW_EXISTS
	errL3NotFound  = 93 // ERR_LAYER3_SW_NOT_FOUND
	errL3IfExists  = 97 // ERR_LAYER3_IF_EXISTS
	errL3CantStart = 102
)

// l3Notices are the notices the Virtual Layer 3 Switch pages show, by catalog
// key; the value tells whether it reports less than what was asked for.
var l3Notices = map[string]bool{
	"l3.created":         false,
	"l3.deleted":         false,
	"l3.already_deleted": true,
	"l3.started":         false,
	"l3.stopped":         false,
	"l3.if_added":        false,
	"l3.if_deleted":      false,
	"l3.route_added":     false,
	"l3.route_deleted":   false,
	"l3.item_gone":       true,
	"l3.no_interfaces":   true,
}

// l3IfRow is an interface of a switch. Hub, IP and Mask are as the server
// registered them; Prefix is the address with its prefix length (ip/n) and
// Network the network it is on (net/n), both empty when the server holds
// something that does not parse. HubState is the catalog key of the state of
// the Hub.
type l3IfRow struct {
	Hub, IP, Mask, Prefix, Network string
	HubState                       string
}

// l3RouteRow is an entry of the routing table of a switch, as the server
// registered it; Prefix is the network with its prefix length (net/n).
type l3RouteRow struct {
	Network, Mask, Gateway string
	Metric                 uint32
	Prefix                 string
}

// l3Row is a switch, as EnumL3Switch lists it. State is the catalog key of its
// state. Blocking are its interfaces whose Hub is not online: only for a
// switch that is started but does not run (l3.state_error), the reason.
type l3Row struct {
	Name           string
	Ifs, Routes    uint32
	Active, Online bool
	State          string
	Blocking       []l3IfRow
}

// StatusURL is the URL of the Status tab of the switch.
func (r l3Row) StatusURL() string { return l3URL("/l3switches/status", r.Name) }

// InterfacesURL is the URL of the Interfaces tab of the switch.
func (r l3Row) InterfacesURL() string { return l3URL("/l3switches/interfaces", r.Name) }

// l3Data is the model of the Virtual Layer 3 Switch pages: the list (Rows)
// or, with Row set, the page of the switch Name, whichever tab it shows. Hubs
// are the Hubs an interface can be added to (not the dynamic ones).
type l3Data struct {
	Name          string
	Row           *l3Row
	Rows          []l3Row
	Ifs           []l3IfRow
	Routes        []l3RouteRow
	Hubs          []string
	Notice        string
	NoticeWarn    bool
	Errors, Input map[string]string // by field name
	Warnings      []string
	ConfirmKey    string     // the values the Warnings are about, echoed by "Add anyway"
	NeedRestart   bool       // sent without agreeing to the restart of a switch that is started
	Outcome       *l3Outcome // how a change went, when a notice cannot say it
	Tabs          []Tab
	hubItems      []rpcapi.EnumHubItem // the Hubs as EnumHub lists them
}

// l3ListTabs are the tabs of the list page: the list and the creation form.
func l3ListTabs() []Tab {
	return []Tab{
		{Path: "/l3switches", Key: "l3.tab_list"},
		{Path: "/l3switches/new", Key: "l3.tab_new"},
	}
}

// l3Tabs are the tabs of the page of the switch name.
func l3Tabs(name string) []Tab {
	var tabs []Tab
	for _, t := range []struct{ path, key string }{
		{"/l3switches/status", "l3.tab_status"},
		{"/l3switches/interfaces", "l3.tab_interfaces"},
		{"/l3switches/routes", "l3.tab_routes"},
	} {
		tabs = append(tabs, Tab{Path: t.path, Key: t.key, Href: l3URL(t.path, name)})
	}
	return tabs
}

// l3URL is the URL of a page of the switch name: the name is a query
// parameter, since a switch made outside this panel can hold any character.
func l3URL(path, name string) string {
	return path + "?" + url.Values{"name": {name}}.Encode()
}

// l3State is the catalog key of the state of a switch, as the Server Manager
// tells them: stopped, started and running, started but not running.
func l3State(it rpcapi.EnumL3SwItem) string {
	switch {
	case !it.Active:
		return "l3.state_stopped"
	case it.Online:
		return "l3.state_running"
	}
	return "l3.state_error"
}

// l3HubState is the catalog key of the state of the Hub of an interface, the
// name compared as the server does. An empty name (vpncmd accepts one) is no
// Hub; a dynamic Hub of a cluster never carries a switch (spec 3.12).
func l3HubState(hub string, hubs []rpcapi.EnumHubItem) string {
	if hub == "" {
		return "l3.hub_missing"
	}
	for _, h := range hubs {
		if !softether.SameBridgeName(h.HubName, hub) {
			continue
		}
		switch {
		case h.HubType == rpcapi.HubTypeFarmDynamic:
			return "l3.hub_dynamic"
		case !h.Online:
			return "l3.hub_offline"
		}
		return "l3.hub_online"
	}
	return "l3.hub_missing"
}

// l3Prefix is the address addr with the prefix length of the dotted mask,
// false when either does not parse.
func l3Prefix(addr, mask string) (netip.Prefix, bool) {
	a, err := softether.ParseIPv4(addr)
	if err != nil {
		return netip.Prefix{}, false
	}
	bits, err := softether.ParseMask(mask)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, bits), true
}

// l3IfRows makes the rows of the interfaces, ordered by Hub.
func l3IfRows(ifs []rpcapi.L3If, hubs []rpcapi.EnumHubItem) []l3IfRow {
	rows := make([]l3IfRow, 0, len(ifs))
	for _, i := range ifs {
		row := l3IfRow{Hub: i.HubName, IP: i.IpAddress, Mask: i.SubnetMask, HubState: l3HubState(i.HubName, hubs)}
		if p, ok := l3Prefix(i.IpAddress, i.SubnetMask); ok {
			row.Prefix, row.Network = p.String(), p.Masked().String()
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b l3IfRow) int { return cmp.Compare(asciiLower(a.Hub), asciiLower(b.Hub)) })
	return rows
}

// l3Blocking are the interfaces whose Hub is not online.
func l3Blocking(ifs []l3IfRow) []l3IfRow {
	var out []l3IfRow
	for _, i := range ifs {
		if i.HubState != "l3.hub_online" {
			out = append(out, i)
		}
	}
	return out
}

// l3Num is the value of a dotted IPv4 address as a number, 0 when it does not
// parse: the order of the routing table.
func l3Num(s string) uint32 {
	a, err := softether.ParseIPv4(s)
	if err != nil {
		return 0
	}
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// l3RouteRows makes the rows of the routing table, ordered by network address,
// prefix length and metric (spec 5.6: the server's own order is not by
// address), then gateway.
func l3RouteRows(routes []rpcapi.L3Table) []l3RouteRow {
	type keyed struct {
		row     l3RouteRow
		net, gw uint32
		bits    int
	}
	ks := make([]keyed, 0, len(routes))
	for _, t := range routes {
		k := keyed{row: l3RouteRow{Network: t.NetworkAddress, Mask: t.SubnetMask, Gateway: t.GatewayAddress, Metric: t.Metric},
			net: l3Num(t.NetworkAddress), gw: l3Num(t.GatewayAddress)}
		if p, ok := l3Prefix(t.NetworkAddress, t.SubnetMask); ok {
			k.row.Prefix, k.bits = p.String(), p.Bits()
		}
		ks = append(ks, k)
	}
	slices.SortStableFunc(ks, func(a, b keyed) int {
		return cmp.Or(cmp.Compare(a.net, b.net), cmp.Compare(a.bits, b.bits), cmp.Compare(a.row.Metric, b.row.Metric), cmp.Compare(a.gw, b.gw))
	})
	rows := make([]l3RouteRow, len(ks))
	for i, k := range ks {
		rows[i] = k.row
	}
	return rows
}

// StateClass is the class of the pill of the state of the switch.
func (r l3Row) StateClass() string {
	switch r.State {
	case "l3.state_running":
		return "ok"
	case "l3.state_error":
		return "warn"
	}
	return "off"
}

// HubClass is the class of the pill of the state of the Hub of the interface.
func (i l3IfRow) HubClass() string {
	switch i.HubState {
	case "l3.hub_online":
		return "ok"
	case "l3.hub_offline":
		return "warn"
	}
	return "danger"
}

// MaskBits is the mask of the interface as a prefix length (/n), "" when it
// does not parse.
func (i l3IfRow) MaskBits() string {
	bits, err := softether.ParseMask(i.Mask)
	if err != nil {
		return ""
	}
	return "/" + strconv.Itoa(bits)
}

// l3ListRow is the row of the list of an EnumL3Switch item.
func l3ListRow(it rpcapi.EnumL3SwItem) l3Row {
	return l3Row{Name: it.Name, Ifs: it.NumInterfaces, Routes: it.NumTables, Active: it.Active, Online: it.Online, State: l3State(it)}
}

// isL3NotFound reports whether err is the server saying the switch is not
// there.
func isL3NotFound(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == errL3NotFound
}

// loadL3List reads the switches into d, ordered by name compared as the
// server does, on failure returning the method that failed. The interfaces
// are read only for the switches that are started and not running, to say
// which Hub blocks them (spec 5.2); one deleted meanwhile just has no reason.
// The caller holds an RPC gate mode.
func (s *Server) loadL3List(ctx context.Context, cred rpc.Credential, d *l3Data) (string, error) {
	*d = l3Data{Tabs: l3ListTabs()}
	list, err := s.d.API.EnumL3Switch(ctx, cred)
	if err != nil {
		return "EnumL3Switch", err
	}
	hubs, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		return "EnumHub", err
	}
	for _, it := range list.L3SWList {
		row := l3ListRow(it)
		if row.State == "l3.state_error" {
			ifs, err := s.d.API.EnumL3If(ctx, cred, rpcapi.EnumL3If{Name: it.Name})
			switch {
			case isL3NotFound(err):
			case err != nil:
				return "EnumL3If", err
			default:
				row.Blocking = l3Blocking(l3IfRows(ifs.L3IFList, hubs.HubList))
			}
		}
		d.Rows = append(d.Rows, row)
	}
	slices.SortStableFunc(d.Rows, func(a, b l3Row) int { return cmp.Compare(asciiLower(a.Name), asciiLower(b.Name)) })
	return "", nil
}

// loadL3Switch reads the switch name, found whichever way the name is spelled,
// into d: its row of EnumL3Switch, its interfaces, its routing table and the
// Hubs. found is false for a switch that is not there, also when it goes
// between two reads. On failure it returns the method that failed. The caller
// holds an RPC gate mode.
func (s *Server) loadL3Switch(ctx context.Context, cred rpc.Credential, name string, d *l3Data) (found bool, method string, err error) {
	*d = l3Data{}
	list, err := s.d.API.EnumL3Switch(ctx, cred)
	if err != nil {
		return false, "EnumL3Switch", err
	}
	i := slices.IndexFunc(list.L3SWList, func(it rpcapi.EnumL3SwItem) bool { return softether.SameBridgeName(it.Name, name) })
	if i < 0 {
		return false, "", nil
	}
	row := l3ListRow(list.L3SWList[i])
	ifs, err := s.d.API.EnumL3If(ctx, cred, rpcapi.EnumL3If{Name: row.Name})
	if isL3NotFound(err) {
		return false, "", nil
	} else if err != nil {
		return false, "EnumL3If", err
	}
	table, err := s.d.API.EnumL3Table(ctx, cred, rpcapi.EnumL3Table{Name: row.Name})
	if isL3NotFound(err) {
		return false, "", nil
	} else if err != nil {
		return false, "EnumL3Table", err
	}
	hubs, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		return false, "EnumHub", err
	}
	for _, h := range hubs.HubList {
		if h.HubType != rpcapi.HubTypeFarmDynamic {
			d.Hubs = append(d.Hubs, h.HubName)
		}
	}
	d.hubItems = hubs.HubList
	d.Ifs = l3IfRows(ifs.L3IFList, hubs.HubList)
	d.Routes = l3RouteRows(table.L3Table)
	if row.State == "l3.state_error" {
		row.Blocking = l3Blocking(d.Ifs)
	}
	d.Name, d.Row, d.Tabs = row.Name, &row, l3Tabs(row.Name)
	return true, "", nil
}

// l3NoticeFrom is the notice the request asks for, if it is one of the closed
// set, and whether it reports less than what was asked for.
func (s *Server) l3NoticeFrom(r *http.Request) (string, bool) {
	key := r.URL.Query().Get("notice")
	warn, ok := l3Notices[key]
	if !ok {
		return "", false
	}
	return s.text(r, key), warn
}

// l3List is the list tab.
func (s *Server) l3List(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d l3Data
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadL3List(ctx, sess.Cred, &d)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	d.Notice, d.NoticeWarn = s.l3NoticeFrom(r)
	s.rnd.Page(w, r, "l3switches", d)
}

// l3Load reads the page of the switch the query names, the same for every
// tab. A request without one name is a 400, a switch that is not there a 404
// that leads to the list. When it cannot go on it has answered the request.
func (s *Server) l3Load(w http.ResponseWriter, r *http.Request) (l3Data, bool) {
	sess, _ := SessionFrom(r.Context())
	name, ok := formValue(r.URL.Query(), "name")
	if !ok || name == "" {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/l3switches")
		return l3Data{}, false
	}
	var d l3Data
	var found bool
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		found, method, err = s.loadL3Switch(ctx, sess.Cred, name, &d)
		return err
	})
	switch {
	case err != nil:
		s.readFailed(w, r, sess, method, gen, err)
		return d, false
	case !found:
		s.errorText(w, r, http.StatusNotFound, "l3.not_found", "/l3switches")
		return d, false
	}
	d.Notice, d.NoticeWarn = s.l3NoticeFrom(r)
	return d, true
}

// l3Status is the Status tab of a switch.
func (s *Server) l3Status(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.l3Load(w, r); ok {
		s.rnd.Page(w, r, "l3switches", d)
	}
}

// l3Interfaces is the Interfaces tab of a switch.
func (s *Server) l3Interfaces(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.l3Load(w, r); ok {
		s.rnd.Page(w, r, "l3switches", d)
	}
}

// l3Routes is the Routing table tab of a switch.
func (s *Server) l3Routes(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.l3Load(w, r); ok {
		s.rnd.Page(w, r, "l3switches", d)
	}
}
