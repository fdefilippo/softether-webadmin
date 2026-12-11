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
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

// The Client tab of the WireGuard page (spec 6.3): the clients of a Virtual
// Hub with the network the panel gives them, the keys of Hubs that do not
// exist, and Delete (spec 6.8).

const wgClientsPath = wireGuardPath + "/clients"

// wgClientsNotices are the notices of the Client tab, by catalog key; the
// value tells whether the notice warns.
var wgClientsNotices = map[string]bool{
	"wireguard.added":              false,
	"wireguard.added_address":      false,
	"wireguard.address_registered": false,
	"wireguard.already_registered": false,
	"wireguard.deleted":            false,
	"wireguard.already_deleted":    false,
	"wireguard.registry_not_saved": true,
	"wireguard.network_saved":      false,
	"wireguard.net_unchanged":      false,
	"wireguard.form_used":          true,
}

// wgNoExit is the warning of a Hub with no exit for its WireGuard clients,
// which the pages show with the link to the Local Bridges.
const wgNoExit = "wireguard.net_warn_no_exit"

// errWGHubUnknown is loadWGClients' answer to a Hub that is not on the server.
var errWGHubUnknown = errors.New("wireguard: unknown Virtual Hub")

// errWGNoChange stops a registry Update that would change nothing, so that
// the file is not rewritten for nothing.
var errWGNoChange = errors.New("wireguard: registry unchanged")

// clientsURL is the Client tab of the Hub hub; "" is the tab of the first Hub.
func clientsURL(hub string) string {
	if hub == "" {
		return wgClientsPath
	}
	return wgClientsPath + "?" + url.Values{"hub": {hub}}.Encode()
}

// orphansURL is the Client tab's view of the keys of Hubs that do not exist.
func orphansURL() string { return wgClientsPath + "?" + url.Values{"orphans": {"1"}}.Encode() }

// resolveWGHub is the Hub of hubs (as EnumHub spells it) that name is,
// compared without regard to case as SoftEther does.
func (s *Server) resolveWGHub(hubs []string, name string) (string, bool) {
	if name == "" {
		return "", false
	}
	i := slices.IndexFunc(hubs, func(h string) bool { return strings.EqualFold(h, name) })
	if i < 0 {
		return "", false
	}
	return hubs[i], true
}

// wgClientRow is a row of the table: a key of the server, with the name and
// the address of its registry entry when Registered.
type wgClientRow struct {
	Key, Hub, User, Name string
	Address              netip.Addr
	Registered           bool
}

// Short is the key as the table shows it, its first characters.
func (r wgClientRow) Short() string {
	if len(r.Key) <= 10 {
		return r.Key
	}
	return r.Key[:8] + "…"
}

// RegisterURL is the Register address form of the key.
func (r wgClientRow) RegisterURL() string {
	return wireGuardPath + "/register?" + url.Values{"key": {r.Key}}.Encode()
}

// wgLink is a link of a page: its target and the catalog key of its text.
type wgLink struct{ Href, Key string }

// wgClientsData is the model of the Client tab, and what the forms of the tab
// read again under the lock of the Hub (Tasks 5-7).
//
// Hub is the Hub shown, as EnumHub spells it; "" in the view of the keys of
// Hubs that do not exist (Orphans), which is also the view when there is no
// Hub. Keys are every client key of the server, Rows those of the view. Reg is
// the registry, valid when RegistryBroken is false. Pool, Gateway, Mask, SNAT
// (nil when SecureNAT is off), Exit, Users and IPTable are of Hub. Enabled tells
// whether WireGuard is on, ServerKeyBad whether the keys of the server cannot
// go into a configuration. NewBlocked is the catalog key of the reason New
// client is off, "" when it is available. NetWarnings are the warnings of the
// network of the Hub, as catalog keys; Outside names the clients whose
// registered address is outside it ("" for none).
type wgClientsData struct {
	Tabs           []Tab
	Hub            string
	Hubs           []string
	Orphans        bool
	OrphanCount    int
	Keys           []softether.WireGuardKey
	Rows           []wgClientRow
	Reg            wireguard.State
	RegistryBroken bool
	Pool           wireguard.Pool
	PoolSet        bool
	Gateway, Mask  netip.Addr
	SNAT           *wireguard.SecureNAT
	Exit           wireguard.Exit
	Users          []rpcapi.EnumUserItem
	IPTable        []hubTableRow
	Enabled        bool
	ServerKeyBad   bool
	NewBlocked     string
	DHCPOverlap    bool
	NetWarnings    []string
	Outside        string
	Notice         string
	NoticeWarn     bool
	Error          string
	Errors, Input  map[string]string // the Import key form, by field name
}

// HubURL is the tab of the Hub hub.
func (d wgClientsData) HubURL(hub string) string { return clientsURL(hub) }

// OrphansURL is the view of the keys of Hubs that do not exist.
func (d wgClientsData) OrphansURL() string { return orphansURL() }

// HubCurrent reports whether hub is the Hub shown.
func (d wgClientsData) HubCurrent(hub string) bool { return !d.Orphans && hub == d.Hub }

// NewURL is the New client form of the Hub.
func (d wgClientsData) NewURL() string { return hubURL(wireGuardPath+"/new", d.Hub) }

// NetworkURL is the network form of the Hub.
func (d wgClientsData) NetworkURL() string { return hubURL(wireGuardPath+"/network", d.Hub) }

// BlockedLink is the page that removes the reason New client is off; an
// empty Href when there is none.
func (d wgClientsData) BlockedLink() wgLink {
	switch d.NewBlocked {
	case "wireguard.need_endpoint", "wireguard.need_server_key":
		return wgLink{wireGuardPath, "wireguard.open_server"}
	case "wireguard.need_network":
		return wgLink{d.NetworkURL(), "wireguard.net_set"}
	case "wireguard.pool_full", "wireguard.pool_outside_net":
		return wgLink{d.NetworkURL(), "wireguard.net_edit"}
	case "wireguard.need_users":
		return wgLink{hubURL("/hub/users", d.Hub), "wireguard.open_users"}
	}
	return wgLink{}
}

// find returns the key of the server whose public key is key.
func (d wgClientsData) find(key string) (softether.WireGuardKey, bool) {
	i := slices.IndexFunc(d.Keys, func(k softether.WireGuardKey) bool { return k.Key == key })
	if i < 0 {
		return softether.WireGuardKey{}, false
	}
	return d.Keys[i], true
}

// readWGClients is loadWGClients in one withRPC.
func (s *Server) readWGClients(r *http.Request, sess *Session, d *wgClientsData) (string, uint64, error) {
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadWGClients(ctx, sess.Cred, d)
		return err
	})
	return method, gen, err
}

// loadWGClients fills d for the Hub d.Hub names (the first Hub when empty) or,
// with d.Orphans, for the keys of Hubs that do not exist. It reads EnumWgk,
// EnumHub and the registry; then, for a Hub, GetHub, GetHubStatus,
// GetSecureNATOption (when SecureNAT is on), the exit of the Hub (hubExit),
// EnumUser, EnumIpTable and the WireGuard options (GetProtoOptions). A Hub
// that is not on the server is errWGHubUnknown. On another failure it returns
// the method that failed; a reply that does not decode wraps
// softether.ErrMalformed. The caller holds an RPC gate mode.
func (s *Server) loadWGClients(ctx context.Context, cred rpc.Credential, d *wgClientsData) (method string, err error) {
	return s.loadWGClientsPeer(ctx, cred, d, nil)
}

// loadWGClientsPeer is loadWGClients that, with peer non-nil and a Hub,
// stores there the public key and the pre-shared key of the server: only the
// save of New client asks, under the lock of the Hub. The pre-shared key
// never goes into d.
func (s *Server) loadWGClientsPeer(ctx context.Context, cred rpc.Credential, d *wgClientsData, peer *wgPeer) (method string, err error) {
	want, orphans := d.Hub, d.Orphans
	*d = wgClientsData{Tabs: wireGuardTabs(), Orphans: orphans}
	method = "EnumWgk"
	if d.Keys, err = s.loadWgk(ctx, cred); err != nil {
		return method, err
	}
	method = "EnumHub"
	if d.Hubs, err = s.loadHubNames(ctx, cred); err != nil {
		return method, err
	}
	reg, err := s.wgReg.Load()
	d.Reg, d.RegistryBroken = reg, err != nil
	for _, k := range d.Keys {
		if _, ok := s.resolveWGHub(d.Hubs, k.Hub); !ok {
			d.OrphanCount++
		}
	}
	// A Hub named by the request must exist, also when there is none.
	if !d.Orphans && want != "" {
		if d.Hub, _ = s.resolveWGHub(d.Hubs, want); d.Hub == "" {
			return "", errWGHubUnknown
		}
	}
	if len(d.Hubs) == 0 {
		d.Orphans = true
	}
	if !d.Orphans && d.Hub == "" {
		d.Hub = d.Hubs[0]
	}
	for _, k := range d.Keys {
		h, ok := s.resolveWGHub(d.Hubs, k.Hub)
		if (d.Orphans && ok) || (!d.Orphans && h != d.Hub) {
			continue
		}
		row := wgClientRow{Key: k.Key, Hub: k.Hub, User: k.User}
		// An entry of another Hub is not this key's: the key was deleted and
		// added again to another Hub outside the panel.
		if c, ok := d.Reg.Clients[k.Key]; ok && strings.EqualFold(c.Hub, k.Hub) {
			row.Name, row.Address, row.Registered = c.Name, c.Address, true
		}
		d.Rows = append(d.Rows, row)
	}
	if d.Orphans {
		return "", nil
	}
	method = "GetHub"
	hub, err := s.d.API.GetHub(ctx, cred, rpcapi.CreateHub{HubName: d.Hub})
	if err != nil {
		return method, err
	}
	d.Gateway, d.Mask = wireguard.IPv4FromUint32(hub.DefaultGateway), wireguard.IPv4FromUint32(hub.DefaultSubnet)
	method = "GetHubStatus"
	st, err := s.d.API.GetHubStatus(ctx, cred, rpcapi.HubStatus{HubName: d.Hub})
	if err != nil {
		return method, err
	}
	if st.SecureNATEnabled {
		method = "GetSecureNATOption"
		opt, err := s.d.API.GetSecureNATOption(ctx, cred, rpcapi.VhOption{RpcHubName: d.Hub})
		if err != nil {
			return method, err
		}
		d.SNAT = wgSecureNAT(opt)
	}
	if d.Exit, method, err = s.hubExit(ctx, cred, d.Hub); err != nil {
		return method, err
	}
	d.Exit.SecureNAT = d.SNAT != nil
	method = "EnumUser"
	users, err := s.d.API.EnumUser(ctx, cred, rpcapi.EnumUser{HubName: d.Hub})
	if err != nil {
		return method, err
	}
	d.Users = users.UserList
	method = "EnumIpTable"
	if d.IPTable, err = s.readTable(ctx, cred, d.Hub, tableIP); err != nil {
		return method, err
	}
	method = "GetProtoOptions"
	raw, err := s.d.API.GetProtoOptions(ctx, cred, rpcapi.ProtoOptions{Protocol: "WireGuard"})
	if err != nil {
		return method, err
	}
	var p protocolsData
	if err := p.readWireGuard(raw); err != nil {
		return method, err
	}
	psk, err := wgPresharedKey(raw)
	if err != nil {
		return method, err
	}
	d.Enabled = p.WireGuard
	d.ServerKeyBad = !p.WGPublicOK || (psk != "" && !softether.ValidWireGuardKey(psk))
	if peer != nil {
		*peer = wgPeer{Public: p.WGPublic, PSK: psk}
	}
	s.wgDecide(d)
	return "", nil
}

// wgSecureNAT is what the panel needs of the settings of SecureNAT, which is
// on. An address that does not parse is the zero address.
func wgSecureNAT(o rpcapi.VhOption) *wireguard.SecureNAT {
	ip := func(v string) netip.Addr {
		a, _ := netip.ParseAddr(v)
		return a.Unmap()
	}
	return &wireguard.SecureNAT{
		Host: ip(o.Ip), Mask: ip(o.Mask), DHCP: o.UseDhcp,
		Start: ip(o.DhcpLeaseIPStart), End: ip(o.DhcpLeaseIPEnd), DNS: ip(o.DhcpDnsServerAddress),
	}
}

// hubExit reads the exit of the Hub hub for its WireGuard clients (Hub exit
// design, 3.1): its Local Bridges (EnumLocalBridge, the Hub compared as the
// server does; none on a server that cannot use them), its cascade
// connections (EnumLink) and the interfaces of Virtual Layer 3 Switches on it
// (hubL3), the switches by name. A read the server answers "not supported"
// (a server that is not stand-alone, an edition without the function) is
// none of that kind. What is configured counts, not its state.
// SecureNAT is left to the caller, which reads it with GetHubStatus. On a
// failure it returns the method that failed. The caller holds an RPC gate
// mode.
func (s *Server) hubExit(ctx context.Context, cred rpc.Credential, hub string) (wireguard.Exit, string, error) {
	var exit wireguard.Exit
	bridges, err := s.d.API.EnumLocalBridge(ctx, cred)
	if err != nil && !isBridgesUnsupported(err) {
		return wireguard.Exit{}, "EnumLocalBridge", err
	}
	for _, b := range bridges.LocalBridgeList {
		if softether.SameBridgeName(b.HubNameLB, hub) {
			exit.Bridges++
		}
	}
	links, err := s.d.API.EnumLink(ctx, cred, rpcapi.EnumLink{HubName: hub})
	if err != nil && !rpc.IsNotSupported(err) {
		return wireguard.Exit{}, "EnumLink", err
	}
	exit.Cascades = len(links.LinkList)
	switches, err := s.hubL3(ctx, cred, hub)
	if rpc.IsNotSupported(err) {
		switches, err = nil, nil
	}
	if err != nil {
		var re *refsError
		if errors.As(err, &re) {
			return wireguard.Exit{}, re.Method, re.Err
		}
		return wireguard.Exit{}, "EnumL3Switch", err
	}
	slices.SortStableFunc(switches, func(a, b hubL3Switch) int { return cmp.Compare(asciiLower(a.Name), asciiLower(b.Name)) })
	for _, sw := range switches {
		for _, i := range sw.Ifs {
			if p, ok := l3Prefix(i.IpAddress, i.SubnetMask); ok {
				exit.L3 = append(exit.L3, p)
			}
		}
	}
	return exit, "", nil
}

// network is the network of the Hub: its gateway and mask and its pool.
func (d wgClientsData) network() wireguard.Network {
	return wireguard.Network{Gateway: d.Gateway, Mask: d.Mask, PoolStart: d.Pool.Start, PoolEnd: d.Pool.End}
}

// poolOutside reports whether the Hub has a pool that its network does not
// hold (SecureNAT moved, the gateway or mask set outside the panel, the Hub
// created again with the same name): an address of it would be of another
// network. A Hub with no network holds no pool.
func (d wgClientsData) poolOutside() bool {
	if !d.PoolSet {
		return false
	}
	p, ok := d.network().Prefix()
	return !ok || !p.Contains(d.Pool.Start) || !p.Contains(d.Pool.End)
}

// wgDecide sets, from what d holds of its Hub, the pool, the reason New client
// is off (spec 6.3), the warning of the DHCP range of SecureNAT and the
// warnings of the network.
func (s *Server) wgDecide(d *wgClientsData) {
	d.Pool, d.PoolSet, d.NewBlocked, d.DHCPOverlap, d.NetWarnings, d.Outside = wireguard.Pool{}, false, "", false, nil, ""
	if d.Orphans || d.Hub == "" {
		return
	}
	if !d.RegistryBroken {
		d.Pool, d.PoolSet = d.Reg.Pool(d.Hub)
	}
	d.DHCPOverlap = d.PoolSet && wireguard.PoolTouchesDHCP(d.Pool.Start, d.Pool.End, d.SNAT)
	// Without a pool the warning about SecureNAT's gateway stays out, as
	// before; the Hub with no exit and the factory gateway are worth it.
	for _, w := range wireguard.NetworkWarnings(d.network(), d.SNAT, d.Exit) {
		if d.PoolSet || w != "wireguard.net_warn_gateway" {
			d.NetWarnings = append(d.NetWarnings, w)
		}
	}
	assigned := map[string]netip.Addr{}
	for _, row := range d.Rows {
		if row.Registered && row.Address.IsValid() {
			assigned[row.Key] = row.Address
		}
	}
	d.Outside = wgClientNames(d.Reg, wireguard.OutsideNetwork(d.network(), wireguard.Network{}, assigned))
	switch {
	case d.RegistryBroken:
		d.NewBlocked = "wireguard.registry_broken"
	case d.Reg.Endpoint == "":
		d.NewBlocked = "wireguard.need_endpoint"
	case d.ServerKeyBad:
		d.NewBlocked = "wireguard.need_server_key"
	case !d.PoolSet:
		d.NewBlocked = "wireguard.need_network"
	case d.poolOutside():
		d.NewBlocked = "wireguard.pool_outside_net"
	case len(d.Users) == 0:
		d.NewBlocked = "wireguard.need_users"
	default:
		if _, ok := wireguard.Allocate(d.Pool.Start, d.Pool.End, s.takenAddresses(d.Reg, d.Hub, d.IPTable, d.Users)); !ok {
			d.NewBlocked = "wireguard.pool_full"
		}
	}
}

// takenAddresses reports the addresses of the Hub hub that the panel must not
// give to a new client (spec 6.5): assigned in the registry to a client of the
// Hub (in or out of the pool), in the IP table of the Hub, or given to a user
// of the Hub by an "IPv4:" note.
func (s *Server) takenAddresses(st wireguard.State, hub string, ipTable []hubTableRow, users []rpcapi.EnumUserItem) func(netip.Addr) bool {
	taken := map[netip.Addr]bool{}
	for _, c := range st.ClientsOf(hub) {
		if c.Address.IsValid() {
			taken[c.Address] = true
		}
	}
	for _, row := range ipTable {
		if a, err := netip.ParseAddr(row.Addr); err == nil && a.Unmap().Is4() {
			taken[a.Unmap()] = true
		}
	}
	for _, u := range users {
		if a, ok := wireguard.NoteIPv4(u.Note); ok {
			taken[a] = true
		}
	}
	return func(a netip.Addr) bool { return taken[a] }
}

// wireGuardClients is the Client tab: ?hub= names the Hub (the first one when
// absent), ?orphans=1 asks for the keys of Hubs that do not exist and wins
// over hub.
func (s *Server) wireGuardClients(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	q := r.URL.Query()
	d := wgClientsData{Hub: q.Get("hub"), Orphans: q.Get("orphans") == "1"}
	if d.Orphans {
		d.Hub = ""
	}
	method, gen, err := s.readWGClients(r, sess, &d)
	if errors.Is(err, errWGHubUnknown) {
		s.errorText(w, r, http.StatusNotFound, "protocols.hub_unknown", clientsURL(""))
		return
	}
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	s.wgCleanup(r, sess, &d)
	if key := q.Get("notice"); key != "" {
		if warn, ok := wgClientsNotices[key]; ok {
			d.Notice, d.NoticeWarn = s.wgNotice(r, &d, key), warn
		}
	}
	s.rnd.Page(w, r, "wireguard_clients", d)
}

// wgNotice is the text of the notice key of the Client tab. The notice of a
// key added with an address (spec 6.7) says the address the registry holds
// for the key of the query in the Hub shown; with no such entry, or a key
// that is not a key, it is the plain "key added".
func (s *Server) wgNotice(r *http.Request, d *wgClientsData, key string) string {
	if key != "wireguard.added_address" {
		return s.text(r, key)
	}
	if keys := r.URL.Query()["key"]; len(keys) == 1 && softether.ValidWireGuardKey(keys[0]) {
		if c, ok := d.Reg.Clients[keys[0]]; ok && !d.Orphans && strings.EqualFold(c.Hub, d.Hub) && c.Address.IsValid() {
			return s.text(r, key, c.Address)
		}
	}
	return s.text(r, "wireguard.added")
}

// wgCleanup removes from the registry the entries whose key is no longer on
// the server, deleted with vpncmd (spec 6.8), after a good read of the keys
// and of the registry. It looks at the entries of the Hub shown and of Hubs
// that do not exist. For the Hub shown it holds the lock of the Hub and reads
// the keys again: a client of the Hub being created holds that lock until its
// key is on the server and in the registry, so its entry is never taken for a
// stale one. A failure is logged, without keys, and leaves the page as it is.
func (s *Server) wgCleanup(r *http.Request, sess *Session, d *wgClientsData) {
	if d.RegistryBroken {
		return
	}
	stale := func(keys []softether.WireGuardKey, st wireguard.State) []string {
		var out []string
		for k, c := range st.Clients {
			if slices.ContainsFunc(keys, func(x softether.WireGuardKey) bool { return x.Key == k }) {
				continue
			}
			if _, exists := s.resolveWGHub(d.Hubs, c.Hub); !exists || (d.Hub != "" && strings.EqualFold(c.Hub, d.Hub)) {
				out = append(out, k)
			}
		}
		return out
	}
	if len(stale(d.Keys, d.Reg)) == 0 {
		return
	}
	keys := d.Keys
	if d.Hub != "" {
		unlock := s.objects.Lock(hubLock(d.Hub))
		defer unlock()
		if _, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			var err error
			keys, err = s.loadWgk(ctx, sess.Cred)
			return err
		}); err != nil {
			s.d.Audit.Slog().Info("wireguard registry not cleaned", "reason", "client keys unreadable")
			return
		}
	}
	var removed []string
	err := s.wgReg.Update(func(st *wireguard.State) error {
		if removed = stale(keys, *st); len(removed) == 0 {
			return errWGNoChange
		}
		for _, k := range removed {
			delete(st.Clients, k)
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, errWGNoChange) {
			s.d.Audit.Slog().Info("wireguard registry not cleaned", "err", err.Error())
		}
		return
	}
	for _, k := range removed {
		delete(d.Reg.Clients, k)
	}
	s.wgDecide(d)
}

// wgKeyPlace is where a client key is: its entry on the server (only Key when
// it is not there), the Hub it belongs to (the server's, else the registry's,
// else "") and the tab that lists it.
type wgKeyPlace struct {
	Entry softether.WireGuardKey
	Found bool
	Hub   string
	Back  string
}

// locateWgk finds the key key: EnumWgk, and EnumHub to say which tab lists it.
// The Hub list only decides where to return, so a failure of EnumHub does not
// stop a delete: the way back is then the tab of the key's own Hub.
func (s *Server) locateWgk(r *http.Request, sess *Session, key string) (wgKeyPlace, string, uint64, error) {
	var keys []softether.WireGuardKey
	var hubs []string
	hubsOK := false
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		if keys, err = s.loadWgk(ctx, sess.Cred); err != nil {
			return err
		}
		if names, err := s.loadHubNames(ctx, sess.Cred); err == nil {
			hubs, hubsOK = names, true
		} else {
			s.d.Audit.Slog().Info("wireguard hub list unreadable", "method", "EnumHub")
		}
		return nil
	})
	if err != nil {
		return wgKeyPlace{}, "EnumWgk", gen, err
	}
	p := wgKeyPlace{Entry: softether.WireGuardKey{Key: key}}
	if i := slices.IndexFunc(keys, func(k softether.WireGuardKey) bool { return k.Key == key }); i >= 0 {
		p.Entry, p.Found, p.Hub = keys[i], true, keys[i].Hub
	} else if st, err := s.wgReg.Load(); err == nil {
		p.Hub = st.Clients[key].Hub
	}
	switch {
	case p.Hub == "":
		p.Back = clientsURL("")
	case !hubsOK:
		p.Back = clientsURL(p.Hub)
	default:
		if h, ok := s.resolveWGHub(hubs, p.Hub); ok {
			p.Back = clientsURL(h)
		} else {
			p.Back = orphansURL()
		}
	}
	return p, "", gen, nil
}

// wgForget removes the registry entry of key, if there is one. A registry
// that does not load or does not save is an error; an entry that is not there
// is not.
func (s *Server) wgForget(key string) error {
	err := s.wgReg.Update(func(st *wireguard.State) error {
		if _, ok := st.Clients[key]; !ok {
			return errWGNoChange
		}
		delete(st.Clients, key)
		return nil
	})
	if err == nil || errors.Is(err, errWGNoChange) {
		return nil
	}
	s.d.Audit.Slog().Info("wireguard registry entry not removed", "err", err.Error())
	return err
}

// wireGuardDelete deletes a client key (spec 6.8), after a confirmation, under
// the lock of its Hub (of the Hub that does not exist, for an orphan key),
// then its registry entry, which frees its address. A registry that cannot be
// written is a warning: the key is deleted.
func (s *Server) wireGuardDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clientsURL(""))
	key, okKey := formValue(r.PostForm, "key")
	confirm, okConfirm := formValue(r.PostForm, "confirm")
	key = strings.TrimSpace(key)
	if !okKey || !okConfirm || !softether.ValidWireGuardKey(key) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clientsURL(""))
		return
	}
	place, method, gen, err := s.locateWgk(r, sess, key)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	r = withBack(r, place.Back)
	if confirm != "yes" {
		s.confirm(w, r, ConfirmData{TitleKey: "wireguard.confirm_delete", Args: []any{key}, Action: wireGuardPath + "/delete", Fields: map[string]string{"key": key}, Back: place.Back, Danger: true})
		return
	}
	unlock := s.objects.Lock(hubLock(place.Hub))
	defer unlock()
	// The Hub and user of the key, for the request and the audit, are the
	// ones on the server now.
	if place, method, gen, err = s.locateWgk(r, sess, key); err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	r = withBack(r, place.Back)
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteWgk"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteWgk(ctx, sess.Cred, softether.EncodeWgk(place.Entry))
		return err
	})
	s.audit(r, audit.Event{Action: "wireguard_key_deleted", Role: roleServerAdmin, Hub: place.Entry.Hub, Method: "DeleteWgk", Result: outcome.Result()})
	notice := ""
	var api *rpc.APIError
	switch {
	case outcome == WriteOK:
		notice = "wireguard.deleted"
	case outcome == WriteRefused && errors.As(err, &api) && api.Code == errNotFound:
		notice = "wireguard.already_deleted"
	}
	if notice != "" {
		if s.wgForget(key) != nil {
			notice = "wireguard.registry_not_saved"
		}
		s.redirect(w, r, withNotice(place.Back, notice))
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		var present bool
		// The entry goes only when a read says that the key is gone.
		if display, present = s.wireGuardCurrent(r, sess, key); display != nil && !present {
			_ = s.wgForget(key) // logged; the page says what the server holds
		}
	}
	s.renderWriteResult(w, r, sess, "DeleteWgk", outcome, err, display)
}
