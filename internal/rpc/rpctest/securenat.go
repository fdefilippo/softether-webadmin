// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// SecureNAT of a Virtual Hub, as vpnserver 5.2.5189 behaves (Cedar/Admin.c:
// StEnableSecureNAT, StDisableSecureNAT, StGetSecureNATOption,
// StSetSecureNATOption, StGetSecureNATStatus, StEnumNAT, StEnumDHCP;
// Mayaqua/TcpIp.c: ParseClasslessRouteTableStr).

const (
	maxPushRoutes   = 64 // MAX_DHCP_CLASSLESS_ROUTE_ENTRIES
	snatSessionName = "SID-SECURENAT-1"
)

// snatState is the SecureNAT of a Hub: whether it is turned on, its options and
// what the reads return while it runs.
type snatState struct {
	snatOn    bool
	snatOpt   rpcapi.VhOption // RpcHubName empty, an empty address kept as ""
	nat       []rpcapi.EnumNatItem
	dhcp      []rpcapi.EnumDhcpItem
	natStatus rpcapi.NatStatus
}

// newSNATState is the SecureNAT of the Hub made at index in the list: off, with
// the options of a new Hub and a MAC address of its own (5E-C4-D4-37-5D-86 for
// the first Hub, one more for each next one).
func newSNATState(index int) snatState {
	return snatState{snatOpt: rpcapi.VhOption{
		MacAddress: []byte{0x5e, 0xc4, 0xd4, 0x37, 0x5d, byte(0x86 + index)},
		Ip:         "192.168.30.1", Mask: "255.255.255.0",
		UseNat: true, Mtu: 1500, NatTcpTimeout: 1800, NatUdpTimeout: 60,
		UseDhcp: true, DhcpLeaseIPStart: "192.168.30.10", DhcpLeaseIPEnd: "192.168.30.200", DhcpSubnetMask: "255.255.255.0",
		DhcpExpireTimeSpan: 7200, DhcpGatewayAddress: "192.168.30.1", DhcpDnsServerAddress: "192.168.30.1",
		SaveLog: true,
	}}
}

func cloneVhOption(o rpcapi.VhOption) rpcapi.VhOption {
	o.MacAddress = slices.Clone(o.MacAddress)
	return o
}

// cloneSNAT copies the SecureNAT of a Hub so the copy shares nothing with the
// original.
func cloneSNAT(h *FakeHub) {
	h.snatOpt = cloneVhOption(h.snatOpt)
	h.nat = slices.Clone(h.nat)
	h.dhcp = slices.Clone(h.dhcp)
	for i := range h.dhcp {
		h.dhcp[i].MacAddress = slices.Clone(h.dhcp[i].MacAddress)
	}
}

// snatRunning reports whether SecureNAT works: it is on and the Hub is online (an
// offline Hub keeps it on, but without a session or a table).
func (h *FakeHub) snatRunning() bool { return h.snatOn && h.Online }

// SetSecureNAT sets whether SecureNAT of the Hub is on, with no check and no
// session. A Hub that does not exist is ignored.
func (f *FakeServer) SetSecureNAT(hub string, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].snatOn = on
	}
}

// SecureNATOn reports whether SecureNAT is on in the Hub, whether or not it
// runs; false for a Hub that does not exist.
func (f *FakeServer) SecureNATOn(hub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	return i >= 0 && f.hubs[i].snatOn
}

// SecureNATOption returns a copy of the options the server keeps for the Hub,
// with RpcHubName empty and an empty address as the empty string; the zero
// value for a Hub that does not exist.
func (f *FakeServer) SecureNATOption(hub string) rpcapi.VhOption {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		return cloneVhOption(f.hubs[i].snatOpt)
	}
	return rpcapi.VhOption{}
}

// PutSecureNATOption stores the options as they are, with no check and no
// normalization: it prepares values "made with vpncmd". The Hub name of o is
// not kept. A Hub that does not exist is ignored.
func (f *FakeServer) PutSecureNATOption(hub string, o rpcapi.VhOption) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		o.RpcHubName = ""
		f.hubs[i].snatOpt = cloneVhOption(o)
	}
}

// AddNat adds a row to the NAT table EnumNAT returns while SecureNAT of the Hub
// runs. A Hub that does not exist is ignored.
func (f *FakeServer) AddNat(hub string, it rpcapi.EnumNatItem) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].nat = append(f.hubs[i].nat, it)
	}
}

// AddDhcp adds a lease to the table EnumDHCP returns while SecureNAT of the Hub
// runs. A Hub that does not exist is ignored.
func (f *FakeServer) AddDhcp(hub string, it rpcapi.EnumDhcpItem) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		it.MacAddress = slices.Clone(it.MacAddress)
		f.hubs[i].dhcp = append(f.hubs[i].dhcp, it)
	}
}

// SetNatStatus sets what GetSecureNATStatus returns while SecureNAT of the Hub
// runs; its HubName is ignored. A Hub that does not exist is ignored.
func (f *FakeServer) SetNatStatus(hub string, st rpcapi.NatStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		st.HubName = ""
		f.hubs[i].natStatus = st
	}
}

// snatAddrRead is an address as the server reads it back: an empty one is :: or,
// on the Stable Edition, 0.0.0.0. f.mu is held.
func (f *FakeServer) snatAddrRead(s string) string {
	switch {
	case s != "":
		return s
	case f.stable:
		return "0.0.0.0"
	}
	return "::"
}

// snatAddrWrite is an address as the server keeps it: text that is not an
// address becomes the empty address, and the others their canonical form.
func snatAddrWrite(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return ""
}

// parseV4 parses a dotted IPv4 address the server accepts, as a number.
func parseV4(s string) (uint32, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return 0, false
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:]), true
}

func v4String(n uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b).String()
}

// isMask reports whether n is a contiguous subnet mask (0 and /32 included).
func isMask(n uint32) bool {
	inv := ^n
	return inv&(inv+1) == 0
}

// normalizeRoutes is NormalizeClasslessRouteTableStr: the routes are separated
// by commas or white space, at most 64, each network/mask/gateway with a mask in
// the dotted or the prefix form; the network is ANDed with the mask and the
// result is written as "net/mask/gateway, ...". It reports false for text it
// does not understand. It is an implementation of the fake, not
// internal/snat's, so the tests can compare the two.
func normalizeRoutes(s string) (string, bool) {
	var out []string
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(", \t\r\n", r) }) {
		parts := strings.FieldsFunc(tok, func(r rune) bool { return r == '/' })
		if len(parts) != 3 {
			return "", false
		}
		network, ok := parseV4(parts[0])
		if !ok {
			return "", false
		}
		var mask uint32
		if n, err := strconv.ParseUint(parts[1], 10, 8); err == nil && !strings.ContainsRune(parts[1], '.') {
			if n > 32 {
				return "", false
			}
			mask = ^uint32(0) << (32 - n) // a shift by 32 gives 0 in Go
		} else if mask, ok = parseV4(parts[1]); !ok || !isMask(mask) {
			return "", false
		}
		gateway, ok := parseV4(parts[2])
		if !ok {
			return "", false
		}
		if len(out) >= maxPushRoutes {
			return "", false
		}
		out = append(out, fmt.Sprintf("%s/%s/%s", v4String(network&mask), v4String(mask), v4String(gateway)))
	}
	return strings.Join(out, ", "), true
}

// secureNATCall answers the seven SecureNAT methods, in the order Admin.c checks
// things. The Hub of a Virtual Hub Administrator is checked by hubAdminGate.
// f.mu is held.
func (f *FakeServer) secureNATCall(req request) (any, *hubErr) {
	switch req.Method {
	case "SetSecureNATOption":
		return f.setSecureNATOption(req)
	case "GetSecureNATOption":
		var p rpcapi.VhOption
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		h, e := f.snatHub(p.RpcHubName, true)
		if e != nil {
			return nil, e
		}
		out := cloneVhOption(h.snatOpt)
		out.RpcHubName, out.ApplyDhcpPushRoutes = h.Name, true
		for _, a := range []*string{&out.Ip, &out.Mask, &out.DhcpLeaseIPStart, &out.DhcpLeaseIPEnd, &out.DhcpSubnetMask,
			&out.DhcpGatewayAddress, &out.DhcpDnsServerAddress, &out.DhcpDnsServerAddress2} {
			*a = f.snatAddrRead(*a)
		}
		return out, nil
	}
	var p struct {
		HubName string `json:"HubName_str"`
	}
	if json.Unmarshal(req.Params, &p) != nil {
		return nil, errHubParams
	}
	enable, disable := req.Method == "EnableSecureNAT", req.Method == "DisableSecureNAT"
	h, e := f.snatHub(p.HubName, enable || disable)
	if e != nil {
		return nil, e
	}
	switch {
	case enable, disable:
		if req.adminHub != "" && f.optionOf(h, "no_securenat") != 0 {
			return nil, errRight
		}
		h.snatOn = enable
		if enable {
			if h.Online && !slices.ContainsFunc(h.sessions, func(s FakeSession) bool { return s.Item.SecureNATMode }) {
				h.sessions = append(h.sessions, FakeSession{Item: rpcapi.EnumSessionItem{
					Name: snatSessionName, Username: "SecureNAT", SecureNATMode: true,
				}})
			}
			return rpcapi.Hub{HubName: p.HubName}, nil
		}
		gone := map[string]bool{}
		for _, s := range h.sessions {
			if s.Item.SecureNATMode {
				gone[s.Item.Name] = true
			}
		}
		h.sessions = slices.DeleteFunc(h.sessions, func(s FakeSession) bool { return gone[s.Item.Name] })
		h.macs = slices.DeleteFunc(h.macs, func(e rpcapi.EnumMacTableItem) bool { return gone[e.SessionName] })
		h.ips = slices.DeleteFunc(h.ips, func(e rpcapi.EnumIpTableItem) bool { return gone[e.SessionName] })
		return rpcapi.Hub{HubName: p.HubName}, nil
	case req.Method == "GetSecureNATStatus":
		st := rpcapi.NatStatus{}
		if h.snatRunning() {
			st = h.natStatus
		}
		st.HubName = p.HubName
		return st, nil
	case req.Method == "EnumNAT":
		out := rpcapi.EnumNat{HubName: p.HubName, NatTable: []rpcapi.EnumNatItem{}}
		if h.snatRunning() {
			out.NatTable = append(out.NatTable, h.nat...)
		}
		return out, nil
	default: // EnumDHCP
		out := rpcapi.EnumDhcp{HubName: p.HubName, DhcpTable: []rpcapi.EnumDhcpItem{}}
		if h.snatRunning() {
			for _, it := range h.dhcp {
				it.MacAddress = slices.Clone(it.MacAddress)
				out.DhcpTable = append(out.DhcpTable, it)
			}
		}
		return out, nil
	}
}

// snatHub finds the Hub a SecureNAT call is about and applies the checks they
// all share: the name, the Hub, the static Hub of a cluster and a server without
// the capability (33), and, when farm is set, the Cluster Member (46). f.mu is
// held.
func (f *FakeServer) snatHub(name string, farm bool) (*FakeHub, *hubErr) {
	h, e := f.userHub(name)
	if e != nil {
		return nil, e
	}
	if f.snatUnsupported(h) {
		return nil, errHubNotSupported
	}
	if farm && f.serverType == rpcapi.ServerTypeFarmMember {
		return nil, errHubNotFarm
	}
	return h, nil
}

// snatUnsupported is the 33 condition: a static Hub of a cluster, or a server
// without b_support_securenat (an absent capability is a missing one).
func (f *FakeServer) snatUnsupported(h *FakeHub) bool {
	v, _ := f.capValue("b_support_securenat")
	return h.Type == rpcapi.HubTypeFarmStatic || v == 0
}

// setSecureNATOption is StSetSecureNATOption: the options are checked before
// the Hub is looked at, and the whole structure replaces the one of the Hub.
// f.mu is held.
func (f *FakeServer) setSecureNATOption(req request) (any, *hubErr) {
	var o rpcapi.VhOption // an absent field is zero, as in the server's own structure
	if json.Unmarshal(req.Params, &o) != nil {
		return nil, errHubParams
	}
	if len(o.MacAddress) != 6 || !slices.ContainsFunc(o.MacAddress, func(b byte) bool { return b != 0 }) {
		return nil, errHubInvalid
	}
	ip, ipOK := parseV4(o.Ip)
	mask, maskOK := parseV4(o.Mask)
	if !ipOK || ip == 0 || ip == 0xffffffff || !maskOK || !isMask(mask) || ip&^mask == 0 {
		return nil, errHubInvalid
	}
	// Without b_support_securenat the server drops the wish to apply routes.
	v, _ := f.capValue("b_support_securenat")
	apply := o.ApplyDhcpPushRoutes && v != 0
	if apply {
		routes, ok := normalizeRoutes(o.DhcpPushRoutes)
		if !ok {
			return nil, errHubInvalid
		}
		o.DhcpPushRoutes = routes
	}
	h, e := f.snatHub(o.RpcHubName, true)
	if e != nil {
		return nil, e
	}
	if req.adminHub != "" {
		switch {
		case f.optionOf(h, "no_securenat") != 0,
			!h.snatOpt.UseNat && o.UseNat && f.optionOf(h, "no_securenat_enablenat") != 0,
			!h.snatOpt.UseDhcp && o.UseDhcp && f.optionOf(h, "no_securenat_enabledhcp") != 0:
			return nil, errRight
		}
	}
	kept := cloneVhOption(o)
	kept.RpcHubName = ""
	for _, a := range []*string{&kept.Ip, &kept.Mask, &kept.DhcpLeaseIPStart, &kept.DhcpLeaseIPEnd, &kept.DhcpSubnetMask,
		&kept.DhcpGatewayAddress, &kept.DhcpDnsServerAddress, &kept.DhcpDnsServerAddress2} {
		*a = snatAddrWrite(*a)
	}
	if !apply {
		kept.DhcpPushRoutes = h.snatOpt.DhcpPushRoutes
	}
	if f.serverType == rpcapi.ServerTypeFarmController {
		kept.UseNat = false // NiClearUnsupportedVhOptionForDynamicHub
	}
	h.snatOpt = kept
	return o, nil
}
