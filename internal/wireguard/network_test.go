// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"net/netip"
	"slices"
	"testing"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestUint32(t *testing.T) {
	for _, c := range []struct {
		v uint32
		s string
	}{
		{0x0101a8c0, "192.168.1.1"},
		{0x00ffffff, "255.255.255.0"},
		{0x011ea8c0, "192.168.30.1"},
		{0, "0.0.0.0"},
	} {
		if got := IPv4FromUint32(c.v); got != ip(c.s) {
			t.Errorf("IPv4FromUint32(%#x) = %v, want %s", c.v, got, c.s)
		}
		if got := Uint32FromIPv4(ip(c.s)); got != c.v {
			t.Errorf("Uint32FromIPv4(%s) = %#x, want %#x", c.s, got, c.v)
		}
	}
	if got := Uint32FromIPv4(ip("::1")); got != 0 {
		t.Errorf("Uint32FromIPv4(::1) = %#x, want 0", got)
	}
	if got := Uint32FromIPv4(netip.Addr{}); got != 0 {
		t.Errorf("Uint32FromIPv4(zero) = %#x, want 0", got)
	}
}

func snat30(dhcp bool, start, end string) *SecureNAT {
	return &SecureNAT{Host: ip("192.168.30.1"), Mask: ip("255.255.255.0"), DHCP: dhcp,
		Start: ip(start), End: ip(end)}
}

func TestPrefix(t *testing.T) {
	p, ok := Network{Gateway: ip("192.168.30.77"), Mask: ip("255.255.255.0")}.Prefix()
	if !ok || p != netip.MustParsePrefix("192.168.30.0/24") {
		t.Errorf("Prefix = %v %v", p, ok)
	}
	for _, m := range []string{"255.0.255.0", "0.255.255.255"} {
		if _, ok := (Network{Gateway: ip("10.0.0.1"), Mask: ip(m)}).Prefix(); ok {
			t.Errorf("mask %s: Prefix ok", m)
		}
	}
	if _, ok := (Network{Mask: ip("255.255.255.0")}).Prefix(); ok {
		t.Error("no gateway: Prefix ok")
	}
	if _, ok := (Network{Gateway: ip("10.0.0.1")}).Prefix(); ok {
		t.Error("no mask: Prefix ok")
	}
	// /0, /31 and /32 make no network for the clients: the masks the
	// network form refuses.
	for _, m := range []string{"0.0.0.0", "255.255.255.254", "255.255.255.255"} {
		if p, ok := (Network{Gateway: ip("10.0.0.1"), Mask: ip(m)}).Prefix(); ok {
			t.Errorf("mask %s: Prefix = %v ok", m, p)
		}
	}
	for _, m := range []string{"128.0.0.0", "255.255.255.252"} {
		if _, ok := (Network{Gateway: ip("10.0.0.1"), Mask: ip(m)}).Prefix(); !ok {
			t.Errorf("mask %s: Prefix not ok", m)
		}
	}
}

func TestProposeNetwork(t *testing.T) {
	hubGw, hubMask := ip("192.168.30.1"), ip("255.255.255.0")
	for _, c := range []struct {
		name       string
		snat       *SecureNAT
		start, end string // "" = empty pool
	}{
		{"dhcp .10-.200", snat30(true, "192.168.30.10", "192.168.30.200"), "192.168.30.201", "192.168.30.250"},
		{"stops before the broadcast", snat30(true, "192.168.30.10", "192.168.30.230"), "192.168.30.231", "192.168.30.254"},
		{"dhcp up to .254", snat30(true, "192.168.30.10", "192.168.30.254"), "", ""},
		{"dhcp off", snat30(false, "192.168.30.10", "192.168.30.200"), "", ""},
		{"nil", nil, "", ""},
	} {
		got := ProposeNetwork(c.snat, nil, hubGw, hubMask)
		want := Network{Gateway: hubGw, Mask: hubMask}
		if c.start != "" {
			want.PoolStart, want.PoolEnd = ip(c.start), ip(c.end)
		}
		if got != want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, want)
		}
	}

	// SecureNAT's own host and mask win over the Hub's.
	s := &SecureNAT{Host: ip("10.1.1.1"), Mask: ip("255.255.0.0")}
	if got := ProposeNetwork(s, nil, hubGw, hubMask); got.Gateway != ip("10.1.1.1") || got.Mask != ip("255.255.0.0") || got.PoolStart.IsValid() {
		t.Errorf("snat off dhcp: %+v", got)
	}

	// The virtual host inside the 50 addresses: the pool starts after it.
	h := snat30(true, "192.168.30.10", "192.168.30.200")
	h.Host = ip("192.168.30.210")
	got := ProposeNetwork(h, nil, hubGw, hubMask)
	if got.Gateway != ip("192.168.30.210") || got.PoolStart != ip("192.168.30.211") || got.PoolEnd != ip("192.168.30.254") {
		t.Errorf("host inside: %+v", got)
	}
	// ... and the pool is empty when nothing is left after it.
	h.Host = ip("192.168.30.254")
	h.End = ip("192.168.30.253")
	if got := ProposeNetwork(h, nil, hubGw, hubMask); got.PoolStart.IsValid() || got.PoolEnd.IsValid() {
		t.Errorf("no address left: %+v", got)
	}

	// SecureNAT off and an interface of a Layer 3 Switch on the Hub: its
	// address and its mask, no pool (spec 3.3); the first one is taken.
	l3 := []netip.Prefix{netip.MustParsePrefix("10.8.0.1/16"), netip.MustParsePrefix("172.16.5.1/24")}
	if got, want := ProposeNetwork(nil, l3, hubGw, hubMask), (Network{Gateway: ip("10.8.0.1"), Mask: ip("255.255.0.0")}); got != want {
		t.Errorf("Layer 3: got %+v, want %+v", got, want)
	}
	// SecureNAT on wins over the Layer 3 interface.
	sn := snat30(true, "192.168.30.10", "192.168.30.200")
	if got, want := ProposeNetwork(sn, l3, hubGw, hubMask), ProposeNetwork(sn, nil, hubGw, hubMask); got != want {
		t.Errorf("SecureNAT and Layer 3: got %+v, want %+v", got, want)
	}
}

func TestExitAny(t *testing.T) {
	for _, c := range []struct {
		name string
		e    Exit
		want bool
	}{
		{"none", Exit{}, false},
		{"bridge", Exit{Bridges: 1}, true},
		{"cascade", Exit{Cascades: 2}, true},
		{"layer 3", Exit{L3: []netip.Prefix{netip.MustParsePrefix("10.8.0.1/16")}}, true},
		{"SecureNAT", Exit{SecureNAT: true}, true},
	} {
		if got := c.e.Any(); got != c.want {
			t.Errorf("%s: Any = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestValidateNetwork(t *testing.T) {
	good := Network{Gateway: ip("192.168.30.1"), Mask: ip("255.255.255.0"),
		PoolStart: ip("192.168.30.201"), PoolEnd: ip("192.168.30.250")}
	sn := snat30(true, "192.168.30.10", "192.168.30.200")
	with := func(f func(n *Network)) Network { n := good; f(&n); return n }

	for _, c := range []struct {
		name  string
		n     Network
		snat  *SecureNAT
		field string
		key   string
	}{
		{"mask not contiguous", with(func(n *Network) { n.Mask = ip("255.0.255.0") }), sn, "mask", "wireguard.net_mask_bad"},
		{"mask /32", with(func(n *Network) { n.Mask = ip("255.255.255.255") }), sn, "mask", "wireguard.net_mask_bad"},
		{"mask /31", with(func(n *Network) { n.Mask = ip("255.255.255.254") }), sn, "mask", "wireguard.net_mask_bad"},
		{"mask 0.0.0.0", with(func(n *Network) { n.Mask = ip("0.0.0.0") }), sn, "mask", "wireguard.net_mask_bad"},
		{"mask empty", with(func(n *Network) { n.Mask = netip.Addr{} }), sn, "mask", "wireguard.net_mask_bad"},
		{"gateway is the network address", with(func(n *Network) { n.Gateway = ip("192.168.30.0") }), nil, "gateway", "wireguard.net_gateway_bad"},
		{"gateway is the broadcast", with(func(n *Network) { n.Gateway = ip("192.168.30.255") }), nil, "gateway", "wireguard.net_gateway_bad"},
		{"gateway empty", with(func(n *Network) { n.Gateway = netip.Addr{} }), nil, "gateway", "wireguard.net_gateway_bad"},
		{"gateway 0.0.0.0", with(func(n *Network) { n.Gateway = ip("0.0.0.0") }), nil, "gateway", "wireguard.net_gateway_bad"},
		{"pool outside (start)", with(func(n *Network) { n.PoolStart, n.PoolEnd = ip("10.0.0.5"), ip("10.0.0.5") }), nil, "pool_start", "wireguard.net_pool_outside"},
		{"pool outside (end)", with(func(n *Network) { n.PoolEnd = ip("192.168.31.2") }), nil, "pool_end", "wireguard.net_pool_outside"},
		{"pool order", with(func(n *Network) { n.PoolStart, n.PoolEnd = ip("192.168.30.250"), ip("192.168.30.201") }), nil, "pool_end", "wireguard.net_pool_order"},
		{"pool has the gateway", with(func(n *Network) { n.PoolStart = ip("192.168.30.1") }), nil, "pool_start", "wireguard.net_pool_gateway"},
		{"pool has the network address", with(func(n *Network) { n.Gateway = ip("192.168.30.254"); n.PoolStart = ip("192.168.30.0") }), nil, "pool_start", "wireguard.net_pool_edge"},
		{"pool has the broadcast", with(func(n *Network) { n.PoolEnd = ip("192.168.30.255") }), nil, "pool_start", "wireguard.net_pool_edge"},
		{"pool touches the dhcp", with(func(n *Network) { n.PoolStart = ip("192.168.30.200") }), sn, "pool_start", "wireguard.net_pool_dhcp"},
		{"pool has the virtual host", with(func(n *Network) { n.Gateway = ip("192.168.30.254") }), &SecureNAT{Host: ip("192.168.30.220"), Mask: ip("255.255.255.0")}, "pool_start", "wireguard.net_pool_host"},
		{"pool empty", with(func(n *Network) { n.PoolStart, n.PoolEnd = netip.Addr{}, netip.Addr{} }), nil, "pool_start", "wireguard.net_pool_missing"},
		{"pool start only", with(func(n *Network) { n.PoolEnd = netip.Addr{} }), nil, "pool_end", "wireguard.net_pool_missing"},
		{"pool end only", with(func(n *Network) { n.PoolStart = netip.Addr{} }), nil, "pool_start", "wireguard.net_pool_missing"},
	} {
		fields, _ := ValidateNetwork(c.n, Network{}, c.snat, nil)
		if fields[c.field] != c.key {
			t.Errorf("%s: fields = %v, want %s = %s", c.name, fields, c.field, c.key)
		}
	}

	if fields, outside := ValidateNetwork(good, Network{}, sn, nil); len(fields) != 0 || len(outside) != 0 {
		t.Errorf("good network: %v %v", fields, outside)
	}
	// The pool may touch nothing of SecureNAT when its DHCP is off.
	off := snat30(false, "192.168.30.10", "192.168.30.200")
	if fields, _ := ValidateNetwork(with(func(n *Network) { n.PoolStart = ip("192.168.30.150") }), Network{}, off, nil); len(fields) != 0 {
		t.Errorf("dhcp off: %v", fields)
	}

	// A bad mask: only its error, no check that needs the network.
	bad := with(func(n *Network) { n.Mask = ip("255.0.255.0"); n.PoolStart, n.PoolEnd = ip("10.0.0.5"), ip("10.0.0.6") })
	if fields, _ := ValidateNetwork(bad, Network{}, nil, nil); len(fields) != 1 || fields["mask"] == "" {
		t.Errorf("bad mask: %v", fields)
	}
}

func TestValidateNetworkAssigned(t *testing.T) {
	old := Network{Gateway: ip("192.168.30.1"), Mask: ip("255.255.255.0"),
		PoolStart: ip("192.168.30.201"), PoolEnd: ip("192.168.30.250")}
	n := old
	n.PoolStart, n.PoolEnd = ip("192.168.30.220"), ip("192.168.30.250")
	assigned := map[string]netip.Addr{
		"k3": ip("192.168.30.202"), // old pool, outside the new one
		"k1": ip("192.168.30.201"), // old pool, outside the new one
		"k2": ip("192.168.30.230"), // inside the new one
		"k4": ip("192.168.30.50"),  // outside the old pool (registered by hand): does not count
	}
	fields, outside := ValidateNetwork(n, old, nil, assigned)
	if !slices.Equal(outside, []string{"k1", "k3"}) {
		t.Errorf("outside = %v", outside)
	}
	if fields["pool_start"] != "wireguard.net_pool_assigned" {
		t.Errorf("fields = %v", fields)
	}

	// Only k4 is out of the old pool: nothing to report.
	fields, outside = ValidateNetwork(n, old, nil, map[string]netip.Addr{"k4": ip("192.168.30.50")})
	if len(fields) != 0 || len(outside) != 0 {
		t.Errorf("outside the old pool: %v %v", fields, outside)
	}
	// No old pool: nothing counts.
	fields, outside = ValidateNetwork(n, Network{}, nil, assigned)
	if len(fields) != 0 || len(outside) != 0 {
		t.Errorf("no old pool: %v %v", fields, outside)
	}
}

// Item 7 of the final review: a registered address outside the old pool
// (Register address) that the new gateway and mask leave outside the network
// is a warning, not an error.
func TestOutsideNetwork(t *testing.T) {
	old := Network{Gateway: ip("192.168.30.1"), Mask: ip("255.255.255.0"),
		PoolStart: ip("192.168.30.201"), PoolEnd: ip("192.168.30.250")}
	assigned := map[string]netip.Addr{
		"k3": ip("192.168.30.50"),  // outside the old pool, outside the new network
		"k1": ip("192.168.30.60"),  // outside the old pool, outside the new network
		"k2": ip("192.168.30.210"), // in the old pool: ValidateNetwork's error
		"k4": ip("10.9.0.7"),       // outside the old pool, inside the new network
	}
	n := Network{Gateway: ip("10.9.0.1"), Mask: ip("255.255.0.0"), PoolStart: ip("10.9.0.10"), PoolEnd: ip("10.9.0.20")}
	if got := OutsideNetwork(n, old, assigned); !slices.Equal(got, []string{"k1", "k3"}) {
		t.Errorf("OutsideNetwork = %v", got)
	}
	// No old pool: every address counts.
	if got := OutsideNetwork(n, Network{}, assigned); !slices.Equal(got, []string{"k1", "k2", "k3"}) {
		t.Errorf("no old pool: %v", got)
	}
	// The same network: nothing.
	if got := OutsideNetwork(old, old, assigned); len(got) != 1 || got[0] != "k4" {
		t.Errorf("same network: %v", got)
	}
	// No network (a bad mask): nothing, the mask has its error.
	if got := OutsideNetwork(Network{Gateway: ip("10.9.0.1"), Mask: ip("255.0.255.0")}, old, assigned); got != nil {
		t.Errorf("no network: %v", got)
	}
}

func TestNetworkWarnings(t *testing.T) {
	sn := snat30(true, "192.168.30.10", "192.168.30.200")
	withSNAT := Exit{SecureNAT: true}
	n := Network{Gateway: ip("192.168.30.1"), Mask: ip("255.255.255.0")}
	if w := NetworkWarnings(n, sn, withSNAT); len(w) != 0 {
		t.Errorf("same: %v", w)
	}
	n.Gateway = ip("192.168.30.254")
	if w := NetworkWarnings(n, sn, withSNAT); !slices.Equal(w, []string{"wireguard.net_warn_gateway"}) {
		t.Errorf("gateway: %v", w)
	}
	n = Network{Gateway: ip("192.168.30.1"), Mask: ip("255.255.0.0")}
	if w := NetworkWarnings(n, sn, withSNAT); !slices.Equal(w, []string{"wireguard.net_warn_gateway"}) {
		t.Errorf("mask: %v", w)
	}
	bridge := Exit{Bridges: 1}
	if w := NetworkWarnings(Network{Gateway: ip("10.0.0.254"), Mask: ip("255.0.0.0")}, nil, bridge); len(w) != 0 {
		t.Errorf("no SecureNAT: %v", w)
	}

	factory := Network{Gateway: ip("192.168.30.1"), Mask: ip("255.255.255.0")}
	l3 := Exit{L3: []netip.Prefix{netip.MustParsePrefix("192.168.30.1/24")}}
	for _, c := range []struct {
		name string
		n    Network
		snat *SecureNAT
		exit Exit
		want []string
	}{
		{"no exit", Network{Gateway: ip("10.0.0.1"), Mask: ip("255.0.0.0")}, nil, Exit{}, []string{"wireguard.net_warn_no_exit"}},
		{"no exit, factory gateway", factory, nil, Exit{}, []string{"wireguard.net_warn_no_exit"}},
		{"bridge, factory gateway", factory, nil, bridge, []string{"wireguard.net_warn_factory"}},
		{"cascade, factory gateway", factory, nil, Exit{Cascades: 1}, []string{"wireguard.net_warn_factory"}},
		{"bridge, factory gateway, other mask", Network{Gateway: ip("192.168.30.1"), Mask: ip("255.255.0.0")}, nil, bridge, nil},
		{"bridge, another gateway", Network{Gateway: ip("192.168.1.1"), Mask: ip("255.255.255.0")}, nil, bridge, nil},
		{"SecureNAT on, another gateway", Network{Gateway: ip("192.168.1.1"), Mask: ip("255.255.255.0")}, sn, Exit{SecureNAT: true, Bridges: 1}, []string{"wireguard.net_warn_gateway"}},
		{"SecureNAT on, factory gateway", factory, sn, Exit{SecureNAT: true, Bridges: 1}, nil},
		{"Layer 3, factory gateway", factory, nil, l3, nil},
		{"Layer 3 and bridge, factory gateway", factory, nil, Exit{Bridges: 1, L3: l3.L3}, nil},
	} {
		if w := NetworkWarnings(c.n, c.snat, c.exit); !slices.Equal(w, c.want) {
			t.Errorf("%s: %v, want %v", c.name, w, c.want)
		}
	}
}

func TestPoolTouchesDHCP(t *testing.T) {
	sn := snat30(true, "192.168.30.10", "192.168.30.200")
	for _, c := range []struct {
		name       string
		start, end string
		snat       *SecureNAT
		want       bool
	}{
		{"partial overlap, end", "192.168.30.150", "192.168.30.210", sn, true},
		{"partial overlap, start", "192.168.30.5", "192.168.30.10", sn, true},
		{"pool holds the range", "192.168.30.2", "192.168.30.250", sn, true},
		{"inside the range", "192.168.30.50", "192.168.30.60", sn, true},
		{"adjacent after", "192.168.30.201", "192.168.30.250", sn, false},
		{"adjacent before", "192.168.30.2", "192.168.30.9", sn, false},
		{"no SecureNAT", "192.168.30.50", "192.168.30.60", nil, false},
		{"dhcp off", "192.168.30.50", "192.168.30.60", snat30(false, "192.168.30.10", "192.168.30.200"), false},
	} {
		if got := PoolTouchesDHCP(ip(c.start), ip(c.end), c.snat); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestNoteIPv4(t *testing.T) {
	for _, c := range []struct {
		note, want string // want "" = no address
	}{
		{"IPv4:192.168.30.5", "192.168.30.5"},
		{"ufficio ipv4: 192.168.30.5/24", "192.168.30.5"},
		{"x IPV4:192.168.30.5,altro", "192.168.30.5"},
		{"IPv4:  192.168.30.5 (pc)", "192.168.30.5"},
		{"İ IPv4:192.168.30.5", "192.168.30.5"}, // a letter whose lower case is longer
		{"IPv4:", ""},
		{"IPv4:abc", ""},
		{"IPv4:192.168.30", ""},
		{"nessuna", ""},
		{"", ""},
	} {
		got, ok := NoteIPv4(c.note)
		if c.want == "" {
			if ok {
				t.Errorf("%q: got %v, want none", c.note, got)
			}
			continue
		}
		if !ok || got != ip(c.want) {
			t.Errorf("%q: got %v %v, want %s", c.note, got, ok, c.want)
		}
	}
}
