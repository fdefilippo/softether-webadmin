// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
)

// poolProposal is how many addresses the proposed pool has at most.
const poolProposal = 50

// IPv4FromUint32 is the IPv4 address SoftEther keeps in v (DefaultGateway,
// DefaultSubnet): the bytes of the address in network order, read as a
// little-endian number. 192.168.1.1 is 0x0101a8c0, 255.255.255.0 is 0x00ffffff.
func IPv4FromUint32(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
}

// Uint32FromIPv4 is the inverse of IPv4FromUint32. An address that is not
// IPv4 gives 0.
func Uint32FromIPv4(a netip.Addr) uint32 {
	a = a.Unmap()
	if !a.Is4() {
		return 0
	}
	b := a.As4()
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

// be is the address as an ordinary (big-endian) number, for arithmetic and
// comparisons; the address must be IPv4.
func be(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// fromBE is the inverse of be.
func fromBE(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// isV4 reports whether a is a usable IPv4 address.
func isV4(a netip.Addr) bool { return a.IsValid() && a.Is4() }

// SecureNAT is what the panel needs of the SecureNAT of a Virtual Hub. A nil
// *SecureNAT means SecureNAT is off.
type SecureNAT struct {
	Host, Mask      netip.Addr // virtual host: its address and the mask
	DHCP            bool       // the Virtual DHCP Server is on
	Start, End, DNS netip.Addr // lease range and DNS server of the DHCP
}

// Network is the network of a Virtual Hub as the WireGuard clients see it:
// the gateway and the mask the server gives to the sessions, and the pool the
// panel takes the client addresses from (both ends included).
type Network struct {
	Gateway, Mask, PoolStart, PoolEnd netip.Addr
}

// maskBits is the length of mask as a prefix, false if it is not a contiguous
// IPv4 mask.
func maskBits(mask netip.Addr) (int, bool) {
	if !isV4(mask) {
		return 0, false
	}
	inv := ^be(mask)
	if inv&(inv+1) != 0 {
		return 0, false
	}
	return bits.OnesCount32(be(mask)), true
}

// Prefix is the network of the gateway and the mask; false if either is not
// an IPv4 address or the mask is not contiguous, or is /0, /31 or /32 (no
// network for clients, as ValidateNetwork says).
func (n Network) Prefix() (netip.Prefix, bool) {
	l, ok := maskBits(n.Mask)
	if !ok || l < 1 || l > 30 || !isV4(n.Gateway) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(n.Gateway, l).Masked(), true
}

// broadcast is the last address of the prefix.
func broadcast(p netip.Prefix) netip.Addr {
	return fromBE(be(p.Addr()) | (1<<(32-p.Bits()) - 1)) // 1<<32 wraps to 0 in uint32: /0 is all ones
}

// Exit is what a Virtual Hub has that takes the traffic of its WireGuard
// clients out of the Hub: its Local Bridges and cascade connections (counted),
// the addresses of the interfaces of Virtual Layer 3 Switches on it (address
// and prefix length, the first switch by name first) and whether SecureNAT is
// on. What is configured counts, not its state at the moment.
type Exit struct {
	Bridges, Cascades int
	L3                []netip.Prefix
	SecureNAT         bool
}

// Any reports whether the Hub has an exit at all.
func (e Exit) Any() bool {
	return e.Bridges > 0 || e.Cascades > 0 || len(e.L3) > 0 || e.SecureNAT
}

// maskOf is the IPv4 mask of a prefix length of 0 to 32.
func maskOf(bits int) netip.Addr {
	if bits <= 0 {
		return netip.AddrFrom4([4]byte{})
	}
	return fromBE(^uint32(0) << (32 - min(bits, 32)))
}

// ProposeNetwork is the network to show while the Hub has no pool (spec 6.4,
// and 3.3 of the Hub exit design), in this order. With SecureNAT on: its
// virtual host as gateway, its mask, and as pool the 50 addresses after the
// end of its DHCP range, never the broadcast and never the virtual host (a
// host inside them moves the start right after it); the pool is empty when the
// DHCP is off or no address is left. Else, with an interface of a Layer 3
// Switch on the Hub (l3, the first one taken): its address and its mask, no
// pool. Else the gateway and the mask of the Hub, no pool.
func ProposeNetwork(snat *SecureNAT, l3 []netip.Prefix, hubGateway, hubMask netip.Addr) Network {
	if snat == nil {
		if len(l3) > 0 && isV4(l3[0].Addr()) {
			return Network{Gateway: l3[0].Addr(), Mask: maskOf(l3[0].Bits())}
		}
		return Network{Gateway: hubGateway, Mask: hubMask}
	}
	n := Network{Gateway: snat.Host, Mask: snat.Mask}
	pfx, ok := n.Prefix()
	if !ok || !snat.DHCP || !isV4(snat.End) || !pfx.Contains(snat.End) {
		return n
	}
	last := be(broadcast(pfx)) - 1 // the last address a pool may have
	first := be(snat.End) + 1
	pool := func(first uint32) (uint32, uint32) {
		return first, min(first+poolProposal-1, last)
	}
	f, l := pool(first)
	if isV4(snat.Host) && be(snat.Host) >= f && be(snat.Host) <= l {
		f, l = pool(be(snat.Host) + 1)
	}
	if f > l || !pfx.Contains(fromBE(f)) {
		return n
	}
	n.PoolStart, n.PoolEnd = fromBE(f), fromBE(l)
	return n
}

// setFirst sets fields[k] unless it is already set: the first error found for
// a field is the one shown.
func setFirst(fields map[string]string, k, v string) {
	if _, ok := fields[k]; !ok {
		fields[k] = v
	}
}

// ValidateNetwork checks n (spec 6.4). fields has the error, as a catalog key,
// of each of "gateway", "mask", "pool_start" and "pool_end" that is wrong.
// old is the network with the pool saved now (empty if there is none), snat
// the SecureNAT of the Hub (nil if off), assigned the address of each client
// key. outside are the keys, sorted, whose address is in the old pool and
// would be outside the new one. The checks that need the network (the pool
// inside it, without its edges and its gateway) are left out when the mask or
// the gateway is wrong: those fields carry the error.
func ValidateNetwork(n, old Network, snat *SecureNAT, assigned map[string]netip.Addr) (fields map[string]string, outside []string) {
	fields = map[string]string{}

	havePrefix := false
	var pfx netip.Prefix
	l, maskOK := maskBits(n.Mask)
	if !maskOK || l < 1 || l > 30 {
		fields["mask"] = "wireguard.net_mask_bad"
		maskOK = false
	}
	gwOK := isV4(n.Gateway) && !n.Gateway.IsUnspecified()
	if gwOK && maskOK {
		pfx = netip.PrefixFrom(n.Gateway, l).Masked()
		havePrefix = true
		if n.Gateway == pfx.Addr() || n.Gateway == broadcast(pfx) {
			fields["gateway"] = "wireguard.net_gateway_bad"
		}
	} else if !gwOK {
		fields["gateway"] = "wireguard.net_gateway_bad"
	}

	startOK, endOK := isV4(n.PoolStart), isV4(n.PoolEnd)
	if !startOK {
		fields["pool_start"] = "wireguard.net_pool_missing"
	}
	if !endOK && startOK {
		fields["pool_end"] = "wireguard.net_pool_missing"
	}
	if !startOK || !endOK {
		return fields, nil
	}

	if havePrefix {
		if !pfx.Contains(n.PoolStart) {
			fields["pool_start"] = "wireguard.net_pool_outside"
		}
		if !pfx.Contains(n.PoolEnd) {
			fields["pool_end"] = "wireguard.net_pool_outside"
		}
	}
	if n.PoolStart.Compare(n.PoolEnd) > 0 {
		setFirst(fields, "pool_end", "wireguard.net_pool_order")
		return fields, nil
	}

	in := func(a netip.Addr) bool {
		return isV4(a) && a.Compare(n.PoolStart) >= 0 && a.Compare(n.PoolEnd) <= 0
	}
	if gwOK && in(n.Gateway) {
		setFirst(fields, "pool_start", "wireguard.net_pool_gateway")
	}
	if havePrefix && (in(pfx.Addr()) || in(broadcast(pfx))) {
		setFirst(fields, "pool_start", "wireguard.net_pool_edge")
	}
	if PoolTouchesDHCP(n.PoolStart, n.PoolEnd, snat) {
		setFirst(fields, "pool_start", "wireguard.net_pool_dhcp")
	}
	if snat != nil && in(snat.Host) {
		setFirst(fields, "pool_start", "wireguard.net_pool_host")
	}

	inOld := func(a netip.Addr) bool {
		return isV4(old.PoolStart) && isV4(old.PoolEnd) && isV4(a) &&
			a.Compare(old.PoolStart) >= 0 && a.Compare(old.PoolEnd) <= 0
	}
	for k, a := range assigned {
		if inOld(a) && !in(a) {
			outside = append(outside, k)
		}
	}
	slices.Sort(outside)
	if len(outside) > 0 {
		setFirst(fields, "pool_start", "wireguard.net_pool_assigned")
	}
	return fields, outside
}

// OutsideNetwork are the keys of assigned, sorted, whose address is outside
// the network of the gateway and the mask of n, leaving out the addresses in
// the pool of old (ValidateNetwork's error covers those): addresses
// registered by hand outside the pool, which a new gateway or mask may leave
// outside the network. It is a warning, not an error. Nil when n makes no
// network (its mask or gateway has the error).
func OutsideNetwork(n, old Network, assigned map[string]netip.Addr) []string {
	pfx, ok := n.Prefix()
	if !ok {
		return nil
	}
	inOld := func(a netip.Addr) bool {
		return isV4(old.PoolStart) && isV4(old.PoolEnd) &&
			a.Compare(old.PoolStart) >= 0 && a.Compare(old.PoolEnd) <= 0
	}
	var out []string
	for k, a := range assigned {
		if isV4(a) && !inOld(a) && !pfx.Contains(a) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// factoryGateway and factoryMask are the network SoftEther gives every new
// Hub: 192.168.30.1/24.
var (
	factoryGateway = netip.AddrFrom4([4]byte{192, 168, 30, 1})
	factoryMask    = netip.AddrFrom4([4]byte{255, 255, 255, 0})
)

// NetworkWarnings are the warnings, as catalog keys, that do not stop the
// save, for the network n of a Hub whose SecureNAT is snat (nil when off) and
// whose exit is exit: the Hub has no exit; the Hub goes out only through a
// bridge or a cascade (no SecureNAT, no Layer 3 Switch) and n is still the
// factory 192.168.30.1/24 of SoftEther; SecureNAT is on and the gateway or the
// mask is not its own.
func NetworkWarnings(n Network, snat *SecureNAT, exit Exit) []string {
	var out []string
	if !exit.Any() {
		out = append(out, "wireguard.net_warn_no_exit")
	} else if snat == nil && !exit.SecureNAT && len(exit.L3) == 0 && n.Gateway == factoryGateway && n.Mask == factoryMask {
		out = append(out, "wireguard.net_warn_factory")
	}
	if snat != nil && (n.Gateway != snat.Host || n.Mask != snat.Mask) {
		out = append(out, "wireguard.net_warn_gateway")
	}
	return out
}

// PoolTouchesDHCP reports whether the pool start-end shares an address with
// the DHCP range of SecureNAT (false when SecureNAT or its DHCP is off).
func PoolTouchesDHCP(start, end netip.Addr, snat *SecureNAT) bool {
	if snat == nil || !snat.DHCP || !isV4(start) || !isV4(end) || !isV4(snat.Start) || !isV4(snat.End) {
		return false
	}
	return start.Compare(snat.End) <= 0 && end.Compare(snat.Start) >= 0
}

// NoteIPv4 is the address a user note gives the user, the way the server reads
// it (GetUserIPv4AddressFromUserNote32): after the first "IPv4:", in any case,
// the text trimmed, up to the first of " ,/()[]".
func NoteIPv4(note string) (netip.Addr, bool) {
	const tag = "ipv4:"
	i := strings.Index(asciiLower(note), tag)
	if i < 0 {
		return netip.Addr{}, false
	}
	s := strings.TrimSpace(note[i+len(tag):])
	if j := strings.IndexAny(s, " ,/()[]"); j >= 0 {
		s = s[:j]
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, false
	}
	return a, true
}

// asciiLower lowers the ASCII letters only, so the result has the same length
// as s and an index into it is an index into s.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
