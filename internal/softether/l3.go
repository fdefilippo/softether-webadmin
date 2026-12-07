// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// Reasons the Virtual Layer 3 Switch address checks reject a value. The server
// accepts addresses that cannot work (a /32 interface, a gateway that is the
// network address), so the web UI refuses them first (spec 5.5, 5.6, 5.10).
var (
	ErrL3IP              = errors.New("softether: not a dotted IPv4 address")
	ErrL3Mask            = errors.New("softether: not a valid subnet mask")
	ErrL3MaskRange       = errors.New("softether: interface mask must be between /1 and /30")
	ErrL3NotUnicast      = errors.New("softether: address is not a unicast address")
	ErrL3NetworkAddr     = errors.New("softether: address is the network address")
	ErrL3Broadcast       = errors.New("softether: address is the broadcast address")
	ErrL3NotAligned      = errors.New("softether: network address has host bits set")
	ErrL3GatewayOutside  = errors.New("softether: gateway is not in the network of any interface")
	ErrL3GatewayReserved = errors.New("softether: gateway is an interface, network or broadcast address")
)

// ParseIPv4 parses a dotted IPv4 address, ignoring surrounding spaces. IPv6,
// IPv4-in-IPv6 forms, zones, prefixes and ambiguous leading zeros (netip
// rejects "010.1.0.1") give ErrL3IP.
func ParseIPv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return netip.Addr{}, ErrL3IP
	}
	return a, nil
}

// ParseMask parses a subnet mask given as dotted ("255.255.255.0"), with a
// slash ("/24") or as a bit count ("24"), and returns the number of bits. A
// non-contiguous mask or a count outside 0 to 32 gives ErrL3Mask.
func ParseMask(s string) (int, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, ".") {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return 0, ErrL3Mask
		}
		b := a.As4()
		v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		inv := ^v
		if inv&(inv+1) != 0 { // the zero bits must all be at the right
			return 0, ErrL3Mask
		}
		bits := 0
		for ; v&0x80000000 != 0; v <<= 1 {
			bits++
		}
		return bits, nil
	}
	s = strings.TrimPrefix(s, "/")
	if s == "" || len(s) > 2 {
		return 0, ErrL3Mask
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, ErrL3Mask
		}
	}
	bits, _ := strconv.Atoi(s)
	if bits > 32 {
		return 0, ErrL3Mask
	}
	return bits, nil
}

// DottedMask returns the dotted form of a mask of bits ones (24 gives
// "255.255.255.0"). bits is clamped to 0 to 32.
func DottedMask(bits int) string {
	bits = max(0, min(32, bits))
	m := ^uint32(0) << (32 - bits) // a shift by 32 gives 0 in Go
	return netip.AddrFrom4([4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)}).String()
}

// l3Unicast reports whether a is usable as a host address: not in 0.0.0.0/8,
// 127.0.0.0/8 or 224.0.0.0/3 (multicast and reserved).
func l3Unicast(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	b := a.As4()[0]
	return b != 0 && b != 127 && b < 224
}

// l3Broadcast returns the last address of the network of p.
func l3Broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= ^uint32(0) >> p.Bits() // host bits; a shift by 32 gives 0
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// CheckL3Interface checks the address of a virtual interface; p is the
// interface IP with its mask bits, not masked. It must have 1 to 30 bits, be a
// unicast address and be neither the network nor the broadcast address.
func CheckL3Interface(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() {
		return ErrL3IP
	}
	if p.Bits() < 1 || p.Bits() > 30 {
		return ErrL3MaskRange
	}
	if !l3Unicast(p.Addr()) {
		return ErrL3NotUnicast
	}
	if p.Addr() == p.Masked().Addr() {
		return ErrL3NetworkAddr
	}
	if p.Addr() == l3Broadcast(p) {
		return ErrL3Broadcast
	}
	return nil
}

// CheckL3RouteNet checks the destination of a static route: the host bits must
// be zero (0.0.0.0/0 is the default route and is accepted).
func CheckL3RouteNet(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() {
		return ErrL3IP
	}
	if p.Addr() != p.Masked().Addr() {
		return ErrL3NotAligned
	}
	return nil
}

// CheckL3Gateway checks the gateway of a static route against the interfaces
// of the switch (each with its own bits). It must be a unicast address inside
// the network of at least one interface, and not the address of an interface
// nor the network or broadcast address of the network that contains it.
func CheckL3Gateway(gw netip.Addr, ifs []netip.Prefix) error {
	if !l3Unicast(gw) {
		return ErrL3NotUnicast
	}
	inside := false
	for _, p := range ifs {
		if !p.IsValid() || !p.Addr().Is4() || !p.Masked().Contains(gw) {
			continue
		}
		inside = true
		if gw == p.Addr() || gw == p.Masked().Addr() || gw == l3Broadcast(p) {
			return ErrL3GatewayReserved
		}
	}
	if !inside {
		return ErrL3GatewayOutside
	}
	return nil
}

// L3Overlap reports whether the networks of a and b (their masked prefixes)
// share any address.
func L3Overlap(a, b netip.Prefix) bool {
	return a.Masked().Overlaps(b.Masked())
}
