// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package snat holds the pure logic the panel needs about the SecureNAT
// settings of a Virtual Hub: the canonical form and fingerprint of the
// settings, the reading of the static route table the way the server reads it,
// and the form (values, validation, the settings to send). It does not talk to
// the server and does not know the web layer or the catalogs: errors are
// catalog keys.
package snat

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// Limits of the static route table (MAX_DHCP_CLASSLESS_ROUTE_ENTRIES and
// MAX_DHCP_CLASSLESS_ROUTE_TABLE_STR_SIZE).
const (
	MaxRoutes     = 64
	MaxRoutesSize = 3200 // bytes of the normalized string, NUL excluded
)

// canonAddr makes every empty address ("", "0.0.0.0", "::") "0.0.0.0"; any
// other text is left as it is.
func canonAddr(s string) string {
	if s == "" {
		return "0.0.0.0"
	}
	if a, err := netip.ParseAddr(s); err == nil && a.IsUnspecified() {
		return "0.0.0.0"
	}
	return s
}

// Canonical is o as the panel compares it: RpcHubName empty,
// ApplyDhcpPushRoutes true, every empty address ("", "0.0.0.0", "::") as
// "0.0.0.0", the routes in the server's normalized form when they parse
// (left as they are otherwise).
func Canonical(o rpcapi.VhOption) rpcapi.VhOption {
	o.RpcHubName = ""
	o.ApplyDhcpPushRoutes = true
	o.MacAddress = slices.Clone(o.MacAddress)
	for _, p := range []*string{&o.Ip, &o.Mask, &o.DhcpLeaseIPStart, &o.DhcpLeaseIPEnd,
		&o.DhcpSubnetMask, &o.DhcpGatewayAddress, &o.DhcpDnsServerAddress, &o.DhcpDnsServerAddress2} {
		*p = canonAddr(*p)
	}
	if n, ok := NormalizeRoutes(o.DhcpPushRoutes); ok {
		o.DhcpPushRoutes = n
	}
	return o
}

// Ver is the fingerprint of the settings as read (spec 5.5): the first 16
// hex digits of the SHA-256 of json.Marshal(Canonical(o)).
func Ver(o rpcapi.VhOption) string {
	b, err := json.Marshal(Canonical(o))
	if err != nil { // plain strings, numbers and bytes: cannot happen
		panic("snat: " + err.Error())
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}

// Same reports whether a and b are the same settings once canonical.
func Same(a, b rpcapi.VhOption) bool {
	return Ver(a) == Ver(b)
}

// Changed are the groups whose fields differ between old and next, once
// canonical, in the order host, nat, dhcp, routes, log (spec 5.7).
func Changed(old, next rpcapi.VhOption) []string {
	a, b := Canonical(old), Canonical(next)
	var out []string
	if !slices.Equal(a.MacAddress, b.MacAddress) || a.Ip != b.Ip || a.Mask != b.Mask {
		out = append(out, "host")
	}
	if a.UseNat != b.UseNat || a.Mtu != b.Mtu || a.NatTcpTimeout != b.NatTcpTimeout || a.NatUdpTimeout != b.NatUdpTimeout {
		out = append(out, "nat")
	}
	if a.UseDhcp != b.UseDhcp || a.DhcpLeaseIPStart != b.DhcpLeaseIPStart || a.DhcpLeaseIPEnd != b.DhcpLeaseIPEnd ||
		a.DhcpSubnetMask != b.DhcpSubnetMask || a.DhcpExpireTimeSpan != b.DhcpExpireTimeSpan ||
		a.DhcpGatewayAddress != b.DhcpGatewayAddress || a.DhcpDnsServerAddress != b.DhcpDnsServerAddress ||
		a.DhcpDnsServerAddress2 != b.DhcpDnsServerAddress2 || a.DhcpDomainName != b.DhcpDomainName {
		out = append(out, "dhcp")
	}
	if a.DhcpPushRoutes != b.DhcpPushRoutes {
		out = append(out, "routes")
	}
	if a.SaveLog != b.SaveLog {
		out = append(out, "log")
	}
	return out
}

// routeSeps are the separators of the entries of a route table
// (ParseTokenWithoutNullStr with the default separators).
const routeSeps = " ,\t\r\n"

// splitTokens splits s on any of seps and drops the empty tokens, as the
// server's ParseTokenWithoutNullStr does.
func splitTokens(s, seps string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(seps, r) })
}

// v4 reads an IPv4 address in dotted form.
func v4(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.Is4()
}

// maskBits reports the mask as a prefix length when it is contiguous (the
// bits set are a prefix); 0.0.0.0 is the prefix 0.
func maskBits(m netip.Addr) (int, bool) {
	b := m.As4()
	x := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	inv := ^x
	if inv&(inv+1) != 0 {
		return 0, false
	}
	n := 0
	for ; x&0x80000000 != 0; x <<= 1 {
		n++
	}
	return n, true
}

// prefixMask4 is the IPv4 mask of n bits.
func prefixMask4(n int) netip.Addr {
	var b [4]byte
	for i := range n {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

// parseRoute reads one "network/mask/gateway" entry as ParseClasslessRouteStr
// does and returns it in the normalized form.
func parseRoute(s string) (string, bool) {
	p := splitTokens(s, "/")
	if len(p) != 3 {
		return "", false
	}
	nw, ok := v4(p[0])
	if !ok {
		return "", false
	}
	var mask netip.Addr
	if m, ok := v4(p[1]); ok {
		mask = m
	} else if n, err := strconv.ParseUint(p[1], 10, 8); err == nil && n <= 32 {
		mask = prefixMask4(int(n))
	} else {
		return "", false
	}
	if _, ok := maskBits(mask); !ok {
		return "", false
	}
	gw, ok := v4(p[2])
	if !ok {
		return "", false
	}
	n4, m4 := nw.As4(), mask.As4()
	for i := range n4 {
		n4[i] &= m4[i]
	}
	return netip.AddrFrom4(n4).String() + "/" + mask.String() + "/" + gw.String(), true
}

// NormalizeRoutes reads a route table as ParseClasslessRouteTableStr does
// (entries split by commas, spaces, tabs and new lines; each
// "network/mask/gateway" with a dotted or prefix mask, IPv4 only; network
// ANDed with the mask) and builds it as BuildClasslessRouteTableStr does
// ("a.b.c.d/m.m.m.m/g.g.g.g" joined by ", "). ok is false for a syntax error
// or more than MaxRoutes entries; the empty table is "" and ok.
func NormalizeRoutes(s string) (norm string, ok bool) {
	entries := splitTokens(s, routeSeps)
	if len(entries) > MaxRoutes {
		return "", false
	}
	out := make([]string, len(entries))
	for i, e := range entries {
		r, ok := parseRoute(e)
		if !ok {
			return "", false
		}
		out[i] = r
	}
	return strings.Join(out, ", "), true
}
