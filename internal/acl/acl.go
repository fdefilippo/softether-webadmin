// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package acl holds the pure logic the panel needs about the rules of the
// Access List of a Virtual Hub: the fingerprint of a list, the corrections the
// server applies to a rule it receives, the comparison of two lists and a
// summary of a rule. It does not talk to the server and does not know the web
// layer or the catalogs: the summary returns catalog keys and their arguments.
package acl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// Limits of AddAccessListEx (HUB_ACCESSLIST_*_MAX).
const (
	delayMax  = 10000
	jitterMax = 100
	lossMax   = 100
)

// The Admin Options that make the server change a rule it receives, in silence.
const (
	optSimulation  = "no_delay_jitter_packet_loss"
	optIncludeFile = "no_access_list_include_file"
)

// mustMarshal is json.Marshal for the plain structs of this package (strings,
// numbers and byte slices), which cannot fail.
func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic("acl: " + err.Error())
	}
	return b
}

// Ver is the fingerprint of a list as read (spec 5.2): the first 16 hex
// digits of the SHA-256 of json.Marshal(list). A nil list counts as an empty
// one.
func Ver[T rpcapi.Access | rpcapi.Ac](list []T) string {
	if list == nil {
		list = []T{}
	}
	sum := sha256.Sum256(mustMarshal(list))
	return hex.EncodeToString(sum[:])[:16]
}

// Strip says which fields the server will remove from every rule it receives
// (Admin Options no_delay_jitter_packet_loss, no_access_list_include_file).
type Strip struct{ NoSimulation, NoIncludeFile bool }

// isIncludeName reports whether a user name names a group file
// (ACCESS_LIST_INCLUDED_PREFIX or ACCESS_LIST_EXCLUDED_PREFIX, compared without
// regard to case).
func isIncludeName(s string) bool {
	s = strings.ToLower(s)
	return strings.HasPrefix(s, "include:") || strings.HasPrefix(s, "exclude:")
}

// simpleUsername is MakeSimpleUsernameRemoveNtDomain: a name that is not an
// include: or exclude: one loses the "@domain" part and then the "DOMAIN\" part.
func simpleUsername(s string) string {
	if s == "" || isIncludeName(s) {
		return s
	}
	s, _, _ = strings.Cut(s, "@")
	if parts := strings.Split(s, `\`); len(parts) >= 2 {
		return parts[1]
	}
	return s
}

// Normalize applies to one rule the corrections of the server (spec 3.5) and
// of s. The rule passed is not modified.
func Normalize(a rpcapi.Access, s Strip) rpcapi.Access {
	if s.NoSimulation {
		a.Delay, a.Jitter, a.Loss = 0, 0, 0
	}
	if s.NoIncludeFile {
		if isIncludeName(a.SrcUsername) {
			a.SrcUsername = ""
		}
		if isIncludeName(a.DestUsername) {
			a.DestUsername = ""
		}
	}
	a.SrcUsername = simpleUsername(a.SrcUsername)
	a.DestUsername = simpleUsername(a.DestUsername)
	if a.SrcPortStart != 0 {
		a.SrcPortEnd = max(a.SrcPortEnd, a.SrcPortStart)
	}
	if a.DestPortStart != 0 {
		a.DestPortEnd = max(a.DestPortEnd, a.DestPortStart)
	}
	a.Delay = min(a.Delay, delayMax)
	a.Jitter = min(a.Jitter, jitterMax)
	a.Loss = min(a.Loss, lossMax)
	return a
}

// fill returns b as exactly n bytes: zero-filled at the end if shorter, cut if
// longer. It never shares memory with b.
func fill(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out, b)
	return out
}

// Sentinels that the server sends in the IPv4 fields of an IPv6 rule
// (OutRpcAccessEx: 0xFDFFFFDF, 0xFFFFFFFF). PackAddIp32 writes the UINT in
// memory order (UINTToIP), so on the little-endian servers 0xFDFFFFDF reads
// 223.255.255.253, as seen live on 5.2.5189 and 4.42.
const (
	v6RuleV4Addr = "223.255.255.253"
	v6RuleV4Mask = "255.255.255.255"
)

// ReadForm returns the rule as the server returns it on a read
// (OutRpcAccessEx, Cedar/Admin.c): the four MAC fields are always 6 bytes and the
// four IPv6 fields always 16 bytes, zero-filled; on an IPv6 rule the IPv4 fields
// are the sentinels 223.255.255.253 and 255.255.255.255, on an IPv4 rule the
// IPv6 fields are zero and an empty IPv4 field is "0.0.0.0". Id is kept. The
// rule passed is not modified.
func ReadForm(a rpcapi.Access) rpcapi.Access {
	a.SrcMacAddress, a.SrcMacMask = fill(a.SrcMacAddress, 6), fill(a.SrcMacMask, 6)
	a.DstMacAddress, a.DstMacMask = fill(a.DstMacAddress, 6), fill(a.DstMacMask, 6)
	if a.IsIPv6 {
		a.SrcIpAddress, a.SrcSubnetMask = v6RuleV4Addr, v6RuleV4Mask
		a.DestIpAddress, a.DestSubnetMask = v6RuleV4Addr, v6RuleV4Mask
		a.SrcIpAddress6, a.SrcSubnetMask6 = fill(a.SrcIpAddress6, 16), fill(a.SrcSubnetMask6, 16)
		a.DestIpAddress6, a.DestSubnetMask6 = fill(a.DestIpAddress6, 16), fill(a.DestSubnetMask6, 16)
		return a
	}
	for _, f := range []*string{&a.SrcIpAddress, &a.SrcSubnetMask, &a.DestIpAddress, &a.DestSubnetMask} {
		if *f == "" {
			*f = "0.0.0.0"
		}
	}
	a.SrcIpAddress6, a.SrcSubnetMask6 = fill(nil, 16), fill(nil, 16)
	a.DestIpAddress6, a.DestSubnetMask6 = fill(nil, 16), fill(nil, 16)
	return a
}

// accessKey is the JSON of a rule in the form the server stores and reads it
// back (Normalize with no Strip, then ReadForm), with Id = 0.
func accessKey(a rpcapi.Access) string {
	a = ReadForm(Normalize(a, Strip{}))
	a.Id = 0
	return string(mustMarshal(a))
}

// acKey is the JSON of an entry with Id = 0 and, for a host entry (Masked
// false), no mask: the server always sends SubnetMask but reads it only for a
// network entry (InRpcAcList, OutRpcAcList), so a host entry written with ""
// reads back with a zero mask.
func acKey(a rpcapi.Ac) string {
	a.Id = 0
	if !a.Masked {
		a.SubnetMask = ""
	}
	return string(mustMarshal(a))
}

// sameMultiset reports whether two lists of keys hold the same keys with the
// same counts.
func sameMultiset(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func keys[T any](list []T, key func(T) string) []string {
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = key(x)
	}
	return out
}

// Same reports whether two lists hold the same rules, ignoring Id and order
// (a multiset compare of the JSON of each rule, normalized and in the form of
// ReadForm, with Id = 0).
//
// The server applies the Admin Option strips before it stores a rule, so the
// caller must pass the wanted list through Normalize(a, strip) first; Same
// itself applies only the corrections that do not depend on the Admin Options.
func Same(a, b []rpcapi.Access) bool {
	return sameMultiset(keys(a, accessKey), keys(b, accessKey))
}

// SameAC is Same for the Source IP Address Limit List; the mask of a host
// entry is ignored.
func SameAC(a, b []rpcapi.Ac) bool {
	return sameMultiset(keys(a, acKey), keys(b, acKey))
}

// Loss is a rule of a list that the server would change on a rewrite.
type Loss struct {
	ID     uint32
	Fields []string // closed set: "simulation", "src_user", "dst_user"
	Option string   // the Admin Option responsible
}

// Losses lists the rules the server would change in silence because of s, one
// Loss for every rule and Admin Option: simulation (delay, jitter and loss
// different from 0) for no_delay_jitter_packet_loss, then the user names that
// start with include: or exclude: for no_access_list_include_file. It returns
// nil when nothing would change.
func Losses(list []rpcapi.Access, s Strip) []Loss {
	var out []Loss
	for _, a := range list {
		if s.NoSimulation && (a.Delay != 0 || a.Jitter != 0 || a.Loss != 0) {
			out = append(out, Loss{ID: a.Id, Fields: []string{"simulation"}, Option: optSimulation})
		}
		if s.NoIncludeFile {
			var f []string
			if isIncludeName(a.SrcUsername) {
				f = append(f, "src_user")
			}
			if isIncludeName(a.DestUsername) {
				f = append(f, "dst_user")
			}
			if f != nil {
				out = append(out, Loss{ID: a.Id, Fields: f, Option: optIncludeFile})
			}
		}
	}
	return out
}

// Part is one piece of the summary of a rule: a catalog key and its args.
type Part struct {
	Key  string
	Args []any
}

// IsIPv6 says whether the rule is an IPv6 one.
func IsIPv6(a rpcapi.Access) bool { return a.IsIPv6 }

// protoNames are the names GetAccessListStr gives to the protocol numbers.
var protoNames = map[rpcapi.IpProtocolNumber]string{
	1: "ICMPv4", 3: "GGP", 6: "TCP", 8: "EGP", 12: "PUP", 17: "UDP",
	20: "HMP", 22: "XNS-IDP", 27: "RDP", 58: "ICMPv6", 66: "RVD",
}

// v4Net writes an IPv4 address and mask as "address/prefix" if the mask is
// contiguous, otherwise as "address/mask".
func v4Net(addr, mask string) string {
	if addr == "" {
		addr = "0.0.0.0"
	}
	if mask == "" {
		mask = "0.0.0.0"
	}
	m, err := netip.ParseAddr(mask)
	if err != nil || !m.Is4() {
		return addr + "/" + mask
	}
	b := m.As4()
	if n, ok := prefixLen(b[:]); ok {
		return addr + "/" + strconv.Itoa(n)
	}
	return addr + "/" + mask
}

// prefixLen returns the number of leading one bits of mask and whether the mask
// is contiguous (ones followed only by zeros).
func prefixLen(mask []byte) (int, bool) {
	n, zero := 0, false
	for _, b := range mask {
		for i := 7; i >= 0; i-- {
			switch {
			case b&(1<<i) != 0 && zero:
				return 0, false
			case b&(1<<i) != 0:
				n++
			default:
				zero = true
			}
		}
	}
	return n, true
}

func zeroBytes(b []byte) bool {
	return !slices.ContainsFunc(b, func(x byte) bool { return x != 0 })
}

func zeroIPv4(s string) bool { return s == "" || s == "0.0.0.0" }

// v6Net writes an IPv6 address and mask, both 16 bytes, as "address/prefix" or
// "address/mask". ok is false if one of them is not 16 bytes long.
func v6Net(addr, mask []byte) (string, bool) {
	a, ok1 := netip.AddrFromSlice(addr)
	m, ok2 := netip.AddrFromSlice(mask)
	if !ok1 || !ok2 || len(addr) != 16 || len(mask) != 16 {
		return "", false
	}
	if n, ok := prefixLen(mask); ok {
		return a.String() + "/" + strconv.Itoa(n), true
	}
	return a.String() + "/" + m.String(), true
}

// macStr is MacToStr: upper case hex pairs joined by "-".
func macStr(b []byte) string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02X", x)
	}
	return strings.Join(parts, "-")
}

func portStr(start, end uint32) string {
	if end == start {
		return strconv.FormatUint(uint64(start), 10)
	}
	return fmt.Sprintf("%d-%d", start, end)
}

// Summary describes a rule as a list of catalog keys with their arguments,
// following GetAccessListStr (Cedar/Hub.c) for the fields that appear and their
// order: addresses, protocol, ports, user names, MAC addresses, TCP state, then
// delay, jitter and loss (only for a Pass rule) and the redirect URL. A rule
// with no field set gives the single part hubacl.sum_all. All the args are
// strings.
func Summary(a rpcapi.Access) []Part {
	var out []Part
	add := func(key string, args ...any) { out = append(out, Part{Key: key, Args: args}) }
	if !a.IsIPv6 {
		if !zeroIPv4(a.SrcIpAddress) || !zeroIPv4(a.SrcSubnetMask) {
			add("hubacl.sum_src", v4Net(a.SrcIpAddress, a.SrcSubnetMask))
		}
		if !zeroIPv4(a.DestIpAddress) || !zeroIPv4(a.DestSubnetMask) {
			add("hubacl.sum_dst", v4Net(a.DestIpAddress, a.DestSubnetMask))
		}
	} else {
		if !zeroBytes(a.SrcIpAddress6) || !zeroBytes(a.SrcSubnetMask6) {
			if s, ok := v6Net(a.SrcIpAddress6, a.SrcSubnetMask6); ok {
				add("hubacl.sum_src", s)
			}
		}
		if !zeroBytes(a.DestIpAddress6) || !zeroBytes(a.DestSubnetMask6) {
			if s, ok := v6Net(a.DestIpAddress6, a.DestSubnetMask6); ok {
				add("hubacl.sum_dst", s)
			}
		}
	}
	if a.Protocol != 0 {
		name, ok := protoNames[a.Protocol]
		if !ok {
			name = strconv.FormatUint(uint64(a.Protocol), 10)
		}
		add("hubacl.sum_proto", name)
	}
	if a.SrcPortStart != 0 {
		add("hubacl.sum_src_port", portStr(a.SrcPortStart, a.SrcPortEnd))
	}
	if a.DestPortStart != 0 {
		add("hubacl.sum_dst_port", portStr(a.DestPortStart, a.DestPortEnd))
	}
	if a.SrcUsername != "" {
		add("hubacl.sum_src_user", a.SrcUsername)
	}
	if a.DestUsername != "" {
		add("hubacl.sum_dst_user", a.DestUsername)
	}
	if a.CheckSrcMac {
		add("hubacl.sum_src_mac", macStr(a.SrcMacAddress)+"/"+macStr(a.SrcMacMask))
	}
	if a.CheckDstMac {
		add("hubacl.sum_dst_mac", macStr(a.DstMacAddress)+"/"+macStr(a.DstMacMask))
	}
	if a.CheckTcpState {
		if a.Established {
			add("hubacl.sum_tcp_established")
		} else {
			add("hubacl.sum_tcp_unestablished")
		}
	}
	if !a.Discard {
		if a.Delay >= 1 {
			add("hubacl.sum_delay", strconv.FormatUint(uint64(a.Delay), 10))
		}
		if a.Jitter >= 1 {
			add("hubacl.sum_jitter", strconv.FormatUint(uint64(a.Jitter), 10))
		}
		if a.Loss >= 1 {
			add("hubacl.sum_loss", strconv.FormatUint(uint64(a.Loss), 10))
		}
	}
	if a.RedirectUrl != "" {
		add("hubacl.sum_redirect", a.RedirectUrl)
	}
	if len(out) == 0 {
		return []Part{{Key: "hubacl.sum_all"}}
	}
	return out
}
