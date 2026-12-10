// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package acl

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// Caps are the capabilities of spec 3.7 that gate fields of the form.
type Caps struct{ MAC, TCPState, Simulation, Redirect bool }

// FieldErrors maps a form field to the catalog key of its error.
type FieldErrors map[string]string

// Error makes FieldErrors an error, so that it can travel through a callback
// that returns one and be found again with errors.As. The text is fixed: the
// details are the catalog keys of the map.
func (FieldErrors) Error() string { return "acl: invalid form" }

// RuleFields are the names of the form fields, in display order.
var RuleFields = []string{"action", "active", "priority", "note",
	"src_all", "src_ip", "src_mask", "dst_all", "dst_ip", "dst_mask",
	"protocol", "protocol_number", "src_port_start", "src_port_end",
	"dst_port_start", "dst_port_end", "tcp_state", "src_user", "dst_user",
	"src_mac_check", "src_mac", "src_mac_mask", "dst_mac_check", "dst_mac", "dst_mac_mask",
	"delay", "jitter", "loss", "redirect", "redirect_url"}

// ACFields are the names of the fields of the form of a Source IP Address
// Limit List entry, in display order.
var ACFields = []string{"priority", "action", "ip", "scope", "mask"}

// textMax is the limit of the note (in characters) and of the user names and
// the redirect URL (in bytes, the size of their char buffers in ACCESS).
const textMax = 255

// The protocols of the form (SM_ACCESS_PROTO_*), "number" aside.
var protoByName = map[string]rpcapi.IpProtocolNumber{"any": 0, "tcp": 6, "udp": 17, "icmp4": 1, "icmp6": 58}

func protoName(p rpcapi.IpProtocolNumber) string {
	for name, n := range protoByName {
		if n == p {
			return name
		}
	}
	return "number"
}

// rawFields are the form fields compared and read without trimming spaces.
var rawFields = map[string]bool{"note": true, "src_user": true, "dst_user": true, "redirect_url": true}

func on(b bool) string {
	if b {
		return "on"
	}
	return ""
}

func u32(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

func portValue(n uint32) string {
	if n == 0 {
		return ""
	}
	return u32(n)
}

// portEndValue writes the end of a port range: empty when it is the start (a
// single port), since the form reads an empty end as the start; so changing
// the start alone moves the end with it.
func portEndValue(start, end uint32) string {
	if end == start {
		return ""
	}
	return portValue(end)
}

// maskValue writes a mask as a prefix length if it is contiguous, otherwise
// as an address.
func maskValue(m netip.Addr) string {
	b := m.AsSlice()
	if n, ok := prefixLen(b); ok {
		return strconv.Itoa(n)
	}
	return m.String()
}

// v4MaskValue is maskValue for an IPv4 mask held as text; text that is not
// an IPv4 address is returned as it is.
func v4MaskValue(s string) string {
	m, err := netip.ParseAddr(s)
	if err != nil || !m.Is4() {
		return s
	}
	return maskValue(m)
}

func addr16(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(fill(b, 16))) }

// addressValues writes one side ("src" or "dst") of the addresses of a rule.
func addressValues(v map[string]string, side string, ipv6 bool, ip4, mask4 string, ip6, mask6 []byte) {
	all, ip, mask := side+"_all", side+"_ip", side+"_mask"
	v[all], v[ip], v[mask] = "", "", ""
	switch {
	case ipv6 && zeroBytes(ip6) && zeroBytes(mask6), !ipv6 && zeroIPv4(ip4) && zeroIPv4(mask4):
		v[all] = "on"
	case ipv6:
		v[ip], v[mask] = addr16(ip6).String(), maskValue(addr16(mask6))
	default:
		if ip4 == "" {
			ip4 = "0.0.0.0"
		}
		if mask4 == "" {
			mask4 = "0.0.0.0"
		}
		v[ip], v[mask] = ip4, v4MaskValue(mask4)
	}
}

// macValue writes a MAC field: shown when the check is on or the bytes are
// not all zero (bytes left by a file with the check off).
func macValue(check bool, b []byte) string {
	if !check && zeroBytes(b) {
		return ""
	}
	return macStr(fill(b, 6))
}

// RuleValues are the form values that show a, for pre-filling.
func RuleValues(a rpcapi.Access) map[string]string {
	v := map[string]string{
		"action": "pass", "active": on(a.Active), "priority": u32(a.Priority), "note": a.Note,
		"protocol": protoName(a.Protocol), "protocol_number": "",
		"src_port_start": portValue(a.SrcPortStart), "src_port_end": portEndValue(a.SrcPortStart, a.SrcPortEnd),
		"dst_port_start": portValue(a.DestPortStart), "dst_port_end": portEndValue(a.DestPortStart, a.DestPortEnd),
		"tcp_state": "any", "src_user": a.SrcUsername, "dst_user": a.DestUsername,
		"src_mac_check": on(a.CheckSrcMac), "src_mac": macValue(a.CheckSrcMac, a.SrcMacAddress), "src_mac_mask": macValue(a.CheckSrcMac, a.SrcMacMask),
		"dst_mac_check": on(a.CheckDstMac), "dst_mac": macValue(a.CheckDstMac, a.DstMacAddress), "dst_mac_mask": macValue(a.CheckDstMac, a.DstMacMask),
		"delay": u32(a.Delay), "jitter": u32(a.Jitter), "loss": u32(a.Loss),
		"redirect": on(a.RedirectUrl != ""), "redirect_url": a.RedirectUrl,
	}
	if a.Discard {
		v["action"] = "discard"
	}
	if v["protocol"] == "number" {
		v["protocol_number"] = u32(uint32(a.Protocol))
	}
	if a.CheckTcpState {
		v["tcp_state"] = "unestablished"
		if a.Established {
			v["tcp_state"] = "established"
		}
	}
	addressValues(v, "src", a.IsIPv6, a.SrcIpAddress, a.SrcSubnetMask, a.SrcIpAddress6, a.SrcSubnetMask6)
	addressValues(v, "dst", a.IsIPv6, a.DestIpAddress, a.DestSubnetMask, a.DestIpAddress6, a.DestSubnetMask6)
	return v
}

// cloneAccess copies a rule without sharing its byte slices.
func cloneAccess(a rpcapi.Access) rpcapi.Access {
	for _, b := range []*[]byte{
		&a.SrcIpAddress6, &a.SrcSubnetMask6, &a.DestIpAddress6, &a.DestSubnetMask6,
		&a.SrcMacAddress, &a.SrcMacMask, &a.DstMacAddress, &a.DstMacMask,
	} {
		*b = slices.Clone(*b)
	}
	return a
}

// prefixMask returns the mask of size bytes with the first n bits set.
func prefixMask(n, size int) []byte {
	b := make([]byte, size)
	for i := range n {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return b
}

// parseMask reads a mask as a prefix length ("n" or "/n") or, with
// allowAddr, as an address of the family; an IPv4 address form may be
// non-contiguous, as in the Server Manager.
func parseMask(s string, ipv6, allowAddr bool) (netip.Addr, bool) {
	size := 4
	if ipv6 {
		size = 16
	}
	if n, err := strconv.ParseUint(strings.TrimPrefix(s, "/"), 10, 16); err == nil {
		if n > uint64(size*8) {
			return netip.Addr{}, false
		}
		m, _ := netip.AddrFromSlice(prefixMask(int(n), size))
		return m, true
	}
	if !allowAddr || strings.HasPrefix(s, "/") {
		return netip.Addr{}, false
	}
	m, err := netip.ParseAddr(s)
	if err != nil || m.Zone() != "" || m.Is4() == ipv6 {
		return netip.Addr{}, false
	}
	return m, true
}

// parseMAC reads aa-bb-cc-dd-ee-ff or aa:bb:cc:dd:ee:ff, in either case.
func parseMAC(s string) ([]byte, bool) {
	sep := ":"
	if strings.Contains(s, "-") {
		sep = "-"
	}
	parts := strings.Split(s, sep)
	if len(parts) != 6 {
		return nil, false
	}
	out := make([]byte, 0, 6)
	for _, p := range parts {
		b, err := hex.DecodeString(p)
		if len(p) != 2 || err != nil {
			return nil, false
		}
		out = append(out, b[0])
	}
	return out, true
}

// parsePriority reads a priority, 1..4294967295. key is "" when it is valid,
// otherwise the error key without its catalog prefix.
func parsePriority(s string) (n uint32, key string) {
	if s == "" {
		return 0, "err_required"
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, "err_priority"
	}
	return uint32(v), ""
}

// ruleParser holds the state of one ParseRule.
type ruleParser struct {
	form map[string]string
	oldV map[string]string // RuleValues of old, nil for a new rule
	defV map[string]string // RuleValues of an empty rule
	errs FieldErrors
}

func (p *ruleParser) get(n string) string {
	if rawFields[n] {
		return p.form[n]
	}
	return strings.TrimSpace(p.form[n])
}

func (p *ruleParser) fail(n, key string) {
	if _, ok := p.errs[n]; !ok {
		p.errs[n] = "hubacl." + key
	}
}

// unchanged reports whether the fields were submitted as RuleValues(old)
// shows them; always false for a new rule.
func (p *ruleParser) unchanged(names ...string) bool {
	if p.oldV == nil {
		return false
	}
	for _, n := range names {
		if p.get(n) != p.oldV[n] {
			return false
		}
	}
	return true
}

// inapplicable checks fields that do not apply to the submitted choices: the
// rule keeps the value it has (old's, or the empty rule's), and a field that
// differs from old's value, or for a new rule is neither empty nor the
// default, is an error.
func (p *ruleParser) inapplicable(names ...string) {
	for _, n := range names {
		v := p.get(n)
		if p.oldV != nil && v == p.oldV[n] || p.oldV == nil && (v == "" || v == p.defV[n]) {
			continue
		}
		p.fail(n, "err_not_applicable")
	}
}

// ip reads an address of the family of the rule.
func (p *ruleParser) ip(n string, ipv6 bool) (netip.Addr, bool) {
	s := p.get(n)
	if s == "" {
		p.fail(n, "err_required")
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	switch {
	case err != nil || a.Zone() != "":
		p.fail(n, "err_ip")
	case a.Is4() == ipv6:
		p.fail(n, "err_ip_family")
	default:
		return a, true
	}
	return netip.Addr{}, false
}

func (p *ruleParser) mask(n string, ipv6 bool) (netip.Addr, bool) {
	s := p.get(n)
	if s == "" {
		p.fail(n, "err_required")
		return netip.Addr{}, false
	}
	m, ok := parseMask(s, ipv6, true)
	if !ok {
		p.fail(n, "err_mask")
	}
	return m, ok
}

// address reads one side ("src" or "dst") of the addresses: "any" (all set)
// is the zero address and mask, otherwise both are required.
func (p *ruleParser) address(side string, ipv6 bool, ip4, mask4 *string, ip6, mask6 *[]byte) {
	all, ipN, maskN := side+"_all", side+"_ip", side+"_mask"
	if p.unchanged(all, ipN, maskN) {
		return
	}
	if p.get(all) == "on" {
		if ipv6 {
			*ip6, *mask6 = make([]byte, 16), make([]byte, 16)
		} else {
			*ip4, *mask4 = "0.0.0.0", "0.0.0.0"
		}
		return
	}
	a, okA := p.ip(ipN, ipv6)
	m, okM := p.mask(maskN, ipv6)
	if !okA || !okM {
		return
	}
	if ipv6 {
		*ip6, *mask6 = a.AsSlice(), m.AsSlice()
	} else {
		*ip4, *mask4 = a.String(), m.String()
	}
}

// port reads a port number, 1..65535.
func (p *ruleParser) port(n string) (uint32, bool) {
	v, err := strconv.ParseUint(p.get(n), 10, 16)
	if err != nil || v == 0 {
		p.fail(n, "err_port")
		return 0, false
	}
	return uint32(v), true
}

// ports reads one side of the port range: an empty start is no port, an
// empty end is the start.
func (p *ruleParser) ports(side string, start, end *uint32) {
	sN, eN := side+"_port_start", side+"_port_end"
	if p.unchanged(sN, eN) {
		return
	}
	if p.get(sN) == "" {
		if p.get(eN) != "" {
			p.fail(sN, "err_required")
			return
		}
		*start, *end = 0, 0
		return
	}
	s, okS := p.port(sN)
	e, okE := s, okS
	if p.get(eN) != "" {
		e, okE = p.port(eN)
	}
	if !okS || !okE {
		return
	}
	if e < s {
		p.fail(eN, "err_port_order")
		return
	}
	*start, *end = s, e
}

// mac reads one side of the MAC check: the check needs the capability, the
// address and mask apply only with the check on and are then both required.
func (p *ruleParser) mac(side string, caps Caps, check *bool, addr, mask *[]byte) {
	checkN, addrN, maskN := side+"_mac_check", side+"_mac", side+"_mac_mask"
	if !caps.MAC {
		p.inapplicable(checkN, addrN, maskN)
		return
	}
	if !p.unchanged(checkN) {
		*check = p.get(checkN) == "on"
	}
	if !*check {
		p.inapplicable(addrN, maskN)
		return
	}
	if p.unchanged(checkN, addrN, maskN) {
		return
	}
	var out [2][]byte
	ok := true
	for i, n := range []string{addrN, maskN} {
		s := p.get(n)
		if s == "" {
			p.fail(n, "err_required")
			ok = false
			continue
		}
		b, valid := parseMAC(s)
		if !valid {
			p.fail(n, "err_mac")
			ok = false
		}
		out[i] = b
	}
	if ok {
		*addr, *mask = out[0], out[1]
	}
}

// number reads delay, jitter or loss: empty is 0.
func (p *ruleParser) number(n string, max uint64, dst *uint32) {
	if p.unchanged(n) {
		return
	}
	s := p.get(n)
	if s == "" {
		*dst = 0
		return
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v > max {
		p.fail(n, "err_"+n)
		return
	}
	*dst = uint32(v)
}

func (p *ruleParser) user(n string, dst *string) {
	if p.unchanged(n) {
		return
	}
	s := strings.TrimSpace(p.get(n))
	if len(s) > textMax {
		p.fail(n, "err_user")
		return
	}
	*dst = s
}

// noteKey is the error key (without its catalog prefix) of a changed note,
// "" when it is acceptable. Text that is not UTF-8 or has a control character
// is refused, and so is a character above U+FFFF (an emoji): the server keeps
// the note as a Unicode string decoded from UTF-8 with sequences of three
// bytes at most (Utf8ToUni, Internat.c), so a 4-byte character would come
// back as garbage that takes the next byte along. The same rule as the
// message of a Hub and the texts of a user.
func noteKey(s string) string {
	switch {
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return "err_note_bad"
	case strings.ContainsFunc(s, func(r rune) bool { return r > 0xFFFF }):
		return "err_note_nonbmp"
	case utf8.RuneCountInString(s) > textMax:
		return "err_note"
	}
	return ""
}

// redirect reads the redirect: off is no URL, on needs an http:// or https://
// URL of at most 255 bytes.
func (p *ruleParser) redirect(dst *string) {
	if p.unchanged("redirect", "redirect_url") {
		return
	}
	if p.get("redirect") != "on" {
		*dst = ""
		return
	}
	s := p.get("redirect_url")
	l := strings.ToLower(s)
	switch {
	case s == "":
		p.fail("redirect_url", "err_required")
	case len(s) > textMax ||
		!(strings.HasPrefix(l, "http://") && len(s) > len("http://") ||
			strings.HasPrefix(l, "https://") && len(s) > len("https://")):
		p.fail("redirect_url", "err_url")
	default:
		*dst = s
	}
}

// ParseRule reads the form of a rule. old is the rule as read (nil for a
// new one) and ipv6 its type. Fields that do not apply to
// the submitted choices keep old's value when submitted unchanged (spec 5.5).
//
// A field submitted as RuleValues(*old) shows it keeps old's value as it is,
// raw bytes included, even if it would not pass the checks: the form never
// rejects or clears a value the user did not change. Id and the fields the
// form does not show (the IPv6 bytes of an IPv4 rule, the IPv4 fields of an
// IPv6 rule) come from old; a new rule starts from ReadForm of an empty rule.
// The result does not share memory with old. On error the rule returned is
// incomplete and the FieldErrors are not nil.
//
// A rule never changes kind (spec 3.8): with old, an ipv6 different from
// old.IsIPv6 gives only the form-level error "kind" = "hubacl.err_kind" and a
// copy of old.
func ParseRule(form map[string]string, old *rpcapi.Access, ipv6 bool, caps Caps) (rpcapi.Access, FieldErrors) {
	if old != nil && old.IsIPv6 != ipv6 {
		return cloneAccess(*old), FieldErrors{"kind": "hubacl.err_kind"}
	}
	def := ReadForm(rpcapi.Access{IsIPv6: ipv6})
	r := def
	p := &ruleParser{form: form, defV: RuleValues(def), errs: FieldErrors{}}
	if old != nil {
		r = cloneAccess(*old)
		p.oldV = RuleValues(*old)
	}
	r.IsIPv6 = ipv6

	actionOK := true
	if !p.unchanged("action") {
		switch p.get("action") {
		case "pass":
			r.Discard = false
		case "discard":
			r.Discard = true
		default:
			p.fail("action", "err_action")
			actionOK = false
		}
	}
	if !p.unchanged("active") {
		r.Active = p.get("active") == "on"
	}
	if !p.unchanged("priority") {
		n, key := parsePriority(p.get("priority"))
		if key != "" {
			p.fail("priority", key)
		}
		r.Priority = n
	}
	if !p.unchanged("note") {
		s := p.get("note")
		if key := noteKey(s); key != "" {
			p.fail("note", key)
		}
		r.Note = s
	}

	p.address("src", ipv6, &r.SrcIpAddress, &r.SrcSubnetMask, &r.SrcIpAddress6, &r.SrcSubnetMask6)
	p.address("dst", ipv6, &r.DestIpAddress, &r.DestSubnetMask, &r.DestIpAddress6, &r.DestSubnetMask6)

	protoOK := true
	if !p.unchanged("protocol", "protocol_number") {
		name := p.get("protocol")
		if n, ok := protoByName[name]; ok {
			r.Protocol = n
		} else if name != "number" {
			p.fail("protocol", "err_protocol")
			protoOK = false
		} else if s := p.get("protocol_number"); s == "" {
			p.fail("protocol_number", "err_required")
			protoOK = false
		} else if n, err := strconv.ParseUint(s, 10, 8); err != nil {
			p.fail("protocol_number", "err_protocol_number")
			protoOK = false
		} else {
			r.Protocol = rpcapi.IpProtocolNumber(n)
		}
	}
	if protoOK {
		if r.Protocol == 6 || r.Protocol == 17 {
			p.ports("src", &r.SrcPortStart, &r.SrcPortEnd)
			p.ports("dst", &r.DestPortStart, &r.DestPortEnd)
		} else {
			p.inapplicable("src_port_start", "src_port_end", "dst_port_start", "dst_port_end")
		}
		if r.Protocol == 6 && caps.TCPState {
			if !p.unchanged("tcp_state") {
				switch p.get("tcp_state") {
				case "any":
					r.CheckTcpState, r.Established = false, false
				case "established":
					r.CheckTcpState, r.Established = true, true
				case "unestablished":
					r.CheckTcpState, r.Established = true, false
				default:
					p.fail("tcp_state", "err_tcp_state")
				}
			}
		} else {
			p.inapplicable("tcp_state")
		}
	}

	p.user("src_user", &r.SrcUsername)
	p.user("dst_user", &r.DestUsername)
	p.mac("src", caps, &r.CheckSrcMac, &r.SrcMacAddress, &r.SrcMacMask)
	p.mac("dst", caps, &r.CheckDstMac, &r.DstMacAddress, &r.DstMacMask)

	if actionOK {
		if !r.Discard && caps.Simulation {
			p.number("delay", delayMax, &r.Delay)
			p.number("jitter", jitterMax, &r.Jitter)
			p.number("loss", lossMax, &r.Loss)
		} else {
			p.inapplicable("delay", "jitter", "loss")
		}
		if !r.Discard && caps.Redirect {
			p.redirect(&r.RedirectUrl)
		} else {
			p.inapplicable("redirect", "redirect_url")
		}
	}

	if len(p.errs) == 0 {
		return r, nil
	}
	return r, p.errs
}

// NotApplicable lists the fields of a that the server ignores (spec 5.5,
// "Valori ignorati dal server"), as catalog keys.
//
// The keys, in this order, are the labels hubacl.src_port and hubacl.dst_port
// (ports with a protocol other than TCP/UDP, or a port end with no start),
// hubacl.tcp_state (TCP state checked with a protocol other than TCP or without
// the capability, or Established set with the check off),
// hubacl.src_mac and hubacl.dst_mac (check on without the capability, or MAC
// bytes with the check off), hubacl.delay, hubacl.jitter, hubacl.loss and
// hubacl.redirect_url (on a Discard rule or without the capability). It is nil
// when the server uses every field.
func NotApplicable(a rpcapi.Access, caps Caps) []string {
	var out []string
	add := func(cond bool, key string) {
		if cond {
			out = append(out, "hubacl."+key)
		}
	}
	tcpUDP := a.Protocol == 6 || a.Protocol == 17
	portsIgnored := func(start, end uint32) bool {
		if tcpUDP {
			return start == 0 && end != 0
		}
		return start != 0 || end != 0
	}
	add(portsIgnored(a.SrcPortStart, a.SrcPortEnd), "src_port")
	add(portsIgnored(a.DestPortStart, a.DestPortEnd), "dst_port")
	add(a.CheckTcpState && (a.Protocol != 6 || !caps.TCPState) || !a.CheckTcpState && a.Established, "tcp_state")
	macIgnored := func(check bool, addr, mask []byte) bool {
		if check {
			return !caps.MAC
		}
		return !zeroBytes(addr) || !zeroBytes(mask)
	}
	add(macIgnored(a.CheckSrcMac, a.SrcMacAddress, a.SrcMacMask), "src_mac")
	add(macIgnored(a.CheckDstMac, a.DstMacAddress, a.DstMacMask), "dst_mac")
	noSim := a.Discard || !caps.Simulation
	add(noSim && a.Delay != 0, "delay")
	add(noSim && a.Jitter != 0, "jitter")
	add(noSim && a.Loss != 0, "loss")
	add(a.RedirectUrl != "" && (a.Discard || !caps.Redirect), "redirect_url")
	return out
}

// ACValues are the form values that show a Source IP Address Limit List
// entry, for pre-filling. A mask is shown as a prefix length when it is
// contiguous.
func ACValues(a rpcapi.Ac) map[string]string {
	v := map[string]string{"priority": u32(a.Priority), "action": "allow", "ip": a.IpAddress, "scope": "host", "mask": ""}
	if a.Deny {
		v["action"] = "deny"
	}
	if a.Masked {
		v["scope"] = "net"
		v["mask"] = a.SubnetMask
		if m, err := netip.ParseAddr(a.SubnetMask); err == nil {
			v["mask"] = maskValue(m)
		}
	}
	return v
}

// ParseAC reads the form of a Source IP Address Limit List entry. A host
// entry has Masked false and an empty mask; a network entry needs a mask, a
// prefix length or an address of the family (non-contiguous too, as
// StrToMask and StrToMask6 of the Server Manager take it), stored as an
// address. ACValues writes a non-contiguous mask in address form, so an
// entry with one is saved again as it is. Addresses are stored in canonical form, an IPv4-mapped IPv6
// address as the IPv4 address. Id is left 0.
func ParseAC(form map[string]string) (rpcapi.Ac, FieldErrors) {
	errs := FieldErrors{}
	get := func(n string) string { return strings.TrimSpace(form[n]) }
	var a rpcapi.Ac

	n, key := parsePriority(get("priority"))
	if key != "" {
		errs["priority"] = "hubac." + key
	}
	a.Priority = n

	switch get("action") {
	case "allow":
	case "deny":
		a.Deny = true
	default:
		errs["action"] = "hubac.err_action"
	}

	addr, ipOK := netip.Addr{}, false
	if s := get("ip"); s == "" {
		errs["ip"] = "hubac.err_required"
	} else if ip, err := netip.ParseAddr(s); err != nil || ip.Zone() != "" {
		errs["ip"] = "hubac.err_ip"
	} else {
		// An IPv4-mapped IPv6 address (::ffff:10.0.0.1) is stored as the
		// IPv4 address, the form the server reads it back in.
		ip = ip.Unmap()
		addr, ipOK = ip, true
		a.IpAddress = ip.String()
	}

	switch get("scope") {
	case "host":
	case "net":
		a.Masked = true
		s := get("mask")
		if s == "" {
			errs["mask"] = "hubac.err_required"
			break
		}
		if !ipOK {
			break
		}
		ipv6 := !addr.Is4()
		if m, ok := parseMask(s, ipv6, true); ok {
			a.SubnetMask = m.String()
		} else {
			errs["mask"] = "hubac.err_mask"
		}
	default:
		errs["scope"] = "hubac.err_scope"
	}

	if len(errs) == 0 {
		return a, nil
	}
	return a, errs
}
