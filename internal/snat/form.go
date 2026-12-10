// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package snat

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// Fields are the names of the form fields, in display order.
var Fields = []string{"mac", "ip", "mask", "use_nat", "mtu", "tcp_timeout",
	"udp_timeout", "save_log", "use_dhcp", "dhcp_start", "dhcp_end", "dhcp_mask",
	"lease", "gateway", "dns1", "dns2", "domain", "routes"}

// Lock is what the form may not change (spec 5.4): Admin Options for the
// Virtual Hub Administrator and capabilities.
type Lock struct {
	All      bool // no_securenat: the whole form is read only
	NatOn    bool // no_securenat_enablenat: UseNat may not go from false to true
	DhcpOn   bool // no_securenat_enabledhcp: UseDhcp may not go from false to true
	NoNat    bool // b_virtual_nat_disabled: UseNat is always false
	RoutesRO bool // b_suppport_push_route_config absent: routes read only
}

// FieldErrors maps a form field to the catalog key of its error.
type FieldErrors map[string]string

// Error makes FieldErrors an error, so that it can travel through a callback
// that returns one and be found again with errors.As. The text is fixed: the
// details are the catalog keys of the map.
func (FieldErrors) Error() string { return "snat: invalid form" }

// domainMax is the size of the domain name (MAX_HOST_NAME_LEN), in bytes.
const domainMax = 255

func on(b bool) string {
	if b {
		return "on"
	}
	return ""
}

func u32(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

// addrValue writes an address; an empty one (any spelling) is "".
func addrValue(s string) string {
	if canonAddr(s) == "0.0.0.0" {
		return ""
	}
	return s
}

func macValue(b []byte) string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02X", x)
	}
	return strings.Join(parts, "-")
}

// routesValue writes the routes one per line, in the normalized form; a table
// that does not parse is shown as it is.
func routesValue(s string) string {
	if n, ok := NormalizeRoutes(s); ok {
		return strings.ReplaceAll(n, ", ", "\n")
	}
	return s
}

// Values are the form values that show o: MAC as "5E-C4-D4-37-5D-86",
// booleans "on"/"", numbers in decimal, empty addresses as "", routes one
// entry per line in the server's normalized form.
func Values(o rpcapi.VhOption) map[string]string {
	return map[string]string{
		"mac": macValue(o.MacAddress), "ip": addrValue(o.Ip), "mask": addrValue(o.Mask),
		"use_nat": on(o.UseNat), "mtu": u32(o.Mtu),
		"tcp_timeout": u32(o.NatTcpTimeout), "udp_timeout": u32(o.NatUdpTimeout),
		"save_log": on(o.SaveLog), "use_dhcp": on(o.UseDhcp),
		"dhcp_start": addrValue(o.DhcpLeaseIPStart), "dhcp_end": addrValue(o.DhcpLeaseIPEnd),
		"dhcp_mask": addrValue(o.DhcpSubnetMask), "lease": u32(o.DhcpExpireTimeSpan),
		"gateway": addrValue(o.DhcpGatewayAddress), "dns1": addrValue(o.DhcpDnsServerAddress),
		"dns2": addrValue(o.DhcpDnsServerAddress2), "domain": o.DhcpDomainName,
		"routes": routesValue(o.DhcpPushRoutes),
	}
}

// parseMAC reads a MAC address with "-" or ":" between the bytes, or none.
func parseMAC(s string) ([]byte, bool) {
	var parts []string
	switch {
	case strings.Contains(s, "-") && !strings.Contains(s, ":"):
		parts = strings.Split(s, "-")
	case strings.Contains(s, ":") && !strings.Contains(s, "-"):
		parts = strings.Split(s, ":")
	case len(s) == 12:
		for i := 0; i < 12; i += 2 {
			parts = append(parts, s[i:i+2])
		}
	default:
		return nil, false
	}
	if len(parts) != 6 {
		return nil, false
	}
	b := make([]byte, 6)
	for i, p := range parts {
		if len(p) != 2 {
			return nil, false
		}
		n, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return nil, false
		}
		b[i] = byte(n)
	}
	return b, true
}

func zero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func a4(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// hostAddr reads an IPv4 address that is not 0 and not 255.255.255.255
// (IsHostIPAddress4).
func hostAddr(s string) (netip.Addr, bool) {
	a, ok := v4(s)
	if !ok || a4(a) == 0 || a4(a) == 0xffffffff {
		return netip.Addr{}, false
	}
	return a, true
}

// subnetMask reads a contiguous IPv4 mask other than 0.
func subnetMask(s string) (netip.Addr, bool) {
	m, ok := v4(s)
	if !ok || a4(m) == 0 {
		return netip.Addr{}, false
	}
	if _, ok := maskBits(m); !ok {
		return netip.Addr{}, false
	}
	return m, true
}

// number reads a decimal number in [lo, hi].
func number(s string, lo, hi uint64) (uint32, bool) {
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return uint32(n), true
}

// optAddr reads an address that may be empty (not sent), as "0.0.0.0".
func optAddr(s string) (string, bool) {
	if s == "" {
		return "0.0.0.0", true
	}
	if _, ok := v4(s); !ok {
		return "", false
	}
	return s, true
}

// sameValue reports whether the form value of field f is the one of old, for
// the fields where several texts mean the same.
func sameValue(f, got, old string) bool {
	switch f {
	case "mac":
		a, ok1 := parseMAC(got)
		b, ok2 := parseMAC(old)
		return ok1 && ok2 && slices.Equal(a, b)
	case "routes":
		if got == old {
			return true
		}
		a, ok1 := NormalizeRoutes(got)
		b, ok2 := NormalizeRoutes(old)
		return ok1 && ok2 && a == b
	}
	return got == old
}

func cloneOpt(o rpcapi.VhOption) rpcapi.VhOption {
	o.MacAddress = slices.Clone(o.MacAddress)
	return o
}

// Parse reads the form against old, the settings read under the lock, and
// returns the settings to send: every field from the form or, where the form
// may not change it, from old (spec 5.4, 5.5 step 4), with
// ApplyDhcpPushRoutes true (false when l.RoutesRO), routes normalized, empty
// addresses "0.0.0.0", RpcHubName empty. errs is nil when the form is valid.
func Parse(form map[string]string, old rpcapi.VhOption, l Lock) (next rpcapi.VhOption, errs FieldErrors) {
	oldV := Values(old)
	val := func(f string) string {
		if f == "domain" || f == "routes" {
			return form[f]
		}
		return strings.TrimSpace(form[f])
	}
	next = cloneOpt(old)
	next.RpcHubName = ""
	next.ApplyDhcpPushRoutes = true

	if l.All {
		for _, f := range Fields {
			if !sameValue(f, val(f), oldV[f]) {
				if errs == nil {
					errs = FieldErrors{}
				}
				errs[f] = "hubsnat.err_locked"
			}
		}
		return next, errs
	}

	errs = FieldErrors{}
	fail := func(f, key string) { errs[f] = key }

	// Host.
	if b, ok := parseMAC(val("mac")); ok && !zero(b) {
		next.MacAddress = b
	} else {
		fail("mac", "hubsnat.err_mac")
	}
	ip, ipOK := hostAddr(val("ip"))
	mask, maskOK := subnetMask(val("mask"))
	if !ipOK {
		fail("ip", "hubsnat.err_ip")
	}
	if !maskOK {
		fail("mask", "hubsnat.err_mask")
	}
	if ipOK && maskOK {
		if a4(ip)&^a4(mask) == 0 {
			fail("ip", "hubsnat.err_ip_host")
		}
	}
	if ipOK && maskOK && errs["ip"] == "" {
		next.Ip, next.Mask = ip.String(), mask.String()
	}
	next.SaveLog = val("save_log") == "on"

	// Virtual NAT.
	nat := val("use_nat") == "on"
	if l.NoNat {
		nat = false
	} else if nat && l.NatOn && !old.UseNat {
		fail("use_nat", "hubsnat.err_nat_locked")
	}
	next.UseNat = nat
	if nat {
		if n, ok := number(val("mtu"), 64, 1500); ok {
			next.Mtu = n
		} else {
			fail("mtu", "hubsnat.err_mtu")
		}
		if n, ok := number(val("tcp_timeout"), 60, 2000000); ok {
			next.NatTcpTimeout = n
		} else {
			fail("tcp_timeout", "hubsnat.err_tcp_timeout")
		}
		if n, ok := number(val("udp_timeout"), 10, 2000000); ok {
			next.NatUdpTimeout = n
		} else {
			fail("udp_timeout", "hubsnat.err_udp_timeout")
		}
	} else {
		keepOld(val, oldV, errs, "hubsnat.err_group_off_nat", "mtu", "tcp_timeout", "udp_timeout")
	}

	// Virtual DHCP Server.
	dhcp := val("use_dhcp") == "on"
	if dhcp && l.DhcpOn && !old.UseDhcp {
		fail("use_dhcp", "hubsnat.err_dhcp_locked")
	}
	next.UseDhcp = dhcp
	if dhcp {
		start, startOK := hostAddr(val("dhcp_start"))
		end, endOK := hostAddr(val("dhcp_end"))
		if !startOK {
			fail("dhcp_start", "hubsnat.err_dhcp_addr")
		}
		if !endOK {
			fail("dhcp_end", "hubsnat.err_dhcp_addr")
		}
		if startOK && endOK {
			if a4(start) > a4(end) {
				fail("dhcp_end", "hubsnat.err_dhcp_range")
			} else {
				next.DhcpLeaseIPStart, next.DhcpLeaseIPEnd = start.String(), end.String()
			}
		}
		if m, ok := subnetMask(val("dhcp_mask")); ok {
			next.DhcpSubnetMask = m.String()
		} else {
			fail("dhcp_mask", "hubsnat.err_mask")
		}
		if n, ok := number(val("lease"), 15, 4294967295); ok {
			next.DhcpExpireTimeSpan = n
		} else {
			fail("lease", "hubsnat.err_lease")
		}
		for f, dst := range map[string]*string{"gateway": &next.DhcpGatewayAddress,
			"dns1": &next.DhcpDnsServerAddress, "dns2": &next.DhcpDnsServerAddress2} {
			if a, ok := optAddr(val(f)); ok {
				*dst = a
			} else {
				fail(f, "hubsnat.err_addr")
			}
		}
		d := val("domain")
		if len(d) > domainMax || strings.IndexFunc(d, unicode.IsControl) >= 0 {
			fail("domain", "hubsnat.err_domain")
		} else {
			next.DhcpDomainName = d
		}
	} else {
		keepOld(val, oldV, errs, "hubsnat.err_group_off_dhcp",
			"dhcp_start", "dhcp_end", "dhcp_mask", "lease", "gateway", "dns1", "dns2", "domain")
	}

	// Static routes.
	if l.RoutesRO {
		next.ApplyDhcpPushRoutes = false
		next.DhcpPushRoutes = old.DhcpPushRoutes
		if !sameValue("routes", val("routes"), oldV["routes"]) {
			fail("routes", "hubsnat.err_locked")
		}
	} else if n, ok := NormalizeRoutes(strings.TrimSpace(val("routes"))); ok && len(n) <= MaxRoutesSize {
		next.DhcpPushRoutes = n
	} else {
		fail("routes", "hubsnat.err_routes")
	}

	// The settings are sent with every empty address as 0.0.0.0.
	for _, p := range []*string{&next.Ip, &next.Mask, &next.DhcpLeaseIPStart, &next.DhcpLeaseIPEnd,
		&next.DhcpSubnetMask, &next.DhcpGatewayAddress, &next.DhcpDnsServerAddress, &next.DhcpDnsServerAddress2} {
		*p = canonAddr(*p)
	}
	if len(errs) == 0 {
		errs = nil
	}
	return next, errs
}

// keepOld handles the fields of a group that is off: they are not validated;
// the value read is kept (next starts as a copy of old) and a different value
// in the form is an error.
func keepOld(val func(string) string, oldV map[string]string, errs FieldErrors, key string, fields ...string) {
	for _, f := range fields {
		if !sameValue(f, val(f), oldV[f]) {
			errs[f] = key
		}
	}
}
