// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package snat

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// with is Values(defaults()) with the given fields replaced (pairs of name and
// value).
func with(kv ...string) map[string]string {
	f := Values(defaults())
	for i := 0; i < len(kv); i += 2 {
		f[kv[i]] = kv[i+1]
	}
	return f
}

func TestValuesParseRoundTrip(t *testing.T) {
	o := defaults()
	v := Values(o)
	if v["mac"] != "5E-C4-D4-37-5D-86" {
		t.Errorf("mac = %q", v["mac"])
	}
	for k, want := range map[string]string{"ip": "192.168.30.1", "mask": "255.255.255.0", "use_nat": "on", "mtu": "1500",
		"tcp_timeout": "1800", "udp_timeout": "60", "save_log": "on", "use_dhcp": "on", "dhcp_start": "192.168.30.10",
		"dhcp_end": "192.168.30.200", "dhcp_mask": "255.255.255.0", "lease": "7200", "gateway": "192.168.30.1",
		"dns1": "192.168.30.1", "dns2": "", "domain": "", "routes": ""} {
		if v[k] != want {
			t.Errorf("Values[%s] = %q, want %q", k, v[k], want)
		}
	}
	if len(v) != len(Fields) {
		t.Errorf("Values has %d fields, Fields %d", len(v), len(Fields))
	}
	for _, f := range Fields {
		if _, ok := v[f]; !ok {
			t.Errorf("Values lacks %s", f)
		}
	}
	next, errs := Parse(v, o, Lock{})
	if errs != nil {
		t.Fatalf("errs = %v", errs)
	}
	if !Same(next, o) || next.RpcHubName != "" || !next.ApplyDhcpPushRoutes {
		t.Errorf("next = %+v", next)
	}
	if next.DhcpDnsServerAddress2 != "0.0.0.0" {
		t.Errorf("DNS 2 = %q, want 0.0.0.0", next.DhcpDnsServerAddress2)
	}

	// routes: one per line, as the server normalizes them
	o.DhcpPushRoutes = "10.0.0.0/255.0.0.0/1.1.1.1, 192.168.5.0/255.255.255.0/1.1.1.2"
	v = Values(o)
	if v["routes"] != "10.0.0.0/255.0.0.0/1.1.1.1\n192.168.5.0/255.255.255.0/1.1.1.2" {
		t.Errorf("routes = %q", v["routes"])
	}
	v["routes"] = strings.ReplaceAll(v["routes"], "\n", "\r\n") + "\r\n" // a browser textarea
	next, errs = Parse(v, o, Lock{})
	if errs != nil || next.DhcpPushRoutes != o.DhcpPushRoutes {
		t.Errorf("routes round trip: %q, %v", next.DhcpPushRoutes, errs)
	}

	// other MAC spellings
	for _, m := range []string{"5e:c4:d4:37:5d:86", "5ec4d4375d86", " 5E-C4-D4-37-5D-86 "} {
		next, errs = Parse(with("mac", m), defaults(), Lock{})
		if errs != nil || !Same(next, defaults()) {
			t.Errorf("mac %q: %v", m, errs)
		}
	}
}

func TestParseRules(t *testing.T) {
	long := strings.Repeat("a", 255)
	tests := []struct {
		name string
		kv   []string
		key  string // field of the error, empty when valid
		want string // catalog key
	}{
		{"mac zero", []string{"mac", "00-00-00-00-00-00"}, "mac", "hubsnat.err_mac"},
		{"mac short", []string{"mac", "5E-C4-D4-37-5D"}, "mac", "hubsnat.err_mac"},
		{"mac non hex", []string{"mac", "5E-C4-D4-37-5D-8G"}, "mac", "hubsnat.err_mac"},
		{"mac empty", []string{"mac", ""}, "mac", "hubsnat.err_mac"},
		{"ip zero", []string{"ip", "0.0.0.0"}, "ip", "hubsnat.err_ip"},
		{"ip broadcast", []string{"ip", "255.255.255.255"}, "ip", "hubsnat.err_ip"},
		{"ip text", []string{"ip", "abc"}, "ip", "hubsnat.err_ip"},
		{"ip v6", []string{"ip", "::1"}, "ip", "hubsnat.err_ip"},
		{"ip empty", []string{"ip", ""}, "ip", "hubsnat.err_ip"},
		{"ip host zero", []string{"ip", "192.168.30.0"}, "ip", "hubsnat.err_ip_host"},
		{"ip host zero /16", []string{"ip", "192.168.0.0", "mask", "255.255.0.0"}, "ip", "hubsnat.err_ip_host"},
		{"ip valid /16", []string{"ip", "192.168.30.0", "mask", "255.255.0.0"}, "", ""},
		{"mask not contiguous", []string{"mask", "255.0.255.0"}, "mask", "hubsnat.err_mask"},
		{"mask zero", []string{"mask", "0.0.0.0"}, "mask", "hubsnat.err_mask"},
		{"mask empty", []string{"mask", ""}, "mask", "hubsnat.err_mask"},
		{"mask /32 leaves no host part", []string{"mask", "255.255.255.255"}, "ip", "hubsnat.err_ip_host"},
		{"dhcp mask not contiguous", []string{"dhcp_mask", "255.0.255.0"}, "dhcp_mask", "hubsnat.err_mask"},
		{"dhcp mask zero", []string{"dhcp_mask", "0.0.0.0"}, "dhcp_mask", "hubsnat.err_mask"},
		{"mtu 64", []string{"mtu", "64"}, "", ""},
		{"mtu 63", []string{"mtu", "63"}, "mtu", "hubsnat.err_mtu"},
		{"mtu 1500", []string{"mtu", "1500"}, "", ""},
		{"mtu 1501", []string{"mtu", "1501"}, "mtu", "hubsnat.err_mtu"},
		{"mtu text", []string{"mtu", "x"}, "mtu", "hubsnat.err_mtu"},
		{"mtu negative", []string{"mtu", "-1"}, "mtu", "hubsnat.err_mtu"},
		{"mtu empty", []string{"mtu", ""}, "mtu", "hubsnat.err_mtu"},
		{"tcp 60", []string{"tcp_timeout", "60"}, "", ""},
		{"tcp 59", []string{"tcp_timeout", "59"}, "tcp_timeout", "hubsnat.err_tcp_timeout"},
		{"tcp max", []string{"tcp_timeout", "2000000"}, "", ""},
		{"tcp over", []string{"tcp_timeout", "2000001"}, "tcp_timeout", "hubsnat.err_tcp_timeout"},
		{"udp 10", []string{"udp_timeout", "10"}, "", ""},
		{"udp 9", []string{"udp_timeout", "9"}, "udp_timeout", "hubsnat.err_udp_timeout"},
		{"udp max", []string{"udp_timeout", "2000000"}, "", ""},
		{"udp over", []string{"udp_timeout", "2000001"}, "udp_timeout", "hubsnat.err_udp_timeout"},
		{"lease 15", []string{"lease", "15"}, "", ""},
		{"lease 14", []string{"lease", "14"}, "lease", "hubsnat.err_lease"},
		{"lease max", []string{"lease", "4294967295"}, "", ""},
		{"lease over", []string{"lease", "4294967296"}, "lease", "hubsnat.err_lease"},
		{"start after end", []string{"dhcp_start", "192.168.30.201"}, "dhcp_end", "hubsnat.err_dhcp_range"},
		{"start equals end", []string{"dhcp_start", "192.168.30.200"}, "", ""},
		{"start zero", []string{"dhcp_start", "0.0.0.0"}, "dhcp_start", "hubsnat.err_dhcp_addr"},
		{"start empty", []string{"dhcp_start", ""}, "dhcp_start", "hubsnat.err_dhcp_addr"},
		{"end broadcast", []string{"dhcp_end", "255.255.255.255"}, "dhcp_end", "hubsnat.err_dhcp_addr"},
		{"gateway empty", []string{"gateway", ""}, "", ""},
		{"gateway bad", []string{"gateway", "1.2.3"}, "gateway", "hubsnat.err_addr"},
		{"dns1 empty", []string{"dns1", ""}, "", ""},
		{"dns1 v6", []string{"dns1", "2001:db8::1"}, "dns1", "hubsnat.err_addr"},
		{"dns2 bad", []string{"dns2", "x"}, "dns2", "hubsnat.err_addr"},
		{"domain 255", []string{"domain", long}, "", ""},
		{"domain 256", []string{"domain", long + "a"}, "domain", "hubsnat.err_domain"},
		{"domain tab", []string{"domain", "a\tb"}, "domain", "hubsnat.err_domain"},
		{"domain newline", []string{"domain", "a\nb"}, "domain", "hubsnat.err_domain"},
		{"domain non ascii", []string{"domain", "città.example"}, "", ""},
		{"domain spaces kept", []string{"domain", " a "}, "", ""},
		{"routes bad", []string{"routes", "10.0.0.0/8"}, "routes", "hubsnat.err_routes"},
		{"routes ok", []string{"routes", "10.0.0.0/8/1.1.1.1\n10.1.0.0/16/1.1.1.1"}, "", ""},
		{"routes 65 entries", []string{"routes", strings.Repeat("10.0.0.0/8/1.1.1.1\n", 65)}, "routes", "hubsnat.err_routes"},
	}
	for _, tc := range tests {
		_, errs := Parse(with(tc.kv...), defaults(), Lock{})
		if tc.key == "" {
			if errs != nil {
				t.Errorf("%s: errs = %v", tc.name, errs)
			}
			continue
		}
		if errs[tc.key] != tc.want || len(errs) != 1 {
			t.Errorf("%s: errs = %v, want only %s=%s", tc.name, errs, tc.key, tc.want)
		}
	}

	// a domain with leading and trailing spaces is kept as it is
	next, _ := Parse(with("domain", " a "), defaults(), Lock{})
	if next.DhcpDomainName != " a " {
		t.Errorf("domain = %q", next.DhcpDomainName)
	}
	// a valid change reaches the settings
	next, errs := Parse(with("mtu", "1400", "lease", "3600", "gateway", ""), defaults(), Lock{})
	if errs != nil || next.Mtu != 1400 || next.DhcpExpireTimeSpan != 3600 || next.DhcpGatewayAddress != "0.0.0.0" {
		t.Errorf("next = %+v, %v", next, errs)
	}
	// FieldErrors is an error
	var err error = FieldErrors{"mtu": "x"}
	if err.Error() == "" {
		t.Error("empty error text")
	}
}

func TestParseGroupOff(t *testing.T) {
	old := defaults()
	old.UseNat = false
	old.Mtu = 9000 // saved by the server, which does not check it
	f := Values(old)
	next, errs := Parse(f, old, Lock{})
	if errs != nil || next.Mtu != 9000 || next.UseNat {
		t.Fatalf("unchanged with NAT off: %+v, %v", next, errs)
	}
	f["mtu"] = "1400"
	if _, errs = Parse(f, old, Lock{}); errs["mtu"] != "hubsnat.err_group_off_nat" || len(errs) != 1 {
		t.Errorf("changed with NAT off: %v", errs)
	}
	f["mtu"] = "garbage" // not validated, only compared
	if _, errs = Parse(f, old, Lock{}); errs["mtu"] != "hubsnat.err_group_off_nat" {
		t.Errorf("garbage with NAT off: %v", errs)
	}

	// NAT on in old, the form turns it off and changes MTU in the same post
	old = defaults()
	f = Values(old)
	f["use_nat"] = ""
	f["mtu"] = "1400"
	if _, errs = Parse(f, old, Lock{}); errs["mtu"] != "hubsnat.err_group_off_nat" {
		t.Errorf("turned off and changed: %v", errs)
	}
	f["mtu"] = "1500"
	next, errs = Parse(f, old, Lock{})
	if errs != nil || next.UseNat || next.Mtu != 1500 {
		t.Errorf("turned off, unchanged: %+v, %v", next, errs)
	}

	// DHCP: the same, with the whole group
	old = defaults()
	old.UseDhcp = false
	old.DhcpExpireTimeSpan = 1
	f = Values(old)
	if next, errs = Parse(f, old, Lock{}); errs != nil || next.DhcpExpireTimeSpan != 1 || next.UseDhcp {
		t.Errorf("DHCP off unchanged: %+v, %v", next, errs)
	}
	for field, val := range map[string]string{"dhcp_start": "192.168.30.11", "dhcp_end": "192.168.30.201", "dhcp_mask": "255.255.0.0",
		"lease": "7200", "gateway": "", "dns1": "1.1.1.1", "dns2": "1.1.1.2", "domain": "x"} {
		f = Values(old)
		f[field] = val
		if _, errs = Parse(f, old, Lock{}); errs[field] != "hubsnat.err_group_off_dhcp" || len(errs) != 1 {
			t.Errorf("DHCP off, %s changed: %v", field, errs)
		}
	}

	// the groups off do not stop the always valid fields from being validated
	f = Values(old)
	f["ip"] = "0.0.0.0"
	if _, errs = Parse(f, old, Lock{}); errs["ip"] != "hubsnat.err_ip" {
		t.Errorf("ip with groups off: %v", errs)
	}
}

func TestParseLock(t *testing.T) {
	old := defaults()
	old.UseNat = false
	f := Values(old)
	f["use_nat"] = "on"
	if _, errs := Parse(f, old, Lock{NatOn: true}); errs["use_nat"] != "hubsnat.err_nat_locked" {
		t.Errorf("NatOn: %v", errs)
	}
	if _, errs := Parse(f, old, Lock{}); errs != nil {
		t.Errorf("no lock: %v", errs)
	}
	old = defaults()
	f = Values(old)
	f["use_nat"] = ""
	next, errs := Parse(f, old, Lock{NatOn: true})
	if errs != nil || next.UseNat {
		t.Errorf("NatOn, turning off: %+v, %v", next, errs)
	}
	f["use_nat"] = "on"
	if _, errs = Parse(f, old, Lock{NatOn: true}); errs != nil {
		t.Errorf("NatOn, staying on: %v", errs)
	}

	old = defaults()
	old.UseDhcp = false
	f = Values(old)
	f["use_dhcp"] = "on"
	if _, errs = Parse(f, old, Lock{DhcpOn: true}); errs["use_dhcp"] != "hubsnat.err_dhcp_locked" {
		t.Errorf("DhcpOn: %v", errs)
	}
	old = defaults()
	f = Values(old)
	f["use_dhcp"] = ""
	if next, errs = Parse(f, old, Lock{DhcpOn: true}); errs != nil || next.UseDhcp {
		t.Errorf("DhcpOn, turning off: %+v, %v", next, errs)
	}

	// All: read only
	old = defaults()
	f = Values(old)
	if next, errs = Parse(f, old, Lock{All: true}); errs != nil || !Same(next, old) {
		t.Errorf("All, unchanged: %v", errs)
	}
	f["mtu"] = "1400"
	f["routes"] = "10.0.0.0/8/1.1.1.1"
	next, errs = Parse(f, old, Lock{All: true})
	if errs["mtu"] != "hubsnat.err_locked" || errs["routes"] != "hubsnat.err_locked" || len(errs) != 2 || !Same(next, old) || next.Mtu != 1500 {
		t.Errorf("All, changed: %+v %v", next, errs)
	}
	f = Values(old)
	f["mac"] = "5e:c4:d4:37:5d:86" // same MAC, other spelling
	if _, errs = Parse(f, old, Lock{All: true}); errs != nil {
		t.Errorf("All, same MAC: %v", errs)
	}

	// NoNat: UseNat is always false
	old = defaults()
	f = Values(old)
	f["use_nat"] = "on"
	next, errs = Parse(f, old, Lock{NoNat: true})
	if errs != nil || next.UseNat {
		t.Errorf("NoNat: %+v, %v", next, errs)
	}
	f["mtu"] = "1400"
	if _, errs = Parse(f, old, Lock{NoNat: true}); errs["mtu"] != "hubsnat.err_group_off_nat" {
		t.Errorf("NoNat, mtu changed: %v", errs)
	}

	// a table of several routes as a browser sends it: CRLF and a trailing one
	multi := defaults()
	multi.DhcpPushRoutes = "10.0.0.0/255.0.0.0/1.1.1.1, 192.168.5.0/255.255.255.0/1.1.1.2"
	crlf := Values(multi)
	crlf["routes"] = "10.0.0.0/8/1.1.1.1\r\n192.168.5.7/24/1.1.1.2\r\n"
	if !strings.Contains(crlf["routes"], "\r\n") {
		t.Fatal("test table without CRLF")
	}
	for _, l := range []Lock{{RoutesRO: true}, {All: true}} {
		next, errs = Parse(crlf, multi, l)
		if errs != nil || next.DhcpPushRoutes != multi.DhcpPushRoutes {
			t.Errorf("%+v, multi-route CRLF: %q, %v", l, next.DhcpPushRoutes, errs)
		}
		crlf["routes"] = "10.0.0.0/8/1.1.1.1\r\n192.168.5.7/24/1.1.1.9\r\n"
		if _, errs = Parse(crlf, multi, l); errs["routes"] != "hubsnat.err_locked" {
			t.Errorf("%+v, multi-route CRLF changed: %v", l, errs)
		}
		crlf["routes"] = "10.0.0.0/8/1.1.1.1\r\n192.168.5.7/24/1.1.1.2\r\n"
	}

	// RoutesRO
	old = defaults()
	old.DhcpPushRoutes = "10.0.0.0/255.0.0.0/1.1.1.1"
	f = Values(old)
	next, errs = Parse(f, old, Lock{RoutesRO: true})
	if errs != nil || next.ApplyDhcpPushRoutes || next.DhcpPushRoutes != old.DhcpPushRoutes {
		t.Errorf("RoutesRO: %+v, %v", next, errs)
	}
	f["routes"] = strings.ReplaceAll(f["routes"], "\n", "\r\n") // same table, other line ends
	if _, errs = Parse(f, old, Lock{RoutesRO: true}); errs != nil {
		t.Errorf("RoutesRO, same table: %v", errs)
	}
	f["routes"] = "10.0.0.0/8/1.1.1.2"
	next, errs = Parse(f, old, Lock{RoutesRO: true})
	if errs["routes"] != "hubsnat.err_locked" || next.DhcpPushRoutes != old.DhcpPushRoutes {
		t.Errorf("RoutesRO, changed: %+v %v", next, errs)
	}
	f["routes"] = "garbage"
	if _, errs = Parse(f, old, Lock{RoutesRO: true}); errs["routes"] != "hubsnat.err_locked" {
		t.Errorf("RoutesRO, garbage: %v", errs)
	}
}

func TestParseAddresses(t *testing.T) {
	next, errs := Parse(with("gateway", "", "dns1", " "), defaults(), Lock{})
	if errs != nil || next.DhcpGatewayAddress != "0.0.0.0" || next.DhcpDnsServerAddress != "0.0.0.0" {
		t.Errorf("empty gateway and DNS: %+v, %v", next, errs)
	}
	old := defaults()
	old.DhcpDnsServerAddress2 = "::"
	next, errs = Parse(Values(old), old, Lock{})
	if errs != nil || !Same(next, old) {
		t.Errorf("DNS 2 :: unchanged: %+v, %v", next, errs)
	}
	// spaces around a value are stripped
	next, errs = Parse(with("ip", " 192.168.30.1 ", "mtu", " 1400 "), defaults(), Lock{})
	if errs != nil || next.Ip != "192.168.30.1" || next.Mtu != 1400 {
		t.Errorf("trim: %+v, %v", next, errs)
	}
	// Parse does not touch old or the form
	old = defaults()
	f := Values(old)
	g := maps.Clone(f)
	Parse(f, old, Lock{})
	if !maps.Equal(f, g) || !slices.Equal(old.MacAddress, defaults().MacAddress) {
		t.Error("Parse modified its arguments")
	}
}
