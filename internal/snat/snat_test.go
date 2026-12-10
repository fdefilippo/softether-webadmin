// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package snat

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// defaults are the settings of a new Hub (spec 3.3).
func defaults() rpcapi.VhOption {
	return rpcapi.VhOption{
		MacAddress: []byte{0x5E, 0xC4, 0xD4, 0x37, 0x5D, 0x86},
		Ip:         "192.168.30.1", Mask: "255.255.255.0",
		UseNat: true, Mtu: 1500, NatTcpTimeout: 1800, NatUdpTimeout: 60,
		UseDhcp: true, DhcpLeaseIPStart: "192.168.30.10", DhcpLeaseIPEnd: "192.168.30.200",
		DhcpSubnetMask: "255.255.255.0", DhcpExpireTimeSpan: 7200,
		DhcpGatewayAddress: "192.168.30.1", DhcpDnsServerAddress: "192.168.30.1",
		DhcpDnsServerAddress2: "::", SaveLog: true,
	}
}

func TestNormalizeRoutes(t *testing.T) {
	many := func(n int) string {
		var e []string
		for i := range n {
			e = append(e, fmt.Sprintf("10.%d.0.0/16/192.168.4.1", i))
		}
		return strings.Join(e, ",")
	}
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"192.168.5.0/24/192.168.4.254\n10.0.0.0/255.0.0.0/192.168.4.253\n",
			"192.168.5.0/255.255.255.0/192.168.4.254, 10.0.0.0/255.0.0.0/192.168.4.253", true},
		{"10.0.0.0/8/192.168.30.254 192.168.5.7/24/192.168.30.253",
			"10.0.0.0/255.0.0.0/192.168.30.254, 192.168.5.0/255.255.255.0/192.168.30.253", true},
		{"10.1.2.3/255.0.0.0/1.1.1.1,\t10.0.0.0/8/1.1.1.2\r\n", "10.0.0.0/255.0.0.0/1.1.1.1, 10.0.0.0/255.0.0.0/1.1.1.2", true},
		{"10.0.0.0/8//1.1.1.1", "10.0.0.0/255.0.0.0/1.1.1.1", true}, // empty tokens dropped, as the server does
		{"0.0.0.0/0/10.0.0.1", "0.0.0.0/0.0.0.0/10.0.0.1", true},
		{"", "", true},
		{"  \n ", "", true},
		{"garbage", "", false},
		{"10.0.0.0/8", "", false},
		{"10.0.0.0/8/1.1.1.1/2", "", false},
		{"2001:db8::/32/::1", "", false},
		{"10.0.0.0/33/1.1.1.1", "", false},
		{"10.0.0.0/255.0.255.0/1.1.1.1", "", false},
		{"10.0.0.0/8/1.1.1", "", false},
		{many(64), "", true}, // the want is checked below
		{many(65), "", false},
	}
	for _, tc := range tests {
		got, ok := NormalizeRoutes(tc.in)
		if ok != tc.ok {
			t.Errorf("NormalizeRoutes(%.40q) ok = %v, want %v", tc.in, ok, tc.ok)
			continue
		}
		if tc.want != "" && got != tc.want {
			t.Errorf("NormalizeRoutes(%.40q) = %q, want %q", tc.in, got, tc.want)
		}
		if !ok && got != "" {
			t.Errorf("NormalizeRoutes(%.40q) = %q on error, want empty", tc.in, got)
		}
	}
	if got, _ := NormalizeRoutes(many(64)); strings.Count(got, ", ") != 63 {
		t.Errorf("64 entries joined wrong: %.80q", got)
	}
}

func TestCanonicalVer(t *testing.T) {
	base := defaults()
	ver := Ver(base)
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(ver) {
		t.Fatalf("Ver = %q, want 16 hex digits", ver)
	}
	for _, dns2 := range []string{"::", "0.0.0.0", ""} {
		o := defaults()
		o.DhcpDnsServerAddress2 = dns2
		if Ver(o) != ver {
			t.Errorf("DNS 2 %q: Ver differs", dns2)
		}
	}
	o := defaults()
	o.RpcHubName = "HUB"
	o.ApplyDhcpPushRoutes = true
	if Ver(o) != ver {
		t.Error("RpcHubName or ApplyDhcpPushRoutes changed Ver")
	}
	o = defaults()
	o.DhcpPushRoutes = "10.0.0.0/8/1.1.1.1"
	o2 := defaults()
	o2.DhcpPushRoutes = "10.0.0.0/255.0.0.0/1.1.1.1"
	if Ver(o) != Ver(o2) {
		t.Error("routes in a different but equivalent form changed Ver")
	}
	if !Same(o, o2) || Same(o, base) {
		t.Error("Same wrong on routes")
	}
	// the input is not modified
	if o.DhcpPushRoutes != "10.0.0.0/8/1.1.1.1" {
		t.Error("Canonical modified its argument")
	}

	changes := []struct {
		name string
		f    func(*rpcapi.VhOption)
	}{
		{"MacAddress", func(o *rpcapi.VhOption) { o.MacAddress = []byte{1, 2, 3, 4, 5, 6} }},
		{"Ip", func(o *rpcapi.VhOption) { o.Ip = "192.168.30.2" }},
		{"Mask", func(o *rpcapi.VhOption) { o.Mask = "255.255.0.0" }},
		{"UseNat", func(o *rpcapi.VhOption) { o.UseNat = false }},
		{"Mtu", func(o *rpcapi.VhOption) { o.Mtu = 1400 }},
		{"NatTcpTimeout", func(o *rpcapi.VhOption) { o.NatTcpTimeout = 1801 }},
		{"NatUdpTimeout", func(o *rpcapi.VhOption) { o.NatUdpTimeout = 61 }},
		{"UseDhcp", func(o *rpcapi.VhOption) { o.UseDhcp = false }},
		{"DhcpLeaseIPStart", func(o *rpcapi.VhOption) { o.DhcpLeaseIPStart = "192.168.30.11" }},
		{"DhcpLeaseIPEnd", func(o *rpcapi.VhOption) { o.DhcpLeaseIPEnd = "192.168.30.201" }},
		{"DhcpSubnetMask", func(o *rpcapi.VhOption) { o.DhcpSubnetMask = "255.255.0.0" }},
		{"DhcpExpireTimeSpan", func(o *rpcapi.VhOption) { o.DhcpExpireTimeSpan = 7201 }},
		{"DhcpGatewayAddress", func(o *rpcapi.VhOption) { o.DhcpGatewayAddress = "" }},
		{"DhcpDnsServerAddress", func(o *rpcapi.VhOption) { o.DhcpDnsServerAddress = "8.8.8.8" }},
		{"DhcpDnsServerAddress2", func(o *rpcapi.VhOption) { o.DhcpDnsServerAddress2 = "8.8.4.4" }},
		{"DhcpDomainName", func(o *rpcapi.VhOption) { o.DhcpDomainName = "example.org" }},
		{"SaveLog", func(o *rpcapi.VhOption) { o.SaveLog = false }},
		{"DhcpPushRoutes", func(o *rpcapi.VhOption) { o.DhcpPushRoutes = "10.0.0.0/8/1.1.1.1" }},
		{"DhcpPushRoutes unparsed", func(o *rpcapi.VhOption) { o.DhcpPushRoutes = "garbage" }},
		{"MacAddress length", func(o *rpcapi.VhOption) { o.MacAddress = nil }},
	}
	if len(changes) != 20 {
		t.Fatalf("%d cases, want 20", len(changes))
	}
	for _, c := range changes {
		o := defaults()
		c.f(&o)
		if Ver(o) == ver {
			t.Errorf("%s: Ver did not change", c.name)
		}
	}
}

func TestChanged(t *testing.T) {
	tests := []struct {
		name string
		f    func(*rpcapi.VhOption)
		want []string
	}{
		{"none", func(o *rpcapi.VhOption) {}, nil},
		{"dns2 spelling", func(o *rpcapi.VhOption) { o.DhcpDnsServerAddress2 = "0.0.0.0" }, nil},
		{"mtu", func(o *rpcapi.VhOption) { o.Mtu = 1400 }, []string{"nat"}},
		{"mac", func(o *rpcapi.VhOption) { o.MacAddress = []byte{1, 2, 3, 4, 5, 6} }, []string{"host"}},
		{"lease", func(o *rpcapi.VhOption) { o.DhcpExpireTimeSpan = 1 }, []string{"dhcp"}},
		{"log and routes", func(o *rpcapi.VhOption) { o.SaveLog = false; o.DhcpPushRoutes = "10.0.0.0/8/1.1.1.1" }, []string{"routes", "log"}},
		{"all", func(o *rpcapi.VhOption) {
			o.Ip = "192.168.30.2"
			o.UseNat = false
			o.DhcpDomainName = "x"
			o.DhcpPushRoutes = "10.0.0.0/8/1.1.1.1"
			o.SaveLog = false
		}, []string{"host", "nat", "dhcp", "routes", "log"}},
	}
	for _, tc := range tests {
		next := defaults()
		tc.f(&next)
		got := Changed(defaults(), next)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: Changed = %v, want %v", tc.name, got, tc.want)
		}
	}
}
