// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package acl

import (
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

var allCaps = Caps{MAC: true, TCPState: true, Simulation: true, Redirect: true}

func ip6(s string) []byte {
	b := netip.MustParseAddr(s).As16()
	return b[:]
}

// fullV4 is an IPv4 rule with every field set, in the form the server reads
// it back.
func fullV4() rpcapi.Access {
	return ReadForm(rpcapi.Access{
		Id: 3, Note: "nota ‏עברית‏ 𝄞", Active: true, Priority: 10,
		SrcIpAddress: "10.1.2.3", SrcSubnetMask: "255.0.255.0",
		DestIpAddress: "192.168.0.0", DestSubnetMask: "255.255.0.0",
		Protocol: 6, SrcPortStart: 1000, SrcPortEnd: 2000, DestPortStart: 22, DestPortEnd: 22,
		SrcUsername: "mario", DestUsername: "include:/etc/tecnici",
		CheckSrcMac: true, SrcMacAddress: []byte{0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc}, SrcMacMask: []byte{0xff, 0xff, 0xff, 0, 0, 0},
		CheckDstMac: true, DstMacAddress: []byte{0x02, 0, 0, 0, 0, 0x01}, DstMacMask: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		CheckTcpState: true, Established: true,
		Delay: 100, Jitter: 10, Loss: 5, RedirectUrl: "http://x/<INFO>",
	})
}

func fullV6() rpcapi.Access {
	return ReadForm(rpcapi.Access{
		Id: 4, Note: "v6", Active: true, Priority: 20, IsIPv6: true,
		SrcIpAddress6: ip6("2001:db8::1"), SrcSubnetMask6: ip6("ffff:ffff:ffff:ffff::"),
		DestIpAddress6: ip6("2001:db8:1::"), DestSubnetMask6: ip6("ffff:0:ffff::"),
		Protocol: 6, SrcPortStart: 1, SrcPortEnd: 65535, DestPortStart: 443, DestPortEnd: 444,
		SrcUsername: "a", DestUsername: "b",
		CheckSrcMac: true, SrcMacAddress: []byte{1, 2, 3, 4, 5, 6}, SrcMacMask: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		CheckDstMac: true, DstMacAddress: []byte{6, 5, 4, 3, 2, 1}, DstMacMask: []byte{0xff, 0, 0, 0, 0, 0},
		CheckTcpState: true, Established: false,
		Delay: 100, Jitter: 10, Loss: 5, RedirectUrl: "https://x/<INFO>",
	})
}

func TestRuleValues(t *testing.T) {
	v := RuleValues(fullV4())
	want := map[string]string{
		"action": "pass", "active": "on", "priority": "10", "note": "nota ‏עברית‏ 𝄞",
		"src_all": "", "src_ip": "10.1.2.3", "src_mask": "255.0.255.0",
		"dst_all": "", "dst_ip": "192.168.0.0", "dst_mask": "16",
		"protocol": "tcp", "protocol_number": "",
		"src_port_start": "1000", "src_port_end": "2000", "dst_port_start": "22", "dst_port_end": "",
		"tcp_state": "established", "src_user": "mario", "dst_user": "include:/etc/tecnici",
		"src_mac_check": "on", "src_mac": "00-11-22-AA-BB-CC", "src_mac_mask": "FF-FF-FF-00-00-00",
		"dst_mac_check": "on", "dst_mac": "02-00-00-00-00-01", "dst_mac_mask": "FF-FF-FF-FF-FF-FF",
		"delay": "100", "jitter": "10", "loss": "5", "redirect": "on", "redirect_url": "http://x/<INFO>",
	}
	if !maps.Equal(v, want) {
		t.Errorf("RuleValues(v4):\n got %v\nwant %v", v, want)
	}
	if got := slices.Sorted(maps.Keys(v)); !slices.Equal(got, slices.Sorted(slices.Values(RuleFields))) {
		t.Errorf("RuleValues keys %v != RuleFields", got)
	}

	v6 := RuleValues(fullV6())
	for k, w := range map[string]string{
		"src_ip": "2001:db8::1", "src_mask": "64", "dst_ip": "2001:db8:1::", "dst_mask": "ffff:0:ffff::",
		"tcp_state": "unestablished",
	} {
		if v6[k] != w {
			t.Errorf("RuleValues(v6)[%s] = %q, want %q", k, v6[k], w)
		}
	}

	empty := RuleValues(ReadForm(rpcapi.Access{Discard: true, Protocol: 47}))
	for k, w := range map[string]string{
		"action": "discard", "active": "", "src_all": "on", "src_ip": "", "src_mask": "",
		"dst_all": "on", "protocol": "number", "protocol_number": "47", "src_port_start": "",
		"tcp_state": "any", "src_mac_check": "", "src_mac": "", "delay": "0", "redirect": "",
	} {
		if empty[k] != w {
			t.Errorf("RuleValues(empty)[%s] = %q, want %q", k, empty[k], w)
		}
	}
	for p, w := range map[rpcapi.IpProtocolNumber]string{0: "any", 1: "icmp4", 6: "tcp", 17: "udp", 58: "icmp6"} {
		if got := RuleValues(rpcapi.Access{Protocol: p})["protocol"]; got != w {
			t.Errorf("protocol %d = %q, want %q", p, got, w)
		}
	}
}

// TestRuleValuesSinglePort: a range of one port shows the end empty (an
// empty end is the start), so that changing the start alone is not an order
// error, and the rule as read is kept exactly when nothing changes.
func TestRuleValuesSinglePort(t *testing.T) {
	a := ReadForm(rpcapi.Access{Id: 1, Priority: 1, Protocol: 17, SrcPortStart: 53, SrcPortEnd: 53, DestPortStart: 22, DestPortEnd: 22})
	v := RuleValues(a)
	if v["src_port_start"] != "53" || v["src_port_end"] != "" || v["dst_port_start"] != "22" || v["dst_port_end"] != "" {
		t.Errorf("single ports shown as %q-%q %q-%q", v["src_port_start"], v["src_port_end"], v["dst_port_start"], v["dst_port_end"])
	}
	if got, errs := ParseRule(v, &a, false, allCaps); len(errs) != 0 || !reflect.DeepEqual(got, a) {
		t.Errorf("unchanged: errs %#v\n got %+v\nwant %+v", errs, got, a)
	}
	f := maps.Clone(v)
	f["src_port_start"], f["dst_port_start"] = "5353", "80"
	got, errs := ParseRule(f, &a, false, allCaps)
	if len(errs) != 0 || got.SrcPortStart != 5353 || got.SrcPortEnd != 5353 || got.DestPortStart != 80 || got.DestPortEnd != 80 {
		t.Errorf("start changed: errs %#v, src %d-%d dst %d-%d", errs, got.SrcPortStart, got.SrcPortEnd, got.DestPortStart, got.DestPortEnd)
	}
	// A raw end without a start stays shown, and kept.
	r := ReadForm(rpcapi.Access{Id: 1, Priority: 1, Protocol: 6, DestPortEnd: 50})
	if v := RuleValues(r); v["dst_port_start"] != "" || v["dst_port_end"] != "50" {
		t.Errorf("end without start shown as %q-%q", v["dst_port_start"], v["dst_port_end"])
	} else if got, errs := ParseRule(v, &r, false, allCaps); len(errs) != 0 || !reflect.DeepEqual(got, r) {
		t.Errorf("end without start: errs %#v, %+v", errs, got)
	}
}

func TestParseRuleRoundTrip(t *testing.T) {
	for _, a := range []rpcapi.Access{fullV4(), fullV6()} {
		got, errs := ParseRule(RuleValues(a), &a, a.IsIPv6, allCaps)
		if len(errs) != 0 {
			t.Fatalf("ipv6=%v: errors %#v", a.IsIPv6, errs)
		}
		if !reflect.DeepEqual(got, a) {
			t.Errorf("ipv6=%v edit:\n got %+v\nwant %+v", a.IsIPv6, got, a)
		}
		// A new rule (or a clone) parses every field instead of keeping old's;
		// the note of fullV4 has a character above U+FFFF, kept above only
		// because it is unchanged, so the new rule gets a BMP note.
		a.Note = "nota ‏עברית‏"
		got, errs = ParseRule(RuleValues(a), nil, a.IsIPv6, allCaps)
		if len(errs) != 0 {
			t.Fatalf("ipv6=%v new: errors %#v", a.IsIPv6, errs)
		}
		want := a
		want.Id = 0
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ipv6=%v new:\n got %+v\nwant %+v", a.IsIPv6, got, want)
		}
	}
}

func TestParseRuleInputs(t *testing.T) {
	base := RuleValues(fullV4())
	cases := []struct {
		set  map[string]string
		ipv6 bool
		want func(*rpcapi.Access)
	}{
		{map[string]string{"src_mask": "24"}, false, func(a *rpcapi.Access) { a.SrcSubnetMask = "255.255.255.0" }},
		{map[string]string{"src_mask": "/8"}, false, func(a *rpcapi.Access) { a.SrcSubnetMask = "255.0.0.0" }},
		{map[string]string{"src_mask": "0"}, false, func(a *rpcapi.Access) { a.SrcSubnetMask = "0.0.0.0" }},
		{map[string]string{"src_ip": " 10.0.0.9 ", "src_mask": "255.255.0.255"}, false, func(a *rpcapi.Access) { a.SrcIpAddress, a.SrcSubnetMask = "10.0.0.9", "255.255.0.255" }},
		{map[string]string{"src_all": "on", "src_ip": "garbage"}, false, func(a *rpcapi.Access) { a.SrcIpAddress, a.SrcSubnetMask = "0.0.0.0", "0.0.0.0" }},
		{map[string]string{"src_mac": "aa:bb:cc:dd:ee:ff"}, false, func(a *rpcapi.Access) { a.SrcMacAddress = []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff} }},
		{map[string]string{"src_mac": "AA-bb-CC-dd-EE-ff"}, false, func(a *rpcapi.Access) { a.SrcMacAddress = []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff} }},
		{map[string]string{"src_port_end": ""}, false, func(a *rpcapi.Access) { a.SrcPortEnd = 1000 }},
		{map[string]string{"src_port_start": "", "src_port_end": ""}, false, func(a *rpcapi.Access) { a.SrcPortStart, a.SrcPortEnd = 0, 0 }},
		{map[string]string{"protocol": "number", "protocol_number": "6"}, false, func(a *rpcapi.Access) {}},
		{map[string]string{"tcp_state": "any"}, false, func(a *rpcapi.Access) { a.CheckTcpState, a.Established = false, false }},
		{map[string]string{"delay": "", "jitter": "", "loss": ""}, false, func(a *rpcapi.Access) { a.Delay, a.Jitter, a.Loss = 0, 0, 0 }},
		{map[string]string{"redirect": ""}, false, func(a *rpcapi.Access) { a.RedirectUrl = "" }},
		{map[string]string{"redirect_url": "HTTPS://y"}, false, func(a *rpcapi.Access) { a.RedirectUrl = "HTTPS://y" }},
		{map[string]string{"src_user": " luigi "}, false, func(a *rpcapi.Access) { a.SrcUsername = "luigi" }},
		{map[string]string{"priority": "4294967295"}, false, func(a *rpcapi.Access) { a.Priority = 4294967295 }},
		// A single port is shown with the end empty: changing the start alone
		// moves the end with it.
		{map[string]string{"dst_port_start": "80"}, false, func(a *rpcapi.Access) { a.DestPortStart, a.DestPortEnd = 80, 80 }},
		{map[string]string{"note": "a&b #1% ‏עברית‏ \u00e8"}, false, func(a *rpcapi.Access) { a.Note = "a&b #1% ‏עברית‏ \u00e8" }},
	}
	for _, c := range cases {
		f := maps.Clone(base)
		maps.Copy(f, c.set)
		want := fullV4()
		c.want(&want)
		old := fullV4()
		got, errs := ParseRule(f, &old, false, allCaps)
		if len(errs) != 0 {
			t.Errorf("%v: errors %#v", c.set, errs)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%v:\n got %+v\nwant %+v", c.set, got, want)
		}
	}

	b6 := RuleValues(fullV6())
	for in, want := range map[string]string{"/48": "ffff:ffff:ffff::", "0": "::", "ffff:ff00::": "ffff:ff00::", "ffff:0:ffff::": "ffff:0:ffff::"} {
		f := maps.Clone(b6)
		f["src_mask"] = in
		got, errs := ParseRule(f, nil, true, allCaps)
		if len(errs) != 0 {
			t.Errorf("v6 mask %q: errors %#v", in, errs)
			continue
		}
		if m := netip.AddrFrom16([16]byte(got.SrcSubnetMask6)).String(); m != want {
			t.Errorf("v6 mask %q = %s, want %s", in, m, want)
		}
	}
	f := maps.Clone(b6)
	f["dst_all"] = "on"
	got, errs := ParseRule(f, nil, true, allCaps)
	if len(errs) != 0 || !zeroBytes(got.DestIpAddress6) || len(got.DestIpAddress6) != 16 || !zeroBytes(got.DestSubnetMask6) || len(got.DestSubnetMask6) != 16 {
		t.Errorf("v6 dst_all: %v %v %v", errs, got.DestIpAddress6, got.DestSubnetMask6)
	}
	if got.SrcIpAddress != v6RuleV4Addr || got.DestSubnetMask != v6RuleV4Mask {
		t.Errorf("new v6 rule IPv4 fields = %q %q", got.SrcIpAddress, got.DestSubnetMask)
	}
}

func TestParseRuleKeepsNotApplicable(t *testing.T) {
	d := ReadForm(rpcapi.Access{Id: 1, Priority: 5, Discard: true, Active: true, Delay: 100})
	f := RuleValues(d)
	f["priority"] = "6"
	got, errs := ParseRule(f, &d, false, allCaps)
	if len(errs) != 0 || got.Delay != 100 || got.Priority != 6 {
		t.Errorf("discard, delay kept: errs %#v, Delay %d, Priority %d", errs, got.Delay, got.Priority)
	}
	f["delay"] = "200"
	if _, errs := ParseRule(f, &d, false, allCaps); errs["delay"] != "hubacl.err_not_applicable" || len(errs) != 1 {
		t.Errorf("discard, delay changed: errs %#v", errs)
	}

	p := ReadForm(rpcapi.Access{Priority: 1, Protocol: 0, DestPortStart: 80, DestPortEnd: 80})
	f = RuleValues(p)
	f["note"] = "x"
	got, errs = ParseRule(f, &p, false, allCaps)
	if len(errs) != 0 || got.DestPortStart != 80 || got.DestPortEnd != 80 || got.Note != "x" {
		t.Errorf("protocol 0, ports kept: errs %#v, %+v", errs, got)
	}
	f["dst_port_start"] = "81"
	if _, errs := ParseRule(f, &p, false, allCaps); errs["dst_port_start"] != "hubacl.err_not_applicable" {
		t.Errorf("protocol 0, port changed: errs %#v", errs)
	}
	// Protocol changed away from TCP, ports and TCP state left as they were.
	a := fullV4()
	f = RuleValues(a)
	f["protocol"] = "icmp4"
	got, errs = ParseRule(f, &a, false, allCaps)
	if len(errs) != 0 || got.Protocol != 1 || got.SrcPortStart != 1000 || !got.CheckTcpState || !got.Established {
		t.Errorf("protocol changed to ICMP: errs %#v, %+v", errs, got)
	}

	noMAC := Caps{TCPState: true, Simulation: true, Redirect: true}
	f = RuleValues(a)
	f["priority"] = "11"
	got, errs = ParseRule(f, &a, false, noMAC)
	want := a
	want.Priority = 11
	if len(errs) != 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("no MAC cap, MAC kept: errs %#v\n got %+v\nwant %+v", errs, got, want)
	}
	f["src_mac"] = "00-00-00-00-00-01"
	if _, errs := ParseRule(f, &a, false, noMAC); errs["src_mac"] != "hubacl.err_not_applicable" {
		t.Errorf("no MAC cap, MAC changed: errs %#v", errs)
	}

	// MAC check turned off: the bytes stay, the server ignores them.
	f = RuleValues(a)
	f["src_mac_check"] = ""
	got, errs = ParseRule(f, &a, false, allCaps)
	if len(errs) != 0 || got.CheckSrcMac || !reflect.DeepEqual(got.SrcMacAddress, a.SrcMacAddress) {
		t.Errorf("MAC check off: errs %#v, %+v", errs, got)
	}
	// Stale bytes with the check off are shown and kept.
	s := ReadForm(rpcapi.Access{Priority: 1, SrcMacAddress: []byte{1, 2, 3, 4, 5, 6}})
	f = RuleValues(s)
	if f["src_mac"] != "01-02-03-04-05-06" || f["src_mac_check"] != "" {
		t.Errorf("stale MAC rendered as %q check %q", f["src_mac"], f["src_mac_check"])
	}
	got, errs = ParseRule(f, &s, false, allCaps)
	if len(errs) != 0 || !reflect.DeepEqual(got, s) {
		t.Errorf("stale MAC: errs %#v, %+v", errs, got)
	}

	// Switching to Discard keeps the simulation and the redirect.
	f = RuleValues(a)
	f["action"] = "discard"
	got, errs = ParseRule(f, &a, false, allCaps)
	if len(errs) != 0 || !got.Discard || got.Delay != 100 || got.RedirectUrl != a.RedirectUrl {
		t.Errorf("to Discard: errs %#v, %+v", errs, got)
	}
	f["redirect"] = ""
	if _, errs := ParseRule(f, &a, false, allCaps); errs["redirect"] != "hubacl.err_not_applicable" {
		t.Errorf("Discard, redirect changed: errs %#v", errs)
	}

	// TCP state off, Established left by a file: unchanged, kept.
	e := ReadForm(rpcapi.Access{Priority: 1, Protocol: 6, Established: true})
	f = RuleValues(e)
	got, errs = ParseRule(f, &e, false, allCaps)
	if len(errs) != 0 || !got.Established {
		t.Errorf("raw Established: errs %#v, %+v", errs, got)
	}

	// Id and the IPv6 bytes of an IPv4 rule come from old.
	o := fullV4()
	o.SrcIpAddress6 = ip6("2001:db8::99")
	got, _ = ParseRule(RuleValues(o), &o, false, allCaps)
	if got.Id != 3 || !reflect.DeepEqual(got.SrcIpAddress6, o.SrcIpAddress6) {
		t.Errorf("hidden fields: Id %d, SrcIpAddress6 %v", got.Id, got.SrcIpAddress6)
	}
	// The result does not share memory with old.
	got.SrcMacAddress[0] = 0x99
	if o.SrcMacAddress[0] == 0x99 {
		t.Error("ParseRule result shares a byte slice with old")
	}
}

func TestParseRuleKindNeverChanges(t *testing.T) {
	for _, old := range []rpcapi.Access{fullV4(), fullV6()} {
		got, errs := ParseRule(RuleValues(old), &old, !old.IsIPv6, allCaps)
		if errs["kind"] != "hubacl.err_kind" || len(errs) != 1 {
			t.Errorf("old ipv6=%v, ipv6=%v: errs %#v", old.IsIPv6, !old.IsIPv6, errs)
		}
		if got.IsIPv6 != old.IsIPv6 {
			t.Errorf("old ipv6=%v: rule changed kind", old.IsIPv6)
		}
	}
}

func TestParseRuleNew(t *testing.T) {
	f := RuleValues(ReadForm(rpcapi.Access{Priority: 1, Discard: true}))
	f["delay"] = "5"
	if _, errs := ParseRule(f, nil, false, allCaps); errs["delay"] != "hubacl.err_not_applicable" || len(errs) != 1 {
		t.Errorf("new Discard with delay: errs %#v", errs)
	}
	f["delay"] = ""
	got, errs := ParseRule(f, nil, false, allCaps)
	if len(errs) != 0 || got.Delay != 0 || !got.Discard {
		t.Errorf("new Discard: errs %#v, %+v", errs, got)
	}
	want := ReadForm(rpcapi.Access{Priority: 1, Discard: true})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("new Discard:\n got %+v\nwant %+v", got, want)
	}
	// Without the MAC capability, a new rule cannot set the check.
	f = RuleValues(ReadForm(rpcapi.Access{Priority: 1}))
	f["src_mac_check"] = "on"
	if _, errs := ParseRule(f, nil, false, Caps{}); errs["src_mac_check"] != "hubacl.err_not_applicable" {
		t.Errorf("new rule, MAC without cap: errs %#v", errs)
	}
}

func TestParseRuleErrors(t *testing.T) {
	// The cases parse a new rule, which checks every field: the note of
	// fullV4 (above U+FFFF) is replaced with one that passes.
	v4 := RuleValues(fullV4())
	v4["note"] = "nota ‏עברית‏"
	v6 := RuleValues(fullV6())
	cases := []struct {
		name  string
		ipv6  bool
		set   map[string]string
		field string
		key   string
	}{
		{"priority 0", false, map[string]string{"priority": "0"}, "priority", "hubacl.err_priority"},
		{"priority too big", false, map[string]string{"priority": "4294967296"}, "priority", "hubacl.err_priority"},
		{"priority empty", false, map[string]string{"priority": ""}, "priority", "hubacl.err_required"},
		{"note 256 runes", false, map[string]string{"note": strings.Repeat("è", 256)}, "note", "hubacl.err_note"},
		{"note above U+FFFF", false, map[string]string{"note": "nota 𝄞"}, "note", "hubacl.err_note_nonbmp"},
		{"note emoji", false, map[string]string{"note": "\U0001F600"}, "note", "hubacl.err_note_nonbmp"},
		{"note tab", false, map[string]string{"note": "a\tb"}, "note", "hubacl.err_note_bad"},
		{"note newline", false, map[string]string{"note": "a\nb"}, "note", "hubacl.err_note_bad"},
		{"note DEL", false, map[string]string{"note": "a\x7fb"}, "note", "hubacl.err_note_bad"},
		{"note not UTF-8", false, map[string]string{"note": "a\xffb"}, "note", "hubacl.err_note_bad"},
		{"action", false, map[string]string{"action": "drop"}, "action", "hubacl.err_action"},
		{"ipv4 short", false, map[string]string{"src_ip": "1.2.3"}, "src_ip", "hubacl.err_ip"},
		{"ipv4 leading zero", false, map[string]string{"dst_ip": "010.0.0.1"}, "dst_ip", "hubacl.err_ip"},
		{"ipv4 empty", false, map[string]string{"src_ip": ""}, "src_ip", "hubacl.err_required"},
		{"ipv6 in ipv4 rule", false, map[string]string{"src_ip": "2001:db8::1"}, "src_ip", "hubacl.err_ip_family"},
		{"ipv4 in ipv6 rule", true, map[string]string{"dst_ip": "10.0.0.1"}, "dst_ip", "hubacl.err_ip_family"},
		{"prefix 33", false, map[string]string{"src_mask": "33"}, "src_mask", "hubacl.err_mask"},
		{"mask empty", false, map[string]string{"dst_mask": ""}, "dst_mask", "hubacl.err_required"},
		{"prefix 129", true, map[string]string{"src_mask": "129"}, "src_mask", "hubacl.err_mask"},
		{"protocol bad", false, map[string]string{"protocol": "gre"}, "protocol", "hubacl.err_protocol"},
		{"protocol number empty", false, map[string]string{"protocol": "number", "protocol_number": ""}, "protocol_number", "hubacl.err_required"},
		{"protocol number 256", false, map[string]string{"protocol": "number", "protocol_number": "256"}, "protocol_number", "hubacl.err_protocol_number"},
		{"port 0", false, map[string]string{"src_port_start": "0"}, "src_port_start", "hubacl.err_port"},
		{"port 65536", false, map[string]string{"dst_port_end": "65536"}, "dst_port_end", "hubacl.err_port"},
		{"port end < start", false, map[string]string{"src_port_start": "100", "src_port_end": "50"}, "src_port_end", "hubacl.err_port_order"},
		{"port end without start", false, map[string]string{"dst_port_start": "", "dst_port_end": "50"}, "dst_port_start", "hubacl.err_required"},
		{"tcp state bad", false, map[string]string{"tcp_state": "maybe"}, "tcp_state", "hubacl.err_tcp_state"},
		{"tcp state on udp", false, map[string]string{"protocol": "udp", "tcp_state": "established"}, "tcp_state", "hubacl.err_not_applicable"},
		{"user 256", false, map[string]string{"src_user": strings.Repeat("u", 256)}, "src_user", "hubacl.err_user"},
		{"mac 5 bytes", false, map[string]string{"src_mac": "00-11-22-33-44"}, "src_mac", "hubacl.err_mac"},
		{"mac mask bad", false, map[string]string{"dst_mac_mask": "zz-11-22-33-44-55"}, "dst_mac_mask", "hubacl.err_mac"},
		{"mac empty", false, map[string]string{"dst_mac": ""}, "dst_mac", "hubacl.err_required"},
		{"delay 10001", false, map[string]string{"delay": "10001"}, "delay", "hubacl.err_delay"},
		{"jitter 101", false, map[string]string{"jitter": "101"}, "jitter", "hubacl.err_jitter"},
		{"loss -1", false, map[string]string{"loss": "-1"}, "loss", "hubacl.err_loss"},
		{"url ftp", false, map[string]string{"redirect_url": "ftp://x"}, "redirect_url", "hubacl.err_url"},
		{"url 256", false, map[string]string{"redirect_url": "http://" + strings.Repeat("x", 249)}, "redirect_url", "hubacl.err_url"},
		{"redirect without url", false, map[string]string{"redirect_url": ""}, "redirect_url", "hubacl.err_required"},
	}
	for _, c := range cases {
		f := maps.Clone(v4)
		if c.ipv6 {
			f = maps.Clone(v6)
		}
		maps.Copy(f, c.set)
		_, errs := ParseRule(f, nil, c.ipv6, allCaps)
		if errs[c.field] != c.key || len(errs) != 1 {
			t.Errorf("%s: errs %#v, want %s=%s", c.name, errs, c.field, c.key)
		}
	}
}

func TestFieldErrorsError(t *testing.T) {
	var err error = FieldErrors{"priority": "hubacl.err_priority"}
	var fe FieldErrors
	if !errors.As(err, &fe) || fe["priority"] != "hubacl.err_priority" {
		t.Errorf("errors.As failed: %v", fe)
	}
	if err.Error() != "acl: invalid form" {
		t.Errorf("Error() = %q", err.Error())
	}
}

func TestNotApplicable(t *testing.T) {
	if got := NotApplicable(fullV4(), allCaps); got != nil {
		t.Errorf("full rule, all caps: %v", got)
	}
	a := fullV4()
	a.Discard = true
	a.Protocol = 17
	if got, want := NotApplicable(a, allCaps), []string{"hubacl.tcp_state", "hubacl.delay", "hubacl.jitter", "hubacl.loss", "hubacl.redirect_url"}; !slices.Equal(got, want) {
		t.Errorf("Discard UDP: %v, want %v", got, want)
	}
	a = fullV4()
	a.Protocol = 1
	if got, want := NotApplicable(a, Caps{}), []string{"hubacl.src_port", "hubacl.dst_port", "hubacl.tcp_state", "hubacl.src_mac", "hubacl.dst_mac", "hubacl.delay", "hubacl.jitter", "hubacl.loss", "hubacl.redirect_url"}; !slices.Equal(got, want) {
		t.Errorf("ICMP, no caps: %v, want %v", got, want)
	}
	s := ReadForm(rpcapi.Access{Priority: 1, Protocol: 6, DstMacMask: []byte{0, 0, 0, 0, 0, 1}})
	if got, want := NotApplicable(s, allCaps), []string{"hubacl.dst_mac"}; !slices.Equal(got, want) {
		t.Errorf("stale MAC: %v, want %v", got, want)
	}
	r := ReadForm(rpcapi.Access{Priority: 1, Protocol: 17, SrcPortEnd: 50, Established: true})
	if got, want := NotApplicable(r, allCaps), []string{"hubacl.src_port", "hubacl.tcp_state"}; !slices.Equal(got, want) {
		t.Errorf("port end without start, raw Established: %v, want %v", got, want)
	}
}

func TestParseAC(t *testing.T) {
	form := func(kv ...string) map[string]string {
		m := map[string]string{"priority": "10", "action": "allow", "ip": "", "scope": "host", "mask": ""}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	cases := []struct {
		f    map[string]string
		want rpcapi.Ac
	}{
		{form("ip", "192.168.5.7", "mask", "24"), rpcapi.Ac{Priority: 10, IpAddress: "192.168.5.7"}},
		{form("ip", "192.168.5.0", "scope", "net", "mask", "24", "action", "deny"), rpcapi.Ac{Priority: 10, Deny: true, Masked: true, IpAddress: "192.168.5.0", SubnetMask: "255.255.255.0"}},
		{form("ip", "10.0.0.0", "scope", "net", "mask", "255.0.255.0"), rpcapi.Ac{Priority: 10, Masked: true, IpAddress: "10.0.0.0", SubnetMask: "255.0.255.0"}},
		{form("ip", "2001:db8::", "scope", "net", "mask", "32"), rpcapi.Ac{Priority: 10, Masked: true, IpAddress: "2001:db8::", SubnetMask: "ffff:ffff::"}},
		{form("ip", "2001:DB8:0::1"), rpcapi.Ac{Priority: 10, IpAddress: "2001:db8::1"}},
		// An IPv6 mask in address form, as StrToMask6 takes it: contiguous,
		// or not (an entry of the config file, which ACValues shows in
		// address form and must save again as it is).
		{form("ip", "2001:db8::", "scope", "net", "mask", "FFFF::"), rpcapi.Ac{Priority: 10, Masked: true, IpAddress: "2001:db8::", SubnetMask: "ffff::"}},
		{form("ip", "2001:db8::", "scope", "net", "mask", "ffff:0:ffff::"), rpcapi.Ac{Priority: 10, Masked: true, IpAddress: "2001:db8::", SubnetMask: "ffff:0:ffff::"}},
		// An IPv4-mapped IPv6 address is the IPv4 address: the server reads it
		// back in that form.
		{form("ip", "::ffff:10.0.0.1"), rpcapi.Ac{Priority: 10, IpAddress: "10.0.0.1"}},
		{form("ip", "::ffff:10.0.0.0", "scope", "net", "mask", "8"), rpcapi.Ac{Priority: 10, Masked: true, IpAddress: "10.0.0.0", SubnetMask: "255.0.0.0"}},
		{form("ip", "::FFFF:10.0.0.0", "scope", "net", "mask", "255.255.0.0"), rpcapi.Ac{Priority: 10, Masked: true, IpAddress: "10.0.0.0", SubnetMask: "255.255.0.0"}},
	}
	for _, c := range cases {
		got, errs := ParseAC(c.f)
		if len(errs) != 0 || got != c.want {
			t.Errorf("%v: got %+v errs %#v, want %+v", c.f, got, errs, c.want)
		}
		if back, errs := ParseAC(ACValues(got)); len(errs) != 0 || back != got {
			t.Errorf("ACValues round trip of %+v: %+v %v", got, back, errs)
		}
	}
	if v := ACValues(rpcapi.Ac{Priority: 3, Deny: true, Masked: true, IpAddress: "10.0.0.0", SubnetMask: "255.255.0.0"}); !maps.Equal(v, map[string]string{"priority": "3", "action": "deny", "ip": "10.0.0.0", "scope": "net", "mask": "16"}) {
		t.Errorf("ACValues = %v", v)
	}
	if got := slices.Sorted(maps.Keys(ACValues(rpcapi.Ac{}))); !slices.Equal(got, slices.Sorted(slices.Values(ACFields))) {
		t.Errorf("ACValues keys %v != ACFields", got)
	}

	errCases := []struct {
		f     map[string]string
		field string
		key   string
	}{
		{form("ip", "10.0.0.1", "priority", "0"), "priority", "hubac.err_priority"},
		{form("ip", "10.0.0.1", "priority", ""), "priority", "hubac.err_required"},
		{form("ip", ""), "ip", "hubac.err_required"},
		{form("ip", "10.0.0"), "ip", "hubac.err_ip"},
		{form("ip", "10.0.0.1", "action", "x"), "action", "hubac.err_action"},
		{form("ip", "10.0.0.1", "scope", "x"), "scope", "hubac.err_scope"},
		{form("ip", "10.0.0.0", "scope", "net"), "mask", "hubac.err_required"},
		{form("ip", "10.0.0.0", "scope", "net", "mask", "33"), "mask", "hubac.err_mask"},
		{form("ip", "2001:db8::", "scope", "net", "mask", "255.255.0.0"), "mask", "hubac.err_mask"},
		{form("ip", "10.0.0.0", "scope", "net", "mask", "ffff::"), "mask", "hubac.err_mask"},
		{form("ip", "2001:db8::", "scope", "net", "mask", "fe80::%eth0"), "mask", "hubac.err_mask"},
		{form("ip", "2001:db8::", "scope", "net", "mask", "129"), "mask", "hubac.err_mask"},
	}
	for _, c := range errCases {
		if _, errs := ParseAC(c.f); errs[c.field] != c.key || len(errs) != 1 {
			t.Errorf("%v: errs %#v, want %s=%s", c.f, errs, c.field, c.key)
		}
	}
}
