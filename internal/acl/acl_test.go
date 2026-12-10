// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package acl

import (
	"net/netip"
	"reflect"
	"regexp"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestVer(t *testing.T) {
	list := []rpcapi.Access{
		{Id: 1, Note: "a", Priority: 1, Protocol: 6},
		{Id: 2, Note: "b", Priority: 2},
	}
	v := Ver(list)
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(v) {
		t.Fatalf("Ver = %q, want 16 hex digits", v)
	}
	if v2 := Ver(append([]rpcapi.Access(nil), list...)); v2 != v {
		t.Errorf("same list, Ver %q != %q", v2, v)
	}
	for name, mut := range map[string]func(*rpcapi.Access){
		"Delay":       func(a *rpcapi.Access) { a.Delay = 5 },
		"RedirectUrl": func(a *rpcapi.Access) { a.RedirectUrl = "http://x" },
		"Note":        func(a *rpcapi.Access) { a.Note = "z" },
		"Id":          func(a *rpcapi.Access) { a.Id = 9 },
		"SrcMacMask":  func(a *rpcapi.Access) { a.SrcMacMask = []byte{255, 0, 0, 0, 0, 0} },
	} {
		c := append([]rpcapi.Access(nil), list...)
		mut(&c[1])
		if Ver(c) == v {
			t.Errorf("changing %s did not change Ver", name)
		}
	}
	swapped := []rpcapi.Access{list[1], list[0]}
	if Ver(swapped) == v {
		t.Error("order change did not change Ver")
	}

	acs := []rpcapi.Ac{{Id: 1, IpAddress: "10.0.0.1"}}
	if va := Ver(acs); va == "" || len(va) != 16 {
		t.Errorf("Ver(Ac) = %q", va)
	}
	if Ver([]rpcapi.Ac{}) != Ver([]rpcapi.Ac(nil)) {
		t.Error("nil and empty list must have the same Ver")
	}
}

func TestNormalize(t *testing.T) {
	cases := []struct {
		name string
		in   rpcapi.Access
		s    Strip
		want func(*rpcapi.Access)
	}{
		{"NT domain prefix", rpcapi.Access{SrcUsername: `DOM\mario`}, Strip{}, func(a *rpcapi.Access) { a.SrcUsername = "mario" }},
		{"NT domain suffix", rpcapi.Access{DestUsername: `mario@dom.local`}, Strip{}, func(a *rpcapi.Access) { a.DestUsername = "mario" }},
		{"include untouched", rpcapi.Access{SrcUsername: `include:C:\f@x`}, Strip{}, func(a *rpcapi.Access) {}},
		{"exclude upper untouched", rpcapi.Access{DestUsername: `EXCLUDE:/f\x`}, Strip{}, func(a *rpcapi.Access) {}},
		{"src port end", rpcapi.Access{SrcPortStart: 100, SrcPortEnd: 50}, Strip{}, func(a *rpcapi.Access) { a.SrcPortEnd = 100 }},
		{"dst port end zero", rpcapi.Access{DestPortStart: 22}, Strip{}, func(a *rpcapi.Access) { a.DestPortEnd = 22 }},
		{"port start zero", rpcapi.Access{SrcPortEnd: 50}, Strip{}, func(a *rpcapi.Access) {}},
		{"limits", rpcapi.Access{Delay: 20000, Jitter: 500, Loss: 101}, Strip{}, func(a *rpcapi.Access) { a.Delay, a.Jitter, a.Loss = 10000, 100, 100 }},
		{"within limits", rpcapi.Access{Delay: 10000, Jitter: 100, Loss: 100}, Strip{}, func(a *rpcapi.Access) {}},
		{"no simulation", rpcapi.Access{Delay: 5, Jitter: 6, Loss: 7}, Strip{NoSimulation: true}, func(a *rpcapi.Access) { a.Delay, a.Jitter, a.Loss = 0, 0, 0 }},
		{"no include file", rpcapi.Access{SrcUsername: "include:/x", DestUsername: "exclude:/y"}, Strip{NoIncludeFile: true}, func(a *rpcapi.Access) { a.SrcUsername, a.DestUsername = "", "" }},
		{"no include file, plain name", rpcapi.Access{SrcUsername: `D\u`}, Strip{NoIncludeFile: true}, func(a *rpcapi.Access) { a.SrcUsername = "u" }},
	}
	for _, c := range cases {
		want := c.in
		c.want(&want)
		if got := Normalize(c.in, c.s); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, want)
		}
	}
	// The input is not modified.
	in := rpcapi.Access{SrcUsername: `D\u`, Delay: 99999, SrcIpAddress6: []byte{1}}
	_ = Normalize(in, Strip{NoSimulation: true})
	if in.SrcUsername != `D\u` || in.Delay != 99999 {
		t.Errorf("input modified: %+v", in)
	}
}

func TestSame(t *testing.T) {
	r1 := rpcapi.Access{Id: 1, Note: "a", Priority: 1}
	r2 := rpcapi.Access{Id: 2, Note: "b", Priority: 2, Delay: 3}
	r3 := rpcapi.Access{Id: 3, Note: "c", Priority: 3}
	list := []rpcapi.Access{r1, r2, r3}

	perm := []rpcapi.Access{r3, r1, r2}
	for i := range perm {
		perm[i].Id = uint32(10 + i)
	}
	if !Same(list, perm) {
		t.Error("permutation with other IDs must be the same")
	}
	d := append([]rpcapi.Access(nil), list...)
	d[1].Delay = 4
	if Same(list, d) {
		t.Error("different Delay must differ")
	}
	if Same(list, list[:2]) || Same(list[:2], list) {
		t.Error("one element more must differ")
	}
	if Same([]rpcapi.Access{r1, r1}, []rpcapi.Access{r1}) || Same([]rpcapi.Access{r1}, []rpcapi.Access{r1, r1}) {
		t.Error("two identical rules against one must differ")
	}
	if Same([]rpcapi.Access{r1, r1, r2}, []rpcapi.Access{r1, r2, r2}) {
		t.Error("multiset with same size but other counts must differ")
	}
	if !Same(nil, []rpcapi.Access{}) {
		t.Error("nil and empty are the same")
	}
	// The server correction makes two forms equal.
	if !Same([]rpcapi.Access{{SrcUsername: `D\u`}}, []rpcapi.Access{{SrcUsername: "u"}}) {
		t.Error("lists must be compared in normalized form")
	}
	// nil and empty byte slices are the same.
	if !Same([]rpcapi.Access{{SrcMacAddress: []byte{}}}, []rpcapi.Access{{}}) {
		t.Error("empty and nil bin must be the same")
	}
}

func TestReadForm(t *testing.T) {
	v4 := ReadForm(rpcapi.Access{Id: 5, Note: "n"})
	if v4.Id != 5 || v4.Note != "n" || v4.SrcIpAddress != "0.0.0.0" || v4.SrcSubnetMask != "0.0.0.0" ||
		v4.DestIpAddress != "0.0.0.0" || v4.DestSubnetMask != "0.0.0.0" {
		t.Errorf("IPv4 rule: %+v", v4)
	}
	for name, b := range map[string][]byte{
		"SrcMacAddress": v4.SrcMacAddress, "SrcMacMask": v4.SrcMacMask, "DstMacAddress": v4.DstMacAddress, "DstMacMask": v4.DstMacMask,
	} {
		if !reflect.DeepEqual(b, make([]byte, 6)) {
			t.Errorf("%s = %v, want 6 zero bytes", name, b)
		}
	}
	for name, b := range map[string][]byte{
		"SrcIpAddress6": v4.SrcIpAddress6, "SrcSubnetMask6": v4.SrcSubnetMask6, "DestIpAddress6": v4.DestIpAddress6, "DestSubnetMask6": v4.DestSubnetMask6,
	} {
		if !reflect.DeepEqual(b, make([]byte, 16)) {
			t.Errorf("%s = %v, want 16 zero bytes", name, b)
		}
	}
	// An IPv4 rule keeps its values, a short MAC is zero-filled.
	r := ReadForm(rpcapi.Access{SrcIpAddress: "10.0.0.1", SrcSubnetMask: "255.0.0.0", SrcMacAddress: []byte{1, 2}, SrcIpAddress6: []byte{9}})
	if r.SrcIpAddress != "10.0.0.1" || r.SrcSubnetMask != "255.0.0.0" || !reflect.DeepEqual(r.SrcMacAddress, []byte{1, 2, 0, 0, 0, 0}) {
		t.Errorf("IPv4 rule with values: %+v", r)
	}
	if !reflect.DeepEqual(r.SrcIpAddress6, make([]byte, 16)) {
		t.Errorf("IPv6 fields of an IPv4 rule must be zero: %v", r.SrcIpAddress6)
	}
	// An IPv6 rule gets the sentinels in the IPv4 fields and keeps its IPv6 values.
	a6 := v6("2001:db8::")
	r = ReadForm(rpcapi.Access{IsIPv6: true, SrcIpAddress: "10.0.0.1", SrcIpAddress6: a6})
	if r.SrcIpAddress != "223.255.255.253" || r.SrcSubnetMask != "255.255.255.255" ||
		r.DestIpAddress != "223.255.255.253" || r.DestSubnetMask != "255.255.255.255" {
		t.Errorf("IPv6 rule sentinels: %+v", r)
	}
	if !reflect.DeepEqual(r.SrcIpAddress6, a6) || !reflect.DeepEqual(r.DestSubnetMask6, make([]byte, 16)) {
		t.Errorf("IPv6 rule fields: %+v", r)
	}
	// The input is not modified.
	in := rpcapi.Access{IsIPv6: true, SrcIpAddress: "10.0.0.1"}
	_ = ReadForm(in)
	if in.SrcIpAddress != "10.0.0.1" || in.SrcMacAddress != nil {
		t.Errorf("input modified: %+v", in)
	}
}

func TestSameReadForm(t *testing.T) {
	// A wanted rule with nil MACs and IPv6 fields equals its read form.
	want := rpcapi.Access{Priority: 1, Protocol: 6, DestPortStart: 22, DestPortEnd: 22, SrcIpAddress: "10.0.0.0", SrcSubnetMask: "255.0.0.0"}
	read := ReadForm(want)
	read.Id = 4
	if !Same([]rpcapi.Access{want}, []rpcapi.Access{read}) {
		t.Error("a wanted IPv4 rule must equal its read form")
	}
	// An IPv6 rule with empty IPv4 fields equals one with the sentinels.
	w6 := rpcapi.Access{IsIPv6: true, SrcIpAddress6: v6("2001:db8::"), SrcSubnetMask6: v6("ffff:ffff::")}
	r6 := w6
	r6.SrcIpAddress, r6.SrcSubnetMask, r6.DestIpAddress, r6.DestSubnetMask = "223.255.255.253", "255.255.255.255", "223.255.255.253", "255.255.255.255"
	r6.Id = 2
	if !Same([]rpcapi.Access{w6}, []rpcapi.Access{r6}) {
		t.Error("an IPv6 rule with empty IPv4 fields must equal the read one")
	}
	// IPv4 values of an IPv6 rule do not count.
	w6b := w6
	w6b.SrcIpAddress = "1.2.3.4"
	if !Same([]rpcapi.Access{w6b}, []rpcapi.Access{r6}) {
		t.Error("IPv4 fields of an IPv6 rule must not count")
	}
	// A real difference is still seen.
	w6c := w6
	w6c.SrcSubnetMask6 = v6("ffff::")
	if Same([]rpcapi.Access{w6c}, []rpcapi.Access{r6}) {
		t.Error("different IPv6 mask must differ")
	}
}

func TestSameAC(t *testing.T) {
	a := rpcapi.Ac{Id: 1, Priority: 1, IpAddress: "10.0.0.1"}
	b := rpcapi.Ac{Id: 2, Priority: 2, Deny: true, IpAddress: "10.0.0.2"}
	b2 := b
	b2.Id = 7
	if !SameAC([]rpcapi.Ac{a, b}, []rpcapi.Ac{b2, {Priority: 1, IpAddress: "10.0.0.1"}}) {
		t.Error("permutation with other IDs must be the same")
	}
	c := b
	c.Deny = false
	if SameAC([]rpcapi.Ac{a, b}, []rpcapi.Ac{a, c}) {
		t.Error("different Deny must differ")
	}
	if SameAC([]rpcapi.Ac{a, a}, []rpcapi.Ac{a}) {
		t.Error("multiset must differ")
	}
	// The server always sends SubnetMask and reads it only when Masked: a
	// host entry written with "" reads back with a zero mask.
	for _, zero := range []string{"0.0.0.0", "::", ""} {
		read := a
		read.SubnetMask = zero
		if !SameAC([]rpcapi.Ac{a}, []rpcapi.Ac{read}) {
			t.Errorf("host entry with mask %q must be the same as with none", zero)
		}
	}
	n := rpcapi.Ac{Priority: 1, Masked: true, IpAddress: "10.0.0.0", SubnetMask: "255.0.0.0"}
	n2 := n
	n2.SubnetMask = "255.255.0.0"
	if SameAC([]rpcapi.Ac{n}, []rpcapi.Ac{n2}) {
		t.Error("network entries with different masks must differ")
	}
}

func TestLosses(t *testing.T) {
	list := []rpcapi.Access{{Id: 1}, {Id: 2, Delay: 0}, {Id: 3, Delay: 100}}
	got := Losses(list, Strip{NoSimulation: true})
	want := []Loss{{ID: 3, Fields: []string{"simulation"}, Option: "no_delay_jitter_packet_loss"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("simulation: got %+v, want %+v", got, want)
	}
	if got := Losses(list, Strip{}); got != nil {
		t.Errorf("no strip: got %+v, want nil", got)
	}

	list = []rpcapi.Access{{Id: 1, SrcUsername: "exclude:/f"}, {Id: 2, SrcUsername: "u"}}
	got = Losses(list, Strip{NoIncludeFile: true})
	want = []Loss{{ID: 1, Fields: []string{"src_user"}, Option: "no_access_list_include_file"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("include: got %+v, want %+v", got, want)
	}
	if got := Losses(list, Strip{NoSimulation: true}); got != nil {
		t.Errorf("include name without NoIncludeFile option: got %+v, want nil", got)
	}

	list = []rpcapi.Access{{Id: 4, SrcUsername: "Include:/a", DestUsername: "EXCLUDE:/b", Jitter: 1}}
	got = Losses(list, Strip{NoSimulation: true, NoIncludeFile: true})
	want = []Loss{
		{ID: 4, Fields: []string{"simulation"}, Option: "no_delay_jitter_packet_loss"},
		{ID: 4, Fields: []string{"src_user", "dst_user"}, Option: "no_access_list_include_file"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("both: got %+v, want %+v", got, want)
	}

	if got := Losses([]rpcapi.Access{{Id: 1, Note: "x"}}, Strip{NoSimulation: true, NoIncludeFile: true}); got != nil {
		t.Errorf("untouched list: got %+v, want nil", got)
	}
}

func v6(s string) []byte {
	b := netip.MustParseAddr(s).As16()
	return b[:]
}

func TestSummary(t *testing.T) {
	r := rpcapi.Access{
		SrcIpAddress: "10.0.0.0", SrcSubnetMask: "255.0.0.0",
		Protocol: 6, DestPortStart: 22, DestPortEnd: 22, SrcUsername: "tecnici",
	}
	want := []Part{
		{"hubacl.sum_src", []any{"10.0.0.0/8"}},
		{"hubacl.sum_proto", []any{"TCP"}},
		{"hubacl.sum_dst_port", []any{"22"}},
		{"hubacl.sum_src_user", []any{"tecnici"}},
	}
	if got := Summary(r); !reflect.DeepEqual(got, want) {
		t.Errorf("v4: got %+v, want %+v", got, want)
	}

	r = rpcapi.Access{SrcIpAddress: "10.0.0.0", SrcSubnetMask: "255.0.255.0"}
	if got := Summary(r); !reflect.DeepEqual(got, []Part{{"hubacl.sum_src", []any{"10.0.0.0/255.0.255.0"}}}) {
		t.Errorf("noncontiguous: got %+v", got)
	}

	if got := Summary(rpcapi.Access{}); !reflect.DeepEqual(got, []Part{{Key: "hubacl.sum_all"}}) {
		t.Errorf("empty: got %+v", got)
	}
	// Fields the server ignores for the family do not count.
	if got := Summary(rpcapi.Access{IsIPv6: true, SrcIpAddress: "10.0.0.0", SrcSubnetMask: "255.0.0.0"}); !reflect.DeepEqual(got, []Part{{Key: "hubacl.sum_all"}}) {
		t.Errorf("v6 rule with v4 fields: got %+v", got)
	}

	r = rpcapi.Access{
		IsIPv6:        true,
		SrcIpAddress6: v6("2001:db8::"), SrcSubnetMask6: v6("ffff:ffff::"),
		DestIpAddress6: v6("::1"), DestSubnetMask6: v6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
	}
	want = []Part{
		{"hubacl.sum_src", []any{"2001:db8::/32"}},
		{"hubacl.sum_dst", []any{"::1/128"}},
	}
	if got := Summary(r); !reflect.DeepEqual(got, want) {
		t.Errorf("v6: got %+v, want %+v", got, want)
	}

	// A zero mask with an address is a /0; an unknown protocol is its number;
	// MAC arrays are ignored when the check is off.
	r = rpcapi.Access{SrcIpAddress: "10.1.2.3", SrcSubnetMask: "0.0.0.0", Protocol: 47,
		SrcMacAddress: []byte{1, 2, 3, 4, 5, 6}, SrcMacMask: []byte{255, 255, 255, 255, 255, 255}}
	want = []Part{{"hubacl.sum_src", []any{"10.1.2.3/0"}}, {"hubacl.sum_proto", []any{"47"}}}
	if got := Summary(r); !reflect.DeepEqual(got, want) {
		t.Errorf("zero mask: got %+v, want %+v", got, want)
	}

	// Everything, in the order of GetAccessListStr.
	r = rpcapi.Access{
		SrcIpAddress: "1.2.3.4", SrcSubnetMask: "255.255.255.255",
		DestIpAddress: "10.0.0.0", DestSubnetMask: "255.255.0.0",
		Protocol:     99,
		SrcPortStart: 1000, SrcPortEnd: 2000, DestPortStart: 80, DestPortEnd: 80,
		SrcUsername: "a", DestUsername: "b",
		CheckSrcMac: true, SrcMacAddress: []byte{0, 0xab, 1, 2, 3, 4}, SrcMacMask: []byte{255, 255, 255, 255, 255, 255},
		CheckDstMac: true, DstMacAddress: []byte{0, 0xcd, 1, 2, 3, 4}, DstMacMask: []byte{255, 255, 255, 0, 0, 0},
		CheckTcpState: true, Established: true,
		Delay: 10, Jitter: 20, Loss: 30, RedirectUrl: "http://x/",
	}
	want = []Part{
		{"hubacl.sum_src", []any{"1.2.3.4/32"}},
		{"hubacl.sum_dst", []any{"10.0.0.0/16"}},
		{"hubacl.sum_proto", []any{"99"}},
		{"hubacl.sum_src_port", []any{"1000-2000"}},
		{"hubacl.sum_dst_port", []any{"80"}},
		{"hubacl.sum_src_user", []any{"a"}},
		{"hubacl.sum_dst_user", []any{"b"}},
		{"hubacl.sum_src_mac", []any{"00-AB-01-02-03-04/FF-FF-FF-FF-FF-FF"}},
		{"hubacl.sum_dst_mac", []any{"00-CD-01-02-03-04/FF-FF-FF-00-00-00"}},
		{"hubacl.sum_tcp_established", nil},
		{"hubacl.sum_delay", []any{"10"}},
		{"hubacl.sum_jitter", []any{"20"}},
		{"hubacl.sum_loss", []any{"30"}},
		{"hubacl.sum_redirect", []any{"http://x/"}},
	}
	if got := Summary(r); !reflect.DeepEqual(got, want) {
		t.Errorf("full: got %+v\nwant %+v", got, want)
	}

	r.CheckTcpState, r.Established, r.Discard = true, false, true
	got := Summary(r)
	for _, p := range got {
		switch p.Key {
		case "hubacl.sum_delay", "hubacl.sum_jitter", "hubacl.sum_loss", "hubacl.sum_tcp_established":
			t.Errorf("unexpected part %s for a Discard, unestablished rule", p.Key)
		}
	}
	found := false
	for _, p := range got {
		if p.Key == "hubacl.sum_tcp_unestablished" {
			found = true
		}
	}
	if !found {
		t.Error("missing sum_tcp_unestablished")
	}

	if !IsIPv6(rpcapi.Access{IsIPv6: true}) || IsIPv6(rpcapi.Access{}) {
		t.Error("IsIPv6")
	}
}
