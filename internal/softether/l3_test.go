// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"errors"
	"net/netip"
	"testing"
)

func TestParseIPv4(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want error
	}{
		{"10.1.0.1", nil},
		{" 10.1.0.1 ", nil},
		{"abc", ErrL3IP},
		{"10.1.0", ErrL3IP},
		{"::1", ErrL3IP},
		{"::ffff:10.1.0.1", ErrL3IP},
		{"010.1.0.1", ErrL3IP},
		{"10.1.0.1/24", ErrL3IP},
		{"", ErrL3IP},
	} {
		a, err := ParseIPv4(tc.in)
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("ParseIPv4(%q) error = %v, want %v", tc.in, err, tc.want)
			continue
		}
		if tc.want == nil && a.String() != "10.1.0.1" {
			t.Errorf("ParseIPv4(%q) = %v", tc.in, a)
		}
	}
}

func TestParseMask(t *testing.T) {
	for _, tc := range []struct {
		in   string
		bits int
		err  error
	}{
		{"255.255.255.0", 24, nil},
		{"/24", 24, nil},
		{"24", 24, nil},
		{" 24 ", 24, nil},
		{"0", 0, nil},
		{"/0", 0, nil},
		{"0.0.0.0", 0, nil},
		{"32", 32, nil},
		{"255.255.255.255", 32, nil},
		{"255.0.255.0", 0, ErrL3Mask},
		{"33", 0, ErrL3Mask},
		{"/x", 0, ErrL3Mask},
		{"", 0, ErrL3Mask},
		{"-1", 0, ErrL3Mask},
		{"+24", 0, ErrL3Mask},
		{"//24", 0, ErrL3Mask},
	} {
		bits, err := ParseMask(tc.in)
		if !errors.Is(err, tc.err) || (tc.err == nil && err != nil) {
			t.Errorf("ParseMask(%q) error = %v, want %v", tc.in, err, tc.err)
			continue
		}
		if tc.err == nil && bits != tc.bits {
			t.Errorf("ParseMask(%q) = %d, want %d", tc.in, bits, tc.bits)
		}
	}
}

func TestDottedMask(t *testing.T) {
	for bits, want := range map[int]string{
		0: "0.0.0.0", 24: "255.255.255.0", 30: "255.255.255.252", 32: "255.255.255.255",
	} {
		if got := DottedMask(bits); got != want {
			t.Errorf("DottedMask(%d) = %q, want %q", bits, got, want)
		}
	}
}

func TestCheckL3Interface(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want error
	}{
		{"10.1.0.1/24", nil},
		{"192.168.1.254/24", nil},
		{"10.0.0.1/30", nil},
		{"10.1.0.1/31", ErrL3MaskRange},
		{"10.1.0.1/32", ErrL3MaskRange},
		{"10.1.0.1/0", ErrL3MaskRange},
		{"127.0.0.1/8", ErrL3NotUnicast},
		{"224.0.0.1/24", ErrL3NotUnicast},
		{"0.1.2.3/8", ErrL3NotUnicast},
		{"10.1.0.0/24", ErrL3NetworkAddr},
		{"10.1.0.255/24", ErrL3Broadcast},
	} {
		err := CheckL3Interface(netip.MustParsePrefix(tc.in))
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("CheckL3Interface(%s) = %v, want %v", tc.in, err, tc.want)
		}
	}
}

func TestCheckL3RouteNet(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want error
	}{
		{"0.0.0.0/0", nil},
		{"10.0.0.0/8", nil},
		{"10.9.9.9/32", nil},
		{"10.0.0.1/8", ErrL3NotAligned},
	} {
		err := CheckL3RouteNet(netip.MustParsePrefix(tc.in))
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("CheckL3RouteNet(%s) = %v, want %v", tc.in, err, tc.want)
		}
	}
}

func TestCheckL3Gateway(t *testing.T) {
	ifs := []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24"), netip.MustParsePrefix("10.2.0.1/16")}
	for _, tc := range []struct {
		gw   string
		ifs  []netip.Prefix
		want error
	}{
		{"10.1.0.254", ifs, nil},
		{"10.2.200.1", ifs, nil},
		{"10.3.0.1", ifs, ErrL3GatewayOutside},
		{"10.1.0.254", nil, ErrL3GatewayOutside},
		{"10.1.0.1", ifs, ErrL3GatewayReserved},
		{"10.2.0.1", ifs, ErrL3GatewayReserved},
		{"10.1.0.0", ifs, ErrL3GatewayReserved},
		{"10.1.0.255", ifs, ErrL3GatewayReserved},
		{"10.2.255.255", ifs, ErrL3GatewayReserved},
		{"127.0.0.1", ifs, ErrL3NotUnicast},
		{"224.0.0.1", ifs, ErrL3NotUnicast},
	} {
		err := CheckL3Gateway(netip.MustParseAddr(tc.gw), tc.ifs)
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("CheckL3Gateway(%s) = %v, want %v", tc.gw, err, tc.want)
		}
	}
}

func TestL3Overlap(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"10.1.0.1/24", "10.1.0.5/16", true},
		{"10.1.0.5/16", "10.1.0.1/24", true},
		{"10.1.0.1/24", "10.1.1.1/24", false},
		{"10.1.0.1/24", "10.1.0.200/24", true},
	} {
		if got := L3Overlap(netip.MustParsePrefix(tc.a), netip.MustParsePrefix(tc.b)); got != tc.want {
			t.Errorf("L3Overlap(%s, %s) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
