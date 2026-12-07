// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckTapName(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"lab", nil},
		{"a", nil},
		{"abcdefghijk", nil}, // 11 characters
		{"Lab-1_x.y", nil},
		{"", ErrBridgeNameEmpty},
		{"abcdefghijkl", ErrBridgeNameLong}, // 12 characters
		{"a b", ErrBridgeNameChars},
		{"a/b", ErrBridgeNameChars},
		{"è", ErrBridgeNameChars},
		{"a#b", ErrBridgeNameChars},
		{"a(b", ErrBridgeNameChars},
		{" lab", ErrBridgeNameChars},
	} {
		if got := CheckTapName(tc.name); !errors.Is(got, tc.want) {
			t.Errorf("CheckTapName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCheckDeviceName(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"eth0", nil},
		{"enp1s0", nil},
		{"br-lan", nil},
		{"eth0.100", nil},
		{strings.Repeat("a", 15), nil},
		{"", ErrBridgeNameEmpty},
		{strings.Repeat("a", 16), ErrBridgeNameLong},
		{"è" + strings.Repeat("a", 14), ErrBridgeNameLong}, // 16 bytes, 15 characters
		{"a b", ErrBridgeNameChars},
		{"a/b", ErrBridgeNameChars},
		{"a:b", ErrBridgeNameChars},
		{".", ErrBridgeNameChars},
		{"..", ErrBridgeNameChars},
		{"è", ErrBridgeNameChars},
		{"a\tb", ErrBridgeNameChars},
		{"a\x7fb", ErrBridgeNameChars},
	} {
		if got := CheckDeviceName(tc.name); !errors.Is(got, tc.want) {
			t.Errorf("CheckDeviceName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestTapInterface: spec 3.10, checked against vpnserver 5.2.5189 (LAB gave
// tap_lab, abcdefghijkX gave tap_abcdefghijk).
func TestTapInterface(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"lab", "tap_lab"},
		{"LAB", "tap_lab"},
		{"abcdefghijklmnop", "tap_abcdefghijk"},
		{"abcdefghijkX", "tap_abcdefghijk"},
	} {
		if got := TapInterface(tc.name); got != tc.want {
			t.Errorf("TapInterface(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestLooksLikeVPNDevice(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"tap_lab", true},
		{"vpn_x", true},
		{"TUN0", true},
		{"mytap", true},
		{"eth0", false},
		{"enp1s0", false},
	} {
		if got := LooksLikeVPNDevice(tc.name); got != tc.want {
			t.Errorf("LooksLikeVPNDevice(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSameBridgeName(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"DEFAULT", "default", true},
		{"eth0", "ETH0", true},
		{"eth0", "eth1", false},
		{"Città", "CITTÀ", false}, // ASCII letters only, as the server compares
		{"Città", "CITTà", true},
		{"", "", true},
	} {
		if got := SameBridgeName(tc.a, tc.b); got != tc.want {
			t.Errorf("SameBridgeName(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
