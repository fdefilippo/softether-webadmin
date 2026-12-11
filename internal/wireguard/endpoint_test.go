// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"errors"
	"strings"
	"testing"
)

func TestParseEndpoint(t *testing.T) {
	for _, c := range []struct{ host, port, want string }{
		{"VPN.example.org", "51820", "vpn.example.org:51820"},
		{"203.0.113.7", "443", "203.0.113.7:443"},
		{"localhost", "1", "localhost:1"},
		{"a-b.example.org", "65535", "a-b.example.org:65535"},
		{strings.Repeat("a", 63) + ".org", "80", strings.Repeat("a", 63) + ".org:80"},
		{"", "", ""},
		{"10.0.0.1", "00080", "10.0.0.1:80"},
		{"127.0.0.1", "51820", "127.0.0.1:51820"},
		{"192.168.1.10", "51820", "192.168.1.10:51820"},
	} {
		got, err := ParseEndpoint(c.host, c.port)
		if err != nil || got != c.want {
			t.Errorf("(%q, %q) = %q, %v; want %q", c.host, c.port, got, err, c.want)
		}
	}

	l63 := strings.Repeat("a", 63)
	max := l63 + "." + l63 + "." + l63 + "." + strings.Repeat("a", 61) // 253 characters
	for _, c := range []struct {
		name, host, port string
		err              error
	}{
		{"port 0", "a.org", "0", ErrEndpointPort},
		{"port 65536", "a.org", "65536", ErrEndpointPort},
		{"port 8a", "a.org", "8a", ErrEndpointPort},
		{"port empty", "a.org", "", ErrEndpointPort},
		{"port sign", "a.org", "+80", ErrEndpointPort},
		{"port long", "a.org", "000080", ErrEndpointPort},
		{"host empty", "", "80", ErrEndpointHost},
		{"IPv6", "::1", "80", ErrEndpointHost},
		{"host with a port", "a.org:80", "80", ErrEndpointHost},
		{"leading hyphen", "-a.org", "80", ErrEndpointHost},
		{"trailing hyphen", "a-.org", "80", ErrEndpointHost},
		{"label of 64", strings.Repeat("a", 64) + ".org", "80", ErrEndpointHost},
		{"name over 253", max + "a", "80", ErrEndpointHost},
		{"underscore", "a_b.org", "80", ErrEndpointHost},
		{"empty label", "a..org", "80", ErrEndpointHost},
		{"trailing dot", "a.org.", "80", ErrEndpointHost},
		{"leading zero", "203.0.113.007", "80", ErrEndpointHost},
		{"IPv4 out of range", "256.1.1.1", "80", ErrEndpointHost},
		{"IPv4 short", "1.2.3", "80", ErrEndpointHost},
		{"space", "a b.org", "80", ErrEndpointHost},
		{"non ASCII", "è.org", "80", ErrEndpointHost},
		{"host only", "a.org", "", ErrEndpointPort},
		{"port only", "", "80", ErrEndpointHost},
		{"unspecified", "0.0.0.0", "80", ErrEndpointHost},
		{"broadcast", "255.255.255.255", "80", ErrEndpointHost},
		{"multicast", "224.0.0.1", "80", ErrEndpointHost},
		{"multicast high", "239.255.255.250", "80", ErrEndpointHost},
	} {
		got, err := ParseEndpoint(c.host, c.port)
		if !errors.Is(err, c.err) || got != "" {
			t.Errorf("%s: (%q, %q) = %q, %v; want %v", c.name, c.host, c.port, got, err, c.err)
		}
	}
	if len(max) != 253 {
		t.Fatalf("test name has %d characters", len(max))
	}
	if got, err := ParseEndpoint(max, "80"); err != nil || got != max+":80" {
		t.Errorf("name of 253: %q, %v", got, err)
	}
}
