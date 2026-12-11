// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// The ways an endpoint is wrong.
var (
	ErrEndpointHost = errors.New("wireguard: endpoint host is not a DNS name or an IPv4 address")
	ErrEndpointPort = errors.New("wireguard: endpoint port is not a number from 1 to 65535")
)

// ParseEndpoint checks the public address of the server, host and port as the
// user typed them, and returns it as "host:port": a DNS name (lower case) or
// an IPv4 address that a host can have (not 0.0.0.0, the broadcast or a
// multicast address), a port from 1 to 65535 without leading zeros. Both
// empty is the removal and gives "" and no error.
func ParseEndpoint(host, port string) (string, error) {
	host, port = strings.TrimSpace(host), strings.TrimSpace(port)
	if host == "" && port == "" {
		return "", nil
	}
	p, ok := validPort(port)
	if !ok {
		return "", ErrEndpointPort
	}
	h, ok := cleanHost(host)
	if !ok {
		return "", ErrEndpointHost
	}
	return h + ":" + strconv.Itoa(p), nil
}

// validPort is the port p as a number, false unless it is 1 to 65535 in at
// most 5 digits.
func validPort(p string) (int, bool) {
	if p == "" || len(p) > 5 {
		return 0, false
	}
	v := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, v >= 1 && v <= 65535
}

// cleanHost is host as an IPv4 address or a lower-case DNS name. A text of
// only digits and dots is an IPv4 address or nothing; 0.0.0.0, the broadcast
// and multicast addresses are no address of a server (private and loopback
// addresses are: a test bed or a LAN).
func cleanHost(host string) (string, bool) {
	if host == "" || len(host) > 253 {
		return "", false
	}
	if strings.Trim(host, "0123456789.") == "" {
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return "", false
		}
		return a.String(), true
	}
	host = strings.ToLower(host)
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	return host, true
}
