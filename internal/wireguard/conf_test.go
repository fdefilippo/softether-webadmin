// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

func TestRenderFull(t *testing.T) {
	c := ClientConfig{
		PrivateKey:      "PRIV",
		Address:         netip.MustParseAddr("192.168.30.201"),
		DNS:             netip.MustParseAddr("192.168.30.1"),
		ServerPublicKey: "PUB",
		PresharedKey:    "PSK",
		Endpoint:        "vpn.example.org:51820",
		AllowedIPs:      FullTunnel(),
	}
	want := "[Interface]\nPrivateKey = PRIV\nAddress = 192.168.30.201/32\nDNS = 192.168.30.1\n\n" +
		"[Peer]\nPublicKey = PUB\nPresharedKey = PSK\nEndpoint = vpn.example.org:51820\n" +
		"AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
	if got := c.Render(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderMinimal(t *testing.T) {
	c := ClientConfig{
		PrivateKey:      "PRIV",
		Address:         netip.MustParseAddr("192.168.30.201"),
		ServerPublicKey: "PUB",
		Endpoint:        "vpn.example.org:51820",
		AllowedIPs:      []netip.Prefix{netip.MustParsePrefix("192.168.30.0/24")},
	}
	want := "[Interface]\nPrivateKey = PRIV\nAddress = 192.168.30.201/32\n\n" +
		"[Peer]\nPublicKey = PUB\nEndpoint = vpn.example.org:51820\n" +
		"AllowedIPs = 192.168.30.0/24\nPersistentKeepalive = 25\n"
	if got := c.Render(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestConfFileName(t *testing.T) {
	cases := []struct{ name, user, want string }{
		{"telefono Mario", "mario", "telefono_Mario.conf"},
		{"", "mario", "mario.conf"},
		{"", "", "wireguard.conf"},
		{"àèì/..", "x", "x.conf"},
		{"abcdefghijklmnopqrst", "", "abcdefghijklmno.conf"},
	}
	for _, c := range cases {
		if got := ConfFileName(c.name, c.user); got != c.want {
			t.Errorf("ConfFileName(%q,%q) = %q, want %q", c.name, c.user, got, c.want)
		}
	}
}

// A ClientConfig printed or logged by mistake does not show its secrets.
func TestClientConfigRedacted(t *testing.T) {
	c := ClientConfig{
		PrivateKey:      "PRIVATE-SECRET",
		Address:         netip.MustParseAddr("192.168.30.201"),
		ServerPublicKey: "PUB",
		PresharedKey:    "PSK-SECRET",
		Endpoint:        "vpn.example.org:51820",
		AllowedIPs:      FullTunnel(),
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "conf", c, "ptr", &c)
	for _, out := range []string{
		fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprintf("%s", c),
		fmt.Sprintf("%v", &c), fmt.Sprintf("%+v", []ClientConfig{c}), logged.String(),
	} {
		if strings.Contains(out, "SECRET") {
			t.Errorf("secret in %q", out)
		}
		if !strings.Contains(out, "<redacted>") || !strings.Contains(out, "192.168.30.201") {
			t.Errorf("not the redacted form: %q", out)
		}
	}
}
