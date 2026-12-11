// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
)

// ClientConfig is what the configuration file of one client says.
type ClientConfig struct {
	PrivateKey string
	Address    netip.Addr
	// DNS is left out of the file when it is the zero Addr.
	DNS             netip.Addr
	ServerPublicKey string
	// PresharedKey is left out of the file when empty.
	PresharedKey string
	Endpoint     string
	AllowedIPs   []netip.Prefix
}

// String, GoString and LogValue never include the private key or the
// pre-shared key, so that a ClientConfig printed or logged by mistake does not
// leak them. Render is the only way to the secrets.
func (c ClientConfig) String() string {
	return fmt.Sprintf("ClientConfig{Address:%s DNS:%s ServerPublicKey:%s Endpoint:%s AllowedIPs:%v PrivateKey:<redacted> PresharedKey:<redacted>}",
		c.Address, c.DNS, c.ServerPublicKey, c.Endpoint, c.AllowedIPs)
}

// GoString implements fmt.GoStringer; see String.
func (c ClientConfig) GoString() string { return c.String() }

// LogValue implements slog.LogValuer; see String.
func (c ClientConfig) LogValue() slog.Value { return slog.StringValue(c.String()) }

// FullTunnel is the AllowedIPs of a client that sends all its traffic through
// the VPN.
func FullTunnel() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}
}

// Render returns the text of the wg-quick configuration file, lines ended by
// \n.
func (c ClientConfig) Render() string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + c.PrivateKey + "\n")
	b.WriteString("Address = " + netip.PrefixFrom(c.Address, c.Address.BitLen()).String() + "\n")
	if c.DNS.IsValid() {
		b.WriteString("DNS = " + c.DNS.String() + "\n")
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + c.ServerPublicKey + "\n")
	if c.PresharedKey != "" {
		b.WriteString("PresharedKey = " + c.PresharedKey + "\n")
	}
	b.WriteString("Endpoint = " + c.Endpoint + "\n")
	ips := make([]string, len(c.AllowedIPs))
	for i, p := range c.AllowedIPs {
		ips[i] = p.String()
	}
	b.WriteString("AllowedIPs = " + strings.Join(ips, ", ") + "\n")
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

// maxNameLen is the longest interface name wg-quick accepts; the file name
// (without .conf) becomes the interface name.
const maxNameLen = 15

// ConfFileName returns a safe name for the configuration file: the client's
// name, else the user's, else "wireguard". Only [A-Za-z0-9_=+.-] survive
// (spaces become _), and the name fits an interface name.
func ConfFileName(name, user string) string {
	for _, s := range []string{name, user} {
		if c := cleanName(s); c != "" {
			return c + ".conf"
		}
	}
	return "wireguard.conf"
}

// cleanName returns "" when nothing alphanumeric is left.
func cleanName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '_', r == '=', r == '+', r == '.', r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if len(out) > maxNameLen {
		out = strings.Trim(out[:maxNameLen], "._")
	}
	if !strings.ContainsAny(out, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") {
		return ""
	}
	return out
}
