// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// Limits of the Local Bridge names (spec 3.9, 3.10 and 5.3). The server
// validates none of them, so the web UI does.
const (
	// MaxTapNameLen is the longest TAP name accepted: the Server Manager allows
	// up to 11 characters, which fit in "tap_" plus the 15 bytes of a Linux
	// interface name.
	MaxTapNameLen = 11
	// MaxDeviceNameLen is the longest Linux interface name (IFNAMSIZ - 1 bytes).
	MaxDeviceNameLen = 15
)

// Reasons CheckTapName and CheckDeviceName reject a name.
var (
	ErrBridgeNameEmpty = errors.New("softether: Local Bridge device name is empty")
	ErrBridgeNameLong  = errors.New("softether: Local Bridge device name is too long")
	ErrBridgeNameChars = errors.New("softether: Local Bridge device name has a character that is not allowed")
)

// CheckTapName accepts 1 to 11 characters among ASCII letters, digits, '-', '_'
// and '.'. This is narrower than the Server Manager (inner spaces and
// "( ) # % &" too), to get interface names that are valid and easy to use in a
// shell. A longer name would be cut in silence by the server (spec 3.3).
func CheckTapName(name string) error {
	if name == "" {
		return ErrBridgeNameEmpty
	}
	if utf8.RuneCountInString(name) > MaxTapNameLen {
		return ErrBridgeNameLong
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return ErrBridgeNameChars
		}
	}
	return nil
}

// CheckDeviceName applies the rules of a Linux interface name to a physical
// adapter written by hand: 1 to 15 bytes, printable ASCII without spaces
// (0x21 to 0x7E), no '/' or ':', and not "." or "..".
func CheckDeviceName(name string) error {
	if name == "" {
		return ErrBridgeNameEmpty
	}
	if len(name) > MaxDeviceNameLen {
		return ErrBridgeNameLong
	}
	if name == "." || name == ".." {
		return ErrBridgeNameChars
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x21 || c > 0x7E || c == '/' || c == ':' {
			return ErrBridgeNameChars
		}
	}
	return nil
}

// TapInterface is the Linux interface the server creates for a TAP Local
// Bridge (GenerateTunName): "tap_", the name without edge spaces and in lower
// case, cut to 15 bytes. Names that differ only in case, or beyond the
// eleventh character, give the same interface: the second bridge stays online
// and not active (spec 3.16).
func TapInterface(name string) string {
	name = strings.Trim(name, " \t\r\n")
	if len(name) > MaxDeviceNameLen-len("tap_") {
		name = name[:MaxDeviceNameLen-len("tap_")]
	}
	return "tap_" + asciiLower(name)
}

// LooksLikeVPNDevice reports whether an adapter name contains "vpn", "tap" or
// "tun" in any case: the Server Manager asks for confirmation before bridging
// to such an adapter (SmBridgeDlgOnOk, spec 3.11).
func LooksLikeVPNDevice(name string) bool {
	l := asciiLower(name)
	return strings.Contains(l, "vpn") || strings.Contains(l, "tap") || strings.Contains(l, "tun")
}

// SameBridgeName compares two Hub or adapter names as the server does
// (StrCmpi): equal when they differ at most in the case of ASCII letters.
func SameBridgeName(a, b string) bool {
	return asciiLower(a) == asciiLower(b)
}

// asciiLower lower-cases the ASCII letters only, leaving every other byte as
// it is: the server does not fold the case of non-ASCII letters.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
