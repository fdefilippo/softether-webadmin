// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import "errors"

// MaxHubNameLen is the longest Virtual Hub name in bytes (MAX_HUBNAME_LEN).
const MaxHubNameLen = 255

// Reasons CheckHubName rejects a Virtual Hub name.
var (
	ErrHubNameEmpty = errors.New("softether: Hub name is empty")
	ErrHubNameChars = errors.New("softether: Hub name has a character that is not allowed")
	ErrHubNameEdge  = errors.New("softether: Hub name starts or ends with a space or a dot")
	ErrHubNameLong  = errors.New("softether: Hub name is longer than 255 bytes")
)

// IsSafeChar reports whether c is allowed in a Hub name: the ASCII letters and
// digits, space and ( ) - _ # % & . (SoftEther's IsSafeChar).
func IsSafeChar(c rune) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case ' ', '(', ')', '-', '_', '#', '%', '&', '.':
		return true
	}
	return false
}

// CheckHubName applies the rules vpnserver applies to a Hub name, in this
// order: not empty, at most 255 bytes, only safe characters, no space or dot at
// either end. A name the server would accept returns nil.
//
// The real server silently truncates a longer name instead of refusing it, so
// the web UI rejects it here rather than create a Hub with another name.
func CheckHubName(name string) error {
	switch {
	case name == "":
		return ErrHubNameEmpty
	case len(name) > MaxHubNameLen:
		return ErrHubNameLong
	}
	for _, c := range name {
		if !IsSafeChar(c) {
			return ErrHubNameChars
		}
	}
	if edge := func(b byte) bool { return b == ' ' || b == '.' }; edge(name[0]) || edge(name[len(name)-1]) {
		return ErrHubNameEdge
	}
	return nil
}
