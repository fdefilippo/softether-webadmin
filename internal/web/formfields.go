// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// boolText is the form value of a switch: "1" when on, "0" when off.
func boolText(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// hasControl reports whether s holds a control character (below 0x20, or
// DEL), which no text field of these pages accepts.
func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// boolField reads a switch of a form together with its original value.
// The box is on only when its single value is exactly "1" and off when
// absent; orig_<name> must be a single "1" or "0". Anything else (a missing
// or odd orig, a repeated field) is ok == false: the form was not made by
// this page.
func boolField(form url.Values, name string) (value, orig, ok bool) {
	boxes, origs := form[name], form["orig_"+name]
	if len(boxes) > 1 || len(origs) != 1 || (origs[0] != "0" && origs[0] != "1") {
		return false, false, false
	}
	return len(boxes) == 1 && boxes[0] == "1", origs[0] == "1", true
}

// maxPortsInput is the longest "ports" text accepted: 256 bytes is far more
// than 64 ports need, and longer text is not shown again.
const maxPortsInput = 256

// wellFormedOrigPorts reports whether orig_ports can be a list this page
// produced (canonicalPorts: digits and commas, possibly empty). It does not
// parse it: a list from the server may hold what the form would refuse.
func wellFormedOrigPorts(orig string) bool {
	return len(orig) <= maxPortsInput && !strings.ContainsFunc(orig, func(r rune) bool { return r != ',' && (r < '0' || r > '9') })
}

// parseUDPPorts reads a list of UDP ports separated by commas and spaces. It
// returns the ports sorted (never nil, so that it encodes as [] and not as
// null) and, on failure, the catalog key of the error. Empty items are
// skipped; an empty list is valid.
func parseUDPPorts(raw string) ([]uint32, string) {
	if len(raw) > maxPortsInput {
		return nil, "protocols.ports_bad"
	}
	ports := []uint32{}
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n' }) {
		n, err := strconv.ParseUint(item, 10, 16)
		if err != nil || n == 0 {
			return nil, "protocols.ports_bad"
		}
		ports = append(ports, uint32(n))
	}
	slices.Sort(ports)
	if len(slices.Compact(slices.Clone(ports))) != len(ports) {
		return nil, "protocols.ports_duplicate"
	}
	return ports, ""
}

// checkboxField reads a check box of a form: absent is off, a single "1" is on.
// Anything else (a repeated field, another value) is ok == false: the form was
// not made by this page.
func checkboxField(form url.Values, name string) (on, ok bool) {
	switch v := form[name]; {
	case len(v) == 0:
		return false, true
	case len(v) == 1 && v[0] == "1":
		return true, true
	}
	return false, false
}

// digitsUint32 reads a number of a form: digits only, no sign, that fits 32 bits,
// with the spaces around it ignored. ok is false for anything else, the empty
// text included. It is the one way the cascade forms read a number.
func digitsUint32(s string) (n uint32, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}
