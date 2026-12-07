// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestParseUDPPorts(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []uint32
		err  string
	}{
		{"1194, 5555", []uint32{1194, 5555}, ""},
		{"5555 1194", []uint32{1194, 5555}, ""},
		{"1194,5555,", []uint32{1194, 5555}, ""},
		{"65535", []uint32{65535}, ""},
		{"", []uint32{}, ""},
		{"  ", []uint32{}, ""},
		{"0", nil, "protocols.ports_bad"},
		{"65536", nil, "protocols.ports_bad"},
		{"a", nil, "protocols.ports_bad"},
		{"-1", nil, "protocols.ports_bad"},
		{"+1194", nil, "protocols.ports_bad"},
		{"1194,,x", nil, "protocols.ports_bad"},
		{"99999999999999999999", nil, "protocols.ports_bad"},
		{"1194,1194", nil, "protocols.ports_duplicate"},
		{"1194 5555 1194", nil, "protocols.ports_duplicate"},
		{strings.Repeat("1 ", 129), nil, "protocols.ports_bad"}, // 258 bytes
	} {
		got, key := parseUDPPorts(tc.in)
		if key != tc.err {
			t.Errorf("%q: error %q, want %q", tc.in, key, tc.err)
			continue
		}
		if key != "" {
			continue
		}
		if got == nil || !slices.Equal(got, tc.want) {
			t.Errorf("%q: %#v, want %#v (non-nil)", tc.in, got, tc.want)
		}
	}
}

func TestBoolField(t *testing.T) {
	for _, tc := range []struct {
		name            string
		form            url.Values
		value, orig, ok bool
	}{
		{"on, was on", url.Values{"x": {"1"}, "orig_x": {"1"}}, true, true, true},
		{"off, was on", url.Values{"orig_x": {"1"}}, false, true, true},
		{"on, was off", url.Values{"x": {"1"}, "orig_x": {"0"}}, true, false, true},
		{"off, was off", url.Values{"orig_x": {"0"}}, false, false, true},
		{"other value is not on", url.Values{"x": {"on"}, "orig_x": {"0"}}, false, false, true},
		{"missing orig", url.Values{"x": {"1"}}, false, false, false},
		{"orig yes", url.Values{"x": {"1"}, "orig_x": {"yes"}}, false, false, false},
		{"orig empty", url.Values{"orig_x": {""}}, false, false, false},
		{"duplicate box", url.Values{"x": {"1", "1"}, "orig_x": {"1"}}, false, false, false},
		{"duplicate orig", url.Values{"x": {"1"}, "orig_x": {"1", "1"}}, false, false, false},
	} {
		value, orig, ok := boolField(tc.form, "x")
		if ok != tc.ok {
			t.Errorf("%s: ok %v, want %v", tc.name, ok, tc.ok)
			continue
		}
		if ok && (value != tc.value || orig != tc.orig) {
			t.Errorf("%s: value %v orig %v, want %v %v", tc.name, value, orig, tc.value, tc.orig)
		}
	}
}

func TestCheckboxField(t *testing.T) {
	for _, tc := range []struct {
		form    url.Values
		on, ok  bool
		comment string
	}{
		{url.Values{}, false, true, "absent"},
		{url.Values{"x": {"1"}}, true, true, "on"},
		{url.Values{"x": {"0"}}, false, false, "another value"},
		{url.Values{"x": {""}}, false, false, "empty"},
		{url.Values{"x": {"on"}}, false, false, "browser default"},
		{url.Values{"x": {"1", "1"}}, false, false, "repeated"},
	} {
		if on, ok := checkboxField(tc.form, "x"); on != tc.on || ok != tc.ok {
			t.Errorf("%s: %v %v, want %v %v", tc.comment, on, ok, tc.on, tc.ok)
		}
	}
}

func TestDigitsUint32(t *testing.T) {
	for _, tc := range []struct {
		in string
		n  uint32
		ok bool
	}{
		{"0", 0, true}, {"8", 8, true}, {"007", 7, true}, {"4294967295", 4294967295, true},
		{"4294967296", 0, false}, {"", 0, false}, {" 8", 8, true}, {"8 ", 8, true}, {" 8\t", 8, true}, {"   ", 0, false}, {"8 8", 0, false}, {"+8", 0, false},
		{"-1", 0, false}, {"1.5", 0, false}, {"1e3", 0, false}, {"0x10", 0, false}, {"٣", 0, false},
		{"99999999999999999999", 0, false},
	} {
		if n, ok := digitsUint32(tc.in); n != tc.n || ok != tc.ok {
			t.Errorf("%q: %d %v, want %d %v", tc.in, n, ok, tc.n, tc.ok)
		}
	}
}
