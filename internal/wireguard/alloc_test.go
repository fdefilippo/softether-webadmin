// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"net/netip"
	"testing"
)

func TestAllocate(t *testing.T) {
	start, end := ip("192.168.30.201"), ip("192.168.30.203")
	none := func(netip.Addr) bool { return false }
	if a, ok := Allocate(start, end, none); !ok || a != start {
		t.Errorf("first free: %v %v", a, ok)
	}
	taken := map[netip.Addr]bool{ip("192.168.30.201"): true, ip("192.168.30.202"): true}
	if a, ok := Allocate(start, end, func(a netip.Addr) bool { return taken[a] }); !ok || a != ip("192.168.30.203") {
		t.Errorf("skips the taken: %v %v", a, ok)
	}
	if a, ok := Allocate(start, end, func(netip.Addr) bool { return true }); ok {
		t.Errorf("full pool: %v", a)
	}
	if a, ok := Allocate(start, start, none); !ok || a != start {
		t.Errorf("one address: %v %v", a, ok)
	}
	if _, ok := Allocate(start, start, func(netip.Addr) bool { return true }); ok {
		t.Error("one address, taken")
	}
	if _, ok := Allocate(end, start, none); ok {
		t.Error("start after end")
	}
	if _, ok := Allocate(netip.Addr{}, end, none); ok {
		t.Error("no start")
	}
	// The top of the address space does not loop.
	top := ip("255.255.255.255")
	if _, ok := Allocate(top, top, func(netip.Addr) bool { return true }); ok {
		t.Error("top, taken")
	}
}
