// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import "net/netip"

// Allocate is the first address of the pool start-end (both included) that
// taken says is not free; false if there is none, or the pool is not valid.
func Allocate(start, end netip.Addr, taken func(netip.Addr) bool) (netip.Addr, bool) {
	if !isV4(start) || !isV4(end) {
		return netip.Addr{}, false
	}
	for a := start; a.IsValid() && a.Compare(end) <= 0; a = a.Next() {
		if !taken(a) {
			return a, true
		}
	}
	return netip.Addr{}, false
}
