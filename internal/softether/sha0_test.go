// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"encoding/hex"
	"strings"
	"testing"
)

// TestSHA0Vectors pins sha0 to published values: "abc" and the 56-byte string
// are the two examples of the original FIPS 180 (1993), the empty string and
// the long input come from an independent implementation. The 56-byte input
// exercises the padding that spills into a second block.
func TestSHA0Vectors(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"abc", "abc", "0164b8a914cd2a5e74c4f7ff082c4d97f1edf880"},
		{"empty", "", "f96cea198ad1dd5617ac084a3d92c6107708c0ef"},
		{"56 bytes", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "d2516ee1acfa5baf33dfc1c471e438449ef134c8"},
		{"1000 bytes", strings.Repeat("a", 1000), "8a14112b4ba0c9544d50e2b7d06cdcbbf122824c"},
	} {
		sum := sha0([]byte(tc.in))
		if got := hex.EncodeToString(sum[:]); got != tc.want {
			t.Errorf("%s: sha0 = %s, want %s", tc.name, got, tc.want)
		}
	}
}
