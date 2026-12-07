// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"encoding/binary"
	"math/bits"
)

// sha0 returns the SHA-0 digest of data, the hash SoftEther uses for user
// passwords (Sha0 in Mayaqua). SHA-0 is SHA-1 before the one-bit rotation of
// the message schedule was added, so the standard library cannot compute it.
// It is not collision resistant; it is here only because the protocol needs
// it, never to protect anything new.
func sha0(data []byte) [20]byte {
	h := [5]uint32{0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0}

	// Padding: a 1 bit, zeros up to 56 mod 64, then the bit length in 64 bits.
	msg := make([]byte, 0, len(data)+72)
	msg = append(msg, data...)
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0)
	}
	msg = binary.BigEndian.AppendUint64(msg, uint64(len(data))*8)

	var w [80]uint32
	for block := msg; len(block) > 0; block = block[64:] {
		for t := 0; t < 16; t++ {
			w[t] = binary.BigEndian.Uint32(block[4*t:])
		}
		for t := 16; t < 80; t++ {
			w[t] = w[t-3] ^ w[t-8] ^ w[t-14] ^ w[t-16] // SHA-1 rotates this left by one
		}
		a, b, c, d, e := h[0], h[1], h[2], h[3], h[4]
		for t := 0; t < 80; t++ {
			var f, k uint32
			switch {
			case t < 20:
				f, k = (b&c)|(^b&d), 0x5A827999
			case t < 40:
				f, k = b^c^d, 0x6ED9EBA1
			case t < 60:
				f, k = (b&c)|(b&d)|(c&d), 0x8F1BBCDC
			default:
				f, k = b^c^d, 0xCA62C1D6
			}
			a, b, c, d, e = bits.RotateLeft32(a, 5)+f+e+k+w[t], a, bits.RotateLeft32(b, 30), c, d
		}
		h[0], h[1], h[2], h[3], h[4] = h[0]+a, h[1]+b, h[2]+c, h[3]+d, h[4]+e
	}

	var sum [20]byte
	for i, v := range h {
		binary.BigEndian.PutUint32(sum[4*i:], v)
	}
	return sum
}
