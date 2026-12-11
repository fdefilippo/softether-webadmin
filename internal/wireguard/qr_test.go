// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"bytes"
	"image/png"
	"strings"
	"testing"
)

func TestQRPNG(t *testing.T) {
	for _, text := range []string{"hello", strings.Repeat("x", 400)} {
		b, err := QRPNG(text)
		if err != nil {
			t.Fatalf("%d bytes: %v", len(text), err)
		}
		img, err := png.Decode(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		r := img.Bounds()
		if r.Dx() != r.Dy() || r.Dx() < 100 {
			t.Fatalf("size %dx%d", r.Dx(), r.Dy())
		}
	}
}
