// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"bytes"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

func TestGenerateKeyPair(t *testing.T) {
	seed := bytes.Repeat([]byte{0x01}, 32)
	priv, pub, err := GenerateKeyPair(bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	if !softether.ValidWireGuardKey(priv) || !softether.ValidWireGuardKey(pub) {
		t.Fatalf("invalid keys: %q %q", priv, pub)
	}
	want, ok := softether.WireGuardPublicKey(priv)
	if !ok || want != pub {
		t.Fatalf("public key = %q, want %q", pub, want)
	}
	p1, _, err := GenerateKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	p2, _, err := GenerateKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Fatal("two random calls gave the same key")
	}
}

func TestGenerateKeyPairShortRand(t *testing.T) {
	if _, _, err := GenerateKeyPair(bytes.NewReader([]byte{1, 2, 3})); err == nil {
		t.Fatal("short random source: want error")
	}
}

func TestGenerateKeyPairDeterministic(t *testing.T) {
	seed := bytes.Repeat([]byte{0x01}, 32)
	a, _, _ := GenerateKeyPair(bytes.NewReader(seed))
	b, _, _ := GenerateKeyPair(bytes.NewReader(seed))
	if a != b {
		t.Fatal("same random bytes must give the same key")
	}
}
