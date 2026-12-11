// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package wireguard builds what a WireGuard client needs: its key pair, the
// text of its configuration file, the QR code of that text and a file name.
package wireguard

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io"
)

// GenerateKeyPair returns a new Curve25519 key pair, both keys as standard
// base64 of 32 bytes (the format of wg and of SoftEther). A nil rand means
// crypto/rand.
func GenerateKeyPair(rnd io.Reader) (private, public string, err error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	// ecdh's GenerateKey ignores its reader unless GODEBUG says otherwise, so
	// read the 32 bytes here: the rnd argument is honoured (and testable).
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rnd, raw); err != nil {
		return "", "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()),
		base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
