// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
)

// HeaderPrefix starts the comment line the panel puts at the top of a
// downloaded configuration, followed by the SHA-256 of the rest of the file
// (64 lowercase hex characters) and CRLF. SoftEther skips it as a comment.
const HeaderPrefix = "# softether-webadmin backup sha256="

// Integrity is the result of checking the panel's comment line.
type Integrity string

const (
	// Intact: the line is there and the fingerprint matches.
	Intact Integrity = "intact"
	// Altered: the line is there and the fingerprint does not match, or does
	// not read as one.
	Altered Integrity = "altered"
	// Unverifiable: no line.
	Unverifiable Integrity = "unverifiable"
)

// Seal turns GetConfig's FileData into a file to download: BOM, the comment
// line with the fingerprint, CRLF, then D, which is fileData without its
// leading BOM and its trailing null bytes. sum is the SHA-256 of D, lowercase
// hex.
func Seal(fileData []byte) (file []byte, sum string) {
	d := bytes.TrimPrefix(fileData, []byte(bom))
	d = bytes.TrimRight(d, "\x00")
	sum = fingerprint(d)
	file = make([]byte, 0, len(bom)+len(HeaderPrefix)+len(sum)+2+len(d))
	file = append(file, bom...)
	file = append(file, HeaderPrefix...)
	file = append(file, sum...)
	file = append(file, "\r\n"...)
	file = append(file, d...)
	return file, sum
}

// Unseal takes an uploaded file apart: it drops one leading BOM and, if the
// first line is the panel's comment line, takes it off and checks its
// fingerprint against the rest, which is d. The line may end in LF or CRLF.
// Without the line d is the file without its BOM, and the integrity
// Unverifiable. sum is always the SHA-256 of d, lowercase hex.
func Unseal(file []byte) (d []byte, integ Integrity, sum string) {
	d = bytes.TrimPrefix(file, []byte(bom))
	if !bytes.HasPrefix(d, []byte(HeaderPrefix)) {
		return d, Unverifiable, fingerprint(d)
	}
	line, rest, _ := bytes.Cut(d[len(HeaderPrefix):], []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	d = rest
	sum = fingerprint(d)
	want, err := hex.DecodeString(string(line))
	got, _ := hex.DecodeString(sum)
	if err != nil || !bytes.Equal(want, got) {
		return d, Altered, sum
	}
	return d, Intact, sum
}

func fingerprint(d []byte) string {
	s := sha256.Sum256(d)
	return hex.EncodeToString(s[:])
}
