// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package crl models the entries of a Virtual Hub's "Certificate Revocation
// List". It is not an X.509 CRL but a list of match rules: a certificate is
// revoked when it matches every field present in an entry (Cedar/Hub.c,
// IsCertMatchCrl). The package is pure: it knows the formats SoftEther uses
// (hexadecimal text, the Summary line of GenerateCrlStr, the serial number
// normalisation of NewXSerial) and nothing about transport or HTTP.
package crl

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

var (
	// ErrHex reports a character that is not a hexadecimal digit or a
	// separator, or an odd number of digits.
	ErrHex = errors.New("crl: invalid hexadecimal text")
	// ErrLength reports a binary value of the wrong length (for example an MD5
	// digest that is not 16 bytes). It is returned by callers that validate
	// lengths; this package only defines it so they share one value.
	ErrLength = errors.New("crl: wrong length")
)

// Entry is one rule of the list. An empty string or a nil/empty slice means
// the field is absent. Name fields are matched case-insensitively by the
// server; this package keeps the case as written.
type Entry struct {
	CN, O, OU, C, ST, L string
	Serial, MD5, SHA1   []byte
}

// ParseHex reads hexadecimal digits, upper or lower case, with the separators
// space, comma, hyphen and colon of SoftEther's StrToBin. Any other character
// or an odd number of digits gives ErrHex. Text without digits gives nil.
// Unlike StrToBin it never truncates at a bad character.
func ParseHex(s string) ([]byte, error) {
	var digits []byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == ' ' || c == ',' || c == '-' || c == ':':
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			digits = append(digits, c)
		default:
			return nil, ErrHex
		}
	}
	if len(digits) == 0 {
		return nil, nil
	}
	if len(digits)%2 != 0 {
		return nil, ErrHex
	}
	out := make([]byte, len(digits)/2)
	if _, err := hex.Decode(out, digits); err != nil {
		return nil, ErrHex
	}
	return out, nil
}

// HexText formats bytes as SoftEther's BinToStrEx does: upper-case pairs
// separated by a space ("01 A3").
func HexText(b []byte) string {
	var sb strings.Builder
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02X", v)
	}
	return sb.String()
}

// NormalizeSerial strips leading zero bytes but keeps at least one byte, like
// NewXSerial. It returns nil for empty input.
func NormalizeSerial(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	i := 0
	for i < len(b)-1 && b[i] == 0 {
		i++
	}
	return append([]byte(nil), b[i:]...)
}

func cloneOrNil(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return append([]byte(nil), b...)
}

// digestOrNil is cloneOrNil for a digest: the server treats an all-zero digest
// as absent (IsZero in IsCertMatchCrl, GenerateCrlStr and OutRpcCrl).
func digestOrNil(b []byte) []byte {
	for _, v := range b {
		if v != 0 {
			return cloneOrNil(b)
		}
	}
	return nil
}

// Canonical returns the entry as the server stores it: name fields trimmed,
// serial number without leading zeros, empty slices and all-zero digests nil.
func (e Entry) Canonical() Entry {
	return Entry{
		CN:     strings.TrimSpace(e.CN),
		O:      strings.TrimSpace(e.O),
		OU:     strings.TrimSpace(e.OU),
		C:      strings.TrimSpace(e.C),
		ST:     strings.TrimSpace(e.ST),
		L:      strings.TrimSpace(e.L),
		Serial: NormalizeSerial(e.Serial),
		MD5:    digestOrNil(e.MD5),
		SHA1:   digestOrNil(e.SHA1),
	}
}

// Empty reports whether the canonical form has no field. Such an entry matches
// every certificate.
func (e Entry) Empty() bool {
	c := e.Canonical()
	return c.CN == "" && c.O == "" && c.OU == "" && c.C == "" && c.ST == "" && c.L == "" &&
		c.Serial == nil && c.MD5 == nil && c.SHA1 == nil
}

// Fingerprint is the lower-case hex SHA-256 of the canonical form, each field
// encoded with a 4-byte length prefix in the order CN, O, OU, C, ST, L,
// Serial, MD5, SHA1.
func (e Entry) Fingerprint() string {
	c := e.Canonical()
	h := sha256.New()
	put := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	for _, s := range []string{c.CN, c.O, c.OU, c.C, c.ST, c.L} {
		put([]byte(s))
	}
	put(c.Serial)
	put(c.MD5)
	put(c.SHA1)
	return hex.EncodeToString(h.Sum(nil))
}

// Summary reproduces GenerateCrlStr (Cedar/Hub.c) for the canonical form of
// the entry, the one the panel sends: ServerText of Canonical.
func (e Entry) Summary() string {
	return e.Canonical().ServerText()
}

// The cuts of the text the server lists (spec 3.2), in characters: names hold
// only characters of the Basic Multilingual Plane, one wchar_t each.
const (
	// textMax is MAX_SIZE-1: the name text of GetAllNameFromName (wchar_t
	// name[MAX_SIZE]) and the whole CrlInfo (Admin.h, wchar_t
	// CrlInfo[MAX_SIZE], copied by StEnumCrl).
	textMax = 511
	// serialTextMax is the serial number's text of BinToStrEx (char str[128]).
	serialTextMax = 127
)

// cut returns s up to its first n characters.
func cut(s string, n int) string {
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}

// nameText reproduces GetAllNameFromName (Mayaqua/Encrypt.c) into a buffer of
// MAX_SIZE characters: CN, O, OU, S (state), L, C, each followed by ", ", the
// whole cut to textMax and then the trailing ", " taken away if the cut left
// one. In CrlInfo this cut never shows: the name follows `Subject="`, and the
// whole text is cut to textMax as well.
func (e Entry) nameText() string {
	var name strings.Builder
	for _, f := range []struct{ tag, val string }{
		{"CN", e.CN}, {"O", e.O}, {"OU", e.OU}, {"S", e.ST}, {"L", e.L}, {"C", e.C},
	} {
		if f.val != "" {
			name.WriteString(f.tag + "=" + f.val + ", ")
		}
	}
	return strings.TrimSuffix(cut(name.String(), textMax), ", ")
}

// ServerText reproduces GenerateCrlStr (Cedar/Hub.c) and the copy into
// CrlInfo (StEnumCrl) for the fields as they are: the server trims no name
// field, so an entry stored with spaces (as Server Manager stores a name typed
// with them) is listed with them. An entry that comes through RPC always has
// a name, so the Subject part is always present, empty when no name field is
// set (nameText). The serial number's text is cut to serialTextMax, the whole
// text to textMax. The other parts appear only when present; "" and nil are
// absent.
func (e Entry) ServerText() string {
	parts := []string{`Subject="` + e.nameText() + `"`}
	if len(e.Serial) > 0 {
		parts = append(parts, `Serial="`+cut(HexText(e.Serial), serialTextMax)+`"`)
	}
	if len(e.MD5) > 0 {
		parts = append(parts, `MD5="`+HexText(e.MD5)+`"`)
	}
	if len(e.SHA1) > 0 {
		parts = append(parts, `SHA1="`+HexText(e.SHA1)+`"`)
	}
	return cut(strings.Join(parts, ", "), textMax)
}

// subjectField returns the first attribute of the given type in the order the
// certificate lists them, like X509_NAME_get_text_by_NID.
func subjectField(c *x509.Certificate, oid string) string {
	for _, a := range c.Subject.Names {
		if a.Type.String() == oid {
			if s, ok := a.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

// FromCertificate builds the entry that revokes exactly this certificate: the
// subject fields it has, its serial number and its MD5 and SHA-1 digests.
func FromCertificate(der []byte) (Entry, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return Entry{}, err
	}
	serial := c.SerialNumber.Bytes()
	if len(serial) == 0 {
		serial = []byte{0}
	}
	m := md5.Sum(der)
	s := sha1.Sum(der)
	return Entry{
		CN:     subjectField(c, "2.5.4.3"),
		O:      subjectField(c, "2.5.4.10"),
		OU:     subjectField(c, "2.5.4.11"),
		C:      subjectField(c, "2.5.4.6"),
		ST:     subjectField(c, "2.5.4.8"),
		L:      subjectField(c, "2.5.4.7"),
		Serial: serial,
		MD5:    m[:],
		SHA1:   s[:],
	}, nil
}

// FromAPI converts the RPC structure.
func FromAPI(c rpcapi.Crl) Entry {
	return Entry{
		CN: c.CommonName, O: c.Organization, OU: c.Unit,
		C: c.Country, ST: c.State, L: c.Local,
		Serial: c.Serial, MD5: c.DigestMD5, SHA1: c.DigestSHA1,
	}
}

// API converts to the RPC structure. Absent fields stay an empty string or nil:
// rpcapi.Crl omits them from the JSON, because the server stores a name field
// that is present but empty and lists it (GetAllNameFromName).
func (e Entry) API(hub string, key uint32) rpcapi.Crl {
	return rpcapi.Crl{
		HubName: hub, Key: key,
		CommonName: e.CN, Organization: e.O, Unit: e.OU,
		Country: e.C, State: e.ST, Local: e.L,
		Serial: e.Serial, DigestMD5: e.MD5, DigestSHA1: e.SHA1,
	}
}
