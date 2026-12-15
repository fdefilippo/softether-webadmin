// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package crl

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParseHex(t *testing.T) {
	want := []byte{0x01, 0xA3}
	for _, in := range []string{"01 a3", "01:A3", "01-a3", "01,A3", "01A3"} {
		got, err := ParseHex(in)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("ParseHex(%q) = %x, %v", in, got, err)
		}
	}
	for _, in := range []string{"12X4", "ABC", "0x12"} {
		if _, err := ParseHex(in); !errors.Is(err, ErrHex) {
			t.Errorf("ParseHex(%q) error = %v, want ErrHex", in, err)
		}
	}
	got, err := ParseHex("  ")
	if got != nil || err != nil {
		t.Errorf("ParseHex(blank) = %v, %v", got, err)
	}
}

func TestHexText(t *testing.T) {
	if got := HexText([]byte{0x01, 0xA3}); got != "01 A3" {
		t.Errorf("HexText = %q", got)
	}
	if got := HexText(nil); got != "" {
		t.Errorf("HexText(nil) = %q", got)
	}
}

func TestNormalizeSerial(t *testing.T) {
	cases := []struct{ in, want []byte }{
		{[]byte{0, 0, 1}, []byte{1}},
		{[]byte{0, 0}, []byte{0}},
		{[]byte{0x80}, []byte{0x80}},
		{nil, nil},
		{[]byte{}, nil},
	}
	for _, c := range cases {
		got := NormalizeSerial(c.in)
		if !bytes.Equal(got, c.want) || (c.want == nil) != (got == nil) {
			t.Errorf("NormalizeSerial(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestCanonicalAndEmpty(t *testing.T) {
	if !(Entry{CN: "  "}).Empty() {
		t.Error("blank CN should be empty")
	}
	if !(Entry{Serial: []byte{}, MD5: []byte{}}).Empty() {
		t.Error("empty slices should be empty")
	}
	if (Entry{Serial: []byte{0}}).Empty() {
		t.Error("serial 0 is a field")
	}
	if got := (Entry{CN: " mario "}).Canonical().CN; got != "mario" {
		t.Errorf("Canonical CN = %q", got)
	}
	a := Entry{CN: " mario ", O: "ACME", Serial: []byte{0, 0, 5}}
	b := Entry{CN: "mario", O: " ACME", Serial: []byte{5}}
	if a.Fingerprint() != b.Fingerprint() {
		t.Error("fingerprints should match")
	}
	if (Entry{CN: "Mario"}).Fingerprint() == (Entry{CN: "mario"}).Fingerprint() {
		t.Error("case must matter")
	}
	// Length prefixing: the same text in a different field must differ.
	if (Entry{CN: "ab"}).Fingerprint() == (Entry{O: "ab"}).Fingerprint() {
		t.Error("field position must matter")
	}
	if (Entry{CN: "ab", O: ""}).Fingerprint() == (Entry{CN: "a", O: "b"}).Fingerprint() {
		t.Error("field boundaries must matter")
	}
	if len((Entry{}).Fingerprint()) != 64 {
		t.Error("fingerprint should be 64 hex characters")
	}
}

// The server treats an all-zero digest as absent, so such an entry is empty
// and equals the entry without it.
func TestZeroDigestsAreAbsent(t *testing.T) {
	zeroMD5, zeroSHA1 := make([]byte, 16), make([]byte, 20)
	for _, e := range []Entry{{MD5: zeroMD5}, {SHA1: zeroSHA1}, {MD5: zeroMD5, SHA1: zeroSHA1}} {
		if !e.Empty() {
			t.Errorf("%+v should be empty", e)
		}
		if e.Fingerprint() != (Entry{}).Fingerprint() {
			t.Errorf("%+v fingerprint differs from the empty entry", e)
		}
		if got := e.Summary(); got != `Subject=""` {
			t.Errorf("Summary = %q", got)
		}
	}
	nz := make([]byte, 16)
	nz[15] = 1
	if (Entry{MD5: nz}).Empty() {
		t.Error("a digest with a non-zero byte is a field")
	}
	if got := (Entry{CN: "x", SHA1: zeroSHA1}).Summary(); got != `Subject="CN=x"` {
		t.Errorf("Summary = %q", got)
	}
}

func TestSummary(t *testing.T) {
	sha := bytes.Repeat([]byte{0xAB}, 20)
	cases := []struct {
		e    Entry
		want string
	}{
		{Entry{CN: "mario", O: "ACME", ST: "MI", Serial: []byte{1, 0xA3}},
			`Subject="CN=mario, O=ACME, S=MI", Serial="01 A3"`},
		{Entry{CN: "a", O: "b", OU: "c", ST: "d", L: "e", C: "f"},
			`Subject="CN=a, O=b, OU=c, S=d, L=e, C=f"`},
		{Entry{SHA1: sha},
			`Subject="", SHA1="` + HexText(sha) + `"`},
		{Entry{}, `Subject=""`},
		{Entry{CN: " x ", Serial: []byte{0, 0, 7}, MD5: bytes.Repeat([]byte{1}, 16)},
			`Subject="CN=x", Serial="07", MD5="` + HexText(bytes.Repeat([]byte{1}, 16)) + `"`},
	}
	for _, c := range cases {
		if got := c.e.Summary(); got != c.want {
			t.Errorf("Summary = %q, want %q", got, c.want)
		}
	}
}

// ServerText is GenerateCrlStr of the fields as they are: the server trims no
// name field, so an entry stored with spaces is listed with them.
func TestServerText(t *testing.T) {
	md5 := bytes.Repeat([]byte{1}, 16)
	cases := []struct {
		e    Entry
		want string
	}{
		{Entry{CN: " Bob ", O: "ACME", Serial: []byte{7}, MD5: md5},
			`Subject="CN= Bob , O=ACME", Serial="07", MD5="` + HexText(md5) + `"`},
		{Entry{}, `Subject=""`},
	}
	for _, c := range cases {
		if got := c.e.ServerText(); got != c.want {
			t.Errorf("ServerText = %q, want %q", got, c.want)
		}
	}
	// the canonical entry's text is its Summary
	e := Entry{CN: " x ", Serial: []byte{0, 0, 7}}
	if got, want := e.Canonical().ServerText(), e.Summary(); got != want {
		t.Errorf("ServerText of the canonical form = %q, Summary %q", got, want)
	}
}

// nameText is GetAllNameFromName in a buffer of 511 characters: the text with
// its trailing ", " is cut, then the trailing ", " goes away if the cut left
// one. Cuts count characters, not bytes: "è" is two bytes in UTF-8.
func TestNameTextCut(t *testing.T) {
	r := strings.Repeat
	cases := []struct {
		name string
		e    Entry
		want string
	}{
		{"none", Entry{}, ""},
		// 509 characters: with ", " 511, and the ", " goes away
		{"509", Entry{CN: r("è", 506)}, "CN=" + r("è", 506)},
		// 510: with ", " 512, cut to 511: the "," that is left stays
		{"510", Entry{CN: r("è", 507)}, "CN=" + r("è", 507) + ","},
		{"511", Entry{CN: r("è", 508)}, "CN=" + r("è", 508)},
		{"512", Entry{CN: r("è", 509)}, "CN=" + r("è", 508)},
		// the cut ends on the ", " after CN: it goes away, and O with it
		{"cut on a separator", Entry{CN: r("è", 506), O: "x"}, "CN=" + r("è", 506)},
		{"two fields cut", Entry{CN: r("a", 255), O: r("b", 255)}, "CN=" + r("a", 255) + ", O=" + r("b", 249)},
	}
	for _, c := range cases {
		if got := c.e.nameText(); got != c.want {
			t.Errorf("%s: nameText = %q (%d characters), want %q", c.name, got, len([]rune(got)), c.want)
		}
	}
}

// ServerText cuts as the server does (spec 3.2): the serial number's text to
// 127 characters (char str[128] of BinToStrEx), the whole CrlInfo to 511
// characters (StEnumCrl). The cut of the name text never shows in it: 'Subject="'
// comes first.
func TestServerTextCuts(t *testing.T) {
	r := strings.Repeat
	ab := func(n int) []byte { return bytes.Repeat([]byte{0xAB}, n) }
	serialCut := r("AB ", 42) + "A" // 127 characters
	cases := []struct {
		name string
		e    Entry
		want string
	}{
		{"serial of 42 bytes", Entry{Serial: ab(42)}, `Subject="", Serial="` + r("AB ", 41) + `AB"`},
		{"serial of 43 bytes", Entry{Serial: ab(43)}, `Subject="", Serial="` + serialCut + `"`},
		{"serial of 64 bytes", Entry{Serial: ab(64)}, `Subject="", Serial="` + serialCut + `"`},
		// the whole text of 510 and 511 characters is as it is
		{"whole of 510", Entry{CN: r("è", 497)}, `Subject="CN=` + r("è", 497) + `"`},
		{"whole of 511", Entry{CN: r("è", 498)}, `Subject="CN=` + r("è", 498) + `"`},
		// 512: the closing quote goes
		{"whole of 512", Entry{CN: r("è", 499)}, `Subject="CN=` + r("è", 499)},
		{"name of 512", Entry{CN: r("è", 509)}, `Subject="CN=` + r("è", 499)},
		// the whole text crosses 511 inside the part after the serial number
		{"whole after the serial", Entry{CN: r("a", 255), O: r("b", 100), Serial: ab(64), MD5: ab(16)},
			`Subject="CN=` + r("a", 255) + `, O=` + r("b", 100) + `", Serial="` + serialCut + `",`},
		// and inside the name: the serial number is not there at all
		{"whole inside the name", Entry{CN: r("a", 255), O: r("b", 255), Serial: ab(64)},
			`Subject="CN=` + r("a", 255) + `, O=` + r("b", 240)},
	}
	for _, c := range cases {
		if got := c.e.ServerText(); got != c.want {
			t.Errorf("%s: ServerText = %q (%d characters), want %q", c.name, got, len([]rune(got)), c.want)
		}
	}
	for _, i := range []int{len(cases) - 1, len(cases) - 2} {
		if n := len([]rune(cases[i].want)); n != 511 {
			t.Errorf("%s: the text of the test is %d characters, want 511", cases[i].name, n)
		}
	}
	// Summary is the same text of the canonical form
	e := Entry{CN: " " + r("a", 255) + " ", O: r("b", 255), Serial: append([]byte{0}, ab(64)...)}
	if got, want := e.Summary(), `Subject="CN=`+r("a", 255)+`, O=`+r("b", 240); got != want {
		t.Errorf("Summary = %q, want %q", got, want)
	}
}

func makeCert(t *testing.T, serial *big.Int) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		// ExtraNames keep the order given, so "uno" really comes before "due".
		Subject: pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "mario"},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: "uno"},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: "due"},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "ACME"},
		}},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestFromCertificate(t *testing.T) {
	der := makeCert(t, big.NewInt(0x8001))
	e, err := FromCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if e.CN != "mario" || e.O != "ACME" || e.OU != "uno" || e.C != "" || e.ST != "" || e.L != "" {
		t.Errorf("names = %+v", e)
	}
	if !bytes.Equal(e.Serial, []byte{0x80, 0x01}) {
		t.Errorf("serial = %x", e.Serial)
	}
	m, s := md5.Sum(der), sha1.Sum(der)
	if !bytes.Equal(e.MD5, m[:]) || !bytes.Equal(e.SHA1, s[:]) {
		t.Error("digests differ")
	}

	e0, err := FromCertificate(makeCert(t, big.NewInt(0)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e0.Serial, []byte{0}) {
		t.Errorf("serial 0 = %x", e0.Serial)
	}

	if _, err := FromCertificate([]byte("junk")); err == nil {
		t.Error("junk DER should fail")
	}
}

func TestAPIRoundTrip(t *testing.T) {
	e := Entry{CN: "mario", O: "ACME", OU: "u", C: "IT", ST: "MI", L: "Milano",
		Serial: []byte{1, 2}, MD5: bytes.Repeat([]byte{3}, 16), SHA1: bytes.Repeat([]byte{4}, 20)}
	api := e.API("HQ", 7)
	if api.HubName != "HQ" || api.Key != 7 || api.CommonName != "mario" || api.State != "MI" ||
		api.Local != "Milano" || api.Unit != "u" || api.Country != "IT" || api.Organization != "ACME" {
		t.Errorf("api = %+v", api)
	}
	if FromAPI(api).Fingerprint() != e.Fingerprint() {
		t.Error("round trip changed the entry")
	}
	a := Entry{CN: "x"}.API("HQ", 0)
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"Organization_utf", "Unit_utf", "Country_utf", "State_utf", "Local_utf",
		"Serial_bin", "DigestMD5_bin", "DigestSHA1_bin"} {
		if strings.Contains(string(raw), k) {
			t.Errorf("absent field %s is sent: %s", k, raw)
		}
	}
	if !strings.Contains(string(raw), `"CommonName_utf":"x"`) {
		t.Errorf("CN missing: %s", raw)
	}
}
