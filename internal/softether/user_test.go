// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestCheckUserName(t *testing.T) {
	for _, name := range []string{"alice", "bob@corp", "a b", "a&b #1%", "*", strings.Repeat("u", 255), "a(b)-c_d.e"} {
		if err := CheckUserName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for name, want := range map[string]error{
		"":                       ErrUserNameEmpty,
		strings.Repeat("u", 256): ErrUserNameLong,
		"x/y":                    ErrUserNameChars,
		"è":                      ErrUserNameChars,
		"a\tb":                   ErrUserNameChars,
		"a*b":                    ErrUserNameChars,
		"Cascade":                ErrUserNameReserved,
		"SECURENAT":              ErrUserNameReserved,
		"Local Bridge":           ErrUserNameReserved,
		"LocalBridge":            ErrUserNameReserved,
		"Administrator":          ErrUserNameReserved,
		"link":                   ErrUserNameReserved,
		"L3SW_x":                 ErrUserNameReserved,
	} {
		if err := CheckUserName(name); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", name, err, want)
		}
	}
}

func TestCheckUserAuth(t *testing.T) {
	if err := CheckUserAuth("*", rpcapi.UserAuthTypePassword); !errors.Is(err, ErrStarAuth) {
		t.Errorf("star with a password: %v", err)
	}
	for _, auth := range []rpcapi.UserAuthType{rpcapi.UserAuthTypeRadius, rpcapi.UserAuthTypeNTDomain} {
		if err := CheckUserAuth("*", auth); err != nil {
			t.Errorf("star with %v: %v", auth, err)
		}
	}
	if err := CheckUserAuth("alice", rpcapi.UserAuthTypePassword); err != nil {
		t.Errorf("alice: %v", err)
	}
}

func TestCheckGroupName(t *testing.T) {
	for _, name := range []string{"staff", "a b", "a&b #1%", strings.Repeat("g", 255)} {
		if err := CheckGroupName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for name, want := range map[string]error{
		"":                       ErrGroupNameEmpty,
		strings.Repeat("g", 256): ErrGroupNameLong,
		"bob@corp":               ErrGroupNameChars,
		"*":                      ErrGroupNameChars,
		"x/y":                    ErrGroupNameChars,
	} {
		if err := CheckGroupName(name); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", name, err, want)
		}
	}
}

func testCert(t *testing.T, key any, pub any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "u"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestUserCert(t *testing.T) {
	// Go refuses to generate keys under 1024 bits unless asked to.
	t.Setenv("GODEBUG", "rsa1024min=0")
	rsaCert := func(bits int) []byte {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return testCert(t, k, &k.PublicKey)
	}
	der := rsaCert(2048)
	got, err := UserCert(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil || !reflect.DeepEqual(got, der) {
		t.Errorf("PEM: %v", err)
	}
	if got, err = UserCert(der); err != nil || !reflect.DeepEqual(got, der) {
		t.Errorf("DER: %v", err)
	}
	if _, err = UserCert(rsaCert(1024)); err != nil {
		t.Errorf("RSA 1024: %v", err)
	}
	if _, err = UserCert(rsaCert(1000)); !errors.Is(err, ErrCertNotRSA) {
		t.Errorf("RSA 1000: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = UserCert(testCert(t, ec, &ec.PublicKey)); !errors.Is(err, ErrCertNotRSA) {
		t.Errorf("EC: %v", err)
	}
	junk := make([]byte, 64)
	rand.Read(junk)
	if _, err = UserCert(junk); !errors.Is(err, ErrCertBad) {
		t.Errorf("junk: %v", err)
	}
	if _, err = UserCert(nil); !errors.Is(err, ErrCertBad) {
		t.Errorf("empty: %v", err)
	}
}

func TestParseSerial(t *testing.T) {
	want := []byte{1, 2, 3}
	for _, s := range []string{"01:02:03", "010203", "1 02 03", "  01:02:03 "} {
		if got, err := ParseSerial(s); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	// With separators every group is a byte: a lone digit gets its zero.
	for in, want := range map[string][]byte{
		"1:2:3": {1, 2, 3}, "1 2 3": {1, 2, 3}, "a:bc:d": {0x0a, 0xbc, 0x0d}, "1:02:3": {1, 2, 3}, " AB : c ": {0xab, 0x0c},
	} {
		if got, err := ParseSerial(in); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParseSerial("1:2:xx"); !errors.Is(err, ErrSerialBad) {
		t.Errorf("bad group: %v", err)
	}
	if got, err := ParseSerial("abc"); err != nil || !reflect.DeepEqual(got, []byte{0x0a, 0xbc}) {
		t.Errorf("odd digits: %v %v", got, err)
	}
	if got, err := ParseSerial(""); err != nil || got != nil {
		t.Errorf("empty: %v %v", got, err)
	}
	if got, err := ParseSerial(strings.Repeat("ab", 64)); err != nil || len(got) != 64 {
		t.Errorf("64 bytes: %d %v", len(got), err)
	}
	for _, s := range []string{"xyz", strings.Repeat("ab", 65), "01-02"} {
		if _, err := ParseSerial(s); !errors.Is(err, ErrSerialBad) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestSerialText(t *testing.T) {
	if got := SerialText([]byte{1, 0xab, 3}); got != "01:AB:03" {
		t.Errorf("got %q", got)
	}
	if got := SerialText(nil); got != "" {
		t.Errorf("nil: %q", got)
	}
}

func TestIsNever(t *testing.T) {
	for in, want := range map[time.Time]bool{
		time.Date(1970, 1, 1, 9, 0, 0, 0, time.UTC): true,
		{}: true,
		time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC): false,
	} {
		if got := IsNever(in); got != want {
			t.Errorf("%v: %v", in, got)
		}
	}
	if !NoExpiry.Equal(time.Unix(32400, 0)) {
		t.Errorf("NoExpiry %v", NoExpiry)
	}
}

// Taken from the real server on 2026-12-07: a user "emp" created with an empty
// password.
func TestEmptyPasswordHashes(t *testing.T) {
	hashed, ntlm := EmptyPasswordHashes("emp")
	if got := base64.StdEncoding.EncodeToString(hashed); got != "X/yPlaN43E6isP93Og0Bma6ezEk=" {
		t.Errorf("HashedKey %s", got)
	}
	if got := hex.EncodeToString(ntlm); got != "31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Errorf("NtLmSecureHash %s", got)
	}
}

func TestCheckUserSelector(t *testing.T) {
	// A user that exists may have spaces or tabs around its name (the server
	// validates a trimmed copy and stores the name as sent): the name selects
	// it as it is.
	for _, ok := range []string{"alice", " spaced ", "\tspaced", "a b", "*", " * ", strings.Repeat("a", 255)} {
		if err := CheckUserSelector(ok); err != nil {
			t.Errorf("CheckUserSelector(%q) = %v", ok, err)
		}
	}
	for _, c := range []struct {
		name string
		want error
	}{
		{"", ErrUserNameEmpty},
		{"   ", ErrUserNameEmpty},
		{" \t ", ErrUserNameEmpty},
		{" " + strings.Repeat("a", 255), ErrUserNameLong},
		{"a/b", ErrUserNameChars},
		{"a\tb", ErrUserNameChars},
		{"\na", ErrUserNameChars},
		{" Cascade ", ErrUserNameReserved},
		{" l3sw_x", ErrUserNameReserved},
	} {
		if err := CheckUserSelector(c.name); err != c.want {
			t.Errorf("CheckUserSelector(%q) = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestSameSerial(t *testing.T) {
	// The server drops the leading zero bytes of a serial (NewXSerial), keeping
	// one byte at least.
	for _, c := range []struct {
		a, b []byte
		want bool
	}{
		{nil, nil, true},
		{nil, []byte{}, true},
		{[]byte{1, 2}, []byte{1, 2}, true},
		{[]byte{0, 0, 1, 2}, []byte{1, 2}, true},
		{[]byte{0, 0}, []byte{0}, true},
		{[]byte{0}, nil, false},
		{[]byte{1, 2}, []byte{1, 3}, false},
		{[]byte{1, 0}, []byte{1}, false},
	} {
		if got := SameSerial(c.a, c.b); got != c.want {
			t.Errorf("SameSerial(%x, %x) = %v", c.a, c.b, got)
		}
		if got := SameSerial(c.b, c.a); got != c.want {
			t.Errorf("SameSerial(%x, %x) = %v", c.b, c.a, got)
		}
	}
}
