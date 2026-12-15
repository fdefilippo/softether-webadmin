// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package certutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSelfSignedAndSummary(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	for _, cn := range []string{"vpn.example.test", "192.0.2.1"} {
		c, k, err := SelfSigned(cn, now)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(c, k)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if leaf.Subject.CommonName != cn || leaf.SignatureAlgorithm != x509.SHA256WithRSA || leaf.NotAfter.Sub(now) != 3650*24*time.Hour || leaf.PublicKey.(*rsa.PublicKey).N.BitLen() != 2048 {
			t.Fatal(leaf)
		}
		s, err := Summarize(leaf.Raw)
		if err != nil || !s.SelfSigned || len(s.SHA256) != 64 || s.Subject == "" || s.Issuer == "" {
			t.Fatal(s, err)
		}
		if cn == "192.0.2.1" {
			if len(s.IPs) != 1 || len(s.DNSNames) != 0 {
				t.Fatal(s)
			}
		} else if len(s.DNSNames) != 1 {
			t.Fatal(s)
		}
	}
	if _, err := Summarize([]byte("bad")); err == nil {
		t.Fatal("invalid DER")
	}
}
func TestParsePair(t *testing.T) {
	c, k, err := SelfSigned("vpn.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	otherC, otherK, _ := SelfSigned("other", time.Now())
	_ = otherC
	block, _ := pem.Decode(c)
	encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("encrypted")})
	for _, tc := range []struct {
		name  string
		c, k  []byte
		want  error
		chain bool
	}{
		{"valid", c, k, nil, false}, {"chain", append(append([]byte{}, c...), c...), k, nil, true},
		{"missing cert", nil, k, ErrNoCert, false}, {"missing key", c, nil, ErrNoKey, false},
		{"DER", block.Bytes, k, ErrNotPEM, false}, {"encrypted", c, encrypted, ErrEncryptedKey, false},
		{"mismatch", c, otherK, ErrKeyMismatch, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, chain, err := ParsePair(tc.c, tc.k)
			if !errors.Is(err, tc.want) || chain != tc.chain {
				t.Fatal(chain, err)
			}
			if err == nil && string(der) != string(block.Bytes) {
				t.Fatal("wrong leaf")
			}
		})
	}
	for _, kind := range []string{"rsa", "ec"} {
		t.Run(kind, func(t *testing.T) {
			var key any
			var der []byte
			var typ string
			if kind == "rsa" {
				v, _ := rsa.GenerateKey(rand.Reader, 2048)
				key = v
				der = x509.MarshalPKCS1PrivateKey(v)
				typ = "RSA PRIVATE KEY"
			} else {
				v, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				key = v
				der, _ = x509.MarshalECPrivateKey(v)
				typ = "EC PRIVATE KEY"
			}
			pub := key.(crypto.Signer).Public()
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: kind}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
			cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
			if err != nil {
				t.Fatal(err)
			}
			cp := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
			kp := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
			if _, _, err = ParsePair(cp, kp); err != nil {
				t.Fatal(err)
			}
			p8, _ := x509.MarshalPKCS8PrivateKey(key)
			if _, _, err = ParsePair(cp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestKeyAmongSeveralPEMBlocks(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// prime256v1 object identifier, as written by "openssl ecparam -genkey".
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ec"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	want, _ := x509.MarshalPKCS8PrivateKey(key)
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"parameters then key", join(params, keyBlock)},
		{"certificate then key", join(certPEM, keyBlock)},
		{"parameters, certificate, key", join(params, certPEM, keyBlock)},
		{"public key then key", join(pub, keyBlock)},
		{"unknown block then key", join(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte("x")}), keyBlock)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, _, err := ParsePair(certPEM, tc.key)
			if err != nil || string(der) != string(certDER) {
				t.Fatal("ParsePair:", err)
			}
			got, err := KeyDER(tc.key)
			if err != nil || string(got) != string(want) {
				t.Fatal("KeyDER:", err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		key  []byte
		want error
	}{
		{"parameters only", params, ErrNoKey},
		{"certificate only", certPEM, ErrNoKey},
		{"public key only", pub, ErrNoKey},
		{"unsupported private key", join(pub, pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: []byte("x")})), ErrNoKey},
		{"no PEM", []byte("garbage"), ErrNotPEM},
		{"encrypted after parameters", join(params, pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")})), ErrEncryptedKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ParsePair(certPEM, tc.key); !errors.Is(err, tc.want) {
				t.Fatal("ParsePair:", err)
			}
		})
	}
	if _, err := KeyDER(params); !errors.Is(err, ErrNoKey) {
		t.Fatal("KeyDER on parameters only:", err)
	}
}

func TestSummaryDatesUTC(t *testing.T) {
	loc := time.FixedZone("x", 2*3600)
	s := Summary{NotBefore: time.Date(2026, 3, 4, 5, 6, 7, 0, loc), NotAfter: time.Date(2036, 3, 4, 5, 6, 7, 0, time.UTC)}
	if got := s.NotBeforeText(); got != "2026-03-04 03:06 UTC" {
		t.Fatal(got)
	}
	if got := s.NotAfterText(); got != "2036-03-04 05:06 UTC" {
		t.Fatal(got)
	}
}

func TestRSAKeyDER(t *testing.T) {
	_, k, err := SelfSigned("rsa.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	der, err := RSAKeyDER(k)
	if err != nil {
		t.Fatal(err)
	}
	want, err := KeyDER(k)
	if err != nil || !bytes.Equal(der, want) {
		t.Fatalf("RSAKeyDER differs from KeyDER: %v", err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ec)
	p8, _ := x509.MarshalPKCS8PrivateKey(ec)
	for name, in := range map[string][]byte{
		"EC":    pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}),
		"PKCS8": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}),
	} {
		if _, err := RSAKeyDER(in); !errors.Is(err, ErrNotRSA) {
			t.Errorf("%s key: %v, want ErrNotRSA", name, err)
		}
	}
	if _, err := RSAKeyDER([]byte("junk")); !errors.Is(err, ErrNotPEM) {
		t.Errorf("junk: %v", err)
	}
}

func TestFirstCertificate(t *testing.T) {
	first, key, err := SelfSigned("first.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, _, _ := SelfSigned("second.example", time.Now())
	firstDER := func() []byte { b, _ := pem.Decode(first); return b.Bytes }()
	for _, tc := range []struct {
		name string
		in   []byte
		want error
	}{
		{"PEM", first, nil},
		{"DER", firstDER, nil},
		{"chain: the first one", append(append([]byte{}, first...), second...), nil},
		{"text before the PEM", append([]byte("subject=/CN=x\n"), first...), nil},
		{"a key block then the certificate", append(append([]byte{}, key...), first...), nil},
		{"empty", nil, ErrNoCert},
		{"blank", []byte(" \n\t"), ErrNoCert},
		{"only a key", key, ErrNoCert},
		{"junk", []byte("not a certificate"), ErrNotPEM},
		{"PEM that is not a certificate", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), ErrNotPEM},
		{"DER cut short", firstDER[:len(firstDER)-3], ErrNotPEM},
		{"DER with trailing bytes", append(append([]byte{}, firstDER...), 0), ErrNotPEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FirstCertificate(tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if tc.want == nil && !bytes.Equal(got, firstDER) {
				t.Error("not the first certificate, in DER")
			}
			if tc.want != nil && got != nil {
				t.Error("a certificate with an error")
			}
		})
	}
}

func TestSummarizeSerial(t *testing.T) {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x0102ab), Subject: pkix.Name{CommonName: "s"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Summarize(der)
	if err != nil || s.Serial != "01:02:AB" {
		t.Errorf("serial %q: %v", s.Serial, err)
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

func TestSelfSignedRequest(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	req := Request{
		CommonName: "vpn.example.test", Organization: "Esempio Srl", OrganizationalUnit: "IT",
		Locality: "Torino", Province: "Piemonte", Country: "IT",
		DNSNames: []string{"alt.example.test", "vpn.example.test"},
		IPs:      []net.IP{net.ParseIP("192.0.2.7")},
		Days:     365,
	}
	c, k, err := SelfSignedRequest(req, now)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	s := leaf.Subject
	if s.String() != "CN=vpn.example.test,OU=IT,O=Esempio Srl,L=Torino,ST=Piemonte,C=IT" {
		t.Fatalf("subject %s", s)
	}
	// The CN comes first and is not repeated.
	if fmt.Sprint(leaf.DNSNames) != "[vpn.example.test alt.example.test]" || len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("192.0.2.7")) {
		t.Fatalf("SAN %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
	if leaf.NotAfter.Sub(now) != 365*24*time.Hour {
		t.Fatalf("NotAfter %v", leaf.NotAfter)
	}
	// An IP common name goes among the IP addresses, once.
	c, _, err = SelfSignedRequest(Request{CommonName: "192.0.2.7", IPs: []net.IP{net.ParseIP("192.0.2.7")}}, now)
	if err != nil {
		t.Fatal(err)
	}
	der, err := FirstCertificate(c)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ = x509.ParseCertificate(der)
	if len(leaf.IPAddresses) != 1 || len(leaf.DNSNames) != 0 || leaf.NotAfter.Sub(now) != 3650*24*time.Hour {
		t.Fatalf("IP CN: %v %v %v", leaf.IPAddresses, leaf.DNSNames, leaf.NotAfter)
	}
	if _, _, err := SelfSignedRequest(Request{CommonName: "x", Days: -1}, now); err == nil {
		t.Fatal("negative days accepted")
	}
}

func TestAllCertificates(t *testing.T) {
	first, key, err := SelfSigned("first.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, _, _ := SelfSigned("second.example", time.Now())
	der := func(p []byte) []byte { b, _ := pem.Decode(p); return b.Bytes }
	firstDER, secondDER := der(first), der(second)
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{6, 5, 0x2b, 0x81, 4, 0, 0x22}})

	var mixed []byte
	for _, part := range [][]byte{first, key, params, second} {
		mixed = append(mixed, part...)
	}
	got, err := AllCertificates(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !bytes.Equal(got[0], firstDER) || !bytes.Equal(got[1], secondDER) {
		t.Errorf("got %d certificates, want the two of the file in order", len(got))
	}
	if got, err := AllCertificates(firstDER); err != nil || len(got) != 1 || !bytes.Equal(got[0], firstDER) {
		t.Errorf("a DER: %d certificates, error %v", len(got), err)
	}

	secret := "SECRETKEYTEXT"
	for _, tc := range []struct {
		name string
		in   []byte
		want error
	}{
		{"empty", nil, ErrNoCert},
		{"only a key", key, ErrNoCert},
		{"garbage", []byte("garbage"), ErrNotPEM},
		{"certificate block with invalid bytes", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(secret)}), ErrNotPEM},
		{"second certificate invalid", append(append([]byte{}, first...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(secret)})...), ErrNotPEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AllCertificates(tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Error("certificates with an error")
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Errorf("error %q names the input", err)
			}
		})
	}
}

func TestSummaryCAAndSHA1(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certOf := func(isCA, valid bool) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: valid}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for _, tc := range []struct {
		name        string
		isCA, valid bool
		want        bool
	}{{"CA", true, true, true}, {"leaf", false, true, false}, {"CA flag without valid constraints", true, false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			der := certOf(tc.isCA, tc.valid)
			s, err := Summarize(der)
			if err != nil {
				t.Fatal(err)
			}
			if s.IsCA != tc.want {
				t.Errorf("IsCA %v, want %v", s.IsCA, tc.want)
			}
			sum := sha1.Sum(der)
			if want := hex.EncodeToString(sum[:]); s.SHA1 != want {
				t.Errorf("SHA1 %q, want %q", s.SHA1, want)
			}
		})
	}
}
