// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package certutil

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func mustCreate(t *testing.T, req CreateRequest, now time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	der, key, err := Create(req, now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(c.PublicKey) {
		t.Fatal("the key is not the certificate's")
	}
	return c, key
}

func TestCreateSelfSigned(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c, key := mustCreate(t, CreateRequest{Subject: Subject{CommonName: " Example Root ", Organization: "Example", OrganizationalUnit: "IT", Country: "IT", Province: "PV", Locality: "Broni"}}, now)
	if got := c.Subject.String(); got != "CN=Example Root,OU=IT,O=Example,L=Broni,ST=PV,C=IT" {
		t.Errorf("subject %q", got)
	}
	if !bytes.Equal(c.RawSubject, c.RawIssuer) || c.CheckSignatureFrom(c) != nil {
		t.Error("not self-signed")
	}
	if c.Version != 3 || c.SignatureAlgorithm != x509.SHA256WithRSA || key.N.BitLen() != 2048 {
		t.Errorf("version %d, signature %v, %d bits", c.Version, c.SignatureAlgorithm, key.N.BitLen())
	}
	if !c.NotBefore.Equal(now) || c.NotAfter.Sub(now) != DefaultDays*24*time.Hour {
		t.Errorf("validity %v - %v", c.NotBefore, c.NotAfter)
	}
	// SoftEther's extensions: CA true and critical, its key usages.
	if !c.BasicConstraintsValid || !c.IsCA {
		t.Error("not a CA's certificate")
	}
	critical := false
	for _, e := range c.Extensions {
		if e.Id.Equal([]int{2, 5, 29, 19}) {
			critical = e.Critical
		}
	}
	if !critical {
		t.Error("basic constraints are not critical")
	}
	if c.KeyUsage != softEtherKeyUsage || len(c.ExtKeyUsage) != len(softEtherExtKeyUsage) {
		t.Errorf("key usage %b, %d extended", c.KeyUsage, len(c.ExtKeyUsage))
	}
	for _, want := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		found := false
		for _, u := range c.ExtKeyUsage {
			found = found || u == want
		}
		if !found {
			t.Errorf("no extended key usage %v", want)
		}
	}
	if len(c.DNSNames)+len(c.IPAddresses) != 0 {
		t.Error("subject alternative names in a certificate that is not a server's")
	}
	// A random serial number: positive, and another one each time.
	other, _ := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "x"}}, now)
	if c.SerialNumber.Sign() <= 0 || c.SerialNumber.Cmp(other.SerialNumber) == 0 || c.SerialNumber.BitLen() > 128 {
		t.Errorf("serial numbers %v, %v", c.SerialNumber, other.SerialNumber)
	}
	sum, err := Summarize(c.Raw)
	if err != nil || !sum.SelfSigned || !sum.IsCA {
		t.Errorf("summary %+v: %v", sum, err)
	}
}

func TestCreateSigned(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root, rootKey := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "Example Root"}}, now)
	leaf, _ := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "alice"}, Serial: []byte{0x00, 0x1a, 0x2b}, Days: 30, Issuer: &Issuer{Cert: root, Key: rootKey}}, now)
	if leaf.Issuer.String() != root.Subject.String() || leaf.Subject.CommonName != "alice" {
		t.Errorf("issuer %q, subject %q", leaf.Issuer, leaf.Subject)
	}
	if leaf.SerialNumber.Cmp(big.NewInt(0x1a2b)) != 0 {
		t.Errorf("serial %x", leaf.SerialNumber)
	}
	if leaf.NotAfter.Sub(now) != 30*24*time.Hour {
		t.Errorf("validity %v", leaf.NotAfter.Sub(now))
	}
	if !leaf.IsCA || leaf.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Error("the signed certificate lacks SoftEther's extensions")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now.Add(time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("the chain does not verify: %v", err)
	}
	if sum, _ := Summarize(leaf.Raw); sum.SelfSigned {
		t.Error("a signed certificate summarised as self-signed")
	}
	// Another root does not verify it.
	stranger, _ := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "Example Root"}}, now)
	pool = x509.NewCertPool()
	pool.AddCert(stranger)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now.Add(time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
		t.Error("verified by a root that did not sign it")
	}
}

func TestCreateBits(t *testing.T) {
	if testing.Short() {
		t.Skip("makes keys of 3072 and 4096 bits")
	}
	for _, bits := range KeyBits {
		_, key := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "x"}, Bits: bits}, time.Now())
		if key.N.BitLen() != bits {
			t.Errorf("%d bits, want %d", key.N.BitLen(), bits)
		}
	}
}

func TestCreateRefuses(t *testing.T) {
	now := time.Now()
	long := bytes.Repeat([]byte{0x7f}, MaxSerialLen)
	if c, _ := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "x"}, Serial: long, Days: MaxDays}, now); len(c.SerialNumber.Bytes()) != MaxSerialLen {
		t.Errorf("serial of %d bytes", len(c.SerialNumber.Bytes()))
	}
	for name, tc := range map[string]struct {
		req  CreateRequest
		want error
	}{
		"no common name":      {CreateRequest{Subject: Subject{CommonName: "  ", Organization: "x"}}, ErrNoCommonName},
		"negative days":       {CreateRequest{Subject: Subject{CommonName: "x"}, Days: -1}, ErrDays},
		"too many days":       {CreateRequest{Subject: Subject{CommonName: "x"}, Days: MaxDays + 1}, ErrDays},
		"1024 bits":           {CreateRequest{Subject: Subject{CommonName: "x"}, Bits: 1024}, ErrBits},
		"odd bits":            {CreateRequest{Subject: Subject{CommonName: "x"}, Bits: 2049}, ErrBits},
		"zero serial":         {CreateRequest{Subject: Subject{CommonName: "x"}, Serial: []byte{0, 0}}, ErrSerial},
		"serial of 21 bytes":  {CreateRequest{Subject: Subject{CommonName: "x"}, Serial: bytes.Repeat([]byte{1}, MaxSerialLen+1)}, ErrSerial},
		"serial of 161 bits":  {CreateRequest{Subject: Subject{CommonName: "x"}, Serial: bytes.Repeat([]byte{0xff}, MaxSerialLen)}, ErrSerial},
		"issuer with no key":  {CreateRequest{Subject: Subject{CommonName: "x"}, Issuer: &Issuer{}}, ErrNoKey},
		"issuer with no cert": {CreateRequest{Subject: Subject{CommonName: "x"}, Issuer: &Issuer{Key: &rsa.PrivateKey{}}}, ErrNoKey},
	} {
		if _, key, err := Create(tc.req, now); !errors.Is(err, tc.want) || key != nil {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// pemPair is the PEM of a certificate and of its key (PKCS#1).
func pemPair(c *x509.Certificate, key *rsa.PrivateKey) (certPEM, keyPEM []byte) {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func TestLoadIssuerPEM(t *testing.T) {
	now := time.Now()
	root, rootKey := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "Example Root"}}, now)
	certPEM, keyPEM := pemPair(root, rootKey)
	iss, err := LoadIssuerPEM(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !iss.Cert.Equal(root) || !iss.Key.Equal(rootKey) {
		t.Error("not the pair that was given")
	}
	leaf, _ := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "bob"}, Issuer: iss}, now)
	if leaf.CheckSignatureFrom(root) != nil {
		t.Error("not signed by the issuer loaded")
	}
	// A PKCS#8 key is the same key.
	p8, _ := x509.MarshalPKCS8PrivateKey(rootKey)
	if _, err := LoadIssuerPEM(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})); err != nil {
		t.Errorf("PKCS#8: %v", err)
	}
	_, otherKey := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "other"}}, now)
	_, otherPEM := pemPair(root, otherKey)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ec"}, NotBefore: now, NotAfter: now.Add(time.Hour)}
	ecDER, _ := x509.CreateCertificate(rand.Reader, ecTmpl, ecTmpl, &ecKey.PublicKey, ecKey)
	ecKeyDER, _ := x509.MarshalECPrivateKey(ecKey)
	for name, tc := range map[string]struct {
		cert, key []byte
		want      error
	}{
		"mismatch":      {certPEM, otherPEM, ErrKeyMismatch},
		"no cert":       {nil, keyPEM, ErrNoCert},
		"no key":        {certPEM, nil, ErrNoKey},
		"junk":          {[]byte("junk"), keyPEM, ErrNotPEM},
		"encrypted key": {certPEM, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"), ErrEncryptedKey},
		"EC": {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecDER}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecKeyDER}), ErrNotRSA},
	} {
		if iss, err := LoadIssuerPEM(tc.cert, tc.key); !errors.Is(err, tc.want) || iss != nil {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestBundlePKCS12AndLoadIssuer(t *testing.T) {
	now := time.Now()
	root, rootKey := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "Example Root"}}, now)
	for _, password := range []string{"s3gr3ta è lunga", ""} {
		data, err := BundlePKCS12(root.Raw, rootKey, password)
		if err != nil {
			t.Fatalf("password %q: %v", password, err)
		}
		// The file opens with the password and holds the pair, nothing else.
		k, c, chain, err := pkcs12.DecodeChain(data, password)
		if err != nil {
			t.Fatalf("password %q: %v", password, err)
		}
		if !c.Equal(root) || !rootKey.Equal(k) || len(chain) != 0 {
			t.Errorf("password %q: not the pair that was given", password)
		}
		if bytes.Contains(data, x509.MarshalPKCS1PrivateKey(rootKey)[:64]) {
			t.Error("the key is in clear in the file")
		}
		iss, err := LoadIssuerPKCS12(data, password)
		if err != nil {
			t.Fatalf("password %q: %v", password, err)
		}
		leaf, _ := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "carol"}, Issuer: iss}, now)
		if leaf.CheckSignatureFrom(root) != nil {
			t.Error("not signed by the issuer loaded")
		}
		if iss, err := LoadIssuerPKCS12(data, password+"x"); !errors.Is(err, ErrP12Password) || iss != nil {
			t.Errorf("wrong password: %v", err)
		} else if strings.Contains(err.Error(), password+"x") {
			t.Error("the error holds the password")
		}
	}
	for name, data := range map[string][]byte{"empty": nil, "junk": []byte("junk"), "PEM": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})} {
		if _, err := LoadIssuerPKCS12(data, ""); !errors.Is(err, ErrP12) {
			t.Errorf("%s: %v, want %v", name, err, ErrP12)
		}
	}
	// A key of another kind.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ec"}, NotBefore: now, NotAfter: now.Add(time.Hour)}
	ecDER, _ := x509.CreateCertificate(rand.Reader, ecTmpl, ecTmpl, &ecKey.PublicKey, ecKey)
	ecCert, _ := x509.ParseCertificate(ecDER)
	ecP12, err := pkcs12.Modern.Encode(ecKey, ecCert, nil, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIssuerPKCS12(ecP12, "pw"); !errors.Is(err, ErrNotRSA) {
		t.Errorf("EC: %v, want %v", err, ErrNotRSA)
	}
	// A key that is not the certificate's.
	_, otherKey := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "other"}}, now)
	bad, err := pkcs12.Modern.Encode(otherKey, root, nil, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIssuerPKCS12(bad, "pw"); !errors.Is(err, ErrKeyMismatch) {
		t.Errorf("mismatch: %v, want %v", err, ErrKeyMismatch)
	}
	// What the file cannot hold is an error with no password in it.
	if _, err := BundlePKCS12(root.Raw, rootKey, "pw\U0001F600"); !errors.Is(err, ErrP12Encode) {
		t.Errorf("a password outside the BMP: %v", err)
	}
	if _, err := BundlePKCS12([]byte("junk"), rootKey, ""); !errors.Is(err, ErrNoCert) {
		t.Errorf("junk certificate: %v", err)
	}
	if _, err := BundlePKCS12(root.Raw, nil, ""); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
}

func TestBundleZIP(t *testing.T) {
	now := time.Date(2026, 12, 31, 10, 20, 30, 0, time.UTC)
	c, key := mustCreate(t, CreateRequest{Subject: Subject{CommonName: "dave"}}, now)
	data, err := BundleZIP("user", c.Raw, key, now)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = b
		if !f.Modified.Equal(now) {
			t.Errorf("%s is dated %v", f.Name, f.Modified)
		}
	}
	if len(files) != 2 || files["user.cer"] == nil || files["user.key"] == nil {
		t.Fatalf("files %v", zr.File)
	}
	// The two files are a pair the panel itself accepts, the key as PKCS#1.
	der, chain, err := ParsePair(files["user.cer"], files["user.key"])
	if err != nil || chain || !bytes.Equal(der, c.Raw) {
		t.Errorf("the files are not the pair: %v", err)
	}
	b, _ := pem.Decode(files["user.key"])
	if b == nil || b.Type != "RSA PRIVATE KEY" || len(b.Headers) != 0 {
		t.Errorf("key block %+v", b)
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err != nil || !k.Equal(key) {
		t.Errorf("not the key: %v", err)
	}
	for name, bad := range map[string]string{"empty": "", "path": "a/b", "backslash": `a\b`} {
		if _, err := BundleZIP(bad, c.Raw, key, now); err == nil {
			t.Errorf("%s: a name that is no file name was accepted", name)
		}
	}
	if _, err := BundleZIP("x", c.Raw, nil, now); err == nil {
		t.Error("no key was accepted")
	}
}
