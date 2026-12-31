// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package certutil

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// The creation of a certificate with its key, self-signed or signed by an
// issuer loaded for the one request, and the two files it is handed over in.
// Nothing here writes a key anywhere but in what it returns, and no error
// carries a key or a password: they are fixed classifications.

var (
	ErrNoCommonName = errors.New("certutil: empty common name")
	ErrSerial       = errors.New("certutil: invalid serial number")
	ErrDays         = errors.New("certutil: validity out of range")
	ErrBits         = errors.New("certutil: key length not allowed")
	ErrP12          = errors.New("certutil: invalid PKCS#12 file")
	ErrP12Password  = errors.New("certutil: wrong PKCS#12 password")
	ErrP12Encode    = errors.New("certutil: cannot write the PKCS#12 file")
)

const (
	// MaxDays is the longest validity Create accepts: 30 years.
	MaxDays = 10950
	// MaxSerialLen is the longest serial number, in bytes (RFC 5280).
	MaxSerialLen = 20
	// DefaultBits is the length of the key when the request does not say.
	DefaultBits = 2048
)

// KeyBits are the lengths of the RSA key Create accepts.
var KeyBits = []int{2048, 3072, 4096}

// Subject is the subject name of a certificate to create. Only CommonName is
// required; an empty field is left out.
type Subject struct {
	CommonName, Organization, OrganizationalUnit string
	Country, Province, Locality                  string
}

// Name is the subject as a distinguished name, each field trimmed.
func (s Subject) Name() pkix.Name {
	return Request{CommonName: s.CommonName, Organization: s.Organization, OrganizationalUnit: s.OrganizationalUnit,
		Country: s.Country, Province: s.Province, Locality: s.Locality}.Subject()
}

// Issuer is who signs a certificate: its certificate and its RSA key.
type Issuer struct {
	Cert *x509.Certificate
	Key  *rsa.PrivateKey
}

// CreateRequest describes a certificate to create. Serial is the serial
// number, big-endian, at most MaxSerialLen bytes and not zero; empty means a
// random one of 128 bits. Days is the validity, 1 to MaxDays; 0 means
// DefaultDays. Bits is one of KeyBits; 0 means DefaultBits. A nil Issuer
// makes a self-signed certificate.
type CreateRequest struct {
	Subject Subject
	Serial  []byte
	Days    int
	Bits    int
	Issuer  *Issuer
}

// softEtherKeyUsage and softEtherExtKeyUsage are the usages SoftEther's
// NewX509 and NewRootX509 put in every certificate they make
// (NewBasicKeyUsageForX509, NewExtendedKeyUsageForX509 in Mayaqua/Encrypt.c).
const softEtherKeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment |
	x509.KeyUsageDataEncipherment | x509.KeyUsageCertSign | x509.KeyUsageCRLSign

var softEtherExtKeyUsage = []x509.ExtKeyUsage{
	x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection,
	x509.ExtKeyUsageIPSECEndSystem, x509.ExtKeyUsageIPSECTunnel, x509.ExtKeyUsageIPSECUser,
	x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning,
}

// serialNumber is the serial number of a request: the bytes given, or a
// random positive number of 128 bits.
func serialNumber(b []byte) (*big.Int, error) {
	if len(b) == 0 {
		n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, err
		}
		if n.Sign() == 0 {
			n.SetInt64(1)
		}
		return n, nil
	}
	n := new(big.Int).SetBytes(b)
	// The number is written as a signed INTEGER: one of 160 bits with the top
	// bit set would take 21 bytes.
	if n.Sign() == 0 || n.BitLen() > MaxSerialLen*8-1 {
		return nil, ErrSerial
	}
	return n, nil
}

// Create makes an RSA key and a certificate for it, valid from now, signed
// by req.Issuer or by itself. The certificate has what SoftEther's own tool
// gives every certificate it makes, a signed one included: version 3, a
// SHA-256 signature, basic constraints critical with CA true, and SoftEther's
// key usages. The request is checked before the key is made.
func Create(req CreateRequest, now time.Time) (certDER []byte, key *rsa.PrivateKey, err error) {
	subject := req.Subject.Name()
	if subject.CommonName == "" {
		return nil, nil, ErrNoCommonName
	}
	days := req.Days
	if days == 0 {
		days = DefaultDays
	}
	if days < 1 || days > MaxDays {
		return nil, nil, ErrDays
	}
	bits := req.Bits
	if bits == 0 {
		bits = DefaultBits
	}
	allowed := false
	for _, b := range KeyBits {
		allowed = allowed || b == bits
	}
	if !allowed {
		return nil, nil, ErrBits
	}
	if req.Issuer != nil && (req.Issuer.Cert == nil || req.Issuer.Key == nil) {
		return nil, nil, ErrNoKey
	}
	serial, err := serialNumber(req.Serial)
	if err != nil {
		return nil, nil, err
	}
	key, err = rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, err
	}
	c := &x509.Certificate{
		SerialNumber: serial, Subject: subject,
		NotBefore: now, NotAfter: now.Add(time.Duration(days) * 24 * time.Hour),
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyUsage:           softEtherKeyUsage, ExtKeyUsage: softEtherExtKeyUsage,
		BasicConstraintsValid: true, IsCA: true,
	}
	parent, signer := c, key
	if req.Issuer != nil {
		parent, signer = req.Issuer.Cert, req.Issuer.Key
	}
	certDER, err = x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, nil, err
	}
	return certDER, key, nil
}

// LoadIssuerPEM reads who signs from a certificate and its key in PEM (the
// checks of ParsePair: the first certificate, a key that is not encrypted and
// matches it). The key must be RSA: ErrNotRSA otherwise.
func LoadIssuerPEM(certPEM, keyPEM []byte) (*Issuer, error) {
	der, _, err := ParsePair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	b, err := findKeyBlock(keyPEM)
	if err != nil {
		return nil, err
	}
	k, err := parseKey(b)
	if err != nil {
		return nil, ErrNotPEM
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, ErrNotRSA
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrNotPEM
	}
	return &Issuer{Cert: cert, Key: key}, nil
}

// LoadIssuerPKCS12 reads who signs from a PKCS#12 file: its first certificate
// and its key. It is ErrP12Password for a password that does not open the
// file, ErrP12 for a file that is not one or has no certificate with its key,
// ErrNotRSA for a key of another kind and ErrKeyMismatch for a key that is not
// the certificate's.
func LoadIssuerPKCS12(data []byte, password string) (*Issuer, error) {
	k, cert, _, err := pkcs12.DecodeChain(data, password)
	switch {
	case errors.Is(err, pkcs12.ErrIncorrectPassword), errors.Is(err, pkcs12.ErrDecryption):
		return nil, ErrP12Password
	case err != nil:
		return nil, ErrP12
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, ErrNotRSA
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); !ok || !key.PublicKey.Equal(pub) {
		return nil, ErrKeyMismatch
	}
	return &Issuer{Cert: cert, Key: key}, nil
}

// BundleZIP is a ZIP archive with the certificate in name.cer (PEM) and the
// key in name.key (PEM, PKCS#1 "RSA PRIVATE KEY", not encrypted, as SoftEther
// writes it). The files are dated now.
func BundleZIP(name string, certDER []byte, key *rsa.PrivateKey, now time.Time) ([]byte, error) {
	if key == nil || len(certDER) == 0 || name == "" || strings.ContainsAny(name, `/\`) {
		return nil, ErrNoKey
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range []struct {
		ext string
		b   *pem.Block
	}{
		{".cer", &pem.Block{Type: "CERTIFICATE", Bytes: certDER}},
		{".key", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}},
	} {
		h := &zip.FileHeader{Name: name + f.ext, Method: zip.Deflate, Modified: now}
		h.SetMode(0o600)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(pem.EncodeToMemory(f.b)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BundlePKCS12 is a PKCS#12 file with the certificate and its key, protected
// by password (which may be empty): AES-256-CBC with PBKDF2 and HMAC-SHA-256,
// which OpenSSL 1.1.1 and later read. It is ErrP12Encode when the file cannot
// be written, as with a password that has a character outside the Basic
// Multilingual Plane.
func BundlePKCS12(certDER []byte, key *rsa.PrivateKey, password string) ([]byte, error) {
	if key == nil {
		return nil, ErrNoKey
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, ErrNoCert
	}
	data, err := pkcs12.Modern.Encode(key, cert, nil, password)
	if err != nil {
		return nil, ErrP12Encode
	}
	return data, nil
}
