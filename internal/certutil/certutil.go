// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package certutil handles certificate material without persisting private keys.
package certutil

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
)

var (
	ErrNoCert       = errors.New("certutil: no certificate")
	ErrNoKey        = errors.New("certutil: no private key")
	ErrEncryptedKey = errors.New("certutil: encrypted private key")
	ErrKeyMismatch  = errors.New("certutil: certificate and key do not match")
	ErrNotPEM       = errors.New("certutil: invalid PEM material")
	ErrNotRSA       = errors.New("certutil: private key is not RSA")
)

// timeLayout is the presentation of certificate validity dates.
const timeLayout = "2006-01-02 15:04 UTC"

type Summary struct {
	Subject, Issuer     string
	NotBefore, NotAfter time.Time
	DNSNames, IPs       []string
	SHA256              string
	SelfSigned          bool
	// Serial is the serial number in upper-case hexadecimal, bytes separated by ":".
	Serial string
}

// NotBeforeText and NotAfterText format the validity limits in UTC.
func (s Summary) NotBeforeText() string { return s.NotBefore.UTC().Format(timeLayout) }
func (s Summary) NotAfterText() string  { return s.NotAfter.UTC().Format(timeLayout) }

func Summarize(der []byte) (Summary, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return Summary{}, err
	}
	s := Summary{Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter, DNSNames: append([]string(nil), c.DNSNames...), SHA256: rpc.Fingerprint(der), SelfSigned: bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil}
	s.Serial = SerialText(c.SerialNumber.Bytes())
	for _, ip := range c.IPAddresses {
		s.IPs = append(s.IPs, ip.String())
	}
	return s, nil
}

// SerialText writes a serial number in upper-case hexadecimal, bytes separated
// by ":".
func SerialText(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{c}))
	}
	return strings.Join(parts, ":")
}

// ParsePair selects the first certificate; additional certificates are never sent.
// Errors are deliberately fixed classifications, without any input key material.
func ParsePair(certPEM, keyPEM []byte) (certDER []byte, hadChain bool, err error) {
	if len(bytes.TrimSpace(certPEM)) == 0 {
		return nil, false, ErrNoCert
	}
	if len(bytes.TrimSpace(keyPEM)) == 0 {
		return nil, false, ErrNoKey
	}
	var certs [][]byte
	rest := certPEM
	for len(bytes.TrimSpace(rest)) > 0 {
		b, next := pem.Decode(rest)
		if b == nil {
			return nil, false, ErrNotPEM
		}
		rest = next
		if b.Type == "CERTIFICATE" {
			if _, err := x509.ParseCertificate(b.Bytes); err != nil {
				return nil, false, ErrNotPEM
			}
			certs = append(certs, b.Bytes)
		}
	}
	if len(certs) == 0 {
		return nil, false, ErrNoCert
	}
	b, err := findKeyBlock(keyPEM)
	if err != nil {
		return nil, false, err
	}
	if b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["Proc-Type"] == "4,ENCRYPTED" || b.Headers["DEK-Info"] != "" {
		return nil, false, ErrEncryptedKey
	}
	switch b.Type {
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
	default:
		return nil, false, ErrNoKey
	}
	// Parse the key separately so a malformed key is not reported as a mismatch.
	if _, err := parseKey(b); err != nil {
		return nil, false, ErrNotPEM
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0]})
	if _, err = tls.X509KeyPair(leafPEM, keyPEM); err != nil {
		return nil, false, ErrKeyMismatch
	}
	return certs[0], len(certs) > 1, nil
}

// FirstCertificate returns the DER of the first certificate of data, which is
// PEM (any other block is skipped, further certificates are ignored) or one DER
// certificate. It is ErrNoCert when data is empty or holds only blocks that are
// not certificates, and ErrNotPEM when it is neither PEM nor DER, or the
// certificate does not parse. Errors name a class, never the input.
func FirstCertificate(data []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrNoCert
	}
	if b, _ := pem.Decode(data); b != nil {
		for rest := data; ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				return nil, ErrNoCert
			}
			if b.Type == "CERTIFICATE" {
				if _, err := x509.ParseCertificate(b.Bytes); err != nil {
					return nil, ErrNotPEM
				}
				return b.Bytes, nil
			}
		}
	}
	if _, err := x509.ParseCertificate(data); err != nil {
		return nil, ErrNotPEM
	}
	return bytes.Clone(data), nil
}

// findKeyBlock returns the first PEM block of the key material that is not a
// parameters or certificate block: "openssl ecparam -genkey" writes EC
// PARAMETERS before the key, and a combined file may start with the
// certificate. It returns ErrNotPEM when the material has no PEM block at all
// and ErrNoKey when it only has skippable ones.
func findKeyBlock(keyPEM []byte) (*pem.Block, error) {
	seen := false
	rest := keyPEM
	for len(bytes.TrimSpace(rest)) > 0 {
		b, next := pem.Decode(rest)
		if b == nil {
			break
		}
		rest = next
		seen = true
		if b.Type == "EC PARAMETERS" || b.Type == "CERTIFICATE" {
			continue
		}
		return b, nil
	}
	if seen {
		return nil, ErrNoKey
	}
	return nil, ErrNotPEM
}

func parseKey(b *pem.Block) (any, error) {
	switch b.Type {
	case "PRIVATE KEY":
		return x509.ParsePKCS8PrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(b.Bytes)
	}
	return nil, ErrNoKey
}

// KeyDER normalizes a previously validated unencrypted PEM key to PKCS#8 DER.
// SoftEther's PackGetK calls BufToK and d2i_PrivateKey_bio for binary keys.
func KeyDER(keyPEM []byte) ([]byte, error) {
	b, err := findKeyBlock(keyPEM)
	if err != nil {
		return nil, err
	}
	k, err := parseKey(b)
	if err != nil {
		return nil, ErrNotPEM
	}
	return x509.MarshalPKCS8PrivateKey(k)
}

// RSAKeyDER is KeyDER for a key that must be RSA: a cascade authenticating
// with a client certificate connects only with an RSA key, whatever the server
// stores. It returns ErrNotRSA for any other kind of key.
func RSAKeyDER(keyPEM []byte) ([]byte, error) {
	b, err := findKeyBlock(keyPEM)
	if err != nil {
		return nil, err
	}
	k, err := parseKey(b)
	if err != nil {
		return nil, ErrNotPEM
	}
	if _, ok := k.(*rsa.PrivateKey); !ok {
		return nil, ErrNotRSA
	}
	return x509.MarshalPKCS8PrivateKey(k)
}

func SelfSigned(cn string, now time.Time) (certPEM, keyPEM []byte, err error) {
	cn = strings.TrimSpace(cn)
	if cn == "" {
		return nil, nil, errors.New("certutil: empty common name")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, NotBefore: now, NotAfter: now.Add(3650 * 24 * time.Hour), SignatureAlgorithm: x509.SHA256WithRSA, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if ip := net.ParseIP(cn); ip != nil {
		c.IPAddresses = []net.IP{ip}
	} else {
		c.DNSNames = []string{cn}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), nil
}
