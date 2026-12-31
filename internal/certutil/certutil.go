// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package certutil handles certificate material without persisting private keys.
package certutil

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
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
	Subject, Issuer string
	// CommonName is the CN of the subject, "" when it has none.
	CommonName          string
	NotBefore, NotAfter time.Time
	DNSNames, IPs       []string
	SHA256              string
	// SHA1 is the SHA-1 of the DER, lower-case hexadecimal without separators.
	SHA1 string
	// IsCA is true when the certificate declares itself a CA (valid basic
	// constraints with the CA flag).
	IsCA       bool
	SelfSigned bool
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
	s := Summary{Subject: c.Subject.String(), Issuer: c.Issuer.String(), CommonName: c.Subject.CommonName, NotBefore: c.NotBefore, NotAfter: c.NotAfter, DNSNames: append([]string(nil), c.DNSNames...), SHA256: rpc.Fingerprint(der), SHA1: sha1Hex(der), IsCA: c.BasicConstraintsValid && c.IsCA, SelfSigned: bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil}
	s.Serial = SerialText(c.SerialNumber.Bytes())
	for _, ip := range c.IPAddresses {
		s.IPs = append(s.IPs, ip.String())
	}
	return s, nil
}

func sha1Hex(der []byte) string {
	sum := sha1.Sum(der)
	return hex.EncodeToString(sum[:])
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
	certs, err := certificates(data, 1)
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// AllCertificates returns the DER of every certificate of data, in file order:
// every CERTIFICATE block of a PEM (any other block is skipped), or one DER
// certificate. Errors are those of FirstCertificate, and a certificate that
// does not parse is ErrNotPEM wherever it stands in the file.
func AllCertificates(data []byte) ([][]byte, error) {
	return certificates(data, 0)
}

// certificates reads the certificates of data; limit > 0 stops after that many
// without looking at the rest.
func certificates(data []byte, limit int) ([][]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrNoCert
	}
	if b, _ := pem.Decode(data); b == nil {
		if _, err := x509.ParseCertificate(data); err != nil {
			return nil, ErrNotPEM
		}
		return [][]byte{bytes.Clone(data)}, nil
	}
	var certs [][]byte
	for rest := data; limit == 0 || len(certs) < limit; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return nil, ErrNotPEM
		}
		certs = append(certs, b.Bytes)
	}
	if len(certs) == 0 {
		return nil, ErrNoCert
	}
	return certs, nil
}

// findKeyBlock returns the first private key block of the key material
// ("PRIVATE KEY" or any "... PRIVATE KEY", encrypted ones included), skipping
// every other block as tls.X509KeyPair does: "openssl ecparam -genkey" writes
// EC PARAMETERS before the key, a combined file may start with the
// certificate, and some tools write the PUBLIC KEY first. It returns ErrNotPEM
// when the material has no PEM block at all and ErrNoKey when it has no
// private key block.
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
		if b.Type == "PRIVATE KEY" || strings.HasSuffix(b.Type, " PRIVATE KEY") {
			return b, nil
		}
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

// DefaultDays is the validity of a self-signed certificate when the request
// does not say.
const DefaultDays = 3650

// Request describes a self-signed server certificate. Only CommonName is
// required. The common name is also the first subject alternative name (DNS
// or IP), then DNSNames and IPs follow, without repetitions. Days is the
// validity; 0 means DefaultDays.
type Request struct {
	CommonName, Organization, OrganizationalUnit string
	Locality, Province, Country                  string
	DNSNames                                     []string
	IPs                                          []net.IP
	Days                                         int
}

// Subject is the subject name of the certificate: the common name and the
// fields that are not empty, trimmed.
func (req Request) Subject() pkix.Name {
	subject := pkix.Name{CommonName: strings.TrimSpace(req.CommonName)}
	for _, f := range []struct {
		dst *[]string
		v   string
	}{{&subject.Organization, req.Organization}, {&subject.OrganizationalUnit, req.OrganizationalUnit}, {&subject.Locality, req.Locality}, {&subject.Province, req.Province}, {&subject.Country, req.Country}} {
		if v := strings.TrimSpace(f.v); v != "" {
			*f.dst = []string{v}
		}
	}
	return subject
}

// AltNames are the subject alternative names of the certificate: the common
// name first (an IP address or a DNS name), then DNSNames and IPs, each once
// (DNS names compared without case).
func (req Request) AltNames() (dns []string, ips []net.IP) {
	cn := strings.TrimSpace(req.CommonName)
	allDNS, allIPs := req.DNSNames, req.IPs
	if ip := net.ParseIP(cn); ip != nil {
		allIPs = append([]net.IP{ip}, allIPs...)
	} else if cn != "" {
		allDNS = append([]string{cn}, allDNS...)
	}
	seen := map[string]bool{}
	for _, n := range allDNS {
		if k := strings.ToLower(n); !seen[k] {
			seen[k] = true
			dns = append(dns, n)
		}
	}
	for _, ip := range allIPs {
		if k := ip.String(); !seen[k] {
			seen[k] = true
			ips = append(ips, ip)
		}
	}
	return dns, ips
}

// SelfSigned is SelfSignedRequest with only a common name.
func SelfSigned(cn string, now time.Time) (certPEM, keyPEM []byte, err error) {
	return SelfSignedRequest(Request{CommonName: cn}, now)
}

// SelfSignedRequest creates an RSA 2048 key and a self-signed server
// certificate for it, valid from now.
func SelfSignedRequest(req Request, now time.Time) (certPEM, keyPEM []byte, err error) {
	cn := strings.TrimSpace(req.CommonName)
	if cn == "" {
		return nil, nil, errors.New("certutil: empty common name")
	}
	days := req.Days
	if days == 0 {
		days = DefaultDays
	}
	if days < 0 {
		return nil, nil, errors.New("certutil: negative validity")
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
	c := &x509.Certificate{SerialNumber: serial, Subject: req.Subject(), NotBefore: now, NotAfter: now.Add(time.Duration(days) * 24 * time.Hour), SignatureAlgorithm: x509.SHA256WithRSA, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	c.DNSNames, c.IPAddresses = req.AltNames()
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), nil
}
