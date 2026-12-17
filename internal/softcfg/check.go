// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
)

// Refusal is why an uploaded configuration is not restored. The values are
// the closed set of codes of config.refused.<code> and the audit log.
type Refusal string

const (
	RefuseTooLarge      Refusal = "too_large"      // over the upload limit (web layer)
	RefuseNul           Refusal = "nul"            // ErrNul
	RefuseUnreadable    Refusal = "unreadable"     // ErrBinary, *SyntaxError, ErrDuplicatePort
	RefuseNotServer     Refusal = "not_server"     // ErrNotServer
	RefuseEmptyPassword Refusal = "empty_password" // administrator password empty
	RefusePanelPort     Refusal = "panel_port"     // the panel's port would go
	RefuseJSONRPCOff    Refusal = "jsonrpc_off"    // DisableJsonRpcWebApi
	RefuseNoTLS         Refusal = "no_tls"         // TLS 1.2 and 1.3 disabled
	RefuseBadCert       Refusal = "bad_cert"       // no usable certificate and key pair
)

// emptyPasswordHash is SHA-0 of "", SoftEther's hash of the empty
// administrator password, which a fresh server stores (Go has no SHA-0).
var emptyPasswordHash = []byte{
	0xf9, 0x6c, 0xea, 0x19, 0x8a, 0xd1, 0xdd, 0x56, 0x17, 0xac,
	0x08, 0x4a, 0x3d, 0x92, 0xc6, 0x10, 0x77, 0x08, 0xc0, 0xef,
}

// Read reads an uploaded file: Unseal, Parse, Summarize. What Parse reads is
// d, byte for byte what SetConfig is sent. refusals holds the refusal of the
// first step that fails (nul, unreadable or not_server; two listeners of one
// port are unreadable), with a zero Summary; d, integ and sum are always
// those of Unseal. The checks that need the current server are Check's.
func Read(file []byte) (d []byte, integ Integrity, sum string, s Summary, refusals []Refusal) {
	d, integ, sum = Unseal(file)
	root, err := Parse(d)
	if err != nil {
		if errors.Is(err, ErrNul) {
			return d, integ, sum, Summary{}, []Refusal{RefuseNul}
		}
		return d, integ, sum, Summary{}, []Refusal{RefuseUnreadable}
	}
	s, err = Summarize(root)
	if errors.Is(err, ErrNotServer) {
		return d, integ, sum, Summary{}, []Refusal{RefuseNotServer}
	}
	if err != nil {
		return d, integ, sum, Summary{}, []Refusal{RefuseUnreadable}
	}
	return d, integ, sum, s, nil
}

// Check returns the refusals of a file's summary against the current
// configuration, in a fixed order (empty_password, panel_port, jsonrpc_off,
// no_tls, bad_cert); none means the file can be restored. panelPort is the
// port the panel reaches the server on: it is judged only when the current
// configuration has it as an enabled listener (behind a NAT or a mapped port
// it is not there), and 0 skips the check.
func Check(file, current Summary, panelPort uint32) []Refusal {
	var r []Refusal
	if len(file.AdminHash) != sha1.Size || bytes.Equal(file.AdminHash, emptyPasswordHash) {
		r = append(r, RefuseEmptyPassword)
	}
	if panelPort != 0 && listening(current, panelPort) && !listening(file, panelPort) {
		r = append(r, RefusePanelPort)
	}
	if file.JSONRPCOff {
		r = append(r, RefuseJSONRPCOff)
	}
	if file.TLS12Off && file.TLS13Off {
		r = append(r, RefuseNoTLS)
	}
	if !pairOK(file.CertDER, file.KeyDER) {
		r = append(r, RefuseBadCert)
	}
	return r
}

// listening tells whether s has an enabled listener on port.
func listening(s Summary, port uint32) bool {
	return slices.Contains(s.Listeners, Listener{Port: port, Enabled: true})
}

// pairOK tells whether certDER is a certificate and keyDER its private key,
// in one of the DER forms SoftEther's d2i_PrivateKey_bio reads.
func pairOK(certDER, keyDER []byte) bool {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return false
	}
	key, err := parsePrivateKey(keyDER)
	if err != nil {
		return false
	}
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(cert.PublicKey)
}

func parsePrivateKey(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("softcfg: unsupported key")
	}
	return s, nil
}

// Diff is what restoring a file would change, as the summary shows it.
type Diff struct {
	// HubsAdded and HubsRemoved are sorted; names are compared as SoftEther
	// compares Hub names (ASCII letters fold).
	HubsAdded, HubsRemoved []string
	ListenersChanged       bool // the set of (port, enabled) differs
	PasswordChanged        bool
	CertChanged            bool
	ServerTypeChanged      bool
}

// Compare tells how the file differs from the current configuration.
func Compare(file, current Summary) Diff {
	return Diff{
		HubsAdded:         missingFrom(file.Hubs, current.Hubs),
		HubsRemoved:       missingFrom(current.Hubs, file.Hubs),
		ListenersChanged:  !slices.Equal(sortedListeners(file.Listeners), sortedListeners(current.Listeners)),
		PasswordChanged:   !bytes.Equal(file.AdminHash, current.AdminHash),
		CertChanged:       !bytes.Equal(file.CertDER, current.CertDER),
		ServerTypeChanged: file.ServerType != current.ServerType,
	}
}

// missingFrom returns the names of a that are not in b, sorted
// case-insensitively (ASCII letters), nil when there are none.
func missingFrom(a, b []string) []string {
	var out []string
	for _, n := range a {
		if !slices.ContainsFunc(b, func(m string) bool { return equalFoldASCII(n, m) }) {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(x, y string) int {
		if c := strings.Compare(upperASCIIString(x), upperASCIIString(y)); c != 0 {
			return c
		}
		return strings.Compare(x, y)
	})
	return out
}

func upperASCIIString(s string) string {
	b := []byte(s)
	for i := range b {
		b[i] = upperASCII(b[i])
	}
	return string(b)
}

func sortedListeners(l []Listener) []Listener {
	l = slices.Clone(l)
	slices.SortFunc(l, func(a, b Listener) int {
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		return cmp.Compare(boolInt(a.Enabled), boolInt(b.Enabled))
	})
	return l
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
