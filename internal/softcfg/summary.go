// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strconv"
)

// ErrNotServer: the file has no ServerConfiguration folder, the only one
// VPN Server requires (LS_BAD_CONFIG otherwise).
var ErrNotServer = errors.New("softcfg: not a VPN Server configuration")

// ErrDuplicatePort: two folders of ListenerList have the same port.
var ErrDuplicatePort = errors.New("softcfg: two listeners of one port")

// Listener is a folder of ListenerList.
type Listener struct {
	Port    uint32
	Enabled bool
}

// Summary is what the panel checks and compares in a configuration. Missing
// items read as zero values, as SoftEther's CfgGet* functions read them.
type Summary struct {
	Revision uint32   // root/ConfigRevision
	Hubs     []string // folder names of VirtualHUB, in file order
	// Listeners as the server loads them, in file order: see listeners.
	Listeners []Listener
	AdminHash []byte // ServerConfiguration/HashedPassword
	// CertDER and KeyDER are ServerConfiguration/ServerCert and ServerKey.
	CertDER, KeyDER []byte
	ServerType      uint32
	// JSONRPCOff, TLS12Off and TLS13Off are DisableJsonRpcWebApi,
	// Tls_Disable1_2 and Tls_Disable1_3 of ServerConfiguration.
	JSONRPCOff, TLS12Off, TLS13Off bool
}

// Summarize reads the Summary of a parsed configuration: ErrNotServer
// without ServerConfiguration, ErrDuplicatePort for two listeners of one port.
func Summarize(root *Folder) (Summary, error) {
	sc := root.Folder("ServerConfiguration")
	if sc == nil {
		return Summary{}, ErrNotServer
	}
	s := Summary{
		Revision:   uintItem(root, "ConfigRevision"),
		AdminHash:  byteItem(sc, "HashedPassword"),
		CertDER:    byteItem(sc, "ServerCert"),
		KeyDER:     byteItem(sc, "ServerKey"),
		ServerType: uintItem(sc, "ServerType"),
		JSONRPCOff: boolItem(sc, "DisableJsonRpcWebApi"),
		TLS12Off:   boolItem(sc, "Tls_Disable1_2"),
		TLS13Off:   boolItem(sc, "Tls_Disable1_3"),
	}
	if hubs := root.Folder("VirtualHUB"); hubs != nil {
		for _, h := range hubs.Folders {
			s.Hubs = append(s.Hubs, h.Name)
		}
	}
	if ll := root.Folder("ListenerList"); ll != nil {
		l, err := listeners(ll)
		if err != nil {
			return Summary{}, err
		}
		s.Listeners = l
	}
	return s, nil
}

// listeners reads ListenerList as SiLoadListeners does, port 0 skipped. Two
// listeners of one port are ErrDuplicatePort: SoftEther, which never writes
// them, keeps the first in the StrCmpi order of their names (a signed char
// compare for the non-ASCII bytes), and the panel must not guess which one
// the server would listen on.
func listeners(ll *Folder) ([]Listener, error) {
	var out []Listener
	seen := map[uint32]bool{}
	for _, f := range ll.Folders {
		port := uintItem(f, "Port")
		if port == 0 {
			continue
		}
		if seen[port] {
			return nil, ErrDuplicatePort
		}
		seen[port] = true
		out = append(out, Listener{Port: port, Enabled: boolItem(f, "Enabled")})
	}
	return out, nil
}

// CertSHA256 is the SHA-256 of the server certificate (lowercase hex, as
// rpc.Fingerprint), or "" when there is no certificate or it does not parse.
func (s Summary) CertSHA256() string {
	if _, err := x509.ParseCertificate(s.CertDER); err != nil {
		return ""
	}
	sum := sha256.Sum256(s.CertDER)
	return hex.EncodeToString(sum[:])
}

// The item readers return the zero value when the item is missing or of
// another type; Parse has already checked the values of each type.

func uintItem(f *Folder, name string) uint32 {
	it, ok := f.Item(name)
	if !ok || it.Type != "uint" {
		return 0
	}
	v, _ := strconv.ParseUint(it.Value, 10, 32)
	return uint32(v)
}

func boolItem(f *Folder, name string) bool {
	it, ok := f.Item(name)
	if !ok || it.Type != "bool" {
		return false
	}
	if equalFoldASCII(it.Value, "true") {
		return true
	}
	v, _ := strconv.ParseUint(it.Value, 10, 32)
	return v != 0
}

func byteItem(f *Folder, name string) []byte {
	it, ok := f.Item(name)
	if !ok || it.Type != "byte" {
		return nil
	}
	b, _ := decodeBase64(it.Value)
	if len(b) == 0 {
		return nil
	}
	return b
}
