// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// summarize parses d, without the one leading BOM Read takes off, and
// summarizes it, failing the test on any error.
func summarize(t *testing.T, d []byte) Summary {
	t.Helper()
	root, err := Parse(bytes.TrimPrefix(d, []byte(bom)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Summarize(root)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSummarizeFixtures(t *testing.T) {
	emptyHash, _ := hex.DecodeString("f96cea198ad1dd5617ac084a3d92c6107708c0ef")
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			s := summarize(t, fixture(t, name))
			if s.Revision != 1 {
				t.Errorf("Revision %d", s.Revision)
			}
			if !reflect.DeepEqual(s.Hubs, []string{"DEFAULT", "PROVA"}) {
				t.Errorf("Hubs %q", s.Hubs)
			}
			want := []Listener{{443, true}, {992, true}, {1194, true}, {5555, true}}
			if !reflect.DeepEqual(s.Listeners, want) {
				t.Errorf("Listeners %+v", s.Listeners)
			}
			if s.ServerType != 0 {
				t.Errorf("ServerType %d", s.ServerType)
			}
			if !bytes.Equal(s.AdminHash, emptyHash) {
				t.Errorf("AdminHash %x", s.AdminHash)
			}
			if _, err := x509.ParseCertificate(s.CertDER); err != nil {
				t.Errorf("CertDER: %v", err)
			}
			if len(s.KeyDER) == 0 {
				t.Error("no KeyDER")
			}
			if s.JSONRPCOff || s.TLS12Off || s.TLS13Off {
				t.Errorf("flags %v %v %v", s.JSONRPCOff, s.TLS12Off, s.TLS13Off)
			}
			sum := sha256.Sum256(s.CertDER)
			if s.CertSHA256() != hex.EncodeToString(sum[:]) {
				t.Errorf("CertSHA256 %q", s.CertSHA256())
			}
		})
	}
}

func TestSummarizeVariants(t *testing.T) {
	d := fixture(t, "developer.config")
	d = replaceOnce(t, d, "\tuint ConfigRevision 1\r", "\tuint ConfigRevision 42\r")
	d = replaceOnce(t, d, "\t\tbool DisableJsonRpcWebApi false\r", "\t\tbool DisableJsonRpcWebApi true\r")
	d = replaceOnce(t, d, "\t\tbool Tls_Disable1_2 false\r", "\t\tbool Tls_Disable1_2 true\r")
	d = replaceOnce(t, d, "\t\tbool Tls_Disable1_3 false\r", "\t\tbool Tls_Disable1_3 true\r")
	d = replaceOnce(t, d, "\t\tuint ServerType 0\r", "\t\tuint ServerType 1\r")
	d = replaceOnce(t, d, "\t\t\tbool Enabled true\r\n\t\t\tuint Port 992\r", "\t\t\tbool Enabled false\r\n\t\t\tuint Port 992\r")
	d = replaceOnce(t, d, "\t\tdeclare PROVA\r", "\t\tdeclare Prova$20Ünì\r")
	s := summarize(t, d)
	if s.Revision != 42 || !s.JSONRPCOff || !s.TLS12Off || !s.TLS13Off || s.ServerType != 1 {
		t.Errorf("summary %+v", s)
	}
	if !reflect.DeepEqual(s.Hubs, []string{"DEFAULT", "Prova Ünì"}) {
		t.Errorf("Hubs %q", s.Hubs)
	}
	if s.Listeners[1] != (Listener{992, false}) {
		t.Errorf("Listeners %+v", s.Listeners)
	}

	// Without the items: zero values, as SoftEther reads them.
	bare := summarize(t, []byte("declare root\r\n{\r\n\tdeclare ServerConfiguration\r\n\t{\r\n\t}\r\n}\r\n"))
	if !reflect.DeepEqual(bare, Summary{}) {
		t.Errorf("bare summary %+v", bare)
	}
	if bare.CertSHA256() != "" {
		t.Error("CertSHA256 of no certificate")
	}
	if (Summary{CertDER: []byte("garbage")}).CertSHA256() != "" {
		t.Error("CertSHA256 of an unreadable certificate")
	}
}

// TestSummarizeListeners: listeners are read as SiLoadListeners reads them,
// port 0 skipped; two listeners of one port are refused (ErrDuplicatePort),
// since which one SoftEther keeps depends on the order of their names.
func TestSummarizeListeners(t *testing.T) {
	l := func(name, port, enabled string) string {
		return "\t\tdeclare " + name + "\n\t\t{\n\t\t\tbool Enabled " + enabled + "\n\t\t\tuint Port " + port + "\n\t\t}\n"
	}
	list := func(ls ...string) []byte {
		return []byte("declare root\n{\n\tdeclare ListenerList\n\t{\n" + strings.Join(ls, "") +
			"\t}\n\tdeclare ServerConfiguration\n\t{\n\t}\n}\n")
	}
	s := summarize(t, list(
		l("Listener9", "5555", "true"),
		l("listener10", "443", "true"),
		l("Listener2", "0", "true"),
		l("Listener0", "992", "false"),
		l("ListenerX", "1194", "4294967295"),
		l("Listener11", "0", "false"),
	))
	want := []Listener{{5555, true}, {443, true}, {992, false}, {1194, true}}
	if !reflect.DeepEqual(s.Listeners, want) {
		t.Errorf("Listeners %+v, want %+v", s.Listeners, want)
	}

	for name, in := range map[string][]byte{
		"same state":      list(l("Listener0", "5555", "true"), l("Listener1", "5555", "true")),
		"other state":     list(l("Listener3", "5555", "false"), l("Listener9", "5555", "true")),
		"non-ASCII names": list(l("L\u00e9", "443", "true"), l("LZ", "992", "true"), l("L\u00c9", "443", "false")),
	} {
		root, err := Parse(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := Summarize(root); !errors.Is(err, ErrDuplicatePort) {
			t.Errorf("%s: %v, want ErrDuplicatePort", name, err)
		}
	}
}

func TestSummarizeNotServer(t *testing.T) {
	for _, in := range []string{
		"declare root\r\n{\r\n}\r\n",
		"declare root\r\n{\r\n\tdeclare VirtualHUB\r\n\t{\r\n\t}\r\n\tuint ServerConfiguration 1\r\n}\r\n",
	} {
		root, err := Parse([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Summarize(root); !errors.Is(err, ErrNotServer) {
			t.Errorf("%q: %v, want ErrNotServer", in, err)
		}
	}
}
