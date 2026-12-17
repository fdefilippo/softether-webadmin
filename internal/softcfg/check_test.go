// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	adminHashLine = "\n\t\tbyte HashedPassword +WzqGYrR3VYXrAhKPZLGEHcIwO8=\r"
	listener3     = "\t\t\tbool Enabled true\r\n\t\t\tuint Port 5555\r"
)

// goodConfig is the developer fixture with a non-empty administrator password:
// it passes every check.
func goodConfig(t *testing.T) []byte {
	pw := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 20))
	return replaceOnce(t, fixture(t, "developer.config"), adminHashLine, "\n\t\tbyte HashedPassword "+pw+"\r")
}

// itemLine returns the whole line (from the newline before it to its CR) of
// the item name in the ServerConfiguration folder of d.
func itemLine(t *testing.T, d []byte, name string) string {
	t.Helper()
	start := bytes.Index(d, []byte("\n\t\tbyte "+name+" "))
	if start < 0 {
		t.Fatalf("no %s", name)
	}
	end := bytes.IndexByte(d[start+1:], '\r')
	return string(d[start : start+1+end+1])
}

// ecPair returns a fresh self-signed ECDSA certificate and its PKCS#8 key, base64.
func ecPair(t *testing.T) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der), base64.StdEncoding.EncodeToString(kd)
}

func TestCheck(t *testing.T) {
	good := goodConfig(t)
	current := summarize(t, good)
	if r := Check(current, current, 5555); len(r) != 0 {
		t.Fatalf("good config refused: %v", r)
	}

	certLine := itemLine(t, good, "ServerCert")
	keyLine := itemLine(t, good, "ServerKey")
	ecCert, ecKey := ecPair(t)
	_, otherKey := ecPair(t)
	ecdsaKeyDER, _ := base64.StdEncoding.DecodeString(ecKey)
	parsed, _ := x509.ParsePKCS8PrivateKey(ecdsaKeyDER)
	sec1, _ := x509.MarshalECPrivateKey(parsed.(*ecdsa.PrivateKey))

	sub := func(pairs ...string) []byte {
		d := good
		for i := 0; i < len(pairs); i += 2 {
			d = replaceOnce(t, d, pairs[i], pairs[i+1])
		}
		return d
	}
	all := sub(itemLine(t, good, "HashedPassword"), "",
		listener3, "\t\t\tbool Enabled false\r\n\t\t\tuint Port 5555\r",
		"\t\tbool DisableJsonRpcWebApi false\r", "\t\tbool DisableJsonRpcWebApi true\r",
		"\t\tbool Tls_Disable1_2 false\r", "\t\tbool Tls_Disable1_2 true\r",
		"\t\tbool Tls_Disable1_3 false\r", "\t\tbool Tls_Disable1_3 true\r",
		certLine, "")
	cases := []struct {
		name string
		file []byte
		port uint32
		want []Refusal
	}{
		{"fixture password", fixture(t, "developer.config"), 5555, []Refusal{RefuseEmptyPassword}},
		{"stable fixture password", fixture(t, "stable.config"), 5555, []Refusal{RefuseEmptyPassword}},
		{"password absent", sub(itemLine(t, good, "HashedPassword"), ""), 5555, []Refusal{RefuseEmptyPassword}},
		{"password 19 bytes", sub(itemLine(t, good, "HashedPassword"), "\n\t\tbyte HashedPassword "+
			base64.StdEncoding.EncodeToString(make([]byte, 19))+"\r"), 5555, []Refusal{RefuseEmptyPassword}},
		{"json-rpc off", sub("\t\tbool DisableJsonRpcWebApi false\r", "\t\tbool DisableJsonRpcWebApi true\r"), 5555,
			[]Refusal{RefuseJSONRPCOff}},
		{"tls 1.2 off", sub("\t\tbool Tls_Disable1_2 false\r", "\t\tbool Tls_Disable1_2 true\r"), 5555, nil},
		{"tls 1.3 off", sub("\t\tbool Tls_Disable1_3 false\r", "\t\tbool Tls_Disable1_3 true\r"), 5555, nil},
		{"tls 1.2 and 1.3 off", sub("\t\tbool Tls_Disable1_2 false\r", "\t\tbool Tls_Disable1_2 true\r",
			"\t\tbool Tls_Disable1_3 false\r", "\t\tbool Tls_Disable1_3 true\r"), 5555, []Refusal{RefuseNoTLS}},
		{"cert absent", sub(certLine, ""), 5555, []Refusal{RefuseBadCert}},
		{"key absent", sub(keyLine, ""), 5555, []Refusal{RefuseBadCert}},
		{"cert unreadable", sub(certLine, "\n\t\tbyte ServerCert AAAAAAAA\r"), 5555, []Refusal{RefuseBadCert}},
		{"key unreadable", sub(keyLine, "\n\t\tbyte ServerKey AAAAAAAA\r"), 5555, []Refusal{RefuseBadCert}},
		{"key of another pair", sub(keyLine, "\n\t\tbyte ServerKey "+otherKey+"\r"), 5555, []Refusal{RefuseBadCert}},
		{"ec pair, pkcs8", sub(certLine, "\n\t\tbyte ServerCert "+ecCert+"\r", keyLine, "\n\t\tbyte ServerKey "+ecKey+"\r"), 5555, nil},
		{"ec pair, sec1", sub(certLine, "\n\t\tbyte ServerCert "+ecCert+"\r",
			keyLine, "\n\t\tbyte ServerKey "+base64.StdEncoding.EncodeToString(sec1)+"\r"), 5555, nil},
		{"ec cert, rsa key", sub(certLine, "\n\t\tbyte ServerCert "+ecCert+"\r"), 5555, []Refusal{RefuseBadCert}},
		{"panel port absent", sub(listener3, "\t\t\tbool Enabled true\r\n\t\t\tuint Port 5556\r"), 5555, []Refusal{RefusePanelPort}},
		{"panel port disabled", sub(listener3, "\t\t\tbool Enabled false\r\n\t\t\tuint Port 5555\r"), 5555, []Refusal{RefusePanelPort}},
		{"panel port absent, port 0", sub(listener3, "\t\t\tbool Enabled true\r\n\t\t\tuint Port 5556\r"), 0, nil},
		{"other port absent", sub("\t\t\tuint Port 992\r", "\t\t\tuint Port 993\r"), 5555, nil},
		{"all", all, 5555, []Refusal{RefuseEmptyPassword, RefusePanelPort, RefuseJSONRPCOff, RefuseNoTLS, RefuseBadCert}},
	}
	for _, c := range cases {
		got := Check(summarize(t, c.file), current, c.port)
		if len(got) != 0 || len(c.want) != 0 {
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s: %v, want %v", c.name, got, c.want)
			}
		}
	}
}

// TestCheckPanelPortCurrent: the panel port is judged only when the current
// configuration has it enabled.
func TestCheckPanelPortCurrent(t *testing.T) {
	good := goodConfig(t)
	file := summarize(t, replaceOnce(t, good, listener3, "\t\t\tbool Enabled true\r\n\t\t\tuint Port 5556\r"))
	for name, cur := range map[string][]byte{
		"absent":   replaceOnce(t, good, listener3, "\t\t\tbool Enabled true\r\n\t\t\tuint Port 5557\r"),
		"disabled": replaceOnce(t, good, listener3, "\t\t\tbool Enabled false\r\n\t\t\tuint Port 5555\r"),
	} {
		if r := Check(file, summarize(t, cur), 5555); len(r) != 0 {
			t.Errorf("current %s: %v", name, r)
		}
	}
}

func TestRefusalCodes(t *testing.T) {
	got := []Refusal{RefuseTooLarge, RefuseNul, RefuseUnreadable, RefuseNotServer, RefuseEmptyPassword,
		RefusePanelPort, RefuseJSONRPCOff, RefuseNoTLS, RefuseBadCert}
	want := "too_large nul unreadable not_server empty_password panel_port jsonrpc_off no_tls bad_cert"
	var s []string
	for _, r := range got {
		s = append(s, string(r))
	}
	if strings.Join(s, " ") != want {
		t.Fatalf("codes %v", s)
	}
}

func TestRead(t *testing.T) {
	d := fixture(t, "developer.config")[len(bom):]
	file, sum := Seal(d)
	gotD, integ, gotSum, s, refusals := Read(file)
	if !bytes.Equal(gotD, d) || integ != Intact || gotSum != sum || len(refusals) != 0 {
		t.Fatalf("Read of a sealed fixture: integ %s, refusals %v", integ, refusals)
	}
	if s.Revision != 1 || len(s.Hubs) != 2 {
		t.Fatalf("summary %+v", s)
	}
	// Read does not judge the summary: the empty password is Check's.
	if r := Check(s, s, 0); !reflect.DeepEqual(r, []Refusal{RefuseEmptyPassword}) {
		t.Fatalf("Check %v", r)
	}

	cases := map[string]struct {
		file  []byte
		want  Refusal
		integ Integrity
	}{
		"nul":          {append(bytes.Clone(file), 0), RefuseNul, Altered},
		"nul unsealed": {append(bytes.Clone(d), 0, 0), RefuseNul, Unverifiable},
		"binary":       {[]byte("SEVPN_DB\x01\x02"), RefuseUnreadable, Unverifiable},
		"syntax":       {[]byte("hello world\r\n"), RefuseUnreadable, Unverifiable},
		"truncated":    {file[:len(file)/2], RefuseUnreadable, Altered},
		"unpadded password": {replaceOnce(t, goodConfig(t), "\n\t\tbyte HashedPassword WlpaWlpaWlpaWlpaWlpaWlpaWlo=\r",
			"\n\t\tbyte HashedPassword WlpaWlpaWlpaWlpaWlpaWlpaWlo\r"), RefuseUnreadable, Unverifiable},
		"bool over 32 bits": {replaceOnce(t, goodConfig(t), listener3, "\t\t\tbool Enabled 4294967296\r\n\t\t\tuint Port 5555\r"),
			RefuseUnreadable, Unverifiable},
		"duplicate item": {replaceOnce(t, goodConfig(t), "\t\tbool DisableJsonRpcWebApi false\r\n",
			"\t\tbool DisableJsonRpcWebApi false\r\n\t\tbool DisableJsonRpcWebApi true\r\n"), RefuseUnreadable, Unverifiable},
		"not server": {[]byte("declare root\r\n{\r\n\tuint ConfigRevision 3\r\n}\r\n"), RefuseNotServer, Unverifiable},
		// SoftEther would load an empty password: its line ends at the CR,
		// and the byte after it is dropped.
		"password after a lone CR": {replaceOnce(t, goodConfig(t), "\n\t\tbyte HashedPassword ", "\n\t\tbyte HashedPassword\r "),
			RefuseUnreadable, Unverifiable},
		// SoftEther's ToInt reads "$35555" as 0 and StrCmpi does not match
		// "$74rue": it skips the listener the panel would find on 5555.
		"escaped port": {replaceOnce(t, goodConfig(t), listener3, "\t\t\tbool Enabled true\r\n\t\t\tuint Port $35555\r"),
			RefuseUnreadable, Unverifiable},
		"escaped bool": {replaceOnce(t, goodConfig(t), listener3, "\t\t\tbool Enabled $74rue\r\n\t\t\tuint Port 5555\r"),
			RefuseUnreadable, Unverifiable},
		// One BOM is taken off; SoftEther does not find root after a second.
		"two BOMs":       {append([]byte(bom), goodConfig(t)...), RefuseUnreadable, Unverifiable},
		"line, then BOM": {[]byte(bom + HeaderPrefix + sha(goodConfig(t)) + "\r\n" + string(goodConfig(t))), RefuseUnreadable, Intact},
		// StrCmpi does not fold "\u0130": SoftEther skips the listener.
		"non-ASCII type": {replaceOnce(t, goodConfig(t), listener3, "\t\t\tbool Enabled true\r\n\t\t\tu\u0130nt Port 5555\r"),
			RefuseUnreadable, Unverifiable},
		// Which of two listeners of a port SoftEther keeps depends on the
		// order of their names: the file is refused.
		"duplicate port": {replaceOnce(t, goodConfig(t), listener3, "\t\t\tbool Enabled false\r\n\t\t\tuint Port 5555\r\n\t\t}\r\n"+
			"\t\tdeclare Listener9\r\n\t\t{\r\n\t\t\tbool Enabled true\r\n\t\t\tuint Port 5555\r"), RefuseUnreadable, Unverifiable},
	}
	for name, c := range cases {
		gotD, integ, gotSum, s, refusals := Read(c.file)
		if !reflect.DeepEqual(refusals, []Refusal{c.want}) {
			t.Errorf("%s: refusals %v, want [%s]", name, refusals, c.want)
		}
		if integ != c.integ || gotSum != sha(gotD) || len(gotD) == 0 {
			t.Errorf("%s: integ %s, %d bytes", name, integ, len(gotD))
		}
		if !reflect.DeepEqual(s, Summary{}) {
			t.Errorf("%s: a refused file has a non-zero summary", name)
		}
	}
}

func TestCompare(t *testing.T) {
	cur := summarize(t, fixture(t, "developer.config"))
	if d := Compare(cur, cur); d.HubsAdded != nil || d.HubsRemoved != nil || d.ListenersChanged || d.PasswordChanged || d.CertChanged || d.ServerTypeChanged {
		t.Fatalf("same summary: %+v", d)
	}

	renamed := summarize(t, replaceOnce(t, fixture(t, "developer.config"), "\t\tdeclare PROVA\r", "\t\tdeclare NUOVO\r"))
	d := Compare(renamed, cur)
	if !reflect.DeepEqual(d.HubsAdded, []string{"NUOVO"}) || !reflect.DeepEqual(d.HubsRemoved, []string{"PROVA"}) {
		t.Errorf("renamed hub: %+v", d)
	}
	lower := summarize(t, replaceOnce(t, fixture(t, "developer.config"), "\t\tdeclare PROVA\r", "\t\tdeclare prova\r"))
	if d := Compare(lower, cur); d.HubsAdded != nil || d.HubsRemoved != nil {
		t.Errorf("case-only change: %+v", d)
	}

	d = Compare(Summary{Hubs: []string{"z", "B", "a", "DEFAULT"}}, Summary{Hubs: []string{"default", "Y", "c"}})
	if !reflect.DeepEqual(d.HubsAdded, []string{"a", "B", "z"}) || !reflect.DeepEqual(d.HubsRemoved, []string{"c", "Y"}) {
		t.Errorf("sorting: %+v", d)
	}
	// Non-ASCII letters do not fold, as in SoftEther.
	d = Compare(Summary{Hubs: []string{"ü"}}, Summary{Hubs: []string{"Ü"}})
	if !reflect.DeepEqual(d.HubsAdded, []string{"ü"}) || !reflect.DeepEqual(d.HubsRemoved, []string{"Ü"}) {
		t.Errorf("non-ASCII: %+v", d)
	}

	a := Summary{Listeners: []Listener{{443, true}, {992, false}}}
	if Compare(Summary{Listeners: []Listener{{992, false}, {443, true}}}, a).ListenersChanged {
		t.Error("listener order counts")
	}
	for _, l := range [][]Listener{{{443, true}}, {{443, true}, {992, true}}, {{443, true}, {993, false}}, {{443, true}, {992, false}, {5555, true}}} {
		if !Compare(Summary{Listeners: l}, a).ListenersChanged {
			t.Errorf("listeners %+v vs %+v not changed", l, a.Listeners)
		}
	}

	if !Compare(Summary{AdminHash: []byte{1}}, Summary{AdminHash: []byte{2}}).PasswordChanged {
		t.Error("password")
	}
	stable := summarize(t, fixture(t, "stable.config"))
	if d := Compare(stable, cur); !d.CertChanged || d.PasswordChanged || d.ListenersChanged || d.ServerTypeChanged {
		t.Errorf("stable vs developer: %+v", d)
	}
	if !Compare(Summary{ServerType: 1}, Summary{}).ServerTypeChanged {
		t.Error("server type")
	}
}
