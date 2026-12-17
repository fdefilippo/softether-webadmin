// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fixtures are GetConfig FileData of a fresh VPN Server with the Hub PROVA
// created, as returned (BOM, CRLF): developer = 5.2.5189, stable = 4.42.
var fixtures = []string{"developer.config", "stable.config"}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	d, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// replaceOnce replaces old, which must occur exactly once in d.
func replaceOnce(t *testing.T, d []byte, old, new string) []byte {
	t.Helper()
	if n := bytes.Count(d, []byte(old)); n != 1 {
		t.Fatalf("%q occurs %d times, want 1", old, n)
	}
	return bytes.Replace(d, []byte(old), []byte(new), 1)
}

func TestParseFixtures(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			d := fixture(t, name)
			if !bytes.HasPrefix(d, []byte(bom)) || !bytes.Contains(d, []byte("\r\n")) {
				t.Fatal("fixture lost its BOM or CRLF (check .gitattributes)")
			}
			// Parse takes no BOM (Read and Unseal take off one): SoftEther
			// would not find root after it.
			var se *SyntaxError
			if _, err := Parse(d); !errors.As(err, &se) || se.Line != 1 {
				t.Fatalf("with BOM: %v, want *SyntaxError on line 1", err)
			}
			d = d[len(bom):]
			root, err := Parse(d)
			if err != nil {
				t.Fatal(err)
			}
			if root.Name != "root" {
				t.Fatalf("root name %q", root.Name)
			}
			if root.Folder("ServerConfiguration") == nil {
				t.Fatal("no ServerConfiguration")
			}
			hubs := root.Folder("VirtualHUB")
			if hubs == nil || hubs.Folder("DEFAULT") == nil || hubs.Folder("PROVA") == nil {
				t.Fatal("VirtualHUB without DEFAULT or PROVA")
			}
			if hubs.Folder("prova") == nil {
				t.Fatal("folder lookup is case sensitive")
			}
			it, ok := root.Item("configrevision")
			if !ok || it.Type != "uint" || it.Name != "ConfigRevision" || it.Value != "1" {
				t.Fatalf("ConfigRevision item %+v %v", it, ok)
			}
			if _, ok := root.Item("NoSuchItem"); ok {
				t.Fatal("missing item found")
			}
			if root.Folder("NoSuchFolder") != nil {
				t.Fatal("missing folder found")
			}

			lf, err := Parse(bytes.ReplaceAll(d, []byte("\r\n"), []byte("\n")))
			if err != nil {
				t.Fatalf("LF: %v", err)
			}
			if !reflect.DeepEqual(lf, root) {
				t.Fatal("LF gives a different tree than CRLF")
			}
		})
	}
}

func TestParseEscapes(t *testing.T) {
	d := "declare root\r\n{\r\n" +
		"\tstring Name a$20b\r\n" +
		"\tstring X $\r\n" +
		"\tstring Dollar a$24b$09c\r\n" +
		"\tbyte Empty $\r\n" +
		"\tdeclare VirtualHUB\r\n\t{\r\n" +
		"\t\tdeclare Hub$20Ünì\r\n\t\t{\r\n\t\t}\r\n" +
		"\t}\r\n" +
		"}\r\n"
	root, err := Parse([]byte(d))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"Name": "a b", "X": "", "Dollar": "a$b\tc", "Empty": ""} {
		it, ok := root.Item(name)
		if !ok || it.Value != want {
			t.Errorf("%s = %q, %v; want %q", name, it.Value, ok, want)
		}
	}
	hubs := root.Folder("VirtualHUB")
	if len(hubs.Folders) != 1 || hubs.Folders[0].Name != "Hub Ünì" {
		t.Fatalf("hub folders %+v", hubs.Folders)
	}
	if hubs.Folder("HUB ÜNÌ") != nil {
		t.Error("non-ASCII letters fold like SoftEther's StrCmpi: they must not")
	}
	if hubs.Folder("hub Ünì") == nil {
		t.Error("ASCII letters must fold")
	}
}

func TestParseCommentsAndBlankLines(t *testing.T) {
	d := "\r\n# a comment\r\n\r\ndeclare root\r\n\r\n{\r\n  # inside\r\n\r\n\tuint A 1\r\n}\r\n\r\n# trailing comment\r\n   \r\n"
	root, err := Parse([]byte(d))
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := root.Item("A"); !ok || it.Value != "1" {
		t.Fatalf("A = %+v %v", it, ok)
	}
}

func TestParseValues(t *testing.T) {
	ok := []string{
		"uint A 4294967295", "uint64 A 18446744073709551615", "bool A true", "bool A FALSE",
		"bool A 1", "bool A 0", "bool A 4294967295", "byte A AAAA", "byte A AA==", "string A x",
	}
	for _, line := range ok {
		if _, err := Parse([]byte("declare root\n{\n" + line + "\n}\n")); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
	bad := []string{
		"uint A abc", "uint A -1", "uint A 4294967296", "uint64 A x", "bool A maybe",
		"bool A 4294967296", "byte A !!!!", "byte A AA", "byte A AAA",
		// SoftEther unescapes string and byte values only: ToInt and StrCmpi
		// take the others raw, so a "$" there is never what the panel reads.
		"uint A $35555", "uint64 A $35555", "bool A $74rue", "bool A $31", "uint A 5$35",
		"string A a$2", "string A a$ZZb", "string A a$00b", "string A$2 x",
	}
	for _, line := range bad {
		_, err := Parse([]byte("declare root\n{\n" + line + "\n}\n"))
		var se *SyntaxError
		if !errors.As(err, &se) || se.Line != 3 {
			t.Errorf("%q: %v, want *SyntaxError on line 3", line, err)
		}
	}
}

// TestParseDuplicates: SoftEther never writes two items, or two subfolders,
// with the same name in a folder, and would load either of them.
func TestParseDuplicates(t *testing.T) {
	dup := map[string]string{
		"item":           "\tbool A false\n\tbool A true\n",
		"item, case":     "\tbool A false\n\tuint a 1\n",
		"item, escaped":  "\tstring A$20B x\n\tstring a$20b y\n",
		"folder":         "\tdeclare L\n\t{\n\t}\n\tdeclare L\n\t{\n\t}\n",
		"folder, case":   "\tdeclare Listener0\n\t{\n\t}\n\tdeclare LISTENER0\n\t{\n\t}\n",
		"folder, nested": "\tdeclare L\n\t{\n\t\tuint P 1\n\t\tuint P 2\n\t}\n",
	}
	for name, body := range dup {
		in := "declare root\n{\n" + body + "}\n"
		_, err := Parse([]byte(in))
		var se *SyntaxError
		if !errors.As(err, &se) || se.Msg == "" {
			t.Errorf("%s: %v, want *SyntaxError", name, err)
		}
	}
	var se *SyntaxError
	if _, err := Parse([]byte(dupLines)); !errors.As(err, &se) || se.Line != 4 {
		t.Errorf("duplicate on line 4: %v", err)
	}

	// The same name as an item and as a folder, or in different folders, is fine.
	ok := "declare root\n{\n\tuint A 1\n\tdeclare A\n\t{\n\t\tuint A 2\n\t}\n\tdeclare B\n\t{\n\t\tuint A 3\n\t}\n}\n"
	if _, err := Parse([]byte(ok)); err != nil {
		t.Errorf("same name in different scopes: %v", err)
	}
}

// TestParseManyNames: the duplicate check is not quadratic, a folder with
// many items or subfolders (an 8 MiB upload) parses at once.
func TestParseManyNames(t *testing.T) {
	var b strings.Builder
	b.WriteString("declare root\n{\n")
	for i := range 200000 {
		fmt.Fprintf(&b, "\tuint A%d 1\n", i)
	}
	b.WriteString("\tdeclare F\n\t{\n")
	for i := range 50000 {
		fmt.Fprintf(&b, "\t\tdeclare F%d\n\t\t{\n\t\t}\n", i)
	}
	b.WriteString("\t}\n}\n")
	done := make(chan error, 1)
	go func() {
		_, err := Parse([]byte(b.String()))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("parsing 250000 names takes more than 10 s")
	}
}

const dupLines = "declare root\n{\n\tbool DisableJsonRpcWebApi false\n\tbool DisableJsonRpcWebApi true\n}\n"

func TestParseErrors(t *testing.T) {
	d := fixture(t, "developer.config")[len(bom):]
	half := d[:bytes.Index(d, []byte("declare VirtualHUB"))]
	syntax := map[string][]byte{
		"empty":           nil,
		"only comments":   []byte("# hello\r\n"),
		"truncated":       half,
		"extra close":     append(bytes.Clone(d), "}\r\n"...),
		"declare no open": replaceOnce(t, d, "declare LocalBridgeList\r\n\t{\r\n", "declare LocalBridgeList\r\n"),
		"declare 3 tok":   replaceOnce(t, d, "declare LocalBridgeList\r\n\t{\r\n", "declare LocalBridgeList x\r\n\t{\r\n"),
		"declare 1 tok":   replaceOnce(t, d, "declare LocalBridgeList\r\n", "declare\r\n"),
		"unknown type":    replaceOnce(t, d, "\tuint ConfigRevision 1\r\n", "\tuint ConfigRevision 1\r\n\tfloat x 1\r\n"),
		"4 tokens":        replaceOnce(t, d, "\tuint ConfigRevision 1\r\n", "\tuint ConfigRevision 1 2\r\n"),
		"2 tokens":        replaceOnce(t, d, "\tuint ConfigRevision 1\r\n", "\tuint ConfigRevision\r\n"),
		"text after root": append(bytes.Clone(d), "hello world\r\n"...),
		"second root":     append(bytes.Clone(d), "declare root\r\n{\r\n}\r\n"...),
		"other top level": []byte("declare other\r\n{\r\n}\r\n"),
		"item at top":     []byte("uint A 1\r\ndeclare root\r\n{\r\n}\r\n"),
		"stray open":      []byte("{\r\ndeclare root\r\n{\r\n}\r\n"),
		"open twice":      []byte("declare root\r\n{\r\n{\r\n}\r\n"),
		"hello world":     []byte("hello world"),
		// SoftEther ends a line at a CR and drops the byte after it: the
		// rest of this line would be lost, and the password with it.
		"lone CR":        replaceOnce(t, d, "\n\t\tbyte HashedPassword ", "\n\t\tbyte HashedPassword\r "),
		"CR CR LF":       replaceOnce(t, d, "\tuint ConfigRevision 1\r\n", "\tuint ConfigRevision 1\r\r\n"),
		"CR at the end":  append(bytes.Clone(d), '\r'),
		"BOM":            append([]byte(bom), d...),
		"BOM after line": replaceOnce(t, d, "declare root\r\n", bom+"declare root\r\n"),
		// StrCmpi folds ASCII letters only: SoftEther skips these lines.
		"non-ASCII type":   replaceOnce(t, d, "\tuint ConfigRevision 1\r\n", "\tu\u0130nt ConfigRevision 1\r\n"),
		"non-ASCII type 2": replaceOnce(t, d, "\tuint ConfigRevision 1\r\n", "\tuint ConfigRevision 1\r\n\tstr\u0130ng X y\r\n"),
	}
	for name, in := range syntax {
		_, err := Parse(in)
		var se *SyntaxError
		if !errors.As(err, &se) || se.Line < 1 || se.Msg == "" {
			t.Errorf("%s: %v, want *SyntaxError", name, err)
		}
	}

	var se *SyntaxError
	_, err := Parse(syntax["unknown type"])
	if !errors.As(err, &se) || se.Line != 13 {
		t.Errorf("unknown type: %v, want line 13", err)
	}
	if !strings.Contains(se.Error(), "13") {
		t.Errorf("error text %q does not name the line", se.Error())
	}
	if _, err := Parse(syntax["lone CR"]); !errors.As(err, &se) || se.Line != 92 {
		t.Errorf("lone CR: %v, want line 92", err)
	}

	for name, in := range map[string][]byte{
		"nul in the middle": replaceOnce(t, d, "uint ConfigRevision 1", "uint ConfigRevision 1\x00"),
		"trailing nuls":     append(bytes.Clone(d), 0, 0),
	} {
		if _, err := Parse(in); !errors.Is(err, ErrNul) {
			t.Errorf("%s: %v, want ErrNul", name, err)
		}
	}

	unreadable := map[string][]byte{
		"binary db":        append([]byte("SEVPN_DB"), bytes.Repeat([]byte{0x41, 0x01, 0xff}, 20)...),
		"sevpn text":       []byte("SEVPN\r\n"),
		"control chars":    replaceOnce(t, d, "uint ConfigRevision 1", "uint ConfigRevision\x01 1"),
		"non-UTF-8 line":   replaceOnce(t, d, "\tuint ConfigRevision 1\r\n", "\tuint ConfigRevision 1\r\n\t\xff\xfe\x80\r\n"),
		"non-UTF-8 opener": append([]byte("\xff\xfe"), d...),
		"all bytes":        allBytes(),
	}
	for name, in := range unreadable {
		_, err := Parse(in)
		if !errors.Is(err, ErrBinary) && !errors.As(err, &se) {
			t.Errorf("%s: %v, want ErrBinary or *SyntaxError", name, err)
		}
	}
}

func allBytes() []byte {
	var b []byte
	for i := 1; i < 256; i++ {
		b = append(b, byte(i))
	}
	return bytes.Repeat(b, 4)
}

// TestParseNoPanic feeds every prefix of a fixture and some mangled forms: an
// error is fine, a panic is not.
func TestParseNoPanic(t *testing.T) {
	d := fixture(t, "stable.config")
	for i := 0; i <= len(d); i += 97 {
		_, _ = Parse(d[:i])
	}
	for _, in := range [][]byte{[]byte("}"), []byte("declare"), []byte("declare root"), []byte("declare root\n{"), []byte("$"), []byte("\r\r\r"), []byte(bom)} {
		_, _ = Parse(in)
	}
}

func TestEscapeRoundTrip(t *testing.T) {
	for in, want := range map[string]string{
		"":             "$",
		"DEFAULT":      "DEFAULT",
		"Sede Milano":  "Sede$20Milano",
		"Città":        "Città",
		"a$b":          "a$24b",
		"tab\there":    "tab$09here",
		"\x01\x1f\x7f": "$01$1F\x7f",
	} {
		got := Escape(in)
		if got != want {
			t.Errorf("Escape(%q) = %q, want %q", in, got, want)
		}
		back, err := unescape(got)
		if err != nil || back != in {
			t.Errorf("unescape(Escape(%q)) = %q, %v", in, back, err)
		}
	}
	// An escaped name is one token for the parser.
	d := "declare root\r\n{\r\n\tdeclare " + Escape("Sede Milano") + "\r\n\t{\r\n\t}\r\n}\r\n"
	root, err := Parse([]byte(d))
	if err != nil || root.Folder("sede milano") == nil {
		t.Fatalf("parse %v, %+v", err, root)
	}
}

func TestSameName(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"DEFAULT", "default", true},
		{"Città", "CITTà", true},
		{"Città", "CITTÀ", false}, // only ASCII letters fold, as StrCmpi
		{"A", "AB", false},
		{"", "", true},
	} {
		if got := SameName(tc.a, tc.b); got != tc.want {
			t.Errorf("SameName(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}
