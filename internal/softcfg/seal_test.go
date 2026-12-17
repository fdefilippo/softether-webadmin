// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

func sha(d []byte) string {
	s := sha256.Sum256(d)
	return hex.EncodeToString(s[:])
}

func TestSeal(t *testing.T) {
	d := []byte("declare root\r\n{\r\n\tuint ConfigRevision 3\r\n}\r\n")
	fileData := append(append([]byte(bom), d...), 0, 0)
	file, sum := Seal(fileData)
	if sum != sha(d) {
		t.Fatalf("sum %s, want SHA-256 of D %s", sum, sha(d))
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sum) {
		t.Fatalf("sum %q is not 64 lowercase hex", sum)
	}
	want := "\xef\xbb\xbf# softether-webadmin backup sha256=" + sum + "\r\n" + string(d)
	if string(file) != want {
		t.Fatalf("file\n%q\nwant\n%q", file, want)
	}
	if HeaderPrefix != "# softether-webadmin backup sha256=" {
		t.Fatalf("HeaderPrefix %q", HeaderPrefix)
	}

	// Without BOM and nulls, the same D and the same file.
	file2, sum2 := Seal(d)
	if sum2 != sum || !bytes.Equal(file2, file) {
		t.Fatal("Seal depends on the BOM or the trailing nulls")
	}

	for _, name := range fixtures {
		fd := fixture(t, name)
		file, sum := Seal(fd)
		if sum != sha(fd[len(bom):]) || !bytes.HasSuffix(file, fd[len(bom):]) {
			t.Errorf("%s: sealed file does not end with D or sum is wrong", name)
		}
	}
}

func TestUnseal(t *testing.T) {
	d := fixture(t, "developer.config")[len(bom):]
	file, sum := Seal(d)
	header := HeaderPrefix + sum
	headerLen := len(bom) + len(header) + 2

	changed := bytes.Clone(file)
	i := headerLen + bytes.Index(d, []byte("ConfigRevision 1")) + len("ConfigRevision ")
	changed[i] = '2'

	cases := []struct {
		name  string
		file  []byte
		d     []byte
		integ Integrity
	}{
		{"intact", file, d, Intact},
		{"no BOM", file[len(bom):], d, Intact},
		{"LF after the line", []byte(bom + header + "\n" + string(d)), d, Intact},
		{"LF, no BOM", []byte(header + "\n" + string(d)), d, Intact},
		{"byte changed", changed, changed[headerLen:], Altered},
		{"CRLF to LF everywhere", bytes.ReplaceAll(file, []byte("\r\n"), []byte("\n")),
			bytes.ReplaceAll(d, []byte("\r\n"), []byte("\n")), Altered},
		{"line removed", append([]byte(bom), d...), d, Unverifiable},
		{"line and BOM removed", d, d, Unverifiable},
		{"invalid hex", []byte(bom + HeaderPrefix + strings.Repeat("zz", 32) + "\r\n" + string(d)), d, Altered},
		{"short hex", []byte(bom + HeaderPrefix + sum[:10] + "\r\n" + string(d)), d, Altered},
		{"empty hex", []byte(bom + HeaderPrefix + "\r\n" + string(d)), d, Altered},
		{"other sum", []byte(bom + HeaderPrefix + sha([]byte("x")) + "\r\n" + string(d)), d, Altered},
		{"line without end", []byte(bom + header), nil, Altered},
		{"empty", nil, nil, Unverifiable},
		{"only BOM", []byte(bom), nil, Unverifiable},
	}
	for _, c := range cases {
		gotD, integ, gotSum := Unseal(c.file)
		if integ != c.integ {
			t.Errorf("%s: integrity %q, want %q", c.name, integ, c.integ)
		}
		if !bytes.Equal(gotD, c.d) {
			t.Errorf("%s: D differs (%d bytes, want %d)", c.name, len(gotD), len(c.d))
		}
		if gotSum != sha(gotD) {
			t.Errorf("%s: sum is not the SHA-256 of D", c.name)
		}
	}

	if Intact != "intact" || Altered != "altered" || Unverifiable != "unverifiable" {
		t.Fatal("integrity values changed")
	}
}
