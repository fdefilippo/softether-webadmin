// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

var (
	natEdit  = Edit{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "DisableNatTraversal", Value: "true"}
	ddnsEdit = Edit{Path: []string{"DDnsClient"}, Type: "bool", Name: "Disabled", Value: "true"}
)

// diffLines returns the 0-based indexes, in the shorter of the two files, of
// the lines that differ, and fails if the line counts differ by other than
// wantExtra.
func diffLines(t *testing.T, a, b []byte, wantExtra int) []int {
	t.Helper()
	la, lb := bytes.Split(a, []byte("\n")), bytes.Split(b, []byte("\n"))
	if len(lb)-len(la) != wantExtra {
		t.Fatalf("line count %d -> %d, want %+d", len(la), len(lb), wantExtra)
	}
	var out []int
	for i := 0; i < len(la) && i < len(lb); i++ {
		if !bytes.Equal(la[i], lb[i]) {
			out = append(out, i)
		}
	}
	return out
}

func lookupBool(t *testing.T, d []byte, path []string, name string) string {
	t.Helper()
	it, ok, err := Lookup(d, path, name)
	if err != nil || !ok {
		t.Fatalf("Lookup %v %s: ok=%v err=%v", path, name, ok, err)
	}
	return it.Value
}

func TestApply(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			orig := fixture(t, name) // with BOM and CRLF
			if !bytes.HasPrefix(orig, []byte(bom)) {
				t.Fatal("fixture lost its BOM")
			}

			t.Run("replace NAT traversal", func(t *testing.T) {
				got, err := Apply(orig, []Edit{natEdit})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.HasPrefix(got, []byte(bom)) {
					t.Fatal("BOM lost")
				}
				ln := diffLines(t, orig, got, 0)
				if len(ln) != 1 {
					t.Fatalf("changed lines %v, want one", ln)
				}
				if l := strings.Split(string(got), "\n")[ln[0]]; l != "\t\tbool DisableNatTraversal true\r" {
					t.Fatalf("new line %q", l)
				}
				if _, err := Parse(got[len(bom):]); err != nil {
					t.Fatal(err)
				}
				if v := lookupBool(t, got, natEdit.Path, natEdit.Name); v != "true" {
					t.Fatalf("Lookup gives %q", v)
				}
			})

			t.Run("a bool already at the value is left alone", func(t *testing.T) {
				same := natEdit
				same.Value = "false" // the fixture has it false
				got, err := Apply(orig, []Edit{same})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, orig) {
					t.Fatalf("no-op edit changed %v", diffLines(t, orig, got, 0))
				}
				// Same value in another case: the file's spelling stays.
				up := replaceOnce(t, orig, "\t\tbool DisableNatTraversal false\r\n", "\t\tbool DisableNatTraversal FALSE\r\n")
				got, err = Apply(up, []Edit{same})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, up) {
					t.Fatal("an equal value in another case was rewritten")
				}
				// A no-op next to a real change touches only the real one.
				got, err = Apply(orig, []Edit{same, ddnsEdit})
				if err != nil {
					t.Fatal(err)
				}
				if ln := diffLines(t, orig, got, 0); len(ln) != 1 {
					t.Fatalf("changed lines %v, want one", ln)
				}
			})

			t.Run("DDNS off and back on", func(t *testing.T) {
				off, err := Apply(orig, []Edit{ddnsEdit})
				if err != nil {
					t.Fatal(err)
				}
				if ln := diffLines(t, orig, off, 0); len(ln) != 1 {
					t.Fatalf("changed lines %v", ln)
				}
				if v := lookupBool(t, off, ddnsEdit.Path, ddnsEdit.Name); v != "true" {
					t.Fatalf("Lookup gives %q", v)
				}
				back := ddnsEdit
				back.Value = "false"
				on, err := Apply(off, []Edit{back})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(on, orig) {
					t.Fatal("round trip does not give back the original file")
				}
			})

			t.Run("both at once", func(t *testing.T) {
				got, err := Apply(orig, []Edit{ddnsEdit, natEdit})
				if err != nil {
					t.Fatal(err)
				}
				if ln := diffLines(t, orig, got, 0); len(ln) != 2 {
					t.Fatalf("changed lines %v, want two", ln)
				}
			})

			t.Run("missing item is added before the closing brace", func(t *testing.T) {
				d := replaceOnce(t, orig, "\t\tbool DisableNatTraversal false\r\n", "")
				if _, ok, err := Lookup(d, natEdit.Path, natEdit.Name); err != nil || ok {
					t.Fatalf("Lookup of the removed item: ok=%v err=%v", ok, err)
				}
				got, err := Apply(d, []Edit{natEdit})
				if err != nil {
					t.Fatal(err)
				}
				root, err := Parse(d[len(bom):])
				if err != nil {
					t.Fatal(err)
				}
				closeLine := root.Folder("ServerConfiguration").Close
				// One line more; the new one sits where the "}" was.
				ln := diffLines(t, d, got, 1)
				if len(ln) == 0 || ln[0] != closeLine-1 {
					t.Fatalf("first difference at line index %v, want %d", ln, closeLine-1)
				}
				lines := strings.Split(string(got), "\n")
				if lines[closeLine-1] != "\t\tbool DisableNatTraversal true\r" || lines[closeLine] != "\t}\r" {
					t.Fatalf("added line %q, closing %q", lines[closeLine-1], lines[closeLine])
				}
				// Nothing else moved: removing the new line gives the original.
				if back := replaceOnce(t, got, "\t\tbool DisableNatTraversal true\r\n", ""); !bytes.Equal(back, d) {
					t.Fatal("the rest of the file changed")
				}
				if v := lookupBool(t, got, natEdit.Path, natEdit.Name); v != "true" {
					t.Fatalf("Lookup gives %q", v)
				}
			})

			t.Run("LF", func(t *testing.T) {
				lf := bytes.ReplaceAll(orig, []byte("\r\n"), []byte("\n"))
				got, err := Apply(lf, []Edit{natEdit})
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(got, []byte("\r")) {
					t.Fatal("a CR appeared in an LF file")
				}
				if ln := diffLines(t, lf, got, 0); len(ln) != 1 {
					t.Fatalf("changed lines %v", ln)
				}
				d := replaceOnce(t, lf, "\t\tbool DisableNatTraversal false\n", "")
				got, err = Apply(d, []Edit{natEdit})
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(got, []byte("\r")) {
					t.Fatal("a CR appeared in an LF file")
				}
				if !bytes.Contains(got, []byte("\t\tbool DisableNatTraversal true\n\t}\n")) {
					t.Fatal("added line is not LF terminated")
				}
			})

			t.Run("names fold ASCII case", func(t *testing.T) {
				e := Edit{Path: []string{"ddnsclient"}, Type: "bool", Name: "DISABLED", Value: "true"}
				got, err := Apply(orig, []Edit{e})
				if err != nil {
					t.Fatal(err)
				}
				ln := diffLines(t, orig, got, 0)
				if len(ln) != 1 {
					t.Fatalf("changed lines %v", ln)
				}
				if l := strings.Split(string(got), "\n")[ln[0]]; l != "\t\tbool Disabled true\r" {
					t.Fatalf("new line %q keeps the file's name?", l)
				}
				if it, ok, err := Lookup(orig, []string{"DDNSCLIENT"}, "disabled"); err != nil || !ok || it.Value != "false" {
					t.Fatalf("Lookup: %+v %v %v", it, ok, err)
				}
			})

			t.Run("errors", func(t *testing.T) {
				cases := []struct {
					name  string
					edits []Edit
					want  error
				}{
					{"missing folder", []Edit{{Path: []string{"NoSuchFolder"}, Type: "bool", Name: "X", Value: "true"}}, ErrNoFolder},
					{"missing nested folder", []Edit{{Path: []string{"ServerConfiguration", "No"}, Type: "bool", Name: "X", Value: "true"}}, ErrNoFolder},
					{"other type", []Edit{{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "KeepConnectInterval", Value: "true"}}, ErrEditType},
					{"bad bool value", []Edit{{Path: natEdit.Path, Type: "bool", Name: natEdit.Name, Value: "yes"}}, ErrEditType},
					{"bad uint value", []Edit{{Path: natEdit.Path, Type: "uint", Name: "NewUint", Value: "-1"}}, ErrEditType},
					{"uint too large", []Edit{{Path: natEdit.Path, Type: "uint", Name: "NewUint", Value: "4294967296"}}, ErrEditType},
					{"unsupported type", []Edit{{Path: natEdit.Path, Type: "string", Name: "Region", Value: "x"}}, ErrEditType},
					{"same item twice", []Edit{natEdit, {Path: []string{"serverconfiguration"}, Type: "bool", Name: "disablenattraversal", Value: "false"}}, ErrEditType},
				}
				for _, c := range cases {
					got, err := Apply(orig, c.edits)
					if !errors.Is(err, c.want) {
						t.Errorf("%s: err %v, want %v", c.name, err, c.want)
					}
					if got != nil {
						t.Errorf("%s: returned data with an error", c.name)
					}
				}
			})
		})
	}
}

func TestApplyAddsUint(t *testing.T) {
	d := fixture(t, "developer.config")[len(bom):]
	e := Edit{Path: []string{"ServerConfiguration"}, Type: "uint", Name: "BrandNewValue", Value: "42"}
	got, err := Apply(d, []Edit{e})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("\t\tuint BrandNewValue 42\r\n\t}\r\n")) {
		t.Fatal("uint not added before the closing brace")
	}
	e.Value = "7"
	got2, err := Apply(got, []Edit{e})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got2, bytes.Replace(got, []byte("BrandNewValue 42"), []byte("BrandNewValue 7"), 1)) {
		t.Fatal("uint not replaced in place")
	}
	// Two new items in one folder keep the order of the edits.
	two, err := Apply(d, []Edit{e, {Path: e.Path, Type: "bool", Name: "Other", Value: "false"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(two, []byte("\t\tuint BrandNewValue 7\r\n\t\tbool Other false\r\n\t}\r\n")) {
		t.Fatal("two additions out of order")
	}
}

func TestApplyFolderWithOnlyDisabled(t *testing.T) {
	// A folder as SoftEther writes it after DDNS is switched off.
	const in = "declare root\r\n{\r\n\tdeclare DDnsClient\r\n\t{\r\n\t\tbool Disabled true\r\n\t}\r\n}\r\n"
	got, err := Apply([]byte(in), []Edit{{Path: []string{"DDnsClient"}, Type: "bool", Name: "Disabled", Value: "false"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(in, "Disabled true", "Disabled false", 1); string(got) != want {
		t.Fatalf("got %q", got)
	}
}

func TestApplyEmptyFolderAndOddSpacing(t *testing.T) {
	// No item to copy the indent from: one level deeper than the "}".
	const in = "declare root\n{\n\tdeclare A\n\t{\n\t}\n}"
	got, err := Apply([]byte(in), []Edit{{Path: []string{"A"}, Type: "bool", Name: "Disabled", Value: "true"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "declare root\n{\n\tdeclare A\n\t{\n\t\tbool Disabled true\n\t}\n}"; string(got) != want {
		t.Fatalf("got %q", got)
	}
	// Value token only: spaces, tabs and trailing blanks stay as they are.
	const odd = "declare root\r\n{\r\n  bool \t Flag   false \t \r\n}"
	got, err = Apply([]byte(odd), []Edit{{Path: nil, Type: "bool", Name: "Flag", Value: "true"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "declare root\r\n{\r\n  bool \t Flag   true \t \r\n}"; string(got) != want {
		t.Fatalf("got %q", got)
	}
	// Name stored escaped in the file is found by its unescaped name.
	const esc = "declare root\n{\n\tbool a$20b false\n}\n"
	got, err = Apply([]byte(esc), []Edit{{Type: "bool", Name: "a b", Value: "true"}})
	if err != nil || string(got) != "declare root\n{\n\tbool a$20b true\n}\n" {
		t.Fatalf("got %q, %v", got, err)
	}
	got, err = Apply([]byte("declare root\n{\n}\n"), []Edit{{Type: "bool", Name: "a b", Value: "true"}})
	if err != nil || string(got) != "declare root\n{\n\tbool a$20b true\n}\n" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestApplyUnreadable(t *testing.T) {
	for name, d := range map[string][]byte{
		"empty":     nil,
		"garbage":   []byte("not a config"),
		"nul":       []byte("declare root\n{\n\x00}\n"),
		"truncated": []byte("declare root\n{\n\tbool A true\n"),
		"duplicate": []byte(dupLines),
	} {
		if _, err := Apply(d, []Edit{natEdit}); err == nil {
			t.Errorf("%s: Apply accepted the file", name)
		} else if strings.Contains(err.Error(), "not a config") {
			t.Errorf("%s: error quotes the file: %v", name, err)
		}
		if _, _, err := Lookup(d, natEdit.Path, natEdit.Name); err == nil {
			t.Errorf("%s: Lookup accepted the file", name)
		}
	}
}

func TestLookup(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			d := fixture(t, name)
			lines := strings.Split(string(d), "\n")
			for _, c := range []struct {
				path []string
				name string
			}{
				{[]string{"DDnsClient"}, "Disabled"},
				{[]string{"ServerConfiguration"}, "DisableNatTraversal"},
			} {
				it, ok, err := Lookup(d, c.path, c.name)
				if err != nil || !ok {
					t.Fatalf("%v %s: ok=%v err=%v", c.path, c.name, ok, err)
				}
				if it.Type != "bool" || it.Value != "false" {
					t.Errorf("%s = %s %s", c.name, it.Type, it.Value)
				}
				if got := strings.TrimSpace(lines[it.Line-1]); got != "bool "+c.name+" false" {
					t.Errorf("Line %d is %q", it.Line, got)
				}
			}
			if _, ok, err := Lookup(d, []string{"DDnsClient"}, "NoSuchItem"); err != nil || ok {
				t.Errorf("missing item: ok=%v err=%v", ok, err)
			}
			if _, _, err := Lookup(d, []string{"NoSuchFolder"}, "Disabled"); !errors.Is(err, ErrNoFolder) {
				t.Errorf("missing folder: %v", err)
			}
		})
	}
}

func TestFolderLines(t *testing.T) {
	d := fixture(t, "developer.config")[len(bom):]
	root, err := Parse(d)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(d), "\n")
	var walk func(f *Folder)
	walk = func(f *Folder) {
		if strings.TrimSpace(lines[f.Open-1]) != "{" || strings.TrimSpace(lines[f.Close-1]) != "}" || f.Close <= f.Open {
			t.Errorf("folder %s: Open %d %q, Close %d %q", f.Name, f.Open, lines[f.Open-1], f.Close, lines[f.Close-1])
		}
		for _, it := range f.Items {
			if !strings.Contains(lines[it.Line-1], it.Name) {
				t.Errorf("item %s on line %d: %q", it.Name, it.Line, lines[it.Line-1])
			}
		}
		for _, c := range f.Folders {
			walk(c)
		}
	}
	walk(root)
}

func TestEditKey(t *testing.T) {
	for _, tc := range []struct {
		e    Edit
		want string
	}{
		{Edit{Path: []string{"DDnsClient"}, Name: "Disabled"}, "DDnsClient/Disabled"},
		{Edit{Path: []string{"ServerConfiguration"}, Name: "DisableNatTraversal"}, "ServerConfiguration/DisableNatTraversal"},
		{Edit{Path: []string{"A", "B"}, Name: "C"}, "A/B/C"},
		{Edit{Name: "Root"}, "Root"},
	} {
		if got := tc.e.Key(); got != tc.want {
			t.Errorf("%+v.Key() = %q, want %q", tc.e, got, tc.want)
		}
	}
	// Key must not write into the Path of the edit (append aliasing).
	path := make([]string, 1, 4)
	path[0] = "F"
	a, b := Edit{Path: path, Name: "x"}, Edit{Path: path, Name: "y"}
	if a.Key() != "F/x" || b.Key() != "F/y" || a.Key() != "F/x" {
		t.Errorf("keys %q %q", a.Key(), b.Key())
	}
}
