// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softcfg

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var (
	// ErrNoFolder: the folder an edit or a lookup names is not in the file.
	ErrNoFolder = errors.New("softcfg: folder not found")
	// ErrEditType: an edit the file or the edit itself does not allow: the
	// item exists with another type, Type is not bool or uint, Value does not
	// read as the type, or two edits name the same item.
	ErrEditType = errors.New("softcfg: edit does not fit the item")
)

// Edit sets one bool or uint item of the configuration.
type Edit struct {
	// Path names the folders under root, outermost first (for example
	// {"DDnsClient"}); empty means root itself. Names are unescaped and
	// compared as SoftEther does (SameName).
	Path []string
	// Type is "bool" or "uint".
	Type string
	// Name is the unescaped name of the item.
	Name string
	// Value is the text to write, already valid for Type: "true" or "false"
	// for a bool, a decimal 32-bit number for a uint.
	Value string
}

// Key identifies the item of the edit among the items of a configuration: its
// folders and its name joined by "/", for example "DDnsClient/Disabled". Two
// items with the same name in different folders have different keys. The
// parts are used as given, not folded with SameName.
func (e Edit) Key() string {
	parts := make([]string, 0, len(e.Path)+1)
	parts = append(parts, e.Path...)
	return strings.Join(append(parts, e.Name), "/")
}

// Lookup returns the item name of the folder at path, or false if the folder
// has none. It fails if d does not parse, or if a folder of the path is
// missing (ErrNoFolder). d is as Parse takes it, except that a leading BOM is
// allowed (and ignored), as in a file GetConfig returned.
func Lookup(d []byte, path []string, name string) (Item, bool, error) {
	root, err := Parse(bytes.TrimPrefix(d, []byte(bom)))
	if err != nil {
		return Item{}, false, err
	}
	f, err := descend(root, path)
	if err != nil {
		return Item{}, false, err
	}
	it, ok := f.Item(name)
	return it, ok, nil
}

func descend(root *Folder, path []string) (*Folder, error) {
	f := root
	for _, n := range path {
		if f = f.Folder(n); f == nil {
			return nil, ErrNoFolder
		}
	}
	return f, nil
}

// Apply returns d with the items of edits set: an existing item has the token
// of its value replaced, a missing one is added on a new line just before the
// "}" of its folder, indented like the first item of the folder and ended like
// the line above. Every other byte of d, BOM and line endings included, is
// left as it is. d is as Lookup takes it. Nothing is returned on error: the
// file does not parse (Parse's errors), a folder is missing (ErrNoFolder), or
// an edit does not fit (ErrEditType, see Edit). The errors never quote d.
func Apply(d []byte, edits []Edit) ([]byte, error) {
	prefix := ""
	if bytes.HasPrefix(d, []byte(bom)) {
		prefix, d = bom, d[len(bom):]
	}
	root, err := Parse(d)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(d), "\n")
	added := map[int][]string{} // closing line of a folder -> new lines, no terminator yet
	type itemKey struct {
		f    *Folder
		name string // folded with SameName
	}
	seen := map[itemKey]bool{}
	for _, e := range edits {
		if err := checkEdit(e); err != nil {
			return nil, err
		}
		f, err := descend(root, e.Path)
		if err != nil {
			return nil, err
		}
		key := itemKey{f, upperASCIIString(e.Name)}
		if seen[key] {
			return nil, fmt.Errorf("%w: item edited twice", ErrEditType)
		}
		seen[key] = true

		if it, ok := f.Item(e.Name); ok {
			if it.Type != e.Type {
				return nil, fmt.Errorf("%w: item has another type", ErrEditType)
			}
			if e.Type == "bool" && equalFoldASCII(it.Value, e.Value) {
				continue
			}
			l, err := setValue(lines[it.Line-1], e.Value)
			if err != nil {
				return nil, err
			}
			lines[it.Line-1] = l
			continue
		}
		indent := indentOf(lines[f.Close-1]) + "\t"
		if len(f.Items) > 0 {
			indent = indentOf(lines[f.Items[0].Line-1])
		}
		cr := ""
		if strings.HasSuffix(lines[f.Close-2], "\r") {
			cr = "\r"
		}
		added[f.Close] = append(added[f.Close], indent+e.Type+" "+Escape(e.Name)+" "+e.Value+cr)
	}

	out := make([]string, 0, len(lines)+len(added))
	for i, l := range lines {
		out = append(out, added[i+1]...)
		out = append(out, l)
	}
	return []byte(prefix + strings.Join(out, "\n")), nil
}

func checkEdit(e Edit) error {
	switch e.Type {
	case "bool":
		if e.Value != "true" && e.Value != "false" {
			return fmt.Errorf("%w: bool value is not true or false", ErrEditType)
		}
	case "uint":
		if _, err := strconv.ParseUint(e.Value, 10, 32); err != nil {
			return fmt.Errorf("%w: not a decimal 32-bit number", ErrEditType)
		}
	default:
		return fmt.Errorf("%w: type is not bool or uint", ErrEditType)
	}
	return nil
}

// indentOf returns the leading blanks of a line.
func indentOf(l string) string {
	return l[:len(l)-len(strings.TrimLeft(l, " \t"))]
}

// setValue replaces the third token of an item line, leaving the blanks around
// it and the CR before the line feed as they are.
func setValue(line, value string) (string, error) {
	body := strings.TrimSuffix(line, "\r")
	i := 0
	for tok := 0; tok < 3; tok++ {
		for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
			i++
		}
		start := i
		for i < len(body) && body[i] != ' ' && body[i] != '\t' {
			i++
		}
		if tok == 2 {
			if start == i {
				break
			}
			return line[:start] + value + line[i:], nil
		}
	}
	// Parse accepted the line, so this is not reachable for a parsed file.
	return "", fmt.Errorf("%w: item line without a value", ErrEditType)
}
