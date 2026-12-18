// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package softcfg reads, seals and checks the text configuration file of
// SoftEther VPN Server, as GetConfig returns it and SetConfig takes it.
//
// The parser is stricter than SoftEther's (Mayaqua/Cfg.c), which skips any line
// it does not understand: a file the panel would hand to SetConfig must be
// one SoftEther wrote, or one edited without breaking its structure.
package softcfg

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const bom = "\xef\xbb\xbf"

var (
	// ErrNul: the data contain a null byte, where SetConfig would cut the file.
	ErrNul = errors.New("softcfg: null byte")
	// ErrBinary: the data are a binary configuration (SEVPN_DB) or hold
	// control characters SoftEther never writes in a text configuration.
	ErrBinary = errors.New("softcfg: not a text configuration")
)

// SyntaxError is a line that breaks the structure of a text configuration.
// Msg names the problem, never the content of the file (hub and user names,
// hashes).
type SyntaxError struct {
	Line int // 1-based
	Msg  string
}

func (e *SyntaxError) Error() string {
	return fmt.Sprintf("softcfg: line %d: %s", e.Line, e.Msg)
}

// Folder is a "declare" block.
type Folder struct {
	Name    string
	Items   []Item
	Folders []*Folder
	// Open and Close are the 1-based lines of the "{" and the "}" of the block.
	Open, Close int
}

// Item is a "<type> <name> <value>" line, with name and value unescaped
// (CfgUnescape). Type is the lowercase keyword: bool, uint, uint64, string,
// byte; a byte Value is the base64 text.
type Item struct {
	Type, Name, Value string
	Line              int // 1-based line of the item
}

// Folder returns the first subfolder called name, compared as SoftEther's
// CfgGetFolder does (StrCmpi: ASCII letters fold, others do not), or nil.
func (f *Folder) Folder(name string) *Folder {
	for _, c := range f.Folders {
		if equalFoldASCII(c.Name, name) {
			return c
		}
	}
	return nil
}

// Item returns the first item called name, compared as Folder does.
func (f *Folder) Item(name string) (Item, bool) {
	for _, it := range f.Items {
		if equalFoldASCII(it.Name, name) {
			return it, true
		}
	}
	return Item{}, false
}

// SameName tells whether two names of the configuration, such as two Virtual
// Hub names, are the same for SoftEther: its StrCmpi folds only the ASCII
// letters, not the others (strings.EqualFold would fold "é" and "É" too).
func SameName(a, b string) bool { return equalFoldASCII(a, b) }

// equalFoldASCII compares like SoftEther's StrCmpi: only ASCII letters fold.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if upperASCII(a[i]) != upperASCII(b[i]) {
			return false
		}
	}
	return true
}

// lowerASCIIString lowercases the ASCII letters of s and leaves the other
// bytes as they are.
func lowerASCIIString(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c - 'A' + 'a'
		}
	}
	return string(b)
}

func upperASCII(c byte) byte {
	if 'a' <= c && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}

// Parse reads a text configuration and returns its "root" folder, as
// SetConfig would take it: d has no BOM (Unseal takes one off; SoftEther would
// not find root after another), and lines end in CRLF or LF; a CR anywhere
// else is refused (SoftEther ends the line there and drops the byte after
// it). Blank lines and lines whose first token starts with "#" are comments. Outside comments the
// file is one "declare root" block: "declare <name>" followed by a "{" line,
// items "<type> <name> <value>" and nested blocks, closed by a "}" line. Names
// are unique among the items, and among the subfolders, of a folder. Values
// must read as their type (uint: decimal 32 bit, uint64: decimal 64 bit, bool:
// true, false or a decimal 32-bit number, byte: padded base64).
func Parse(d []byte) (*Folder, error) {
	if bytes.IndexByte(d, 0) >= 0 {
		return nil, ErrNul
	}
	if bytes.HasPrefix(d, []byte("SEVPN_DB")) {
		return nil, ErrBinary
	}
	for _, c := range d {
		if c < 0x20 && c != '\t' && c != '\r' && c != '\n' {
			return nil, ErrBinary
		}
	}
	for i, c := range d {
		if c == '\r' && (i+1 == len(d) || d[i+1] != '\n') {
			return nil, &SyntaxError{Line: bytes.Count(d[:i], []byte("\n")) + 1, Msg: "carriage return not followed by a line feed"}
		}
	}

	p := parser{lines: strings.Split(string(d), "\n")}
	var root *Folder
	for {
		toks, ok := p.next()
		if !ok {
			break
		}
		if root != nil {
			return nil, p.errorf("text after the end of the root folder")
		}
		if len(toks) != 2 || !equalFoldASCII(toks[0], "declare") {
			return nil, p.errorf("expected \"declare root\"")
		}
		name, err := unescape(toks[1])
		if err != nil {
			return nil, p.errorf("%v", err)
		}
		if !equalFoldASCII(name, "root") {
			return nil, p.errorf("the top folder is not root")
		}
		if root, err = p.folder(name, 0); err != nil {
			return nil, err
		}
	}
	if root == nil {
		return nil, p.errorf("no root folder")
	}
	return root, nil
}

// maxDepth bounds the nesting of folders (SoftEther writes about six levels):
// a hostile file must not exhaust the stack.
const maxDepth = 64

type parser struct {
	lines []string
	line  int // 1-based number of the last line returned by next
}

// next returns the tokens of the next line that is not blank or a comment.
func (p *parser) next() ([]string, bool) {
	for p.line < len(p.lines) {
		l := p.lines[p.line]
		p.line++
		// Parse has refused any CR but the one before the LF.
		toks := strings.FieldsFunc(strings.TrimSuffix(l, "\r"), func(r rune) bool { return r == ' ' || r == '\t' })
		if len(toks) == 0 || strings.HasPrefix(toks[0], "#") {
			continue
		}
		return toks, true
	}
	return nil, false
}

func (p *parser) errorf(format string, a ...any) error {
	return &SyntaxError{Line: max(p.line, 1), Msg: fmt.Sprintf(format, a...)}
}

// folder reads the body of a block whose "declare" line was just read: the
// "{" line, then items and blocks up to the matching "}".
func (p *parser) folder(name string, depth int) (*Folder, error) {
	if depth >= maxDepth {
		return nil, p.errorf("folders nested too deep")
	}
	toks, ok := p.next()
	if !ok {
		return nil, p.errorf("unexpected end of file after declare")
	}
	if len(toks) != 1 || toks[0] != "{" {
		return nil, p.errorf("expected \"{\" after declare")
	}
	f := &Folder{Name: name, Open: p.line}
	// SoftEther never writes two items or two subfolders with the same name
	// in a folder; reading one back, its lookup returns whichever of them a
	// binary search hits, so the panel could not tell what the server loads.
	// The names are keyed as SoftEther compares them (equalFoldASCII).
	folderNames, itemNames := map[string]bool{}, map[string]bool{}
	for {
		toks, ok := p.next()
		if !ok {
			return nil, p.errorf("unexpected end of file: folder not closed")
		}
		// StrCmpi folds ASCII letters only: strings.ToLower would take
		// "u\u0130nt" for "uint", a line SoftEther skips.
		kw := lowerASCIIString(toks[0])
		switch {
		case kw == "}" && len(toks) == 1:
			f.Close = p.line
			return f, nil
		case kw == "declare" && len(toks) == 2:
			sub, err := unescape(toks[1])
			if err != nil {
				return nil, p.errorf("%v", err)
			}
			key := upperASCIIString(sub)
			if folderNames[key] {
				return nil, p.errorf("duplicate folder name")
			}
			folderNames[key] = true
			c, err := p.folder(sub, depth+1)
			if err != nil {
				return nil, err
			}
			f.Folders = append(f.Folders, c)
		case isType(kw) && len(toks) == 3:
			it, err := item(kw, toks[1], toks[2])
			if err != nil {
				return nil, p.errorf("%v", err)
			}
			it.Line = p.line
			key := upperASCIIString(it.Name)
			if itemNames[key] {
				return nil, p.errorf("duplicate item name")
			}
			itemNames[key] = true
			f.Items = append(f.Items, it)
		default:
			return nil, p.errorf("unexpected line in a folder")
		}
	}
}

func isType(kw string) bool {
	switch kw {
	case "bool", "uint", "uint64", "string", "byte":
		return true
	}
	return false
}

// item unescapes and checks one item. Like CfgReadNextTextBUF, it unescapes
// the value of a string and of a byte item only: uint, uint64 and bool go raw
// to ToInt and StrCmpi, so a "$" there is refused (CfgEscape never writes one).
func item(typ, rawName, rawValue string) (Item, error) {
	name, err := unescape(rawName)
	if err != nil {
		return Item{}, err
	}
	v := rawValue
	if typ == "string" || typ == "byte" {
		if v, err = unescape(rawValue); err != nil {
			return Item{}, err
		}
	}
	switch typ {
	case "uint":
		_, err = strconv.ParseUint(v, 10, 32)
	case "uint64":
		_, err = strconv.ParseUint(v, 10, 64)
	case "bool":
		if !equalFoldASCII(v, "true") && !equalFoldASCII(v, "false") {
			// ToInt is a 32-bit strtoul: a larger number would not read as true.
			_, err = strconv.ParseUint(v, 10, 32)
		}
	case "byte":
		_, err = decodeBase64(v)
	}
	if err != nil {
		return Item{}, fmt.Errorf("invalid %s value", typ)
	}
	return Item{Type: typ, Name: name, Value: v}, nil
}

// decodeBase64 decodes padded standard base64, as SoftEther writes it: its
// Base64Decode refuses a length that is not a multiple of 4, and drops the item.
func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// unescape reverses CfgEscape: "$" alone is the empty string, "$XX" is the
// byte with hex code XX. A "$" without two hex digits, or an escaped null,
// is an error (CfgEscape never writes them).
func unescape(s string) (string, error) {
	if s == "$" {
		return "", nil
	}
	if strings.IndexByte(s, '$') < 0 {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		if i+3 > len(s) {
			return "", errors.New("incomplete escape")
		}
		c, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil || c == 0 {
			return "", errors.New("invalid escape")
		}
		b.WriteByte(byte(c))
		i += 2
	}
	return b.String(), nil
}

// Escape is SoftEther's CfgEscape, the inverse of unescape: the empty string
// is "$", and the bytes CfgCheckCharForName refuses (control characters below
// 32, space, tab and "$") become "$XX" with XX in upper case hex. Bytes from 128
// up, which SoftEther's signed char lets through, are written as they are.
func Escape(name string) string {
	if name == "" {
		return "$"
	}
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 32 || c == ' ' || c == '$' {
			fmt.Fprintf(&b, "$%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
