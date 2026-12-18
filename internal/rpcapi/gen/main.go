// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Command gen translates the pinned, deliberately limited C# stub grammar.
// Unknown declarations fail generation rather than silently losing API data.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/format"
	"go/token"
	"html"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type field struct{ JSON, CSType, Summary string }
type enumValue struct{ Name, Value, Summary string }
type declaration struct {
	Name, Kind, Summary string
	Fields              []field
	Values              []enumValue
}
type method struct{ Method, In, Out, Summary string }
type supplemental struct {
	Provenance string            `json:"provenance"`
	GoNames    map[string]string `json:"go_names"`
	// Types declares classes that the pinned stubs lack (undocumented RPC
	// payloads). They are generated after the stub types.
	Types map[string]struct {
		Summary string `json:"summary"`
		Fields  []struct {
			JSON    string `json:"json"`
			CSType  string `json:"cstype"`
			Summary string `json:"summary"`
		} `json:"fields"`
	} `json:"types"`
	Methods []struct {
		Method  string `json:"method"`
		In      string `json:"in"`
		Out     string `json:"out"`
		Summary string `json:"summary"`
	} `json:"methods"`
	Fields map[string][]struct {
		JSON    string `json:"json"`
		CSType  string `json:"cstype"`
		Summary string `json:"summary"`
	} `json:"fields"`
	// JSONNames corrects wrong JSON names, class by class: C# class -> stub
	// JSON name -> the name the server really uses. It applies after Fields, so
	// it can also rename an added field; the field keeps its place and type, and
	// its Go name follows the corrected JSON name.
	JSONNames map[string]map[string]string `json:"json_names"`
	// OmitEmpty lists, class by class, the JSON names (after json_names) whose
	// Go field gets omitempty: a key that the server reads only when present,
	// where an empty value means something else than a missing one.
	OmitEmpty map[string][]string `json:"omitempty"`
}

var (
	declRE   = regexp.MustCompile(`^public (class|enum) ([A-Za-z_][A-Za-z0-9_]*)$`)
	fieldRE  = regexp.MustCompile(`^public ([A-Za-z_][A-Za-z0-9_]*(?:\[\])*) ([A-Za-z_][A-Za-z0-9_]*)(?: = (true|false|new [A-Za-z_][A-Za-z0-9_]*\[[0-9]+\]))?;$`)
	attrRE   = regexp.MustCompile(`^\[JsonProperty\("([^"\\]+)"\)\]$`)
	enumRE   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) = ([0-9]+),$`)
	methodRE = regexp.MustCompile(`^public async Task<([A-Za-z_][A-Za-z0-9_]*)> ([A-Za-z_][A-Za-z0-9_]*)Async\((?:([A-Za-z_][A-Za-z0-9_]*) ([A-Za-z_][A-Za-z0-9_]*))?\) => await CallAsync<([A-Za-z_][A-Za-z0-9_]*)>\("([A-Za-z_][A-Za-z0-9_]*)", (.+)\);$`)
	suffixRE = regexp.MustCompile(`_(str|utf|u32|u64|bool|bin|dt|ip)$`)
	markupRE = regexp.MustCompile(`<[^>]*>`)
)

func main() {
	rpcPath := flag.String("rpc", "", "C# RPC stubs")
	typesPath := flag.String("types", "", "C# type stubs")
	extraPath := flag.String("extra", "", "supplemental definitions")
	outPath := flag.String("out", "", "generated Go file")
	flag.Parse()
	inputs := make([][]byte, 3)
	for i, path := range []string{*rpcPath, *typesPath, *extraPath} {
		b, err := os.ReadFile(path)
		if err != nil {
			fatal(err)
		}
		inputs[i] = b
	}
	b, err := generate(inputs[0], inputs[1], inputs[2])
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*outPath, b, 0644); err != nil {
		fatal(err)
	}
}

func fatal(err error) { fmt.Fprintln(os.Stderr, "rpcapi generator:", err); os.Exit(1) }

// summaries extracts XML summary text without interpreting any source as Go.
type summaries struct {
	active bool
	parts  []string
}

func (s *summaries) comment(line string) bool {
	if !strings.HasPrefix(line, "///") {
		return false
	}
	t := strings.TrimSpace(strings.TrimPrefix(line, "///"))
	if strings.Contains(t, "<summary>") {
		s.active = true
		s.parts = nil
	}
	if s.active {
		s.parts = append(s.parts, strings.TrimSpace(markupRE.ReplaceAllString(t, "")))
	}
	if strings.Contains(t, "</summary>") {
		s.active = false
	}
	return true
}
func (s *summaries) take() string {
	out := html.UnescapeString(strings.Join(strings.Fields(strings.Join(s.parts, " ")), " "))
	s.parts = nil
	return out
}

func parseTypes(src []byte) ([]declaration, error) {
	var result []declaration
	var current *declaration
	var doc summaries
	attr := ""
	needOpen := false
	names := map[string]bool{}
	var fieldNames map[string]bool
	scan := bufio.NewScanner(bytes.NewReader(src))
	for lineNo := 1; scan.Scan(); lineNo++ {
		line := strings.TrimSpace(strings.TrimPrefix(scan.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "//") && !strings.HasPrefix(line, "///") {
			continue
		}
		if doc.comment(line) {
			continue
		}
		fail := func() ([]declaration, error) {
			return nil, fmt.Errorf("types line %d: unsupported declaration %q", lineNo, line)
		}
		if needOpen {
			if line != "{" {
				return fail()
			}
			needOpen = false
			continue
		}
		if current == nil {
			if m := declRE.FindStringSubmatch(line); m != nil {
				if names[m[2]] {
					return nil, fmt.Errorf("duplicate type %s", m[2])
				}
				names[m[2]] = true
				result = append(result, declaration{Name: m[2], Kind: m[1], Summary: doc.take()})
				current = &result[len(result)-1]
				fieldNames = map[string]bool{}
				needOpen = true
				continue
			}
			if strings.HasPrefix(line, "using ") && strings.HasSuffix(line, ";") || strings.HasPrefix(line, "namespace ") || line == "{" || line == "}" {
				continue
			}
			return fail()
		}
		if line == "}" {
			if attr != "" {
				return fail()
			}
			current = nil
			continue
		}
		if current.Kind == "enum" {
			m := enumRE.FindStringSubmatch(line)
			if m == nil {
				return fail()
			}
			if _, err := strconv.ParseUint(m[2], 10, 32); err != nil {
				return nil, err
			}
			current.Values = append(current.Values, enumValue{m[1], m[2], doc.take()})
			continue
		}
		if m := attrRE.FindStringSubmatch(line); m != nil {
			if attr != "" {
				return fail()
			}
			attr = m[1]
			continue
		}
		m := fieldRE.FindStringSubmatch(line)
		if m == nil {
			return fail()
		}
		if fieldNames[m[2]] {
			return nil, fmt.Errorf("duplicate C# field %s.%s", current.Name, m[2])
		}
		fieldNames[m[2]] = true
		// Initializers do not affect the wire shape, but accept only the forms
		// present in the pinned stubs and check they agree with the field type.
		if m[3] != "" {
			if m[3] == "true" || m[3] == "false" {
				if m[1] != "bool" {
					return fail()
				}
			} else if !strings.HasPrefix(m[3], "new "+strings.TrimSuffix(m[1], "[]")+"[") || !strings.HasSuffix(m[1], "[]") {
				return fail()
			}
		}
		name := m[2]
		if attr != "" {
			name = attr
		}
		attr = ""
		for _, f := range current.Fields {
			if f.JSON == name {
				return nil, fmt.Errorf("duplicate field %s.%s", current.Name, name)
			}
		}
		current.Fields = append(current.Fields, field{name, m[1], doc.take()})
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if current != nil || needOpen || attr != "" {
		return nil, fmt.Errorf("unterminated type declaration")
	}
	return result, nil
}

func parseMethods(src []byte) ([]method, error) {
	var result []method
	var doc summaries
	seen := map[string]bool{}
	scan := bufio.NewScanner(bytes.NewReader(src))
	for lineNo := 1; scan.Scan(); lineNo++ {
		line := strings.TrimSpace(scan.Text())
		if doc.comment(line) {
			continue
		}
		// The generic transport helper is not an RPC declaration.
		if strings.HasPrefix(line, "public async Task<T> CallAsync<T>(") || strings.HasPrefix(line, "T response = await rpc_client.CallAsync<T>(") {
			doc.take()
			continue
		}
		if !strings.Contains(line, "CallAsync<") && !strings.Contains(line, "public async ") {
			continue
		}
		m := methodRE.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("RPC line %d: unsupported method %q", lineNo, line)
		}
		if m[1] != m[5] || m[2] != m[6] || (m[3] == "" && m[7] != "new "+m[1]+"()") || (m[3] != "" && m[7] != m[4]) {
			return nil, fmt.Errorf("RPC line %d: inconsistent method %s", lineNo, m[2])
		}
		if seen[m[6]] {
			return nil, fmt.Errorf("duplicate method %s", m[6])
		}
		seen[m[6]] = true
		result = append(result, method{m[6], m[3], m[1], doc.take()})
	}
	return result, scan.Err()
}

func goName(cs string) string {
	if strings.HasPrefix(cs, "VpnRpc") {
		return strings.TrimPrefix(cs, "VpnRpc")
	}
	return strings.TrimPrefix(cs, "Vpn")
}
func fieldName(jsonName string) string {
	s := suffixRE.ReplaceAllString(jsonName, "")
	s = strings.NewReplacer(".", "", ":", "").Replace(s)
	runes := []rune(s)
	if len(runes) > 0 {
		runes[0] = unicode.ToUpper(runes[0])
	}
	return string(runes)
}
func exported(name string) bool {
	return token.IsIdentifier(name) && len(name) > 0 && unicode.IsUpper([]rune(name)[0])
}

func generate(rpcSource, typesSource, extraSource []byte) ([]byte, error) {
	decls, err := parseTypes(typesSource)
	if err != nil {
		return nil, err
	}
	methods, err := parseMethods(rpcSource)
	if err != nil {
		return nil, err
	}
	var extra supplemental
	decoder := json.NewDecoder(bytes.NewReader(extraSource))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&extra); err != nil {
		return nil, fmt.Errorf("extra: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("extra: trailing JSON data")
	}
	// New declarations join decls before go_names and collision checks, so
	// they are validated exactly like stub types. Sorted for determinism.
	declared := map[string]bool{}
	for _, d := range decls {
		declared[d.Name] = true
	}
	typeKeys := make([]string, 0, len(extra.Types))
	for key := range extra.Types {
		typeKeys = append(typeKeys, key)
	}
	sort.Strings(typeKeys)
	for _, key := range typeKeys {
		if declared[key] {
			return nil, fmt.Errorf("extra types: duplicate type %s", key)
		}
		declared[key] = true
		d := declaration{Name: key, Kind: "class", Summary: extra.Types[key].Summary}
		for _, f := range extra.Types[key].Fields {
			for _, existing := range d.Fields {
				if existing.JSON == f.JSON {
					return nil, fmt.Errorf("duplicate field %s.%s", key, f.JSON)
				}
			}
			d.Fields = append(d.Fields, field{f.JSON, f.CSType, f.Summary})
		}
		decls = append(decls, d)
	}
	types := map[string]*declaration{}
	// These names are declarations or imports in this package. Reserving them
	// also prevents a generated type from shadowing code used by the wrappers.
	global := map[string]bool{"API": true, "New": true, "Time": true, "context": true, "rpc": true, "time": true, "json": true, "fmt": true}
	names := map[string]string{}
	for _, d := range decls {
		names[d.Name] = goName(d.Name)
	}
	for cs, name := range extra.GoNames {
		if _, ok := names[cs]; !ok {
			return nil, fmt.Errorf("go_names: unknown type %s", cs)
		}
		names[cs] = name
	}
	for i := range decls {
		d := &decls[i]
		name := names[d.Name]
		if !exported(name) || global[name] {
			return nil, fmt.Errorf("Go type name collision or invalid name %s (%s)", name, d.Name)
		}
		global[name] = true
		types[d.Name] = d
	}
	var mapType func(string) (string, error)
	mapType = func(cs string) (string, error) {
		if cs == "byte[]" {
			return "[]byte", nil
		}
		if strings.HasSuffix(cs, "[]") {
			elem, err := mapType(strings.TrimSuffix(cs, "[]"))
			return "[]" + elem, err
		}
		switch cs {
		case "string":
			return "string", nil
		case "uint":
			return "uint32", nil
		case "ulong":
			return "uint64", nil
		case "bool":
			return "bool", nil
		case "DateTime":
			return "Time", nil
		}
		if types[cs] == nil {
			return "", fmt.Errorf("unknown C# type %q", cs)
		}
		return names[cs], nil
	}
	// Sort map keys so even supplemental validation errors are deterministic.
	keys := make([]string, 0, len(extra.Fields))
	for key := range extra.Fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		d := types[key]
		if d == nil || d.Kind != "class" {
			return nil, fmt.Errorf("extra fields: unknown class %s", key)
		}
		for _, f := range extra.Fields[key] {
			for _, existing := range d.Fields {
				if existing.JSON == f.JSON {
					return nil, fmt.Errorf("duplicate field %s.%s", key, f.JSON)
				}
			}
			d.Fields = append(d.Fields, field{f.JSON, f.CSType, f.Summary})
		}
	}
	classKeys := make([]string, 0, len(extra.JSONNames))
	for key := range extra.JSONNames {
		classKeys = append(classKeys, key)
	}
	sort.Strings(classKeys)
	for _, key := range classKeys {
		d := types[key]
		if d == nil || d.Kind != "class" {
			return nil, fmt.Errorf("json_names: unknown class %s", key)
		}
		oldNames := make([]string, 0, len(extra.JSONNames[key]))
		for old := range extra.JSONNames[key] {
			oldNames = append(oldNames, old)
		}
		sort.Strings(oldNames)
		for _, old := range oldNames {
			corrected := extra.JSONNames[key][old]
			if corrected == "" || corrected == old {
				return nil, fmt.Errorf("json_names: %s.%s: invalid corrected name %q", key, old, corrected)
			}
			index := -1
			for i, f := range d.Fields {
				if f.JSON == corrected {
					return nil, fmt.Errorf("duplicate field %s.%s", key, corrected)
				}
				if f.JSON == old {
					index = i
				}
			}
			if index < 0 {
				return nil, fmt.Errorf("json_names: unknown field %s.%s", key, old)
			}
			d.Fields[index].JSON = corrected
		}
	}
	omit := map[string]map[string]bool{}
	omitKeys := make([]string, 0, len(extra.OmitEmpty))
	for key := range extra.OmitEmpty {
		omitKeys = append(omitKeys, key)
	}
	sort.Strings(omitKeys)
	for _, key := range omitKeys {
		d := types[key]
		if d == nil || d.Kind != "class" {
			return nil, fmt.Errorf("omitempty: unknown class %s", key)
		}
		omit[key] = map[string]bool{}
		for _, name := range extra.OmitEmpty[key] {
			if omit[key][name] {
				return nil, fmt.Errorf("omitempty: duplicate field %s.%s", key, name)
			}
			found := false
			for _, f := range d.Fields {
				found = found || f.JSON == name
			}
			if !found {
				return nil, fmt.Errorf("omitempty: unknown field %s.%s", key, name)
			}
			omit[key][name] = true
		}
	}
	seenMethods := map[string]bool{}
	for _, m := range methods {
		seenMethods[m.Method] = true
	}
	for _, m := range extra.Methods {
		if seenMethods[m.Method] {
			return nil, fmt.Errorf("duplicate method %s", m.Method)
		}
		seenMethods[m.Method] = true
		methods = append(methods, method{Method: m.Method, In: m.In, Out: m.Out, Summary: m.Summary})
	}
	var out bytes.Buffer
	fmt.Fprintln(&out, "// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>")
	fmt.Fprintln(&out, "// Portions (type and field names, comments) Copyright (c) 2014-2023 SoftEther VPN Project, from the SoftEther VPN Server RPC stubs (Apache License 2.0).")
	fmt.Fprintln(&out, "// SPDX-License-Identifier: GPL-3.0-or-later AND Apache-2.0")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "// Code generated by rpcapi/gen from the pinned SoftEther C# stubs; DO NOT EDIT.")
	fmt.Fprintln(&out, "package rpcapi")
	if len(methods) > 0 {
		fmt.Fprintln(&out, "import (\"context\"; \"github.com/fdefilippo/softether-webadmin/internal/rpc\")")
	}
	for _, d := range decls {
		name := names[d.Name]
		comment(&out, d.Summary)
		if d.Kind == "enum" {
			fmt.Fprintf(&out, "type %s uint32\nconst (\n", name)
			for _, v := range d.Values {
				n := name + v.Name
				if !exported(n) || global[n] {
					return nil, fmt.Errorf("Go enum name collision %s", n)
				}
				global[n] = true
				comment(&out, v.Summary)
				fmt.Fprintf(&out, "%s %s = %s\n", n, name, v.Value)
			}
			fmt.Fprintln(&out, ")")
			continue
		}
		fmt.Fprintf(&out, "type %s struct {\n", name)
		fields := map[string]bool{}
		for _, f := range d.Fields {
			n := fieldName(f.JSON)
			if !exported(n) || fields[n] {
				return nil, fmt.Errorf("Go field name collision or invalid name %s.%s", name, n)
			}
			fields[n] = true
			t, err := mapType(f.CSType)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", d.Name, f.JSON, err)
			}
			comment(&out, f.Summary)
			tag := f.JSON
			if omit[d.Name][f.JSON] {
				tag += ",omitempty"
			}
			fmt.Fprintf(&out, "%s %s `json:%s`\n", n, t, strconv.Quote(tag))
		}
		fmt.Fprintln(&out, "}")
	}
	apiNames := map[string]bool{"c": true, "API": true, "New": true, "Time": true}
	for _, m := range methods {
		if !exported(m.Method) || apiNames[m.Method] {
			return nil, fmt.Errorf("API method name collision or invalid name %s", m.Method)
		}
		apiNames[m.Method] = true
		outType, err := mapType(m.Out)
		if err != nil || types[m.Out] == nil {
			return nil, fmt.Errorf("method %s: unknown output type %s", m.Method, m.Out)
		}
		params, arg := "", "nil"
		if m.In != "" {
			in, err := mapType(m.In)
			if err != nil || types[m.In] == nil {
				return nil, fmt.Errorf("method %s: unknown input type %s", m.Method, m.In)
			}
			params = ", in " + in
			arg = "in"
		}
		comment(&out, m.Summary)
		fmt.Fprintf(&out, "func (a API) %s(ctx context.Context, cred rpc.Credential%s) (%s,error) { var out %s; err := a.c.Call(ctx,cred,%q,%s,&out); return out,err }\n", m.Method, params, outType, outType, m.Method, arg)
	}
	return format.Source(out.Bytes())
}

func comment(out *bytes.Buffer, text string) {
	if text != "" {
		for _, line := range strings.Split(text, "\n") {
			fmt.Fprintln(out, "// "+line)
		}
	}
}
