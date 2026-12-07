// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// openVPNResponse is the real GetProtoOptions answer of vpnserver 5.2.5189
// for OpenVPN (verified 2026-12-05).
func openVPNResponse(t *testing.T) rpcapi.ProtoOptions {
	t.Helper()
	values := []string{
		"ZGV2LXR5cGUgdHVuLGxpbmstbXR1IDE1MDAsdHVuLW10dSAxNTAwLGNpcGhlciBBRVMtMTI4LUNCQyxhdXRoIFNIQTEsa2V5c2l6ZSAxMjgsa2V5LW1ldGhvZCAyLHRscy1jbGllbnQA",
		"AQ==", "AA==", "AA==", "uAsAAA==", "AQ==", "MHUAAA==",
	}
	p := rpcapi.ProtoOptions{
		Protocol: "OpenVPN",
		Name:     []string{"DefaultClientOption", "Enabled", "Obfuscation", "ObfuscationMask", "PingSendInterval", "PushDummyIPv4AddressOnL2Mode", "Timeout"},
		Type:     []uint32{1, 2, 2, 1, 3, 2, 3},
	}
	for _, v := range values {
		p.Value = append(p.Value, b64(t, v))
	}
	return p
}

func TestDecodeProtoOptionsVerified(t *testing.T) {
	opts, err := DecodeProtoOptions(openVPNResponse(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(opts) != 7 {
		t.Fatalf("got %d options, want 7", len(opts))
	}
	by := map[string]ProtoOption{}
	for _, o := range opts {
		by[o.Name] = o
	}
	if v, err := by["Timeout"].Uint32(); err != nil || v != 30000 {
		t.Errorf("Timeout = %d, %v; want 30000", v, err)
	}
	if v, err := by["PingSendInterval"].Uint32(); err != nil || v != 3000 {
		t.Errorf("PingSendInterval = %d, %v; want 3000", v, err)
	}
	if v, err := by["Enabled"].Bool(); err != nil || !v {
		t.Errorf("Enabled = %v, %v; want true", v, err)
	}
	if v, err := by["Obfuscation"].Bool(); err != nil || v {
		t.Errorf("Obfuscation = %v, %v; want false", v, err)
	}
	if v, err := by["ObfuscationMask"].String(); err != nil || v != "" {
		t.Errorf("ObfuscationMask = %q, %v; want empty string", v, err)
	}
	v, err := by["DefaultClientOption"].String()
	if err != nil || !strings.HasPrefix(v, "dev-type tun,link-mtu 1500") || strings.Contains(v, "\x00") {
		t.Errorf("DefaultClientOption = %q, %v", v, err)
	}
	if by["DefaultClientOption"].Type != ProtoOptionString || by["Timeout"].Type != ProtoOptionUint32 || by["Enabled"].Type != ProtoOptionBool {
		t.Errorf("types: %+v", opts)
	}
}

func TestDecodeProtoOptionsMalformed(t *testing.T) {
	good := func() rpcapi.ProtoOptions {
		return rpcapi.ProtoOptions{Protocol: "OpenVPN", Name: []string{"A", "B", "C"}, Type: []uint32{1, 2, 3}, Value: [][]byte{[]byte("x\x00"), {1}, {1, 0, 0, 0}}}
	}
	if _, err := DecodeProtoOptions(good()); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	cases := map[string]func(p *rpcapi.ProtoOptions){
		"short Type":         func(p *rpcapi.ProtoOptions) { p.Type = p.Type[:2] },
		"short Value":        func(p *rpcapi.ProtoOptions) { p.Value = p.Value[:2] },
		"short Name":         func(p *rpcapi.ProtoOptions) { p.Name = p.Name[:2] },
		"long Name":          func(p *rpcapi.ProtoOptions) { p.Name = append(p.Name, "D") },
		"bool of 2 bytes":    func(p *rpcapi.ProtoOptions) { p.Value[1] = []byte{1, 0} },
		"bool of 2":          func(p *rpcapi.ProtoOptions) { p.Value[1] = []byte{2} },
		"empty bool":         func(p *rpcapi.ProtoOptions) { p.Value[1] = nil },
		"uint32 of 3 bytes":  func(p *rpcapi.ProtoOptions) { p.Value[2] = []byte{1, 0, 0} },
		"uint32 of 5 bytes":  func(p *rpcapi.ProtoOptions) { p.Value[2] = []byte{1, 0, 0, 0, 0} },
		"string without NUL": func(p *rpcapi.ProtoOptions) { p.Value[0] = []byte("x") },
		"empty string":       func(p *rpcapi.ProtoOptions) { p.Value[0] = nil },
		"NUL before the end": func(p *rpcapi.ProtoOptions) { p.Value[0] = []byte("a\x00b\x00") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := good()
			mutate(&p)
			if _, err := DecodeProtoOptions(p); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v; want ErrMalformed", err)
			}
		})
	}
}

func TestProtoOptionAccessorsCheckType(t *testing.T) {
	s := NewStringOption("S", "x")
	if _, err := s.Bool(); !errors.Is(err, ErrMalformed) {
		t.Errorf("Bool on a string: %v", err)
	}
	if _, err := s.Uint32(); !errors.Is(err, ErrMalformed) {
		t.Errorf("Uint32 on a string: %v", err)
	}
	if _, err := NewBoolOption("B", true).String(); !errors.Is(err, ErrMalformed) {
		t.Errorf("String on a bool: %v", err)
	}
	if _, err := (ProtoOption{Name: "U", Type: 9, Value: []byte{1}}).Bool(); !errors.Is(err, ErrMalformed) {
		t.Errorf("Bool on an unknown type: %v", err)
	}
}

func TestEncodeProtoOptionsRoundTrip(t *testing.T) {
	if got := NewStringOption("x", "x").Value; string(got) != "x\x00" {
		t.Fatalf("NewStringOption value = %q", got)
	}
	in := []ProtoOption{
		NewStringOption("DefaultClientOption", "dev-type tun,tls-client"),
		NewStringOption("ObfuscationMask", ""),
		NewBoolOption("Enabled", true),
		NewBoolOption("Obfuscation", false),
		NewUint32Option("Timeout", 30000),
		NewUint32Option("Max", 0xFFFFFFFF),
	}
	p := EncodeProtoOptions("OpenVPN", in)
	if p.Protocol != "OpenVPN" || len(p.Name) != 6 || len(p.Type) != 6 || len(p.Value) != 6 {
		t.Fatalf("encoded: %+v", p)
	}
	if !reflect.DeepEqual(p.Value[4], []byte{0x30, 0x75, 0, 0}) || !reflect.DeepEqual(p.Value[2], []byte{1}) {
		t.Errorf("wire values: % x, % x", p.Value[4], p.Value[2])
	}
	out, err := DecodeProtoOptions(p)
	if err != nil || !reflect.DeepEqual(out, in) {
		t.Fatalf("round trip: %+v, %v; want %+v", out, err, in)
	}
	if v, err := out[0].String(); err != nil || v != "dev-type tun,tls-client" {
		t.Errorf("String = %q, %v", v, err)
	}
	if v, err := out[5].Uint32(); err != nil || v != 0xFFFFFFFF {
		t.Errorf("Uint32 = %d, %v", v, err)
	}
}

func TestEncodeProtoOptionsEmptyIsNonNil(t *testing.T) {
	p := EncodeProtoOptions("WireGuard", nil)
	if p.Protocol != "WireGuard" || p.Name == nil || p.Type == nil || p.Value == nil {
		t.Fatalf("slices must be non-nil (JSON [] not null): %#v", p)
	}
	if opts, err := DecodeProtoOptions(p); err != nil || len(opts) != 0 {
		t.Fatalf("%v, %v", opts, err)
	}
}

func TestDecodeWgk(t *testing.T) {
	keys, err := DecodeWgk(rpcapi.WgkList{})
	if err != nil || len(keys) != 0 {
		t.Fatalf("empty list: %v, %v", keys, err)
	}
	in := []WireGuardKey{{"k1", "HUB", "alice"}, {"k2", "HUB2", "bob"}}
	l := EncodeWgk(in...)
	if !reflect.DeepEqual(l.Key, []string{"k1", "k2"}) || !reflect.DeepEqual(l.Hub, []string{"HUB", "HUB2"}) || !reflect.DeepEqual(l.User, []string{"alice", "bob"}) {
		t.Fatalf("encoded: %+v", l)
	}
	out, err := DecodeWgk(l)
	if err != nil || !reflect.DeepEqual(out, in) {
		t.Fatalf("round trip: %+v, %v", out, err)
	}
	if e := EncodeWgk(); e.Key == nil || e.Hub == nil || e.User == nil {
		t.Errorf("EncodeWgk() slices must be non-nil: %#v", e)
	}
	for name, l := range map[string]rpcapi.WgkList{
		"short Hub":  {Key: []string{"a", "b"}, Hub: []string{"h"}, User: []string{"u", "v"}},
		"short User": {Key: []string{"a"}, Hub: []string{"h"}, User: nil},
		"short Key":  {Key: nil, Hub: []string{"h"}, User: []string{"u"}},
	} {
		if _, err := DecodeWgk(l); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v; want ErrMalformed", name, err)
		}
	}
}

func TestValidWireGuardKey(t *testing.T) {
	const good = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
	if !ValidWireGuardKey(good) {
		t.Errorf("%q rejected", good)
	}
	// 32 bytes whose standard encoding uses + and /, in URL-safe form.
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = 0xfb
	}
	std := base64.StdEncoding.EncodeToString(raw)
	if !strings.ContainsAny(std, "+/") || !ValidWireGuardKey(std) {
		t.Fatalf("test key %q not usable", std)
	}
	for name, s := range map[string]string{
		"short":         "xyz",
		"31 bytes":      base64.StdEncoding.EncodeToString(raw[:31]),
		"33 bytes":      base64.StdEncoding.EncodeToString(append(raw, 1)),
		"url-safe":      base64.URLEncoding.EncodeToString(raw),
		"empty":         "",
		"no padding":    strings.TrimSuffix(good, "="),
		"whitespace":    good + "\n",
		"non base64":    strings.Repeat("!", 44),
		"trailing bits": "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTJ=",
	} {
		if ValidWireGuardKey(s) {
			t.Errorf("%s: %q accepted", name, s)
		}
	}
}

func TestWireGuardPublicKey(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	got, ok := WireGuardPublicKey(base64.StdEncoding.EncodeToString(priv.Bytes()))
	if !ok || got != want {
		t.Fatalf("WireGuardPublicKey = %q, %v; want %q", got, ok, want)
	}
	for name, s := range map[string]string{
		"not base64": "***",
		"31 bytes":   base64.StdEncoding.EncodeToString(make([]byte, 31)),
		"33 bytes":   base64.StdEncoding.EncodeToString(make([]byte, 33)),
		"empty":      "",
	} {
		if got, ok := WireGuardPublicKey(s); ok || got != "" {
			t.Errorf("%s: = %q, %v; want (\"\", false)", name, got, ok)
		}
	}
}
