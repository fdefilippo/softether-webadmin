// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// ErrMalformed reports an RPC answer whose parallel arrays or values do not
// have the shape SoftEther's own encoder produces.
var ErrMalformed = errors.New("softether: malformed response")

// Option types of Get/SetProtoOptions (PROTO_OPTION_STRING, PROTO_OPTION_BOOL
// and PROTO_OPTION_UINT32 in Cedar/Admin.c).
const (
	ProtoOptionString uint32 = 1
	ProtoOptionBool   uint32 = 2
	ProtoOptionUint32 uint32 = 3
)

// ProtoOption is one protocol option as it travels on the wire: Value holds
// the raw bytes of the typed value (a NUL-terminated string, one byte for a
// bool, four little-endian bytes for a uint32).
type ProtoOption struct {
	Name  string
	Type  uint32
	Value []byte
}

func (o ProtoOption) malformed(want string) error {
	return fmt.Errorf("%w: option %q (type %d, %d bytes) is not a valid %s", ErrMalformed, o.Name, o.Type, len(o.Value), want)
}

// Bool returns the value of a bool option: one byte, 0 or 1.
func (o ProtoOption) Bool() (bool, error) {
	if o.Type != ProtoOptionBool || len(o.Value) != 1 || o.Value[0] > 1 {
		return false, o.malformed("bool")
	}
	return o.Value[0] == 1, nil
}

// Uint32 returns the value of a uint32 option: four bytes, little endian.
func (o ProtoOption) Uint32() (uint32, error) {
	if o.Type != ProtoOptionUint32 || len(o.Value) != 4 {
		return 0, o.malformed("uint32")
	}
	return binary.LittleEndian.Uint32(o.Value), nil
}

// String returns the value of a string option without its terminating NUL.
// The value must end in exactly one NUL and contain no other.
func (o ProtoOption) String() (string, error) {
	n := len(o.Value)
	if o.Type != ProtoOptionString || n == 0 || o.Value[n-1] != 0 || slices.Contains(o.Value[:n-1], 0) {
		return "", o.malformed("string")
	}
	return string(o.Value[:n-1]), nil
}

// NewBoolOption builds a bool option.
func NewBoolOption(name string, v bool) ProtoOption {
	b := byte(0)
	if v {
		b = 1
	}
	return ProtoOption{Name: name, Type: ProtoOptionBool, Value: []byte{b}}
}

// NewUint32Option builds a uint32 option.
func NewUint32Option(name string, v uint32) ProtoOption {
	return ProtoOption{Name: name, Type: ProtoOptionUint32, Value: binary.LittleEndian.AppendUint32(nil, v)}
}

// NewStringOption builds a string option, appending the terminating NUL.
func NewStringOption(name, v string) ProtoOption {
	return ProtoOption{Name: name, Type: ProtoOptionString, Value: append([]byte(v), 0)}
}

// DecodeProtoOptions turns the parallel arrays of an RPC answer into options.
// The arrays must have the same length and every value of a known type must be
// well formed. Options of an unknown type are kept, so that a newer server does
// not break the page; their accessors return ErrMalformed.
func DecodeProtoOptions(p rpcapi.ProtoOptions) ([]ProtoOption, error) {
	n := len(p.Name)
	if len(p.Type) != n || len(p.Value) != n {
		return nil, fmt.Errorf("%w: %d names, %d types, %d values", ErrMalformed, n, len(p.Type), len(p.Value))
	}
	opts := make([]ProtoOption, 0, n)
	for i := range n {
		o := ProtoOption{Name: p.Name[i], Type: p.Type[i], Value: slices.Clone(p.Value[i])}
		var err error
		switch o.Type {
		case ProtoOptionString:
			_, err = o.String()
		case ProtoOptionBool:
			_, err = o.Bool()
		case ProtoOptionUint32:
			_, err = o.Uint32()
		}
		if err != nil {
			return nil, err
		}
		opts = append(opts, o)
	}
	return opts, nil
}

// EncodeProtoOptions builds the request for SetProtoOptions. The slices are
// never nil, so they marshal as [] rather than null.
func EncodeProtoOptions(protocol string, opts []ProtoOption) rpcapi.ProtoOptions {
	p := rpcapi.ProtoOptions{
		Protocol: protocol,
		Name:     make([]string, 0, len(opts)),
		Type:     make([]uint32, 0, len(opts)),
		Value:    make([][]byte, 0, len(opts)),
	}
	for _, o := range opts {
		p.Name = append(p.Name, o.Name)
		p.Type = append(p.Type, o.Type)
		p.Value = append(p.Value, o.Value)
	}
	return p
}

// WireGuardKey is the public key of one WireGuard client, bound to a Hub and a
// user.
type WireGuardKey struct{ Key, Hub, User string }

// DecodeWgk turns the parallel arrays of EnumWgk into keys. An empty answer
// (the server replies {} when there are no keys) is an empty list.
func DecodeWgk(l rpcapi.WgkList) ([]WireGuardKey, error) {
	n := len(l.Key)
	if len(l.Hub) != n || len(l.User) != n {
		return nil, fmt.Errorf("%w: %d keys, %d hubs, %d users", ErrMalformed, n, len(l.Hub), len(l.User))
	}
	keys := make([]WireGuardKey, 0, n)
	for i := range n {
		keys = append(keys, WireGuardKey{Key: l.Key[i], Hub: l.Hub[i], User: l.User[i]})
	}
	return keys, nil
}

// EncodeWgk builds the request for AddWgk and DeleteWgk. The slices are never
// nil.
func EncodeWgk(keys ...WireGuardKey) rpcapi.WgkList {
	l := rpcapi.WgkList{
		Key:  make([]string, 0, len(keys)),
		Hub:  make([]string, 0, len(keys)),
		User: make([]string, 0, len(keys)),
	}
	for _, k := range keys {
		l.Key = append(l.Key, k.Key)
		l.Hub = append(l.Hub, k.Hub)
		l.User = append(l.User, k.User)
	}
	return l
}

// decodeWireGuardKey decodes standard, padded, canonical base64 of exactly 32
// bytes, the form `wg genkey` and `wg pubkey` print.
func decodeWireGuardKey(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	// The decoder skips CR and LF; comparing with the canonical encoding
	// rejects them.
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// ValidWireGuardKey reports whether s is a WireGuard key: 32 bytes in standard,
// padded base64. The server does not check this itself.
func ValidWireGuardKey(s string) bool {
	_, ok := decodeWireGuardKey(s)
	return ok
}

// WireGuardPublicKey derives the public key (Curve25519) from a base64 private
// key. It returns ("", false) when privateB64 is not a valid key.
func WireGuardPublicKey(privateB64 string) (string, bool) {
	b, ok := decodeWireGuardKey(privateB64)
	if !ok {
		return "", false
	}
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), true
}
