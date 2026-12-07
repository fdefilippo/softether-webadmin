// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// jsonTags returns the set of JSON field names declared by the exported
// fields of struct type t.
func jsonTags(t reflect.Type) map[string]bool {
	tags := make(map[string]bool)
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			tags[name] = true
		}
	}
	return tags
}

// missingKeys lists, sorted, the keys of raw that are not JSON tags of t.
func missingKeys(raw map[string]any, t reflect.Type) []string {
	tags := jsonTags(t)
	var missing []string
	for key := range raw {
		if !tags[key] {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	return missing
}

// differingKeys lists, sorted, the keys whose value differs between a and b.
// It never returns values: the certificate pair carries the private key.
func differingKeys(a, b map[string]any) []string {
	var keys []string
	for key, av := range a {
		if bv, ok := b[key]; !ok || !reflect.DeepEqual(av, bv) {
			keys = append(keys, key)
		}
	}
	for key := range b {
		if _, ok := a[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

// typedRoundTrip reads a value through get, writes it back through set, reads
// it again and reports whether the two reads are deeply equal.
func typedRoundTrip[T any](
	t *testing.T, cred rpc.Credential,
	get func(context.Context, rpc.Credential) (T, error),
	set func(context.Context, rpc.Credential, T) (T, error),
) bool {
	t.Helper()
	read := func() T {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		v, err := get(ctx, cred)
		if err != nil {
			t.Fatalf("typed read: %v", err)
		}
		return v
	}
	before := read()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := set(ctx, cred, before); err != nil {
		t.Fatalf("typed write: %v", err)
	}
	return reflect.DeepEqual(before, read())
}

// TestRealSetMethodsPreserveFields is the field-preservation check of design
// 5.5 for SetServerCipher and SetServerCert, against the real server. Each
// method is checked at three levels:
//
//  1. raw JSON: Get, Set with the map exactly as read, Get again; the two
//     maps must be identical, so nothing the server returns is lost or
//     altered by writing it back;
//  2. type coverage: every key the server returns is a JSON tag of the rpcapi
//     type, otherwise the typed client would silently drop it on write (the
//     fix is an entry in internal/rpcapi/gen/extra.json);
//  3. typed round trip: the same sequence through the rpcapi methods, compared
//     with reflect.DeepEqual.
//
// The certificate pair holds the private key: it stays in memory and the
// failure messages name keys, never values.
func TestRealSetMethodsPreserveFields(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	d := newDaemon(t, apiURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	// The daemon's probe pinned the certificate by trust on first use; this
	// client verifies against that pin and never trusts anything new.
	client := rpc.NewClient(apiURL, d.pins, false)
	api := rpcapi.New(client)
	cred := rpc.Credential{Password: adminPassword}
	pinned, ok, err := d.pins.Load()
	if err != nil || !ok {
		t.Fatalf("pin = %q, %v, %v", pinned, ok, err)
	}

	call := func(method string, params any) map[string]any {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out := map[string]any{}
		if err := client.Call(ctx, cred, method, params, &out); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return out
	}
	timeout := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 30*time.Second)
	}

	cases := []struct {
		name     string
		get, set string
		typ      reflect.Type
		// typed reads through the rpcapi method, writes the value back and
		// reads again; it reports whether the two reads are deeply equal.
		typed func(t *testing.T) bool
	}{
		{
			name: "cipher", get: "GetServerCipher", set: "SetServerCipher", typ: reflect.TypeOf(rpcapi.Str{}),
			typed: func(t *testing.T) bool {
				return typedRoundTrip(t, cred, api.GetServerCipher, api.SetServerCipher)
			},
		},
		{
			name: "certificate", get: "GetServerCert", set: "SetServerCert", typ: reflect.TypeOf(rpcapi.KeyPair{}),
			typed: func(t *testing.T) bool {
				return typedRoundTrip(t, cred, api.GetServerCert, api.SetServerCert)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Level 1: raw JSON round trip.
			before := call(tc.get, nil)
			keys := make([]string, 0, len(before))
			for key := range before {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			t.Logf("%s returns keys %v", tc.get, keys)
			if _, hasChain := before["Chain_bin"]; tc.name == "certificate" && !hasChain {
				t.Logf("LIMIT: this server does not return Chain_bin from %s, so chain preservation is not verified", tc.get)
			}
			setResult := call(tc.set, before)
			after := call(tc.get, nil)
			if diff := differingKeys(before, after); len(diff) > 0 {
				t.Errorf("%s then %s changed keys %v", tc.set, tc.get, diff)
			}

			// Level 2: every key seen on the wire is known to the typed client.
			if missing := missingKeys(before, tc.typ); len(missing) > 0 {
				t.Errorf("%s returned keys absent from rpcapi.%s: %v; add them to internal/rpcapi/gen/extra.json and run go generate ./...", tc.get, tc.typ.Name(), missing)
			}
			if missing := missingKeys(setResult, tc.typ); len(missing) > 0 {
				t.Errorf("%s answered with keys absent from rpcapi.%s: %v; add them to internal/rpcapi/gen/extra.json and run go generate ./...", tc.set, tc.typ.Name(), missing)
			}

			// Level 3: typed round trip.
			if !tc.typed(t) {
				t.Errorf("typed %s then %s changed the value (fields differ)", tc.set, tc.get)
			}
		})
	}

	// Writing the identical certificate back must not change what the server
	// presents, so the pinned client keeps working.
	ctx, cancel := timeout()
	defer cancel()
	got, err := rpc.TrustServerCert(ctx, apiURL, d.pins, pinned)
	if err != nil || got != pinned {
		t.Fatalf("presented fingerprint after SetServerCert = %q, %v; want unchanged pin %q", got, err, pinned)
	}
	if page := d.do("GET", "/dashboard", nil); page.Code != 200 {
		t.Fatalf("dashboard after SetServerCert = %d", page.Code)
	}
}
