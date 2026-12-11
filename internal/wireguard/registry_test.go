// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func regPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "wireguard.json")
}

func TestRegistryMissingFile(t *testing.T) {
	path := regPath(t)
	st, err := OpenRegistry(path).Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.Version != 1 || st.Hubs == nil || st.Clients == nil || len(st.Hubs) != 0 || len(st.Clients) != 0 {
		t.Errorf("state = %+v, want version 1 and empty maps", st)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load created the file: %v", err)
	}
}

func TestRegistryUpdateWritesFile(t *testing.T) {
	path := regPath(t)
	r := OpenRegistry(path)
	want := Client{Hub: "HQ", Name: "laptop", Address: netip.MustParseAddr("192.168.30.201")}
	err := r.Update(func(s *State) error {
		s.Endpoint = "vpn.example.com:51820"
		s.SetPool("HQ", Pool{Start: netip.MustParseAddr("192.168.30.200"), End: netip.MustParseAddr("192.168.30.250")})
		s.Clients["PUBKEY="] = want
		s.Clients["NOADDR="] = Client{Hub: "HQ", Name: "phone"}
		return nil
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
		}
	}
	st, err := r.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.Version != 1 || st.Endpoint != "vpn.example.com:51820" {
		t.Errorf("state = %+v", st)
	}
	if !reflect.DeepEqual(st.Clients["PUBKEY="], want) {
		t.Errorf("client = %+v, want %+v", st.Clients["PUBKEY="], want)
	}
	if c := st.Clients["NOADDR="]; c.Address.IsValid() || c.Name != "phone" {
		t.Errorf("client without address = %+v", c)
	}
	if p, ok := st.Pool("hq"); !ok || p.Start.String() != "192.168.30.200" || p.End.String() != "192.168.30.250" {
		t.Errorf("pool = %+v, %v", p, ok)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"pool_start": "192.168.30.200"`, `"pool_end"`, `"address": "192.168.30.201"`, "\n  \"version\": 1"} {
		if !strings.Contains(string(data), s) {
			t.Errorf("file lacks %q:\n%s", s, data)
		}
	}
	if n := strings.Count(string(data), `"address"`); n != 1 {
		t.Errorf("address appears %d times, want 1 (omitted when absent):\n%s", n, data)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "wireguard.json" {
		t.Errorf("directory holds %d entries, want only wireguard.json: %v", len(entries), entries)
	}
}

func TestRegistryBroken(t *testing.T) {
	cases := map[string]string{
		"invalid json":    `{not json`,
		"empty file":      ``,
		"trailing data":   `{"version":1} x`,
		"version 2":       `{"version":2,"hubs":{},"clients":{}}`,
		"version 0":       `{"version":0,"hubs":{},"clients":{}}`,
		"no version":      `{"hubs":{},"clients":{}}`,
		"client v6":       `{"version":1,"clients":{"K":{"hub":"HQ","name":"a","address":"fd00::1"}}}`,
		"client junk":     `{"version":1,"clients":{"K":{"hub":"HQ","name":"a","address":"nope"}}}`,
		"client 4in6":     `{"version":1,"clients":{"K":{"hub":"HQ","name":"a","address":"::ffff:10.0.0.1"}}}`,
		"pool_start v6":   `{"version":1,"hubs":{"hq":{"pool_start":"fd00::1","pool_end":"10.0.0.9"}}}`,
		"pool_end junk":   `{"version":1,"hubs":{"hq":{"pool_start":"10.0.0.1","pool_end":"x"}}}`,
		"pool_start none": `{"version":1,"hubs":{"hq":{"pool_end":"10.0.0.9"}}}`,
		"hub key upper":   `{"version":1,"hubs":{"HQ":{"pool_start":"10.0.0.1","pool_end":"10.0.0.9"}}}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := regPath(t)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			r := OpenRegistry(path)
			if _, err := r.Load(); !errors.Is(err, ErrBroken) {
				t.Errorf("Load error = %v, want ErrBroken", err)
			}
			called := false
			err := r.Update(func(*State) error { called = true; return nil })
			if !errors.Is(err, ErrBroken) {
				t.Errorf("Update error = %v, want ErrBroken", err)
			}
			if called {
				t.Error("Update called fn on a broken registry")
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != content {
				t.Errorf("file changed: %q", got)
			}
		})
	}
}

func TestRegistryMissingMapsAreEmpty(t *testing.T) {
	path := regPath(t)
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := OpenRegistry(path).Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.Hubs == nil || st.Clients == nil {
		t.Errorf("maps = %v, %v, want non-nil", st.Hubs, st.Clients)
	}
}

func TestRegistryUpdateErrorKeepsFile(t *testing.T) {
	path := regPath(t)
	r := OpenRegistry(path)
	if err := r.Update(func(s *State) error { s.Endpoint = "a:1"; return nil }); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err = r.Update(func(s *State) error { s.Endpoint = "changed"; return boom })
	if !errors.Is(err, boom) {
		t.Errorf("error = %v, want boom", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Errorf("file changed:\n%s\n---\n%s", before, after)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("leftover files: %v", entries)
	}
}

func TestRegistryUpdateErrorCreatesNothing(t *testing.T) {
	path := regPath(t)
	boom := errors.New("boom")
	if err := OpenRegistry(path).Update(func(*State) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("error = %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file created: %v", err)
	}
}

func TestRegistryConcurrentUpdates(t *testing.T) {
	path := regPath(t)
	r := OpenRegistry(path)
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- r.Update(func(s *State) error {
				s.Clients[fmt.Sprintf("KEY%02d=", i)] = Client{Hub: "HQ", Name: fmt.Sprintf("c%d", i)}
				return nil
			})
		}()
	}
	// Reads race with the writes.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.Load(); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("error: %v", err)
		}
	}
	st, err := r.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Clients) != n {
		t.Errorf("%d clients, want %d", len(st.Clients), n)
	}
}

func TestStatePoolAndClientsOf(t *testing.T) {
	var s State
	if _, ok := s.Pool("hq"); ok {
		t.Error("Pool on a zero State found something")
	}
	p := Pool{Start: netip.MustParseAddr("10.0.0.1"), End: netip.MustParseAddr("10.0.0.9")}
	s.SetPool("HQ", p) // works on a nil map
	if got, ok := s.Pool("hq"); !ok || got != p {
		t.Errorf("Pool(hq) = %+v, %v", got, ok)
	}
	if got, ok := s.Pool("Hq"); !ok || got != p {
		t.Errorf("Pool(Hq) = %+v, %v", got, ok)
	}
	if _, ok := s.Pool("other"); ok {
		t.Error("Pool(other) found")
	}
	s.Clients = map[string]Client{
		"A": {Hub: "HQ", Name: "a"},
		"B": {Hub: "hq", Name: "b"},
		"C": {Hub: "Branch", Name: "c"},
	}
	got := s.ClientsOf("hq")
	if len(got) != 2 || got["A"].Name != "a" || got["B"].Name != "b" {
		t.Errorf("ClientsOf(hq) = %v", got)
	}
	if got := s.ClientsOf("none"); got == nil || len(got) != 0 {
		t.Errorf("ClientsOf(none) = %v, want empty non-nil map", got)
	}
}

func TestRegistryAbsent(t *testing.T) {
	r := OpenRegistry("")
	if _, err := r.Load(); !errors.Is(err, ErrBroken) {
		t.Errorf("Load error = %v, want ErrBroken", err)
	}
	called := false
	if err := r.Update(func(*State) error { called = true; return nil }); !errors.Is(err, ErrBroken) {
		t.Errorf("Update error = %v, want ErrBroken", err)
	}
	if called {
		t.Error("Update called fn on an absent registry")
	}
}

func TestRegistryUpdateWriteFailure(t *testing.T) {
	// The directory is not created by the registry.
	path := filepath.Join(t.TempDir(), "missing", "wireguard.json")
	err := OpenRegistry(path).Update(func(*State) error { return nil })
	if err == nil {
		t.Fatal("Update succeeded in a missing directory")
	}
	if errors.Is(err, ErrBroken) {
		t.Errorf("a write failure is not a broken file: %v", err)
	}
}

func TestRegistryUpdateRejectsInvalidState(t *testing.T) {
	v4 := netip.MustParseAddr("10.0.0.1")
	cases := map[string]func(*State) error{
		"zero pool": func(s *State) error { s.SetPool("HQ", Pool{}); return nil },
		"v6 pool end": func(s *State) error {
			s.SetPool("HQ", Pool{Start: v4, End: netip.MustParseAddr("fd00::1")})
			return nil
		},
		"v6 client": func(s *State) error {
			s.Clients["K="] = Client{Hub: "HQ", Name: "a", Address: netip.MustParseAddr("fd00::1")}
			return nil
		},
		"uppercase hub key": func(s *State) error {
			s.Hubs["HQ"] = Pool{Start: v4, End: v4}
			return nil
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			path := regPath(t)
			r := OpenRegistry(path)
			if err := r.Update(func(s *State) error { s.Endpoint = "a:1"; return nil }); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			err = r.Update(fn)
			if err == nil {
				t.Fatal("Update accepted an invalid state")
			}
			if errors.Is(err, ErrBroken) {
				t.Errorf("error = %v: the file on disk is good, not broken", err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(before) != string(after) {
				t.Errorf("file changed:\n%s\n---\n%s", before, after)
			}
			if _, err := r.Load(); err != nil {
				t.Errorf("registry no longer loads: %v", err)
			}
			if err := r.Update(func(s *State) error { s.Endpoint = "b:2"; return nil }); err != nil {
				t.Errorf("registry no longer updates: %v", err)
			}
			if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
				t.Errorf("leftover files: %v", entries)
			}
		})
	}
}
