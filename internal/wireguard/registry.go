// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package wireguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// registryVersion is the only version of wireguard.json this code reads and
// writes.
const registryVersion = 1

// ErrBroken is wrapped by the errors for a registry that is absent (no path)
// or that is not a valid version 1 file. The panel never overwrites such a
// file.
var ErrBroken = errors.New("wireguard registry is broken")

// Pool is the range of addresses the panel hands out to the clients of a Hub,
// both ends included.
type Pool struct {
	Start netip.Addr `json:"pool_start"`
	End   netip.Addr `json:"pool_end"`
}

// Client is what the panel remembers of a WireGuard client: the Hub and the
// user it belongs to and, if known, the address it was given. It never holds
// a private key or a pre-shared key.
type Client struct {
	Hub     string
	Name    string
	Address netip.Addr
}

// clientJSON is the file form of a Client: the address is omitted when absent
// (omitempty does not work on netip.Addr, a struct).
type clientJSON struct {
	Hub     string `json:"hub"`
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
}

// MarshalJSON implements json.Marshaler.
func (c Client) MarshalJSON() ([]byte, error) {
	j := clientJSON{Hub: c.Hub, Name: c.Name}
	if c.Address.IsValid() {
		j.Address = c.Address.String()
	}
	return json.Marshal(j)
}

// UnmarshalJSON implements json.Unmarshaler. An address that is present must
// be an IPv4 one.
func (c *Client) UnmarshalJSON(data []byte) error {
	var j clientJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return err
	}
	*c = Client{Hub: j.Hub, Name: j.Name}
	if j.Address != "" {
		a, err := netip.ParseAddr(j.Address)
		if err != nil || !a.Is4() {
			return errors.New("client address is not an IPv4 address")
		}
		c.Address = a
	}
	return nil
}

// State is the content of wireguard.json. Hubs is keyed by the lowercase Hub
// name, Clients by the public key of the client.
type State struct {
	Version  int               `json:"version"`
	Endpoint string            `json:"endpoint"`
	Hubs     map[string]Pool   `json:"hubs"`
	Clients  map[string]Client `json:"clients"`
}

// Pool returns the pool of hub (compared without regard to case).
func (s State) Pool(hub string) (Pool, bool) {
	p, ok := s.Hubs[strings.ToLower(hub)]
	return p, ok
}

// SetPool sets the pool of hub.
func (s *State) SetPool(hub string, p Pool) {
	if s.Hubs == nil {
		s.Hubs = map[string]Pool{}
	}
	s.Hubs[strings.ToLower(hub)] = p
}

// ClientsOf returns the clients of hub (compared without regard to case),
// keyed by public key. The map is a copy and never nil.
func (s State) ClientsOf(hub string) map[string]Client {
	out := map[string]Client{}
	for k, c := range s.Clients {
		if strings.EqualFold(c.Hub, hub) {
			out[k] = c
		}
	}
	return out
}

// Registry is the file wireguard.json in the state directory. One Registry per
// server: its mutex is what serializes the read-modify-write of Update.
type Registry struct {
	path string
	mu   sync.Mutex
}

// OpenRegistry returns the registry stored in path. An empty path means there
// is no registry: Load and Update fail with ErrBroken. Nothing is read or
// created here.
func OpenRegistry(path string) *Registry {
	return &Registry{path: path}
}

// Load returns the current state. A missing file is an empty version 1 state;
// the file is not created.
func (r *Registry) Load() (State, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.load()
}

// Update reads the state, calls fn on it and, if fn succeeds, writes it back,
// all under the registry mutex so that concurrent updates are not lost. A
// broken registry is not touched and fn is not called; if fn fails nothing is
// written.
func (r *Registry) Update(fn func(*State) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := r.load()
	if err != nil {
		return err
	}
	if err := fn(&st); err != nil {
		return err
	}
	// What fn made must be something load accepts, or the registry would
	// lock itself. The file on disk is still good, so this is not ErrBroken.
	if err := validate(st); err != nil {
		return fmt.Errorf("wireguard: invalid registry state: %w", err)
	}
	return r.save(st)
}

// validate checks the invariants load relies on: Hubs keys are lowercase,
// every pool is an IPv4 range, every client address that is set is IPv4.
func validate(st State) error {
	for hub, p := range st.Hubs {
		if hub != strings.ToLower(hub) {
			return fmt.Errorf("Hub key %q is not lowercase", hub)
		}
		if !isV4(p.Start) || !isV4(p.End) {
			return fmt.Errorf("pool of Hub %q is not an IPv4 range", hub)
		}
	}
	for _, c := range st.Clients {
		if c.Address.IsValid() && !c.Address.Is4() {
			return errors.New("client address is not an IPv4 address")
		}
	}
	return nil
}

func (r *Registry) load() (State, error) {
	if r.path == "" {
		return State{}, fmt.Errorf("%w: no state directory", ErrBroken)
	}
	data, err := os.ReadFile(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{Version: registryVersion, Hubs: map[string]Pool{}, Clients: map[string]Client{}}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("wireguard: read registry: %w", err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrBroken, err)
	}
	if st.Version != registryVersion {
		return State{}, fmt.Errorf("%w: unsupported version %d", ErrBroken, st.Version)
	}
	if err := validate(st); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrBroken, err)
	}
	if st.Hubs == nil {
		st.Hubs = map[string]Pool{}
	}
	if st.Clients == nil {
		st.Clients = map[string]Client{}
	}
	return st, nil
}

// save atomically writes st (temp file in the same directory + rename, mode
// 0600). The directory is not created: serve creates the state directory at
// startup.
func (r *Registry) save(st State) error {
	st.Version = registryVersion
	if st.Hubs == nil {
		st.Hubs = map[string]Pool{}
	}
	if st.Clients == nil {
		st.Clients = map[string]Client{}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("wireguard: write registry: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(r.path), ".wireguard-*")
	if err != nil {
		return fmt.Errorf("wireguard: write registry: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { tmp.Close(); os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("wireguard: write registry: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("wireguard: write registry: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("wireguard: write registry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("wireguard: write registry: %w", err)
	}
	if err := os.Rename(tmpName, r.path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("wireguard: write registry: %w", err)
	}
	return nil
}
