// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// FakeBridge is a Local Bridge as the fake server registered it, the names
// spelled as they were sent.
type FakeBridge struct {
	Hub, Device string
	Tap         bool
}

// bridgeEntry is a registered bridge and the number of EnumLocalBridge calls
// that still report it as not active (SetBridgeStartDelay).
type bridgeEntry struct {
	FakeBridge
	pending int
}

type capEntry struct {
	name  string
	value uint32
}

// bridgeState is what the Local Bridge methods work on. The zero value is not
// usable: see initBridges.
type bridgeState struct {
	list        []bridgeEntry
	unsupported bool
	listed      []string // what EnumEthernet lists
	hidden      []string // adapters that exist, but EnumEthernet does not list (spec 3.9)
	caps        []capEntry
	startDelay  int
}

// initBridges sets the defaults of a server with working Local Bridge support
// and two adapters.
func (s *bridgeState) initBridges() {
	s.listed = []string{"eth0", "eth1"}
	s.caps = []capEntry{
		{"b_local_bridge", 1}, {"b_tap_supported", 1}, {"b_is_in_vm", 0},
		{"b_support_check_mac", 1}, {"b_support_check_tcp_state", 1}, {"b_support_ex_acl", 1},
		{"b_support_redirect_url_acl", 1}, {"b_support_acl_group", 1},
		{"i_max_access_lists", 32768},
		{"b_support_securenat", 1}, {"b_suppport_push_route", 1}, {"b_suppport_push_route_config", 1},
		{"i_max_secnat_tables", 4096}, {"b_support_syslog", 1},
	}
}

// Bridges returns a copy of the Local Bridges, in registration order.
func (f *FakeServer) Bridges() []FakeBridge {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]FakeBridge, len(f.br.list))
	for i, e := range f.br.list {
		out[i] = e.FakeBridge
	}
	return out
}

// AddBridgeRaw registers a bridge without any check and without a start delay,
// as vpncmd could have: an orphan, a Hub spelled otherwise, an ambiguous entry.
func (f *FakeServer) AddBridgeRaw(b FakeBridge) {
	f.mu.Lock()
	f.br.list = append(f.br.list, bridgeEntry{FakeBridge: b})
	f.mu.Unlock()
}

// SetBridgeSupported sets whether the server can use Local Bridges at all (it
// can by default). Without support GetBridgeSupport says so, EnumEthernet is
// empty, EnumLocalBridge and AddLocalBridge answer 84 and GetCaps reports
// b_local_bridge 0 (spec 3.2).
func (f *FakeServer) SetBridgeSupported(ok bool) {
	f.mu.Lock()
	f.br.unsupported = !ok
	f.mu.Unlock()
}

// SetEthernet replaces the adapters EnumEthernet lists; the default is eth0 and
// eth1. A physical bridge works on a listed or a hidden adapter only.
func (f *FakeServer) SetEthernet(listed ...string) {
	f.mu.Lock()
	f.br.listed = slices.Clone(listed)
	f.mu.Unlock()
}

// SetHiddenEthernet replaces the adapters that exist and work, but that
// EnumEthernet does not list (spec 3.9).
func (f *FakeServer) SetHiddenEthernet(names ...string) {
	f.mu.Lock()
	f.br.hidden = slices.Clone(names)
	f.mu.Unlock()
}

// SetCaps sets one value of GetCaps. The defaults are b_local_bridge 1,
// b_tap_supported 1 and b_is_in_vm 0, the five Access List capabilities
// (b_support_check_mac, b_support_check_tcp_state, b_support_ex_acl,
// b_support_redirect_url_acl, b_support_acl_group) 1 and i_max_access_lists
// 32768, and the SecureNAT ones: b_support_securenat, b_suppport_push_route and
// b_suppport_push_route_config 1 (the server spells them with three p) and
// i_max_secnat_tables 4096, and b_support_syslog 1; a server without Local Bridge support
// reports b_local_bridge 0 whatever is set.
func (f *FakeServer) SetCaps(name string, v uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := slices.IndexFunc(f.br.caps, func(c capEntry) bool { return c.name == name }); i >= 0 {
		f.br.caps[i].value = v
		return
	}
	f.br.caps = append(f.br.caps, capEntry{name, v})
}

// SetBridgeStartDelay makes a bridge added by AddLocalBridge from now on show
// as online and not active in the first enums calls of EnumLocalBridge (spec
// 3.19: a real bridge takes about half a second to start). The default is 0.
func (f *FakeServer) SetBridgeStartDelay(enums int) {
	f.mu.Lock()
	f.br.startDelay = enums
	f.mu.Unlock()
}

// bridgeErr is the SoftEther error a Local Bridge method answers with.
type bridgeErr struct {
	code int
	msg  string
}

var (
	errBridgeParams       = &bridgeErr{1, "invalid parameters"}
	errBridgeNotFound     = &bridgeErr{29, "object not found"}
	errBridgeInvalid      = &bridgeErr{38, "invalid parameter"}
	errBridgeNotSupported = &bridgeErr{84, "Local Bridge cannot be used by the destination VPN Server"}
)

// asciiEq compares two names like StrCmpi: ASCII letters fold, anything else
// must match byte for byte.
func asciiEq(a, b string) bool {
	return asciiLower(a) == asciiLower(b)
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// sameBridgeName reports whether b is registered for the Hub and the adapter.
func sameBridgeName(b FakeBridge, hub, dev string) bool {
	return asciiEq(b.Hub, hub) && asciiEq(b.Device, dev)
}

// tapInterface is the Linux interface a TAP bridge creates (spec 3.10, 3.16):
// "tap_", the name without spaces at either end and in lowercase, cut to 15
// bytes. This mirrors the server, not internal/softether, which imports this
// package in its tests.
func tapInterface(name string) string {
	s := "tap_" + asciiLower(strings.Trim(name, " "))
	if len(s) > 15 {
		s = s[:15]
	}
	return s
}

// validTapName reports whether the name is made of [A-Za-z0-9_.-] only and not
// empty: what the interface creation accepts in practice (spec 3.3).
func validTapName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// bridgeOnline reports whether the Hub of the bridge exists, is online and is
// not a dynamic Hub of a cluster (spec 3.6, 3.13). f.mu is held.
func (f *FakeServer) bridgeOnline(b FakeBridge) bool {
	return f.hubUp(b.Hub)
}

// bridgeActive reports whether the bridge at index i of the list works, the
// start delay aside. f.mu is held.
func (f *FakeServer) bridgeActive(i int) bool {
	b := f.br.list[i].FakeBridge
	if !f.bridgeOnline(b) {
		return false
	}
	if !b.Tap {
		return slices.Contains(f.br.listed, b.Device) || slices.Contains(f.br.hidden, b.Device)
	}
	if !validTapName(b.Device) {
		return false
	}
	// The first TAP bridge to map to an interface keeps it (spec 3.16).
	iface := tapInterface(b.Device)
	for _, e := range f.br.list[:i] {
		if e.Tap && tapInterface(e.Device) == iface {
			return false
		}
	}
	return true
}

// capsList builds the GetCaps reply. f.mu is held.
func (f *FakeServer) capsList() rpcapi.Capslist {
	out := rpcapi.Capslist{CapsList: []rpcapi.Caps{}}
	// The capabilities of the Internet services follow the state (see
	// internet.go); a value set with SetCaps can only turn them off.
	caps := slices.DeleteFunc(slices.Clone(f.br.caps), func(c capEntry) bool {
		return strings.HasPrefix(c.name, "b_support_ddns") || c.name == "b_support_azure" || c.name == "b_support_special_listener"
	})
	for _, c := range append(caps, f.internetCaps()...) {
		if c.name == "b_local_bridge" && f.br.unsupported {
			c.value = 0
		}
		out.CapsList = append(out.CapsList, rpcapi.Caps{CapsName: c.name, CapsValue: c.value})
	}
	return out
}

// bridgeCall answers one of the six Local Bridge methods and GetCaps; the
// permissions are not modelled. f.mu is held.
func (f *FakeServer) bridgeCall(req request) (any, *bridgeErr) {
	switch req.Method {
	case "GetBridgeSupport":
		return rpcapi.BridgeSupport{IsBridgeSupportedOs: !f.br.unsupported}, nil
	case "GetCaps":
		return f.capsList(), nil
	case "EnumEthernet":
		list := []rpcapi.EnumEthItem{}
		if !f.br.unsupported {
			for _, n := range f.br.listed {
				list = append(list, rpcapi.EnumEthItem{DeviceName: n})
			}
		}
		return omitEmpty(map[string]any{"EthList": list}), nil
	case "EnumLocalBridge":
		if f.br.unsupported {
			return nil, errBridgeNotSupported
		}
		rows := []rpcapi.LocalBridge{}
		for i := range f.br.list {
			e := &f.br.list[i]
			active := f.bridgeActive(i) && e.pending == 0
			if e.pending > 0 {
				e.pending--
			}
			rows = append(rows, rpcapi.LocalBridge{
				DeviceName: e.Device, HubNameLB: e.Hub, TapMode: e.Tap,
				Online: f.bridgeOnline(e.FakeBridge), Active: active,
			})
		}
		return omitEmpty(map[string]any{"LocalBridgeList": rows}), nil
	case "AddLocalBridge":
		var p rpcapi.LocalBridge
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errBridgeParams
		}
		if f.br.unsupported {
			return nil, errBridgeNotSupported
		}
		if p.DeviceName == "" || p.HubNameLB == "" {
			return nil, errBridgeInvalid
		}
		// An entry equal to an existing one is accepted and ignored (spec 3.4).
		if !slices.ContainsFunc(f.br.list, func(e bridgeEntry) bool {
			return sameBridgeName(e.FakeBridge, p.HubNameLB, p.DeviceName) && e.Tap == p.TapMode
		}) {
			f.br.list = append(f.br.list, bridgeEntry{
				FakeBridge: FakeBridge{Hub: p.HubNameLB, Device: p.DeviceName, Tap: p.TapMode},
				pending:    f.br.startDelay,
			})
		}
		return p, nil
	case "DeleteLocalBridge":
		var p rpcapi.LocalBridge
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errBridgeParams
		}
		// The type is ignored and the first entry goes (spec 3.5); the support
		// is not checked (spec 3.2).
		i := slices.IndexFunc(f.br.list, func(e bridgeEntry) bool {
			return sameBridgeName(e.FakeBridge, p.HubNameLB, p.DeviceName)
		})
		if i < 0 {
			return nil, errBridgeNotFound
		}
		f.br.list = slices.Delete(f.br.list, i, i+1)
		return p, nil
	}
	return nil, errBridgeParams
}
