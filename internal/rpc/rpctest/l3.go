// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"encoding/binary"
	"encoding/json"
	"math/bits"
	"net/netip"
	"slices"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// FakeL3If is a Virtual Layer 3 Switch interface as the fake server registered
// it: the Hub spelled as it was sent, the addresses in dotted form.
type FakeL3If struct{ Hub, IP, Mask string }

// FakeL3Route is a routing table entry of a Virtual Layer 3 Switch.
type FakeL3Route struct {
	Network, Mask, Gateway string
	Metric                 uint32
}

// FakeL3Switch is a Virtual Layer 3 Switch as registered. Active is the flag
// the administrator set; whether it operates (Online) is worked out when it is
// read, from the Hubs of its interfaces.
type FakeL3Switch struct {
	Name   string
	Active bool
	Ifs    []FakeL3If
	Routes []FakeL3Route
}

// l3State is what the Virtual Layer 3 Switch methods work on. The zero value
// is ready to use.
type l3State struct {
	list []FakeL3Switch
}

// L3Switches returns a deep copy of the Virtual Layer 3 Switches, in the order
// of their names compared without regard to case.
func (f *FakeServer) L3Switches() []FakeL3Switch {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]FakeL3Switch, len(f.l3.list))
	for i, s := range f.l3.list {
		s.Ifs, s.Routes = slices.Clone(s.Ifs), slices.Clone(s.Routes)
		out[i] = s
	}
	sortL3Switches(out)
	return out
}

// AddL3SwitchRaw registers a switch without any check, as vpncmd or an old
// configuration could have: any name, Hubs spelled otherwise or empty, a switch
// already started.
func (f *FakeServer) AddL3SwitchRaw(sw FakeL3Switch) {
	sw.Ifs, sw.Routes = slices.Clone(sw.Ifs), slices.Clone(sw.Routes)
	f.mu.Lock()
	f.l3.list = append(f.l3.list, sw)
	f.mu.Unlock()
}

// l3Err is the SoftEther error a Virtual Layer 3 Switch method answers with.
type l3Err struct {
	code int
	msg  string
}

var (
	errL3Params    = &l3Err{1, "invalid parameters"}
	errL3Invalid   = &l3Err{38, "invalid parameter"}
	errL3Exists    = &l3Err{92, "switch exists"}
	errL3NotFound  = &l3Err{93, "switch not found"}
	errL3IfAdd     = &l3Err{95, "cannot add the interface"}
	errL3IfDel     = &l3Err{96, "cannot delete the interface"}
	errL3IfExists  = &l3Err{97, "interface exists"}
	errL3TableAdd  = &l3Err{98, "cannot add the routing table entry"}
	errL3TableDel  = &l3Err{99, "cannot delete the routing table entry"}
	errL3CantStart = &l3Err{102, "cannot start the switch"}
)

// isSafeStr mirrors SoftEther's IsSafeStr: letters, digits, space and
// ( ) - _ # % & . only, no space at either end. The empty string passes.
func isSafeStr(s string) bool {
	for _, c := range []byte(s) {
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte(" ()-_#%&.", c) >= 0
		if !ok {
			return false
		}
	}
	return s == "" || (s[0] != ' ' && s[len(s)-1] != ' ')
}

// l3IP parses a dotted IPv4 address the way the server does, leniently: what is
// not an IPv4 address reads as 0.0.0.0. The value is in host order, so the
// usual bit operations on masks work.
func l3IP(s string) uint32 {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return 0
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// l3Dotted formats a host order IPv4 address.
func l3Dotted(v uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b).String()
}

// l3LE is the order the real server sorts addresses in: the four bytes read as
// a little endian integer, which is not the dotted order.
func l3LE(s string) uint32 { return bits.ReverseBytes32(l3IP(s)) }

// l3IsMask reports whether m is a contiguous subnet mask (0.0.0.0 included).
func l3IsMask(m uint32) bool { return ^m&(^m+1) == 0 }

// sameAs compares like the server: all four fields, addresses by value.
func (r FakeL3Route) sameAs(o FakeL3Route) bool {
	return l3IP(r.Network) == l3IP(o.Network) && l3IP(r.Mask) == l3IP(o.Mask) &&
		l3IP(r.Gateway) == l3IP(o.Gateway) && r.Metric == o.Metric
}

func sortL3Switches(l []FakeL3Switch) {
	slices.SortStableFunc(l, func(a, b FakeL3Switch) int { return strings.Compare(asciiLower(a.Name), asciiLower(b.Name)) })
}

// hubUp reports whether the Hub exists, is online and is not a dynamic Hub of a
// cluster. f.mu is held.
func (f *FakeServer) hubUp(name string) bool {
	i := f.hubIndex(name)
	return i >= 0 && f.hubs[i].Online && f.hubs[i].Type != rpcapi.HubTypeFarmDynamic
}

// l3Online reports whether the switch operates: started, with an interface at
// least, and every interface Hub up. f.mu is held.
func (f *FakeServer) l3Online(s FakeL3Switch) bool {
	if !s.Active || len(s.Ifs) == 0 {
		return false
	}
	for _, i := range s.Ifs {
		if !f.hubUp(i.Hub) {
			return false
		}
	}
	return true
}

// l3Find returns the index of the switch called name, without regard to case,
// or -1. f.mu is held.
func (f *FakeServer) l3Find(name string) int {
	return slices.IndexFunc(f.l3.list, func(s FakeL3Switch) bool { return asciiEq(s.Name, name) })
}

// l3Call answers one of the eleven Virtual Layer 3 Switch methods; the
// permissions are not modelled. f.mu is held.
func (f *FakeServer) l3Call(req request) (any, *l3Err) {
	var name string
	switch req.Method {
	case "EnumL3Switch":
		items := []rpcapi.EnumL3SwItem{}
		sorted := slices.Clone(f.l3.list)
		sortL3Switches(sorted)
		for _, s := range sorted {
			items = append(items, rpcapi.EnumL3SwItem{
				Name: s.Name, NumInterfaces: uint32(len(s.Ifs)), NumTables: uint32(len(s.Routes)),
				Active: s.Active, Online: f.l3Online(s),
			})
		}
		return omitEmpty(map[string]any{"L3SWList": items}), nil
	case "AddL3Switch", "DelL3Switch", "StartL3Switch", "StopL3Switch":
		var p rpcapi.L3Sw
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errL3Params
		}
		return p, f.l3Switch(req.Method, p.Name)
	case "AddL3If", "DelL3If":
		var p rpcapi.L3If
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errL3Params
		}
		return p, f.l3Interface(req.Method == "AddL3If", p)
	case "AddL3Table", "DelL3Table":
		var p rpcapi.L3Table
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errL3Params
		}
		return p, f.l3Route(req.Method == "AddL3Table", p)
	case "EnumL3If", "EnumL3Table":
		var p rpcapi.EnumL3If
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errL3Params
		}
		name = p.Name
	default:
		return nil, errL3Params
	}
	if req.Method == "EnumL3Table" && name == "" {
		return nil, errL3Invalid
	}
	i := f.l3Find(name)
	if i < 0 {
		return nil, errL3NotFound
	}
	// The rows do not carry the switch name, only the envelope does.
	s := f.l3.list[i]
	if req.Method == "EnumL3If" {
		ifs := slices.Clone(s.Ifs)
		slices.SortStableFunc(ifs, func(a, b FakeL3If) int { return strings.Compare(asciiLower(a.Hub), asciiLower(b.Hub)) })
		type row struct {
			Hub  string `json:"HubName_str"`
			IP   string `json:"IpAddress_ip"`
			Mask string `json:"SubnetMask_ip"`
		}
		rows := []row{}
		for _, e := range ifs {
			rows = append(rows, row{e.Hub, e.IP, e.Mask})
		}
		return omitEmpty(map[string]any{"Name_str": name, "L3IFList": rows}), nil
	}
	routes := slices.Clone(s.Routes)
	slices.SortStableFunc(routes, func(a, b FakeL3Route) int {
		for _, d := range [...][2]uint32{{l3LE(a.Network), l3LE(b.Network)}, {l3LE(a.Mask), l3LE(b.Mask)}, {l3LE(a.Gateway), l3LE(b.Gateway)}, {a.Metric, b.Metric}} {
			if d[0] != d[1] {
				if d[0] < d[1] {
					return -1
				}
				return 1
			}
		}
		return 0
	})
	type row struct {
		Network string `json:"NetworkAddress_ip"`
		Mask    string `json:"SubnetMask_ip"`
		Gateway string `json:"GatewayAddress_ip"`
		Metric  uint32 `json:"Metric_u32"`
	}
	rows := []row{}
	for _, r := range routes {
		rows = append(rows, row{r.Network, r.Mask, r.Gateway, r.Metric})
	}
	return omitEmpty(map[string]any{"Name_str": name, "L3Table": rows}), nil
}

// l3Switch applies Add, Del, Start or Stop of a switch. f.mu is held.
func (f *FakeServer) l3Switch(method, name string) *l3Err {
	if method == "AddL3Switch" {
		if name == "" || !isSafeStr(name) {
			return errL3Invalid
		}
		if f.l3Find(name) >= 0 {
			return errL3Exists
		}
		f.l3.list = append(f.l3.list, FakeL3Switch{Name: name})
		return nil
	}
	if name == "" {
		return errL3Invalid
	}
	i := f.l3Find(name)
	if i < 0 {
		return errL3NotFound
	}
	s := &f.l3.list[i]
	switch method {
	case "DelL3Switch":
		f.l3.list = slices.Delete(f.l3.list, i, i+1)
	case "StartL3Switch":
		if len(s.Ifs) == 0 {
			return errL3CantStart
		}
		s.Active = true // already started is not an error
	case "StopL3Switch":
		s.Active = false
	}
	return nil
}

// l3Interface applies AddL3If or DelL3If. f.mu is held.
func (f *FakeServer) l3Interface(add bool, p rpcapi.L3If) *l3Err {
	if add {
		ip, mask := l3IP(p.IpAddress), l3IP(p.SubnetMask)
		if ip == 0 || ip == 0xffffffff || !l3IsMask(mask) || ip&^mask == 0 {
			return errL3Invalid
		}
	}
	i := f.l3Find(p.Name)
	if i < 0 {
		return errL3NotFound
	}
	s := &f.l3.list[i]
	at := slices.IndexFunc(s.Ifs, func(e FakeL3If) bool { return asciiEq(e.Hub, p.HubName) })
	if !add {
		if s.Active || at < 0 {
			return errL3IfDel
		}
		s.Ifs = slices.Delete(s.Ifs, at, at+1)
		return nil
	}
	if at >= 0 {
		return errL3IfExists // before the started check
	}
	if s.Active || !isSafeStr(p.HubName) {
		return errL3IfAdd
	}
	s.Ifs = append(s.Ifs, FakeL3If{Hub: p.HubName, IP: l3Dotted(l3IP(p.IpAddress)), Mask: l3Dotted(l3IP(p.SubnetMask))})
	return nil
}

// l3Route applies AddL3Table or DelL3Table. f.mu is held.
func (f *FakeServer) l3Route(add bool, p rpcapi.L3Table) *l3Err {
	net, mask, gw := l3IP(p.NetworkAddress), l3IP(p.SubnetMask), l3IP(p.GatewayAddress)
	if add && (!l3IsMask(mask) || net&^mask != 0 || gw == 0 || gw == 0xffffffff) {
		return errL3Invalid
	}
	i := f.l3Find(p.Name)
	if i < 0 {
		return errL3NotFound
	}
	s := &f.l3.list[i]
	r := FakeL3Route{Network: l3Dotted(net), Mask: l3Dotted(mask), Gateway: l3Dotted(gw), Metric: p.Metric}
	at := slices.IndexFunc(s.Routes, r.sameAs)
	if !add {
		if s.Active || at < 0 {
			return errL3TableDel
		}
		s.Routes = slices.Delete(s.Routes, at, at+1)
		return nil
	}
	if s.Active || p.Metric == 0 || at >= 0 {
		return errL3TableAdd
	}
	s.Routes = append(s.Routes, r)
	return nil
}
