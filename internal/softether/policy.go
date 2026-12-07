// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"reflect"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// PolicyItem is one Security Policy item as in policy_item[] of Account.c.
// Boxes (Numeric false) are 0 or 1. Numbers must lie in [Min, Max]; when
// Omittable, 0 also is valid and means no limit. The server does not check
// the ranges, so the web layer does (spec 3).
type PolicyItem struct {
	Name               string
	Numeric, Omittable bool
	Min, Max, Default  uint32
}

// Valid reports whether v is a value the item accepts.
func (it PolicyItem) Valid(v uint32) bool {
	if !it.Numeric {
		return v <= 1
	}
	if v == 0 && it.Omittable {
		return true
	}
	return v >= it.Min && v <= it.Max
}

func policyBox(name string) PolicyItem {
	return PolicyItem{Name: name, Max: 1}
}

func policyNum(name string, omittable bool, min, max, def uint32) PolicyItem {
	return PolicyItem{Name: name, Numeric: true, Omittable: omittable, Min: min, Max: max, Default: def}
}

// Policies lists the 38 Security Policy items in the order of policy_item[]
// (28 boxes and 10 numbers). Access is the only box on by default.
var Policies = []PolicyItem{
	{Name: "Access", Max: 1, Default: 1},
	policyBox("DHCPFilter"),
	policyBox("DHCPNoServer"),
	policyBox("DHCPForce"),
	policyBox("NoBridge"),
	policyBox("NoRouting"),
	policyBox("CheckMac"),
	policyBox("CheckIP"),
	policyBox("ArpDhcpOnly"),
	policyBox("PrivacyFilter"),
	policyBox("NoServer"),
	policyBox("NoBroadcastLimiter"),
	policyBox("MonitorPort"),
	policyNum("MaxConnection", false, 1, 32, 32),
	policyNum("TimeOut", false, 5, 60, 20),
	policyNum("MaxMac", true, 1, 65535, 0),
	policyNum("MaxIP", true, 1, 65535, 0),
	policyNum("MaxUpload", true, 1, 4294967295, 0),
	policyNum("MaxDownload", true, 1, 4294967295, 0),
	policyBox("FixPassword"),
	policyNum("MultiLogins", true, 1, 65535, 0),
	policyBox("NoQoS"),
	policyBox("RSandRAFilter"),
	policyBox("RAFilter"),
	policyBox("DHCPv6Filter"),
	policyBox("DHCPv6NoServer"),
	policyBox("NoRoutingV6"),
	policyBox("CheckIPv6"),
	policyBox("NoServerV6"),
	policyNum("MaxIPv6", true, 1, 65535, 0),
	policyBox("NoSavePassword"),
	policyNum("AutoDisconnect", true, 1, 4294967295, 0),
	policyBox("FilterIPv4"),
	policyBox("FilterIPv6"),
	policyBox("FilterNonIP"),
	policyBox("NoIPv6DefaultRouterInRA"),
	policyBox("NoIPv6DefaultRouterInRAWhenIPv6"),
	policyNum("VLanId", true, 1, 4095, 0),
}

// Policy maps an item name to its value (boxes as 0 or 1).
type Policy map[string]uint32

// DefaultPolicy returns every item at its default.
func DefaultPolicy() Policy {
	p := make(Policy, len(Policies))
	for _, it := range Policies {
		p[it.Name] = it.Default
	}
	return p
}

// PolicyOverride is an Admin Option that overrides a policy item at login
// (Protocol.c): Cap false forces the box on, Cap true caps the number.
type PolicyOverride struct {
	Option, Policy string
	Cap            bool
}

// PolicyOverrides lists the Admin Options that override the policy.
var PolicyOverrides = []PolicyOverride{
	{"deny_qos", "NoQoS", false},
	{"deny_bridge", "NoBridge", false},
	{"deny_routing", "NoRouting", false},
	{"max_bitrates_download", "MaxDownload", true},
	{"max_bitrates_upload", "MaxUpload", true},
	{"max_multilogins_per_user", "MultiLogins", true},
}

// policyFields returns the struct fields of a SetUser or SetGroup that carry
// the policy, by item name; the Ver3 flag is under "Ver3" and every other
// "policy:" field is a Policies item.
func policyFields(v reflect.Value) map[string]reflect.Value {
	out := map[string]reflect.Value{}
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		tag, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		name, ok := strings.CutPrefix(tag, "policy:")
		if !ok {
			continue
		}
		name = strings.TrimSuffix(strings.TrimSuffix(name, "_bool"), "_u32")
		out[name] = v.Field(i)
	}
	return out
}

func readPolicy(v reflect.Value, use bool) (Policy, bool) {
	if !use {
		return nil, false
	}
	fields := policyFields(v)
	p := make(Policy, len(Policies))
	for _, it := range Policies {
		f, ok := fields[it.Name]
		if !ok {
			continue
		}
		switch f.Kind() {
		case reflect.Bool:
			if f.Bool() {
				p[it.Name] = 1
			} else {
				p[it.Name] = 0
			}
		default:
			p[it.Name] = uint32(f.Uint())
		}
	}
	return p, true
}

// writePolicy zeroes every policy field, then, when p is not nil, sets
// Ver3 and every item from p (a missing item is 0).
func writePolicy(v reflect.Value, p Policy) {
	fields := policyFields(v)
	for _, f := range fields {
		f.SetZero()
	}
	if p == nil {
		return
	}
	if f, ok := fields["Ver3"]; ok {
		f.SetBool(true)
	}
	for _, it := range Policies {
		f, ok := fields[it.Name]
		if !ok {
			continue
		}
		switch f.Kind() {
		case reflect.Bool:
			f.SetBool(p[it.Name] != 0)
		default:
			f.SetUint(uint64(p[it.Name]))
		}
	}
}

// UserPolicy returns the user's own policy; false when the user has none
// (UsePolicy false) and inherits the group's.
func UserPolicy(u rpcapi.SetUser) (Policy, bool) {
	return readPolicy(reflect.ValueOf(u), u.UsePolicy)
}

// SetUserPolicy writes p on u. A nil p removes the user's own policy:
// UsePolicy false and every policy field, Ver3 included, at zero.
func SetUserPolicy(u *rpcapi.SetUser, p Policy) {
	writePolicy(reflect.ValueOf(u).Elem(), p)
	u.UsePolicy = p != nil
}

// GroupPolicy is UserPolicy for a group.
func GroupPolicy(g rpcapi.SetGroup) (Policy, bool) {
	return readPolicy(reflect.ValueOf(g), g.UsePolicy)
}

// SetGroupPolicy is SetUserPolicy for a group.
func SetGroupPolicy(g *rpcapi.SetGroup, p Policy) {
	writePolicy(reflect.ValueOf(g).Elem(), p)
	g.UsePolicy = p != nil
}
