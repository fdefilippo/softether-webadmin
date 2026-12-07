// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// policyJSONNames returns the policy item names a struct type carries, from
// the json tags "policy:<Name>_bool|_u32" (Ver3 excluded).
func policyJSONNames(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		if !strings.HasPrefix(tag, "policy:") {
			continue
		}
		name := strings.TrimPrefix(tag, "policy:")
		name = strings.TrimSuffix(strings.TrimSuffix(name, "_bool"), "_u32")
		if name != "Ver3" {
			out[name] = true
		}
	}
	return out
}

func TestPoliciesTable(t *testing.T) {
	if len(Policies) != 38 {
		t.Fatalf("len(Policies) = %d, want 38", len(Policies))
	}
	seen := map[string]bool{}
	boxes, nums := 0, 0
	for _, it := range Policies {
		if seen[it.Name] {
			t.Errorf("duplicate name %s", it.Name)
		}
		seen[it.Name] = true
		if it.Numeric {
			nums++
		} else {
			boxes++
		}
	}
	if boxes != 28 || nums != 10 {
		t.Errorf("boxes=%d numbers=%d, want 28 and 10", boxes, nums)
	}
	if Policies[0].Name != "Access" || Policies[37].Name != "VLanId" {
		t.Errorf("order: first %s last %s", Policies[0].Name, Policies[37].Name)
	}

	const u32max = 4294967295
	want := map[string]PolicyItem{
		"MaxConnection":  {Name: "MaxConnection", Numeric: true, Min: 1, Max: 32, Default: 32},
		"TimeOut":        {Name: "TimeOut", Numeric: true, Min: 5, Max: 60, Default: 20},
		"MaxMac":         {Name: "MaxMac", Numeric: true, Omittable: true, Min: 1, Max: 65535},
		"MaxIP":          {Name: "MaxIP", Numeric: true, Omittable: true, Min: 1, Max: 65535},
		"MaxIPv6":        {Name: "MaxIPv6", Numeric: true, Omittable: true, Min: 1, Max: 65535},
		"MultiLogins":    {Name: "MultiLogins", Numeric: true, Omittable: true, Min: 1, Max: 65535},
		"MaxUpload":      {Name: "MaxUpload", Numeric: true, Omittable: true, Min: 1, Max: u32max},
		"MaxDownload":    {Name: "MaxDownload", Numeric: true, Omittable: true, Min: 1, Max: u32max},
		"AutoDisconnect": {Name: "AutoDisconnect", Numeric: true, Omittable: true, Min: 1, Max: u32max},
		"VLanId":         {Name: "VLanId", Numeric: true, Omittable: true, Min: 1, Max: 4095},
	}
	for _, it := range Policies {
		if w, ok := want[it.Name]; ok {
			if it != w {
				t.Errorf("%s = %+v, want %+v", it.Name, it, w)
			}
			continue
		}
		wantDef := uint32(0)
		if it.Name == "Access" {
			wantDef = 1
		}
		if it.Numeric || it.Omittable || it.Min != 0 || it.Max != 1 || it.Default != wantDef {
			t.Errorf("box %s = %+v", it.Name, it)
		}
	}

	for _, typ := range []reflect.Type{reflect.TypeOf(rpcapi.SetUser{}), reflect.TypeOf(rpcapi.SetGroup{})} {
		fields := policyJSONNames(typ)
		for _, it := range Policies {
			if !fields[it.Name] {
				t.Errorf("%s: no field for %s", typ.Name(), it.Name)
			}
			delete(fields, it.Name)
		}
		for extra := range fields {
			t.Errorf("%s: field policy:%s not in Policies", typ.Name(), extra)
		}
	}
}

func TestPolicyValid(t *testing.T) {
	by := func(name string) PolicyItem {
		for _, it := range Policies {
			if it.Name == name {
				return it
			}
		}
		t.Fatalf("no item %s", name)
		return PolicyItem{}
	}
	cases := []struct {
		name string
		v    uint32
		ok   bool
	}{
		{"MaxConnection", 0, false}, {"MaxConnection", 1, true}, {"MaxConnection", 32, true}, {"MaxConnection", 33, false},
		{"TimeOut", 4, false}, {"TimeOut", 5, true}, {"TimeOut", 60, true}, {"TimeOut", 61, false}, {"TimeOut", 0, false},
		{"MaxMac", 0, true}, {"MaxMac", 65535, true}, {"MaxMac", 65536, false},
		{"MaxUpload", 0, true}, {"MaxUpload", 4294967295, true},
		{"VLanId", 0, true}, {"VLanId", 4095, true}, {"VLanId", 4096, false},
		{"NoBridge", 0, true}, {"NoBridge", 1, true}, {"NoBridge", 2, false},
	}
	for _, c := range cases {
		if got := by(c.name).Valid(c.v); got != c.ok {
			t.Errorf("%s.Valid(%d) = %v, want %v", c.name, c.v, got, c.ok)
		}
	}
}

func TestDefaultPolicy(t *testing.T) {
	p := DefaultPolicy()
	if len(p) != 38 {
		t.Fatalf("len = %d", len(p))
	}
	for name, v := range p {
		want := uint32(0)
		switch name {
		case "Access":
			want = 1
		case "MaxConnection":
			want = 32
		case "TimeOut":
			want = 20
		}
		if v != want {
			t.Errorf("%s = %d, want %d", name, v, want)
		}
	}
}

func samplePolicy() Policy {
	p := DefaultPolicy()
	p["NoBridge"] = 1
	p["FilterNonIP"] = 1
	p["MaxConnection"] = 7
	p["TimeOut"] = 33
	p["MaxUpload"] = 4000000000
	p["VLanId"] = 100
	p["MaxIPv6"] = 9
	return p
}

func TestUserPolicyRoundTrip(t *testing.T) {
	var u rpcapi.SetUser
	if _, ok := UserPolicy(u); ok {
		t.Fatal("empty user has a policy")
	}
	p := samplePolicy()
	SetUserPolicy(&u, p)
	if !u.UsePolicy || !u.PolicyVer3 || !u.PolicyNoBridge || u.PolicyMaxConnection != 7 || u.PolicyMaxUpload != 4000000000 {
		t.Errorf("fields not set: %+v", u)
	}
	got, ok := UserPolicy(u)
	if !ok || !reflect.DeepEqual(got, p) {
		t.Errorf("round trip = %v %v, want %v", got, ok, p)
	}

	SetUserPolicy(&u, nil)
	if _, ok := UserPolicy(u); ok {
		t.Error("nil policy still reported")
	}
	if u.PolicyVer3 || u.PolicyAccess || u.PolicyMaxConnection != 0 || u.PolicyNoBridge {
		t.Errorf("fields not cleared: %+v", u)
	}
	b, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"UsePolicy_bool":false`, `"policy:Access_bool":false`, `"policy:Ver3_bool":false`, `"policy:MaxConnection_u32":0`} {
		if !strings.Contains(string(b), s) {
			t.Errorf("JSON lacks %s", s)
		}
	}
}

func TestGroupPolicyRoundTrip(t *testing.T) {
	var g rpcapi.SetGroup
	if _, ok := GroupPolicy(g); ok {
		t.Fatal("empty group has a policy")
	}
	p := samplePolicy()
	SetGroupPolicy(&g, p)
	if !g.UsePolicy || !g.PolicyVer3 || !g.PolicyFilterNonIP || g.PolicyTimeOut != 33 {
		t.Errorf("fields not set: %+v", g)
	}
	got, ok := GroupPolicy(g)
	if !ok || !reflect.DeepEqual(got, p) {
		t.Errorf("round trip = %v %v, want %v", got, ok, p)
	}

	SetGroupPolicy(&g, nil)
	if _, ok := GroupPolicy(g); ok {
		t.Error("nil policy still reported")
	}
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"UsePolicy_bool":false`, `"policy:Access_bool":false`, `"policy:Ver3_bool":false`, `"policy:TimeOut_u32":0`} {
		if !strings.Contains(string(b), s) {
			t.Errorf("JSON lacks %s", s)
		}
	}
}

func TestUserPolicyMissingKeyIsZero(t *testing.T) {
	var u rpcapi.SetUser
	SetUserPolicy(&u, Policy{"MaxConnection": 5})
	if !u.UsePolicy || u.PolicyMaxConnection != 5 || u.PolicyAccess || u.PolicyTimeOut != 0 {
		t.Errorf("partial policy: %+v", u)
	}
}

func TestPolicyOverrides(t *testing.T) {
	if len(PolicyOverrides) != 6 {
		t.Fatalf("len = %d", len(PolicyOverrides))
	}
	want := []PolicyOverride{
		{"deny_qos", "NoQoS", false},
		{"deny_bridge", "NoBridge", false},
		{"deny_routing", "NoRouting", false},
		{"max_bitrates_download", "MaxDownload", true},
		{"max_bitrates_upload", "MaxUpload", true},
		{"max_multilogins_per_user", "MultiLogins", true},
	}
	if !reflect.DeepEqual(PolicyOverrides, want) {
		t.Errorf("overrides = %+v", PolicyOverrides)
	}
	names := map[string]bool{}
	for _, it := range Policies {
		names[it.Name] = true
	}
	for _, o := range PolicyOverrides {
		if !names[o.Policy] {
			t.Errorf("override targets unknown policy %s", o.Policy)
		}
	}
}
