// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/acl"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// accessEnv is a fake with the Hubs DEFAULT, HQ and OTHER, a server
// administrator and the Virtual Hub Administrator of HQ.
type accessEnv struct {
	f        *rpctest.FakeServer
	a        rpcapi.API
	c        *rpc.Client
	server   rpc.Credential
	hubAdmin rpc.Credential
}

func newAccessEnv(t *testing.T) accessEnv {
	t.Helper()
	f := rpctest.New(t)
	f.SetPassword("srv")
	f.SetHubs("DEFAULT", "HQ", "OTHER")
	f.SetHubPassword("HQ", "hqpw")
	c := rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true)
	return accessEnv{
		f: f, a: rpcapi.New(c), c: c,
		server:   rpc.Credential{Username: "administrator", Password: "srv"},
		hubAdmin: rpc.Credential{Username: "hq", Password: "hqpw"},
	}
}

func (e accessEnv) set(cred rpc.Credential, hub string, list ...rpcapi.Access) (rpcapi.EnumAccessList, error) {
	return e.a.SetAccessList(context.Background(), cred, rpcapi.EnumAccessList{HubName: hub, AccessList: list})
}

func (e accessEnv) enum(t *testing.T, hub string) []rpcapi.Access {
	t.Helper()
	l, err := e.a.EnumAccess(context.Background(), e.server, rpcapi.EnumAccessList{HubName: hub})
	if err != nil {
		t.Fatalf("EnumAccess(%s): %v", hub, err)
	}
	return l.AccessList
}

func priorities(l []rpcapi.Access) [][3]uint32 {
	out := [][3]uint32{}
	for _, r := range l {
		var d uint32
		if r.Discard {
			d = 1
		}
		out = append(out, [3]uint32{r.Id, r.Priority, d})
	}
	return out
}

func TestFakeAccessList(t *testing.T) {
	ctx := context.Background()
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}

	t.Run("sorting and numbering", func(t *testing.T) {
		e := newAccessEnv(t)
		reply, err := e.set(e.server, "hq",
			rpcapi.Access{Priority: 20, Note: "c"},
			rpcapi.Access{Priority: 10, Discard: true, Note: "b"},
			rpcapi.Access{Priority: 10, Note: "a"},
		)
		if err != nil {
			t.Fatal(err)
		}
		if reply.AccessList == nil || len(reply.AccessList) != 0 || reply.HubName != "hq" {
			t.Fatalf("SetAccessList reply = %+v, want an empty list", reply)
		}
		got := e.enum(t, "HQ")
		want := [][3]uint32{{1, 10, 0}, {2, 10, 1}, {3, 20, 0}}
		if !slices.Equal(priorities(got), want) || got[0].Note != "a" || got[1].Note != "b" || got[2].Note != "c" {
			t.Fatalf("EnumAccess = %v (%+v), want %v", priorities(got), got, want)
		}
		if !slices.Equal(priorities(e.f.AccessRules("HQ")), want) {
			t.Fatalf("AccessRules = %+v", e.f.AccessRules("HQ"))
		}
		// the other Hubs are untouched, and an empty Hub answers [] not null
		if l, err := e.a.EnumAccess(ctx, e.server, rpcapi.EnumAccessList{HubName: "OTHER"}); err != nil || l.AccessList == nil || len(l.AccessList) != 0 {
			t.Fatalf("EnumAccess of an empty Hub = %+v, %v", l, err)
		}
		// writing again replaces the whole list
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 5}); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); len(got) != 1 || got[0].Id != 1 || got[0].Priority != 5 {
			t.Fatalf("after a second write: %+v", got)
		}
	})

	t.Run("ties", func(t *testing.T) {
		e := newAccessEnv(t)
		// same priority and action: the disabled rule sorts before the enabled one
		if _, err := e.set(e.server, "HQ",
			rpcapi.Access{Priority: 1, Active: true, Note: "enabled"},
			rpcapi.Access{Priority: 1, Active: false, Note: "disabled"},
			rpcapi.Access{Priority: 1, Active: false, Note: "disabled 2"},
		); err != nil {
			t.Fatal(err)
		}
		got := e.enum(t, "HQ")
		if len(got) != 3 || got[0].Note != "disabled" || got[0].Id != 1 || got[1].Note != "disabled 2" || got[2].Note != "enabled" || got[2].Id != 3 {
			t.Fatalf("EnumAccess = %+v", got)
		}
		// the action comes before Active
		e.f.SetAccessRules("HQ", []rpcapi.Access{
			{Priority: 1, Discard: true, Active: false, Note: "discard"},
			{Priority: 1, Active: true, Note: "pass"},
		})
		if got := e.f.AccessRules("HQ"); got[0].Note != "pass" {
			t.Fatalf("AccessRules = %+v", got)
		}
	})

	t.Run("protocol trap", func(t *testing.T) {
		e := newAccessEnv(t)
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 1}); err != nil {
			t.Fatal(err)
		}
		raw := func(body string) error {
			return e.c.Call(ctx, e.server, "SetAccessList", json.RawMessage(body), nil)
		}
		// two elements without Protocol_u32 empty the list
		if err := raw(`{"HubName_str":"HQ","AccessList":[{"Priority_u32":1,"Note_utf":"a"},{"Priority_u32":2,"Note_utf":"b"}]}`); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); len(got) != 0 {
			t.Fatalf("elements without Protocol_u32 were kept: %+v", got)
		}
		// with Protocol_u32 equal to 0 they stay
		if err := raw(`{"HubName_str":"HQ","AccessList":[{"Protocol_u32":0,"Priority_u32":1,"Note_utf":"a"},{"Protocol_u32":0,"Priority_u32":2,"Note_utf":"b"}]}`); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); len(got) != 2 || got[0].Note != "a" || got[1].Note != "b" {
			t.Fatalf("elements with Protocol_u32 0: %+v", got)
		}
		// only the elements that carry the key count and are kept
		if err := raw(`{"HubName_str":"HQ","AccessList":[{"Priority_u32":1,"Note_utf":"x"},{"Protocol_u32":6,"Priority_u32":2,"Note_utf":"y"}]}`); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); len(got) != 1 || got[0].Note != "y" || got[0].Protocol != 6 {
			t.Fatalf("mixed elements: %+v", got)
		}
		// the generated structure always sends Protocol_u32
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 1}); err != nil {
			t.Fatal(err)
		}
		if got := e.f.LastParams("SetAccessList"); !json.Valid(got) || !containsKey(t, got, "Protocol_u32") {
			t.Fatalf("SetAccessList params without Protocol_u32: %s", got)
		}
	})

	t.Run("corrections", func(t *testing.T) {
		e := newAccessEnv(t)
		_, err := e.set(e.server, "HQ",
			rpcapi.Access{Priority: 1, SrcUsername: `DOM\mario`, DestUsername: "luigi@dom.example"},
			rpcapi.Access{Priority: 2, SrcUsername: "include:/x", DestUsername: "exclude:/y"},
			rpcapi.Access{Priority: 3, DestPortStart: 80, DestPortEnd: 0, SrcPortStart: 100, SrcPortEnd: 50},
			rpcapi.Access{Priority: 4, DestPortStart: 0, DestPortEnd: 7, SrcPortStart: 0, SrcPortEnd: 0},
			rpcapi.Access{Priority: 5, Delay: 20000, Jitter: 500, Loss: 101},
			rpcapi.Access{Priority: 6, Delay: 10000, Jitter: 100, Loss: 100},
		)
		if err != nil {
			t.Fatal(err)
		}
		got := e.enum(t, "HQ")
		if len(got) != 6 {
			t.Fatalf("got %d rules", len(got))
		}
		if got[0].SrcUsername != "mario" || got[0].DestUsername != "luigi" {
			t.Errorf("NT domain: %q, %q", got[0].SrcUsername, got[0].DestUsername)
		}
		if got[1].SrcUsername != "include:/x" || got[1].DestUsername != "exclude:/y" {
			t.Errorf("include/exclude: %q, %q", got[1].SrcUsername, got[1].DestUsername)
		}
		// the prefix is matched without regard to case, like StrCmpi
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 1, SrcUsername: `INCLUDE:D\x`}); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); got[0].SrcUsername != `INCLUDE:D\x` {
			t.Errorf("upper case include name changed: %q", got[0].SrcUsername)
		}
		e.f.SetHubAdminOption("HQ", "no_access_list_include_file", 1)
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 1, SrcUsername: "Exclude:/x"}); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); got[0].SrcUsername != "" {
			t.Errorf("upper case exclude name kept by no_access_list_include_file: %q", got[0].SrcUsername)
		}
		if got[2].DestPortEnd != 80 || got[2].SrcPortEnd != 100 {
			t.Errorf("port ends: dest %d, src %d", got[2].DestPortEnd, got[2].SrcPortEnd)
		}
		if got[3].DestPortEnd != 7 || got[3].SrcPortEnd != 0 {
			t.Errorf("a start of 0 leaves the end alone: dest %d, src %d", got[3].DestPortEnd, got[3].SrcPortEnd)
		}
		if got[4].Delay != 10000 || got[4].Jitter != 100 || got[4].Loss != 100 {
			t.Errorf("limits: %d, %d, %d", got[4].Delay, got[4].Jitter, got[4].Loss)
		}
		if got[5].Delay != 10000 || got[5].Jitter != 100 || got[5].Loss != 100 {
			t.Errorf("values at the limit: %d, %d, %d", got[5].Delay, got[5].Jitter, got[5].Loss)
		}
	})

	t.Run("round trip keeps every field", func(t *testing.T) {
		e := newAccessEnv(t)
		rule := rpcapi.Access{
			Note: "n", Active: true, Priority: 7, IsIPv6: true,
			SrcIpAddress6: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, SrcSubnetMask6: []byte{255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0},
			Protocol: 6, DestPortStart: 80, DestPortEnd: 90, SrcUsername: "alice",
			CheckSrcMac: true, SrcMacAddress: []byte{1, 2, 3, 4, 5, 6}, SrcMacMask: []byte{255, 255, 255, 255, 255, 255},
			CheckTcpState: true, Established: true, Delay: 10, Jitter: 20, Loss: 30,
		}
		if _, err := e.set(e.server, "HQ", rule); err != nil {
			t.Fatal(err)
		}
		got := e.enum(t, "HQ")
		rule.Id = 1
		// The server sends the rule in the form of OutRpcAccessEx.
		want := acl.ReadForm(rule)
		if len(got) != 1 || !jsonSame(t, got[0], want) {
			t.Fatalf("EnumAccess = %+v, want %+v", got, want)
		}
	})

	t.Run("EnumAccess sends the read form", func(t *testing.T) {
		e := newAccessEnv(t)
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 1}, rpcapi.Access{Priority: 2, IsIPv6: true, SrcIpAddress: "10.0.0.1"}); err != nil {
			t.Fatal(err)
		}
		got := e.enum(t, "HQ")
		if len(got) != 2 {
			t.Fatalf("EnumAccess = %+v", got)
		}
		v4, v6 := got[0], got[1]
		if v4.SrcIpAddress != "0.0.0.0" || v4.DestSubnetMask != "0.0.0.0" || len(v4.SrcIpAddress6) != 16 || len(v4.DestSubnetMask6) != 16 ||
			len(v4.SrcMacAddress) != 6 || len(v4.SrcMacMask) != 6 || len(v4.DstMacAddress) != 6 || len(v4.DstMacMask) != 6 {
			t.Errorf("IPv4 rule not in the read form: %+v", v4)
		}
		if v6.SrcIpAddress != "223.255.255.253" || v6.SrcSubnetMask != "255.255.255.255" || v6.DestIpAddress != "223.255.255.253" || v6.DestSubnetMask != "255.255.255.255" || len(v6.SrcIpAddress6) != 16 {
			t.Errorf("IPv6 rule not in the read form: %+v", v6)
		}
		// AccessRules keeps the stored values.
		if st := e.f.AccessRules("HQ"); st[0].SrcIpAddress != "" {
			t.Errorf("AccessRules changed: %+v", st[0])
		}
	})

	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		e := newAccessEnv(t)
		three := []rpcapi.Access{{Priority: 1}, {Priority: 2}, {Priority: 3}}

		e.f.SetHubAdminOption("HQ", "no_change_access_list", 1)
		_, err := e.set(e.hubAdmin, "HQ", three...)
		wantCode(t, "no_change_access_list", err, 52)
		if got := e.f.AccessRules("HQ"); len(got) != 0 {
			t.Fatalf("a refused write changed the list: %+v", got)
		}
		if l, err := e.a.EnumAccess(ctx, e.hubAdmin, rpcapi.EnumAccessList{HubName: "HQ"}); err != nil || len(l.AccessList) != 0 {
			t.Fatalf("EnumAccess under no_change_access_list: %+v, %v", l, err)
		}
		// the server administrator is not limited
		if _, err := e.set(e.server, "HQ", three...); err != nil {
			t.Fatal(err)
		}
		e.f.SetHubAdminOption("HQ", "no_change_access_list", 0)

		e.f.SetHubAdminOption("HQ", "max_accesslists", 2)
		_, err = e.set(e.hubAdmin, "HQ", three...)
		wantCode(t, "max_accesslists", err, 62)
		if _, err := e.set(e.hubAdmin, "HQ", three[:2]...); err != nil {
			t.Fatalf("two rules under max_accesslists=2: %v", err)
		}
		if _, err := e.set(e.server, "HQ", three...); err != nil {
			t.Fatalf("the server administrator under max_accesslists=2: %v", err)
		}
		if got := e.enum(t, "HQ"); len(got) != 3 {
			t.Fatalf("%d rules, want 3", len(got))
		}

		// another Hub is not the administrator's
		_, err = e.a.EnumAccess(ctx, e.hubAdmin, rpcapi.EnumAccessList{HubName: "OTHER"})
		wantCode(t, "EnumAccess of another Hub", err, 52)
		_, err = e.set(e.hubAdmin, "OTHER", three[0])
		wantCode(t, "SetAccessList of another Hub", err, 52)
	})

	t.Run("options for both roles", func(t *testing.T) {
		e := newAccessEnv(t)
		rules := []rpcapi.Access{
			{Priority: 1, Delay: 50, Jitter: 20, Loss: 10, SrcUsername: "include:/x", DestUsername: "exclude:/y"},
			{Priority: 2, SrcUsername: "alice", DestUsername: "bob"},
		}
		e.f.SetHubAdminOption("HQ", "no_delay_jitter_packet_loss", 1)
		for name, cred := range map[string]rpc.Credential{"server": e.server, "hub": e.hubAdmin} {
			if _, err := e.set(cred, "HQ", rules...); err != nil {
				t.Fatal(name, err)
			}
			got := e.enum(t, "HQ")
			if got[0].Delay != 0 || got[0].Jitter != 0 || got[0].Loss != 0 {
				t.Errorf("%s: Delay/Jitter/Loss = %d/%d/%d, want zeros", name, got[0].Delay, got[0].Jitter, got[0].Loss)
			}
			if got[0].SrcUsername != "include:/x" {
				t.Errorf("%s: no_delay_jitter_packet_loss touched the user name: %q", name, got[0].SrcUsername)
			}
		}
		e.f.SetHubAdminOption("HQ", "no_delay_jitter_packet_loss", 0)
		e.f.SetHubAdminOption("HQ", "no_access_list_include_file", 1)
		for name, cred := range map[string]rpc.Credential{"server": e.server, "hub": e.hubAdmin} {
			if _, err := e.set(cred, "HQ", rules...); err != nil {
				t.Fatal(name, err)
			}
			got := e.enum(t, "HQ")
			if got[0].SrcUsername != "" || got[0].DestUsername != "" {
				t.Errorf("%s: include/exclude names kept: %q, %q", name, got[0].SrcUsername, got[0].DestUsername)
			}
			if got[0].Delay != 50 || got[0].Jitter != 20 || got[0].Loss != 10 {
				t.Errorf("%s: no_access_list_include_file touched the delay: %+v", name, got[0])
			}
			if got[1].SrcUsername != "alice" || got[1].DestUsername != "bob" {
				t.Errorf("%s: plain names changed: %q, %q", name, got[1].SrcUsername, got[1].DestUsername)
			}
		}
	})

	t.Run("other errors and hooks", func(t *testing.T) {
		e := newAccessEnv(t)
		_, err := e.a.EnumAccess(ctx, e.server, rpcapi.EnumAccessList{})
		wantCode(t, "EnumAccess without Hub", err, 38)
		_, err = e.a.EnumAccess(ctx, e.server, rpcapi.EnumAccessList{HubName: "NOPE"})
		wantCode(t, "EnumAccess unknown Hub", err, 8)
		_, err = e.set(e.server, "")
		wantCode(t, "SetAccessList without Hub", err, 38)
		_, err = e.set(e.server, "NOPE")
		wantCode(t, "SetAccessList unknown Hub", err, 8)

		// over i_max_access_lists
		e.f.SetCaps("i_max_access_lists", 2)
		_, err = e.set(e.server, "HQ", rpcapi.Access{Priority: 1}, rpcapi.Access{Priority: 2}, rpcapi.Access{Priority: 3})
		wantCode(t, "i_max_access_lists", err, 62)
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 1}, rpcapi.Access{Priority: 2}); err != nil {
			t.Fatal(err)
		}
		e.f.SetCaps("i_max_access_lists", 32768)

		// IgnoreAccessWrites: OK, nothing changed
		e.f.IgnoreAccessWrites(true)
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 9}); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); len(got) != 2 || got[0].Priority != 1 {
			t.Fatalf("IgnoreAccessWrites changed the list: %+v", got)
		}
		e.f.IgnoreAccessWrites(false)

		// DropAfter applies and loses the reply
		e.f.DropAfter("SetAccessList")
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 4}); err == nil {
			t.Fatal("DropAfter: the reply arrived")
		}
		if got := e.f.AccessRules("HQ"); len(got) != 1 || got[0].Priority != 4 {
			t.Fatalf("DropAfter did not apply: %+v", got)
		}

		// a Cluster Member answers 33 to everything
		e.f.SetServerType(rpcapi.ServerTypeFarmMember)
		_, err = e.a.EnumAccess(ctx, e.server, rpcapi.EnumAccessList{HubName: "HQ"})
		wantCode(t, "EnumAccess on a member", err, 33)
		_, err = e.set(e.server, "HQ")
		wantCode(t, "SetAccessList on a member", err, 33)
	})

	t.Run("SetAccessRules and SetAccessWriteResult", func(t *testing.T) {
		e := newAccessEnv(t)
		// SetAccessRules sorts and numbers, and applies no correction
		e.f.SetAccessRules("HQ", []rpcapi.Access{
			{Priority: 2, SrcUsername: `DOM\x`, Delay: 20000},
			{Priority: 1, Discard: true, DestPortStart: 80},
		})
		got := e.f.AccessRules("HQ")
		if len(got) != 2 || got[0].Id != 1 || got[0].Priority != 1 || got[1].Id != 2 ||
			got[1].SrcUsername != `DOM\x` || got[1].Delay != 20000 || got[0].DestPortEnd != 0 {
			t.Fatalf("AccessRules = %+v", got)
		}
		// the copy shares nothing
		got[0].Note = "changed"
		if e.f.AccessRules("HQ")[0].Note != "" {
			t.Fatal("AccessRules returned the stored slice")
		}
		if e.f.AccessRules("NOPE") != nil {
			t.Fatal("AccessRules of an unknown Hub is not nil")
		}

		// SetAccessWriteResult replaces the next accepted write, once
		e.f.SetAccessWriteResult("HQ", []rpcapi.Access{{Priority: 30, Note: "third"}, {Priority: 20, Note: "third", SrcUsername: `DOM\y`}})
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 1, Note: "mine"}); err != nil {
			t.Fatal(err)
		}
		got = e.enum(t, "HQ")
		if len(got) != 2 || got[0].Priority != 20 || got[0].Id != 1 || got[1].Priority != 30 || got[1].Id != 2 || got[0].SrcUsername != `DOM\y` {
			t.Fatalf("after the override: %+v", got)
		}
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 1, Note: "mine"}); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); len(got) != 1 || got[0].Note != "mine" {
			t.Fatalf("the override was not cleared: %+v", got)
		}
		// a refused write does not consume it
		e.f.SetAccessWriteResult("HQ", []rpcapi.Access{{Priority: 8}})
		e.f.SetHubAdminOption("HQ", "no_change_access_list", 1)
		if _, err := e.set(e.hubAdmin, "HQ", rpcapi.Access{Priority: 2}); apiCode(err) != 52 {
			t.Fatalf("refused write: %v", err)
		}
		e.f.SetHubAdminOption("HQ", "no_change_access_list", 0)
		if _, err := e.set(e.server, "HQ", rpcapi.Access{Priority: 2}); err != nil {
			t.Fatal(err)
		}
		if got := e.enum(t, "HQ"); len(got) != 1 || got[0].Priority != 8 {
			t.Fatalf("override after a refused write: %+v", got)
		}
	})

	t.Run("capabilities", func(t *testing.T) {
		e := newAccessEnv(t)
		list, err := e.a.GetCaps(ctx, e.server)
		if err != nil {
			t.Fatal(err)
		}
		caps := map[string]uint32{}
		for _, c := range list.CapsList {
			caps[c.CapsName] = c.CapsValue
		}
		if caps["i_max_access_lists"] != 32768 {
			t.Fatalf("i_max_access_lists = %d", caps["i_max_access_lists"])
		}
		for _, n := range []string{"b_support_check_mac", "b_support_check_tcp_state", "b_support_ex_acl", "b_support_redirect_url_acl", "b_support_acl_group"} {
			if v, ok := caps[n]; !ok || v != 1 {
				t.Errorf("%s = %d (present %v), want 1", n, v, ok)
			}
		}
	})
}

func TestFakeAcList(t *testing.T) {
	ctx := context.Background()
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	two := []rpcapi.Ac{
		{Priority: 5, IpAddress: "10.0.0.1"},
		{Priority: 1, Deny: true, Masked: true, IpAddress: "192.168.0.0", SubnetMask: "255.255.0.0"},
	}
	set := func(e accessEnv, cred rpc.Credential, hub string, l ...rpcapi.Ac) (rpcapi.AcList, error) {
		return e.a.SetAcList(ctx, cred, rpcapi.AcList{HubName: hub, ACList: l})
	}

	t.Run("write and read", func(t *testing.T) {
		e := newAccessEnv(t)
		l, err := e.a.GetAcList(ctx, e.server, rpcapi.AcList{HubName: "HQ"})
		if err != nil || l.ACList == nil || len(l.ACList) != 0 || l.HubName != "HQ" {
			t.Fatalf("empty GetAcList = %+v, %v", l, err)
		}
		reply, err := set(e, e.server, "HQ", two...)
		if err != nil {
			t.Fatal(err)
		}
		// sorted by priority and renumbered: the reply echoes the list as stored
		if len(reply.ACList) != 2 || reply.ACList[0].Id != 1 || reply.ACList[0].Priority != 1 || !reply.ACList[0].Deny ||
			reply.ACList[1].Id != 2 || reply.ACList[1].Priority != 5 {
			t.Fatalf("SetAcList reply = %+v", reply)
		}
		l, err = e.a.GetAcList(ctx, e.server, rpcapi.AcList{HubName: "hq"})
		if err != nil || len(l.ACList) != 2 || l.ACList[0].Id != 1 || !l.ACList[0].Deny || l.ACList[0].SubnetMask != "255.255.0.0" || l.ACList[1].Id != 2 || l.ACList[1].IpAddress != "10.0.0.1" {
			t.Fatalf("GetAcList = %+v, %v", l, err)
		}
		if got := e.f.ACRules("HQ"); len(got) != 2 || got[0].Priority != 1 || got[1].Id != 2 {
			t.Fatalf("ACRules = %+v", got)
		}
		// the other Hubs are untouched
		if l, _ := e.a.GetAcList(ctx, e.server, rpcapi.AcList{HubName: "OTHER"}); len(l.ACList) != 0 {
			t.Fatalf("OTHER = %+v", l)
		}
		// SetACRules sorts and numbers, and the copy shares nothing
		e.f.SetACRules("OTHER", []rpcapi.Ac{{Priority: 3}, {Priority: 1}})
		got := e.f.ACRules("OTHER")
		if len(got) != 2 || got[0].Id != 1 || got[0].Priority != 1 || got[1].Id != 2 || got[1].Priority != 3 {
			t.Fatalf("SetACRules/ACRules = %+v", got)
		}
		got[0].Priority = 99
		if e.f.ACRules("OTHER")[0].Priority != 1 {
			t.Fatal("ACRules returned the stored slice")
		}
		if e.f.ACRules("NOPE") != nil {
			t.Fatal("ACRules of an unknown Hub is not nil")
		}
	})

	t.Run("an IPv4-mapped address reads back as IPv4", func(t *testing.T) {
		e := newAccessEnv(t)
		if _, err := set(e, e.server, "HQ",
			rpcapi.Ac{Priority: 1, IpAddress: "::ffff:10.0.0.1"},
			rpcapi.Ac{Priority: 2, Masked: true, IpAddress: "::ffff:192.168.0.0", SubnetMask: "::ffff:255.255.0.0"},
			rpcapi.Ac{Priority: 3, Masked: true, IpAddress: "2001:db8::", SubnetMask: "ffff:ffff::"}); err != nil {
			t.Fatal(err)
		}
		got := e.f.ACRules("HQ")
		if len(got) != 3 || got[0].IpAddress != "10.0.0.1" || got[1].IpAddress != "192.168.0.0" || got[1].SubnetMask != "255.255.0.0" ||
			got[2].IpAddress != "2001:db8::" || got[2].SubnetMask != "ffff:ffff::" {
			t.Fatalf("ACRules = %+v", got)
		}
	})
	t.Run("sort ties", func(t *testing.T) {
		e := newAccessEnv(t)
		// same priority: Pass before Deny; a full tie keeps the order received
		reply, err := set(e, e.server, "HQ",
			rpcapi.Ac{Priority: 2, Deny: true, IpAddress: "10.0.0.1"},
			rpcapi.Ac{Priority: 2, IpAddress: "10.0.0.2"},
			rpcapi.Ac{Priority: 2, IpAddress: "10.0.0.3"},
			rpcapi.Ac{Priority: 1, Deny: true, IpAddress: "10.0.0.4"},
		)
		if err != nil {
			t.Fatal(err)
		}
		var order []string
		for i, a := range reply.ACList {
			if a.Id != uint32(i+1) {
				t.Fatalf("IDs: %+v", reply.ACList)
			}
			order = append(order, a.IpAddress)
		}
		if want := []string{"10.0.0.4", "10.0.0.2", "10.0.0.3", "10.0.0.1"}; !slices.Equal(order, want) {
			t.Fatalf("order = %v, want %v", order, want)
		}
		if got := e.f.ACRules("HQ"); got[0].IpAddress != "10.0.0.4" || got[3].Id != 4 {
			t.Fatalf("ACRules = %+v", got)
		}
	})

	t.Run("errors", func(t *testing.T) {
		e := newAccessEnv(t)
		_, err := e.a.GetAcList(ctx, e.server, rpcapi.AcList{})
		wantCode(t, "GetAcList without Hub", err, 38)
		_, err = e.a.GetAcList(ctx, e.server, rpcapi.AcList{HubName: "NOPE"})
		wantCode(t, "GetAcList unknown Hub", err, 8)
		_, err = set(e, e.server, "")
		wantCode(t, "SetAcList without Hub", err, 38)
		_, err = set(e, e.server, "NOPE")
		wantCode(t, "SetAcList unknown Hub", err, 8)

		e.f.IgnoreAccessWrites(true)
		if _, err := set(e, e.server, "HQ", two...); err != nil {
			t.Fatal(err)
		}
		if got := e.f.ACRules("HQ"); len(got) != 0 {
			t.Fatalf("IgnoreAccessWrites changed the list: %+v", got)
		}
		e.f.IgnoreAccessWrites(false)

		e.f.SetServerType(rpcapi.ServerTypeFarmMember)
		_, err = e.a.GetAcList(ctx, e.server, rpcapi.AcList{HubName: "HQ"})
		wantCode(t, "GetAcList on a member", err, 33)
		_, err = set(e, e.server, "HQ")
		wantCode(t, "SetAcList on a member", err, 33)
	})

	t.Run("region", func(t *testing.T) {
		e := newAccessEnv(t)
		if _, err := set(e, e.server, "HQ", two[0]); err != nil {
			t.Fatal(err)
		}
		e.f.SetACRestricted(true)
		_, err := set(e, e.server, "HQ", two...)
		wantCode(t, "restricted region", err, 147)
		_, err = set(e, e.server, "NOPE", two[0])
		wantCode(t, "restricted region is checked before the Hub", err, 147)
		if got := e.f.ACRules("HQ"); len(got) != 1 {
			t.Fatalf("a refused write changed the list: %+v", got)
		}
		if _, err := set(e, e.server, "HQ"); err != nil {
			t.Fatalf("emptying in a restricted region: %v", err)
		}
		if got := e.f.ACRules("HQ"); len(got) != 0 {
			t.Fatalf("not emptied: %+v", got)
		}
		// reading is not restricted
		if _, err := e.a.GetAcList(ctx, e.server, rpcapi.AcList{HubName: "HQ"}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("SetACWriteResult", func(t *testing.T) {
		e := newAccessEnv(t)
		// it replaces the next accepted write, sorted and numbered, once
		e.f.SetACWriteResult("HQ", []rpcapi.Ac{{Priority: 9, IpAddress: "10.0.0.9"}, {Priority: 3, IpAddress: "10.0.0.3"}})
		if _, err := set(e, e.server, "HQ", two[0]); err != nil {
			t.Fatal(err)
		}
		if got := e.f.ACRules("HQ"); len(got) != 2 || got[0].IpAddress != "10.0.0.3" || got[0].Id != 1 || got[1].Id != 2 {
			t.Fatalf("after the override: %+v", got)
		}
		if _, err := set(e, e.server, "HQ", two[0]); err != nil {
			t.Fatal(err)
		}
		if got := e.f.ACRules("HQ"); len(got) != 1 || got[0].IpAddress != "10.0.0.1" {
			t.Fatalf("the override was not cleared: %+v", got)
		}
		// a refused write and an ignored one do not consume it
		e.f.SetACWriteResult("HQ", []rpcapi.Ac{{Priority: 8, IpAddress: "10.0.0.8"}})
		e.f.SetACRestricted(true)
		if _, err := set(e, e.server, "HQ", two...); apiCode(err) != 147 {
			t.Fatalf("refused write: %v", err)
		}
		e.f.SetACRestricted(false)
		e.f.IgnoreAccessWrites(true)
		if _, err := set(e, e.server, "HQ", two...); err != nil {
			t.Fatal(err)
		}
		if got := e.f.ACRules("HQ"); len(got) != 1 || got[0].IpAddress != "10.0.0.1" {
			t.Fatalf("an ignored write changed the list: %+v", got)
		}
		e.f.IgnoreAccessWrites(false)
		if _, err := set(e, e.server, "HQ", two...); err != nil {
			t.Fatal(err)
		}
		if got := e.f.ACRules("HQ"); len(got) != 1 || got[0].IpAddress != "10.0.0.8" {
			t.Fatalf("override after a refused write: %+v", got)
		}
		// the Access List override is another one
		e.f.SetAccessWriteResult("HQ", []rpcapi.Access{{Priority: 1}})
		if _, err := set(e, e.server, "HQ", two[0]); err != nil {
			t.Fatal(err)
		}
		if got := e.f.ACRules("HQ"); len(got) != 1 || got[0].IpAddress != "10.0.0.1" {
			t.Fatalf("the Access List override was used: %+v", got)
		}
	})

	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		e := newAccessEnv(t)
		e.f.SetHubAdminOption("HQ", "no_change_access_control_list", 1)
		_, err := set(e, e.hubAdmin, "HQ", two...)
		wantCode(t, "no_change_access_control_list", err, 52)
		if _, err := e.a.GetAcList(ctx, e.hubAdmin, rpcapi.AcList{HubName: "HQ"}); err != nil {
			t.Fatalf("GetAcList under no_change_access_control_list: %v", err)
		}
		if _, err := set(e, e.server, "HQ", two...); err != nil {
			t.Fatalf("the server administrator: %v", err)
		}
		// the Access List option does not close the Source IP Address Limit List
		e.f.SetHubAdminOption("HQ", "no_change_access_control_list", 0)
		e.f.SetHubAdminOption("HQ", "no_change_access_list", 1)
		if _, err := set(e, e.hubAdmin, "HQ", two[0]); err != nil {
			t.Fatal(err)
		}
		_, err = e.a.GetAcList(ctx, e.hubAdmin, rpcapi.AcList{HubName: "OTHER"})
		wantCode(t, "another Hub", err, 52)
	})
}

func containsKey(t *testing.T, raw json.RawMessage, key string) bool {
	t.Helper()
	var p struct {
		AccessList []map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &p); err != nil || len(p.AccessList) == 0 {
		return false
	}
	for _, m := range p.AccessList {
		if _, ok := m[key]; !ok {
			return false
		}
	}
	return true
}

func jsonSame(t *testing.T, a, b any) bool {
	t.Helper()
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}
