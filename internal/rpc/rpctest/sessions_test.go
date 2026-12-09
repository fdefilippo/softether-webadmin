// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeSessions(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Username: "administrator", Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"}
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ", "OTHER")
		f.SetHubPassword("HQ", "hqpw")
		c := rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true)
		return f, rpcapi.New(c)
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	names := func(l []rpcapi.EnumSessionItem) []string {
		out := []string{}
		for _, s := range l {
			out = append(out, s.Name)
		}
		return out
	}
	// populate fills HQ with one session of each kind, each with a MAC and an
	// IP entry, and a user session with a second pair of entries.
	populate := func(f *rpctest.FakeServer) {
		for i, s := range []rpcapi.EnumSessionItem{
			{Name: "SID-ALICE-1", Username: "alice"},
			{Name: "SID-LINK-1", Username: "Cascade", LinkMode: true},
			{Name: "SID-SECURENAT-1", Username: "SecureNAT", SecureNATMode: true},
			{Name: "SID-BRIDGE-1", Username: "Local Bridge", BridgeMode: true},
			{Name: "SID-L3-1", Username: "L3SW_x", Layer3Mode: true},
		} {
			f.AddSession("HQ", rpctest.FakeSession{Item: s, Status: rpcapi.SessionStatus{Username: s.Username, UseEncrypt: true}})
			f.AddMac("HQ", rpcapi.EnumMacTableItem{Key: uint32(100 + i), SessionName: s.Name, MacAddress: []byte{0, 0, 0, 0, 0, byte(i)}})
			f.AddIP("HQ", rpcapi.EnumIpTableItem{Key: uint32(200 + i), SessionName: s.Name, IpAddress: "10.0.0." + string(rune('1'+i))})
		}
		f.AddSession("OTHER", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-OTHER-1"}})
	}

	t.Run("enumeration and status", func(t *testing.T) {
		f, a := newFake(t)
		populate(f)
		l, err := a.EnumSession(ctx, server, rpcapi.EnumSession{HubName: "hq"})
		if err != nil {
			t.Fatal(err)
		}
		if l.HubName != "HQ" || len(l.SessionList) != 5 || l.SessionList[0].Name != "SID-ALICE-1" {
			t.Fatalf("EnumSession = %+v", l)
		}
		st, err := a.GetSessionStatus(ctx, server, rpcapi.SessionStatus{HubName: "HQ", Name: "SID-ALICE-1"})
		if err != nil {
			t.Fatal(err)
		}
		if st.HubName != "HQ" || st.Name != "SID-ALICE-1" || st.Username != "alice" || !st.UseEncrypt {
			t.Fatalf("GetSessionStatus = %+v", st)
		}
		m, err := a.EnumMacTable(ctx, server, rpcapi.EnumMacTable{HubName: "HQ"})
		if err != nil || m.HubName != "HQ" || len(m.MacTable) != 5 {
			t.Fatalf("EnumMacTable = %+v, %v", m, err)
		}
		ip, err := a.EnumIpTable(ctx, server, rpcapi.EnumIpTable{HubName: "HQ"})
		if err != nil || ip.HubName != "HQ" || len(ip.IpTable) != 5 {
			t.Fatalf("EnumIpTable = %+v, %v", ip, err)
		}
		// an empty Hub answers empty lists, never nil
		e, err := a.EnumSession(ctx, server, rpcapi.EnumSession{HubName: "DEFAULT"})
		if err != nil || e.SessionList == nil || len(e.SessionList) != 0 {
			t.Fatalf("empty EnumSession = %+v, %v", e, err)
		}
	})

	t.Run("hub names", func(t *testing.T) {
		f, a := newFake(t)
		populate(f)
		_, err := a.EnumSession(ctx, server, rpcapi.EnumSession{})
		wantCode(t, "EnumSession without hub", err, 38)
		_, err = a.EnumMacTable(ctx, server, rpcapi.EnumMacTable{HubName: "NOPE"})
		wantCode(t, "EnumMacTable unknown hub", err, 8)
		_, err = a.DeleteIpTable(ctx, server, rpcapi.DeleteTable{HubName: "", Key: 1})
		wantCode(t, "DeleteIpTable without hub", err, 38)
		_, err = a.GetSessionStatus(ctx, server, rpcapi.SessionStatus{HubName: "NOPE", Name: "x"})
		wantCode(t, "GetSessionStatus unknown hub", err, 8)
	})

	t.Run("delete session", func(t *testing.T) {
		f, a := newFake(t)
		populate(f)
		del := func(name string) error {
			_, err := a.DeleteSession(ctx, server, rpcapi.DeleteSession{HubName: "HQ", Name: name})
			return err
		}
		wantCode(t, "Cascade", del("SID-LINK-1"), 73)
		wantCode(t, "SecureNAT", del("SID-SECURENAT-1"), 78)
		wantCode(t, "Local Bridge", del("SID-BRIDGE-1"), 82)
		wantCode(t, "L3 Switch", del("SID-L3-1"), 91)
		if got := len(f.Sessions("HQ")); got != 5 {
			t.Fatalf("%d sessions after the refusals, want 5", got)
		}
		wantCode(t, "missing", del("SID-NOPE"), 29)
		wantCode(t, "empty name", del(""), 38)
		_, err := a.GetSessionStatus(ctx, server, rpcapi.SessionStatus{HubName: "HQ", Name: "SID-NOPE"})
		wantCode(t, "status of a missing session", err, 29)
		_, err = a.GetSessionStatus(ctx, server, rpcapi.SessionStatus{HubName: "HQ"})
		wantCode(t, "status without name", err, 38)

		if err := del("SID-ALICE-1"); err != nil {
			t.Fatal(err)
		}
		if got := names(f.Sessions("HQ")); slices.Contains(got, "SID-ALICE-1") || len(got) != 4 {
			t.Fatalf("sessions after the delete = %v", got)
		}
		for _, e := range f.MacTable("HQ") {
			if e.SessionName == "SID-ALICE-1" {
				t.Fatalf("MAC entry of the closed session is still there: %+v", e)
			}
		}
		for _, e := range f.IPTable("HQ") {
			if e.SessionName == "SID-ALICE-1" {
				t.Fatalf("IP entry of the closed session is still there: %+v", e)
			}
		}
		if len(f.MacTable("HQ")) != 4 || len(f.IPTable("HQ")) != 4 {
			t.Fatalf("tables = %d MAC, %d IP, want 4 and 4", len(f.MacTable("HQ")), len(f.IPTable("HQ")))
		}
		l, err := a.EnumSession(ctx, server, rpcapi.EnumSession{HubName: "HQ"})
		if err != nil || len(l.SessionList) != 4 {
			t.Fatalf("EnumSession after the delete = %+v, %v", l, err)
		}
		if got := names(f.Sessions("OTHER")); len(got) != 1 {
			t.Fatalf("the other Hub lost a session: %v", got)
		}
	})

	t.Run("delete table entries", func(t *testing.T) {
		f, a := newFake(t)
		f.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-A-1"}})
		f.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 7, SessionName: "SID-A-1", IpAddress: "192.168.30.1"})
		f.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 7, SessionName: "SID-A-1", IpAddress: "192.168.31.1"})
		f.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 8, SessionName: "SID-A-1", IpAddress: "192.168.32.1"})
		f.AddMac("HQ", rpcapi.EnumMacTableItem{Key: 5, SessionName: "SID-A-1", MacAddress: []byte{0, 0, 0, 0, 0, 1}, VlanId: 10})
		f.AddMac("HQ", rpcapi.EnumMacTableItem{Key: 5, SessionName: "SID-A-1", MacAddress: []byte{0, 0, 0, 0, 0, 1}, VlanId: 20})
		if _, err := a.DeleteIpTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 7}); err != nil {
			t.Fatal(err)
		}
		var ips []string
		for _, e := range f.IPTable("HQ") {
			ips = append(ips, e.IpAddress)
		}
		if !slices.Equal(ips, []string{"192.168.31.1", "192.168.32.1"}) {
			t.Fatalf("IP table after DeleteIpTable{Key:7} = %v, want the first entry with the key gone", ips)
		}
		_, err := a.DeleteIpTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 99})
		wantCode(t, "missing IP key", err, 29)
		if _, err := a.DeleteMacTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 5}); err != nil {
			t.Fatal(err)
		}
		if m := f.MacTable("HQ"); len(m) != 1 || m[0].VlanId != 20 {
			t.Fatalf("MAC table after DeleteMacTable{Key:5} = %+v", m)
		}
		_, err = a.DeleteMacTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 99})
		wantCode(t, "missing MAC key", err, 29)
	})

	t.Run("accessors return copies", func(t *testing.T) {
		f, _ := newFake(t)
		f.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-A-1", UniqueId: []byte{1, 2}}})
		f.AddMac("HQ", rpcapi.EnumMacTableItem{Key: 1, MacAddress: []byte{1, 2, 3, 4, 5, 6}})
		f.Sessions("HQ")[0].UniqueId[0] = 9
		f.MacTable("HQ")[0].MacAddress[0] = 9
		if f.Sessions("HQ")[0].UniqueId[0] != 1 || f.MacTable("HQ")[0].MacAddress[0] != 1 {
			t.Fatal("an accessor shares memory with the fake")
		}
		if f.Sessions("NOPE") != nil || f.MacTable("NOPE") != nil || f.IPTable("NOPE") != nil {
			t.Fatal("a missing Hub has lists")
		}
	})

	t.Run("virtual hub administrator", func(t *testing.T) {
		f, a := newFake(t)
		populate(f)
		for _, o := range []string{"no_enum_session", "no_query_session", "no_disconnect_session", "no_delete_mactable", "no_delete_iptable"} {
			f.SetHubAdminOption("HQ", o, 1)
		}
		_, err := a.EnumSession(ctx, hubAdmin, rpcapi.EnumSession{HubName: "HQ"})
		wantCode(t, "EnumSession", err, 52)
		_, err = a.GetSessionStatus(ctx, hubAdmin, rpcapi.SessionStatus{HubName: "HQ", Name: "SID-ALICE-1"})
		wantCode(t, "GetSessionStatus", err, 52)
		_, err = a.DeleteSession(ctx, hubAdmin, rpcapi.DeleteSession{HubName: "HQ", Name: "SID-ALICE-1"})
		wantCode(t, "DeleteSession", err, 52)
		_, err = a.DeleteMacTable(ctx, hubAdmin, rpcapi.DeleteTable{HubName: "HQ", Key: 100})
		wantCode(t, "DeleteMacTable", err, 52)
		_, err = a.DeleteIpTable(ctx, hubAdmin, rpcapi.DeleteTable{HubName: "HQ", Key: 200})
		wantCode(t, "DeleteIpTable", err, 52)
		// no option limits the tables
		if m, err := a.EnumMacTable(ctx, hubAdmin, rpcapi.EnumMacTable{HubName: "HQ"}); err != nil || len(m.MacTable) != 5 {
			t.Fatalf("EnumMacTable = %+v, %v", m, err)
		}
		if ip, err := a.EnumIpTable(ctx, hubAdmin, rpcapi.EnumIpTable{HubName: "HQ"}); err != nil || len(ip.IpTable) != 5 {
			t.Fatalf("EnumIpTable = %+v, %v", ip, err)
		}
		// another Hub is not the administrator's
		_, err = a.EnumMacTable(ctx, hubAdmin, rpcapi.EnumMacTable{HubName: "OTHER"})
		wantCode(t, "EnumMacTable of another Hub", err, 52)
		// the server administrator is not blocked
		if l, err := a.EnumSession(ctx, server, rpcapi.EnumSession{HubName: "HQ"}); err != nil || len(l.SessionList) != 5 {
			t.Fatalf("EnumSession as server administrator = %+v, %v", l, err)
		}
		if _, err := a.DeleteSession(ctx, server, rpcapi.DeleteSession{HubName: "HQ", Name: "SID-ALICE-1"}); err != nil {
			t.Fatal(err)
		}
		// without the options the Hub administrator is let through
		for _, o := range []string{"no_enum_session", "no_delete_iptable"} {
			f.SetHubAdminOption("HQ", o, 0)
		}
		if l, err := a.EnumSession(ctx, hubAdmin, rpcapi.EnumSession{HubName: "HQ"}); err != nil || len(l.SessionList) != 4 {
			t.Fatalf("EnumSession = %+v, %v", l, err)
		}
		if _, err := a.DeleteIpTable(ctx, hubAdmin, rpcapi.DeleteTable{HubName: "HQ", Key: 201}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ignore deletes", func(t *testing.T) {
		f, a := newFake(t)
		populate(f)
		f.IgnoreDeletes(true)
		if _, err := a.DeleteSession(ctx, server, rpcapi.DeleteSession{HubName: "HQ", Name: "SID-ALICE-1"}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.DeleteMacTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 100}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.DeleteIpTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 200}); err != nil {
			t.Fatal(err)
		}
		if len(f.Sessions("HQ")) != 5 || len(f.MacTable("HQ")) != 5 || len(f.IPTable("HQ")) != 5 {
			t.Fatal("a list changed although deletes are ignored")
		}
		// a name or key that is not there answers OK too, as a Cluster Controller does
		if _, err := a.DeleteSession(ctx, server, rpcapi.DeleteSession{HubName: "HQ", Name: "SID-NOPE"}); err != nil {
			t.Fatalf("DeleteSession of a missing name: %v", err)
		}
		if _, err := a.DeleteMacTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 999}); err != nil {
			t.Fatalf("DeleteMacTable of a missing key: %v", err)
		}
		if _, err := a.DeleteIpTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 999}); err != nil {
			t.Fatalf("DeleteIpTable of a missing key: %v", err)
		}
		// a system session that exists is still refused, and an empty name is still 38
		_, err := a.DeleteSession(ctx, server, rpcapi.DeleteSession{HubName: "HQ", Name: "SID-LINK-1"})
		wantCode(t, "Cascade under IgnoreDeletes", err, 73)
		_, err = a.DeleteSession(ctx, server, rpcapi.DeleteSession{HubName: "HQ"})
		wantCode(t, "empty name under IgnoreDeletes", err, 38)
		if len(f.Sessions("HQ")) != 5 || len(f.MacTable("HQ")) != 5 || len(f.IPTable("HQ")) != 5 {
			t.Fatal("a list changed although deletes are ignored")
		}
		f.IgnoreDeletes(false)
		_, err = a.DeleteSession(ctx, server, rpcapi.DeleteSession{HubName: "HQ", Name: "SID-NOPE"})
		wantCode(t, "missing name without IgnoreDeletes", err, 29)
		if _, err := a.DeleteSession(ctx, server, rpcapi.DeleteSession{HubName: "HQ", Name: "SID-ALICE-1"}); err != nil {
			t.Fatal(err)
		}
		if len(f.Sessions("HQ")) != 4 {
			t.Fatal("the delete did nothing after IgnoreDeletes(false)")
		}
	})

	t.Run("delete all of a key", func(t *testing.T) {
		f, a := newFake(t)
		populate(f)
		f.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 300, IpAddress: "10.9.0.1", SessionName: "SID-ALICE-1"})
		f.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 300, IpAddress: "10.9.0.2", SessionName: "SID-ALICE-1"})
		f.AddMac("HQ", rpcapi.EnumMacTableItem{Key: 301, MacAddress: []byte{2, 0, 0, 0, 0, 1}, SessionName: "SID-ALICE-1"})
		f.AddMac("HQ", rpcapi.EnumMacTableItem{Key: 301, MacAddress: []byte{2, 0, 0, 0, 0, 2}, SessionName: "SID-ALICE-1"})
		macs, ips := len(f.MacTable("HQ")), len(f.IPTable("HQ"))
		// the default is the real one: the first entry of the key goes
		if _, err := a.DeleteIpTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 300}); err != nil {
			t.Fatal(err)
		}
		if len(f.IPTable("HQ")) != ips-1 {
			t.Fatalf("%d entries, want %d", len(f.IPTable("HQ")), ips-1)
		}
		f.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 300, IpAddress: "10.9.0.3", SessionName: "SID-ALICE-1"})
		f.DeleteAllOfKey(true)
		if _, err := a.DeleteIpTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 300}); err != nil {
			t.Fatal(err)
		}
		if len(f.IPTable("HQ")) != ips-2 {
			t.Fatalf("%d IP entries, want %d: every entry of the key goes", len(f.IPTable("HQ")), ips-2)
		}
		if _, err := a.DeleteMacTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 301}); err != nil {
			t.Fatal(err)
		}
		if len(f.MacTable("HQ")) != macs-2 {
			t.Fatalf("%d MAC entries, want %d", len(f.MacTable("HQ")), macs-2)
		}
		_, err := a.DeleteMacTable(ctx, server, rpcapi.DeleteTable{HubName: "HQ", Key: 301})
		wantCode(t, "missing key", err, 29)
	})
}
