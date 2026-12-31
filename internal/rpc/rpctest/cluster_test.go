// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeCluster(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"}
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ")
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
	// restarted waits for the n-th restart of the fake and for its answer.
	restarted := func(t *testing.T, f *rpctest.FakeServer, a rpcapi.API, n int) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if f.Restarts() == n {
				if _, err := a.GetServerStatus(ctx, server); err == nil {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("no restart: Restarts() = %d, want %d", f.Restarts(), n)
			}
		}
	}
	hubTypes := func(f *rpctest.FakeServer) map[string]rpcapi.HubType {
		out := map[string]rpcapi.HubType{}
		for _, h := range f.Hubs() {
			out[h.Name] = h.Type
		}
		return out
	}
	member := rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmMember, NumPort: 2, Ports: []uint32{443, 992},
		ControllerName: "controller.example", ControllerPort: 5555, MemberPasswordPlaintext: "ctrl-pw", Weight: 150}

	t.Run("a stand-alone server", func(t *testing.T) {
		_, a := newFake(t)
		got, err := a.GetFarmSetting(ctx, server)
		if err != nil {
			t.Fatal(err)
		}
		if got.ServerType != rpcapi.ServerTypeStandalone || got.Weight != 100 || got.ControllerOnly || len(got.Ports) != 0 ||
			got.PublicIp != "0.0.0.0" || got.ControllerName != "" || got.ControllerPort != 0 || got.MemberPasswordPlaintext != "" {
			t.Errorf("GetFarmSetting = %+v", got)
		}
		_, err = a.EnumFarmMember(ctx, server)
		wantCode(t, "EnumFarmMember", err, 46)
		_, err = a.GetFarmInfo(ctx, server, rpcapi.FarmInfo{Id: 1})
		wantCode(t, "GetFarmInfo", err, 46)
		_, err = a.GetFarmConnectionStatus(ctx, server)
		wantCode(t, "GetFarmConnectionStatus", err, 55)
	})

	t.Run("the server administrator alone sets it", func(t *testing.T) {
		f, a := newFake(t)
		_, err := a.SetFarmSetting(ctx, hubAdmin, rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController})
		wantCode(t, "SetFarmSetting of a Virtual Hub Administrator", err, 52)
		if _, err := a.GetFarmSetting(ctx, hubAdmin); err != nil {
			t.Errorf("GetFarmSetting of a Virtual Hub Administrator: %v", err)
		}
		if f.Restarts() != 0 {
			t.Errorf("%d restarts", f.Restarts())
		}
	})

	t.Run("no clustering in the capabilities", func(t *testing.T) {
		f, a := newFake(t)
		f.SetCaps("b_support_cluster", 0)
		_, err := a.SetFarmSetting(ctx, server, rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController})
		wantCode(t, "controller", err, 33)
		_, err = a.SetFarmSetting(ctx, server, member)
		wantCode(t, "member", err, 33)
		// Stand-alone is always allowed, and restarts the server as any other.
		if _, err := a.SetFarmSetting(ctx, server, rpcapi.Farm{ServerType: rpcapi.ServerTypeStandalone}); err != nil {
			t.Fatal(err)
		}
		restarted(t, f, a, 1)
	})

	t.Run("controller and back", func(t *testing.T) {
		f, a := newFake(t)
		before, err := a.GetServerStatus(ctx, server)
		if err != nil {
			t.Fatal(err)
		}
		rev := f.ConfigRevision()
		if _, err := a.SetFarmSetting(ctx, server, rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, ControllerOnly: true}); err != nil {
			t.Fatal(err)
		}
		restarted(t, f, a, 1)
		after, err := a.GetServerStatus(ctx, server)
		if err != nil || !after.StartTime.After(before.StartTime.Time) {
			t.Errorf("StartTime %v after %v, error %v", after.StartTime, before.StartTime, err)
		}
		if f.ConfigRevision() == rev {
			t.Error("the ConfigRevision did not change")
		}
		got, err := a.GetFarmSetting(ctx, server)
		if err != nil || got.ServerType != rpcapi.ServerTypeFarmController || !got.ControllerOnly || got.Weight != 100 {
			t.Fatalf("GetFarmSetting = %+v, %v", got, err)
		}
		// Every Hub the server had is dynamic now, and its administrator
		// still signs in.
		if types := hubTypes(f); types["DEFAULT"] != rpcapi.HubTypeFarmDynamic || types["HQ"] != rpcapi.HubTypeFarmDynamic {
			t.Errorf("Hub types %v", types)
		}
		if _, err := a.GetHubStatus(ctx, hubAdmin, rpcapi.HubStatus{HubName: "HQ"}); err != nil {
			t.Errorf("the Virtual Hub Administrator on a controller: %v", err)
		}
		if _, err := a.CreateHub(ctx, server, rpcapi.CreateHub{HubName: "STAT", Online: true, HubType: rpcapi.HubTypeFarmStatic}); err != nil {
			t.Fatal(err)
		}
		_, err = a.SetHub(ctx, server, rpcapi.CreateHub{HubName: "STAT", Online: true, HubType: rpcapi.HubTypeFarmDynamic})
		wantCode(t, "SetHub to another type", err, 33)

		// The controller lists itself, with the static Hub it hosts.
		list, err := a.EnumFarmMember(ctx, server)
		if err != nil || list.NumFarm != 1 || len(list.FarmMemberList) != 1 {
			t.Fatalf("EnumFarmMember = %+v, %v", list, err)
		}
		me := list.FarmMemberList[0]
		if !me.Controller || me.Ip != "127.0.0.1" || me.Hostname == "" || me.NumHubs != 1 || !me.ConnectedTime.Equal(after.StartTime.Time) {
			t.Errorf("the controller in its list: %+v", me)
		}
		info, err := a.GetFarmInfo(ctx, server, rpcapi.FarmInfo{Id: me.Id})
		if err != nil {
			t.Fatal(err)
		}
		if !info.Controller || !slices.Equal(info.Ports, []uint32{443, 992, 1194, 5555}) || !bytes.Equal(info.ServerCert, f.Cert().Raw) ||
			len(info.HubsList) != 1 || info.HubsList[0].HubName != "STAT" || info.HubsList[0].DynamicHub || info.Weight != 100 {
			t.Errorf("GetFarmInfo = %+v", info)
		}
		_, err = a.GetFarmInfo(ctx, server, rpcapi.FarmInfo{Id: me.Id + 99})
		wantCode(t, "GetFarmInfo of no member", err, 29)
		_, err = a.GetFarmConnectionStatus(ctx, server)
		wantCode(t, "GetFarmConnectionStatus on a controller", err, 55)

		if _, err := a.SetFarmSetting(ctx, server, rpcapi.Farm{ServerType: rpcapi.ServerTypeStandalone}); err != nil {
			t.Fatal(err)
		}
		restarted(t, f, a, 2)
		if types := hubTypes(f); len(types) != 3 || types["DEFAULT"] != rpcapi.HubTypeStandalone || types["HQ"] != rpcapi.HubTypeStandalone || types["STAT"] != rpcapi.HubTypeStandalone {
			t.Errorf("Hub types back on a stand-alone server: %v", types)
		}
	})

	t.Run("the members of a controller", func(t *testing.T) {
		f, a := newFake(t)
		f.SetServerType(rpcapi.ServerTypeFarmController)
		joined := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		f.SetFarmMembers(rpctest.FakeFarmMember{Hostname: "member1", IP: "198.51.100.7", ConnectedTime: joined, Point: 90000, Weight: 150,
			Ports: []uint32{443}, Cert: f.Cert().Raw, Hubs: []rpcapi.FarmHub{{HubName: "DYN", DynamicHub: true}}, Sessions: 3, TCPConnections: 6,
			ClientLicenses: 2, BridgeLicenses: 1})
		list, err := a.EnumFarmMember(ctx, server)
		if err != nil || len(list.FarmMemberList) != 2 {
			t.Fatalf("EnumFarmMember = %+v, %v", list, err)
		}
		m := list.FarmMemberList[1]
		if m.Controller || m.Hostname != "member1" || m.Ip != "198.51.100.7" || !m.ConnectedTime.Equal(joined) || m.Point != 90000 ||
			m.NumSessions != 3 || m.NumTcpConnections != 6 || m.NumHubs != 1 || m.AssignedClientLicense != 2 || m.AssignedBridgeLicense != 1 {
			t.Errorf("the member = %+v", m)
		}
		// As on the real servers every member has the same Id, and GetFarmInfo
		// answers the first of them: the controller.
		if m.Id != list.FarmMemberList[0].Id {
			t.Errorf("Ids %d and %d, want the same", list.FarmMemberList[0].Id, m.Id)
		}
		info, err := a.GetFarmInfo(ctx, server, rpcapi.FarmInfo{Id: m.Id})
		if err != nil || !info.Controller {
			t.Errorf("GetFarmInfo of the shared Id = %+v, %v", info, err)
		}

		f.SetFarmDistinctIDs(true)
		list, err = a.EnumFarmMember(ctx, server)
		if err != nil || len(list.FarmMemberList) != 2 || list.FarmMemberList[0].Id == list.FarmMemberList[1].Id || list.FarmMemberList[1].Id != f.FarmMemberID(1) {
			t.Fatalf("EnumFarmMember with distinct Ids = %+v, %v", list, err)
		}
		info, err = a.GetFarmInfo(ctx, server, rpcapi.FarmInfo{Id: f.FarmMemberID(1)})
		if err != nil {
			t.Fatal(err)
		}
		if info.Controller || info.Hostname != "member1" || info.Weight != 150 || !slices.Equal(info.Ports, []uint32{443}) ||
			len(info.HubsList) != 1 || !info.HubsList[0].DynamicHub || info.NumSessions != 3 || info.NumTcpConnections != 6 || !bytes.Equal(info.ServerCert, f.Cert().Raw) {
			t.Errorf("GetFarmInfo of the member = %+v", info)
		}
	})

	t.Run("member and back", func(t *testing.T) {
		f, a := newFake(t)
		if _, err := a.AddWgk(ctx, server, rpcapi.WgkList{Key: []string{"k1"}, Hub: []string{"HQ"}, User: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		out, err := a.SetFarmSetting(ctx, server, member)
		if err != nil {
			t.Fatal(err)
		}
		if out.ServerType != rpcapi.ServerTypeFarmMember {
			t.Errorf("the reply = %+v", out)
		}
		restarted(t, f, a, 1)
		got, err := a.GetFarmSetting(ctx, server)
		if err != nil {
			t.Fatal(err)
		}
		if got.ServerType != rpcapi.ServerTypeFarmMember || got.Weight != 150 || !slices.Equal(got.Ports, []uint32{443, 992}) || got.PublicIp != "0.0.0.0" ||
			got.ControllerName != "controller.example" || got.ControllerPort != 5555 {
			t.Errorf("GetFarmSetting = %+v", got)
		}
		// The password is kept and never returned.
		if got.MemberPasswordPlaintext != "" {
			t.Errorf("GetFarmSetting returns the password %q", got.MemberPasswordPlaintext)
		}
		if f.FarmSetting().MemberPasswordPlaintext != "ctrl-pw" {
			t.Errorf("the fake holds the password %q", f.FarmSetting().MemberPasswordPlaintext)
		}

		// GetHub answers 46 before any other check; the Hubs are gone, and so
		// are their administrators and the WireGuard keys.
		_, err = a.GetHub(ctx, server, rpcapi.CreateHub{HubName: "HQ"})
		wantCode(t, "GetHub of a Hub it had", err, 46)
		_, err = a.GetHub(ctx, server, rpcapi.CreateHub{HubName: "no such hub"})
		wantCode(t, "GetHub of no Hub", err, 46)
		if len(f.Hubs()) != 0 || len(f.Wgk().Key) != 0 {
			t.Errorf("Hubs %v, WireGuard keys %v", f.Hubs(), f.Wgk().Key)
		}
		if _, err := a.Test(ctx, hubAdmin, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnauthorized) {
			t.Errorf("the Virtual Hub Administrator on a member: %v, want unauthorized", err)
		}
		cfg, err := a.GetConfig(ctx, server)
		if err != nil || strings.Contains(string(cfg.FileData), "declare VirtualHUB") || !strings.Contains(string(cfg.FileData), "uint ServerType 2") {
			t.Errorf("the configuration of a member (error %v):\n%s", err, cfg.FileData)
		}

		st, err := a.GetFarmConnectionStatus(ctx, server)
		if err != nil || !st.Online || st.Port != 5555 || st.LastError != 0 || st.NumConnected != 1 {
			t.Errorf("GetFarmConnectionStatus = %+v, %v", st, err)
		}
		f.SetFarmConnectionStatus(rpcapi.FarmConnectionStatus{Ip: "0.0.0.0", LastError: 12, NumTry: 4, NumFailed: 4})
		st, err = a.GetFarmConnectionStatus(ctx, server)
		if err != nil || st.Online || st.LastError != 12 || st.NumFailed != 4 {
			t.Errorf("GetFarmConnectionStatus offline = %+v, %v", st, err)
		}
		_, err = a.EnumFarmMember(ctx, server)
		wantCode(t, "EnumFarmMember on a member", err, 46)

		// An empty password leaves the one the server has.
		again := member
		again.MemberPasswordPlaintext, again.ControllerName = "", "other.example"
		if _, err := a.SetFarmSetting(ctx, server, again); err != nil {
			t.Fatal(err)
		}
		restarted(t, f, a, 2)
		if got := f.FarmSetting(); got.MemberPasswordPlaintext != "ctrl-pw" || got.ControllerName != "other.example" {
			t.Errorf("after an empty password: %+v", got)
		}

		// Back to a stand-alone server: no Hub at all.
		if _, err := a.SetFarmSetting(ctx, server, rpcapi.Farm{ServerType: rpcapi.ServerTypeStandalone}); err != nil {
			t.Fatal(err)
		}
		restarted(t, f, a, 3)
		list, err := a.EnumHub(ctx, server)
		if err != nil || len(list.HubList) != 0 {
			t.Errorf("EnumHub back on a stand-alone server = %+v, %v", list, err)
		}
		if got, err := a.GetFarmSetting(ctx, server); err != nil || got.ServerType != rpcapi.ServerTypeStandalone || len(got.Ports) != 0 || got.ControllerName != "" {
			t.Errorf("GetFarmSetting = %+v, %v", got, err)
		}
	})

	// SiSetServerType leaves in silence: the call is answered without an
	// error, nothing changes and the server does not restart.
	t.Run("the silent exit", func(t *testing.T) {
		f, a := newFake(t)
		tooMany := make([]uint32, 129)
		for i := range tooMany {
			tooMany[i] = uint32(1000 + i)
		}
		for name, in := range map[string]rpcapi.Farm{
			"no port":            {ServerType: rpcapi.ServerTypeFarmMember, ControllerName: "c.example", ControllerPort: 5555, MemberPasswordPlaintext: "pw"},
			"too many ports":     {ServerType: rpcapi.ServerTypeFarmMember, Ports: tooMany, ControllerName: "c.example", ControllerPort: 5555, MemberPasswordPlaintext: "pw"},
			"no controller port": {ServerType: rpcapi.ServerTypeFarmMember, Ports: []uint32{443}, ControllerName: "c.example", MemberPasswordPlaintext: "pw"},
		} {
			if _, err := a.SetFarmSetting(ctx, server, in); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		// A restart would follow the reply by the delay of the fake.
		time.Sleep(150 * time.Millisecond)
		if f.Restarts() != 0 {
			t.Errorf("%d restarts", f.Restarts())
		}
		got, err := a.GetFarmSetting(ctx, server)
		if err != nil || got.ServerType != rpcapi.ServerTypeStandalone {
			t.Errorf("GetFarmSetting = %+v, %v", got, err)
		}
		if f.FarmSetting().MemberPasswordPlaintext != "" || len(f.Hubs()) != 2 {
			t.Errorf("the server changed: %+v, Hubs %v", f.FarmSetting(), f.Hubs())
		}
	})
}
