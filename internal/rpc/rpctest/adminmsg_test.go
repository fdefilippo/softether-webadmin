// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeAdminMsgAndDefaultAdminOptions(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"}
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ")
		f.SetHubPassword("HQ", "hqpw")
		return f, rpcapi.New(rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true))
	}
	value := func(list []rpcapi.AdminOption, name string) (rpcapi.AdminOption, bool) {
		for _, o := range list {
			if o.Name == name {
				return o, true
			}
		}
		return rpcapi.AdminOption{}, false
	}

	t.Run("the message", func(t *testing.T) {
		f, a := newFake(t)
		// Empty until it is set, for whoever asks, as on the real servers.
		for who, cred := range map[string]rpc.Credential{"server": server, "hub": hubAdmin} {
			if got, err := a.GetAdminMsg(ctx, cred); err != nil || len(got.Msg) != 0 || got.HubName != "" {
				t.Errorf("%s: GetAdminMsg = %+v, %v", who, got, err)
			}
		}
		f.SetAdminMsg("Hello\r\nè")
		for who, cred := range map[string]rpc.Credential{"server": server, "hub": hubAdmin} {
			if got, err := a.GetAdminMsg(ctx, cred); err != nil || string(got.Msg) != "Hello\r\nè" {
				t.Errorf("%s: GetAdminMsg = %q, %v", who, got.Msg, err)
			}
		}
		f.SetAdminMsg("")
		if got, err := a.GetAdminMsg(ctx, server); err != nil || len(got.Msg) != 0 {
			t.Errorf("after the reset: %q, %v", got.Msg, err)
		}
	})

	t.Run("the 41 options the real server knows", func(t *testing.T) {
		_, a := newFake(t)
		// Nobody is refused, whatever Hub the call names, and no Hub name
		// comes back.
		for who, cred := range map[string]rpc.Credential{"server": server, "hub": hubAdmin} {
			for _, hub := range []string{"", "HQ", "DEFAULT", "GHOST"} {
				got, err := a.GetDefaultHubAdminOptions(ctx, cred, rpcapi.RpcAdminOption{HubName: hub})
				if err != nil || len(got.AdminOptionList) != 41 || got.HubName != "" {
					t.Fatalf("%s, Hub %q: %d options, Hub %q, %v", who, hub, len(got.AdminOptionList), got.HubName, err)
				}
				for _, o := range got.AdminOptionList {
					if o.Value != 0 || o.Descrption == "" {
						t.Errorf("%s: %s = %d, description %q", who, o.Name, o.Value, o.Descrption)
					}
				}
				// In the order of admin_options, not the sorted one of a Hub.
				if got.AdminOptionList[0].Name != "allow_hub_admin_change_option" || got.AdminOptionList[1].Name != "max_users" {
					t.Errorf("order: %s, %s", got.AdminOptionList[0].Name, got.AdminOptionList[1].Name)
				}
			}
		}
		// They are the ones a Hub has.
		def, _ := a.GetDefaultHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{})
		hub, err := a.GetHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ"})
		if err != nil || len(hub.AdminOptionList) != 41 {
			t.Fatalf("GetHubAdminOptions: %d options, %v", len(hub.AdminOptionList), err)
		}
		for _, o := range hub.AdminOptionList {
			if d, ok := value(def.AdminOptionList, o.Name); !ok || d.Descrption != o.Descrption {
				t.Errorf("%s of the Hub: default %+v (%v)", o.Name, d, ok)
			}
		}
		// The other methods still refuse a Virtual Hub Administrator a Hub
		// that is not theirs.
		if _, err := a.GetHubAdminOptions(ctx, hubAdmin, rpcapi.RpcAdminOption{HubName: "DEFAULT"}); apiCode(err) != 52 {
			t.Errorf("GetHubAdminOptions of another Hub: %v", err)
		}
	})

	t.Run("a Cluster Member", func(t *testing.T) {
		f, a := newFake(t)
		f.SetServerType(rpcapi.ServerTypeFarmMember)
		if _, err := a.GetDefaultHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{}); !rpc.IsNotSupported(err) {
			t.Errorf("GetDefaultHubAdminOptions on a Member: %v", err)
		}
		// The message has no such limit.
		if _, err := a.GetAdminMsg(ctx, server); err != nil {
			t.Errorf("GetAdminMsg on a Member: %v", err)
		}
	})

	t.Run("a server that knows other options", func(t *testing.T) {
		f, a := newFake(t)
		f.SetDefaultHubAdminOptions(
			rpcapi.AdminOption{Name: "max_users", Value: 50},
			rpcapi.AdminOption{Name: "max_future_things", Value: 25, Descrption: "A future limit."},
			rpcapi.AdminOption{Name: "future_plain"})
		got, err := a.GetDefaultHubAdminOptions(ctx, hubAdmin, rpcapi.RpcAdminOption{})
		if err != nil || len(got.AdminOptionList) != 3 {
			t.Fatalf("%d options, %v", len(got.AdminOptionList), err)
		}
		if o := got.AdminOptionList[0]; o.Name != "max_users" || o.Value != 50 || o.Descrption == "" || o.Descrption[:2] != "If" {
			t.Errorf("max_users = %+v", o)
		}
		if o := got.AdminOptionList[1]; o.Value != 25 || o.Descrption != "A future limit." {
			t.Errorf("max_future_things = %+v", o)
		}
		if o := got.AdminOptionList[2]; o.Descrption == "" || o.Descrption[:15] != "The description" {
			t.Errorf("future_plain = %+v", o)
		}
		// A Hub made before does not have the new ones until its options are
		// written: then the ones left out come at the default of the server.
		hub, _ := a.GetHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ"})
		if _, ok := value(hub.AdminOptionList, "max_future_things"); ok || len(hub.AdminOptionList) != 41 {
			t.Fatalf("the Hub has %d options before a write", len(hub.AdminOptionList))
		}
		if _, err := a.SetHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{{Name: "max_groups", Value: 3}}}); err != nil {
			t.Fatal(err)
		}
		hub, _ = a.GetHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ"})
		if len(hub.AdminOptionList) != 4 {
			t.Fatalf("the Hub has %d options after a write: %+v", len(hub.AdminOptionList), hub.AdminOptionList)
		}
		for name, want := range map[string]uint32{"max_groups": 3, "max_users": 50, "max_future_things": 25, "future_plain": 0} {
			if o, ok := value(hub.AdminOptionList, name); !ok || o.Value != want {
				t.Errorf("%s = %+v (%v), want %d", name, o, ok, want)
			}
		}
		// The Hub reads the description the server has for its option.
		if o, _ := value(hub.AdminOptionList, "max_future_things"); o.Descrption != "A future limit." {
			t.Errorf("description of max_future_things on the Hub: %q", o.Descrption)
		}
		// An empty list is a server that knows none.
		f.SetDefaultHubAdminOptions()
		if got, err := a.GetDefaultHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{}); err != nil || len(got.AdminOptionList) != 0 {
			t.Errorf("no options: %d, %v", len(got.AdminOptionList), err)
		}
	})
}
