// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeBridges(t *testing.T) {
	ctx, c := context.Background(), rpc.Credential{}
	add := func(a rpcapi.API, hub, dev string, tap bool) error {
		_, err := a.AddLocalBridge(ctx, c, rpcapi.LocalBridge{HubNameLB: hub, DeviceName: dev, TapMode: tap})
		return err
	}
	enum := func(t *testing.T, a rpcapi.API) []rpcapi.LocalBridge {
		t.Helper()
		out, err := a.EnumLocalBridge(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return out.LocalBridgeList
	}
	// row finds the row for hub and device, failing the test if there is none.
	row := func(t *testing.T, rows []rpcapi.LocalBridge, hub, dev string, tap bool) rpcapi.LocalBridge {
		t.Helper()
		for _, r := range rows {
			if r.HubNameLB == hub && r.DeviceName == dev && r.TapMode == tap {
				return r
			}
		}
		t.Fatalf("no row %q/%q tap=%v in %+v", hub, dev, tap, rows)
		return rpcapi.LocalBridge{}
	}
	state := func(t *testing.T, a rpcapi.API, hub, dev string, tap bool) (online, active bool) {
		t.Helper()
		r := row(t, enum(t, a), hub, dev, tap)
		return r.Online, r.Active
	}
	wantState := func(t *testing.T, a rpcapi.API, hub, dev string, tap, online, active bool) {
		t.Helper()
		if o, ac := state(t, a, hub, dev, tap); o != online || ac != active {
			t.Fatalf("%s/%s tap=%v: online %v active %v, want %v %v", hub, dev, tap, o, ac, online, active)
		}
	}

	t.Run("add and state", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if sup, err := a.GetBridgeSupport(ctx, c); err != nil || !sup.IsBridgeSupportedOs || sup.IsWinPcapNeeded {
			t.Fatalf("GetBridgeSupport = %+v, %v", sup, err)
		}
		if rows := enum(t, a); len(rows) != 0 {
			t.Fatalf("fresh server has %+v", rows)
		}
		if err := add(a, "DEFAULT", "eth0", false); err != nil {
			t.Fatal(err)
		}
		if err := add(a, "DEFAULT", "lab", true); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "DEFAULT", "eth0", false, true, true)
		wantState(t, a, "DEFAULT", "lab", true, true, true)
		// Online and Active sent by the caller are ignored.
		if _, err := a.AddLocalBridge(ctx, c, rpcapi.LocalBridge{HubNameLB: "DEFAULT", DeviceName: "eth1", Online: true, Active: true}); err != nil {
			t.Fatal(err)
		}
		if got := f.Bridges(); !slices.Equal(got, []rpctest.FakeBridge{{Hub: "DEFAULT", Device: "eth0"}, {Hub: "DEFAULT", Device: "lab", Tap: true}, {Hub: "DEFAULT", Device: "eth1"}}) {
			t.Fatalf("Bridges() = %+v", got)
		}
		// Bridges() is a copy.
		f.Bridges()[0].Device = "x"
		if f.Bridges()[0].Device != "eth0" {
			t.Fatal("Bridges() is not a copy")
		}
	})

	t.Run("duplicates", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		for _, in := range [][3]string{{"DEFAULT", "eth0"}, {"default", "ETH0"}, {"DeFault", "Eth0"}} {
			if err := add(a, in[0], in[1], false); err != nil {
				t.Fatal(err)
			}
		}
		if got := f.Bridges(); len(got) != 1 || got[0].Hub != "DEFAULT" || got[0].Device != "eth0" {
			t.Fatalf("a duplicate was not ignored: %+v", got)
		}
		// Same Hub and adapter with the other type is a different entry.
		if err := add(a, "DEFAULT", "eth0", true); err != nil {
			t.Fatal(err)
		}
		if got := f.Bridges(); len(got) != 2 || got[1].Tap != true {
			t.Fatalf("Bridges() = %+v", got)
		}
		// The adapter name compares ASCII only: a non-ASCII capital is another name.
		if err := add(a, "DEFAULT", "è", false); err != nil {
			t.Fatal(err)
		}
		if err := add(a, "DEFAULT", "È", false); err != nil {
			t.Fatal(err)
		}
		if got := f.Bridges(); len(got) != 4 {
			t.Fatalf("non-ASCII names merged: %+v", got)
		}
	})

	t.Run("empty parameters", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if err := add(a, "", "eth0", false); apiCode(err) != 38 {
			t.Fatalf("empty Hub: %v, want 38", err)
		}
		if err := add(a, "DEFAULT", "", true); apiCode(err) != 38 {
			t.Fatalf("empty adapter: %v, want 38", err)
		}
		if len(f.Bridges()) != 0 {
			t.Fatalf("a refused add registered %+v", f.Bridges())
		}
	})

	t.Run("the Hub decides online", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if err := add(a, "LATER", "eth0", false); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "LATER", "eth0", false, false, false)
		if _, err := a.CreateHub(ctx, c, rpcapi.CreateHub{HubName: "later", Online: true}); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "LATER", "eth0", false, true, true)
		if _, err := a.SetHubOnline(ctx, c, rpcapi.SetHubOnline{HubName: "LATER", Online: false}); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "LATER", "eth0", false, false, false)
		if _, err := a.SetHubOnline(ctx, c, rpcapi.SetHubOnline{HubName: "LATER", Online: true}); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "LATER", "eth0", false, true, true)
		// Deleting the Hub leaves the bridge, off.
		if _, err := a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "LATER"}); err != nil {
			t.Fatal(err)
		}
		if len(f.Bridges()) != 1 {
			t.Fatalf("DeleteHub removed bridges: %+v", f.Bridges())
		}
		wantState(t, a, "LATER", "eth0", false, false, false)
		// A dynamic Hub of a cluster never runs a bridge (spec 3.13).
		f.AddBridgeRaw(rpctest.FakeBridge{Hub: "DYN", Device: "eth0"})
		f.SetServerType(rpcapi.ServerTypeFarmController)
		if _, err := a.CreateHub(ctx, c, rpcapi.CreateHub{HubName: "DYN", Online: true, HubType: rpcapi.HubTypeFarmDynamic}); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "DYN", "eth0", false, false, false)
	})

	t.Run("the adapter decides active", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if err := add(a, "DEFAULT", "nosuch0", false); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "DEFAULT", "nosuch0", false, true, false)

		// An adapter the listing skips (spec 3.9) works all the same.
		f.SetHiddenEthernet("dummyhi")
		if err := add(a, "DEFAULT", "dummyhi", false); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "DEFAULT", "dummyhi", false, true, true)
		eth, err := a.EnumEthernet(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range eth.EthList {
			names = append(names, e.DeviceName)
		}
		if !slices.Equal(names, []string{"eth0", "eth1"}) {
			t.Fatalf("EnumEthernet = %v, want the default two without the hidden one", names)
		}
		f.SetEthernet("enp1s0")
		eth, err = a.EnumEthernet(ctx, c)
		if err != nil || len(eth.EthList) != 1 || eth.EthList[0].DeviceName != "enp1s0" {
			t.Fatalf("EnumEthernet = %+v, %v", eth, err)
		}
		if err := add(a, "DEFAULT", "enp1s0", false); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "DEFAULT", "enp1s0", false, true, true)
		// eth0 is gone from the listing and from the machine.
		if err := add(a, "DEFAULT", "eth0", false); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "DEFAULT", "eth0", false, true, false)
	})

	t.Run("TAP names", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		for _, n := range []string{"good-name_1.x", "abcdefghijklmnop"} {
			if err := add(a, "DEFAULT", n, true); err != nil {
				t.Fatal(err)
			}
			wantState(t, a, "DEFAULT", n, true, true, true)
		}
		for _, n := range []string{"bad name!", "città", "a/b"} {
			if err := add(a, "DEFAULT", n, true); err != nil {
				t.Fatal(err)
			}
			wantState(t, a, "DEFAULT", n, true, true, false)
		}
		// A TAP does not need an adapter that exists, and a physical one does.
		wantState(t, a, "DEFAULT", "abcdefghijklmnop", true, true, true)
	})

	t.Run("TAP interface collision", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := a.CreateHub(ctx, c, rpcapi.CreateHub{HubName: "SECOND", Online: true}); err != nil {
			t.Fatal(err)
		}
		// The interface is "tap_" and the lowercase name cut to 15 bytes (3.10, 3.16).
		for _, in := range [][2]string{
			{"DEFAULT", "LAB"}, {"SECOND", "lab"}, // case only
			{"DEFAULT", "abcdefghijkX"}, {"SECOND", "abcdefghijkY"}, // past the 11th character
			{"DEFAULT", "solo"},
		} {
			if err := add(a, in[0], in[1], true); err != nil {
				t.Fatal(err)
			}
		}
		wantState(t, a, "DEFAULT", "LAB", true, true, true)
		wantState(t, a, "SECOND", "lab", true, true, false)
		wantState(t, a, "DEFAULT", "abcdefghijkX", true, true, true)
		wantState(t, a, "SECOND", "abcdefghijkY", true, true, false)
		wantState(t, a, "DEFAULT", "solo", true, true, true)
		// The physical adapter of the same name does not take the interface.
		if err := add(a, "SECOND", "SOLO", false); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "SECOND", "SOLO", false, true, false) // no such adapter, but not because of the TAP
		// Removing the first TAP frees the interface for the second.
		if _, err := a.DeleteLocalBridge(ctx, c, rpcapi.LocalBridge{HubNameLB: "DEFAULT", DeviceName: "lab"}); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "SECOND", "lab", true, true, true)
	})

	t.Run("delete", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		del := func(hub, dev string) error {
			_, err := a.DeleteLocalBridge(ctx, c, rpcapi.LocalBridge{HubNameLB: hub, DeviceName: dev})
			return err
		}
		if err := add(a, "DEFAULT", "eth0", false); err != nil {
			t.Fatal(err)
		}
		if err := del("default", "ETH0"); err != nil {
			t.Fatal(err)
		}
		if len(f.Bridges()) != 0 {
			t.Fatalf("not deleted: %+v", f.Bridges())
		}
		if err := del("DEFAULT", "eth0"); apiCode(err) != 29 {
			t.Fatalf("missing entry: %v, want 29", err)
		}
		// The type is ignored: with both entries the first registered goes.
		f.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "x1", Tap: true})
		f.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "x1"})
		if err := del("DEFAULT", "x1"); err != nil {
			t.Fatal(err)
		}
		if got := f.Bridges(); !slices.Equal(got, []rpctest.FakeBridge{{Hub: "DEFAULT", Device: "x1"}}) {
			t.Fatalf("the wrong one went: %+v", got)
		}
		// AddBridgeRaw takes spellings the server would call duplicates, and orphans.
		f.AddBridgeRaw(rpctest.FakeBridge{Hub: "default", Device: "x1"})
		f.AddBridgeRaw(rpctest.FakeBridge{Hub: "GONE", Device: "y"})
		if got := f.Bridges(); len(got) != 3 {
			t.Fatalf("Bridges() = %+v", got)
		}
		if err := del("DEFAULT", "x1"); err != nil {
			t.Fatal(err)
		}
		if got := f.Bridges(); got[0].Hub != "default" {
			t.Fatalf("the first spelling should go: %+v", got)
		}
		// Delete does not look at the support.
		f.SetBridgeSupported(false)
		if err := del("GONE", "y"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("not supported", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		f.SetBridgeSupported(false)
		if sup, err := a.GetBridgeSupport(ctx, c); err != nil || sup.IsBridgeSupportedOs {
			t.Fatalf("GetBridgeSupport = %+v, %v", sup, err)
		}
		if _, err := a.EnumLocalBridge(ctx, c); apiCode(err) != 84 {
			t.Fatalf("EnumLocalBridge: %v, want 84", err)
		}
		if err := add(a, "DEFAULT", "eth0", false); apiCode(err) != 84 {
			t.Fatalf("AddLocalBridge: %v, want 84", err)
		}
		if eth, err := a.EnumEthernet(ctx, c); err != nil || len(eth.EthList) != 0 {
			t.Fatalf("EnumEthernet = %+v, %v; want an empty list, no error", eth, err)
		}
		caps := capsMap(t, a)
		if caps["b_local_bridge"] != 0 || caps["b_tap_supported"] != 1 {
			t.Fatalf("caps = %v", caps)
		}
		f.SetBridgeSupported(true)
		if err := add(a, "DEFAULT", "eth0", false); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("caps", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		caps := capsMap(t, a)
		if caps["b_local_bridge"] != 1 || caps["b_tap_supported"] != 1 || caps["b_is_in_vm"] != 0 {
			t.Fatalf("default caps = %v", caps)
		}
		if _, ok := caps["b_is_in_vm"]; !ok {
			t.Fatal("b_is_in_vm is absent, not zero")
		}
		f.SetCaps("b_is_in_vm", 1)
		f.SetCaps("b_tap_supported", 0)
		f.SetCaps("b_other", 7)
		caps = capsMap(t, a)
		if caps["b_is_in_vm"] != 1 || caps["b_tap_supported"] != 0 || caps["b_other"] != 7 || caps["b_local_bridge"] != 1 {
			t.Fatalf("caps = %v", caps)
		}
	})

	t.Run("start delay", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		f.SetBridgeStartDelay(2)
		if err := add(a, "DEFAULT", "eth0", false); err != nil {
			t.Fatal(err)
		}
		wantState(t, a, "DEFAULT", "eth0", false, true, false)
		wantState(t, a, "DEFAULT", "eth0", false, true, false)
		wantState(t, a, "DEFAULT", "eth0", false, true, true)
		wantState(t, a, "DEFAULT", "eth0", false, true, true)
		// The delay is per bridge, and a raw entry is already running.
		if err := add(a, "DEFAULT", "eth1", false); err != nil {
			t.Fatal(err)
		}
		f.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "lab", Tap: true})
		wantState(t, a, "DEFAULT", "eth1", false, true, false)
		wantState(t, a, "DEFAULT", "lab", true, true, true)
		wantState(t, a, "DEFAULT", "eth0", false, true, true)
	})
}

func capsMap(t *testing.T, a rpcapi.API) map[string]uint32 {
	t.Helper()
	list, err := a.GetCaps(context.Background(), rpc.Credential{})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]uint32{}
	for _, c := range list.CapsList {
		m[c.CapsName] = c.CapsValue
	}
	return m
}

// RefuseAfter lets the first calls through and refuses the next one, once.
func TestFakeRefuseAfter(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}
	f.RefuseAfter("EnumLocalBridge", 1, 52)
	for i, want := range []int{-1, 52, -1} {
		_, err := a.EnumLocalBridge(ctx, c)
		if got := apiCode(err); got != want {
			t.Errorf("call %d: code %d, want %d (%v)", i+1, got, want, err)
		}
	}
	// RefuseOnce resets the skip.
	f.RefuseOnce("EnumLocalBridge", 53)
	if _, err := a.EnumLocalBridge(ctx, c); apiCode(err) != 53 {
		t.Errorf("RefuseOnce after RefuseAfter: %v", err)
	}
}

// The answers of a Linux server are those of vpnserver 5.2.5189 and of Stable
// 4.42-9798, with and without NET_RAW; those of a Windows server are read in
// Cedar/Admin.c (StGetBridgeSupport, StEnumEthVLan, StSetEnableEthVLan).
func TestFakeBridgeSupportAndVLan(t *testing.T) {
	ctx, c := context.Background(), rpc.Credential{}
	code := func(err error) int {
		var api *rpc.APIError
		if errors.As(err, &api) {
			return api.Code
		}
		return -1
	}

	t.Run("a Linux server", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if info, err := a.GetServerInfo(ctx, c); err != nil || info.OsType != rpcapi.OsTypeLINUX {
			t.Fatalf("GetServerInfo = %v, %v", info.OsType, err)
		}
		if _, err := a.EnumEthVLan(ctx, c); code(err) != 33 {
			t.Fatalf("EnumEthVLan: %v", err)
		}
		if _, err := a.SetEnableEthVLan(ctx, c, rpcapi.Test{StrValue: "eth0", IntValue: 1}); code(err) != 33 {
			t.Fatalf("SetEnableEthVLan: %v", err)
		}
		// Without the permissions of the network GetBridgeSupport says no, and
		// nothing about a capture driver.
		f.SetBridgeSupported(false)
		f.SetWinPcapNeeded(true)
		if sup, err := a.GetBridgeSupport(ctx, c); err != nil || sup.IsBridgeSupportedOs || sup.IsWinPcapNeeded {
			t.Fatalf("GetBridgeSupport = %+v, %v", sup, err)
		}
	})

	t.Run("a Windows server without its capture driver", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		f.SetOsType(rpcapi.OsTypeWINDOWS_SERVER_10)
		f.SetWinPcapNeeded(true)
		if sup, err := a.GetBridgeSupport(ctx, c); err != nil || !sup.IsBridgeSupportedOs || !sup.IsWinPcapNeeded {
			t.Fatalf("GetBridgeSupport = %+v, %v", sup, err)
		}
		if _, err := a.EnumLocalBridge(ctx, c); code(err) != 84 {
			t.Fatalf("EnumLocalBridge: %v", err)
		}
		if _, err := a.AddLocalBridge(ctx, c, rpcapi.LocalBridge{HubNameLB: "DEFAULT", DeviceName: "eth0"}); code(err) != 84 {
			t.Fatalf("AddLocalBridge: %v", err)
		}
		if caps := capsMap(t, a); caps["b_local_bridge"] != 1 {
			t.Fatalf("b_local_bridge = %d", caps["b_local_bridge"])
		}
	})

	t.Run("VLAN transparency on Windows", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		f.SetOsType(rpcapi.OsTypeWINDOWS_10)
		if list, err := a.EnumEthVLan(ctx, c); err != nil || len(list.Devices) != 0 {
			t.Fatalf("EnumEthVLan on a server without adapters = %+v, %v", list, err)
		}
		f.SetEthVLan(
			rpcapi.EnumEthVLanItem{DeviceName: "Intel(R) I350", Guid: "{A}", DeviceInstanceId: `PCI\VEN_8086`, DriverName: "e1r65x64.sys", DriverType: "Intel", Support: true},
			rpcapi.EnumEthVLanItem{DeviceName: "Realtek", Support: false},
		)
		list, err := a.EnumEthVLan(ctx, c)
		if err != nil || len(list.Devices) != 2 || list.Devices[0].DriverType != "Intel" || list.Devices[0].Enabled {
			t.Fatalf("EnumEthVLan = %+v, %v", list, err)
		}
		if _, err := a.SetEnableEthVLan(ctx, c, rpcapi.Test{StrValue: "Intel(R) I350", IntValue: 1}); err != nil {
			t.Fatal(err)
		}
		if got := f.EthVLan(); !got[0].Enabled || got[1].Enabled {
			t.Fatalf("after enabling: %+v", got)
		}
		if _, err := a.SetEnableEthVLan(ctx, c, rpcapi.Test{StrValue: "Intel(R) I350"}); err != nil || f.EthVLan()[0].Enabled {
			t.Fatalf("disabling: %v, %+v", err, f.EthVLan())
		}
		// An adapter the tool does not support, or does not know: internal error.
		for _, name := range []string{"Realtek", "nope"} {
			if _, err := a.SetEnableEthVLan(ctx, c, rpcapi.Test{StrValue: name, IntValue: 1}); code(err) != 23 {
				t.Fatalf("SetEnableEthVLan(%q): %v", name, err)
			}
		}
		// EthVLan() is a copy.
		f.EthVLan()[0].DeviceName = "x"
		if f.EthVLan()[0].DeviceName != "Intel(R) I350" {
			t.Fatal("EthVLan() is not a copy")
		}
		// Without the capability the methods are not there.
		f.SetCaps("b_support_eth_vlan", 0)
		if _, err := a.EnumEthVLan(ctx, c); code(err) != 33 {
			t.Fatalf("EnumEthVLan without the capability: %v", err)
		}
	})
}
