// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"slices"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeHubLog(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Username: "administrator", Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"}
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ", "OTHER")
		f.SetHubPassword("HQ", "hqpw")
		return f, rpcapi.New(rawClient(t, f))
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	get := func(t *testing.T, a rpcapi.API, cred rpc.Credential, hub string) rpcapi.HubLog {
		t.Helper()
		got, err := a.GetHubLog(ctx, cred, rpcapi.HubLog{HubName: hub})
		if err != nil {
			t.Fatalf("GetHubLog(%q): %v", hub, err)
		}
		// StGetHubLog does not zero the reply: the Hub name is echoed as sent,
		// spelling included. The rest of the tests compare the settings only.
		if got.HubName != hub {
			t.Fatalf("GetHubLog(%q) answers the Hub name %q", hub, got.HubName)
		}
		got.HubName = ""
		return got
	}
	cfg := func(c ...rpcapi.PacketLogSetting) []rpcapi.PacketLogSetting {
		return append(slices.Clone(c), make([]rpcapi.PacketLogSetting, 16-len(c))...)
	}
	// What a new Hub holds: both logs on, rotation by day, TCP connections and
	// DHCP headers only.
	fresh := rpcapi.HubLog{
		SaveSecurityLog: true, SecurityLogSwitchType: rpcapi.LogSwitchTypeDay,
		SavePacketLog: true, PacketLogSwitchType: rpcapi.LogSwitchTypeDay,
		PacketLogConfig: cfg(1, 0, 1),
	}
	same := func(a, b rpcapi.HubLog) bool {
		return a.HubName == b.HubName && a.SaveSecurityLog == b.SaveSecurityLog && a.SecurityLogSwitchType == b.SecurityLogSwitchType &&
			a.SavePacketLog == b.SavePacketLog && a.PacketLogSwitchType == b.PacketLogSwitchType && slices.Equal(a.PacketLogConfig, b.PacketLogConfig)
	}
	set := func(sec bool, secCycle rpcapi.LogSwitchType, pkt bool, pktCycle rpcapi.LogSwitchType, c []rpcapi.PacketLogSetting) rpcapi.HubLog {
		return rpcapi.HubLog{HubName: "HQ", SaveSecurityLog: sec, SecurityLogSwitchType: secCycle, SavePacketLog: pkt, PacketLogSwitchType: pktCycle, PacketLogConfig: c}
	}

	t.Run("a new Hub has the defaults", func(t *testing.T) {
		f, a := newFake(t)
		if got := get(t, a, server, "HQ"); !same(got, fresh) {
			t.Fatalf("a new Hub reports %+v, want %+v", got, fresh)
		}
		if got := f.HubLog("hq"); !same(got, fresh) {
			t.Fatalf("HubLog = %+v, want %+v", got, fresh)
		}
		if n := len(f.HubLog("HQ").PacketLogConfig); n != 16 {
			t.Fatalf("HubLog has %d contents, want 16", n)
		}
	})

	t.Run("values come back as sent", func(t *testing.T) {
		f, a := newFake(t)
		want := set(false, rpcapi.LogSwitchTypeSecond, true, rpcapi.LogSwitchTypeMonth, cfg(2, 0, 1, 2, 0, 1, 2, 0))
		out, err := a.SetHubLog(ctx, server, want)
		if err != nil {
			t.Fatal(err)
		}
		if !same(out, want) {
			t.Fatalf("SetHubLog answers %+v, want what was sent %+v", out, want)
		}
		want.HubName = ""
		if got := get(t, a, server, "hq"); !same(got, want) {
			t.Fatalf("GetHubLog = %+v, want %+v", got, want)
		}
		if got := f.HubLog("HQ"); !same(got, want) {
			t.Fatalf("HubLog = %+v, want %+v", got, want)
		}
		if got := get(t, a, server, "OTHER"); !same(got, fresh) {
			t.Fatalf("another Hub reports %+v", got)
		}
	})

	t.Run("sec off/1, pkt on/5", func(t *testing.T) {
		_, a := newFake(t)
		want := set(false, 1, true, 5, cfg(2, 0, 1, 2, 0, 1, 2, 0))
		if _, err := a.SetHubLog(ctx, server, want); err != nil {
			t.Fatal(err)
		}
		want.HubName = ""
		if got := get(t, a, server, "HQ"); !same(got, want) {
			t.Fatalf("GetHubLog = %+v, want %+v", got, want)
		}
	})

	t.Run("out of range values are kept, the server does not check", func(t *testing.T) {
		f, a := newFake(t)
		want := set(true, 9, true, 7, cfg(7, 0, 3, 2, 0, 1, 2, 0))
		if _, err := a.SetHubLog(ctx, server, want); err != nil {
			t.Fatal(err)
		}
		want.HubName = ""
		if got := get(t, a, server, "HQ"); !same(got, want) {
			t.Fatalf("GetHubLog = %+v, want %+v", got, want)
		}
		if got := f.HubLog("HQ"); !same(got, want) {
			t.Fatalf("HubLog = %+v, want %+v", got, want)
		}
	})

	t.Run("a short or long list is stored as 16 contents", func(t *testing.T) {
		_, a := newFake(t)
		in := set(true, 4, true, 4, []rpcapi.PacketLogSetting{2, 2})
		if _, err := a.SetHubLog(ctx, server, in); err != nil {
			t.Fatal(err)
		}
		if got := get(t, a, server, "HQ").PacketLogConfig; !slices.Equal(got, cfg(2, 2)) {
			t.Fatalf("a short list is stored as %v", got)
		}
		long := make([]rpcapi.PacketLogSetting, 20)
		for i := range long {
			long[i] = 1
		}
		in.PacketLogConfig = long
		if _, err := a.SetHubLog(ctx, server, in); err != nil {
			t.Fatal(err)
		}
		if got := get(t, a, server, "HQ").PacketLogConfig; !slices.Equal(got, slices.Repeat([]rpcapi.PacketLogSetting{1}, 16)) {
			t.Fatalf("a long list is stored as %v", got)
		}
	})

	t.Run("Hub Administrator reads and writes its Hub", func(t *testing.T) {
		_, a := newFake(t)
		want := set(true, 3, false, 2, cfg(0, 1, 2))
		if _, err := a.SetHubLog(ctx, hubAdmin, want); err != nil {
			t.Fatal(err)
		}
		want.HubName = ""
		if got := get(t, a, hubAdmin, "hq"); !same(got, want) {
			t.Fatalf("GetHubLog = %+v, want %+v", got, want)
		}
	})

	t.Run("no_change_log_config closes the writes of the Hub Administrator only", func(t *testing.T) {
		f, a := newFake(t)
		f.SetHubAdminOption("HQ", "no_change_log_config", 1)
		_, err := a.SetHubLog(ctx, hubAdmin, set(false, 1, false, 1, cfg(2, 2, 2, 2, 2, 2, 2, 2)))
		wantCode(t, "SetHubLog as hub admin", err, 52)
		if got := f.HubLog("HQ"); !same(got, fresh) {
			t.Fatalf("the state changed to %+v", got)
		}
		if got := get(t, a, hubAdmin, "HQ"); !same(got, fresh) {
			t.Fatalf("GetHubLog as hub admin = %+v", got)
		}
		want := set(false, 1, false, 1, cfg(2, 2, 2, 2, 2, 2, 2, 2))
		if _, err := a.SetHubLog(ctx, server, want); err != nil {
			t.Fatalf("SetHubLog as server admin: %v", err)
		}
		want.HubName = ""
		if got := f.HubLog("HQ"); !same(got, want) {
			t.Fatalf("HubLog = %+v, want %+v", got, want)
		}
	})

	t.Run("no_change_log_switch_type keeps the stored cycles of the Hub Administrator", func(t *testing.T) {
		f, a := newFake(t)
		f.SetHubAdminOption("HQ", "no_change_log_switch_type", 1)
		if _, err := a.SetHubLog(ctx, hubAdmin, set(false, 1, false, 2, cfg(0, 2, 2))); err != nil {
			t.Fatalf("SetHubLog as hub admin: %v", err)
		}
		// The boxes and the contents are new, the two cycles are the old ones.
		want := set(false, rpcapi.LogSwitchTypeDay, false, rpcapi.LogSwitchTypeDay, cfg(0, 2, 2))
		want.HubName = ""
		if got := f.HubLog("HQ"); !same(got, want) {
			t.Fatalf("HubLog = %+v, want %+v", got, want)
		}
		// The server administrator changes them.
		if _, err := a.SetHubLog(ctx, server, set(true, 1, true, 2, cfg(0, 2, 2))); err != nil {
			t.Fatal(err)
		}
		want = set(true, 1, true, 2, cfg(0, 2, 2))
		want.HubName = ""
		if got := get(t, a, server, "HQ"); !same(got, want) {
			t.Fatalf("GetHubLog = %+v, want %+v", got, want)
		}
		// The Hub Administrator sends cycles other than the stored ones (1 and
		// 2): they are not applied, the boxes and contents are.
		if _, err := a.SetHubLog(ctx, hubAdmin, set(false, 5, true, 3, cfg(1))); err != nil {
			t.Fatal(err)
		}
		want = set(false, 1, true, 2, cfg(1))
		want.HubName = ""
		if got := f.HubLog("HQ"); !same(got, want) {
			t.Fatalf("HubLog = %+v, want %+v", got, want)
		}
	})

	t.Run("errors", func(t *testing.T) {
		f, a := newFake(t)
		_, err := a.GetHubLog(ctx, server, rpcapi.HubLog{HubName: "NOPE"})
		wantCode(t, "GetHubLog NOPE", err, 8)
		_, err = a.SetHubLog(ctx, server, rpcapi.HubLog{HubName: "NOPE", PacketLogConfig: cfg()})
		wantCode(t, "SetHubLog NOPE", err, 8)
		_, err = a.GetHubLog(ctx, server, rpcapi.HubLog{})
		wantCode(t, "GetHubLog with no Hub", err, 38)
		_, err = a.SetHubLog(ctx, server, rpcapi.HubLog{PacketLogConfig: cfg()})
		wantCode(t, "SetHubLog with no Hub", err, 38)
		// A Virtual Hub Administrator reaches its own Hub only.
		_, err = a.GetHubLog(ctx, hubAdmin, rpcapi.HubLog{HubName: "OTHER"})
		wantCode(t, "GetHubLog OTHER as hub admin", err, 52)
		_, err = a.SetHubLog(ctx, hubAdmin, rpcapi.HubLog{HubName: "OTHER", PacketLogConfig: cfg()})
		wantCode(t, "SetHubLog OTHER as hub admin", err, 52)
		if got := f.HubLog("OTHER"); !same(got, fresh) {
			t.Fatalf("OTHER changed: %+v", got)
		}
	})

	t.Run("a cluster member answers like the others, no 33", func(t *testing.T) {
		f, a := newFake(t)
		f.SetServerType(rpcapi.ServerTypeFarmMember)
		if got := get(t, a, server, "HQ"); !same(got, fresh) {
			t.Fatalf("GetHubLog on a member = %+v", got)
		}
		want := set(false, 2, false, 2, cfg(2))
		if _, err := a.SetHubLog(ctx, server, want); err != nil {
			t.Fatalf("SetHubLog on a member: %v", err)
		}
		want.HubName = ""
		if got := f.HubLog("HQ"); !same(got, want) {
			t.Fatalf("HubLog = %+v, want %+v", got, want)
		}
	})

	t.Run("SetHubLogState", func(t *testing.T) {
		f, a := newFake(t)
		want := rpcapi.HubLog{HubName: "ignored", SaveSecurityLog: true, SecurityLogSwitchType: 9, PacketLogSwitchType: 8, PacketLogConfig: cfg(5)}
		f.SetHubLogState("hq", want) // stored as given, HubName not kept
		want.HubName = ""
		if got := f.HubLog("HQ"); !same(got, want) {
			t.Fatalf("HubLog = %+v, want %+v", got, want)
		}
		if got := get(t, a, server, "HQ"); !same(got, want) {
			t.Fatalf("GetHubLog = %+v, want %+v", got, want)
		}
		if got := f.HubLog("NOPE"); got.PacketLogConfig != nil || got.SaveSecurityLog {
			t.Fatalf("an unknown Hub reports %+v", got)
		}
	})
}
