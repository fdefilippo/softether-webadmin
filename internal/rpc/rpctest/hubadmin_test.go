// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// optValue returns the value of the named option, failing the test if absent.
func optValue(t *testing.T, opts []rpcapi.AdminOption, name string) uint32 {
	t.Helper()
	for _, o := range opts {
		if o.Name == name {
			return o.Value
		}
	}
	t.Fatalf("option %q missing from %d options", name, len(opts))
	return 0
}

func fakeOptValue(t *testing.T, opts []rpctest.FakeOpt, name string) uint32 {
	t.Helper()
	for _, o := range opts {
		if o.Name == name {
			return o.Value
		}
	}
	t.Fatalf("option %q missing from %d options", name, len(opts))
	return 0
}

func TestFakeHubAdmin(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Username: "administrator", Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"} // HQ, spelled otherwise
	// newFake returns a server with the Hubs DEFAULT, HQ (password hqpw) and
	// OTHER, and the server password srv.
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ", "OTHER")
		f.SetHubPassword("HQ", "hqpw")
		return f, api(t, f)
	}
	mustOK := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	setOpts := func(t *testing.T, a rpcapi.API, hub string, opts ...rpcapi.AdminOption) {
		t.Helper()
		_, err := a.SetHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{HubName: hub, AdminOptionList: opts})
		mustOK(t, err)
	}
	opt := func(name string, v uint32) rpcapi.AdminOption { return rpcapi.AdminOption{Name: name, Value: v} }

	t.Run("login", func(t *testing.T) {
		f, a := newFake(t)
		out, err := a.Test(ctx, hubAdmin, rpcapi.Test{IntValue: 7})
		mustOK(t, err)
		if out.StrValue != "7" {
			t.Fatalf("Test = %+v", out)
		}
		if got := f.LastAuthHub(); got != "HQ" {
			t.Fatalf("LastAuthHub = %q, want HQ", got)
		}
		_, err = a.Test(ctx, server, rpcapi.Test{})
		mustOK(t, err)
		if got := f.LastAuthHub(); got != "" {
			t.Fatalf("LastAuthHub after the server administrator = %q, want empty", got)
		}
		for name, cred := range map[string]rpc.Credential{
			"wrong password":               {Username: "HQ", Password: "nope"},
			"empty password":               {Username: "HQ", Password: ""},
			"Hub without password":         {Username: "OTHER", Password: ""},
			"Hub with the server password": {Username: "OTHER", Password: "srv"},
			"missing Hub":                  {Username: "NOPE", Password: "hqpw"},
			"administrator wrong":          {Username: "administrator", Password: "hqpw"},
		} {
			if _, err := a.Test(ctx, cred, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnauthorized) {
				t.Fatalf("%s: err = %v, want ErrUnauthorized", name, err)
			}
		}
		// "administrator" is the server administrator in any case.
		for _, user := range []string{"", "Administrator", "ADMINISTRATOR"} {
			if _, err := a.Flush(ctx, rpc.Credential{Username: user, Password: "srv"}, rpcapi.Test{}); err != nil {
				t.Fatalf("user %q with the server password, Flush: %v", user, err)
			}
		}
		// A Hub named "administrator" has its own administrator: what is not the
		// server password is tried as the Hub's.
		f.SetHubs("DEFAULT", "administrator")
		f.SetHubPassword("administrator", "adminhubpw")
		if _, err := a.Test(ctx, rpc.Credential{Username: "Administrator", Password: "adminhubpw"}, rpcapi.Test{}); err != nil {
			t.Fatalf("Hub named administrator: %v", err)
		}
		if got := f.LastAuthHub(); got != "administrator" {
			t.Fatalf("LastAuthHub = %q, want administrator", got)
		}
		if _, err := a.Flush(ctx, rpc.Credential{Username: "administrator", Password: "adminhubpw"}, rpcapi.Test{}); apiCode(err) != 52 {
			t.Fatalf("Flush as the administrator Hub's administrator: %v, want 52", err)
		}
		if _, err := a.Flush(ctx, rpc.Credential{Username: "administrator", Password: "srv"}, rpcapi.Test{}); err != nil {
			t.Fatalf("the server password still gives the server administrator: %v", err)
		}
		if _, err := a.Test(ctx, rpc.Credential{Username: "administrator", Password: "nope"}, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnauthorized) {
			t.Fatalf("wrong password for administrator: %v", err)
		}
		// An empty server password lets everybody in as the server administrator.
		f.SetPassword("")
		if _, err := a.Flush(ctx, rpc.Credential{Username: "HQ", Password: "whatever"}, rpcapi.Test{}); err != nil {
			t.Fatalf("empty server password, Flush: %v", err)
		}
	})

	t.Run("rights", func(t *testing.T) {
		_, a := newFake(t)
		_, err := a.GetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "OTHER"})
		wantCode(t, "GetHub OTHER", err, 52)
		got, err := a.GetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "hq"})
		mustOK(t, err)
		if got.HubName != "HQ" {
			t.Fatalf("GetHub hq = %+v", got)
		}
		_, err = a.Flush(ctx, hubAdmin, rpcapi.Test{})
		wantCode(t, "Flush", err, 52)
		_, err = a.CreateHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "New", Online: true})
		wantCode(t, "CreateHub", err, 52)
		_, err = a.DeleteHub(ctx, hubAdmin, rpcapi.DeleteHub{HubName: "HQ"})
		wantCode(t, "DeleteHub", err, 52)
		_, err = a.SetPortsUDP(ctx, hubAdmin, rpcapi.UDPPorts{Ports: []uint32{1}})
		wantCode(t, "SetPortsUDP", err, 52)
		_, err = a.CreateListener(ctx, hubAdmin, rpcapi.Listener{Port: 8443, Enable: true})
		wantCode(t, "CreateListener", err, 52)
		_, err = a.EnumLink(ctx, hubAdmin, rpcapi.EnumLink{HubName: "OTHER"})
		wantCode(t, "EnumLink OTHER", err, 52)
		// A cascade request names its own Hub apart from the target Hub.
		_, err = a.CreateLink(ctx, hubAdmin, rpcapi.CreateLink{HubName_Ex: "OTHER", AccountName: "x", HubName: "HQ"})
		wantCode(t, "CreateLink on OTHER", err, 52)
		// What the real server lets a Virtual Hub Administrator read.
		_, err = a.GetServerInfo(ctx, hubAdmin)
		mustOK(t, err)
		_, err = a.EnumListener(ctx, hubAdmin)
		mustOK(t, err)
		_, err = a.EnumL3Switch(ctx, hubAdmin)
		mustOK(t, err)
		_, err = a.GetFarmSetting(ctx, hubAdmin)
		mustOK(t, err)
		_, err = a.GetServerCipher(ctx, hubAdmin)
		mustOK(t, err)
		_, err = a.GetCaps(ctx, hubAdmin)
		mustOK(t, err)
		// The server certificate comes without its private key.
		pair, err := a.GetServerCert(ctx, hubAdmin)
		mustOK(t, err)
		if len(pair.Cert) == 0 || len(pair.Key) != 0 {
			t.Fatalf("GetServerCert for a Virtual Hub Administrator: cert %d bytes, key %d bytes", len(pair.Cert), len(pair.Key))
		}
		// The server administrator sees every Hub, the Virtual Hub Administrator one.
		all, err := a.EnumHub(ctx, server)
		mustOK(t, err)
		if len(all.HubList) != 3 {
			t.Fatalf("EnumHub as server administrator: %+v", all)
		}
		mine, err := a.EnumHub(ctx, hubAdmin)
		mustOK(t, err)
		if mine.NumHub != 1 || len(mine.HubList) != 1 || mine.HubList[0].HubName != "HQ" {
			t.Fatalf("EnumHub as Virtual Hub Administrator: %+v", mine)
		}
	})

	t.Run("admin options", func(t *testing.T) {
		f, a := newFake(t)
		// 41 options, all 0, in the order of the server, each with its description.
		got, err := a.GetHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ"})
		mustOK(t, err)
		if got.HubName != "HQ" || len(got.AdminOptionList) != 41 {
			t.Fatalf("GetHubAdminOptions: %s, %d options", got.HubName, len(got.AdminOptionList))
		}
		for i, o := range got.AdminOptionList {
			if o.Value != 0 || o.Descrption == "" || (i > 0 && !(strings.ToLower(got.AdminOptionList[i-1].Name) < strings.ToLower(o.Name))) {
				t.Fatalf("option %d %+v after %q: not zero, no description or not in order", i, o, got.AdminOptionList[max(i-1, 0)].Name)
			}
		}
		if !strings.HasPrefix(got.AdminOptionList[0].Name, "allow_hub_admin_change_option") {
			t.Fatalf("first option = %q", got.AdminOptionList[0].Name)
		}

		// Set replaces the list: what is not sent goes back to 0, an unknown
		// name stays.
		setOpts(t, a, "HQ", opt("no_offline", 1))
		f.AddHubAdminOptionRaw("HQ", "future_option", 7)
		setOpts(t, a, "HQ", opt("max_users", 5), opt("future_option", 7))
		got, err = a.GetHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "hq"})
		mustOK(t, err)
		if len(got.AdminOptionList) != 42 || optValue(t, got.AdminOptionList, "no_offline") != 0 ||
			optValue(t, got.AdminOptionList, "max_users") != 5 || optValue(t, got.AdminOptionList, "future_option") != 7 {
			t.Fatalf("after Set: %+v", got.AdminOptionList)
		}
		if f.HubAdminOptions("HQ") == nil || fakeOptValue(t, f.HubAdminOptions("hq"), "max_users") != 5 {
			t.Fatalf("HubAdminOptions = %+v", f.HubAdminOptions("HQ"))
		}

		// The Virtual Hub Administrator reads them, but writes only with
		// allow_hub_admin_change_option.
		read, err := a.GetHubAdminOptions(ctx, hubAdmin, rpcapi.RpcAdminOption{HubName: "HQ"})
		mustOK(t, err)
		if optValue(t, read.AdminOptionList, "max_users") != 5 {
			t.Fatalf("read as Virtual Hub Administrator: %+v", read.AdminOptionList)
		}
		_, err = a.SetHubAdminOptions(ctx, hubAdmin, rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{opt("max_users", 9)}})
		wantCode(t, "SetHubAdminOptions without the permission", err, 52)
		f.SetHubAdminOption("HQ", "allow_hub_admin_change_option", 1)
		_, err = a.SetHubAdminOptions(ctx, hubAdmin, rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{opt("allow_hub_admin_change_option", 1), opt("max_users", 9)}})
		mustOK(t, err)
		if fakeOptValue(t, f.HubAdminOptions("HQ"), "max_users") != 9 {
			t.Fatalf("max_users = %+v", f.HubAdminOptions("HQ"))
		}
		_, err = a.GetHubAdminOptions(ctx, hubAdmin, rpcapi.RpcAdminOption{HubName: "OTHER"})
		wantCode(t, "GetHubAdminOptions OTHER", err, 52)
		_, err = a.GetHubAdminOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "NOPE"})
		wantCode(t, "GetHubAdminOptions NOPE", err, 8)
	})

	t.Run("extended options", func(t *testing.T) {
		f, a := newFake(t)
		got, err := a.GetHubExtOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ"})
		mustOK(t, err)
		if len(got.AdminOptionList) != 61 {
			t.Fatalf("GetHubExtOptions: %d options", len(got.AdminOptionList))
		}
		for name, want := range map[string]uint32{"NoMacAddressLog": 1, "ManageOnlyPrivateIP": 1, "VlanTypeId": 33024,
			"FloodingSendQueueBufferQuota": 33554432, "DhcpDiscoverTimeoutMs": 5000, "AccessListIncludeFileCacheLifetime": 30, "NoIpTable": 0} {
			if v := optValue(t, got.AdminOptionList, name); v != want {
				t.Fatalf("%s = %d, want %d", name, v, want)
			}
		}
		// Set merges: one option, the others as they were.
		_, err = a.SetHubExtOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{opt("VlanTypeId", 34984), opt("Unknown", 3)}})
		mustOK(t, err)
		after := f.HubExtOptions("hq")
		if len(after) != 61 || fakeOptValue(t, after, "VlanTypeId") != 34984 || fakeOptValue(t, after, "NoMacAddressLog") != 1 ||
			fakeOptValue(t, after, "DhcpDiscoverTimeoutMs") != 5000 {
			t.Fatalf("after Set: %+v", after)
		}
		// A flag reads back as 0 or 1; 0xFFFFFFFF means "not set" and changes nothing.
		_, err = a.SetHubExtOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{opt("NoIpTable", 7), opt("VlanTypeId", 0xFFFFFFFF)}})
		mustOK(t, err)
		if after := f.HubExtOptions("HQ"); fakeOptValue(t, after, "NoIpTable") != 1 || fakeOptValue(t, after, "VlanTypeId") != 34984 {
			t.Fatalf("flag or not-set value: %+v", after)
		}
		// The Virtual Hub Administrator may, unless the Admin Options forbid it.
		_, err = a.SetHubExtOptions(ctx, hubAdmin, rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{opt("NoIpTable", 1)}})
		mustOK(t, err)
		f.SetHubAdminOption("HQ", "deny_hub_admin_change_ext_option", 1)
		_, err = a.SetHubExtOptions(ctx, hubAdmin, rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{opt("NoIpTable", 0)}})
		wantCode(t, "SetHubExtOptions when denied", err, 52)
		if fakeOptValue(t, f.HubExtOptions("HQ"), "NoIpTable") != 1 {
			t.Fatal("a refused SetHubExtOptions changed an option")
		}
		_, err = a.SetHubExtOptions(ctx, server, rpcapi.RpcAdminOption{HubName: "HQ", AdminOptionList: []rpcapi.AdminOption{opt("NoIpTable", 0)}})
		mustOK(t, err)
	})

	t.Run("properties and status", func(t *testing.T) {
		f, a := newFake(t)
		// SetHub: max sessions and no enum; a blank password keeps the old one.
		out, err := a.SetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "HQ", Online: true, MaxSession: 25, NoEnum: true})
		mustOK(t, err)
		if out.MaxSession != 25 {
			t.Fatalf("SetHub reply = %+v", out)
		}
		h := f.Hubs()[1]
		if h.MaxSession != 25 || !h.NoEnum || h.Password != "hqpw" {
			t.Fatalf("Hub after SetHub = %+v", h)
		}
		got, err := a.GetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "HQ"})
		mustOK(t, err)
		if got.MaxSession != 25 || !got.NoEnum {
			t.Fatalf("GetHub = %+v", got)
		}
		_, err = a.Test(ctx, hubAdmin, rpcapi.Test{})
		mustOK(t, err) // the old password still works
		_, err = a.SetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "OTHER", Online: true})
		wantCode(t, "SetHub on OTHER", err, 52)

		// no_offline: SetHub ignores Online=false in silence, SetHubOnline is refused.
		f.SetHubAdminOption("HQ", "no_offline", 1)
		_, err = a.SetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "HQ", Online: false, MaxSession: 25})
		mustOK(t, err)
		if !f.Hubs()[1].Online {
			t.Fatal("SetHub with no_offline took the Hub offline")
		}
		_, err = a.SetHubOnline(ctx, hubAdmin, rpcapi.SetHubOnline{HubName: "HQ", Online: false})
		wantCode(t, "SetHubOnline false with no_offline", err, 52)
		_, err = a.SetHubOnline(ctx, server, rpcapi.SetHubOnline{HubName: "HQ", Online: false})
		mustOK(t, err)
		if f.Hubs()[1].Online {
			t.Fatal("the server administrator could not take the Hub offline")
		}
		// An offline Hub still lets the Virtual Hub Administrator in, and
		// no_online is the mirror of no_offline.
		f.SetHubAdminOption("HQ", "no_offline", 0)
		f.SetHubAdminOption("HQ", "no_online", 1)
		_, err = a.SetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "HQ", Online: true})
		mustOK(t, err)
		if f.Hubs()[1].Online {
			t.Fatal("SetHub with no_online brought the Hub online")
		}
		_, err = a.SetHubOnline(ctx, hubAdmin, rpcapi.SetHubOnline{HubName: "HQ", Online: true})
		wantCode(t, "SetHubOnline true with no_online", err, 52)
		f.SetHubAdminOption("HQ", "no_online", 0)
		_, err = a.SetHubOnline(ctx, hubAdmin, rpcapi.SetHubOnline{HubName: "HQ", Online: true})
		mustOK(t, err)

		// Password: refused with no_change_admin_password, else changed, and the
		// session of the old password is over.
		f.SetHubAdminOption("HQ", "no_change_admin_password", 1)
		_, err = a.SetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "HQ", Online: true, AdminPasswordPlainText: "new"})
		wantCode(t, "SetHub with a password and no_change_admin_password", err, 52)
		_, err = a.SetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "HQ", Online: true, MaxSession: 3}) // no password: allowed
		mustOK(t, err)
		f.SetHubAdminOption("HQ", "no_change_admin_password", 0)
		reply, err := a.SetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "HQ", Online: true, AdminPasswordPlainText: "new"})
		mustOK(t, err)
		if reply.AdminPasswordPlainText != "new" {
			t.Fatalf("SetHub reply = %+v, want the password echoed", reply)
		}
		if _, err = a.Test(ctx, hubAdmin, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnauthorized) {
			t.Fatalf("old password after the change: %v", err)
		}
		_, err = a.Test(ctx, rpc.Credential{Username: "Hq", Password: "new"}, rpcapi.Test{})
		mustOK(t, err)

		// The server administrator sets a password without the option.
		f.SetHubAdminOption("HQ", "no_change_admin_password", 1)
		_, err = a.SetHub(ctx, server, rpcapi.CreateHub{HubName: "HQ", Online: true, AdminPasswordPlainText: "again"})
		mustOK(t, err)
		if f.Hubs()[1].Password != "again" {
			t.Fatalf("password = %q", f.Hubs()[1].Password)
		}

		// A Hub type the stand-alone server does not allow is invalid.
		_, err = a.SetHub(ctx, server, rpcapi.CreateHub{HubName: "HQ", Online: true, HubType: rpcapi.HubTypeFarmStatic})
		wantCode(t, "SetHub with another type on a stand-alone server", err, 38)
		_, err = a.SetHub(ctx, server, rpcapi.CreateHub{HubName: "NOPE", Online: true})
		wantCode(t, "SetHub NOPE", err, 8)

		// Status: the Hub's own state and counters.
		f.SetHubPassword("HQ", "hqpw")
		f.SetHubAdminOption("HQ", "no_online", 0)
		st, err := a.GetHubStatus(ctx, hubAdmin, rpcapi.HubStatus{HubName: "hq"})
		mustOK(t, err)
		if st.HubName != "HQ" || !st.Online {
			t.Fatalf("GetHubStatus = %+v", st)
		}
		f.SetHubStatus("HQ", rpcapi.HubStatus{NumSessions: 4, NumUsers: 9, SendUnicastBytes: 1000})
		st, err = a.GetHubStatus(ctx, hubAdmin, rpcapi.HubStatus{HubName: "HQ"})
		mustOK(t, err)
		if st.NumSessions != 4 || st.NumUsers != 9 || st.SendUnicastBytes != 1000 || st.HubName != "HQ" || !st.Online {
			t.Fatalf("GetHubStatus after SetHubStatus = %+v", st)
		}
		_, err = a.GetHubStatus(ctx, hubAdmin, rpcapi.HubStatus{HubName: "OTHER"})
		wantCode(t, "GetHubStatus OTHER", err, 52)
	})

	t.Run("default gateway and subnet", func(t *testing.T) {
		// StSetHub copies DefaultGateway and DefaultSubnet from the request:
		// GetHub gives them, a SetHub without them zeroes them.
		f, a := newFake(t)
		f.SetHubDefaults("hq", 0x0101a8c0, 0x00ffffff)
		got, err := a.GetHub(ctx, hubAdmin, rpcapi.CreateHub{HubName: "HQ"})
		mustOK(t, err)
		if got.DefaultGateway != 0x0101a8c0 || got.DefaultSubnet != 0x00ffffff {
			t.Fatalf("GetHub = %+v", got)
		}
		got.MaxSession = 4
		_, err = a.SetHub(ctx, hubAdmin, got)
		mustOK(t, err)
		if h := f.Hubs()[1]; h.DefaultGateway != 0x0101a8c0 || h.DefaultSubnet != 0x00ffffff || h.MaxSession != 4 {
			t.Fatalf("Hub after a SetHub that carries them = %+v", h)
		}
		_, err = a.SetHub(ctx, server, rpcapi.CreateHub{HubName: "HQ", Online: true})
		mustOK(t, err)
		if h := f.Hubs()[1]; h.DefaultGateway != 0 || h.DefaultSubnet != 0 {
			t.Fatalf("Hub after a SetHub without them = %+v", h)
		}
	})

	t.Run("message", func(t *testing.T) {
		f, a := newFake(t)
		msg := func(n int, r string) rpcapi.Msg { return rpcapi.Msg{HubName: "HQ", Msg: []byte(strings.Repeat(r, n))} }
		got, err := a.GetHubMsg(ctx, hubAdmin, rpcapi.Msg{HubName: "HQ"})
		mustOK(t, err)
		if len(got.Msg) != 0 {
			t.Fatalf("new Hub message = %q", got.Msg)
		}
		_, err = a.SetHubMsg(ctx, hubAdmin, msg(20000, "€")) // 60000 bytes, 20000 characters
		mustOK(t, err)
		got, err = a.GetHubMsg(ctx, hubAdmin, rpcapi.Msg{HubName: "hq"})
		mustOK(t, err)
		if string(got.Msg) != strings.Repeat("€", 20000) || got.HubName != "" { // the real reply has no Hub name
			t.Fatalf("message = %d bytes for %q", len(got.Msg), got.HubName)
		}
		_, err = a.SetHubMsg(ctx, hubAdmin, msg(20001, "€"))
		wantCode(t, "20001 characters", err, 111)
		// The server reads a 4-byte character as a 3-byte one and a 2-byte one:
		// an emoji counts twice, less one for the last (Utf8Len, GetUtf8Type).
		_, err = a.SetHubMsg(ctx, hubAdmin, msg(10000, "😀"))
		mustOK(t, err)
		_, err = a.SetHubMsg(ctx, hubAdmin, msg(10001, "😀"))
		wantCode(t, "10001 emoji", err, 111)
		// The text stops at the first NUL byte.
		_, err = a.SetHubMsg(ctx, hubAdmin, rpcapi.Msg{HubName: "HQ", Msg: []byte("ab\x00" + strings.Repeat("€", 30000))})
		mustOK(t, err)
		if f.Hubs()[1].Msg != "ab" {
			t.Fatalf("Msg = %q, want ab", f.Hubs()[1].Msg)
		}
		// UniIsEmptyStr trims spaces and tabs only: such a message is stored empty,
		// one with a line break in it is kept as it is.
		for _, blank := range []string{" ", "\t \t", strings.Repeat(" ", 50)} {
			_, err = a.SetHubMsg(ctx, hubAdmin, rpcapi.Msg{HubName: "HQ", Msg: []byte(blank)})
			mustOK(t, err)
			if f.Hubs()[1].Msg != "" {
				t.Fatalf("blank message %q stored as %q", blank, f.Hubs()[1].Msg)
			}
		}
		_, err = a.SetHubMsg(ctx, hubAdmin, rpcapi.Msg{HubName: "HQ", Msg: []byte(" \n ")})
		mustOK(t, err)
		if f.Hubs()[1].Msg != " \n " {
			t.Fatalf("Msg = %q, want the line break kept", f.Hubs()[1].Msg)
		}
		_, err = a.SetHubMsg(ctx, hubAdmin, msg(0, ""))
		mustOK(t, err)
		got, err = a.GetHubMsg(ctx, server, rpcapi.Msg{HubName: "HQ"})
		mustOK(t, err)
		if len(got.Msg) != 0 {
			t.Fatalf("cleared message = %q", got.Msg)
		}
		f.SetHubAdminOption("HQ", "no_change_msg", 1)
		_, err = a.SetHubMsg(ctx, hubAdmin, msg(3, "a"))
		wantCode(t, "SetHubMsg with no_change_msg", err, 52)
		_, err = a.SetHubMsg(ctx, server, msg(3, "a"))
		mustOK(t, err)
		if f.Hubs()[1].Msg != "aaa" {
			t.Fatalf("Msg = %q", f.Hubs()[1].Msg)
		}
		_, err = a.GetHubMsg(ctx, hubAdmin, rpcapi.Msg{HubName: "OTHER"})
		wantCode(t, "GetHubMsg OTHER", err, 52)
	})

	t.Run("cascades and no_cascade", func(t *testing.T) {
		f, a := newFake(t)
		link := linkIn("up")
		link.HubName_Ex = "HQ"
		_, err := a.CreateLink(ctx, hubAdmin, link)
		mustOK(t, err) // allowed without no_cascade
		f.SetHubAdminOption("HQ", "no_cascade", 1)
		link.AccountName = "other"
		_, err = a.CreateLink(ctx, hubAdmin, link)
		wantCode(t, "CreateLink", err, 52)
		_, err = a.SetLink(ctx, hubAdmin, link)
		wantCode(t, "SetLink", err, 52)
		_, err = a.SetLinkOnline(ctx, hubAdmin, rpcapi.Link{HubName: "HQ", AccountName: "up"})
		wantCode(t, "SetLinkOnline", err, 52)
		_, err = a.SetLinkOffline(ctx, hubAdmin, rpcapi.Link{HubName: "HQ", AccountName: "up"})
		wantCode(t, "SetLinkOffline", err, 52)
		_, err = a.RenameLink(ctx, hubAdmin, rpcapi.RenameLink{HubName: "HQ", OldAccountName: "up", NewAccountName: "down"})
		wantCode(t, "RenameLink", err, 52)
		_, err = a.DeleteLink(ctx, hubAdmin, rpcapi.Link{HubName: "HQ", AccountName: "up"})
		wantCode(t, "DeleteLink", err, 52)
		if n := len(f.Links()); n != 1 {
			t.Fatalf("%d cascades after the refused calls, want 1", n)
		}
		// Reading is not a write; the server administrator is not limited.
		list, err := a.EnumLink(ctx, hubAdmin, rpcapi.EnumLink{HubName: "HQ"})
		mustOK(t, err)
		if len(list.LinkList) != 1 {
			t.Fatalf("EnumLink = %+v", list)
		}
		_, err = a.DeleteLink(ctx, server, rpcapi.Link{HubName: "HQ", AccountName: "up"})
		mustOK(t, err)
	})
}
