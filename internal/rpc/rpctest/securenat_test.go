// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeSecureNAT(t *testing.T) {
	ctx := context.Background()
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	get := func(e accessEnv, hub string) rpcapi.VhOption {
		t.Helper()
		o, err := e.a.GetSecureNATOption(ctx, e.server, rpcapi.VhOption{RpcHubName: hub})
		if err != nil {
			t.Fatalf("GetSecureNATOption(%s): %v", hub, err)
		}
		return o
	}
	// ok is a valid set of options a test changes one field of.
	ok := func(hub string) rpcapi.VhOption {
		return rpcapi.VhOption{
			RpcHubName: hub, MacAddress: []byte{0x5e, 1, 2, 3, 4, 5},
			Ip: "10.1.0.1", Mask: "255.255.0.0", UseNat: true, Mtu: 1500, NatTcpTimeout: 1800, NatUdpTimeout: 60,
			UseDhcp: true, DhcpLeaseIPStart: "10.1.0.10", DhcpLeaseIPEnd: "10.1.0.200", DhcpSubnetMask: "255.255.0.0",
			DhcpExpireTimeSpan: 7200, DhcpGatewayAddress: "10.1.0.1", DhcpDnsServerAddress: "10.1.0.1",
			SaveLog: true, ApplyDhcpPushRoutes: true,
		}
	}
	set := func(e accessEnv, o rpcapi.VhOption) (rpcapi.VhOption, error) {
		return e.a.SetSecureNATOption(ctx, e.server, o)
	}
	hubStatus := func(e accessEnv, hub string) rpcapi.HubStatus {
		t.Helper()
		st, err := e.a.GetHubStatus(ctx, e.server, rpcapi.HubStatus{HubName: hub})
		if err != nil {
			t.Fatalf("GetHubStatus(%s): %v", hub, err)
		}
		return st
	}
	natStatus := func(e accessEnv, hub string) rpcapi.NatStatus {
		t.Helper()
		st, err := e.a.GetSecureNATStatus(ctx, e.server, rpcapi.NatStatus{HubName: hub})
		if err != nil {
			t.Fatalf("GetSecureNATStatus(%s): %v", hub, err)
		}
		return st
	}
	hasSession := func(e accessEnv, hub string) bool {
		return slices.ContainsFunc(e.f.Sessions(hub), func(s rpcapi.EnumSessionItem) bool {
			return s.Name == "SID-SECURENAT-1" && s.SecureNATMode
		})
	}

	t.Run("defaults", func(t *testing.T) {
		e := newAccessEnv(t)
		want := rpcapi.VhOption{
			RpcHubName: "DEFAULT", MacAddress: []byte{0x5e, 0xc4, 0xd4, 0x37, 0x5d, 0x86},
			Ip: "192.168.30.1", Mask: "255.255.255.0", UseNat: true, Mtu: 1500, NatTcpTimeout: 1800, NatUdpTimeout: 60,
			UseDhcp: true, DhcpLeaseIPStart: "192.168.30.10", DhcpLeaseIPEnd: "192.168.30.200", DhcpSubnetMask: "255.255.255.0",
			DhcpExpireTimeSpan: 7200, DhcpGatewayAddress: "192.168.30.1", DhcpDnsServerAddress: "192.168.30.1",
			DhcpDnsServerAddress2: "::", SaveLog: true, ApplyDhcpPushRoutes: true,
		}
		got := get(e, "default")
		want.RpcHubName = "DEFAULT"
		if !optionEqual(got, want) {
			t.Fatalf("GetSecureNATOption = %+v, want %+v", got, want)
		}
		// each Hub has a MAC of its own: 0x86 plus its index
		for i, h := range []string{"DEFAULT", "HQ", "OTHER"} {
			if mac := get(e, h).MacAddress; !bytes.Equal(mac, []byte{0x5e, 0xc4, 0xd4, 0x37, 0x5d, 0x86 + byte(i)}) {
				t.Errorf("MAC of %s = % x", h, mac)
			}
		}
		// the kept copy has the empty address as the empty string
		if kept := e.f.SecureNATOption("DEFAULT"); kept.DhcpDnsServerAddress2 != "" || kept.RpcHubName != "" || kept.Ip != "192.168.30.1" {
			t.Errorf("SecureNATOption = %+v", kept)
		}
		if e.f.SecureNATOn("DEFAULT") || hubStatus(e, "DEFAULT").SecureNATEnabled {
			t.Error("SecureNAT is on in a new Hub")
		}
		// a Hub made by CreateHub gets its own MAC too
		if _, err := e.a.CreateHub(ctx, e.server, rpcapi.CreateHub{HubName: "New", Online: true}); err != nil {
			t.Fatal(err)
		}
		if mac := get(e, "New").MacAddress; !bytes.Equal(mac, []byte{0x5e, 0xc4, 0xd4, 0x37, 0x5d, 0x89}) {
			t.Errorf("MAC of the created Hub = % x", mac)
		}
		// the Stable Edition reads an empty address as 0.0.0.0, and keeps a written 0.0.0.0
		e.f.AsStableEdition()
		if got := get(e, "DEFAULT"); got.DhcpDnsServerAddress2 != "0.0.0.0" {
			t.Errorf("DNS 2 on the Stable Edition = %q", got.DhcpDnsServerAddress2)
		}
		o := ok("HQ")
		o.DhcpGatewayAddress, o.DhcpDnsServerAddress, o.DhcpDnsServerAddress2 = "0.0.0.0", "", ""
		if _, err := set(e, o); err != nil {
			t.Fatal(err)
		}
		got = get(e, "HQ")
		if got.DhcpGatewayAddress != "0.0.0.0" || got.DhcpDnsServerAddress != "0.0.0.0" || got.DhcpDnsServerAddress2 != "0.0.0.0" {
			t.Errorf("addresses = %q %q %q", got.DhcpGatewayAddress, got.DhcpDnsServerAddress, got.DhcpDnsServerAddress2)
		}
	})

	t.Run("a write replaces everything", func(t *testing.T) {
		e := newAccessEnv(t)
		body := `{"RpcHubName_str":"HQ","MacAddress_bin":"XgECAwQF","Ip_ip":"10.1.0.1","Mask_ip":"255.255.0.0","UseNat_bool":true,"NatTcpTimeout_u32":1800}`
		if err := e.c.Call(ctx, e.server, "SetSecureNATOption", json.RawMessage(body), nil); err != nil {
			t.Fatal(err)
		}
		got := get(e, "HQ")
		if got.Mtu != 0 || got.NatUdpTimeout != 0 || got.UseDhcp || got.SaveLog || got.DhcpExpireTimeSpan != 0 || got.DhcpLeaseIPStart != "::" {
			t.Fatalf("a field absent from the request was kept: %+v", got)
		}
		if got.NatTcpTimeout != 1800 || got.Ip != "10.1.0.1" || !got.UseNat {
			t.Fatalf("a field of the request was lost: %+v", got)
		}
		// the other Hubs are untouched
		if get(e, "OTHER").Mtu != 1500 {
			t.Error("another Hub changed")
		}
		// the reply is the structure received
		o := ok("HQ")
		o.DhcpDomainName = "lan"
		reply, err := set(e, o)
		if err != nil || !optionEqual(reply, o) {
			t.Fatalf("reply = %+v, %v", reply, err)
		}
	})

	t.Run("routes", func(t *testing.T) {
		e := newAccessEnv(t)
		o := ok("HQ")
		o.DhcpPushRoutes = "10.0.0.0/8/192.168.30.254 192.168.5.7/24/192.168.30.253"
		reply, err := set(e, o)
		if err != nil {
			t.Fatal(err)
		}
		const want = "10.0.0.0/255.0.0.0/192.168.30.254, 192.168.5.0/255.255.255.0/192.168.30.253"
		if reply.DhcpPushRoutes != want || get(e, "HQ").DhcpPushRoutes != want {
			t.Fatalf("routes = %q (reply %q), want %q", get(e, "HQ").DhcpPushRoutes, reply.DhcpPushRoutes, want)
		}
		// forms the server accepts: commas, a dotted mask, empty
		o.DhcpPushRoutes = "10.0.0.5/255.0.0.0/10.0.0.1,172.16.0.0/12/10.0.0.1"
		if _, err := set(e, o); err != nil {
			t.Fatal(err)
		}
		if got := get(e, "HQ").DhcpPushRoutes; got != "10.0.0.0/255.0.0.0/10.0.0.1, 172.16.0.0/255.240.0.0/10.0.0.1" {
			t.Fatalf("routes = %q", got)
		}
		for _, bad := range []string{"garbage", "10.0.0.0/8", "10.0.0.0/33/10.0.0.1", "10.0.0.0/255.0.255.0/10.0.0.1", "10.0.0.0/8/::1", "::/0/10.0.0.1", "10.0.0.0/8/gw"} {
			o.DhcpPushRoutes = bad
			_, err := set(e, o)
			wantCode(t, "routes "+bad, err, 38)
		}
		many := func(n int) string {
			var l []string
			for i := range n {
				l = append(l, fmt.Sprintf("10.%d.0.0/16/10.0.0.1", i))
			}
			return strings.Join(l, " ")
		}
		o.DhcpPushRoutes = many(64)
		if _, err := set(e, o); err != nil {
			t.Fatalf("64 routes: %v", err)
		}
		if n := strings.Count(get(e, "HQ").DhcpPushRoutes, "/255.255.0.0/"); n != 64 {
			t.Fatalf("%d routes stored, want 64", n)
		}
		o.DhcpPushRoutes = "10.0.0.0/255.0.0.0/10.0.0.1, 172.16.0.0/12/10.0.0.1"
		if _, err := set(e, o); err != nil {
			t.Fatal(err)
		}
		o.DhcpPushRoutes = many(65)
		_, err = set(e, o)
		wantCode(t, "65 routes", err, 38)
		if got := get(e, "HQ").DhcpPushRoutes; got != "10.0.0.0/255.0.0.0/10.0.0.1, 172.16.0.0/255.240.0.0/10.0.0.1" {
			t.Fatalf("a refused write changed the routes: %q", got)
		}
		// without ApplyDhcpPushRoutes the routes of before stay and the text is ignored, even a bad one
		o.ApplyDhcpPushRoutes, o.DhcpPushRoutes, o.Mtu = false, "garbage", 1400
		if _, err := set(e, o); err != nil {
			t.Fatal(err)
		}
		got := get(e, "HQ")
		if got.DhcpPushRoutes != "10.0.0.0/255.0.0.0/10.0.0.1, 172.16.0.0/255.240.0.0/10.0.0.1" || got.Mtu != 1400 || !got.ApplyDhcpPushRoutes {
			t.Fatalf("after a write without routes: %+v", got)
		}
		o.DhcpPushRoutes = ""
		if _, err := set(e, o); err != nil {
			t.Fatal(err)
		}
		if got := get(e, "HQ").DhcpPushRoutes; got == "" {
			t.Error("empty routes without Apply cleared the routes")
		}
		// with Apply, the empty text clears them
		o.ApplyDhcpPushRoutes = true
		if _, err := set(e, o); err != nil {
			t.Fatal(err)
		}
		if got := get(e, "HQ").DhcpPushRoutes; got != "" {
			t.Errorf("routes = %q, want none", got)
		}
		// no b_support_securenat: Apply is dropped, so the text is not parsed
		e.f.SetCaps("b_support_securenat", 0)
		o.DhcpPushRoutes = "garbage"
		_, err = set(e, o)
		wantCode(t, "no capability", err, 33)
	})

	t.Run("server checks", func(t *testing.T) {
		e := newAccessEnv(t)
		bad := func(what string, change func(o *rpcapi.VhOption)) {
			t.Helper()
			o := ok("HQ")
			change(&o)
			_, err := set(e, o)
			wantCode(t, what, err, 38)
		}
		bad("Ip 192.168.30.0/24", func(o *rpcapi.VhOption) { o.Ip, o.Mask = "192.168.30.0", "255.255.255.0" })
		bad("Ip 10.1.0.0/16", func(o *rpcapi.VhOption) { o.Ip = "10.1.0.0" })
		bad("Ip 0", func(o *rpcapi.VhOption) { o.Ip = "0.0.0.0" })
		bad("Ip empty", func(o *rpcapi.VhOption) { o.Ip = "" })
		bad("Ip broadcast", func(o *rpcapi.VhOption) { o.Ip = "255.255.255.255" })
		bad("Ip IPv6", func(o *rpcapi.VhOption) { o.Ip = "fe80::1" })
		bad("Mask not contiguous", func(o *rpcapi.VhOption) { o.Mask = "255.0.255.0" })
		bad("Mask empty", func(o *rpcapi.VhOption) { o.Mask = "" })
		bad("MAC empty", func(o *rpcapi.VhOption) { o.MacAddress = nil })
		bad("MAC zero", func(o *rpcapi.VhOption) { o.MacAddress = make([]byte, 6) })
		bad("MAC of 5 bytes", func(o *rpcapi.VhOption) { o.MacAddress = []byte{1, 2, 3, 4, 5} })
		bad("MAC of 7 bytes", func(o *rpcapi.VhOption) { o.MacAddress = []byte{1, 2, 3, 4, 5, 6, 7} })
		// they come before the Hub: a Hub that does not exist and a bad value is 38
		o := ok("Nobody")
		o.MacAddress = nil
		_, err := set(e, o)
		wantCode(t, "bad value of a Hub that does not exist", err, 38)
		if got := get(e, "HQ"); got.Ip != "192.168.30.1" {
			t.Fatalf("a refused write changed the options: %+v", got)
		}
		// nothing else is checked
		o = ok("HQ")
		o.Mtu, o.DhcpExpireTimeSpan, o.NatTcpTimeout = 9000, 1, 1
		o.DhcpLeaseIPStart, o.DhcpLeaseIPEnd = "10.1.0.200", "10.1.0.10"
		o.Mask = "255.255.255.255"
		o.Ip = "10.1.0.1"
		if _, err := set(e, o); err == nil {
			t.Fatal("Ip with a /32 mask has no host part: want 38")
		}
		o.Mask = "255.255.0.0"
		if _, err := set(e, o); err != nil {
			t.Fatal(err)
		}
		got := get(e, "HQ")
		if got.Mtu != 9000 || got.DhcpExpireTimeSpan != 1 || got.NatTcpTimeout != 1 || got.DhcpLeaseIPStart != "10.1.0.200" || got.DhcpLeaseIPEnd != "10.1.0.10" {
			t.Fatalf("stored = %+v", got)
		}
	})

	t.Run("state", func(t *testing.T) {
		e := newAccessEnv(t)
		for range 2 { // idempotent
			if _, err := e.a.EnableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: "hq"}); err != nil {
				t.Fatal(err)
			}
		}
		if !hubStatus(e, "HQ").SecureNATEnabled || !e.f.SecureNATOn("HQ") {
			t.Fatal("SecureNAT is not on")
		}
		if n := len(e.f.Sessions("HQ")); n != 1 || !hasSession(e, "HQ") {
			t.Fatalf("sessions = %+v", e.f.Sessions("HQ"))
		}
		if hasSession(e, "OTHER") || e.f.SecureNATOn("OTHER") {
			t.Error("another Hub changed")
		}
		if _, err := e.a.DisableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: "HQ"}); err != nil {
			t.Fatal(err)
		}
		if hubStatus(e, "HQ").SecureNATEnabled || len(e.f.Sessions("HQ")) != 0 {
			t.Fatal("SecureNAT is still on")
		}
		if _, err := e.a.DisableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: "HQ"}); err != nil {
			t.Fatalf("disabling twice: %v", err)
		}
		// a session that is not SecureNAT's stays when SecureNAT goes off
		e.f.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-ALICE-1", Username: "alice"}})
		if _, err := e.a.EnableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: "HQ"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.a.DisableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: "HQ"}); err != nil {
			t.Fatal(err)
		}
		if s := e.f.Sessions("HQ"); len(s) != 1 || s[0].Name != "SID-ALICE-1" {
			t.Fatalf("sessions = %+v", s)
		}

		// an offline Hub: on, but not running
		if _, err := e.a.SetHubOnline(ctx, e.server, rpcapi.SetHubOnline{HubName: "OTHER", Online: false}); err != nil {
			t.Fatal(err)
		}
		e.f.SetNatStatus("OTHER", rpcapi.NatStatus{NumTcpSessions: 7, NumDhcpClients: 2})
		e.f.AddNat("OTHER", rpcapi.EnumNatItem{Id: 1, SrcIp: "10.0.0.5"})
		e.f.AddDhcp("OTHER", rpcapi.EnumDhcpItem{Id: 1, IpAddress: "10.0.0.5"})
		if _, err := e.a.EnableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: "OTHER"}); err != nil {
			t.Fatal(err)
		}
		if !hubStatus(e, "OTHER").SecureNATEnabled || hasSession(e, "OTHER") {
			t.Fatalf("offline Hub: enabled %v, sessions %+v", hubStatus(e, "OTHER").SecureNATEnabled, e.f.Sessions("OTHER"))
		}
		if st := natStatus(e, "OTHER"); st != (rpcapi.NatStatus{HubName: "OTHER"}) {
			t.Fatalf("NatStatus of an offline Hub = %+v", st)
		}
		nat, err := e.a.EnumNAT(ctx, e.server, rpcapi.EnumNat{HubName: "OTHER"})
		if err != nil || nat.NatTable == nil || len(nat.NatTable) != 0 {
			t.Fatalf("EnumNAT of an offline Hub = %+v, %v", nat, err)
		}
		dhcp, err := e.a.EnumDHCP(ctx, e.server, rpcapi.EnumDhcp{HubName: "OTHER"})
		if err != nil || dhcp.DhcpTable == nil || len(dhcp.DhcpTable) != 0 {
			t.Fatalf("EnumDHCP of an offline Hub = %+v, %v", dhcp, err)
		}

		// what the test prepares shows only while SecureNAT runs
		e.f.SetNatStatus("HQ", rpcapi.NatStatus{NumTcpSessions: 3, NumUdpSessions: 4, NumDhcpClients: 1, IsKernelMode: true})
		e.f.AddNat("HQ", rpcapi.EnumNatItem{Id: 1, Protocol: rpcapi.NatProtocolTCP, SrcIp: "10.0.0.5", DestIp: "1.1.1.1", DestPort: 443})
		e.f.AddNat("HQ", rpcapi.EnumNatItem{Id: 2, Protocol: rpcapi.NatProtocolUDP})
		e.f.AddDhcp("HQ", rpcapi.EnumDhcpItem{Id: 1, IpAddress: "10.0.0.5", Hostname: "pc"})
		if st := natStatus(e, "HQ"); st != (rpcapi.NatStatus{HubName: "HQ"}) {
			t.Fatalf("NatStatus while off = %+v", st)
		}
		if nat, _ := e.a.EnumNAT(ctx, e.server, rpcapi.EnumNat{HubName: "HQ"}); len(nat.NatTable) != 0 {
			t.Fatalf("EnumNAT while off = %+v", nat)
		}
		if _, err := e.a.EnableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: "HQ"}); err != nil {
			t.Fatal(err)
		}
		if st := natStatus(e, "HQ"); st.NumTcpSessions != 3 || st.NumUdpSessions != 4 || st.NumDhcpClients != 1 || !st.IsKernelMode || st.HubName != "HQ" {
			t.Fatalf("NatStatus = %+v", st)
		}
		if nat, err := e.a.EnumNAT(ctx, e.server, rpcapi.EnumNat{HubName: "HQ"}); err != nil || len(nat.NatTable) != 2 || nat.NatTable[0].DestPort != 443 || nat.HubName != "HQ" {
			t.Fatalf("EnumNAT = %+v, %v", nat, err)
		}
		if dhcp, err := e.a.EnumDHCP(ctx, e.server, rpcapi.EnumDhcp{HubName: "HQ"}); err != nil || len(dhcp.DhcpTable) != 1 || dhcp.DhcpTable[0].Hostname != "pc" {
			t.Fatalf("EnumDHCP = %+v, %v", dhcp, err)
		}
		// bringing the Hub offline stops it
		if _, err := e.a.SetHubOnline(ctx, e.server, rpcapi.SetHubOnline{HubName: "HQ", Online: false}); err != nil {
			t.Fatal(err)
		}
		if st := natStatus(e, "HQ"); st != (rpcapi.NatStatus{HubName: "HQ"}) {
			t.Fatalf("NatStatus of a Hub gone offline = %+v", st)
		}
		// SetSecureNAT sets the configured state with no checks
		e.f.SetSecureNAT("HQ", false)
		if e.f.SecureNATOn("HQ") || hubStatus(e, "HQ").SecureNATEnabled {
			t.Error("SetSecureNAT(false)")
		}
		e.f.SetSecureNAT("HQ", true)
		if !e.f.SecureNATOn("HQ") || !hubStatus(e, "HQ").SecureNATEnabled {
			t.Error("SetSecureNAT(true)")
		}
	})

	t.Run("Put and 5a", func(t *testing.T) {
		e := newAccessEnv(t)
		// PutSecureNATOption keeps what it gets, however wrong
		e.f.PutSecureNATOption("HQ", rpcapi.VhOption{Ip: "10.9.0.0", Mask: "", Mtu: 9, DhcpPushRoutes: "x", MacAddress: nil})
		got := e.f.SecureNATOption("HQ")
		if got.Ip != "10.9.0.0" || got.Mtu != 9 || got.DhcpPushRoutes != "x" || len(got.MacAddress) != 0 {
			t.Fatalf("SecureNATOption = %+v", got)
		}
		if o := get(e, "HQ"); o.Ip != "10.9.0.0" || o.Mask != "::" || o.RpcHubName != "HQ" || !o.ApplyDhcpPushRoutes {
			t.Fatalf("GetSecureNATOption = %+v", o)
		}
		// the copy shares nothing
		got.MacAddress = []byte{1}
		e.f.SecureNATOption("OTHER").MacAddress[0] = 0
		if get(e, "OTHER").MacAddress[0] != 0x5e {
			t.Error("SecureNATOption returns the kept slice")
		}
		// SetHubStatus is copied into the state, as it is
		e.f.SetHubStatus("HQ", rpcapi.HubStatus{SecureNATEnabled: true})
		if !e.f.SecureNATOn("HQ") || !hubStatus(e, "HQ").SecureNATEnabled {
			t.Error("SetHubStatus(SecureNATEnabled: true)")
		}
		e.f.SetHubStatus("HQ", rpcapi.HubStatus{SecureNATEnabled: false})
		if e.f.SecureNATOn("HQ") {
			t.Error("SetHubStatus(SecureNATEnabled: false)")
		}
	})

	t.Run("Admin Options", func(t *testing.T) {
		e := newAccessEnv(t)
		hubAdmin := e.hubAdmin
		setAdmin := func(o rpcapi.VhOption) error {
			_, err := e.a.SetSecureNATOption(ctx, hubAdmin, o)
			return err
		}
		enable := func() error {
			_, err := e.a.EnableSecureNAT(ctx, hubAdmin, rpcapi.Hub{HubName: "HQ"})
			return err
		}
		disable := func() error {
			_, err := e.a.DisableSecureNAT(ctx, hubAdmin, rpcapi.Hub{HubName: "HQ"})
			return err
		}
		if err := enable(); err != nil {
			t.Fatalf("Virtual Hub Administrator enables: %v", err)
		}
		if err := setAdmin(ok("HQ")); err != nil {
			t.Fatalf("Virtual Hub Administrator sets: %v", err)
		}

		e.f.SetHubAdminOption("HQ", "no_securenat", 1)
		wantCode(t, "enable", enable(), 52)
		wantCode(t, "disable", disable(), 52)
		wantCode(t, "set", setAdmin(ok("HQ")), 52)
		if !e.f.SecureNATOn("HQ") {
			t.Error("a refused call changed the state")
		}
		if o, err := e.a.GetSecureNATOption(ctx, hubAdmin, rpcapi.VhOption{RpcHubName: "HQ"}); err != nil || o.Ip != "10.1.0.1" {
			t.Fatalf("Get is blocked: %+v, %v", o, err)
		}
		if _, err := e.a.EnumNAT(ctx, hubAdmin, rpcapi.EnumNat{HubName: "HQ"}); err != nil {
			t.Fatalf("EnumNAT is blocked: %v", err)
		}
		if _, err := e.a.EnumDHCP(ctx, hubAdmin, rpcapi.EnumDhcp{HubName: "HQ"}); err != nil {
			t.Fatalf("EnumDHCP is blocked: %v", err)
		}
		if _, err := e.a.GetSecureNATStatus(ctx, hubAdmin, rpcapi.NatStatus{HubName: "HQ"}); err != nil {
			t.Fatalf("GetSecureNATStatus is blocked: %v", err)
		}
		// the server administrator is not blocked
		if _, err := e.a.DisableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: "HQ"}); err != nil {
			t.Fatalf("server administrator: %v", err)
		}
		if _, err := set(e, ok("HQ")); err != nil {
			t.Fatalf("server administrator: %v", err)
		}
		e.f.SetHubAdminOption("HQ", "no_securenat", 0)

		// no_securenat_enablenat: refuses off to on only
		e.f.SetHubAdminOption("HQ", "no_securenat_enablenat", 1)
		o := ok("HQ")
		if err := setAdmin(o); err != nil { // already on: not a change
			t.Fatalf("NAT stays on: %v", err)
		}
		o.UseNat = false
		if err := setAdmin(o); err != nil {
			t.Fatalf("NAT off: %v", err)
		}
		o.UseNat = true
		wantCode(t, "NAT on", setAdmin(o), 52)
		if _, err := set(e, o); err != nil {
			t.Fatalf("server administrator turns NAT on: %v", err)
		}
		e.f.SetHubAdminOption("HQ", "no_securenat_enablenat", 0)

		// no_securenat_enabledhcp: the same for DHCP
		e.f.SetHubAdminOption("HQ", "no_securenat_enabledhcp", 1)
		o.UseDhcp = true
		if err := setAdmin(o); err != nil {
			t.Fatalf("DHCP stays on: %v", err)
		}
		o.UseDhcp = false
		if err := setAdmin(o); err != nil {
			t.Fatalf("DHCP off: %v", err)
		}
		o.UseDhcp = true
		wantCode(t, "DHCP on", setAdmin(o), 52)
		if got := get(e, "HQ"); got.UseDhcp {
			t.Error("a refused call changed the options")
		}
		// the Hub of another administrator
		e.f.SetHubPassword("OTHER", "otherpw")
		_, err := e.a.GetSecureNATOption(ctx, hubAdmin, rpcapi.VhOption{RpcHubName: "OTHER"})
		wantCode(t, "another Hub", err, 52)
	})

	t.Run("errors", func(t *testing.T) {
		e := newAccessEnv(t)
		calls := map[string]func(hub string) error{
			"GetSecureNATOption": func(h string) error {
				_, err := e.a.GetSecureNATOption(ctx, e.server, rpcapi.VhOption{RpcHubName: h})
				return err
			},
			"SetSecureNATOption": func(h string) error { _, err := set(e, ok(h)); return err },
			"EnableSecureNAT": func(h string) error {
				_, err := e.a.EnableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: h})
				return err
			},
			"DisableSecureNAT": func(h string) error {
				_, err := e.a.DisableSecureNAT(ctx, e.server, rpcapi.Hub{HubName: h})
				return err
			},
			"GetSecureNATStatus": func(h string) error {
				_, err := e.a.GetSecureNATStatus(ctx, e.server, rpcapi.NatStatus{HubName: h})
				return err
			},
			"EnumNAT": func(h string) error {
				_, err := e.a.EnumNAT(ctx, e.server, rpcapi.EnumNat{HubName: h})
				return err
			},
			"EnumDHCP": func(h string) error {
				_, err := e.a.EnumDHCP(ctx, e.server, rpcapi.EnumDhcp{HubName: h})
				return err
			},
		}
		memberRefuses := map[string]bool{"GetSecureNATOption": true, "SetSecureNATOption": true, "EnableSecureNAT": true, "DisableSecureNAT": true}
		for name, call := range calls {
			if err := call("HQ"); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			wantCode(t, name+" of a Hub that does not exist", call("Nobody"), 8)
			wantCode(t, name+" without a Hub", call(""), 38)
		}
		e.f.SetServerType(rpcapi.ServerTypeFarmMember)
		for name, call := range calls {
			want := 0
			if memberRefuses[name] {
				want = 46
			}
			if got := apiCode(call("HQ")); got != want && !(want == 0 && got == -1) {
				t.Errorf("%s on a Cluster Member: code %d, want %d", name, got, want)
			}
		}
		e.f.SetServerType(rpcapi.ServerTypeStandalone)
		e.f.SetCaps("b_support_securenat", 0)
		for name, call := range calls {
			wantCode(t, name+" without the capability", call("HQ"), 33)
		}
		e.f.SetCaps("b_support_securenat", 1)
		for name, call := range calls {
			if err := call("HQ"); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})

	t.Run("static Hub of a cluster", func(t *testing.T) {
		e := newAccessEnv(t)
		e.f.SetServerType(rpcapi.ServerTypeFarmController)
		if _, err := e.a.CreateHub(ctx, e.server, rpcapi.CreateHub{HubName: "Static", Online: true, HubType: rpcapi.HubTypeFarmStatic}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.a.CreateHub(ctx, e.server, rpcapi.CreateHub{HubName: "Dyn", Online: true, HubType: rpcapi.HubTypeFarmDynamic}); err != nil {
			t.Fatal(err)
		}
		_, err := e.a.GetSecureNATOption(ctx, e.server, rpcapi.VhOption{RpcHubName: "Static"})
		wantCode(t, "static Hub", err, 33)
		_, err = e.a.EnumNAT(ctx, e.server, rpcapi.EnumNat{HubName: "Static"})
		wantCode(t, "static Hub", err, 33)
		if _, err := e.a.GetSecureNATOption(ctx, e.server, rpcapi.VhOption{RpcHubName: "Dyn"}); err != nil {
			t.Fatalf("dynamic Hub: %v", err)
		}
		// a Cluster Controller turns Virtual NAT off for the Hubs
		reply, err := set(e, ok("Dyn"))
		if err != nil || !reply.UseNat {
			t.Fatalf("reply = %+v, %v", reply, err)
		}
		got, _ := e.a.GetSecureNATOption(ctx, e.server, rpcapi.VhOption{RpcHubName: "Dyn"})
		if got.UseNat || !got.UseDhcp {
			t.Fatalf("stored on a Cluster Controller: %+v", got)
		}
	})

	t.Run("hooks", func(t *testing.T) {
		e := newAccessEnv(t)
		e.f.DropAfter("SetSecureNATOption")
		o := ok("HQ")
		o.Mtu = 1280
		if _, err := set(e, o); err == nil {
			t.Fatal("the reply was not dropped")
		}
		if got := e.f.SecureNATOption("HQ"); got.Mtu != 1280 || got.Ip != "10.1.0.1" {
			t.Fatalf("DropAfter did not apply: %+v", got)
		}
	})
}

// optionEqual compares two VhOption values, byte slices by content.
func optionEqual(a, b rpcapi.VhOption) bool {
	am, bm := a.MacAddress, b.MacAddress
	a.MacAddress, b.MacAddress = nil, nil
	return reflect.DeepEqual(a, b) && bytes.Equal(am, bm)
}
