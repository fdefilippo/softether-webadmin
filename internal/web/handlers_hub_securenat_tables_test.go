// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestNatRows(t *testing.T) {
	created := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	rows := natRows([]rpcapi.EnumNatItem{
		{Id: 1, Protocol: rpcapi.NatProtocolTCP, SrcIp: "192.168.30.10", SrcHost: "192.168.30.10", SrcPort: 50000,
			DestIp: "93.184.216.34", DestHost: "93.184.216.34", DestPort: 443, TcpStatus: rpcapi.NatTcpStateEstablished,
			CreatedTime: rpcapi.Time{Time: created}, LastCommTime: rpcapi.Time{Time: created.Add(time.Minute)}, RecvSize: 1536, SendSize: 512},
		{Id: 2, Protocol: rpcapi.NatProtocolDNS, SrcIp: "192.168.30.11", SrcHost: "", SrcPort: 5353,
			DestIp: "1.1.1.1", DestHost: "dns.example", DestPort: 53, TcpStatus: rpcapi.NatTcpStateEstablished},
		{Id: 3, Protocol: 9, SrcIp: "192.168.30.12", DestIp: "10.0.0.1"},
	})
	if len(rows) != 3 {
		t.Fatalf("%d rows", len(rows))
	}
	r := rows[0]
	if r.ID != 1 || r.ProtoKey != "hubsnat.proto_tcp" || r.Proto != 0 || r.Src != "192.168.30.10" || r.Dst != "93.184.216.34" ||
		r.SrcPort != 50000 || r.DstPort != 443 || r.TCPStateKey != "hubsnat.tcp_established" || r.Recv != 1536 || r.Sent != 512 ||
		!r.Created.Equal(created) || !r.LastComm.Equal(created.Add(time.Minute)) {
		t.Errorf("TCP row %+v", r)
	}
	if r := rows[1]; r.ProtoKey != "hubsnat.proto_dns" || r.Src != "192.168.30.11" || r.Dst != "dns.example" || r.TCPStateKey != "" {
		t.Errorf("DNS row %+v", r)
	}
	if r := rows[2]; r.ProtoKey != "" || r.Proto != 9 || r.TCPStateKey != "" {
		t.Errorf("unknown protocol row %+v", r)
	}
	for state, key := range map[rpcapi.NatTcpState]string{
		rpcapi.NatTcpStateConnecting: "hubsnat.tcp_connecting", rpcapi.NatTcpStateSendReset: "hubsnat.tcp_send_reset",
		rpcapi.NatTcpStateConnected: "hubsnat.tcp_connected", rpcapi.NatTcpStateEstablished: "hubsnat.tcp_established",
		rpcapi.NatTcpStateWaitDisconnect: "hubsnat.tcp_wait_disconnect", 77: "",
	} {
		if got := natRows([]rpcapi.EnumNatItem{{Protocol: rpcapi.NatProtocolTCP, TcpStatus: state}})[0].TCPStateKey; got != key {
			t.Errorf("TCP state %d: key %q, want %q", state, got, key)
		}
	}
	for p, key := range map[rpcapi.NatProtocol]string{rpcapi.NatProtocolUDP: "hubsnat.proto_udp", rpcapi.NatProtocolICMP: "hubsnat.proto_icmp"} {
		if got := natRows([]rpcapi.EnumNatItem{{Protocol: p}})[0]; got.ProtoKey != key || got.TCPStateKey != "" {
			t.Errorf("protocol %d: %+v", p, got)
		}
	}
	if got := natRows(nil); len(got) != 0 {
		t.Errorf("no items: %v", got)
	}
}

func TestDhcpRows(t *testing.T) {
	at := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	rows := dhcpRows([]rpcapi.EnumDhcpItem{{Id: 7, LeasedTime: rpcapi.Time{Time: at}, ExpireTime: rpcapi.Time{Time: at.Add(time.Hour)},
		MacAddress: []byte{0x5e, 0xc4, 0xd4, 0, 0, 1}, IpAddress: "192.168.30.10", Hostname: "pc"}})
	want := dhcpRow{ID: 7, Leased: at, Expires: at.Add(time.Hour), MAC: "5e:c4:d4:00:00:01", IP: "192.168.30.10", Host: "pc"}
	if len(rows) != 1 || rows[0] != want {
		t.Errorf("rows %+v, want %+v", rows, want)
	}
}

// snatTablesEnv is propsEnv with SecureNAT on and two rows in each table.
func snatTablesEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = propsEnv(t)
	created := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	e.fake.SetSecureNAT("HQ", true)
	e.fake.AddNat("HQ", rpcapi.EnumNatItem{Id: 11, Protocol: rpcapi.NatProtocolTCP, SrcIp: "192.168.30.10", SrcHost: "pc-alice", SrcPort: 50000,
		DestIp: "93.184.216.34", DestHost: "93.184.216.34", DestPort: 443, TcpStatus: rpcapi.NatTcpStateEstablished,
		CreatedTime: rpcapi.Time{Time: created}, LastCommTime: rpcapi.Time{Time: created.Add(90 * time.Second)}, RecvSize: 1536, SendSize: 512})
	e.fake.AddNat("HQ", rpcapi.EnumNatItem{Id: 12, Protocol: rpcapi.NatProtocolUDP, SrcIp: "192.168.30.11", SrcHost: "192.168.30.11", SrcPort: 5353,
		DestIp: "1.1.1.1", DestHost: "dns.example", DestPort: 53, CreatedTime: rpcapi.Time{Time: created}, LastCommTime: rpcapi.Time{Time: created}})
	e.fake.AddDhcp("HQ", rpcapi.EnumDhcpItem{Id: 5, LeasedTime: rpcapi.Time{Time: created}, ExpireTime: rpcapi.Time{Time: created.Add(2 * time.Hour)},
		MacAddress: []byte{0x5e, 0xc4, 0xd4, 0, 0, 1}, IpAddress: "192.168.30.10", Hostname: "pc-<b>"})
	e.fake.AddDhcp("HQ", rpcapi.EnumDhcpItem{Id: 6, LeasedTime: rpcapi.Time{Time: created}, ExpireTime: rpcapi.Time{Time: created.Add(2 * time.Hour)},
		MacAddress: []byte{0x5e, 0xc4, 0xd4, 0, 0, 2}, IpAddress: "192.168.30.11"})
	return e, server, hub
}

func TestHubSnatNatTable(t *testing.T) {
	for _, role := range []string{"server", "hub"} {
		t.Run(role, func(t *testing.T) {
			e, server, hub := snatTablesEnv(t)
			b, path := server, "/hub/securenat/nat?hub=HQ"
			if role == "hub" {
				b, path = hub, "/hub/securenat/nat"
				e.fake.SetHubAdminOption("HQ", "no_securenat", 1)
			}
			r := b.get(path)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("hubsnat.nat_lead"), e.tr("hubsnat.tab_nat"), e.tr("hubsnat.refresh"), `id="securenat-refresh" href="`+path+`"`,
				e.tr("hubsnat.col_id"), e.tr("hubsnat.col_protocol"), e.tr("hubsnat.col_src_host"), e.tr("hubsnat.col_src_port"),
				e.tr("hubsnat.col_dst_host"), e.tr("hubsnat.col_dst_port"), e.tr("hubsnat.col_created"), e.tr("hubsnat.col_last_comm"),
				e.tr("hubsnat.col_size"), e.tr("hubsnat.col_tcp_status"),
				e.tr("hubsnat.proto_tcp"), e.tr("hubsnat.proto_udp"), e.tr("hubsnat.tcp_established"),
				"<bdi>pc-alice</bdi>", "<bdi>93.184.216.34</bdi>", "<bdi>dns.example</bdi>", "<bdi>192.168.30.11</bdi>",
				"50000", "443", "5353", "53", "1.5 KiB / 512 B", "0 B / 0 B",
				"2026-04-05 06:07:08 UTC", "2026-04-05 06:08:38 UTC", `class="table-wrap"`)
			if strings.Contains(body, e.tr("hubsnat.nat_empty")) || strings.Contains(body, e.tr("hubsnat.not_running")) {
				t.Error("an empty or not running message with rows")
			}
			if n := e.fake.MethodCount("EnumNAT"); n != 1 {
				t.Errorf("EnumNAT called %d times", n)
			}
			for _, link := range []string{"/hub/securenat?hub=HQ", "/hub/securenat/settings?hub=HQ", "/hub/securenat/dhcp?hub=HQ"} {
				if !slices.Contains(hrefs(body), link) {
					t.Errorf("no tab link %s", link)
				}
			}
		})
	}
	t.Run("empty", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetSecureNAT("HQ", true)
		r := server.get("/hub/securenat/nat?hub=HQ")
		wantBody(t, r, e.tr("hubsnat.nat_empty"), e.tr("hubsnat.nat_lead"))
	})
	t.Run("off", func(t *testing.T) {
		e, server, _ := snatTablesEnv(t)
		e.fake.SetSecureNAT("HQ", false)
		r := server.get("/hub/securenat/nat?hub=HQ")
		body := r.Body.String()
		wantBody(t, r, e.tr("hubsnat.not_running"), e.tr("hubsnat.refresh"))
		if !slices.Contains(hrefs(body), "/hub/securenat?hub=HQ") {
			t.Error("no link to the Status tab")
		}
		if strings.Contains(body, "<table") || strings.Contains(body, e.tr("hubsnat.hub_offline")) {
			t.Error("a table or the offline text")
		}
		if n := e.fake.MethodCount("EnumNAT"); n != 0 {
			t.Errorf("EnumNAT called %d times", n)
		}
	})
	t.Run("hub offline", func(t *testing.T) {
		e, server, _ := snatTablesEnv(t)
		snatOffline(t, e, server)
		r := server.get("/hub/securenat/nat?hub=HQ")
		body := r.Body.String()
		wantBody(t, r, e.tr("hubsnat.hub_offline"))
		if !slices.Contains(hrefs(body), "/hub/securenat?hub=HQ") {
			t.Error("no link to the Status tab")
		}
		if strings.Contains(body, "<table") || strings.Contains(body, e.tr("hubsnat.not_running")) {
			t.Error("a table or the off text")
		}
		if n := e.fake.MethodCount("EnumNAT"); n != 0 {
			t.Errorf("EnumNAT called %d times", n)
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetCaps("b_support_securenat", 0)
		r := server.get("/hub/securenat/nat?hub=HQ")
		wantBody(t, r, e.tr("hubsnat.unsupported"))
		if n := e.fake.MethodCount("EnumNAT"); n != 0 {
			t.Errorf("EnumNAT called %d times", n)
		}
	})
}

func TestHubSnatDhcpTable(t *testing.T) {
	for _, role := range []string{"server", "hub"} {
		t.Run(role, func(t *testing.T) {
			e, server, hub := snatTablesEnv(t)
			b, path := server, "/hub/securenat/dhcp?hub=HQ"
			if role == "hub" {
				b, path = hub, "/hub/securenat/dhcp"
				e.fake.SetHubAdminOption("HQ", "no_securenat", 1)
			}
			r := b.get(path)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("hubsnat.dhcp_lead"), e.tr("hubsnat.tab_dhcp"), e.tr("hubsnat.refresh"), `id="securenat-refresh" href="`+path+`"`,
				e.tr("hubsnat.col_id"), e.tr("hubsnat.col_leased"), e.tr("hubsnat.col_expires"), e.tr("hubsnat.col_mac"),
				e.tr("hubsnat.col_ip"), e.tr("hubsnat.col_host"),
				"5e:c4:d4:00:00:01", "192.168.30.10", "<bdi>pc-&lt;b&gt;</bdi>", "5e:c4:d4:00:00:02",
				"2026-04-05 06:07:08 UTC", "2026-04-05 08:07:08 UTC", `class="table-wrap"`)
			if strings.Contains(body, "pc-<b>") {
				t.Error("host name not escaped")
			}
			if n := e.fake.MethodCount("EnumDHCP"); n != 1 {
				t.Errorf("EnumDHCP called %d times", n)
			}
		})
	}
	t.Run("empty", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetSecureNAT("HQ", true)
		wantBody(t, server.get("/hub/securenat/dhcp?hub=HQ"), e.tr("hubsnat.dhcp_empty"))
	})
	t.Run("off", func(t *testing.T) {
		e, server, _ := snatTablesEnv(t)
		e.fake.SetSecureNAT("HQ", false)
		r := server.get("/hub/securenat/dhcp?hub=HQ")
		wantBody(t, r, e.tr("hubsnat.not_running"))
		if strings.Contains(r.Body.String(), "<table") {
			t.Error("a table")
		}
		if n := e.fake.MethodCount("EnumDHCP"); n != 0 {
			t.Errorf("EnumDHCP called %d times", n)
		}
	})
	t.Run("hub offline", func(t *testing.T) {
		e, server, _ := snatTablesEnv(t)
		snatOffline(t, e, server)
		wantBody(t, server.get("/hub/securenat/dhcp?hub=HQ"), e.tr("hubsnat.hub_offline"))
		if n := e.fake.MethodCount("EnumDHCP"); n != 0 {
			t.Errorf("EnumDHCP called %d times", n)
		}
	})
}
