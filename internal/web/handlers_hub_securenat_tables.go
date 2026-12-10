// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The NAT table and the DHCP table of SecureNAT (spec 5.6): two read-only
// lists of the Virtual NAT and the Virtual DHCP Server. The server answers
// them with an empty list while SecureNAT does not run, so the panel does not
// ask then and says why there is nothing.

// natRow is one line of the NAT table (spec 5.6). ProtoKey is the catalog key
// of the protocol ("" for one the panel does not know: Proto is shown),
// TCPStateKey that of the state of a TCP row ("" for any other row). Src and
// Dst are the host name when it differs from the address, else the address.
type natRow struct {
	ID                uint32
	ProtoKey          string
	Proto             uint32
	Src, Dst          string
	SrcPort, DstPort  uint32
	Created, LastComm time.Time
	Recv, Sent        uint64
	TCPStateKey       string
}

// RecvSent is the traffic of the row, received and sent.
func (r natRow) RecvSent() string { return byteSize(r.Recv) + " / " + byteSize(r.Sent) }

var natProtoKeys = map[rpcapi.NatProtocol]string{
	rpcapi.NatProtocolTCP:  "hubsnat.proto_tcp",
	rpcapi.NatProtocolUDP:  "hubsnat.proto_udp",
	rpcapi.NatProtocolDNS:  "hubsnat.proto_dns",
	rpcapi.NatProtocolICMP: "hubsnat.proto_icmp",
}

var natTCPKeys = map[rpcapi.NatTcpState]string{
	rpcapi.NatTcpStateConnecting:     "hubsnat.tcp_connecting",
	rpcapi.NatTcpStateSendReset:      "hubsnat.tcp_send_reset",
	rpcapi.NatTcpStateConnected:      "hubsnat.tcp_connected",
	rpcapi.NatTcpStateEstablished:    "hubsnat.tcp_established",
	rpcapi.NatTcpStateWaitDisconnect: "hubsnat.tcp_wait_disconnect",
}

// hostOrAddr is the host name of an end of a session when it says more than
// the address does, else the address.
func hostOrAddr(host, addr string) string {
	if host != "" && host != addr {
		return host
	}
	return addr
}

// natRows makes the rows of the NAT table, in the server's order.
func natRows(items []rpcapi.EnumNatItem) []natRow {
	rows := make([]natRow, 0, len(items))
	for _, it := range items {
		row := natRow{
			ID: it.Id, ProtoKey: natProtoKeys[it.Protocol], Proto: uint32(it.Protocol),
			Src: hostOrAddr(it.SrcHost, it.SrcIp), Dst: hostOrAddr(it.DestHost, it.DestIp),
			SrcPort: it.SrcPort, DstPort: it.DestPort,
			Created: realTime(it.CreatedTime), LastComm: realTime(it.LastCommTime),
			Recv: it.RecvSize, Sent: it.SendSize,
		}
		if it.Protocol == rpcapi.NatProtocolTCP {
			row.TCPStateKey = natTCPKeys[it.TcpStatus]
		}
		rows = append(rows, row)
	}
	return rows
}

// dhcpRow is one line of the DHCP table.
type dhcpRow struct {
	ID              uint32
	Leased, Expires time.Time
	MAC, IP, Host   string
}

// dhcpRows makes the rows of the DHCP table, in the server's order.
func dhcpRows(items []rpcapi.EnumDhcpItem) []dhcpRow {
	rows := make([]dhcpRow, 0, len(items))
	for _, it := range items {
		rows = append(rows, dhcpRow{
			ID: it.Id, Leased: realTime(it.LeasedTime), Expires: realTime(it.ExpireTime),
			MAC: macText(it.MacAddress), IP: it.IpAddress, Host: it.Hostname,
		})
	}
	return rows
}

// hubSnatTableData is the model of the NAT table and of the DHCP table. Nat or
// Dhcp is filled, by the tab, only while SecureNAT runs (State.Running).
type hubSnatTableData struct {
	hubPage
	State   snatState
	Refresh string
	Nat     []natRow
	Dhcp    []dhcpRow
}

// StatusURL is the Status tab, where SecureNAT is turned on and off.
func (d hubSnatTableData) StatusURL() string { return hubURL("/hub/securenat", d.Hub) }

// hubSecureNATNat is the NAT table tab.
func (s *Server) hubSecureNATNat(w http.ResponseWriter, r *http.Request) {
	s.snatTable(w, r, "hub_securenat_nat", "EnumNAT", func(ctx context.Context, sess *Session, d *hubSnatTableData) error {
		res, err := s.d.API.EnumNAT(ctx, sess.Cred, rpcapi.EnumNat{HubName: d.Hub})
		d.Nat = natRows(res.NatTable)
		return err
	})
}

// hubSecureNATDhcp is the DHCP table tab.
func (s *Server) hubSecureNATDhcp(w http.ResponseWriter, r *http.Request) {
	s.snatTable(w, r, "hub_securenat_dhcp", "EnumDHCP", func(ctx context.Context, sess *Session, d *hubSnatTableData) error {
		res, err := s.d.API.EnumDHCP(ctx, sess.Cred, rpcapi.EnumDhcp{HubName: d.Hub})
		d.Dhcp = dhcpRows(res.DhcpTable)
		return err
	})
}

// snatTable is the page of a table: the state of SecureNAT, and the list only
// when SecureNAT runs. No Admin Option closes the lists.
func (s *Server) snatTable(w http.ResponseWriter, r *http.Request, page, method string, read func(context.Context, *Session, *hubSnatTableData) error) {
	sess, _ := SessionFrom(r.Context())
	var d hubSnatTableData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Tabs = hubSecureNATTabs(d.Hub)
	d.Refresh = refreshURL(r)
	var ok bool
	if d.State, ok = s.readSnatState(w, r, sess, d.Hub); !ok {
		return
	}
	if d.State.Supported && d.State.Running() {
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error { return read(ctx, sess, &d) })
		if s.hubReadErr(w, r, sess, method, gen, err) {
			return
		}
	}
	s.rnd.Page(w, r, page, d)
}
