// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestSessionKind(t *testing.T) {
	for _, tc := range []struct {
		name   string
		item   rpcapi.EnumSessionItem
		want   sessionKind
		key    string
		system bool
	}{
		{"user", rpcapi.EnumSessionItem{}, kindUser, "hubsess.kind_user", false},
		{"bridge", rpcapi.EnumSessionItem{Client_BridgeMode: true}, kindBridge, "hubsess.kind_bridge", false},
		{"monitor", rpcapi.EnumSessionItem{Client_MonitorMode: true}, kindMonitor, "hubsess.kind_monitor", false},
		{"monitor and bridge is monitor", rpcapi.EnumSessionItem{Client_MonitorMode: true, Client_BridgeMode: true}, kindMonitor, "hubsess.kind_monitor", false},
		{"cascade", rpcapi.EnumSessionItem{LinkMode: true}, kindCascade, "hubsess.kind_cascade", true},
		{"cascade in bridge mode stays cascade", rpcapi.EnumSessionItem{LinkMode: true, Client_BridgeMode: true}, kindCascade, "hubsess.kind_cascade", true},
		{"SecureNAT", rpcapi.EnumSessionItem{SecureNATMode: true}, kindSecureNAT, "hubsess.kind_securenat", true},
		{"SecureNAT in bridge mode stays SecureNAT", rpcapi.EnumSessionItem{SecureNATMode: true, Client_BridgeMode: true}, kindSecureNAT, "hubsess.kind_securenat", true},
		{"Local Bridge", rpcapi.EnumSessionItem{BridgeMode: true, Client_BridgeMode: true}, kindLocalBridge, "hubsess.kind_localbridge", true},
		{"L3 Switch", rpcapi.EnumSessionItem{Layer3Mode: true, Client_BridgeMode: true}, kindL3Switch, "hubsess.kind_l3switch", true},
		{"cascade wins over the others", rpcapi.EnumSessionItem{LinkMode: true, SecureNATMode: true, BridgeMode: true, Layer3Mode: true}, kindCascade, "hubsess.kind_cascade", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := sessionKindOf(tc.item)
			if k != tc.want || k.Key() != tc.key || k.System() != tc.system {
				t.Errorf("kind %v key %q system %v, want %v %q %v", k, k.Key(), k.System(), tc.want, tc.key, tc.system)
			}
		})
	}
}

func TestDisconnectBlock(t *testing.T) {
	server := &Session{}
	hubAdmin := &Session{Cred: rpc.Credential{Username: "hq", Password: "x"}}
	none := hubOpts{}
	noDisc := hubOpts{"no_disconnect_session": 1}
	for _, tc := range []struct {
		name  string
		sess  *Session
		opts  hubOpts
		kind  sessionKind
		known bool
		want  blockReason
	}{
		{"user", hubAdmin, none, kindUser, true, blockReason{}},
		{"bridge", hubAdmin, none, kindBridge, true, blockReason{}},
		{"monitor", server, none, kindMonitor, true, blockReason{}},
		{"cascade", server, none, kindCascade, true, blockReason{Key: "hubsess.block_cascade"}},
		{"SecureNAT", hubAdmin, none, kindSecureNAT, true, blockReason{Key: "hubsess.block_securenat"}},
		{"Local Bridge", server, none, kindLocalBridge, true, blockReason{Key: "hubsess.block_localbridge"}},
		{"L3 Switch", hubAdmin, none, kindL3Switch, true, blockReason{Key: "hubsess.block_l3switch"}},
		{"the option wins over the kind", hubAdmin, noDisc, kindCascade, true, blockReason{Key: "hub.blocked_by", Opt: "no_disconnect_session"}},
		{"the option blocks a user", hubAdmin, noDisc, kindUser, true, blockReason{Key: "hub.blocked_by", Opt: "no_disconnect_session"}},
		{"the option never binds the server administrator", server, noDisc, kindUser, true, blockReason{}},
		{"the server administrator still meets the kind", server, noDisc, kindSecureNAT, true, blockReason{Key: "hubsess.block_securenat"}},
		{"an unknown kind is not blocked", hubAdmin, none, kindUser, false, blockReason{}},
		{"an unknown kind with the option", hubAdmin, noDisc, kindUser, false, blockReason{Key: "hub.blocked_by", Opt: "no_disconnect_session"}},
		{"an unknown kind is never a system kind", server, none, kindCascade, false, blockReason{}},
	} {
		if got := disconnectBlock(tc.sess, tc.opts, tc.kind, tc.known); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestSessionRows(t *testing.T) {
	created := time.Date(2026, 3, 2, 10, 11, 12, 0, time.UTC)
	items := []rpcapi.EnumSessionItem{
		{Name: "SID-ALICE-1", Username: "alice", ClientIP: "203.0.113.5", Hostname: "pc-alice", CurrentNumTcp: 2, MaxNumTcp: 8,
			PacketSize: 1 << 20, PacketNum: 99, VLanId: 7, CreatedTime: rpcapi.Time{Time: created}, LastCommTime: rpcapi.Time{Time: created.Add(time.Hour)}},
		{Name: "SID-NAT", Username: "SecureNAT", ClientIP: "::", SecureNATMode: true, Client_BridgeMode: true},
		{Name: "SID-V4", Username: "x", ClientIP: "0.0.0.0", Hostname: "h"},
		{Name: "SID-SAME", Username: "y", ClientIP: "192.0.2.9", Hostname: "192.0.2.9"},
		{Name: "SID-REMOTE", Username: "z", ClientIP: "192.0.2.10", RemoteSession: true, RemoteHostname: "member2"},
	}
	rows := sessionRows(items, &Session{}, hubOpts{})
	if len(rows) != len(items) {
		t.Fatalf("%d rows", len(rows))
	}
	a := rows[0]
	if a.Name != "SID-ALICE-1" || a.User != "alice" || a.IP != "203.0.113.5" || a.Host != "pc-alice" || a.Kind != kindUser ||
		a.VLAN != 7 || a.CurTCP != 2 || a.MaxTCP != 8 || a.Bytes != 1<<20 || a.Packets != 99 || a.Remote || a.Block != (blockReason{}) ||
		!a.Created.Equal(created) || !a.LastComm.Equal(created.Add(time.Hour)) {
		t.Errorf("alice: %+v", a)
	}
	if nat := rows[1]; nat.IP != "" || nat.Kind != kindSecureNAT || nat.Block.Key != "hubsess.block_securenat" {
		t.Errorf("SecureNAT: %+v", nat)
	}
	if !rows[1].Created.IsZero() {
		t.Errorf("a session with no time has %v", rows[1].Created)
	}
	if r := rows[2]; r.IP != "" || r.Host != "h" {
		t.Errorf("0.0.0.0: %+v", r)
	}
	if r := rows[3]; r.IP != "192.0.2.9" || r.Host != "" {
		t.Errorf("host equal to the address: %+v", r)
	}
	if r := rows[4]; !r.Remote || r.Server != "member2" {
		t.Errorf("remote: %+v", r)
	}
	if !anyRemote(rows) || anyRemote(rows[:4]) {
		t.Error("anyRemote")
	}
	if anyRemote(nil) {
		t.Error("anyRemote(nil)")
	}
}

func TestIPRowsDeletable(t *testing.T) {
	created := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	items := []rpcapi.EnumIpTableItem{
		{Key: 7, IpAddress: "192.168.30.1", SessionName: "SID-SECURENAT-1", DhcpAllocated: true,
			CreatedTime: rpcapi.Time{Time: created}, UpdatedTime: rpcapi.Time{Time: created.Add(time.Minute)}},
		{Key: 7, IpAddress: "192.168.31.1", SessionName: "SID-CASC-2", RemoteItem: true, RemoteHostname: "member2"},
		{Key: 9, IpAddress: "fe80::1", SessionName: "SID-ALICE-1"},
	}
	rows := ipRows(items)
	if len(rows) != 3 {
		t.Fatalf("%d rows", len(rows))
	}
	for i, want := range []bool{true, false, true} {
		if rows[i].Deletable != want {
			t.Errorf("row %d (%s): Deletable %v, want %v", i, rows[i].Addr, rows[i].Deletable, want)
		}
	}
	a := rows[0]
	if a.Key != 7 || a.Addr != "192.168.30.1" || a.Session != "SID-SECURENAT-1" || !a.DHCP || a.Remote ||
		!a.Created.Equal(created) || !a.Updated.Equal(created.Add(time.Minute)) {
		t.Errorf("first row: %+v", a)
	}
	if b := rows[1]; !b.Remote || b.Server != "member2" || b.DHCP {
		t.Errorf("second row: %+v", b)
	}
	if !rows[2].Created.IsZero() {
		t.Errorf("a row with no time has %v", rows[2].Created)
	}
}

func TestMacRowsDeletable(t *testing.T) {
	mac := []byte{0x5e, 0xea, 0xd7, 0xa2, 0x09, 0x27}
	items := []rpcapi.EnumMacTableItem{
		{Key: 5, MacAddress: mac, SessionName: "SID-A", VlanId: 10},
		{Key: 5, MacAddress: mac, SessionName: "SID-A", VlanId: 20},
		{Key: 6, MacAddress: []byte{0, 0xac, 1, 2, 3, 4}, SessionName: "SID-B", RemoteItem: true, RemoteHostname: "member2"},
	}
	rows := macRows(items)
	if len(rows) != 3 {
		t.Fatalf("%d rows", len(rows))
	}
	for i, want := range []bool{false, false, true} {
		if rows[i].Deletable != want {
			t.Errorf("row %d: Deletable %v, want %v", i, rows[i].Deletable, want)
		}
	}
	if a := rows[0]; a.Key != 5 || a.Addr != "5e:ea:d7:a2:09:27" || a.Session != "SID-A" || a.VLAN != 10 {
		t.Errorf("first row: %+v", a)
	}
	if c := rows[2]; c.Addr != "00:ac:01:02:03:04" || !c.Remote || c.Server != "member2" {
		t.Errorf("third row: %+v", c)
	}
}

func TestMacText(t *testing.T) {
	var item rpcapi.EnumMacTableItem
	if err := json.Unmarshal([]byte(`{"MacAddress_bin":"XurXogkn"}`), &item); err != nil {
		t.Fatal(err)
	}
	if got := macText(item.MacAddress); got != "5e:ea:d7:a2:09:27" {
		t.Errorf("macText = %q", got)
	}
	for _, tc := range []struct {
		in   []byte
		want string
	}{
		{[]byte{0xAB, 0xCD, 0xEF, 0, 1, 2}, "ab:cd:ef:00:01:02"},
		{[]byte{1, 2, 3}, "01:02:03"},
		{nil, ""},
	} {
		if got := macText(tc.in); got != tc.want {
			t.Errorf("macText(%x) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFindTableTarget(t *testing.T) {
	rows := ipRows([]rpcapi.EnumIpTableItem{
		{Key: 7, IpAddress: "192.168.30.1", SessionName: "SID-SECURENAT-1"},
		{Key: 7, IpAddress: "192.168.31.1", SessionName: "SID-CASC-2"},
	})
	for _, tc := range []struct {
		name          string
		key           uint32
		addr, session string
		want          tableVerdict
	}{
		{"the first of its key", 7, "192.168.30.1", "SID-SECURENAT-1", targetOK},
		{"the second of its key", 7, "192.168.31.1", "SID-CASC-2", targetAmbiguous},
		{"gone", 7, "192.168.32.1", "SID-SECURENAT-1", targetGone},
		{"another key", 8, "192.168.30.1", "SID-SECURENAT-1", targetGone},
		{"learnt by another session", 7, "192.168.30.1", "SID-CASC-2", targetGone},
	} {
		if got := findTableTarget(rows, tc.key, tc.addr, tc.session); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := findTableTarget(nil, 7, "192.168.30.1", "SID-SECURENAT-1"); got != targetGone {
		t.Errorf("empty table: %v", got)
	}
}

// relearnt is row deleted and learnt again from the traffic: the same entry,
// created later. older is the same entry with an earlier creation time.
func relearnt(row hubTableRow) hubTableRow {
	row.Created = row.Created.Add(time.Second)
	row.Updated = row.Created
	return row
}

func older(row hubTableRow) hubTableRow {
	row.Created = row.Created.Add(-time.Second)
	return row
}

func TestTableDeleteResult(t *testing.T) {
	created := rpcapi.Time{Time: time.Date(2026, 12, 10, 13, 7, 41, 0, time.UTC)}
	before := ipRows([]rpcapi.EnumIpTableItem{
		{Key: 7, IpAddress: "192.168.30.1", SessionName: "S1", CreatedTime: created},
		{Key: 7, IpAddress: "192.168.31.1", SessionName: "S2", CreatedTime: created},
		{Key: 9, IpAddress: "10.0.0.1", SessionName: "S3", CreatedTime: created},
	})
	for _, tc := range []struct {
		name  string
		after []hubTableRow
		want  deleteResult
	}{
		{"the target only", []hubTableRow{before[1], before[2]}, deleteDone},
		{"another key may go too", []hubTableRow{before[1]}, deleteDone},
		{"still there", before, deleteStays},
		{"still there, another went", []hubTableRow{before[0], before[2]}, deleteStays},
		{"the other of its key went", []hubTableRow{before[2]}, deleteOthersGone},
		{"the target went and the other of its key too", []hubTableRow{}, deleteOthersGone},
		{"learnt again at once", []hubTableRow{relearnt(before[0]), before[1], before[2]}, deleteRelearnt},
		{"learnt again first, the other of its key went", []hubTableRow{relearnt(before[0]), before[2]}, deleteRelearnt},
		{"an older entry is not a new one", []hubTableRow{older(before[0]), before[1], before[2]}, deleteStays},
	} {
		if got := tableDeleteResult(before, tc.after, 7, "192.168.30.1", "S1"); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestIPRowsRemoteDeletable(t *testing.T) {
	// A remote entry is found by the Cluster Controller only after the local
	// list, and then every member deletes the first entry of its own list with
	// the key: it is deletable only if no other entry shares its key.
	rows := ipRows([]rpcapi.EnumIpTableItem{
		{Key: 7, IpAddress: "192.168.30.1", SessionName: "L1"},
		{Key: 7, IpAddress: "192.168.31.1", SessionName: "R1", RemoteItem: true, RemoteHostname: "m2"},
		{Key: 7, IpAddress: "192.168.32.1", SessionName: "R2", RemoteItem: true, RemoteHostname: "m3"},
		{Key: 8, IpAddress: "10.0.0.1", SessionName: "R3", RemoteItem: true, RemoteHostname: "m2"},
		{Key: 9, IpAddress: "10.0.1.1", SessionName: "R4", RemoteItem: true, RemoteHostname: "m2"},
		{Key: 9, IpAddress: "10.0.1.2", SessionName: "L2"},
	})
	for i, want := range []bool{true, false, false, true, false, false} {
		if rows[i].Deletable != want {
			t.Errorf("row %d (%s): Deletable %v, want %v", i, rows[i].Addr, rows[i].Deletable, want)
		}
	}
}
