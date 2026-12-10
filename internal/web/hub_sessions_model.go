// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The rows of the Sessions tab of a Virtual Hub (spec 5.2), as the pure model
// the page and the page of one session share.

// sessionKind is the kind of a session, from the flags of EnumSession alone
// (GetSessionStatus has no flags for the system kinds, spec 3.7).
type sessionKind int

const (
	kindUser sessionKind = iota
	kindBridge
	kindMonitor
	kindCascade
	kindSecureNAT
	kindLocalBridge
	kindL3Switch
)

// sessionKindOf is the kind of the session it describes. The four system
// flags come first: the Cascade, SecureNAT and Local Bridge sessions have
// Client_BridgeMode set too, and so does the session that comes in from a
// Cascade of another server, which is a user session only by its name.
func sessionKindOf(it rpcapi.EnumSessionItem) sessionKind {
	switch {
	case it.LinkMode:
		return kindCascade
	case it.SecureNATMode:
		return kindSecureNAT
	case it.BridgeMode:
		return kindLocalBridge
	case it.Layer3Mode:
		return kindL3Switch
	case it.Client_MonitorMode:
		return kindMonitor
	case it.Client_BridgeMode:
		return kindBridge
	}
	return kindUser
}

var sessionKindKeys = map[sessionKind]string{
	kindUser:        "hubsess.kind_user",
	kindBridge:      "hubsess.kind_bridge",
	kindMonitor:     "hubsess.kind_monitor",
	kindCascade:     "hubsess.kind_cascade",
	kindSecureNAT:   "hubsess.kind_securenat",
	kindLocalBridge: "hubsess.kind_localbridge",
	kindL3Switch:    "hubsess.kind_l3switch",
}

// Key is the catalog key of the name of the kind.
func (k sessionKind) Key() string { return sessionKindKeys[k] }

// System reports whether the kind is one the server keeps for itself and
// refuses to disconnect (DeleteSession answers 73, 78, 82 and 91).
func (k sessionKind) System() bool { return k >= kindCascade }

// blockReason is why an action is off. Key is the catalog key of the reason, ""
// when the action is on; Opt is the Admin Option when Key is hub.blocked_by,
// which the page formats as the other pages do.
type blockReason struct{ Key, Opt string }

// hubSessionRow is a row of the table of the sessions. IP is empty for the
// addresses of the sessions that have none (:: and 0.0.0.0), Host when it
// says no more than IP. Block is why Disconnect is off.
type hubSessionRow struct {
	Name, User, IP, Host, Server string
	Kind                         sessionKind
	VLAN, CurTCP, MaxTCP         uint32
	Bytes, Packets               uint64
	Created, LastComm            time.Time
	Remote                       bool
	Block                        blockReason
}

// WhyID is the id of the note, under the table, that says why Disconnect is off
// on the sessions of a system kind: the buttons point to it with
// aria-describedby.
func (k sessionKind) WhyID() string {
	switch k {
	case kindCascade:
		return "why-cascade"
	case kindSecureNAT:
		return "why-securenat"
	case kindLocalBridge:
		return "why-localbridge"
	case kindL3Switch:
		return "why-l3switch"
	}
	return ""
}

// BlockKey is the catalog key of the reason the server keeps a session of kind
// k from being disconnected, "" for a kind it does not.
func (k sessionKind) BlockKey() string {
	switch k {
	case kindCascade:
		return "hubsess.block_cascade"
	case kindSecureNAT:
		return "hubsess.block_securenat"
	case kindLocalBridge:
		return "hubsess.block_localbridge"
	case kindL3Switch:
		return "hubsess.block_l3switch"
	}
	return ""
}

// BytesText is the traffic in binary units.
func (r hubSessionRow) BytesText() string { return byteSize(r.Bytes) }

// disconnectBlock is why the session of kind k cannot be disconnected by sess,
// "" when it can: the Admin Option no_disconnect_session, which binds the
// Virtual Hub Administrator whatever the kind, then the kind the server
// refuses. known is false when the kind is not (a page opened from the tables
// with EnumSession closed): nothing is claimed then, the server answers.
func disconnectBlock(sess *Session, opts hubOpts, k sessionKind, known bool) blockReason {
	if opts.blocks(sess, noDisconnectSession) {
		return blockReason{Key: "hub.blocked_by", Opt: noDisconnectSession}
	}
	if !known {
		return blockReason{}
	}
	return blockReason{Key: k.BlockKey()}
}

// sessionIP is the address of a session as the page shows it: none for the
// ones a system session has.
func sessionIP(ip string) string {
	if ip == "::" || ip == "0.0.0.0" {
		return ""
	}
	return ip
}

// sessionRows makes the rows of the sessions, in the server's order.
func sessionRows(items []rpcapi.EnumSessionItem, sess *Session, opts hubOpts) []hubSessionRow {
	rows := make([]hubSessionRow, 0, len(items))
	for _, it := range items {
		k := sessionKindOf(it)
		row := hubSessionRow{
			Name: it.Name, User: it.Username, IP: sessionIP(it.ClientIP), Host: it.Hostname, Server: it.RemoteHostname,
			Kind: k, VLAN: it.VLanId, CurTCP: it.CurrentNumTcp, MaxTCP: it.MaxNumTcp,
			Bytes: it.PacketSize, Packets: it.PacketNum,
			Created: realTime(it.CreatedTime), LastComm: realTime(it.LastCommTime),
			Remote: it.RemoteSession, Block: disconnectBlock(sess, opts, k, true),
		}
		if row.Host == row.IP {
			row.Host = ""
		}
		rows = append(rows, row)
	}
	return rows
}

// systemKindsOf are the system kinds of the rows, once each, in a fixed order:
// the notes under the table give each one's reason once, not on every row. A
// row an Admin Option keeps from Disconnect has the option for its reason
// (blocked above the table), not its kind.
func systemKindsOf(rows []hubSessionRow) []sessionKind {
	var kinds []sessionKind
	for _, k := range []sessionKind{kindCascade, kindSecureNAT, kindLocalBridge, kindL3Switch} {
		if slices.ContainsFunc(rows, func(r hubSessionRow) bool { return r.Kind == k && r.Block.Opt == "" && r.Block.Key != "" }) {
			kinds = append(kinds, k)
		}
	}
	return kinds
}

// whyLink is the link a reason adds to its text.
type whyLink struct{ Href, Key string }

// SystemLink is the link that goes with the reason of a system kind: the
// Cascade Connections of the Hub, and, for the administrator of the server
// only (the Virtual Hub Administrator has no access to them), the pages of the
// Local Bridges and of the Layer 3 Switches, and, for both roles, the page of
// SecureNAT (a Virtual Hub Administrator with no_securenat sees the page too:
// it says why it cannot change anything). nil when there is no link.
func (v View) SystemLink(k sessionKind, hub string) *whyLink {
	switch {
	case k == kindCascade:
		return &whyLink{hubURL("/cascades", hub), "hubsess.link_cascades"}
	case k == kindSecureNAT:
		return &whyLink{hubURL("/hub/securenat", hub), "hubsess.link_securenat"}
	case k == kindLocalBridge && v.ServerAdmin():
		return &whyLink{"/bridges", "hubsess.link_bridges"}
	case k == kindL3Switch && v.ServerAdmin():
		return &whyLink{"/l3switches", "hubsess.link_l3switches"}
	}
	return nil
}

// anyRemote reports whether a row is a session of another member of the
// cluster: only then the page shows the Server column (RemoteHostname holds
// the machine's own name on a server with no cluster, spec 3.6).
func anyRemote(rows []hubSessionRow) bool {
	for _, row := range rows {
		if row.Remote {
			return true
		}
	}
	return false
}

// The MAC and IP tables of a Virtual Hub (spec 5.5), and the rule that keeps a
// deletion on the entry the user chose. SoftEther deletes the first entry of
// its list with the key it is given, and the keys repeat (spec 3.5): every
// IPv4 entry of 5.x has the same one, the same MAC on two VLANs too.

// tableKind is one of the two tables.
type tableKind int

const (
	tableMAC tableKind = iota
	tableIP
)

// hubTableRow is a row of the MAC or the IP table. Addr is the MAC address
// (macText) or the IP address; VLAN is of the MAC table, DHCP of the IP table.
// Deletable tells whether a deletion by Key reaches this entry and no other.
type hubTableRow struct {
	Key                   uint32
	Addr, Session, Server string
	VLAN                  uint32
	DHCP                  bool
	Created, Updated      time.Time
	Remote, Deletable     bool
}

// macText is a MAC address as aa:bb:cc:dd:ee:ff; what is not 6 bytes long is
// shown in the same form, as it is.
func macText(b []byte) string {
	parts := make([]string, len(b))
	for i := range b {
		parts[i] = hex.EncodeToString(b[i : i+1])
	}
	return strings.Join(parts, ":")
}

// macRows makes the rows of the MAC table, in the server's order. An entry is
// deletable only if its key is unique: the table is a hash list on the
// server, its order does not tell which entry a key finds.
func macRows(items []rpcapi.EnumMacTableItem) []hubTableRow {
	count := map[uint32]int{}
	for _, it := range items {
		count[it.Key]++
	}
	rows := make([]hubTableRow, 0, len(items))
	for _, it := range items {
		rows = append(rows, hubTableRow{
			Key: it.Key, Addr: macText(it.MacAddress), Session: it.SessionName, Server: it.RemoteHostname, VLAN: it.VlanId,
			Created: realTime(it.CreatedTime), Updated: realTime(it.UpdatedTime),
			Remote: it.RemoteItem, Deletable: count[it.Key] == 1,
		})
	}
	return rows
}

// ipRows makes the rows of the IP table, in the server's order. A local entry
// is deletable only if it is the first of the list with its key: the server
// walks the same sorted list and deletes the first entry with the key. A
// remote entry is not found there: a Cluster Controller forwards the deletion
// to every member, and each deletes the first entry of its own list with the
// key. So it is deletable only if its key is unique in the whole table, as for
// the MAC table.
func ipRows(items []rpcapi.EnumIpTableItem) []hubTableRow {
	count := map[uint32]int{}
	for _, it := range items {
		count[it.Key]++
	}
	seen := map[uint32]bool{}
	rows := make([]hubTableRow, 0, len(items))
	for _, it := range items {
		deletable := !seen[it.Key]
		if it.RemoteItem {
			deletable = count[it.Key] == 1
		}
		rows = append(rows, hubTableRow{
			Key: it.Key, Addr: it.IpAddress, Session: it.SessionName, Server: it.RemoteHostname, DHCP: it.DhcpAllocated,
			Created: realTime(it.CreatedTime), Updated: realTime(it.UpdatedTime),
			Remote: it.RemoteItem, Deletable: deletable,
		})
		seen[it.Key] = true
	}
	return rows
}

// tableVerdict is what a fresh read of the table says of the entry a Delete
// form names.
type tableVerdict int

const (
	targetGone      tableVerdict = iota // no entry with that key, address and session
	targetAmbiguous                     // there, but a deletion by its key could reach another entry
	targetOK                            // there, and a deletion by its key reaches it alone
)

// isEntry reports whether row is the entry of key, addr and session.
func (row hubTableRow) isEntry(key uint32, addr, session string) bool {
	return row.Key == key && row.Addr == addr && row.Session == session
}

// findTableTarget is the verdict on the entry of key, addr and session among
// rows (from macRows or ipRows, which hold the rule of each table).
func findTableTarget(rows []hubTableRow, key uint32, addr, session string) tableVerdict {
	for _, row := range rows {
		if row.isEntry(key, addr, session) {
			if !row.Deletable {
				return targetAmbiguous
			}
			return targetOK
		}
	}
	return targetGone
}

// deleteResult is what the tables before and after a deletion say of it.
type deleteResult int

const (
	deleteDone       deleteResult = iota // the entry is gone and the others with its key are still there
	deleteStays                          // the entry is still there
	deleteOthersGone                     // the entry is gone, and so is another entry with its key
	deleteRelearnt                       // the entry went and is back, created after the deletion
)

// tableDeleteResult compares the table before and after the deletion of the
// entry of key, addr and session. An entry that is there again but was created
// after the one read before is the same address learnt again from the traffic
// of the session (the virtual host of SecureNAT sends at once): the deletion
// worked.
func tableDeleteResult(before, after []hubTableRow, key uint32, addr, session string) deleteResult {
	if i := slices.IndexFunc(after, func(row hubTableRow) bool { return row.isEntry(key, addr, session) }); i >= 0 {
		j := slices.IndexFunc(before, func(row hubTableRow) bool { return row.isEntry(key, addr, session) })
		if j >= 0 && !before[j].Created.IsZero() && after[i].Created.After(before[j].Created) {
			return deleteRelearnt
		}
		return deleteStays
	}
	for _, old := range before {
		if old.Key != key || old.isEntry(key, addr, session) {
			continue
		}
		if !slices.ContainsFunc(after, func(row hubTableRow) bool { return row.isEntry(old.Key, old.Addr, old.Session) }) {
			return deleteOthersGone
		}
	}
	return deleteDone
}
