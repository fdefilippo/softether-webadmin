// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The sessions and the MAC and IP tables of a Virtual Hub, as vpnserver 5.2.5189
// behaves (Cedar/Admin.c: StEnumSession, StGetSessionStatus, StDeleteSession,
// StEnumMacTable, StDeleteMacTable, StEnumIpTable, StDeleteIpTable).

var (
	errSessionNotFound = &hubErr{29, "object not found"}
	errDeleteCascade   = &hubErr{73, "cannot disconnect a cascade session"}
	errDeleteSecureNAT = &hubErr{78, "cannot disconnect the SecureNAT session"}
	errDeleteBridge    = &hubErr{82, "cannot disconnect a Local Bridge session"}
	errDeleteL3        = &hubErr{91, "cannot disconnect a Layer-3 Switch session"}
)

// FakeSession is a session of a Virtual Hub: Item is what EnumSession lists,
// its Name is the key; Status is what GetSessionStatus answers, with HubName
// and Name filled by the fake.
type FakeSession struct {
	Item   rpcapi.EnumSessionItem
	Status rpcapi.SessionStatus
}

func cloneSession(s FakeSession) FakeSession {
	s.Item.UniqueId = slices.Clone(s.Item.UniqueId)
	s.Status.SessionKey = slices.Clone(s.Status.SessionKey)
	return s
}

func cloneMac(e rpcapi.EnumMacTableItem) rpcapi.EnumMacTableItem {
	e.MacAddress = slices.Clone(e.MacAddress)
	return e
}

// cloneSessionLists copies the sessions and the tables of a Hub so the copy
// shares nothing with the original.
func cloneSessionLists(h *FakeHub) {
	h.sessions = slices.Clone(h.sessions)
	for i := range h.sessions {
		h.sessions[i] = cloneSession(h.sessions[i])
	}
	h.macs = slices.Clone(h.macs)
	for i := range h.macs {
		h.macs[i] = cloneMac(h.macs[i])
	}
	h.ips = slices.Clone(h.ips)
}

// AddSession adds a session to the Hub, replacing one of the same name. A Hub
// that does not exist is ignored.
func (f *FakeServer) AddSession(hub string, s FakeSession) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return
	}
	h := &f.hubs[i]
	s = cloneSession(s)
	if j := h.sessionIndex(s.Item.Name); j >= 0 {
		h.sessions[j] = s
		return
	}
	h.sessions = append(h.sessions, s)
}

// AddMac adds an entry to the MAC table of the Hub, after the others. The key
// is the test's choice and may repeat, as the real ones do.
func (f *FakeServer) AddMac(hub string, e rpcapi.EnumMacTableItem) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].macs = append(f.hubs[i].macs, cloneMac(e))
	}
}

// AddIP adds an entry to the IP table of the Hub, like AddMac.
func (f *FakeServer) AddIP(hub string, e rpcapi.EnumIpTableItem) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].ips = append(f.hubs[i].ips, e)
	}
}

// Sessions returns a copy of what EnumSession lists for the Hub, nil for a Hub
// that does not exist.
func (f *FakeServer) Sessions(hub string) []rpcapi.EnumSessionItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return nil
	}
	out := make([]rpcapi.EnumSessionItem, 0, len(f.hubs[i].sessions))
	for _, s := range f.hubs[i].sessions {
		out = append(out, cloneSession(s).Item)
	}
	return out
}

// MacTable returns a copy of the MAC table of the Hub, nil for a Hub that does
// not exist.
func (f *FakeServer) MacTable(hub string) []rpcapi.EnumMacTableItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return nil
	}
	return cloneMacs(f.hubs[i].macs)
}

// IPTable returns a copy of the IP table of the Hub, nil for a Hub that does
// not exist.
func (f *FakeServer) IPTable(hub string) []rpcapi.EnumIpTableItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return nil
	}
	return slices.Clone(f.hubs[i].ips)
}

func cloneMacs(l []rpcapi.EnumMacTableItem) []rpcapi.EnumMacTableItem {
	out := make([]rpcapi.EnumMacTableItem, len(l))
	for i, e := range l {
		out[i] = cloneMac(e)
	}
	return out
}

// IgnoreDeletes makes DeleteSession, DeleteMacTable and DeleteIpTable answer OK
// and change nothing, even for a name or key that is not there, like a Cluster
// Controller whose members never found the entry. The refusal of a system
// session that exists stays: a local session is found by the real server too.
func (f *FakeServer) IgnoreDeletes(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ignoreDel = on
}

// DeleteAllOfKey makes DeleteMacTable and DeleteIpTable delete every entry
// with the key, not only the first: what a Cluster Controller does when it
// forwards the deletion to its members, each of which deletes the first entry
// of its own list with that key.
func (f *FakeServer) DeleteAllOfKey(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delAllOfKey = on
}

// RelearnDeletes makes DeleteMacTable and DeleteIpTable delete the entry and
// learn it again at once, one second newer: what a real server does when the
// session keeps sending from that address, as the virtual host of SecureNAT.
func (f *FakeServer) RelearnDeletes(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.relearnDel = on
}

func (h *FakeHub) sessionIndex(name string) int {
	return slices.IndexFunc(h.sessions, func(s FakeSession) bool { return s.Item.Name == name })
}

// sessionCall answers the methods of the sessions and the tables, in the order
// Admin.c checks things: the Hub name, the Hub, the Admin Option, the names, the
// objects. The Hub of a Virtual Hub Administrator is checked by hubAdminGate.
// f.mu is held.
func (f *FakeServer) sessionCall(req request) (any, *hubErr) {
	var p struct {
		HubName string `json:"HubName_str"`
		Name    string `json:"Name_str"`
		Key     uint32 `json:"Key_u32"`
	}
	if json.Unmarshal(req.Params, &p) != nil {
		return nil, errHubParams
	}
	if p.HubName == "" {
		return nil, errHubInvalid
	}
	i := f.hubIndex(p.HubName)
	if i < 0 {
		return nil, errHubNotFound
	}
	h := &f.hubs[i]
	if req.adminHub != "" {
		if option, ok := sessionOptions[req.Method]; ok && f.optionOf(h, option) != 0 {
			return nil, errRight
		}
	}
	switch req.Method {
	case "EnumSession":
		list := make([]rpcapi.EnumSessionItem, 0, len(h.sessions))
		for _, s := range h.sessions {
			list = append(list, cloneSession(s).Item)
		}
		return rpcapi.EnumSession{HubName: h.Name, SessionList: list}, nil
	case "EnumMacTable":
		return rpcapi.EnumMacTable{HubName: h.Name, MacTable: cloneMacs(h.macs)}, nil
	case "EnumIpTable":
		return rpcapi.EnumIpTable{HubName: h.Name, IpTable: append([]rpcapi.EnumIpTableItem{}, h.ips...)}, nil
	case "GetSessionStatus", "DeleteSession":
		if p.Name == "" {
			return nil, errHubInvalid
		}
		j := h.sessionIndex(p.Name)
		if j < 0 {
			if req.Method == "DeleteSession" && f.ignoreDel {
				return rpcapi.DeleteSession{HubName: p.HubName, Name: p.Name}, nil
			}
			return nil, errSessionNotFound
		}
		if req.Method == "GetSessionStatus" {
			st := cloneSession(h.sessions[j]).Status
			st.HubName, st.Name = h.Name, h.sessions[j].Item.Name
			return st, nil
		}
		return deleteSession(f, h, j, p.HubName, p.Name)
	case "DeleteMacTable":
		j := slices.IndexFunc(h.macs, func(e rpcapi.EnumMacTableItem) bool { return e.Key == p.Key })
		if j < 0 {
			if f.ignoreDel {
				return rpcapi.DeleteTable{HubName: p.HubName, Key: p.Key}, nil
			}
			return nil, errSessionNotFound
		}
		switch {
		case f.ignoreDel:
		case f.delAllOfKey:
			h.macs = slices.DeleteFunc(h.macs, func(e rpcapi.EnumMacTableItem) bool { return e.Key == p.Key })
		case f.relearnDel:
			e := cloneMac(h.macs[j])
			e.CreatedTime.Time = e.CreatedTime.Add(time.Second)
			e.UpdatedTime = e.CreatedTime
			h.macs[j] = e
		default:
			h.macs = slices.Delete(h.macs, j, j+1)
		}
		return rpcapi.DeleteTable{HubName: p.HubName, Key: p.Key}, nil
	default: // DeleteIpTable
		j := slices.IndexFunc(h.ips, func(e rpcapi.EnumIpTableItem) bool { return e.Key == p.Key })
		if j < 0 {
			if f.ignoreDel {
				return rpcapi.DeleteTable{HubName: p.HubName, Key: p.Key}, nil
			}
			return nil, errSessionNotFound
		}
		switch {
		case f.ignoreDel:
		case f.delAllOfKey:
			h.ips = slices.DeleteFunc(h.ips, func(e rpcapi.EnumIpTableItem) bool { return e.Key == p.Key })
		case f.relearnDel:
			e := h.ips[j]
			e.CreatedTime.Time = e.CreatedTime.Add(time.Second)
			e.UpdatedTime = e.CreatedTime
			h.ips[j] = e
		default:
			h.ips = slices.Delete(h.ips, j, j+1)
		}
		return rpcapi.DeleteTable{HubName: p.HubName, Key: p.Key}, nil
	}
}

// sessionOptions are the Admin Options that close a method of this file to a
// Virtual Hub Administrator. No option limits the two table listings.
var sessionOptions = map[string]string{
	"EnumSession":      "no_enum_session",
	"GetSessionStatus": "no_query_session",
	"DeleteSession":    "no_disconnect_session",
	"DeleteMacTable":   "no_delete_mactable",
	"DeleteIpTable":    "no_delete_iptable",
}

// deleteSession refuses the sessions the server keeps for itself, otherwise
// closes the session at index j and, with it, its entries in the tables.
func deleteSession(f *FakeServer, h *FakeHub, j int, hub, name string) (any, *hubErr) {
	it := h.sessions[j].Item
	switch {
	case it.LinkMode:
		return nil, errDeleteCascade
	case it.SecureNATMode:
		return nil, errDeleteSecureNAT
	case it.BridgeMode:
		return nil, errDeleteBridge
	case it.Layer3Mode:
		return nil, errDeleteL3
	}
	if !f.ignoreDel {
		h.sessions = slices.Delete(h.sessions, j, j+1)
		h.macs = slices.DeleteFunc(h.macs, func(e rpcapi.EnumMacTableItem) bool { return e.SessionName == it.Name })
		h.ips = slices.DeleteFunc(h.ips, func(e rpcapi.EnumIpTableItem) bool { return e.SessionName == it.Name })
	}
	return rpcapi.DeleteSession{HubName: hub, Name: name}, nil
}
