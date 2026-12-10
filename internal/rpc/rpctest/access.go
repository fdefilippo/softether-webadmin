// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/acl"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Access List and the Source IP Address Limit List of a Virtual Hub, as
// vpnserver 5.2.5189 behaves (Cedar/Admin.c: StEnumAccess, StSetAccessList,
// StGetAcList, StSetAcList; Cedar/Hub.c: AddAccessListEx, CmpAccessList).

var (
	errTooManyAccess = &hubErr{62, "too many access list entries"}
	errACRestricted  = &hubErr{147, "this function is not supported on the open source edition in this region"}
)

const (
	accessDelayMax  = 10000 // HUB_ACCESSLIST_DELAY_MAX
	accessJitterMax = 100   // HUB_ACCESSLIST_JITTER_MAX
	accessLossMax   = 100   // HUB_ACCESSLIST_LOSS_MAX
)

func cloneAccess(a rpcapi.Access) rpcapi.Access {
	a.SrcIpAddress6, a.SrcSubnetMask6 = slices.Clone(a.SrcIpAddress6), slices.Clone(a.SrcSubnetMask6)
	a.DestIpAddress6, a.DestSubnetMask6 = slices.Clone(a.DestIpAddress6), slices.Clone(a.DestSubnetMask6)
	a.SrcMacAddress, a.SrcMacMask = slices.Clone(a.SrcMacAddress), slices.Clone(a.SrcMacMask)
	a.DstMacAddress, a.DstMacMask = slices.Clone(a.DstMacAddress), slices.Clone(a.DstMacMask)
	return a
}

// cloneAccesses returns a deep copy, never nil.
func cloneAccesses(l []rpcapi.Access) []rpcapi.Access {
	out := make([]rpcapi.Access, len(l))
	for i, a := range l {
		out[i] = cloneAccess(a)
	}
	return out
}

// sortAndNumber orders a list as the server keeps it and gives the rules the IDs
// 1..n. CmpAccessList sorts by priority ascending, then Pass before Discard, and
// breaks the remaining ties with a memcmp of the struct from Active to UniqueId:
// the fake models only Active (disabled before enabled) and keeps the order
// received for the rest.
func sortAndNumber(l []rpcapi.Access) []rpcapi.Access {
	slices.SortStableFunc(l, func(a, b rpcapi.Access) int {
		if c := cmp.Compare(a.Priority, b.Priority); c != 0 {
			return c
		}
		if a.Discard != b.Discard {
			if a.Discard {
				return 1
			}
			return -1
		}
		if a.Active != b.Active {
			if a.Active {
				return 1
			}
			return -1
		}
		return 0
	})
	for i := range l {
		l[i].Id = uint32(i + 1)
	}
	return l
}

// cloneACs returns a copy, never nil.
func cloneACs(l []rpcapi.Ac) []rpcapi.Ac {
	return append([]rpcapi.Ac{}, l...)
}

// sortACs orders a Source IP Address Limit List as the server keeps it (CmpAc:
// priority ascending, then Pass before Deny, ties in the order received, which
// AddAc and NormalizeAcList preserve) and gives the items the IDs 1..n. It
// returns a new list, never nil.
func sortACs(l []rpcapi.Ac) []rpcapi.Ac {
	out := slices.Clone(l)
	if out == nil {
		out = []rpcapi.Ac{}
	}
	slices.SortStableFunc(out, func(a, b rpcapi.Ac) int {
		if c := cmp.Compare(a.Priority, b.Priority); c != 0 {
			return c
		}
		switch {
		case a.Deny == b.Deny:
			return 0
		case a.Deny:
			return 1
		}
		return -1
	})
	for i := range out {
		out[i].Id = uint32(i + 1)
	}
	return out
}

// cloneAccessLists copies the Access List, the Source IP Address Limit List and
// the pending write result of a Hub so the copy shares nothing with the original.
func cloneAccessLists(h *FakeHub) {
	h.access = cloneAccesses(h.access)
	h.acs = slices.Clone(h.acs)
	if h.accessNext != nil {
		h.accessNext = cloneAccesses(h.accessNext)
	}
	if h.acNext != nil {
		h.acNext = cloneACs(h.acNext)
	}
}

// SetAccessRules replaces the Access List of the Hub as the server writes it:
// the rules are sorted and numbered 1..n, but neither the corrections of
// AddAccessListEx nor the Admin Options are applied. It prepares rules "made in
// the Server Manager" with any value. A Hub that does not exist is ignored.
func (f *FakeServer) SetAccessRules(hub string, list []rpcapi.Access) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].access = sortAndNumber(cloneAccesses(list))
	}
}

// AccessRules returns a copy of the Access List of the Hub in the order of the
// server, nil for a Hub that does not exist.
func (f *FakeServer) AccessRules(hub string) []rpcapi.Access {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return nil
	}
	return cloneAccesses(f.hubs[i].access)
}

// SetAccessWriteResult makes the next SetAccessList of the Hub that the server
// accepts store this list in place of the one it received, sorted and numbered
// like any write and with no correction applied, as if someone else had written
// it in the meantime. The override then clears. A refused write, and one that
// IgnoreAccessWrites turns into a no-op, leave it armed. A Hub that does not
// exist is ignored.
func (f *FakeServer) SetAccessWriteResult(hub string, list []rpcapi.Access) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].accessNext = cloneAccesses(list)
	}
}

// SetACRules replaces the Source IP Address Limit List of the Hub, sorted and
// numbered 1..n like SetAcList does. A Hub that does not exist is ignored.
func (f *FakeServer) SetACRules(hub string, list []rpcapi.Ac) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].acs = sortACs(list)
	}
}

// ACRules returns a copy of the Source IP Address Limit List of the Hub, nil
// for a Hub that does not exist.
func (f *FakeServer) ACRules(hub string) []rpcapi.Ac {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return nil
	}
	return cloneACs(f.hubs[i].acs)
}

// SetACWriteResult makes the next SetAcList of the Hub that the server accepts
// store this list in place of the one it received, sorted and numbered like
// any write, as if someone else had written it in the meantime. The override
// then clears. A refused write, and one that IgnoreAccessWrites turns into a
// no-op, leave it armed. A Hub that does not exist is ignored.
func (f *FakeServer) SetACWriteResult(hub string, list []rpcapi.Ac) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].acNext = cloneACs(list)
	}
}

// SetACRestricted makes the server behave as in the regions JP and CN, where
// SetAcList refuses a list with at least one element with 147 (GSF_DISABLE_AC);
// emptying the list stays allowed. The default is off.
func (f *FakeServer) SetACRestricted(on bool) {
	f.mu.Lock()
	f.acRestricted = on
	f.mu.Unlock()
}

// IgnoreAccessWrites makes SetAccessList and SetAcList answer OK and change
// nothing, as the "OK" of a Cluster Controller whose members did not apply the
// write. The checks that refuse a call still apply.
func (f *FakeServer) IgnoreAccessWrites(on bool) {
	f.mu.Lock()
	f.ignoreAccess = on
	f.mu.Unlock()
}

// capValue returns the GetCaps value called name. f.mu is held.
func (f *FakeServer) capValue(name string) (uint32, bool) {
	if i := slices.IndexFunc(f.br.caps, func(c capEntry) bool { return c.name == name }); i >= 0 {
		return f.br.caps[i].value, true
	}
	return 0, false
}

// accessCall answers the four methods of the Access List and the Source IP
// Address Limit List, in the order Admin.c checks things. The Hub of a Virtual
// Hub Administrator is checked by hubAdminGate. f.mu is held.
func (f *FakeServer) accessCall(req request) (any, *hubErr) {
	if req.Method == "SetAccessList" {
		if f.serverType == rpcapi.ServerTypeFarmMember {
			return nil, errHubNotSupported
		}
		return f.setAccessList(req)
	}
	var p struct {
		HubName string `json:"HubName_str"`
		ACList  []rpcapi.Ac
	}
	if json.Unmarshal(req.Params, &p) != nil {
		return nil, errHubParams
	}
	if req.Method == "SetAcList" && f.acRestricted && len(p.ACList) > 0 {
		return nil, errACRestricted
	}
	if f.serverType == rpcapi.ServerTypeFarmMember {
		return nil, errHubNotSupported
	}
	h, e := f.userHub(p.HubName)
	if e != nil {
		return nil, e
	}
	switch req.Method {
	case "EnumAccess":
		// The server sends every rule in the form of OutRpcAccessEx.
		list := cloneAccesses(h.access)
		for i := range list {
			list[i] = acl.ReadForm(list[i])
		}
		return rpcapi.EnumAccessList{HubName: p.HubName, AccessList: list}, nil
	case "GetAcList":
		return rpcapi.AcList{HubName: p.HubName, ACList: cloneACs(h.acs)}, nil
	}
	// SetAcList
	if req.adminHub != "" && f.optionOf(h, "no_change_access_control_list") != 0 {
		return nil, errRight
	}
	for i := range p.ACList {
		p.ACList[i].IpAddress = acIPRead(p.ACList[i].IpAddress)
		p.ACList[i].SubnetMask = acIPRead(p.ACList[i].SubnetMask)
	}
	list := sortACs(p.ACList)
	switch {
	case f.ignoreAccess:
	case h.acNext != nil:
		h.acs, h.acNext = sortACs(h.acNext), nil
	default:
		h.acs = list
	}
	return rpcapi.AcList{HubName: p.HubName, ACList: cloneACs(list)}, nil
}

// acIPRead is an address of an entry of the Source IP Address Limit List as
// the server reads it back: it keeps an IPv4 address in the IPv4-mapped IPv6
// form (IsIP4 in Mayaqua), so ::ffff:10.0.0.1 comes back as 10.0.0.1. Other
// text is kept as it is.
func acIPRead(s string) string {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4In6() {
		return a.Unmap().String()
	}
	return s
}

// setAccessList is StSetAccessList. f.mu is held.
func (f *FakeServer) setAccessList(req request) (any, *hubErr) {
	var p struct {
		HubName    string                       `json:"HubName_str"`
		AccessList []map[string]json.RawMessage `json:"AccessList"`
	}
	if json.Unmarshal(req.Params, &p) != nil {
		return nil, errHubParams
	}
	// InRpcEnumAccessList counts the elements by the Protocol_u32 values it
	// receives: an element without the key is not read at all (spec 3.4).
	var received []rpcapi.Access
	for _, m := range p.AccessList {
		if _, ok := m["Protocol_u32"]; !ok {
			continue
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return nil, errHubParams
		}
		var a rpcapi.Access
		if json.Unmarshal(raw, &a) != nil {
			return nil, errHubParams
		}
		received = append(received, a)
	}
	if limit, ok := f.capValue("i_max_access_lists"); ok && uint32(len(received)) > limit {
		return nil, errTooManyAccess
	}
	h, e := f.userHub(p.HubName)
	if e != nil {
		return nil, e
	}
	admin := req.adminHub != ""
	if admin {
		if f.optionOf(h, "no_change_access_list") != 0 {
			return nil, errRight
		}
		if limit := f.optionOf(h, "max_accesslists"); limit != 0 && uint32(len(received)) > limit {
			return nil, errTooManyAccess
		}
	}
	reply := rpcapi.EnumAccessList{HubName: p.HubName, AccessList: []rpcapi.Access{}}
	if f.ignoreAccess {
		return reply, nil
	}
	if h.accessNext != nil {
		h.access, h.accessNext = sortAndNumber(h.accessNext), nil
		return reply, nil
	}
	noJitter := f.optionOf(h, "no_delay_jitter_packet_loss") != 0
	noInclude := f.optionOf(h, "no_access_list_include_file") != 0
	for i := range received {
		a := &received[i]
		if noJitter {
			a.Delay, a.Jitter, a.Loss = 0, 0, 0
		}
		if noInclude {
			if isIncludeName(a.SrcUsername) {
				a.SrcUsername = ""
			}
			if isIncludeName(a.DestUsername) {
				a.DestUsername = ""
			}
		}
		// AddAccessListEx
		a.SrcUsername = simpleUsername(a.SrcUsername)
		a.DestUsername = simpleUsername(a.DestUsername)
		if a.SrcPortStart != 0 {
			a.SrcPortEnd = max(a.SrcPortEnd, a.SrcPortStart)
		}
		if a.DestPortStart != 0 {
			a.DestPortEnd = max(a.DestPortEnd, a.DestPortStart)
		}
		a.Delay = min(a.Delay, accessDelayMax)
		a.Jitter = min(a.Jitter, accessJitterMax)
		a.Loss = min(a.Loss, accessLossMax)
	}
	h.access = sortAndNumber(received)
	if h.access == nil {
		h.access = []rpcapi.Access{}
	}
	return reply, nil
}

// isIncludeName reports whether a user name of a rule names a group file:
// ACCESS_LIST_INCLUDED_PREFIX or ACCESS_LIST_EXCLUDED_PREFIX.
func isIncludeName(s string) bool {
	s = strings.ToLower(s) // StartWith compares like StrCmpi
	return strings.HasPrefix(s, "include:") || strings.HasPrefix(s, "exclude:")
}

// simpleUsername is MakeSimpleUsernameRemoveNtDomain, which AddAccessListEx
// applies to the names that are not include: or exclude: ones: ParseNtUsername
// drops the "@domain" part and then the "DOMAIN\" part.
func simpleUsername(s string) string {
	if s == "" || isIncludeName(s) {
		return s
	}
	s, _, _ = strings.Cut(s, "@")
	if parts := strings.Split(s, `\`); len(parts) >= 2 {
		return parts[1]
	}
	return s
}
