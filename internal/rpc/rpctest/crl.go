// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"encoding/json"
	"slices"

	"github.com/fdefilippo/softether-webadmin/internal/crl"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The revoked certificates of a Virtual Hub, as vpnserver 5.2.5189 behaves
// (Cedar/Admin.c: StEnumCrl, StGetCrl, StAddCrl, StSetCrl, StDelCrl;
// Cedar/Hub.c: AddCrl, DelCrl, ReplaceCrl, GenerateCrlStr).

// errCRLNotFound is ERR_OBJECT_NOT_FOUND.
var errCRLNotFound = &hubErr{29, "object not found"}

// maxHubCRLs is MAX_HUB_CRLS: AddCrl adds nothing to a list that long.
const maxHubCRLs = 4096

// crlWrites are the methods no_change_crl_list closes to a Virtual Hub
// Administrator.
var crlWrites = map[string]bool{"AddCrl": true, "SetCrl": true, "DelCrl": true}

// fakeCRL is an entry of the list: its key and the entry as the server stores
// it (storedCRL), whose HubName and Key are not used.
type fakeCRL struct {
	key uint32
	e   rpcapi.Crl
}

func cloneCRLs(l []fakeCRL) []fakeCRL {
	out := slices.Clone(l)
	for i := range out {
		out[i].e = storedCRL(out[i].e)
	}
	return out
}

// storedCRL returns a copy of the entry in the form the server stores it: the
// name fields as received (the server trims none), the serial number without
// leading zeros (NewXSerial), no all-zero digest.
func storedCRL(e rpcapi.Crl) rpcapi.Crl {
	c := crl.FromAPI(e).Canonical()
	c.CN, c.O, c.OU, c.C, c.ST, c.L = e.CommonName, e.Organization, e.Unit, e.Country, e.State, e.Local
	return c.API(e.HubName, e.Key)
}

// noSerialCRLKey is the key of every entry without a serial number. The
// server's key is POINTER_TO_KEY of the entry, HashPtrToUINT (Encrypt.c): the
// hash of the 8 bytes the entry points to, which are its X_SERIAL pointer.
// With no serial number they are all zero, so these entries share one key, and
// GetCrl, SetCrl and DelCrl with it reach the first of them in the list
// (ListKeyToPointer, Memory.c). Any value other than 0 does for the fake.
const noSerialCRLKey uint32 = 0x5E41A100

// crlKeyFor is the key of a new allocation of the entry e: the shared one
// when e has no serial number, otherwise a key that no entry of the Hub uses
// (the hash of a fresh allocation of the serial number). The smallest such
// key from 1 is taken, so the key of an entry that is gone can come back, as
// the server's memory is reused.
func (h *FakeHub) crlKeyFor(e rpcapi.Crl) uint32 {
	if len(e.Serial) == 0 {
		return noSerialCRLKey
	}
	for k := uint32(1); ; k++ {
		if k != noSerialCRLKey && h.crlIndex(k) < 0 {
			return k
		}
	}
}

// crlIndex is the index of the first entry of the list with the key, -1 when
// none has it.
func (h *FakeHub) crlIndex(key uint32) int {
	return slices.IndexFunc(h.crls, func(c fakeCRL) bool { return c.key == key })
}

// addCRL is AddCrl of Hub.c: a list at its limit is left as it is, and an
// entry equal to one of the list is added all the same. It returns the key of
// the new entry, 0 when nothing was added.
func (f *FakeServer) addCRL(h *FakeHub, e rpcapi.Crl) uint32 {
	limit := maxHubCRLs
	if f.crlLimit > 0 {
		limit = f.crlLimit
	}
	if len(h.crls) >= limit {
		return 0
	}
	c := storedCRL(e)
	k := h.crlKeyFor(c)
	h.crls = append(h.crls, fakeCRL{key: k, e: c})
	return k
}

// AddCRL adds an entry to the revoked certificates of the Hub as AddCrl does,
// without the checks of the call, and returns its key, 0 when the list is full
// or the Hub does not exist.
func (f *FakeServer) AddCRL(hub string, e rpcapi.Crl) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return 0
	}
	return f.addCRL(&f.hubs[i], e)
}

// CRLs returns a copy of the entries of the Hub in the order of the list, as
// the server stores them, nil for a Hub that does not exist.
func (f *FakeServer) CRLs(hub string) []rpcapi.Crl {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return nil
	}
	out := make([]rpcapi.Crl, 0, len(f.hubs[i].crls))
	for _, c := range f.hubs[i].crls {
		out = append(out, storedCRL(c.e))
	}
	return out
}

// CRLKeys returns the keys of the entries of the Hub in the order of the list,
// nil for a Hub that does not exist.
func (f *FakeServer) CRLKeys(hub string) []uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return nil
	}
	out := make([]uint32, 0, len(f.hubs[i].crls))
	for _, c := range f.hubs[i].crls {
		out = append(out, c.key)
	}
	return out
}

// SetCRLLimit sets how many entries a Hub's list holds before AddCrl adds
// nothing more; MAX_HUB_CRLS (4096) when it was never set.
func (f *FakeServer) SetCRLLimit(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.crlLimit = n
}

// crlCall answers EnumCrl, GetCrl, AddCrl, SetCrl and DelCrl, in the order
// Admin.c checks things: the server type, the Hub name, the Hub, the rights
// (by hubAdminGate), the object. f.mu is held.
func (f *FakeServer) crlCall(req request) (any, *hubErr) {
	var p rpcapi.Crl
	if json.Unmarshal(req.Params, &p) != nil {
		return nil, errHubParams
	}
	if f.serverType == rpcapi.ServerTypeFarmMember {
		return nil, errHubNotFarm
	}
	h, e := f.userHub(p.HubName)
	if e != nil {
		return nil, e
	}
	switch req.Method {
	case "EnumCrl":
		list := make([]rpcapi.EnumCrlItem, 0, len(h.crls))
		for _, c := range h.crls {
			list = append(list, rpcapi.EnumCrlItem{Key: c.key, CrlInfo: crl.FromAPI(c.e).ServerText()})
		}
		return rpcapi.EnumCrl{HubName: h.Name, CRLList: list}, nil
	case "GetCrl":
		j := h.crlIndex(p.Key)
		if j < 0 {
			return nil, errCRLNotFound
		}
		return crl.FromAPI(h.crls[j].e).API(h.Name, p.Key), nil
	case "AddCrl":
		f.addCRL(h, p)
		return p, nil
	case "SetCrl":
		j := h.crlIndex(p.Key)
		if j < 0 {
			return nil, errCRLNotFound
		}
		// ReplaceListPointer allocates the new entry before it frees the old
		// one, so the new key of an entry with a serial number is never the
		// old one; it takes the place of the old entry in the list.
		c := storedCRL(p)
		h.crls[j] = fakeCRL{key: h.crlKeyFor(c), e: c}
		return p, nil
	default: // DelCrl
		j := h.crlIndex(p.Key)
		if j < 0 {
			return nil, errCRLNotFound
		}
		h.crls = slices.Delete(h.crls, j, j+1)
		return p, nil
	}
}
