// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"slices"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The trusted CAs of a Virtual Hub, as vpnserver 5.2.5189 behaves
// (Cedar/Admin.c: StEnumCa, StGetCa, StAddCa, StDeleteCa; Cedar/Hub.c:
// AddRootCert, DeleteRootCert, GetRootCert).

// errCANotFound is ERR_OBJECT_NOT_FOUND.
var errCANotFound = &hubErr{29, "object not found"}

// maxHubCerts is MAX_HUB_CERTS: AddRootCert adds nothing to a list that long.
const maxHubCerts = 4096

// caWrites are the methods no_change_cert_list closes to a Virtual Hub
// Administrator.
var caWrites = map[string]bool{"AddCa": true, "DeleteCa": true}

// fakeCA is a trusted CA: its key and its certificate, in DER.
type fakeCA struct {
	key uint32
	der []byte
}

func cloneCAs(l []fakeCA) []fakeCA {
	out := slices.Clone(l)
	for i := range out {
		out[i].der = slices.Clone(out[i].der)
	}
	return out
}

// freeCAKey is the smallest key from 1 that no CA of the Hub uses: the
// server's key is the address of the certificate, so the one of a deleted
// certificate can come back.
func (h *FakeHub) freeCAKey() uint32 {
	for k := uint32(1); ; k++ {
		if !slices.ContainsFunc(h.cas, func(c fakeCA) bool { return c.key == k }) {
			return k
		}
	}
}

func (h *FakeHub) caIndex(key uint32) int {
	return slices.IndexFunc(h.cas, func(c fakeCA) bool { return c.key == key })
}

// addCA is AddRootCert: a certificate identical to one of the list, or any
// certificate when the list is full, is dropped in silence. It returns the key
// of the new CA, 0 when nothing was added.
func (f *FakeServer) addCA(h *FakeHub, der []byte) uint32 {
	limit := maxHubCerts
	if f.caLimit > 0 {
		limit = f.caLimit
	}
	if len(h.cas) >= limit || slices.ContainsFunc(h.cas, func(c fakeCA) bool { return bytes.Equal(c.der, der) }) {
		return 0
	}
	k := h.freeCAKey()
	h.cas = append(h.cas, fakeCA{key: k, der: slices.Clone(der)})
	return k
}

// AddCA adds a CA to the Hub as AddCa does, without the checks of the call
// except the ones of AddRootCert (duplicate, limit), and returns its key, 0
// when nothing was added or the Hub does not exist.
func (f *FakeServer) AddCA(hub string, der []byte) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return 0
	}
	return f.addCA(&f.hubs[i], der)
}

// CAs returns a copy of the DER of the CAs of the Hub in the order of the
// list, nil for a Hub that does not exist.
func (f *FakeServer) CAs(hub string) [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return nil
	}
	out := make([][]byte, 0, len(f.hubs[i].cas))
	for _, c := range f.hubs[i].cas {
		out = append(out, slices.Clone(c.der))
	}
	return out
}

// CAKey returns the key of the certificate in the CA list of the Hub, 0 when
// it is not there.
func (f *FakeServer) CAKey(hub string, der []byte) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		for _, c := range f.hubs[i].cas {
			if bytes.Equal(c.der, der) {
				return c.key
			}
		}
	}
	return 0
}

// SetCALimit sets how many CAs a Hub's list holds before AddCa adds nothing
// more; MAX_HUB_CERTS (4096) when it was never set.
func (f *FakeServer) SetCALimit(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.caLimit = n
}

// caCall answers EnumCa, GetCa, AddCa and DeleteCa, in the order Admin.c
// checks things: the server type, the Hub name, the Hub, the rights (by
// hubAdminGate), the parameters, the object. f.mu is held.
func (f *FakeServer) caCall(req request) (any, *hubErr) {
	var p struct {
		HubName string `json:"HubName_str"`
		Key     uint32 `json:"Key_u32"`
		Cert    []byte `json:"Cert_bin"`
	}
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
	case "EnumCa":
		list := make([]rpcapi.HubEnumCAItem, 0, len(h.cas))
		for _, c := range h.cas {
			it := rpcapi.HubEnumCAItem{Key: c.key}
			// The real server holds a parsed certificate; one that does not
			// parse here is listed with no names and no date.
			if x, err := x509.ParseCertificate(c.der); err == nil {
				it.SubjectName, it.IssuerName = x.Subject.String(), x.Issuer.String()
				it.Expires = rpcapi.Time{Time: x.NotAfter.UTC()}
			}
			list = append(list, it)
		}
		return rpcapi.HubEnumCA{HubName: h.Name, CAList: list}, nil
	case "GetCa":
		j := h.caIndex(p.Key)
		if j < 0 {
			return nil, errCANotFound
		}
		return rpcapi.HubGetCA{HubName: h.Name, Key: p.Key, Cert: slices.Clone(h.cas[j].der)}, nil
	case "AddCa":
		// The real server parses the certificate while it reads the call and
		// answers 38 for one it cannot; the fake takes any bytes but none.
		if len(p.Cert) == 0 {
			return nil, errHubInvalid
		}
		f.addCA(h, p.Cert)
		return rpcapi.HubAddCA{HubName: p.HubName, Cert: p.Cert}, nil
	default: // DeleteCa
		j := h.caIndex(p.Key)
		if j < 0 {
			return nil, errCANotFound
		}
		h.cas = slices.Delete(h.cas, j, j+1)
		return rpcapi.HubDeleteCA{HubName: p.HubName, Key: p.Key}, nil
	}
}
