// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"bytes"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The copy of a Hub that Hubs returns shares no entry of the revoked
// certificates with the Hub.
func TestCloneHubListsCopiesCRLs(t *testing.T) {
	f := New(t)
	f.SetHubs("HQ")
	f.AddCRL("HQ", rpcapi.Crl{CommonName: "A", Serial: []byte{0x01}})
	hubs := f.Hubs()
	if len(hubs[0].crls) != 1 || hubs[0].crls[0].key != 1 || hubs[0].crls[0].e.CommonName != "A" {
		t.Fatalf("the copy of the Hub has %+v", hubs[0].crls)
	}
	hubs[0].crls[0].e.Serial[0] = 0xFF
	hubs[0].crls[0].e.CommonName = "changed"
	hubs[0].crls = append(hubs[0].crls, fakeCRL{key: 2})
	got := f.CRLs("HQ")
	if len(got) != 1 || got[0].CommonName != "A" || !bytes.Equal(got[0].Serial, []byte{0x01}) {
		t.Fatalf("the Hub changed with its copy: %+v", got)
	}
}
