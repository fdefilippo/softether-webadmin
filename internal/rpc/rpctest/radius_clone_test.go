// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The copy of a Hub that Hubs returns carries the RADIUS server of the Hub and
// shares nothing with it.
func TestCloneHubListsCopiesRadius(t *testing.T) {
	f := New(t)
	f.SetHubs("HQ")
	want := rpcapi.Radius{RadiusServerName: "r", RadiusPort: 1812, RadiusSecret: "s", RadiusRetryInterval: 2000}
	f.SetHubRadiusState("HQ", want)
	hubs := f.Hubs()
	if hubs[0].radius != want {
		t.Fatalf("the copy of the Hub has %+v", hubs[0].radius)
	}
	hubs[0].radius.RadiusServerName = "changed"
	if got := f.HubRadius("HQ"); got != want {
		t.Fatalf("the Hub changed with its copy: %+v", got)
	}
}
