// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"slices"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The copy of a Hub that Hubs returns carries the log settings of the Hub and
// shares nothing with it.
func TestCloneHubListsCopiesLog(t *testing.T) {
	f := New(t)
	f.SetHubs("HQ")
	want := rpcapi.HubLog{SaveSecurityLog: true, SecurityLogSwitchType: 3, PacketLogSwitchType: 2, PacketLogConfig: make([]rpcapi.PacketLogSetting, 16)}
	want.PacketLogConfig[7] = 2
	f.SetHubLogState("HQ", want)
	hubs := f.Hubs()
	if hubs[0].log.SecurityLogSwitchType != 3 || !slices.Equal(hubs[0].log.PacketLogConfig, want.PacketLogConfig) {
		t.Fatalf("the copy of the Hub has %+v", hubs[0].log)
	}
	hubs[0].log.PacketLogConfig[7] = 0
	hubs[0].log.SecurityLogSwitchType = 1
	got := f.HubLog("HQ")
	if got.PacketLogConfig[7] != 2 || got.SecurityLogSwitchType != 3 {
		t.Fatalf("the Hub changed with its copy: %+v", got)
	}
	// The state handed out shares nothing either.
	got.PacketLogConfig[7] = 1
	if f.HubLog("HQ").PacketLogConfig[7] != 2 {
		t.Fatal("the Hub changed with what HubLog returned")
	}
}
