// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeHubRadius(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Username: "administrator", Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"}
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ", "OTHER")
		f.SetHubPassword("HQ", "hqpw")
		c := rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true)
		return f, rpcapi.New(c)
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	set := func(name string, port uint32, secret string, interval uint32) rpcapi.Radius {
		return rpcapi.Radius{HubName: "HQ", RadiusServerName: name, RadiusPort: port, RadiusSecret: secret, RadiusRetryInterval: interval}
	}
	get := func(t *testing.T, a rpcapi.API, cred rpc.Credential, hub string) rpcapi.Radius {
		t.Helper()
		got, err := a.GetHubRadius(ctx, cred, rpcapi.Radius{HubName: hub})
		if err != nil {
			t.Fatalf("GetHubRadius(%q): %v", hub, err)
		}
		return got
	}

	t.Run("a new Hub has no RADIUS server", func(t *testing.T) {
		f, a := newFake(t)
		if got := get(t, a, server, "HQ"); got != (rpcapi.Radius{}) {
			t.Fatalf("a new Hub reports %+v", got)
		}
		if got := f.HubRadius("HQ"); got != (rpcapi.Radius{}) {
			t.Fatalf("HubRadius = %+v", got)
		}
	})

	t.Run("values come back as sent, secret in clear, no Hub name", func(t *testing.T) {
		f, a := newFake(t)
		if _, err := a.SetHubRadius(ctx, server, set("a, b;c", 1812, " s3 ", 2000)); err != nil {
			t.Fatal(err)
		}
		want := rpcapi.Radius{RadiusServerName: "a, b;c", RadiusPort: 1812, RadiusSecret: " s3 ", RadiusRetryInterval: 2000}
		if got := get(t, a, server, "hq"); got != want {
			t.Fatalf("GetHubRadius = %+v, want %+v", got, want)
		}
		if got := f.HubRadius("HQ"); got != want {
			t.Fatalf("HubRadius = %+v, want %+v", got, want)
		}
		if got := get(t, a, server, "OTHER"); got != (rpcapi.Radius{}) {
			t.Fatalf("another Hub reports %+v", got)
		}
	})

	t.Run("interval above the timeout is the timeout, zero stays zero", func(t *testing.T) {
		_, a := newFake(t)
		for _, c := range []struct{ in, want uint32 }{{20000, 15000}, {15000, 15000}, {15001, 15000}, {1000, 1000}, {0, 0}} {
			if _, err := a.SetHubRadius(ctx, server, set("r", 1812, "s", c.in)); err != nil {
				t.Fatal(err)
			}
			if got := get(t, a, server, "HQ").RadiusRetryInterval; got != c.want {
				t.Fatalf("interval %d is stored as %d, want %d", c.in, got, c.want)
			}
		}
	})

	t.Run("an empty name turns it off, port and interval as sent", func(t *testing.T) {
		f, a := newFake(t)
		if _, err := a.SetHubRadius(ctx, server, set("r", 1812, "s", 2000)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SetHubRadius(ctx, server, set("", 0, "", 0)); err != nil {
			t.Fatal(err)
		}
		if got := f.HubRadius("HQ"); got != (rpcapi.Radius{}) {
			t.Fatalf("after turning it off: %+v", got)
		}
		if _, err := a.SetHubRadius(ctx, server, set("", 1645, "", 3000)); err != nil {
			t.Fatal(err)
		}
		want := rpcapi.Radius{RadiusPort: 1645, RadiusRetryInterval: 3000}
		if got := get(t, a, server, "HQ"); got != want {
			t.Fatalf("GetHubRadius = %+v, want %+v", got, want)
		}
	})

	t.Run("errors", func(t *testing.T) {
		f, a := newFake(t)
		_, err := a.SetHubRadius(ctx, server, rpcapi.Radius{HubName: "NOPE", RadiusServerName: "r"})
		wantCode(t, "SetHubRadius NOPE", err, 8)
		_, err = a.GetHubRadius(ctx, server, rpcapi.Radius{HubName: "NOPE"})
		wantCode(t, "GetHubRadius NOPE", err, 8)
		_, err = a.SetHubRadius(ctx, server, rpcapi.Radius{RadiusServerName: "r"})
		wantCode(t, "SetHubRadius with no Hub", err, 38)
		_, err = a.GetHubRadius(ctx, server, rpcapi.Radius{})
		wantCode(t, "GetHubRadius with no Hub", err, 38)
		// A Virtual Hub Administrator reaches its own Hub only.
		_, err = a.GetHubRadius(ctx, hubAdmin, rpcapi.Radius{HubName: "OTHER"})
		wantCode(t, "GetHubRadius OTHER as hub admin", err, 52)
		_, err = a.SetHubRadius(ctx, hubAdmin, rpcapi.Radius{HubName: "OTHER", RadiusServerName: "r"})
		wantCode(t, "SetHubRadius OTHER as hub admin", err, 52)
		if got := f.HubRadius("OTHER"); got != (rpcapi.Radius{}) {
			t.Fatalf("OTHER changed: %+v", got)
		}
	})

	t.Run("cluster member", func(t *testing.T) {
		f, a := newFake(t)
		f.SetServerType(rpcapi.ServerTypeFarmMember)
		_, err := a.GetHubRadius(ctx, server, rpcapi.Radius{HubName: "HQ"})
		wantCode(t, "GetHubRadius on a member", err, 33)
		_, err = a.SetHubRadius(ctx, server, set("r", 1812, "s", 1000))
		wantCode(t, "SetHubRadius on a member", err, 33)
		if got := f.HubRadius("HQ"); got != (rpcapi.Radius{}) {
			t.Fatalf("the member stored %+v", got)
		}
	})

	t.Run("restricted enterprise functions", func(t *testing.T) {
		f, a := newFake(t)
		if _, err := a.SetHubRadius(ctx, server, set("old", 1812, "s", 2000)); err != nil {
			t.Fatal(err)
		}
		f.SetRadiusRestricted(true)
		before := f.HubRadius("HQ")
		_, err := a.SetHubRadius(ctx, server, set("new", 1812, "s", 2000))
		wantCode(t, "SetHubRadius with a name", err, 147)
		if got := f.HubRadius("HQ"); got != before {
			t.Fatalf("state changed to %+v", got)
		}
		if _, err := a.SetHubRadius(ctx, server, set("", 0, "", 0)); err != nil {
			t.Fatalf("turning it off: %v", err)
		}
		if got := f.HubRadius("HQ"); got != (rpcapi.Radius{}) {
			t.Fatalf("after turning it off: %+v", got)
		}
		if got := get(t, a, server, "HQ"); got != (rpcapi.Radius{}) {
			t.Fatalf("GetHubRadius = %+v", got)
		}
	})

	t.Run("Hub Administrator reads and writes its Hub", func(t *testing.T) {
		f, a := newFake(t)
		f.SetHubAdminOption("HQ", "no_change_msg", 1) // no Admin Option closes RADIUS
		if _, err := a.SetHubRadius(ctx, hubAdmin, set("r", 1812, "s", 1500)); err != nil {
			t.Fatal(err)
		}
		want := rpcapi.Radius{RadiusServerName: "r", RadiusPort: 1812, RadiusSecret: "s", RadiusRetryInterval: 1500}
		if got := get(t, a, hubAdmin, "hq"); got != want {
			t.Fatalf("GetHubRadius = %+v, want %+v", got, want)
		}
	})

	t.Run("SetHubRadiusState", func(t *testing.T) {
		f, a := newFake(t)
		want := rpcapi.Radius{RadiusServerName: "seed", RadiusPort: 1812, RadiusSecret: "x", RadiusRetryInterval: 20000}
		f.SetHubRadiusState("hq", want) // stored as given, no normalization
		if got := f.HubRadius("HQ"); got != want {
			t.Fatalf("HubRadius = %+v, want %+v", got, want)
		}
		if got := get(t, a, server, "HQ"); got != want {
			t.Fatalf("GetHubRadius = %+v, want %+v", got, want)
		}
	})
}
