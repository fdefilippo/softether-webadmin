// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeConnections(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"}
	started := time.Date(2026, 12, 31, 9, 30, 0, 0, time.UTC)
	newFake := func(t *testing.T) (*rpctest.FakeServer, *rpc.Client, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ")
		f.SetHubPassword("HQ", "hqpw")
		f.SetConnections(
			rpcapi.ConnectionInfo{Name: "CID-7", Type: rpcapi.ConnectionTypeClient, Hostname: "pc-alice", Ip: "203.0.113.5", Port: 50123,
				ConnectedTime: rpcapi.Time{Time: started}, ServerStr: "SoftEther VPN Server", ServerVer: 502, ServerBuild: 5189,
				ClientStr: "SoftEther VPN Client", ClientVer: 444, ClientBuild: 9807},
			rpcapi.ConnectionInfo{Name: "CID-9", Type: rpcapi.ConnectionTypeInit, Hostname: "192.0.2.8", Ip: "192.0.2.8", Port: 40000,
				ConnectedTime: rpcapi.Time{Time: started.Add(time.Minute)}},
		)
		c := rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true)
		return f, c, rpcapi.New(c)
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	// set are the names of the connections the test set that the list holds:
	// not the calls in progress.
	set := func(l []rpcapi.EnumConnectionItem) []string {
		out := []string{}
		for _, c := range l {
			if c.Name == "CID-7" || c.Name == "CID-9" {
				out = append(out, c.Name)
			}
		}
		return out
	}
	enum := func(t *testing.T, a rpcapi.API) []rpcapi.EnumConnectionItem {
		t.Helper()
		l, err := a.EnumConnection(ctx, server)
		if err != nil {
			t.Fatal(err)
		}
		if int(l.NumConnection) != len(l.ConnectionList) {
			t.Fatalf("NumConnection %d for %d connections", l.NumConnection, len(l.ConnectionList))
		}
		return l.ConnectionList
	}

	t.Run("the list and the details", func(t *testing.T) {
		_, _, a := newFake(t)
		l := enum(t, a)
		if len(l) != 3 || l[0].Name != "CID-7" || l[1].Name != "CID-9" {
			t.Fatalf("EnumConnection = %+v", l)
		}
		if c := l[0]; c.Hostname != "pc-alice" || c.Ip != "203.0.113.5" || c.Port != 50123 || c.Type != rpcapi.ConnectionTypeClient || !c.ConnectedTime.Equal(started) {
			t.Errorf("CID-7 = %+v", c)
		}
		info, err := a.GetConnectionInfo(ctx, server, rpcapi.ConnectionInfo{Name: "cid-7"})
		if err != nil {
			t.Fatal(err)
		}
		if info.Name != "CID-7" || info.ClientStr != "SoftEther VPN Client" || info.ClientVer != 444 || info.ClientBuild != 9807 ||
			info.ServerVer != 502 || info.ServerBuild != 5189 || info.Ip != "203.0.113.5" || info.Port != 50123 {
			t.Errorf("GetConnectionInfo = %+v", info)
		}
		_, err = a.GetConnectionInfo(ctx, server, rpcapi.ConnectionInfo{Name: "CID-404"})
		wantCode(t, "a connection that is not there", err, 29)
		_, err = a.GetConnectionInfo(ctx, server, rpcapi.ConnectionInfo{})
		wantCode(t, "no name", err, 38)
	})

	t.Run("the call in progress is a Management RPC connection of the client", func(t *testing.T) {
		f, c, a := newFake(t)
		l := enum(t, a)
		own := l[len(l)-1]
		if own.Type != rpcapi.ConnectionTypeAdminRpc || own.Ip != "127.0.0.1" || own.Port == 0 || own.ConnectedTime.IsZero() {
			t.Fatalf("the connection of the call = %+v", own)
		}
		if !c.OwnConn(own.Ip, own.Port) {
			t.Errorf("the client does not know its connection %s:%d", own.Ip, own.Port)
		}
		if c.OwnConn(l[0].Ip, l[0].Port) {
			t.Error("the client takes the connection of another for its own")
		}
		// Every call is another connection, gone with its reply.
		again := enum(t, a)
		if last := again[len(again)-1]; len(again) != 3 || last.Name == own.Name {
			t.Errorf("the second call: %+v after %+v", again, own)
		}
		if got := f.Connections(); len(got) != 2 {
			t.Errorf("connections with no call in progress: %+v", got)
		}
		// A call that waits is listed with the one that reads the list, and
		// has its details.
		arrived, release := f.HoldMethod("Test")
		done := make(chan error, 1)
		go func() {
			_, err := a.Test(ctx, server, rpcapi.Test{})
			done <- err
		}()
		<-arrived
		l = enum(t, a)
		if len(l) != 4 || l[2].Type != rpcapi.ConnectionTypeAdminRpc || l[3].Type != rpcapi.ConnectionTypeAdminRpc || l[2].Name == l[3].Name {
			t.Fatalf("with a call that waits: %+v", l)
		}
		if !c.OwnConn(l[2].Ip, l[2].Port) {
			t.Error("the client does not know the connection of its call that waits")
		}
		info, err := a.GetConnectionInfo(ctx, server, rpcapi.ConnectionInfo{Name: l[2].Name})
		if err != nil || info.Type != rpcapi.ConnectionTypeAdminRpc || info.Port != l[2].Port {
			t.Errorf("GetConnectionInfo of the call that waits = %+v, %v", info, err)
		}
		release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := f.Connections(); len(got) != 2 {
			t.Errorf("connections after the call: %+v", got)
		}
	})

	t.Run("disconnection", func(t *testing.T) {
		f, _, a := newFake(t)
		out, err := a.DisconnectConnection(ctx, server, rpcapi.DisconnectConnection{Name: "CID-7"})
		if err != nil || out.Name != "CID-7" {
			t.Fatalf("DisconnectConnection = %+v, %v", out, err)
		}
		if got := set(enum(t, a)); !slices.Equal(got, []string{"CID-9"}) {
			t.Errorf("after the disconnection: %q", got)
		}
		_, err = a.DisconnectConnection(ctx, server, rpcapi.DisconnectConnection{Name: "CID-7"})
		wantCode(t, "disconnected twice", err, 29)
		_, err = a.GetConnectionInfo(ctx, server, rpcapi.ConnectionInfo{Name: "CID-7"})
		wantCode(t, "the details of a disconnected connection", err, 29)
		_, err = a.DisconnectConnection(ctx, server, rpcapi.DisconnectConnection{})
		wantCode(t, "no name", err, 29)
		if got := f.Connections(); len(got) != 1 || got[0].Name != "CID-9" {
			t.Errorf("Connections = %+v", got)
		}
	})

	t.Run("a disconnected connection stays for some readings", func(t *testing.T) {
		f, _, a := newFake(t)
		f.KeepDisconnected(2)
		if _, err := a.DisconnectConnection(ctx, server, rpcapi.DisconnectConnection{Name: "CID-7"}); err != nil {
			t.Fatal(err)
		}
		// Connections is not a reading, and the details are still there.
		if got := f.Connections(); len(got) != 2 {
			t.Errorf("Connections = %+v", got)
		}
		if _, err := a.GetConnectionInfo(ctx, server, rpcapi.ConnectionInfo{Name: "CID-7"}); err != nil {
			t.Errorf("the details while it stays: %v", err)
		}
		for i := 1; i <= 2; i++ {
			if got := set(enum(t, a)); !slices.Equal(got, []string{"CID-7", "CID-9"}) {
				t.Fatalf("reading %d: %q", i, got)
			}
		}
		if got := set(enum(t, a)); !slices.Equal(got, []string{"CID-9"}) {
			t.Errorf("the third reading: %q", got)
		}
		// The connections disconnected before the hook is taken away keep
		// their readings; the ones after go at once.
		f.KeepDisconnected(0)
		if _, err := a.DisconnectConnection(ctx, server, rpcapi.DisconnectConnection{Name: "CID-9"}); err != nil {
			t.Fatal(err)
		}
		if got := set(enum(t, a)); len(got) != 0 {
			t.Errorf("after the second disconnection: %q", got)
		}
	})

	t.Run("SetConnections replaces the list", func(t *testing.T) {
		f, _, a := newFake(t)
		f.SetConnections(rpcapi.ConnectionInfo{Name: "CID-1", Type: rpcapi.ConnectionTypeOpenVPN})
		if l := enum(t, a); len(l) != 2 || l[0].Name != "CID-1" || l[0].Type != rpcapi.ConnectionTypeOpenVPN {
			t.Errorf("EnumConnection = %+v", l)
		}
		f.SetConnections()
		if l := enum(t, a); len(l) != 1 {
			t.Errorf("EnumConnection = %+v", l)
		}
	})

	t.Run("a Virtual Hub Administrator has none of the three", func(t *testing.T) {
		f, _, a := newFake(t)
		_, err := a.EnumConnection(ctx, hubAdmin)
		wantCode(t, "EnumConnection", err, 52)
		_, err = a.GetConnectionInfo(ctx, hubAdmin, rpcapi.ConnectionInfo{Name: "CID-7"})
		wantCode(t, "GetConnectionInfo", err, 52)
		_, err = a.DisconnectConnection(ctx, hubAdmin, rpcapi.DisconnectConnection{Name: "CID-7"})
		wantCode(t, "DisconnectConnection", err, 52)
		if got := f.Connections(); len(got) != 2 {
			t.Errorf("Connections = %+v", got)
		}
	})
}
