// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// caCert returns the DER of a self-signed certificate of the given common
// name that expires at notAfter.
func caCert(t *testing.T, cn string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: notAfter.Add(-time.Hour), NotAfter: notAfter, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestFakeCA(t *testing.T) {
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
	add := func(t *testing.T, a rpcapi.API, cred rpc.Credential, hub string, der []byte) error {
		t.Helper()
		_, err := a.AddCa(ctx, cred, rpcapi.HubAddCA{HubName: hub, Cert: der})
		return err
	}

	t.Run("add, enumerate, get, delete", func(t *testing.T) {
		f, a := newFake(t)
		expA := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
		expB := time.Date(2031, 6, 7, 8, 9, 10, 0, time.UTC)
		derA, derB := caCert(t, "CA A", expA), caCert(t, "CA B", expB)
		if err := add(t, a, server, "HQ", derA); err != nil {
			t.Fatal(err)
		}
		if err := add(t, a, server, "hq", derB); err != nil {
			t.Fatal(err)
		}
		if f.CAKey("HQ", derA) != 1 || f.CAKey("HQ", derB) != 2 || f.CAKey("HQ", []byte("x")) != 0 || f.CAKey("OTHER", derA) != 0 {
			t.Fatalf("keys %d %d", f.CAKey("HQ", derA), f.CAKey("HQ", derB))
		}
		l, err := a.EnumCa(ctx, server, rpcapi.HubEnumCA{HubName: "HQ"})
		if err != nil {
			t.Fatal(err)
		}
		if len(l.CAList) != 2 {
			t.Fatalf("EnumCa = %+v", l)
		}
		for i, want := range []struct {
			key uint32
			cn  string
			exp time.Time
		}{{1, "CN=CA A", expA}, {2, "CN=CA B", expB}} {
			it := l.CAList[i]
			if it.Key != want.key || it.SubjectName != want.cn || it.IssuerName != want.cn || !it.Expires.Time.Equal(want.exp) {
				t.Fatalf("EnumCa[%d] = %+v, want key %d %s %v", i, it, want.key, want.cn, want.exp)
			}
		}
		g, err := a.GetCa(ctx, server, rpcapi.HubGetCA{HubName: "HQ", Key: 2})
		if err != nil || !bytes.Equal(g.Cert, derB) {
			t.Fatalf("GetCa(2) = %+v, %v", g, err)
		}
		if _, err := a.DeleteCa(ctx, server, rpcapi.HubDeleteCA{HubName: "HQ", Key: 1}); err != nil {
			t.Fatal(err)
		}
		_, err = a.GetCa(ctx, server, rpcapi.HubGetCA{HubName: "HQ", Key: 1})
		wantCode(t, "GetCa of a deleted key", err, 29)
		_, err = a.DeleteCa(ctx, server, rpcapi.HubDeleteCA{HubName: "HQ", Key: 1})
		wantCode(t, "DeleteCa of a missing key", err, 29)
		if got := f.CAs("HQ"); len(got) != 1 || !bytes.Equal(got[0], derB) {
			t.Fatalf("CAs = %d entries", len(got))
		}
		// the other Hubs have their own lists
		o, err := a.EnumCa(ctx, server, rpcapi.HubEnumCA{HubName: "OTHER"})
		if err != nil || len(o.CAList) != 0 {
			t.Fatalf("EnumCa OTHER = %+v, %v", o, err)
		}
	})

	t.Run("key reused", func(t *testing.T) {
		f, a := newFake(t)
		exp := time.Now().Add(time.Hour)
		derA, derB, derC := caCert(t, "A", exp), caCert(t, "B", exp), caCert(t, "C", exp)
		for _, der := range [][]byte{derA, derB} {
			if err := add(t, a, server, "HQ", der); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := a.DeleteCa(ctx, server, rpcapi.HubDeleteCA{HubName: "HQ", Key: 1}); err != nil {
			t.Fatal(err)
		}
		if err := add(t, a, server, "HQ", derC); err != nil {
			t.Fatal(err)
		}
		if k := f.CAKey("HQ", derC); k != 1 {
			t.Fatalf("C has key %d, want the freed 1", k)
		}
		// AddCA helper: the next free key, 0 when nothing is added
		if k := f.AddCA("HQ", caCert(t, "D", exp)); k != 3 {
			t.Fatalf("AddCA key %d, want 3", k)
		}
		if k := f.AddCA("HQ", derC); k != 0 {
			t.Fatalf("AddCA of a duplicate returned %d", k)
		}
		if k := f.AddCA("NOPE", derC); k != 0 {
			t.Fatalf("AddCA on a missing Hub returned %d", k)
		}
	})

	t.Run("duplicate and limit", func(t *testing.T) {
		f, a := newFake(t)
		exp := time.Now().Add(time.Hour)
		derA, derB := caCert(t, "A", exp), caCert(t, "B", exp)
		for i := 0; i < 2; i++ {
			if err := add(t, a, server, "HQ", derA); err != nil {
				t.Fatalf("AddCa #%d: %v", i, err)
			}
		}
		if got := f.CAs("HQ"); len(got) != 1 {
			t.Fatalf("%d entries after a duplicate, want 1", len(got))
		}
		f.SetCALimit(1)
		if err := add(t, a, server, "HQ", derB); err != nil {
			t.Fatalf("AddCa at the limit: %v", err)
		}
		if got := f.CAs("HQ"); len(got) != 1 || !bytes.Equal(got[0], derA) {
			t.Fatalf("%d entries at the limit, want only A", len(got))
		}
		if f.CAKey("HQ", derB) != 0 {
			t.Fatal("B has a key")
		}
	})

	t.Run("hub names and parameters", func(t *testing.T) {
		_, a := newFake(t)
		der := caCert(t, "A", time.Now().Add(time.Hour))
		wantCode(t, "AddCa without Hub", add(t, a, server, "", der), 38)
		wantCode(t, "AddCa on a missing Hub", add(t, a, server, "NOPE", der), 8)
		wantCode(t, "AddCa without a certificate", add(t, a, server, "HQ", nil), 38)
		_, err := a.EnumCa(ctx, server, rpcapi.HubEnumCA{HubName: "NOPE"})
		wantCode(t, "EnumCa on a missing Hub", err, 8)
		_, err = a.GetCa(ctx, server, rpcapi.HubGetCA{HubName: "", Key: 1})
		wantCode(t, "GetCa without Hub", err, 38)
		_, err = a.DeleteCa(ctx, server, rpcapi.HubDeleteCA{HubName: "NOPE", Key: 1})
		wantCode(t, "DeleteCa on a missing Hub", err, 8)
	})

	t.Run("Virtual Hub Administrator and cluster member", func(t *testing.T) {
		f, a := newFake(t)
		der := caCert(t, "A", time.Now().Add(time.Hour))
		key := f.AddCA("HQ", der)
		f.AddCA("OTHER", der)
		if err := add(t, a, hubAdmin, "HQ", caCert(t, "B", time.Now().Add(time.Hour))); err != nil {
			t.Fatalf("AddCa without restriction: %v", err)
		}
		f.SetHubAdminOption("HQ", "no_change_cert_list", 1)
		wantCode(t, "AddCa under no_change_cert_list", add(t, a, hubAdmin, "HQ", caCert(t, "C", time.Now().Add(time.Hour))), 52)
		_, err := a.DeleteCa(ctx, hubAdmin, rpcapi.HubDeleteCA{HubName: "HQ", Key: key})
		wantCode(t, "DeleteCa under no_change_cert_list", err, 52)
		if got := f.CAs("HQ"); len(got) != 2 {
			t.Fatalf("%d entries after the refusals, want 2", len(got))
		}
		if l, err := a.EnumCa(ctx, hubAdmin, rpcapi.HubEnumCA{HubName: "HQ"}); err != nil || len(l.CAList) != 2 {
			t.Fatalf("EnumCa under no_change_cert_list: %+v, %v", l, err)
		}
		if g, err := a.GetCa(ctx, hubAdmin, rpcapi.HubGetCA{HubName: "HQ", Key: key}); err != nil || !bytes.Equal(g.Cert, der) {
			t.Fatalf("GetCa under no_change_cert_list: %v", err)
		}
		// the Hub of another administrator is not theirs
		_, err = a.EnumCa(ctx, hubAdmin, rpcapi.HubEnumCA{HubName: "OTHER"})
		wantCode(t, "EnumCa on another Hub", err, 52)
		wantCode(t, "AddCa on another Hub", add(t, a, hubAdmin, "OTHER", der), 52)
		// the server administrator is not bound by the option
		if err := add(t, a, server, "HQ", caCert(t, "D", time.Now().Add(time.Hour))); err != nil {
			t.Fatalf("AddCa by the server administrator: %v", err)
		}

		f.SetServerType(rpcapi.ServerTypeFarmMember)
		wantCode(t, "AddCa on a member", add(t, a, server, "HQ", der), 46)
		_, err = a.EnumCa(ctx, server, rpcapi.HubEnumCA{HubName: "HQ"})
		wantCode(t, "EnumCa on a member", err, 46)
		_, err = a.GetCa(ctx, server, rpcapi.HubGetCA{HubName: "HQ", Key: key})
		wantCode(t, "GetCa on a member", err, 46)
		_, err = a.DeleteCa(ctx, server, rpcapi.HubDeleteCA{HubName: "HQ", Key: key})
		wantCode(t, "DeleteCa on a member", err, 46)
	})
}
