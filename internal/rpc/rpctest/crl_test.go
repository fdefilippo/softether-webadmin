// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"bytes"
	"context"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/crl"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeCRL(t *testing.T) {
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
	md5a := bytes.Repeat([]byte{0xAA}, 16)
	sha1a := bytes.Repeat([]byte{0xBB}, 20)
	cn := func(name string) rpcapi.Crl { return rpcapi.Crl{HubName: "HQ", CommonName: name} }
	sn := func(name string, serial byte) rpcapi.Crl {
		return rpcapi.Crl{HubName: "HQ", CommonName: name, Serial: []byte{serial}}
	}
	keys := func(f *rpctest.FakeServer, hub string) []uint32 { return f.CRLKeys(hub) }
	cns := func(f *rpctest.FakeServer, hub string) []string {
		var out []string
		for _, e := range f.CRLs(hub) {
			out = append(out, e.CommonName)
		}
		return out
	}

	t.Run("add, enumerate, get, delete", func(t *testing.T) {
		f, a := newFake(t)
		full := rpcapi.Crl{
			HubName: "HQ", CommonName: "mario", Organization: "ACME", Unit: "IT", Country: "IT", State: "MI", Local: "Milano",
			Serial: []byte{0x01, 0xA3}, DigestMD5: md5a, DigestSHA1: sha1a,
		}
		if _, err := a.AddCrl(ctx, server, full); err != nil {
			t.Fatal(err)
		}
		if _, err := a.AddCrl(ctx, server, rpcapi.Crl{HubName: "hq", Serial: []byte{0x2A}}); err != nil {
			t.Fatal(err)
		}
		if got := keys(f, "HQ"); !reflect.DeepEqual(got, []uint32{1, 2}) {
			t.Fatalf("keys %v", got)
		}
		g, err := a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: 1})
		if err != nil {
			t.Fatal(err)
		}
		want := full
		want.Key = 1
		if !reflect.DeepEqual(g, want) {
			t.Fatalf("GetCrl(1) = %+v, want %+v", g, want)
		}
		g, err = a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: 2})
		if err != nil || g.CommonName != "" || !bytes.Equal(g.Serial, []byte{0x2A}) || g.DigestMD5 != nil || g.DigestSHA1 != nil {
			t.Fatalf("GetCrl(2) = %+v, %v", g, err)
		}
		l, err := a.EnumCrl(ctx, server, rpcapi.EnumCrl{HubName: "HQ"})
		if err != nil || len(l.CRLList) != 2 {
			t.Fatalf("EnumCrl = %+v, %v", l, err)
		}
		if l.CRLList[0].Key != 1 || l.CRLList[1].Key != 2 {
			t.Fatalf("EnumCrl keys = %+v", l.CRLList)
		}
		// CrlInfo is the summary line the shared code builds
		for i, e := range f.CRLs("HQ") {
			if got, want := l.CRLList[i].CrlInfo, crl.FromAPI(e).Summary(); got != want {
				t.Fatalf("CrlInfo[%d] = %q, want %q", i, got, want)
			}
		}
		if got := l.CRLList[0].CrlInfo; got != `Subject="CN=mario, O=ACME, OU=IT, S=MI, L=Milano, C=IT", Serial="01 A3", MD5="`+crl.HexText(md5a)+`", SHA1="`+crl.HexText(sha1a)+`"` {
			t.Fatalf("CrlInfo[0] = %q", got)
		}
		if _, err := a.DelCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: 1}); err != nil {
			t.Fatal(err)
		}
		if got := keys(f, "HQ"); !reflect.DeepEqual(got, []uint32{2}) {
			t.Fatalf("keys after DelCrl %v", got)
		}
		_, err = a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: 1})
		wantCode(t, "GetCrl of a deleted key", err, 29)
		// the other Hubs have their own lists
		o, err := a.EnumCrl(ctx, server, rpcapi.EnumCrl{HubName: "OTHER"})
		if err != nil || len(o.CRLList) != 0 {
			t.Fatalf("EnumCrl OTHER = %+v, %v", o, err)
		}
	})

	t.Run("the server keeps what it keeps", func(t *testing.T) {
		f, a := newFake(t)
		zero16 := make([]byte, 16)
		if _, err := a.AddCrl(ctx, server, rpcapi.Crl{HubName: "HQ", CommonName: "x", Serial: []byte{0, 0, 0x05}, DigestMD5: zero16}); err != nil {
			t.Fatal(err)
		}
		g, err := a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: 1})
		if err != nil || !bytes.Equal(g.Serial, []byte{0x05}) || g.DigestMD5 != nil {
			t.Fatalf("GetCrl = %+v, %v: want serial 05 and no MD5", g, err)
		}
		if e := f.CRLs("HQ"); len(e) != 1 || !bytes.Equal(e[0].Serial, []byte{0x05}) || e[0].DigestMD5 != nil {
			t.Fatalf("CRLs = %+v", e)
		}
		// the name fields are kept as received, spaces included, and listed so
		if _, err := a.AddCrl(ctx, server, rpcapi.Crl{HubName: "HQ", CommonName: " Bob ", Organization: "ACME "}); err != nil {
			t.Fatal(err)
		}
		l, err := a.EnumCrl(ctx, server, rpcapi.EnumCrl{HubName: "HQ"})
		if err != nil || len(l.CRLList) != 2 || l.CRLList[1].CrlInfo != `Subject="CN= Bob , O=ACME "` {
			t.Fatalf("EnumCrl = %+v, %v", l, err)
		}
		if g, err := a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: l.CRLList[1].Key}); err != nil || g.CommonName != " Bob " || g.Organization != "ACME " {
			t.Fatalf("GetCrl = %+v, %v", g, err)
		}
		f.AddCRL("HQ", rpcapi.Crl{CommonName: " Carol "})
		if e := f.CRLs("HQ"); len(e) != 3 || e[2].CommonName != " Carol " {
			t.Fatalf("CRLs = %+v", e)
		}
		// the helper stores the same way, and CRLs returns a copy
		f.AddCRL("HQ", rpcapi.Crl{Serial: []byte{0, 0x07}})
		e := f.CRLs("HQ")
		e[3].Serial[0] = 0xFF
		if again := f.CRLs("HQ"); !bytes.Equal(again[3].Serial, []byte{0x07}) {
			t.Fatalf("CRLs shares its bytes: %+v", again[3])
		}
	})

	t.Run("entries without a serial share a key", func(t *testing.T) {
		f, a := newFake(t)
		for _, n := range []string{"A", "B", "C"} {
			if _, err := a.AddCrl(ctx, server, cn(n)); err != nil {
				t.Fatal(err)
			}
		}
		k := keys(f, "HQ")
		if len(k) != 3 || k[0] == 0 || k[1] != k[0] || k[2] != k[0] {
			t.Fatalf("keys %v, want three equal keys other than 0", k)
		}
		// the server's list is walked from the start: the first entry with
		// the key is the one GetCrl, SetCrl and DelCrl reach
		if g, err := a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k[0]}); err != nil || g.CommonName != "A" {
			t.Fatalf("GetCrl = %+v, %v, want A", g, err)
		}
		l, err := a.EnumCrl(ctx, server, rpcapi.EnumCrl{HubName: "HQ"})
		if err != nil || len(l.CRLList) != 3 || l.CRLList[1].Key != k[0] || l.CRLList[2].Key != k[0] {
			t.Fatalf("EnumCrl = %+v, %v", l, err)
		}
		if _, err := a.SetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k[0], CommonName: "A2"}); err != nil {
			t.Fatal(err)
		}
		if got := cns(f, "HQ"); !reflect.DeepEqual(got, []string{"A2", "B", "C"}) {
			t.Fatalf("entries %v after SetCrl, want the first changed", got)
		}
		if _, err := a.DelCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k[0]}); err != nil {
			t.Fatal(err)
		}
		if got := cns(f, "HQ"); !reflect.DeepEqual(got, []string{"B", "C"}) {
			t.Fatalf("entries %v after DelCrl, want the first deleted", got)
		}
		// an entry with a serial number has a key of its own; changed to
		// have none, it takes the shared key
		ks := f.AddCRL("HQ", sn("D", 0x0D))
		if ks == 0 || ks == k[0] {
			t.Fatalf("AddCRL with a serial: key %d, the shared one is %d", ks, k[0])
		}
		if _, err := a.SetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: ks, CommonName: "D"}); err != nil {
			t.Fatal(err)
		}
		if got := keys(f, "HQ"); !reflect.DeepEqual(got, []uint32{k[0], k[0], k[0]}) {
			t.Fatalf("keys %v, want the shared one for all", got)
		}
		_, err = a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: ks})
		wantCode(t, "GetCrl of the old key", err, 29)
	})

	t.Run("a freed key comes back", func(t *testing.T) {
		f, a := newFake(t)
		var k []uint32
		for i, n := range []string{"A", "B", "C"} {
			k = append(k, f.AddCRL("HQ", sn(n, byte(i+1))))
		}
		if k[0] == k[1] || k[1] == k[2] || k[0] == k[2] {
			t.Fatalf("keys %v: entries with a serial number have keys of their own", k)
		}
		if _, err := a.DelCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k[1]}); err != nil {
			t.Fatal(err)
		}
		if got := f.AddCRL("HQ", sn("D", 4)); got != k[1] {
			t.Fatalf("AddCRL key %d, want the freed %d", got, k[1])
		}
		if got := keys(f, "HQ"); !reflect.DeepEqual(got, []uint32{k[0], k[2], k[1]}) {
			t.Fatalf("keys %v", got)
		}
		if got := f.AddCRL("NOPE", cn("E")); got != 0 {
			t.Fatalf("AddCRL on a missing Hub returned %d", got)
		}
	})

	t.Run("SetCrl changes the key", func(t *testing.T) {
		f, a := newFake(t)
		var k []uint32
		for i, n := range []string{"A", "B", "C"} {
			k = append(k, f.AddCRL("HQ", sn(n, byte(i+1))))
		}
		// the new entry is allocated while the old one still holds its
		// key: the new key is another, also with the same serial number
		if _, err := a.SetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k[1], CommonName: "B2", Serial: []byte{0, 2}}); err != nil {
			t.Fatal(err)
		}
		got := keys(f, "HQ")
		if got[0] != k[0] || got[2] != k[2] || slices.Contains(k, got[1]) {
			t.Fatalf("keys after SetCrl(%d) %v, want a new key in the middle", k[1], got)
		}
		if got := cns(f, "HQ"); !reflect.DeepEqual(got, []string{"A", "B2", "C"}) {
			t.Fatalf("order %v: the new entry takes the place of the old", got)
		}
		_, err := a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k[1]})
		wantCode(t, "GetCrl of the old key", err, 29)
		g, err := a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: got[1]})
		if err != nil || g.CommonName != "B2" || !bytes.Equal(g.Serial, []byte{2}) {
			t.Fatalf("GetCrl(%d) = %+v, %v", got[1], g, err)
		}
		// the freed key comes back for the next addition
		if n := f.AddCRL("HQ", sn("D", 4)); n != k[1] {
			t.Fatalf("AddCRL key %d, want the freed %d", n, k[1])
		}
		// a lone entry saved as it is moves to another key, then back
		f2, a2 := newFake(t)
		k1 := f2.AddCRL("HQ", sn("A", 1))
		if _, err := a2.SetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k1, CommonName: "A", Serial: []byte{1}}); err != nil {
			t.Fatal(err)
		}
		k2 := keys(f2, "HQ")[0]
		if k2 == k1 {
			t.Fatalf("key %d unchanged by SetCrl", k2)
		}
		if _, err := a2.SetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k2, CommonName: "A", Serial: []byte{1}}); err != nil {
			t.Fatal(err)
		}
		if got := keys(f2, "HQ"); !reflect.DeepEqual(got, []uint32{k1}) {
			t.Fatalf("keys %v, want [%d]", got, k1)
		}
	})

	t.Run("duplicates are allowed", func(t *testing.T) {
		f, a := newFake(t)
		for i := 0; i < 2; i++ {
			if _, err := a.AddCrl(ctx, server, cn("A")); err != nil {
				t.Fatalf("AddCrl #%d: %v", i, err)
			}
		}
		if got := f.CRLs("HQ"); len(got) != 2 {
			t.Fatalf("%d entries after a duplicate, want 2", len(got))
		}
		// an entry with no field at all is an entry like another
		if _, err := a.AddCrl(ctx, server, rpcapi.Crl{HubName: "HQ"}); err != nil {
			t.Fatal(err)
		}
		if got := f.CRLs("HQ"); len(got) != 3 {
			t.Fatalf("%d entries, want 3", len(got))
		}
	})

	t.Run("limit is silent", func(t *testing.T) {
		f, a := newFake(t)
		f.SetCRLLimit(2)
		for _, n := range []string{"A", "B", "C"} {
			if _, err := a.AddCrl(ctx, server, cn(n)); err != nil {
				t.Fatalf("AddCrl %s: %v", n, err)
			}
		}
		if got := cns(f, "HQ"); !reflect.DeepEqual(got, []string{"A", "B"}) {
			t.Fatalf("entries at the limit %v, want A and B", got)
		}
		if k := f.AddCRL("HQ", cn("D")); k != 0 {
			t.Fatalf("AddCRL at the limit returned %d", k)
		}
		// SetCrl and DelCrl are not held back by the limit (A and B share
		// a key: each reaches the first)
		k := keys(f, "HQ")[0]
		if _, err := a.SetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k, CommonName: "A2"}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.DelCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: k}); err != nil {
			t.Fatal(err)
		}
		if got := cns(f, "HQ"); !reflect.DeepEqual(got, []string{"B"}) {
			t.Fatalf("entries %v", got)
		}
	})

	t.Run("missing key", func(t *testing.T) {
		f, a := newFake(t)
		f.AddCRL("HQ", cn("A"))
		_, err := a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: 9})
		wantCode(t, "GetCrl", err, 29)
		_, err = a.SetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: 9, CommonName: "B"})
		wantCode(t, "SetCrl", err, 29)
		_, err = a.DelCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: 9})
		wantCode(t, "DelCrl", err, 29)
		if got := cns(f, "HQ"); !reflect.DeepEqual(got, []string{"A"}) {
			t.Fatalf("entries %v after the refusals", got)
		}
	})

	t.Run("hub names", func(t *testing.T) {
		_, a := newFake(t)
		_, err := a.AddCrl(ctx, server, rpcapi.Crl{HubName: "", CommonName: "A"})
		wantCode(t, "AddCrl without Hub", err, 38)
		_, err = a.AddCrl(ctx, server, rpcapi.Crl{HubName: "NOPE", CommonName: "A"})
		wantCode(t, "AddCrl on a missing Hub", err, 8)
		_, err = a.EnumCrl(ctx, server, rpcapi.EnumCrl{HubName: "NOPE"})
		wantCode(t, "EnumCrl on a missing Hub", err, 8)
		_, err = a.GetCrl(ctx, server, rpcapi.Crl{HubName: "", Key: 1})
		wantCode(t, "GetCrl without Hub", err, 38)
		_, err = a.DelCrl(ctx, server, rpcapi.Crl{HubName: "NOPE", Key: 1})
		wantCode(t, "DelCrl on a missing Hub", err, 8)
	})

	t.Run("Virtual Hub Administrator and cluster member", func(t *testing.T) {
		f, a := newFake(t)
		key := f.AddCRL("HQ", cn("A"))
		f.AddCRL("OTHER", cn("A"))
		if _, err := a.AddCrl(ctx, hubAdmin, cn("B")); err != nil {
			t.Fatalf("AddCrl without restriction: %v", err)
		}
		f.SetHubAdminOption("HQ", "no_change_crl_list", 1)
		_, err := a.AddCrl(ctx, hubAdmin, cn("C"))
		wantCode(t, "AddCrl under no_change_crl_list", err, 52)
		_, err = a.SetCrl(ctx, hubAdmin, rpcapi.Crl{HubName: "HQ", Key: key, CommonName: "A2"})
		wantCode(t, "SetCrl under no_change_crl_list", err, 52)
		_, err = a.DelCrl(ctx, hubAdmin, rpcapi.Crl{HubName: "HQ", Key: key})
		wantCode(t, "DelCrl under no_change_crl_list", err, 52)
		if got := cns(f, "HQ"); !reflect.DeepEqual(got, []string{"A", "B"}) {
			t.Fatalf("entries %v after the refusals", got)
		}
		if l, err := a.EnumCrl(ctx, hubAdmin, rpcapi.EnumCrl{HubName: "HQ"}); err != nil || len(l.CRLList) != 2 {
			t.Fatalf("EnumCrl under no_change_crl_list: %+v, %v", l, err)
		}
		if g, err := a.GetCrl(ctx, hubAdmin, rpcapi.Crl{HubName: "HQ", Key: key}); err != nil || g.CommonName != "A" {
			t.Fatalf("GetCrl under no_change_crl_list: %+v, %v", g, err)
		}
		// the Hub of another administrator is not theirs
		_, err = a.EnumCrl(ctx, hubAdmin, rpcapi.EnumCrl{HubName: "OTHER"})
		wantCode(t, "EnumCrl on another Hub", err, 52)
		_, err = a.AddCrl(ctx, hubAdmin, rpcapi.Crl{HubName: "OTHER", CommonName: "X"})
		wantCode(t, "AddCrl on another Hub", err, 52)
		// the server administrator is not bound by the option
		if _, err := a.AddCrl(ctx, server, cn("D")); err != nil {
			t.Fatalf("AddCrl by the server administrator: %v", err)
		}

		f.SetServerType(rpcapi.ServerTypeFarmMember)
		_, err = a.AddCrl(ctx, server, cn("E"))
		wantCode(t, "AddCrl on a member", err, 46)
		_, err = a.EnumCrl(ctx, server, rpcapi.EnumCrl{HubName: "HQ"})
		wantCode(t, "EnumCrl on a member", err, 46)
		_, err = a.GetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: key})
		wantCode(t, "GetCrl on a member", err, 46)
		_, err = a.SetCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: key})
		wantCode(t, "SetCrl on a member", err, 46)
		_, err = a.DelCrl(ctx, server, rpcapi.Crl{HubName: "HQ", Key: key})
		wantCode(t, "DelCrl on a member", err, 46)
	})
}
