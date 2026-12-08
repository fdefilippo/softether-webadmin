// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// userCert returns the DER of a self-signed certificate over key.
func userCert(t *testing.T, key any, pub any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "alice"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestFakeUsers(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Username: "administrator", Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"}
	zero := time.Unix(32400, 0).UTC()
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API, *rpc.Client) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ", "OTHER")
		f.SetHubPassword("HQ", "hqpw")
		c := rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true)
		return f, rpcapi.New(c), c
	}
	mustOK := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	// getUser reads a user; HubName and Name are as given.
	getUser := func(t *testing.T, a rpcapi.API, cred rpc.Credential, hub, name string) rpcapi.SetUser {
		t.Helper()
		u, err := a.GetUser(ctx, cred, rpcapi.SetUser{HubName: hub, Name: name})
		mustOK(t, err)
		return u
	}
	raw := func(t *testing.T, c *rpc.Client, method string, params map[string]any) (map[string]json.RawMessage, error) {
		t.Helper()
		var out map[string]json.RawMessage
		err := c.Call(ctx, server, method, params, &out)
		return out, err
	}

	t.Run("password and hashes", func(t *testing.T) {
		f, a, c := newFake(t)
		_, err := a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", AuthType: rpcapi.UserAuthTypePassword, Auth_Password: "pw1", Note: "n1", Realname: "Alice"})
		mustOK(t, err)
		u := getUser(t, a, server, "DEFAULT", "alice")
		if !bytes.Equal(u.HashedKey, rpctest.FakePasswordHash("alice", "pw1")) || !bytes.Equal(u.NtLmSecureHash, rpctest.FakeNtHash("pw1")) {
			t.Fatalf("hashes %x %x", u.HashedKey, u.NtLmSecureHash)
		}
		if u.Auth_Password != "" || u.HubName != "DEFAULT" || u.Note != "n1" || u.Realname != "Alice" {
			t.Fatalf("user %+v", u)
		}
		if !bytes.Equal(rpctest.FakePasswordHash("alice", "pw1"), rpctest.FakePasswordHash("ALICE", "pw1")) || len(rpctest.FakePasswordHash("a", "b")) != 20 || len(rpctest.FakeNtHash("b")) != 16 {
			t.Fatal("hash helpers")
		}

		// SetUser with the note only: no hash, no password -> zero hashes.
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", AuthType: rpcapi.UserAuthTypePassword, Note: "n2"})
		mustOK(t, err)
		u = getUser(t, a, server, "DEFAULT", "alice")
		if u.Note != "n2" || u.Realname != "" || !bytes.Equal(u.HashedKey, make([]byte, 20)) || !bytes.Equal(u.NtLmSecureHash, make([]byte, 16)) {
			t.Fatalf("replaced user %+v", u)
		}

		// Hashes win over Auth_Password.
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", AuthType: rpcapi.UserAuthTypePassword, Auth_Password: "first"})
		mustOK(t, err)
		read := getUser(t, a, server, "DEFAULT", "alice")
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", AuthType: rpcapi.UserAuthTypePassword, Auth_Password: "x", HashedKey: read.HashedKey, NtLmSecureHash: read.NtLmSecureHash})
		mustOK(t, err)
		u = getUser(t, a, server, "DEFAULT", "alice")
		if !bytes.Equal(u.HashedKey, rpctest.FakePasswordHash("alice", "first")) || !bytes.Equal(u.NtLmSecureHash, rpctest.FakeNtHash("first")) {
			t.Fatalf("hashes changed: %x", u.HashedKey)
		}

		// A user with zero hashes, read back and saved, stays at zero.
		f.AddUser("DEFAULT", rpcapi.SetUser{Name: "nopw", AuthType: rpcapi.UserAuthTypePassword, HashedKey: make([]byte, 20), NtLmSecureHash: make([]byte, 16)})
		z := getUser(t, a, server, "DEFAULT", "nopw")
		if !bytes.Equal(z.HashedKey, make([]byte, 20)) || !bytes.Equal(z.NtLmSecureHash, make([]byte, 16)) {
			t.Fatalf("zero hashes read as %x %x", z.HashedKey, z.NtLmSecureHash)
		}
		z.Note = "changed"
		_, err = a.SetUser(ctx, server, z)
		mustOK(t, err)
		z = getUser(t, a, server, "DEFAULT", "nopw")
		if z.Note != "changed" || !bytes.Equal(z.HashedKey, make([]byte, 20)) || !bytes.Equal(z.NtLmSecureHash, make([]byte, 16)) {
			t.Fatalf("zero-hash user changed: %+v", z)
		}

		// An empty password is sent as the key with an empty value: it is a
		// valid password, not the absence of one. Only the key counts.
		_, err = raw(t, c, "CreateUser", map[string]any{"HubName_str": "DEFAULT", "Name_str": "empty", "AuthType_u32": 1, "Auth_Password_str": ""})
		mustOK(t, err)
		e := getUser(t, a, server, "DEFAULT", "empty")
		if !bytes.Equal(e.HashedKey, rpctest.FakePasswordHash("empty", "")) || !bytes.Equal(e.NtLmSecureHash, rpctest.FakeNtHash("")) {
			t.Fatalf("empty password hashes %x", e.HashedKey)
		}
		_, err = raw(t, c, "CreateUser", map[string]any{"HubName_str": "DEFAULT", "Name_str": "nokey", "AuthType_u32": 1})
		mustOK(t, err)
		if e = getUser(t, a, server, "DEFAULT", "nokey"); !bytes.Equal(e.HashedKey, make([]byte, 20)) {
			t.Fatalf("no key: hash %x", e.HashedKey)
		}
		// Hashes of non-password users are not returned.
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "anon"})
		mustOK(t, err)
		if m, err := raw(t, c, "GetUser", map[string]any{"HubName_str": "DEFAULT", "Name_str": "anon"}); err != nil || m["HashedKey_bin"] != nil || m["Auth_Password_str"] != nil {
			t.Fatalf("anonymous user: %v %v", m, err)
		}
	})

	t.Run("names and limits", func(t *testing.T) {
		f, a, _ := newFake(t)
		mk := func(name string, auth rpcapi.UserAuthType, pw string) error {
			_, err := a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: name, AuthType: auth, Auth_Password: pw})
			return err
		}
		mustOK(t, mk("alice", rpcapi.UserAuthTypePassword, "p"))
		wantCode(t, "ALICE", mk("ALICE", rpcapi.UserAuthTypePassword, "p"), 66)
		for _, bad := range []string{"Cascade", "LINK", "SecureNAT", "localbridge", "Local Bridge", "Administrator", "l3sw_x", "L3SW_1", "ba/d", "caffè", "a*b"} {
			wantCode(t, bad, mk(bad, rpcapi.UserAuthTypeAnonymous, ""), 38)
		}
		wantCode(t, "empty", mk("", rpcapi.UserAuthTypeAnonymous, ""), 38)
		wantCode(t, "blank", mk("   ", rpcapi.UserAuthTypeAnonymous, ""), 38)
		wantCode(t, "auth 6", mk("six", 6, ""), 38)
		wantCode(t, "star with password", mk("*", rpcapi.UserAuthTypePassword, "p"), 38)
		wantCode(t, "star anonymous", mk("*", rpcapi.UserAuthTypeAnonymous, ""), 38)
		mustOK(t, mk("*", rpcapi.UserAuthTypeRadius, ""))
		wantCode(t, "star again", mk("*", rpcapi.UserAuthTypeNTDomain, ""), 66)
		mustOK(t, mk("a&b #1% (x)-_.@", rpcapi.UserAuthTypeAnonymous, ""))
		mustOK(t, mk("  padded \t", rpcapi.UserAuthTypeAnonymous, ""))
		if _, ok := f.User("DEFAULT", "padded"); !ok {
			t.Fatal("name not trimmed")
		}
		// 255 is fine, longer is cut to 255.
		long := strings.Repeat("x", 256)
		mustOK(t, mk(long, rpcapi.UserAuthTypeAnonymous, ""))
		if _, ok := f.User("DEFAULT", long[:255]); !ok {
			t.Fatal("long name not cut")
		}
		wantCode(t, "unknown hub", func() error {
			_, err := a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "NOPE", Name: "u"})
			return err
		}(), 8)

		// max_users: 1 stops the server administrator too.
		f.SetHubAdminOption("OTHER", "max_users", 1)
		_, err := a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "OTHER", Name: "u1"})
		mustOK(t, err)
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "OTHER", Name: "u2"})
		wantCode(t, "max_users", err, 63)
		// At the limit the limit comes first, even for a name that exists (StCreateUser).
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "OTHER", Name: "U1"})
		wantCode(t, "max_users with an existing name", err, 63)
		// Below the limit an existing name is 66.
		f.SetHubAdminOption("OTHER", "max_users", 2)
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "OTHER", Name: "U1"})
		wantCode(t, "existing name below the limit", err, 66)
		f.SetHubAdminOption("OTHER", "max_users", 1)
		f.SetHubAdminOption("OTHER", "max_groups", 1)
		_, err = a.CreateGroup(ctx, server, rpcapi.SetGroup{HubName: "OTHER", Name: "g1"})
		mustOK(t, err)
		_, err = a.CreateGroup(ctx, server, rpcapi.SetGroup{HubName: "OTHER", Name: "g2"})
		wantCode(t, "max_groups", err, 64)
		wantCode(t, "group exists beats the limit", func() error {
			_, err := a.CreateGroup(ctx, server, rpcapi.SetGroup{HubName: "OTHER", Name: "G1"})
			return err
		}(), 67)
		for _, bad := range []string{"", "a@b", "*", "ba/d"} {
			_, err := a.CreateGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: bad})
			wantCode(t, "group "+bad, err, 38)
		}
		// The names are looked up without regard to case. GetUser answers with
		// the name as it was asked for (StGetUser copies it back), GetGroup with
		// the stored one; EnumUser has the stored spelling.
		if u := getUser(t, a, server, "default", "ALICE"); u.Name != "ALICE" {
			t.Fatalf("GetUser name %q, want the one asked for", u.Name)
		}
		if g, err := a.GetGroup(ctx, server, rpcapi.SetGroup{HubName: "OTHER", Name: "G1"}); err != nil || g.Name != "g1" {
			t.Fatalf("GetGroup G1: %q, %v; want the stored g1", g.Name, err)
		}
		l, err := a.EnumUser(ctx, server, rpcapi.EnumUser{HubName: "DEFAULT"})
		stored := false
		for _, it := range l.UserList {
			stored = stored || it.Name == "alice"
		}
		if err != nil || !stored {
			t.Fatalf("EnumUser: %v; want the stored alice", err)
		}
	})

	t.Run("certificates", func(t *testing.T) {
		f, a, _ := newFake(t)
		rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
		mustOK(t, err)
		der := userCert(t, rsa2048, &rsa2048.PublicKey)
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		mustOK(t, err)
		ecDER := userCert(t, ec, &ec.PublicKey)
		rsa1280, err := rsa.GenerateKey(rand.Reader, 1280)
		mustOK(t, err)
		oddDER := userCert(t, rsa1280, &rsa1280.PublicKey)
		mk := func(name string, x []byte) error {
			_, err := a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: name, AuthType: rpcapi.UserAuthTypeUserCert, UserX: x})
			return err
		}
		mustOK(t, mk("c1", der))
		if u := getUser(t, a, server, "DEFAULT", "c1"); !bytes.Equal(u.UserX, der) {
			t.Fatal("DER not returned as sent")
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		mustOK(t, mk("c2", pemBytes))
		if u := getUser(t, a, server, "DEFAULT", "c2"); !bytes.Equal(u.UserX, der) {
			t.Fatal("PEM not stored as DER")
		}
		wantCode(t, "EC", mk("c3", ecDER), 77)
		wantCode(t, "RSA 1280", mk("c4", oddDER), 77)
		wantCode(t, "no cert", mk("c5", nil), 38)
		wantCode(t, "garbage", mk("c6", []byte("not a certificate")), 38)
		if _, ok := f.User("DEFAULT", "c3"); ok {
			t.Fatal("user created despite 77")
		}
		// SetUser applies the same rules and keeps the user when it refuses.
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "c1", AuthType: rpcapi.UserAuthTypeUserCert, UserX: ecDER, Note: "x"})
		wantCode(t, "set EC", err, 77)
		if u := getUser(t, a, server, "DEFAULT", "c1"); u.Note != "" || !bytes.Equal(u.UserX, der) {
			t.Fatalf("user changed by a refused set: %+v", u)
		}

		// Signed certificate: CN and serial are optional, returned when set.
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "r1", AuthType: rpcapi.UserAuthTypeRootCert})
		mustOK(t, err)
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "r2", AuthType: rpcapi.UserAuthTypeRootCert, CommonName: "cn", Serial: []byte{1, 2}})
		mustOK(t, err)
		if u := getUser(t, a, server, "DEFAULT", "r2"); u.CommonName != "cn" || !bytes.Equal(u.Serial, []byte{1, 2}) {
			t.Fatalf("r2 %+v", u)
		}
		// The leading zero bytes of a serial are dropped (NewXSerial), one kept.
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "r3", AuthType: rpcapi.UserAuthTypeRootCert, Serial: []byte{0, 0, 1}})
		mustOK(t, err)
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "r4", AuthType: rpcapi.UserAuthTypeRootCert, Serial: []byte{0, 0}})
		mustOK(t, err)
		if u3, u4 := getUser(t, a, server, "DEFAULT", "r3"), getUser(t, a, server, "DEFAULT", "r4"); !bytes.Equal(u3.Serial, []byte{1}) || !bytes.Equal(u4.Serial, []byte{0}) {
			t.Fatalf("serials %x, %x", u3.Serial, u4.Serial)
		}
		// RADIUS and NT keep their user name, even empty; switching the type drops the old data.
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "rad", AuthType: rpcapi.UserAuthTypeRadius, RadiusUsername: "r@x", NtUsername: "ignored"})
		mustOK(t, err)
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "nt", AuthType: rpcapi.UserAuthTypeNTDomain})
		mustOK(t, err)
		if u := getUser(t, a, server, "DEFAULT", "rad"); u.RadiusUsername != "r@x" || u.NtUsername != "" {
			t.Fatalf("rad %+v", u)
		}
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "c1", AuthType: rpcapi.UserAuthTypeAnonymous})
		mustOK(t, err)
		if u := getUser(t, a, server, "DEFAULT", "c1"); u.UserX != nil || u.AuthType != rpcapi.UserAuthTypeAnonymous {
			t.Fatalf("c1 keeps the certificate: %+v", u)
		}
	})

	t.Run("groups", func(t *testing.T) {
		f, a, _ := newFake(t)
		_, err := a.CreateGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "staff", Note: "g"})
		mustOK(t, err)
		wantCode(t, "dup group", func() error {
			_, err := a.CreateGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "STAFF"})
			return err
		}(), 67)
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", GroupName: "STAFF", Note: "keep"})
		mustOK(t, err)
		if u := getUser(t, a, server, "DEFAULT", "alice"); u.GroupName != "staff" {
			t.Fatalf("group %q", u.GroupName)
		}
		// A group that does not exist: 65, nothing changes, nothing is created.
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", GroupName: "nope", Note: "new"})
		wantCode(t, "set unknown group", err, 65)
		if u := getUser(t, a, server, "DEFAULT", "alice"); u.GroupName != "staff" || u.Note != "keep" {
			t.Fatalf("alice changed: %+v", u)
		}
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "bob", GroupName: "nope"})
		wantCode(t, "create unknown group", err, 65)
		if _, ok := f.User("DEFAULT", "bob"); ok {
			t.Fatal("bob created")
		}
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "carl", GroupName: "staff"})
		mustOK(t, err)
		en, err := a.EnumGroup(ctx, server, rpcapi.EnumGroup{HubName: "DEFAULT"})
		mustOK(t, err)
		if len(en.GroupList) != 1 || en.GroupList[0].Name != "staff" || en.GroupList[0].NumUsers != 2 || en.GroupList[0].Note != "g" || en.GroupList[0].DenyAccess {
			t.Fatalf("EnumGroup %+v", en)
		}
		g, err := a.GetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "Staff"})
		mustOK(t, err)
		if g.Name != "staff" || g.Note != "g" {
			t.Fatalf("group %+v", g)
		}
		// SetGroup replaces the note and the real name.
		_, err = a.SetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "STAFF", Realname: "Staff"})
		mustOK(t, err)
		g, _ = a.GetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "staff"})
		if g.Name != "staff" || g.Note != "" || g.Realname != "Staff" {
			t.Fatalf("group %+v", g)
		}
		_, err = a.SetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "ghost"})
		wantCode(t, "set missing group", err, 29)
		_, err = a.GetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "ghost"})
		wantCode(t, "get missing group", err, 29)

		// DeleteGroup leaves the members without a group.
		_, err = a.DeleteGroup(ctx, server, rpcapi.DeleteUser{HubName: "DEFAULT", Name: "Staff"})
		mustOK(t, err)
		if u := getUser(t, a, server, "DEFAULT", "alice"); u.GroupName != "" || u.Note != "keep" {
			t.Fatalf("alice %+v", u)
		}
		_, err = a.DeleteGroup(ctx, server, rpcapi.DeleteUser{HubName: "DEFAULT", Name: "staff"})
		wantCode(t, "delete missing group", err, 29)
		if _, ok := f.Group("DEFAULT", "staff"); ok {
			t.Fatal("group still there")
		}
	})

	t.Run("delete, get, enum", func(t *testing.T) {
		f, a, _ := newFake(t)
		_, err := a.GetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "ghost"})
		wantCode(t, "get missing", err, 29)
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "ghost"})
		wantCode(t, "set missing", err, 29)
		_, err = a.DeleteUser(ctx, server, rpcapi.DeleteUser{HubName: "DEFAULT", Name: "ghost"})
		wantCode(t, "delete missing", err, 29)
		for _, n := range []string{"bob", "Alice", "carl"} {
			_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: n, AuthType: rpcapi.UserAuthTypeUserCert, UserX: nil})
			wantCode(t, "no cert", err, 38)
			_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: n})
			mustOK(t, err)
		}
		login := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		f.SetUserLastLogin("DEFAULT", "alice", login, 5)
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", ExpireTime: rpcapi.Time{Time: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}, UsePolicy: true, PolicyAccess: false})
		mustOK(t, err)
		en, err := a.EnumUser(ctx, server, rpcapi.EnumUser{HubName: "DEFAULT"})
		mustOK(t, err)
		if len(en.UserList) != 3 || en.UserList[0].Name != "Alice" || en.UserList[1].Name != "bob" || en.UserList[2].Name != "carl" {
			t.Fatalf("order %+v", en.UserList)
		}
		al, bob := en.UserList[0], en.UserList[1]
		if !al.DenyAccess || al.NumLogin != 5 || !al.LastLoginTime.Equal(login) || !al.IsExpiresFilled || !al.Expires.Equal(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)) {
			t.Fatalf("alice enum %+v", al)
		}
		if bob.DenyAccess || !bob.IsExpiresFilled || !bob.Expires.Equal(zero) || !bob.LastLoginTime.Equal(zero) || bob.NumLogin != 0 {
			t.Fatalf("bob enum %+v", bob)
		}
		// NumLogin and the last login survive a SetUser.
		if u := getUser(t, a, server, "DEFAULT", "ALICE"); u.NumLogin != 5 {
			t.Fatalf("NumLogin %d", u.NumLogin)
		}
		_, err = a.DeleteUser(ctx, server, rpcapi.DeleteUser{HubName: "DEFAULT", Name: "ALICE"})
		mustOK(t, err)
		// A new user of the same name has no history.
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice"})
		mustOK(t, err)
		en, _ = a.EnumUser(ctx, server, rpcapi.EnumUser{HubName: "DEFAULT"})
		if en.UserList[0].NumLogin != 0 || !en.UserList[0].LastLoginTime.Equal(zero) {
			t.Fatalf("history kept: %+v", en.UserList[0])
		}
		en, err = a.EnumUser(ctx, server, rpcapi.EnumUser{HubName: "OTHER"})
		mustOK(t, err)
		if len(en.UserList) != 0 {
			t.Fatalf("OTHER %+v", en)
		}
	})

	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		f, a, _ := newFake(t)
		f.AddUser("HQ", rpcapi.SetUser{Name: "u", Note: "n"})
		f.AddGroup("HQ", rpcapi.SetGroup{Name: "g"})
		f.AddUser("OTHER", rpcapi.SetUser{Name: "o"})
		// Own Hub, no restriction: writes work.
		_, err := a.CreateUser(ctx, hubAdmin, rpcapi.SetUser{HubName: "hq", Name: "mine"})
		mustOK(t, err)
		f.SetHubAdminOption("HQ", "no_change_users", 1)
		for name, call := range map[string]func() error{
			"CreateUser": func() error { _, e := a.CreateUser(ctx, hubAdmin, rpcapi.SetUser{HubName: "HQ", Name: "x"}); return e },
			"SetUser":    func() error { _, e := a.SetUser(ctx, hubAdmin, rpcapi.SetUser{HubName: "HQ", Name: "u"}); return e },
			"DeleteUser": func() error {
				_, e := a.DeleteUser(ctx, hubAdmin, rpcapi.DeleteUser{HubName: "HQ", Name: "u"})
				return e
			},
		} {
			wantCode(t, name, call(), 52)
		}
		if u, ok := f.User("HQ", "u"); !ok || u.Note != "n" {
			t.Fatal("user changed despite 52")
		}
		// Reads stay, and the groups are free.
		en, err := a.EnumUser(ctx, hubAdmin, rpcapi.EnumUser{HubName: "HQ"})
		mustOK(t, err)
		if len(en.UserList) != 2 {
			t.Fatalf("EnumUser %+v", en)
		}
		getUser(t, a, hubAdmin, "HQ", "u")
		_, err = a.CreateGroup(ctx, hubAdmin, rpcapi.SetGroup{HubName: "HQ", Name: "g2"})
		mustOK(t, err)
		// The server administrator is not bound by the Admin Option.
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "HQ", Name: "bySrv"})
		mustOK(t, err)

		f.SetHubAdminOption("HQ", "no_change_groups", 1)
		for name, call := range map[string]func() error{
			"CreateGroup": func() error {
				_, e := a.CreateGroup(ctx, hubAdmin, rpcapi.SetGroup{HubName: "HQ", Name: "x"})
				return e
			},
			"SetGroup": func() error { _, e := a.SetGroup(ctx, hubAdmin, rpcapi.SetGroup{HubName: "HQ", Name: "g"}); return e },
			"DeleteGroup": func() error {
				_, e := a.DeleteGroup(ctx, hubAdmin, rpcapi.DeleteUser{HubName: "HQ", Name: "g"})
				return e
			},
		} {
			wantCode(t, name, call(), 52)
		}
		_, err = a.EnumGroup(ctx, hubAdmin, rpcapi.EnumGroup{HubName: "HQ"})
		mustOK(t, err)
		_, err = a.GetGroup(ctx, hubAdmin, rpcapi.SetGroup{HubName: "HQ", Name: "g"})
		mustOK(t, err)

		// Another Hub: 52 on everything, reads included.
		_, err = a.EnumUser(ctx, hubAdmin, rpcapi.EnumUser{HubName: "OTHER"})
		wantCode(t, "EnumUser other hub", err, 52)
		_, err = a.GetUser(ctx, hubAdmin, rpcapi.SetUser{HubName: "OTHER", Name: "o"})
		wantCode(t, "GetUser other hub", err, 52)
		_, err = a.CreateUser(ctx, hubAdmin, rpcapi.SetUser{HubName: "OTHER", Name: "x"})
		wantCode(t, "CreateUser other hub", err, 52)
		_, err = a.EnumGroup(ctx, hubAdmin, rpcapi.EnumGroup{HubName: "OTHER"})
		wantCode(t, "EnumGroup other hub", err, 52)
	})

	t.Run("Cluster Member", func(t *testing.T) {
		f, a, _ := newFake(t)
		f.AddUser("DEFAULT", rpcapi.SetUser{Name: "u"})
		f.SetServerType(rpcapi.ServerTypeFarmMember)
		calls := map[string]func() error{
			"CreateUser": func() error {
				_, e := a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "x"})
				return e
			},
			"SetUser": func() error { _, e := a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "u"}); return e },
			"GetUser": func() error { _, e := a.GetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "u"}); return e },
			"DeleteUser": func() error {
				_, e := a.DeleteUser(ctx, server, rpcapi.DeleteUser{HubName: "DEFAULT", Name: "u"})
				return e
			},
			"EnumUser": func() error { _, e := a.EnumUser(ctx, server, rpcapi.EnumUser{HubName: "DEFAULT"}); return e },
			"CreateGroup": func() error {
				_, e := a.CreateGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "g"})
				return e
			},
			"SetGroup": func() error {
				_, e := a.SetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "g"})
				return e
			},
			"GetGroup": func() error {
				_, e := a.GetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "g"})
				return e
			},
			"DeleteGroup": func() error {
				_, e := a.DeleteGroup(ctx, server, rpcapi.DeleteUser{HubName: "DEFAULT", Name: "g"})
				return e
			},
			"EnumGroup": func() error { _, e := a.EnumGroup(ctx, server, rpcapi.EnumGroup{HubName: "DEFAULT"}); return e },
		}
		for name, call := range calls {
			wantCode(t, name, call(), 46)
		}
	})

	t.Run("policy and dates", func(t *testing.T) {
		f, a, c := newFake(t)
		_, err := a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", PolicyAccess: true, PolicyMaxConnection: 7})
		mustOK(t, err)
		m, err := raw(t, c, "GetUser", map[string]any{"HubName_str": "DEFAULT", "Name_str": "alice"})
		mustOK(t, err)
		for k := range m {
			if k == "UsePolicy_bool" || strings.HasPrefix(k, "policy:") {
				t.Fatalf("GetUser without a policy returns %s", k)
			}
		}
		for _, k := range []string{"ExpireTime_dt", "CreatedTime_dt", "UpdatedTime_dt", "Name_str", "AuthType_u32", "NumLogin_u32"} {
			if _, ok := m[k]; !ok {
				t.Fatalf("GetUser lacks %s", k)
			}
		}
		if string(m["ExpireTime_dt"]) != `"1970-01-01T09:00:00.000Z"` {
			t.Fatalf("expiry %s", m["ExpireTime_dt"])
		}
		if u, _ := f.User("DEFAULT", "alice"); u.PolicyAccess || u.PolicyMaxConnection != 0 || u.UsePolicy {
			t.Fatalf("policy fields kept without UsePolicy: %+v", u)
		}

		// With a policy: stored as sent, whatever the values; Ver3 is true.
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", UsePolicy: true, PolicyAccess: true, PolicyMaxConnection: 99999, PolicyVLanId: 9999, PolicyNoQoS: true})
		mustOK(t, err)
		u := getUser(t, a, server, "DEFAULT", "alice")
		if !u.UsePolicy || !u.PolicyAccess || u.PolicyMaxConnection != 99999 || u.PolicyVLanId != 9999 || !u.PolicyNoQoS || !u.PolicyVer3 {
			t.Fatalf("policy %+v", u)
		}
		m, _ = raw(t, c, "GetUser", map[string]any{"HubName_str": "DEFAULT", "Name_str": "alice"})
		if _, ok := m["policy:Access_bool"]; !ok {
			t.Fatal("policy keys missing with UsePolicy")
		}
		// Same for a group.
		_, err = a.CreateGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "g", PolicyAccess: true})
		mustOK(t, err)
		gm, err := raw(t, c, "GetGroup", map[string]any{"HubName_str": "DEFAULT", "Name_str": "g"})
		mustOK(t, err)
		for k := range gm {
			if k == "UsePolicy_bool" || strings.HasPrefix(k, "policy:") {
				t.Fatalf("GetGroup without a policy returns %s", k)
			}
		}
		_, err = a.SetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "g", UsePolicy: true, PolicyAccess: false})
		mustOK(t, err)
		en, _ := a.EnumGroup(ctx, server, rpcapi.EnumGroup{HubName: "DEFAULT"})
		if !en.GroupList[0].DenyAccess {
			t.Fatal("group policy not reflected in EnumGroup")
		}

		// Dates: a received expiry up to 32400 is stored as the zero; the creation time is kept.
		created := getUser(t, a, server, "DEFAULT", "alice").CreatedTime
		time.Sleep(5 * time.Millisecond)
		for _, e := range []time.Time{{}, time.Unix(0, 0), time.Unix(32400, 0), zero} {
			_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", ExpireTime: rpcapi.Time{Time: e}})
			mustOK(t, err)
			if got, _ := f.User("DEFAULT", "alice"); got.ExpireTime.Unix() != 32400 {
				t.Fatalf("expiry %v stored as %v", e, got.ExpireTime)
			}
		}
		want := time.Date(2031, 5, 6, 7, 8, 9, 0, time.UTC)
		_, err = a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "alice", ExpireTime: rpcapi.Time{Time: want}, CreatedTime: rpcapi.Time{Time: want}})
		mustOK(t, err)
		u = getUser(t, a, server, "DEFAULT", "alice")
		if !u.ExpireTime.Equal(want) || !u.CreatedTime.Equal(created.Time) || !u.UpdatedTime.After(created.Time) {
			t.Fatalf("dates %v %v %v (created was %v)", u.ExpireTime, u.CreatedTime, u.UpdatedTime, created)
		}
		if time.Since(u.UpdatedTime.Time) > time.Minute || time.Since(created.Time) > time.Minute {
			t.Fatalf("times are not now: %v %v", created, u.UpdatedTime)
		}
	})

	t.Run("counters are kept", func(t *testing.T) {
		f, a, _ := newFake(t)
		f.AddUser("DEFAULT", rpcapi.SetUser{Name: "u", NumLogin: 3, RecvUnicastBytes: 100, SendBroadcastCount: 4})
		f.AddGroup("DEFAULT", rpcapi.SetGroup{Name: "g", RecvUnicastBytes: 9})
		_, err := a.SetUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "u", NumLogin: 77, RecvUnicastBytes: 1})
		mustOK(t, err)
		u := getUser(t, a, server, "DEFAULT", "u")
		if u.NumLogin != 3 || u.RecvUnicastBytes != 100 || u.SendBroadcastCount != 4 {
			t.Fatalf("counters %+v", u)
		}
		_, err = a.SetGroup(ctx, server, rpcapi.SetGroup{HubName: "DEFAULT", Name: "g", RecvUnicastBytes: 1})
		mustOK(t, err)
		if g, _ := f.Group("DEFAULT", "g"); g.RecvUnicastBytes != 9 {
			t.Fatalf("group counters %+v", g)
		}
		// A new user starts with none, whatever it sends.
		_, err = a.CreateUser(ctx, server, rpcapi.SetUser{HubName: "DEFAULT", Name: "n", NumLogin: 9, RecvUnicastBytes: 9})
		mustOK(t, err)
		if n, _ := f.User("DEFAULT", "n"); n.NumLogin != 0 || n.RecvUnicastBytes != 0 {
			t.Fatalf("new user %+v", n)
		}
	})
}
