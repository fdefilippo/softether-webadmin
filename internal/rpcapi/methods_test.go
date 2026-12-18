// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpcapi_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func setupMethods(t *testing.T) (*rpctest.FakeServer, *rpc.Client) {
	t.Helper()
	fake := rpctest.New(t)
	pins := rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	return fake, rpc.NewClient(fake.URL(), pins, false)
}

func TestGetServerInfoDecodes(t *testing.T) {
	_, c := setupMethods(t)
	info, err := rpcapi.New(c).GetServerInfo(context.Background(), rpc.Credential{})
	if err != nil {
		t.Fatal(err)
	}
	if info.ServerVersionString == "" || info.ServerProductName == "" || info.ServerBuildInfoString == "" || info.ServerHostName == "" || info.OsProductName == "" {
		t.Errorf("incomplete ServerInfo: %+v", info)
	}
}

func TestGetServerStatusDecodes(t *testing.T) {
	_, c := setupMethods(t)
	st, err := rpcapi.New(c).GetServerStatus(context.Background(), rpc.Credential{})
	if err != nil {
		t.Fatal(err)
	}
	if st.StartTime.IsZero() || st.CurrentTime.IsZero() {
		t.Errorf("incomplete ServerStatus: %+v", st)
	}
}

func TestTestMethod(t *testing.T) {
	fake, c := setupMethods(t)
	if _, err := rpcapi.New(c).Test(context.Background(), rpc.Credential{}, rpcapi.Test{}); err != nil {
		t.Fatal(err)
	}
	fake.SetPassword("x")
	_, err := rpcapi.New(c).Test(context.Background(), rpc.Credential{Username: "", Password: "wrong"}, rpcapi.Test{})
	if !errors.Is(err, rpc.ErrUnauthorized) {
		t.Fatalf("wrong password: err = %v; want ErrUnauthorized", err)
	}
	if _, err := rpcapi.New(c).Test(context.Background(), rpc.Credential{Username: "administrator", Password: "x"}, rpcapi.Test{}); err != nil {
		t.Fatalf("administrator: %v", err)
	}
	if _, err := rpcapi.New(c).Test(context.Background(), rpc.Credential{Username: "", Password: "x"}, rpcapi.Test{}); err != nil {
		t.Fatalf("empty user: %v", err)
	}
	_, err = rpcapi.New(c).Test(context.Background(), rpc.Credential{Username: "bob", Password: "x"}, rpcapi.Test{})
	if !errors.Is(err, rpc.ErrUnauthorized) {
		t.Fatalf("other user: err = %v; want ErrUnauthorized", err)
	}
}

func TestSetServerPasswordChangesCredentials(t *testing.T) {
	fake, c := setupMethods(t)
	ctx := context.Background()
	if _, err := rpcapi.New(c).SetServerPassword(ctx, rpc.Credential{}, rpcapi.SetPassword{PlainTextPassword: "n3w:pä ss"}); err != nil {
		t.Fatal(err)
	}
	if _, err := rpcapi.New(c).Test(ctx, rpc.Credential{Password: "n3w:pä ss"}, rpcapi.Test{}); err != nil {
		t.Fatalf("new password refused: %v", err)
	}
	if _, err := rpcapi.New(c).Test(ctx, rpc.Credential{}, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnauthorized) {
		t.Fatalf("old (empty) password: err = %v", err)
	}
	if got := fake.Requests(); got != 3 {
		t.Errorf("Requests = %d; want 3", got)
	}
}

func TestUnknownMethodIsAPIError(t *testing.T) {
	_, c := setupMethods(t)
	err := c.Call(context.Background(), rpc.Credential{}, "NoSuchMethod", nil, nil)
	var ae *rpc.APIError
	if !errors.As(err, &ae) {
		t.Fatalf("err = %v; want *APIError", err)
	}
}

func TestFakeServerRestartKeepsAddressAndCert(t *testing.T) {
	fake, c := setupMethods(t)
	url := fake.URL()
	fake.Stop()
	if _, err := rpcapi.New(c).Test(context.Background(), rpc.Credential{}, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnreachable) {
		t.Fatalf("stopped: err = %v; want ErrUnreachable", err)
	}
	fake.Start()
	if fake.URL() != url {
		t.Errorf("URL changed: %s -> %s", url, fake.URL())
	}
	if _, err := rpcapi.New(c).Test(context.Background(), rpc.Credential{}, rpcapi.Test{}); err != nil {
		t.Fatalf("restarted: %v", err)
	}
}

// Stable 4.x spells the methods of the DDNS proxy GetDDnsInternetSettng and
// SetDDnsInternetSettng (a typo in SoftEther): they carry the same setting.
var (
	_ func(rpcapi.API, context.Context, rpc.Credential) (rpcapi.InternetSetting, error)                         = rpcapi.API.GetDDnsInternetSettng
	_ func(rpcapi.API, context.Context, rpc.Credential, rpcapi.InternetSetting) (rpcapi.InternetSetting, error) = rpcapi.API.SetDDnsInternetSettng
)
