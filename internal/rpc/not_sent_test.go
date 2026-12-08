// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpc_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
)

func TestErrNotSentOnDialAndPinFailure(t *testing.T) {
	f := rpctest.New(t)
	pins := rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}
	if err := pins.Save(strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	c := rpc.NewClient(f.URL(), pins, false)
	err := c.Call(context.Background(), rpc.Credential{}, "Test", nil, nil)
	var mm *rpc.CertMismatchError
	if !errors.Is(err, rpc.ErrNotSent) || !errors.As(err, &mm) {
		t.Fatalf("pin: %v", err)
	}
	if f.Requests() != 0 {
		t.Fatal("pin failure sent HTTP request")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	err = rpc.NewClient("https://"+addr+"/api/", pins, true).Call(context.Background(), rpc.Credential{}, "Test", nil, nil)
	if !errors.Is(err, rpc.ErrNotSent) || !errors.Is(err, rpc.ErrUnreachable) {
		t.Fatalf("dial: %v", err)
	}
	c = rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true)
	f.DropBefore("Test")
	err = c.Call(context.Background(), rpc.Credential{}, "Test", nil, nil)
	if err == nil || errors.Is(err, rpc.ErrNotSent) || f.MethodCount("Test") != 1 {
		t.Fatalf("received: %v count=%d", err, f.MethodCount("Test"))
	}
	for _, params := range []any{make(chan int), nil} {
		url := f.URL()
		if params == nil {
			url = ":invalid"
		}
		err = rpc.NewClient(url, pins, true).Call(context.Background(), rpc.Credential{}, "Test", params, nil)
		if !errors.Is(err, rpc.ErrNotSent) {
			t.Fatalf("local failure: %v", err)
		}
	}
}

func TestErrNotSentOnHandshakeFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
	}()
	err = rpc.NewClient("https://"+ln.Addr().String()+"/api/", rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true).Call(context.Background(), rpc.Credential{}, "Test", nil, nil)
	if !errors.Is(err, rpc.ErrNotSent) || !errors.Is(err, rpc.ErrUnreachable) {
		t.Fatalf("handshake: %v", err)
	}
	<-done
}
func TestPartialRequestFailureIsAmbiguous(t *testing.T) {
	received := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// net/http has read the headers, but the large request body is still being
		// written. Close now to exercise an interrupted, potentially partial write.
		received <- struct{}{}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}))
	defer server.Close()
	c := rpc.NewClient(server.URL, rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true)
	err := c.Call(context.Background(), rpc.Credential{}, "Test", strings.Repeat("x", 16<<20), nil)
	if err == nil || errors.Is(err, rpc.ErrNotSent) {
		t.Fatalf("partial write must be ambiguous: %v", err)
	}
	select {
	case <-received:
	default:
		t.Fatal("server did not receive request headers")
	}
}
