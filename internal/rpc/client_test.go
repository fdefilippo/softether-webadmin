// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeAPI is a TLS server mimicking the SoftEther /api/ endpoint.
type fakeAPI struct {
	*httptest.Server
	hits atomic.Int64

	mu     sync.Mutex
	auth   string
	body   []byte
	status int
	reply  string
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := &fakeAPI{status: http.StatusOK, reply: `{"jsonrpc":"2.0","id":"1","result":{"ServerType_u32":0}}`}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.auth = r.Header.Get("Authorization")
		f.body = body
		status, reply := f.status, f.reply
		f.mu.Unlock()
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeAPI) url() string { return f.Server.URL + "/api/" }

func (f *fakeAPI) set(status int, reply string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.reply = status, reply
}

func newPins(t *testing.T) PinStore {
	t.Helper()
	return PinStore{Path: filepath.Join(t.TempDir(), "state", "server-cert.sha256")}
}

func TestCallSendsBasicAuthAndEnvelope(t *testing.T) {
	srv := newFakeAPI(t)
	c := NewClient(srv.url(), newPins(t), true)

	var res struct {
		ServerType uint32 `json:"ServerType_u32"`
	}
	params := map[string]any{"Foo_str": "bar"}
	if err := c.Call(context.Background(), Credential{"", "pa:ss è"}, "Test", params, &res); err != nil {
		t.Fatalf("Call: %v", err)
	}

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(":pa:ss è"))
	if srv.lastAuth() != want {
		t.Errorf("Authorization = %q, want %q", srv.lastAuth(), want)
	}
	var env struct {
		JSONRPC string         `json:"jsonrpc"`
		ID      string         `json:"id"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params"`
	}
	if err := json.Unmarshal(srv.lastBody(), &env); err != nil {
		t.Fatalf("body %q: %v", srv.lastBody(), err)
	}
	if env.JSONRPC != "2.0" || env.Method != "Test" || env.ID == "" || env.Params["Foo_str"] != "bar" {
		t.Errorf("unexpected envelope: %s", srv.lastBody())
	}
}

func TestCallBasicAuthWithUsername(t *testing.T) {
	srv := newFakeAPI(t)
	c := NewClient(srv.url(), newPins(t), true)
	if err := c.Call(context.Background(), Credential{"hub:admin", "x"}, "Test", nil, nil); err != nil {
		t.Fatal(err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("hub:admin:x"))
	if srv.lastAuth() != want {
		t.Errorf("Authorization = %q, want %q", srv.lastAuth(), want)
	}
	if !strings.Contains(string(srv.lastBody()), `"params"`) {
		t.Errorf("nil params must still produce a params member: %s", srv.lastBody())
	}
}

func TestCall401(t *testing.T) {
	srv := newFakeAPI(t)
	srv.set(http.StatusUnauthorized, "")
	c := NewClient(srv.url(), newPins(t), true)
	err := c.Call(context.Background(), Credential{}, "Test", nil, nil)
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v, want ErrUnauthorized", err)
	}
}

func TestCallOtherHTTPStatusIsNotUnauthorizedNorUnreachable(t *testing.T) {
	srv := newFakeAPI(t)
	srv.set(http.StatusInternalServerError, "")
	c := NewClient(srv.url(), newPins(t), true)
	err := c.Call(context.Background(), Credential{}, "Test", nil, nil)
	if err == nil || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrUnreachable) || errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v", err)
	}
}

func TestCallAPIError(t *testing.T) {
	srv := newFakeAPI(t)
	srv.set(http.StatusOK, `{"jsonrpc":"2.0","id":"1","error":{"code":52,"message":"Not enough privileges."}}`)
	c := NewClient(srv.url(), newPins(t), true)
	err := c.Call(context.Background(), Credential{}, "CreateHub", nil, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.Code != 52 || apiErr.Message != "Not enough privileges." {
		t.Errorf("apiErr = %+v", apiErr)
	}
}

func TestCallBadJSON(t *testing.T) {
	srv := newFakeAPI(t)
	srv.set(http.StatusOK, `<html>`)
	c := NewClient(srv.url(), newPins(t), true)
	err := c.Call(context.Background(), Credential{}, "Test", nil, new(struct{}))
	if err == nil || errors.Is(err, ErrUnreachable) || !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

func TestCallMalformedReplies(t *testing.T) {
	for name, reply := range map[string]string{
		"envelope":  `<html>`,
		"result":    `{"jsonrpc":"2.0","id":"1","result":{"ServerType_u32":"x"}}`,
		"no result": `{"jsonrpc":"2.0","id":"1"}`,
		"too large": `{"jsonrpc":"2.0","id":"1","result":{"x":"` + strings.Repeat("a", maxResponseBytes) + `"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := newFakeAPI(t)
			srv.set(http.StatusOK, reply)
			c := NewClient(srv.url(), newPins(t), true)
			var out struct {
				ServerType uint32 `json:"ServerType_u32"`
			}
			err := c.Call(context.Background(), Credential{}, "Test", nil, &out)
			if !errors.Is(err, ErrMalformed) || errors.Is(err, ErrUnreachable) || errors.Is(err, ErrNotSent) {
				t.Fatalf("err = %v, want ErrMalformed only", err)
			}
		})
	}
	t.Run("API error is not malformed", func(t *testing.T) {
		srv := newFakeAPI(t)
		srv.set(http.StatusOK, `{"jsonrpc":"2.0","id":"1","error":{"code":52,"message":"x"}}`)
		c := NewClient(srv.url(), newPins(t), true)
		if err := c.Call(context.Background(), Credential{}, "Test", nil, nil); errors.Is(err, ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestCallUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	c := NewClient("https://"+addr+"/api/", newPins(t), true)
	err = c.Call(context.Background(), Credential{}, "Test", nil, nil)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v, want ErrUnreachable", err)
	}
}

func TestCallContextCanceledIsUnreachable(t *testing.T) {
	srv := newFakeAPI(t)
	c := NewClient(srv.url(), newPins(t), true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := c.Call(ctx, Credential{}, "Test", nil, nil)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v, want ErrUnreachable", err)
	}
	if srv.hits.Load() != 0 {
		t.Error("request reached the server")
	}
}

func TestTOFUSavesPinThenMismatch(t *testing.T) {
	srv := newFakeAPI(t)
	pins := newPins(t)
	c := NewClient(srv.url(), pins, true)

	if err := c.Call(context.Background(), Credential{}, "Test", nil, nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	want := Fingerprint(srv.Certificate().Raw)
	got, ok, err := pins.Load()
	if err != nil || !ok || got != want {
		t.Fatalf("pin = (%q, %v, %v), want %q", got, ok, err, want)
	}
	if c.ObservedFingerprint() != want {
		t.Errorf("ObservedFingerprint = %q, want %q", c.ObservedFingerprint(), want)
	}

	// A second call with the right pin works even though connections are never reused.
	if err := c.Call(context.Background(), Credential{}, "Test", nil, nil); err != nil {
		t.Fatalf("second call: %v", err)
	}

	bad := strings.Repeat("00", 32)
	if err := pins.Save(bad); err != nil {
		t.Fatal(err)
	}
	before := srv.hits.Load()
	err = c.Call(context.Background(), Credential{"", "secret"}, "Test", nil, nil)
	var mm *CertMismatchError
	if !errors.As(err, &mm) {
		t.Fatalf("err = %v, want *CertMismatchError", err)
	}
	if mm.Pinned != bad || mm.Presented != want {
		t.Errorf("mismatch = %+v", mm)
	}
	if srv.hits.Load() != before {
		t.Error("server received a request despite the certificate mismatch")
	}
	if c.ObservedFingerprint() != want {
		t.Errorf("ObservedFingerprint after mismatch = %q, want %q", c.ObservedFingerprint(), want)
	}
	// The mismatch must not overwrite the pin.
	if got, _, _ := pins.Load(); got != bad {
		t.Errorf("pin was changed to %q", got)
	}
}

func TestNoTOFUWithoutPin(t *testing.T) {
	srv := newFakeAPI(t)
	pins := newPins(t)
	c := NewClient(srv.url(), pins, false)
	err := c.Call(context.Background(), Credential{}, "Test", nil, nil)
	var mm *CertMismatchError
	if !errors.As(err, &mm) {
		t.Fatalf("err = %v, want *CertMismatchError", err)
	}
	if mm.Pinned != "" || mm.Presented != Fingerprint(srv.Certificate().Raw) {
		t.Errorf("mismatch = %+v", mm)
	}
	if srv.hits.Load() != 0 {
		t.Error("server received a request without a pin")
	}
	if _, ok, _ := pins.Load(); ok {
		t.Error("pin was saved although TOFU is disabled")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var other atomic.Int64
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.Add(1)
	}))
	defer target.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	c := NewClient(redir.URL+"/api/", newPins(t), true)
	err := c.Call(context.Background(), Credential{"", "secret"}, "Test", nil, nil)
	if err == nil {
		t.Fatal("expected an error on redirect")
	}
	if other.Load() != 0 {
		t.Error("redirect was followed")
	}
}

func TestIgnoresProxyEnvironment(t *testing.T) {
	var proxied atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
	}))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	srv := newFakeAPI(t)
	c := NewClient(srv.url(), newPins(t), true)
	if err := c.Call(context.Background(), Credential{"", "x"}, "Test", nil, nil); err != nil {
		t.Fatal(err)
	}
	if proxied.Load() != 0 {
		t.Error("request went through the environment proxy")
	}
}

func TestCredentialRedaction(t *testing.T) {
	c := Credential{"admin", "hunter2"}
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprint(&c)} {
		if strings.Contains(s, "hunter2") {
			t.Errorf("password leaked in %q", s)
		}
	}
}

func TestTrustServerCertSaves(t *testing.T) {
	srv := newFakeAPI(t)
	pins := newPins(t)
	got, err := TrustServerCert(context.Background(), srv.url(), pins, "")
	if err != nil {
		t.Fatal(err)
	}
	want := Fingerprint(srv.Certificate().Raw)
	if got != want {
		t.Errorf("returned %q, want %q", got, want)
	}
	if saved, ok, err := pins.Load(); err != nil || !ok || saved != want {
		t.Errorf("pin = (%q, %v, %v), want %q", saved, ok, err, want)
	}
	if srv.hits.Load() != 0 {
		t.Error("TrustServerCert sent an HTTP request")
	}
}

// PresentedFingerprint tells what the server presents and touches nothing:
// no pin is written, no request is sent.
func TestPresentedFingerprint(t *testing.T) {
	srv := newFakeAPI(t)
	got, err := PresentedFingerprint(context.Background(), srv.url())
	if want := Fingerprint(srv.Certificate().Raw); err != nil || got != want {
		t.Fatalf("got (%q, %v), want %q", got, err, want)
	}
	if srv.hits.Load() != 0 {
		t.Error("PresentedFingerprint sent an HTTP request")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	if _, err := PresentedFingerprint(context.Background(), "https://"+addr+"/api/"); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v, want ErrUnreachable", err)
	}
}

func TestTrustServerCertExpectedMatchCaseInsensitive(t *testing.T) {
	srv := newFakeAPI(t)
	pins := newPins(t)
	want := Fingerprint(srv.Certificate().Raw)
	got, err := TrustServerCert(context.Background(), srv.url(), pins, strings.ToUpper(want))
	if err != nil || got != want {
		t.Fatalf("got (%q, %v), want %q", got, err, want)
	}
	if saved, ok, _ := pins.Load(); !ok || saved != want {
		t.Errorf("pin = %q, %v", saved, ok)
	}
}

func TestTrustServerCertExpectedMismatch(t *testing.T) {
	srv := newFakeAPI(t)
	pins := newPins(t)
	_, err := TrustServerCert(context.Background(), srv.url(), pins, strings.Repeat("00", 32))
	var mm *CertMismatchError
	if !errors.As(err, &mm) {
		t.Fatalf("err = %v, want *CertMismatchError", err)
	}
	if _, statErr := os.Stat(pins.Path); !os.IsNotExist(statErr) {
		t.Errorf("pin file created despite mismatch: %v", statErr)
	}
}

func TestTrustServerCertUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	pins := newPins(t)
	_, err = TrustServerCert(context.Background(), "https://"+addr+"/api/", pins, "")
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v, want ErrUnreachable", err)
	}
	if _, statErr := os.Stat(pins.Path); !os.IsNotExist(statErr) {
		t.Error("pin file created")
	}
}

func (f *fakeAPI) lastAuth() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.auth
}

func (f *fakeAPI) lastBody() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.body
}

func TestTrustServerCertSaveFailureReturnsObservedFingerprint(t *testing.T) {
	srv := newFakeAPI(t)
	// A directory at the destination makes the final rename fail deterministically,
	// including under root, after a successful TLS handshake.
	pins := PinStore{Path: t.TempDir()}
	want := Fingerprint(srv.Certificate().Raw)
	got, err := TrustServerCert(context.Background(), srv.url(), pins, want)
	if err == nil || got != want {
		t.Fatalf("got (%q, %v), want observed %q and persistence error", got, err, want)
	}
	if info, statErr := os.Stat(pins.Path); statErr != nil || !info.IsDir() {
		t.Fatalf("pin destination changed: %v", statErr)
	}
	if srv.hits.Load() != 0 {
		t.Fatal("TLS trust sent an HTTP request")
	}
}

// At debug level every call is logged with method, duration and outcome, and
// never with the credential, the parameters or the result.
func TestCallDebugLog(t *testing.T) {
	srv := newFakeAPI(t)
	c := NewClient(srv.url(), newPins(t), true)
	var buf bytes.Buffer
	c.SetLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	var res map[string]any
	if err := c.Call(context.Background(), Credential{"hubadmin", "s3cret-pass"}, "Test", map[string]any{"Secret_str": "param-value"}, &res); err != nil {
		t.Fatal(err)
	}
	srv.set(200, `{"jsonrpc":"2.0","id":"1","error":{"code":52,"message":"server-text"}}`)
	_ = c.Call(context.Background(), Credential{"", "s3cret-pass"}, "SetServerCipher", nil, nil)
	srv.set(401, "")
	_ = c.Call(context.Background(), Credential{"", "s3cret-pass"}, "GetServerInfo", nil, nil)

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 debug lines, got %d:\n%s", len(lines), buf.String())
	}
	want := []map[string]any{
		{"msg": "rpc call", "method": "Test", "result": "ok"},
		{"msg": "rpc call", "method": "SetServerCipher", "result": "api_error", "code": float64(52)},
		{"msg": "rpc call", "method": "GetServerInfo", "result": "unauthorized"},
	}
	for i, line := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		for k, v := range want[i] {
			if m[k] != v {
				t.Errorf("line %d: %s = %v, want %v", i, k, m[k], v)
			}
		}
		if _, ok := m["duration_ms"]; !ok || m["level"] != "DEBUG" {
			t.Errorf("line %d lacks duration_ms or DEBUG level: %s", i, line)
		}
	}
	for _, secret := range []string{"s3cret-pass", "param-value", "Secret_str", "server-text", "hubadmin"} {
		if strings.Contains(buf.String(), secret) {
			t.Errorf("debug log contains %q:\n%s", secret, buf.String())
		}
	}
}

func TestCallWithoutLoggerLogsNothing(t *testing.T) {
	srv := newFakeAPI(t)
	c := NewClient(srv.url(), newPins(t), true)
	if err := c.Call(context.Background(), Credential{"", "x"}, "Test", nil, nil); err != nil {
		t.Fatal(err)
	}
}

// slowAPI answers every call after delay.
func slowAPI(t *testing.T, delay time.Duration) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":"1","result":{}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestCallTimeout: the default deadline is far below the server's delay, and
// the deadline given by WithCallTimeout far above it, so that a loaded machine
// (or -race) cannot flip either outcome: the margins are in seconds, not in
// milliseconds. It changes callTimeout, so it must not run in parallel.
func TestCallTimeout(t *testing.T) {
	const delay = time.Second
	old := callTimeout
	callTimeout = 150 * time.Millisecond
	t.Cleanup(func() { callTimeout = old })

	srv := slowAPI(t, delay)
	c := NewClient(srv.URL+"/api/", newPins(t), true)

	err := c.Call(context.Background(), Credential{}, "Test", nil, nil)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("default timeout: err = %v, want ErrUnreachable", err)
	}
	if err := c.Call(WithCallTimeout(context.Background(), 20*time.Second), Credential{}, "Test", nil, nil); err != nil {
		t.Fatalf("WithCallTimeout: %v", err)
	}
	// A non-positive duration leaves the default in place.
	err = c.Call(WithCallTimeout(context.Background(), 0), Credential{}, "Test", nil, nil)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("zero WithCallTimeout: err = %v, want ErrUnreachable", err)
	}
}

func TestObservedTLSVersion(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"jsonrpc":"2.0","id":"1","result":{}}`)
	}))
	var max atomic.Uint32
	srv.TLS = &tls.Config{}
	srv.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := srv.TLS.Clone()
		c.GetConfigForClient = nil
		c.MaxVersion = uint16(max.Load())
		return c, nil
	}
	srv.StartTLS()
	defer srv.Close()
	c := NewClient(srv.URL, PinStore{Path: filepath.Join(t.TempDir(), "state", "pin")}, true)
	if v := c.ObservedTLSVersion(); v != 0 {
		t.Fatalf("version before any call = %#x", v)
	}
	call := func() {
		t.Helper()
		var out map[string]any
		if err := c.Call(context.Background(), Credential{}, "Test", map[string]any{}, &out); err != nil {
			t.Fatal(err)
		}
	}
	call()
	if v := c.ObservedTLSVersion(); v != tls.VersionTLS13 {
		t.Errorf("version = %#x, want TLS 1.3", v)
	}
	max.Store(tls.VersionTLS12)
	call()
	if v := c.ObservedTLSVersion(); v != tls.VersionTLS12 {
		t.Errorf("version = %#x, want TLS 1.2", v)
	}
}

func TestOwnConn(t *testing.T) {
	var c *Client
	if c.OwnConn("127.0.0.1", 1) {
		t.Error("a nil client has a connection")
	}
	var (
		mu     sync.Mutex
		remote string
		during [5]bool
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
		if err != nil {
			t.Errorf("remote address %q: %v", r.RemoteAddr, err)
			return
		}
		ip, port := ap.IP.String(), uint32(ap.Port)
		mu.Lock()
		remote = r.RemoteAddr
		// The connection of the call, the same over an IPv4-mapped address,
		// and what is not it: another port, another address, no port.
		during = [5]bool{c.OwnConn(ip, port), c.OwnConn("::ffff:"+ip, port), c.OwnConn(ip, port+1), c.OwnConn("192.0.2.1", port), c.OwnConn(ip, 0)}
		mu.Unlock()
		io.WriteString(w, `{"jsonrpc":"2.0","id":"1","result":{}}`)
	}))
	t.Cleanup(srv.Close)
	c = NewClient(srv.URL, newPins(t), true)
	c.own.linger = 300 * time.Millisecond
	if err := c.Call(context.Background(), Credential{}, "Test", nil, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	ap, err := net.ResolveTCPAddr("tcp", remote)
	got := during
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if want := [5]bool{true, true, false, false, false}; got != want {
		t.Errorf("during the call OwnConn = %v, want %v", got, want)
	}
	ip, port := ap.IP.String(), uint32(ap.Port)
	// The reply is read and the connection closed: the caller that reads the
	// list of connections from the reply still finds its own.
	if !c.OwnConn(ip, port) {
		t.Error("the connection is forgotten as soon as the call returns")
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.OwnConn(ip, port) {
		if time.Now().After(deadline) {
			t.Fatal("the connection is still the client's long after its end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	c.own.mu.Lock()
	n := len(c.own.addrs)
	c.own.mu.Unlock()
	if n != 0 {
		t.Errorf("%d addresses kept after the end of the connection", n)
	}
}

// A connection over IPv6 is listed by the server with the address 0.0.0.0:
// its port alone tells that it is the client's.
func TestOwnConnIPv6(t *testing.T) {
	var c Client
	local := netip.MustParseAddrPort("[2001:db8::1]:40000")
	c.own.opened(local)
	if !c.OwnConn("0.0.0.0", 40000) {
		t.Error("the port of an IPv6 connection is not enough")
	}
	if c.OwnConn("0.0.0.0", 40001) {
		t.Error("another port is the client's")
	}
	c.own.opened(netip.MustParseAddrPort("192.0.2.7:40002"))
	if c.OwnConn("0.0.0.0", 40002) || !c.OwnConn("192.0.2.7", 40002) {
		t.Error("an IPv4 connection is told by its port alone, or not at all")
	}
}

// A connection whose handshake fails is closed by the transport: nothing of
// it stays for good.
func TestOwnConnAfterFailedHandshake(t *testing.T) {
	srv := newFakeAPI(t)
	pins := newPins(t)
	if err := pins.Save(strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	c := NewClient(srv.url(), pins, false)
	c.own.linger = 0
	var mm *CertMismatchError
	if err := c.Call(context.Background(), Credential{}, "Test", nil, nil); !errors.As(err, &mm) {
		t.Fatalf("err = %v, want a certificate mismatch", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.own.mu.Lock()
		c.own.prune(time.Now())
		n := len(c.own.addrs)
		c.own.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d addresses kept after a failed handshake", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// stalledTLS is a TLS server that accepts one connection and starts the
// handshake only when release is closed. accepted is closed when the
// connection arrives; handshake receives the server's side of the result,
// which the server has only once the client has judged the certificate.
type stalledTLS struct {
	addr      string
	accepted  chan struct{}
	release   chan struct{}
	handshake chan error
}

func newStalledTLS(t *testing.T) *stalledTLS {
	t.Helper()
	cert := newFakeAPI(t).TLS.Certificates[0]
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &stalledTLS{
		addr:      ln.Addr().String(),
		accepted:  make(chan struct{}),
		release:   make(chan struct{}),
		handshake: make(chan error, 1),
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			s.handshake <- err
			return
		}
		defer conn.Close()
		close(s.accepted)
		select {
		case <-s.release:
		case <-stop:
			s.handshake <- errors.New("never released")
			return
		}
		s.handshake <- tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
	}()
	return s
}

// The transport goes on with the handshake of a cancelled call. With trust on
// first use that handshake saves the pin when it completes: after Close it
// must fail instead, and leave the directory of the pin as it was.
func TestCloseStopsALateHandshakeFromSavingThePin(t *testing.T) {
	srv := newStalledTLS(t)
	pins := newPins(t)
	c := NewClient("https://"+srv.addr+"/api/", pins, true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	callErr := make(chan error, 1)
	go func() { callErr <- c.Call(ctx, Credential{}, "Test", nil, nil) }()
	<-srv.accepted
	cancel()
	if err := <-callErr; !errors.Is(err, ErrUnreachable) {
		t.Fatalf("cancelled call: %v, want ErrUnreachable", err)
	}

	c.Close()
	close(srv.release)
	if err := <-srv.handshake; err == nil {
		t.Error("the handshake of a closed client completed")
	}
	if fp, ok, err := pins.Load(); ok || err != nil {
		t.Errorf("pin after Close = (%q, %v, %v), want none", fp, ok, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(pins.Path)); len(entries) != 0 {
		t.Errorf("%d files written next to the pin after Close", len(entries))
	}
	if c.ObservedFingerprint() != "" {
		t.Errorf("ObservedFingerprint after Close = %q, want none", c.ObservedFingerprint())
	}
}

// A closed client makes no call: the handshake is refused before the request
// (and its Authorization header) is sent, and no pin is saved.
func TestCallAfterCloseIsNotSent(t *testing.T) {
	srv := newFakeAPI(t)
	pins := newPins(t)
	c := NewClient(srv.url(), pins, true)
	c.Close()
	err := c.Call(context.Background(), Credential{"", "secret"}, "Test", nil, nil)
	if !errors.Is(err, ErrNotSent) || !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v, want ErrNotSent and ErrUnreachable", err)
	}
	if srv.hits.Load() != 0 {
		t.Error("a closed client sent a request")
	}
	if _, ok, _ := pins.Load(); ok {
		t.Error("a closed client saved a pin")
	}
}
