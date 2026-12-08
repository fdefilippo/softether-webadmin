// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/config"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/tlsself"
)

// shortTimeout makes the sniffing timeout injectable and short for one test.
// It must be called before the listener is created.
func shortTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := sniffTimeout
	sniffTimeout = d
	t.Cleanup(func() { sniffTimeout = old })
}

// sniffServer runs an HTTPS server behind a SniffListener on address and
// returns the address it listens on.
func sniffServer(t *testing.T, address string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tls")
	certPath, keyPath := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if _, err := tlsself.EnsureSelfSigned(certPath, keyPath, []string{"localhost", "127.0.0.1", "::1"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	inner, err := net.Listen("tcp", address)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", address, err)
	}
	ln := SniffListener(inner, redirectToHTTPS(""))
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure")
	})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeTLS(ln, certPath, keyPath)
	}()
	t.Cleanup(func() {
		srv.Close()
		<-done
	})
	return inner.Addr().String()
}

// rawExchange sends request in clear text and returns everything the server
// answers until it closes the connection.
func rawExchange(t *testing.T, addr, request string) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("reading the answer: %v (got %q)", err, b)
	}
	return string(b)
}

func parseResponse(t *testing.T, raw string, method string) *http.Response {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("answer %q is not an HTTP response: %v", raw, err)
	}
	resp.Body.Close()
	return resp
}

func TestPlainHTTPRedirected(t *testing.T) {
	addr := sniffServer(t, "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(addr)
	raw := rawExchange(t, addr, "GET /dashboard?x=1 HTTP/1.1\r\nHost: "+addr+"\r\n\r\n")
	resp := parseResponse(t, raw, "GET")
	if resp.StatusCode != http.StatusPermanentRedirect {
		t.Errorf("status = %d, want 308", resp.StatusCode)
	}
	if got, want := resp.Header.Get("Location"), "https://127.0.0.1:"+port+"/dashboard?x=1"; got != want {
		t.Errorf("Location = %q, want %q", got, want)
	}
	if !resp.Close {
		t.Error("answer lacks Connection: close")
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if !strings.HasSuffix(raw, "\r\n\r\n") || resp.ContentLength != 0 {
		t.Errorf("body not empty: %q", raw)
	}
}

func TestRedirectTargetSanitized(t *testing.T) {
	addr := sniffServer(t, "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(addr)
	for _, c := range []struct {
		target string
		path   string // expected path of the Location; ignored when reject
		reject bool   // the HTTP parser itself refuses the request: 400, no Location
	}{
		{target: "/a/b?c=d", path: "/a/b?c=d"},
		{target: "http://evil.test/x", path: "/"},
		{target: "//evil.test/x", path: "/"},
		{target: "*", path: "/"},
		{target: "/caf\xc3\xa9", path: "/"},
		{target: "/\\evil.test", path: "/\\evil.test"},
		{target: "/a\x7fb", reject: true},
	} {
		raw := rawExchange(t, addr, "GET "+c.target+" HTTP/1.1\r\nHost: x\r\n\r\n")
		resp := parseResponse(t, raw, "GET")
		if c.reject {
			if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
				t.Errorf("target %q: got %d with Location %q, want 400 and none", c.target, resp.StatusCode, resp.Header.Get("Location"))
			}
			continue
		}
		if resp.StatusCode != http.StatusPermanentRedirect {
			t.Errorf("target %q: status %d, want 308", c.target, resp.StatusCode)
		}
		if got := resp.Header.Get("Location"); got != "https://127.0.0.1:"+port+c.path {
			t.Errorf("target %q: Location = %q, want path %q", c.target, got, c.path)
		}
	}
}

func TestHostHeaderIgnored(t *testing.T) {
	addr := sniffServer(t, "127.0.0.1:0")
	raw := rawExchange(t, addr, "GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n")
	loc := parseResponse(t, raw, "GET").Header.Get("Location")
	if !strings.HasPrefix(loc, "https://127.0.0.1:") || strings.Contains(loc, "evil") {
		t.Errorf("Location = %q, want the local address", loc)
	}
}

func TestTLSStillWorks(t *testing.T) {
	addr := sniffServer(t, "127.0.0.1:0")
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "secure" {
		t.Errorf("got %d %q, want 200 secure", resp.StatusCode, b)
	}
}

func TestGarbageClosed(t *testing.T) {
	addr := sniffServer(t, "127.0.0.1:0")
	raw := rawExchange(t, addr, "\x00\x01\x02 not http at all\r\n\r\n")
	resp := parseResponse(t, raw, "GET")
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Errorf("garbage answered %d with Location %q, want 400 and none", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestOversizedRequestRejected(t *testing.T) {
	addr := sniffServer(t, "127.0.0.1:0")
	raw := rawExchange(t, addr, "GET /"+strings.Repeat("a", 9000)+" HTTP/1.1\r\n\r\n")
	resp := parseResponse(t, raw, "GET")
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Errorf("oversized request answered %d with Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestSlowClientTimesOut(t *testing.T) {
	shortTimeout(t, 300*time.Millisecond)
	addr := sniffServer(t, "127.0.0.1:0")

	slow, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()

	// While the slow client sits there, Accept still serves others.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("a slow client blocked Accept: %v", err)
	}
	resp.Body.Close()

	slow.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if n, err := slow.Read(make([]byte, 1)); err == nil || !errors.Is(err, io.EOF) {
		t.Errorf("slow client: read %d bytes, err %v; want the connection closed", n, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("slow client closed after %v", d)
	}
}

func TestPartialRequestClosed(t *testing.T) {
	shortTimeout(t, 300*time.Millisecond)
	addr := sniffServer(t, "127.0.0.1:0")
	// The server's deadline runs from accept, which cannot precede the dial:
	// taking the reference time before dialing keeps the lower bound sound.
	start := time.Now()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "G"); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(conn)
	if err != nil || len(b) != 0 {
		t.Errorf("partial request: read %q, err %v; want a silent close", b, err)
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > 3*time.Second {
		t.Errorf("closed after %v, want about the timeout", d)
	}
}

func TestPostNotRedirected(t *testing.T) {
	addr := sniffServer(t, "127.0.0.1:0")
	raw := rawExchange(t, addr, "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
	resp := parseResponse(t, raw, "POST")
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	if resp.Header.Get("Location") != "" {
		t.Errorf("Location = %q, want none", resp.Header.Get("Location"))
	}
	if !resp.Close || resp.ContentLength != 0 {
		t.Errorf("Connection: close %v, length %d", resp.Close, resp.ContentLength)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestHeadRedirected(t *testing.T) {
	addr := sniffServer(t, "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(addr)
	raw := rawExchange(t, addr, "HEAD /a HTTP/1.1\r\nHost: x\r\n\r\n")
	resp := parseResponse(t, raw, "HEAD")
	if resp.StatusCode != http.StatusPermanentRedirect || resp.Header.Get("Location") != "https://127.0.0.1:"+port+"/a" {
		t.Errorf("HEAD answered %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestIPv6Redirect(t *testing.T) {
	addr := sniffServer(t, "[::1]:0") // skipped when IPv6 is missing
	_, port, _ := net.SplitHostPort(addr)
	raw := rawExchange(t, addr, "GET /v6?q=1 HTTP/1.1\r\nHost: x\r\n\r\n")
	resp := parseResponse(t, raw, "GET")
	if got, want := resp.Header.Get("Location"), "https://[::1]:"+port+"/v6?q=1"; got != want {
		t.Errorf("Location = %q, want %q", got, want)
	}
}

func TestRedirectHostFromListen(t *testing.T) {
	// A specific host in Listen wins over the connection's local address; a
	// wildcard or an empty host does not.
	for _, c := range []struct{ listen, want string }{
		{"example.test:9443", "example.test"},
		{"[2001:db8::1]:9443", "[2001:db8::1]"},
		{"0.0.0.0:9443", "127.0.0.1"},
		{"[::]:9443", "127.0.0.1"},
		{":9443", "127.0.0.1"},
	} {
		client, server := net.Pipe()
		client.SetDeadline(time.Now().Add(5 * time.Second))
		conn := localAddrConn{Conn: server, local: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 7443}}
		done := make(chan struct{})
		go func() {
			defer close(done)
			redirectToHTTPS(c.listen)(conn)
			server.Close() // the listener does this for real connections
		}()
		io.WriteString(client, "GET /p HTTP/1.1\r\nHost: x\r\n\r\n")
		b, _ := io.ReadAll(client)
		<-done
		loc := parseResponse(t, string(b), "GET").Header.Get("Location")
		if want := "https://" + c.want + ":7443/p"; loc != want {
			t.Errorf("Listen %q: Location = %q, want %q", c.listen, loc, want)
		}
	}
}

// localAddrConn reports a fixed local address.
type localAddrConn struct {
	net.Conn
	local net.Addr
}

func (c localAddrConn) LocalAddr() net.Addr { return c.local }

// waitTracked waits until l tracks n connections.
func waitTracked(t *testing.T, l *sniffListener, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		got := len(l.conns)
		l.mu.Unlock()
		if got == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("listener did not reach %d tracked connections", n)
}

func TestCloseWithPendingConnections(t *testing.T) {
	shortTimeout(t, 30*time.Second) // only Close may end the connections
	before := runtime.NumGoroutine()

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := SniffListener(inner, redirectToHTTPS(""))
	acceptErr := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		acceptErr <- err
	}()

	var conns []net.Conn
	for _, first := range []string{"", "G", "GET /x HTTP/1.1\r\nHost: x\r\n"} {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if first != "" {
			io.WriteString(c, first)
		}
		conns = append(conns, c)
	}
	waitTracked(t, ln.(*sniffListener), len(conns)) // the server side has picked them up

	closed := make(chan error, 1)
	go func() { closed <- ln.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not return within 1s")
	}

	select {
	case err := <-acceptErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept after Close: %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Accept still blocked after Close")
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("second Accept: %v, want net.ErrClosed", err)
	}
	if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("second Close: %v", err)
	}

	for i, c := range conns {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		// EOF, or a reset when request bytes were still unread: both mean closed.
		if _, err := io.ReadAll(c); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("connection %d not closed by Close", i)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before {
		buf := make([]byte, 1<<16)
		t.Errorf("goroutines: %d before, %d after Close\n%s", before, after, buf[:runtime.Stack(buf, true)])
	}
}

func TestServeRedirectsPlainHTTP(t *testing.T) {
	fake := rpctest.New(t)
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.SoftEtherURL = fake.URL()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RuntimeDir = filepath.Join(dir, "run")
	cfg.AdminIPPath = filepath.Join(dir, "adminip.txt")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &lockedBuffer{}
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, logs, func(a net.Addr) { ready <- a }) }()
	var addr net.Addr
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("serve: %v", err)
	}
	waitForPin(t, cfg.StateDir)

	_, port, _ := net.SplitHostPort(addr.String())
	raw := rawExchange(t, addr.String(), "GET /dashboard HTTP/1.1\r\nHost: x\r\n\r\n")
	resp := parseResponse(t, raw, "GET")
	if resp.StatusCode != http.StatusPermanentRedirect || resp.Header.Get("Location") != "https://127.0.0.1:"+port+"/dashboard" {
		t.Errorf("plain HTTP got %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve returned %v after cancel, want nil", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop after cancel")
	}
	if strings.Contains(logs.String(), "HTTP request to an HTTPS server") {
		t.Errorf("handshake error logged for an intercepted connection:\n%s", logs.String())
	}
}

func TestPlainRequestDeadlineCountsFromConnect(t *testing.T) {
	// The whole request, not each step of it, must arrive within the timeout
	// counted from when sniffing began.
	// The margins are wide on purpose: sniffing starts at accept, which may
	// run late under load, and a late accept must not flip the outcome.
	shortTimeout(t, 400*time.Millisecond)
	addr := sniffServer(t, "127.0.0.1:0")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	time.Sleep(300 * time.Millisecond) // still inside the 400 ms timeout
	io.WriteString(conn, "G")
	time.Sleep(300 * time.Millisecond) // 600 ms since connect, well past the 400 ms timeout
	io.WriteString(conn, "ET / HTTP/1.1\r\nHost: x\r\n\r\n")
	b, _ := io.ReadAll(conn)
	if len(b) != 0 {
		t.Errorf("a request completed after the timeout got an answer: %q", b)
	}
}

func TestAcceptReturnsWhenInnerClosedElsewhere(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := SniffListener(inner, redirectToHTTPS(""))
	acceptErr := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		acceptErr <- err
	}()
	inner.Close() // not through ln
	select {
	case err := <-acceptErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept: %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept stayed blocked after the inner listener was closed")
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept again: %v, want net.ErrClosed", err)
	}
	ln.Close()
}

func TestCloseWithTLSConnectionWaitingForAccept(t *testing.T) {
	shortTimeout(t, 30*time.Second)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := SniffListener(inner, redirectToHTTPS("")).(*sniffListener)
	// Feed one connection through sniffing by hand, over a pipe: once the
	// client's write of the TLS byte returns, the sniffing goroutine has read
	// it and is waiting to hand the connection to an Accept nobody calls.
	server, client := net.Pipe()
	if !ln.track(server) {
		t.Fatal("track refused")
	}
	go ln.sniff(server)
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write([]byte{tlsHandshakeByte}); err != nil {
		t.Fatal(err)
	}

	closed := make(chan struct{})
	go func() { ln.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not return with a TLS connection waiting")
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("client read: %v, want EOF (connection closed)", err)
	}
}
