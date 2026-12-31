// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package rpc implements the JSON-RPC transport to the SoftEther VPN Server
// management API, with the server TLS certificate pinned by fingerprint.
package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// handshakeTimeout bounds the TLS handshake of every call, including those
	// given a longer deadline by WithCallTimeout.
	handshakeTimeout = 15 * time.Second
	maxResponseBytes = 16 << 20
)

// callTimeout is the default deadline of one call. It is a variable only so
// that tests can shorten it: a test that changes it must not run in parallel
// with another (none of this package's tests calls t.Parallel), and must put
// it back with t.Cleanup. A test that needs a different deadline for one call
// only should use WithCallTimeout instead.
var callTimeout = DefaultCallTimeout

// DefaultCallTimeout is the deadline of a call that has no other (see
// WithCallTimeout).
const DefaultCallTimeout = 15 * time.Second

type callTimeoutKey struct{}

// WithCallTimeout returns a context that makes Client.Call use d as the
// deadline of that call instead of the default 15 seconds. It is meant for
// the few server operations that block while the server talks to an external
// service (for example changing the DDNS hostname). A non-positive d leaves
// the default in place. The handshake timeout and TrustServerCert are not
// affected.
func WithCallTimeout(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, callTimeoutKey{}, d)
}

// timeoutFor returns the deadline of a call made with ctx.
func timeoutFor(ctx context.Context) time.Duration {
	if d, ok := ctx.Value(callTimeoutKey{}).(time.Duration); ok && d > 0 {
		return d
	}
	return callTimeout
}

// Credential holds the credentials of one call. An empty Username means the
// server administrator. It is never logged or persisted: String and GoString
// redact the password.
type Credential struct {
	Username, Password string
}

func (c Credential) String() string {
	return "Credential{Username:" + strconv.Quote(c.Username) + ", Password:<redacted>}"
}
func (c Credential) GoString() string { return c.String() }

// pinStoreError marks a failure of the pin store during the TLS handshake; it
// is not a network error.
type pinStoreError struct{ err error }

func (e *pinStoreError) Error() string { return "rpc: pin store: " + e.err.Error() }
func (e *pinStoreError) Unwrap() error { return e.err }

// Client calls the SoftEther JSON-RPC API. The server certificate is verified
// during the TLS handshake against the pinned fingerprint, so a mismatch
// aborts the connection before any HTTP request (and Authorization header) is
// sent.
type Client struct {
	url       string
	pins      PinStore
	allowTOFU bool
	http      *http.Client
	nextID    atomic.Uint64

	mu       sync.Mutex // serializes pin verification, guards observed, tlsVersion and closed
	observed string
	closed   bool // set by Close: no handshake is accepted any more
	// tlsVersion is the TLS version of the last connection whose certificate
	// was accepted, 0 if none yet.
	tlsVersion uint16

	log *slog.Logger // debug trace of calls; nil logs nothing

	own ownConns // the local addresses of the client's TCP connections, see OwnConn
}

// NewClient returns a client for the API at baseURL. When no pin exists and
// allowTOFU is true, the first certificate presented is trusted and saved.
func NewClient(baseURL string, pins PinStore, allowTOFU bool) *Client {
	c := &Client{url: baseURL, pins: pins, allowTOFU: allowTOFU}
	c.own.linger = ownConnLinger
	// Every client has its own transport: no sharing with http.DefaultTransport,
	// no proxy from the environment (credentials must go straight to the
	// server), and no connection reuse, so that every call is verified against
	// the current pin during a fresh handshake.
	tr := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			// The certificate is self-signed; trust comes from the pin,
			// checked in VerifyConnection.
			InsecureSkipVerify: true,
			VerifyConnection:   c.verifyConnection,
			MinVersion:         tls.VersionTLS12,
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: handshakeTimeout,
		DialContext:         c.dial,
	}
	c.http = &http.Client{
		Transport: tr,
		// Never follow redirects: credentials must not leave the pinned host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

// ownConnLinger is how long OwnConn still answers for a connection after the
// client closed it. The transport closes the connection of a call as soon as
// the reply is read, before the caller can look at what the reply says: the
// connection that read the server's list of connections would never be found
// in it otherwise. The server too lists a connection for a moment after its
// end.
const ownConnLinger = 2 * time.Second

// ownConns are the local addresses of the TCP connections of a client: the
// open ones, with the zero time, and the ones closed less than linger ago,
// with the time they were closed at.
type ownConns struct {
	mu    sync.Mutex
	addrs map[netip.AddrPort]time.Time
	// linger is ownConnLinger, or what a test set on its own client before
	// the first call: it belongs to the client, because the transport of
	// another client may still be closing a connection, and reading it,
	// while a test runs.
	linger time.Duration
}

// prune drops the connections closed more than o.linger ago. o.mu is held.
func (o *ownConns) prune(now time.Time) {
	for a, closed := range o.addrs {
		if !closed.IsZero() && now.Sub(closed) >= o.linger {
			delete(o.addrs, a)
		}
	}
}

func (o *ownConns) opened(a netip.AddrPort) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.prune(time.Now())
	if o.addrs == nil {
		o.addrs = map[netip.AddrPort]time.Time{}
	}
	o.addrs[a] = time.Time{}
}

func (o *ownConns) closed(a netip.AddrPort) {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	o.prune(now)
	if _, ok := o.addrs[a]; ok {
		o.addrs[a] = now
	}
}

// ownConn is a TCP connection of the client: Close takes its local address
// out of the open ones.
type ownConn struct {
	net.Conn
	local netip.AddrPort
	set   *ownConns
	once  sync.Once
}

func (c *ownConn) Close() error {
	c.once.Do(func() { c.set.closed(c.local) })
	return c.Conn.Close()
}

// dial is the DialContext of the transport: the dialer the transport uses
// when it is given none, and the local address of the connection recorded
// until its Close.
func (c *Client) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tcp, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return conn, nil
	}
	local := tcp.AddrPort()
	c.own.opened(local)
	return &ownConn{Conn: conn, local: local, set: &c.own}, nil
}

// OwnConn reports whether the connection the server lists as coming from ip
// and port (EnumConnection) is one of this client's: open now, or closed less
// than ownConnLinger ago. The port and the address must be the local ones of
// the connection; for a connection over IPv6, which the server lists with the
// address 0.0.0.0, the port alone tells. A server that sees the client under
// another address (a port forward) lists connections OwnConn does not know.
// A nil client has no connections.
func (c *Client) OwnConn(ip string, port uint32) bool {
	if c == nil || port == 0 || port > 65535 {
		return false
	}
	listed, _ := netip.ParseAddr(ip) // the zero Addr, equal to none, when it is not one
	listed = listed.Unmap()
	c.own.mu.Lock()
	defer c.own.mu.Unlock()
	c.own.prune(time.Now())
	for a := range c.own.addrs {
		if uint32(a.Port()) != port {
			continue
		}
		if local := a.Addr().Unmap(); local.Is6() || local == listed {
			return true
		}
	}
	return false
}

// errClosed fails the handshakes that end after Close.
var errClosed = errors.New("rpc: client closed")

// Close ends the use of the client: once it returns the client does not read
// or write the pin store any more, and every later call fails.
//
// It exists because a call that returns does not mean its handshake is over.
// The transport does not stop a handshake when the call that asked for it is
// cancelled: it goes on in a goroutine of its own, and with trust on first use
// it would save the pin when it completes, after the caller, and possibly the
// whole daemon, believed the client idle. Close waits for a verification in
// progress and makes the later ones fail before they touch the store.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
}

func (c *Client) verifyConnection(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("rpc: server presented no certificate")
	}
	presented := Fingerprint(cs.PeerCertificates[0].Raw)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errClosed
	}
	c.observed = presented

	pinned, ok, err := c.pins.Load()
	if err != nil {
		return &pinStoreError{err}
	}
	if ok {
		if pinned != presented {
			return &CertMismatchError{Pinned: pinned, Presented: presented}
		}
		c.tlsVersion = cs.Version
		return nil
	}
	if !c.allowTOFU {
		return &CertMismatchError{Presented: presented}
	}
	if err := c.pins.Save(presented); err != nil {
		return &pinStoreError{err}
	}
	c.tlsVersion = cs.Version
	return nil
}

// ObservedTLSVersion returns the TLS version (tls.VersionTLS13, ...) the
// server negotiated on the last connection whose certificate was accepted, or
// 0 if there was none yet. The client offers every version from TLS 1.2 up, so
// a version below 1.3 means the server did not take TLS 1.3.
func (c *Client) ObservedTLSVersion() uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tlsVersion
}

// ObservedFingerprint returns the fingerprint of the last certificate seen,
// or "" if none yet.
func (c *Client) ObservedFingerprint() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.observed
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *APIError       `json:"error"`
}

// SetLogger makes the client log every call at debug level on l: method,
// duration and outcome, never the credential, the parameters or the result.
// Call it before the client is used.
func (c *Client) SetLogger(l *slog.Logger) { c.log = l }

// Call invokes method with params and decodes the result into result (which
// may be nil). It times out after 15 seconds and is never retried.
func (c *Client) Call(ctx context.Context, cred Credential, method string, params, result any) (err error) {
	if c.log != nil && c.log.Enabled(ctx, slog.LevelDebug) {
		start := time.Now()
		defer func() { c.logCall(ctx, method, time.Since(start), err) }()
	}
	return c.call(ctx, cred, method, params, result)
}

// logCall writes the debug line of one call. The outcome is a fixed code; an
// API error adds SoftEther's error number, never its message.
func (c *Client) logCall(ctx context.Context, method string, d time.Duration, err error) {
	attrs := []slog.Attr{slog.String("method", method), slog.Int64("duration_ms", d.Milliseconds())}
	var api *APIError
	var mm *CertMismatchError
	switch {
	case err == nil:
		attrs = append(attrs, slog.String("result", "ok"))
	case errors.As(err, &api):
		attrs = append(attrs, slog.String("result", "api_error"), slog.Int("code", api.Code))
	case errors.Is(err, ErrUnauthorized):
		attrs = append(attrs, slog.String("result", "unauthorized"))
	case errors.As(err, &mm):
		attrs = append(attrs, slog.String("result", "cert_mismatch"))
	case errors.Is(err, ErrUnreachable):
		attrs = append(attrs, slog.String("result", "unreachable"))
	default:
		attrs = append(attrs, slog.String("result", "error"))
	}
	if errors.Is(err, ErrNotSent) {
		attrs = append(attrs, slog.Bool("not_sent", true))
	}
	c.log.LogAttrs(ctx, slog.LevelDebug, "rpc call", attrs...)
}

func (c *Client) call(ctx context.Context, cred Credential, method string, params, result any) error {
	if params == nil {
		params = struct{}{}
	}
	body, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      strconv.FormatUint(c.nextID.Add(1), 10),
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return fmt.Errorf("%w: rpc: encode request: %w", ErrNotSent, err)
	}

	ctx, cancel := context.WithTimeout(ctx, timeoutFor(ctx))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: rpc: build request: %w", ErrNotSent, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(cred.Username, cred.Password) // raw UTF-8 bytes, no escaping

	// WroteRequest also runs on partial write failures. GotConn bounds the
	// uncertain phase before that callback: Do may return before its writer
	// goroutine completes. Once a connection is handed over, be conservative.
	var attempted atomic.Bool
	trace := &httptrace.ClientTrace{
		GotConn:      func(httptrace.GotConnInfo) { attempted.Store(true) },
		WroteRequest: func(httptrace.WroteRequestInfo) { attempted.Store(true) }}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := c.http.Do(req)
	if err != nil {
		classified := classifyTransportError(err)
		if !attempted.Load() {
			return fmt.Errorf("%w: %w", ErrNotSent, classified)
		}
		return classified
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("rpc: unexpected HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("%w: rpc: response too large", ErrMalformed)
	}
	var out rpcResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return fmt.Errorf("%w: rpc: decode response: %w", ErrMalformed, err)
	}
	if out.Error != nil {
		return out.Error
	}
	if result == nil {
		return nil
	}
	if len(out.Result) == 0 {
		return fmt.Errorf("%w: rpc: response has no result", ErrMalformed)
	}
	if err := json.Unmarshal(out.Result, result); err != nil {
		return fmt.Errorf("%w: rpc: decode result: %w", ErrMalformed, err)
	}
	return nil
}

// classifyTransportError maps a transport failure: certificate and pin store
// errors are returned as such, everything else is ErrUnreachable.
func classifyTransportError(err error) error {
	var mm *CertMismatchError
	if errors.As(err, &mm) {
		return mm
	}
	var pe *pinStoreError
	if errors.As(err, &pe) {
		return pe
	}
	return fmt.Errorf("%w: %w", ErrUnreachable, err)
}

// TrustServerCert performs only a TLS handshake against the host:port of
// apiURL (no HTTP request, no credentials) and saves the fingerprint of the
// presented leaf certificate in pins. If expected is not empty it must match
// (case-insensitively), otherwise a *CertMismatchError is returned and
// nothing is saved. After verification it returns the observed fingerprint,
// including when saving the pin fails. Only a nil error confirms persistence.
func TrustServerCert(ctx context.Context, apiURL string, pins PinStore, expected string) (string, error) {
	fp, err := PresentedFingerprint(ctx, apiURL)
	if err != nil {
		return "", err
	}
	if expected != "" && !strings.EqualFold(strings.TrimSpace(expected), fp) {
		return "", &CertMismatchError{Pinned: strings.ToLower(strings.TrimSpace(expected)), Presented: fp}
	}
	if err := pins.Save(fp); err != nil {
		return fp, err
	}
	return fp, nil
}

// PresentedFingerprint performs only a TLS handshake against the host:port of
// apiURL (no HTTP request, no credentials) and returns the fingerprint of the
// leaf certificate the server presents. It trusts and saves nothing: a caller
// that expects the server to change its certificate watches for the change
// with it, and then trusts the new one by its fingerprint (TrustServerCert).
// A server that does not answer is ErrUnreachable.
func PresentedFingerprint(ctx context.Context, apiURL string) (string, error) {
	u, err := url.Parse(apiURL)
	if err != nil {
		return "", fmt.Errorf("rpc: invalid URL: %w", err)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}

	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		InsecureSkipVerify: true, // trust is established by the caller, by the fingerprint
		MinVersion:         tls.VersionTLS12,
	}}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("rpc: server presented no certificate")
	}
	return Fingerprint(certs[0].Raw), nil
}
