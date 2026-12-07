// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// tlsHandshakeByte is the first byte of every TLS handshake record.
	tlsHandshakeByte = 0x16
	// maxPlainRequest bounds how much of a plain-text HTTP request is read.
	maxPlainRequest = 8 << 10
	// answerTimeout bounds writing the answer and draining what the client
	// still sends afterwards.
	answerTimeout = 2 * time.Second
)

// sniffTimeout bounds both the wait for the first byte of a connection and
// the reading of a plain-text request. It is a variable only so that tests
// can shorten it; it is read when a listener or a handler is created.
var sniffTimeout = 5 * time.Second

// SniffListener wraps inner and looks at the first byte of every connection.
// A TLS handshake (0x16) is returned by Accept with that byte put back in
// front. Anything else is handed to onPlain and never reaches Accept, so the
// HTTPS server does not even see it. onPlain does not need to close the
// connection: the listener does, after it returns.
//
// Sniffing runs in one goroutine per connection, so a client that sends
// nothing cannot hold up Accept; it is dropped after sniffTimeout.
//
// Close closes the inner listener, every connection still being sniffed or
// handled by onPlain, and waits for those goroutines. After Close, Accept
// returns net.ErrClosed.
func SniffListener(inner net.Listener, onPlain func(c net.Conn)) net.Listener {
	l := &sniffListener{
		inner:   inner,
		onPlain: onPlain,
		timeout: sniffTimeout,
		tls:     make(chan net.Conn),
		errs:    make(chan error),
		done:    make(chan struct{}),

		loopDone: make(chan struct{}),
		conns:    make(map[net.Conn]struct{}),
	}
	l.wg.Add(1)
	go l.acceptLoop()
	return l
}

type sniffListener struct {
	inner   net.Listener
	onPlain func(net.Conn)
	timeout time.Duration

	tls  chan net.Conn // sniffed TLS connections, waiting for Accept
	errs chan error    // errors of the inner Accept, waiting for Accept
	done chan struct{} // closed by Close

	loopDone chan struct{} // closed when acceptLoop has ended
	loopErr  error         // why it ended; set before loopDone is closed

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{} // connections being sniffed or in onPlain
	wg     sync.WaitGroup        // acceptLoop and one goroutine per connection
}

func (l *sniffListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.tls:
		return c, nil
	case err := <-l.errs:
		return nil, err
	case <-l.loopDone:
		// The inner listener was closed behind our back: report it, rather
		// than leaving Accept blocked forever.
		return nil, l.loopErr
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *sniffListener) Addr() net.Addr { return l.inner.Addr() }

func (l *sniffListener) Close() error {
	l.mu.Lock()
	already := l.closed
	l.closed = true
	var pending []net.Conn
	for c := range l.conns {
		pending = append(pending, c)
	}
	l.mu.Unlock()
	if already {
		l.wg.Wait()
		return nil
	}

	close(l.done)
	err := l.inner.Close()
	for _, c := range pending {
		c.Close()
	}
	l.wg.Wait()
	return err
}

// acceptLoop feeds new connections to sniffing goroutines until the inner
// listener fails for good, that is, until it is closed.
func (l *sniffListener) acceptLoop() {
	defer l.wg.Done()
	l.loopErr = net.ErrClosed
	defer close(l.loopDone)
	for {
		c, err := l.inner.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				l.loopErr = err
				return
			}
			// Hand the error to Accept (the HTTP server backs off on temporary
			// ones) and carry on; this blocks, so it cannot spin.
			select {
			case l.errs <- err:
			case <-l.done:
				return
			}
			continue
		}
		if !l.track(c) {
			c.Close()
			return
		}
		go l.sniff(c)
	}
}

// track registers c, unless the listener is closing.
func (l *sniffListener) track(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.conns[c] = struct{}{}
	l.wg.Add(1)
	return true
}

func (l *sniffListener) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
}

func (l *sniffListener) sniff(c net.Conn) {
	defer l.wg.Done()
	deadline := time.Now().Add(l.timeout)
	c.SetReadDeadline(deadline)
	var first [1]byte
	if _, err := io.ReadFull(c, first[:]); err != nil {
		l.untrack(c)
		c.Close()
		return
	}
	pc := &prefixConn{Conn: c, first: first[0], pending: true, deadline: deadline}

	if first[0] != tlsHandshakeByte {
		// The whole request must arrive by the deadline set above, counted
		// from when sniffing began; the connection carries it to onPlain.
		l.onPlain(pc)
		l.untrack(c)
		c.Close()
		return
	}

	c.SetReadDeadline(time.Time{})
	select {
	case l.tls <- pc:
		l.untrack(c)
	case <-l.done:
		l.untrack(c)
		c.Close()
	}
}

// prefixConn returns one byte already read from the connection before the
// rest of the stream.
type prefixConn struct {
	net.Conn
	first    byte
	pending  bool
	deadline time.Time // when a plain-text request must have arrived
}

// Deadline returns the time by which a plain-text request must be complete.
func (c *prefixConn) Deadline() (time.Time, bool) { return c.deadline, true }

// CloseWrite shuts down the sending side, when the connection supports it.
func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.pending && len(p) > 0 {
		c.pending = false
		p[0] = c.first
		return 1, nil
	}
	return c.Conn.Read(p)
}

// redirectToHTTPS returns the onPlain handler of the daemon: it answers GET
// and HEAD with a 308 to the same path over https, and everything else with a
// 400. listen is the configured listen address; the redirect goes to its host
// unless that is empty or a wildcard, in which case to the address the client
// connected to. The Host header of the request is never used, so the redirect
// cannot point to another host.
func redirectToHTTPS(listen string) func(net.Conn) {
	timeout := sniffTimeout
	listenHost, _, _ := net.SplitHostPort(listen)
	if ip := net.ParseIP(listenHost); ip != nil && ip.IsUnspecified() {
		listenHost = ""
	}
	return func(c net.Conn) {
		// The listener passes the deadline of the connection, counted from
		// the start of sniffing; a bare connection gets a fresh one.
		deadline := time.Now().Add(timeout)
		if d, ok := c.(interface{ Deadline() (time.Time, bool) }); ok {
			if t, set := d.Deadline(); set {
				deadline = t
			}
		}
		c.SetDeadline(deadline)

		limited := &io.LimitedReader{R: c, N: maxPlainRequest}
		rec := &errRecorder{r: limited}
		req, err := http.ReadRequest(bufio.NewReader(rec))
		if err != nil {
			// A client that went quiet or left gets nothing (the parser may
			// report that as a malformed partial line, so look at the read
			// itself); a request that is malformed or does not fit in the
			// limit gets a 400.
			var nerr net.Error
			quiet := errors.Is(rec.err, io.EOF) || errors.As(rec.err, &nerr) && nerr.Timeout()
			if !quiet || limited.N == 0 {
				writeStatus(c, "400 Bad Request", "")
			}
			return
		}
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			writeStatus(c, "400 Bad Request", "")
			return
		}

		host := listenHost
		local, port, err := net.SplitHostPort(c.LocalAddr().String())
		if err != nil {
			writeStatus(c, "400 Bad Request", "")
			return
		}
		if host == "" {
			host = local
		}
		host = strings.Replace(host, "%", "%25", 1) // IPv6 zone, RFC 6874
		location := "https://" + net.JoinHostPort(host, port) + redirectPath(req.RequestURI)
		writeStatus(c, "308 Permanent Redirect", location)
	}
}

// errRecorder remembers the error of the last failed read.
type errRecorder struct {
	r   io.Reader
	err error
}

func (e *errRecorder) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil {
		e.err = err
	}
	return n, err
}

// redirectPath returns target if it is an origin-form request target made of
// printable ASCII and not protocol-relative; otherwise "/".
func redirectPath(target string) string {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return "/"
	}
	for i := 0; i < len(target); i++ {
		if b := target[i]; b <= ' ' || b >= 0x7f {
			return "/"
		}
	}
	return target
}

// writeStatus writes an answer with an empty body, then lets the client read
// it: closing a socket that still holds unread request bytes would send a
// reset that can wipe the answer from the client's buffers, so the sending
// side is shut down and what the client still sends is discarded, within a
// short deadline of its own and a size limit.
func writeStatus(c net.Conn, status, location string) {
	c.SetDeadline(time.Now().Add(answerTimeout))
	var b strings.Builder
	b.WriteString("HTTP/1.1 " + status + "\r\n")
	if location != "" {
		b.WriteString("Location: " + location + "\r\n")
	}
	// no-store: a browser must not keep a stale redirect for this address.
	b.WriteString("Cache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	if _, err := io.WriteString(c, b.String()); err != nil {
		return
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
		io.Copy(io.Discard, io.LimitReader(c, 64<<10))
	}
}
