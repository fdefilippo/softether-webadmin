// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// flushTimeout bounds the Flush that follows a write; a variable for the
// tests.
var flushTimeout = 10 * time.Second

// writeReq says who sends a write and which RPC it is: the Flush that follows
// it uses the same credential, and a failed Flush is audited under Method.
type writeReq struct {
	R      *http.Request // the request of the write, for the audit (RemoteIP)
	Cred   rpc.Credential
	Method string // the write RPC that the closure sends
	Role   string // empty means roleServerAdmin
	// NoFlush tells that the write changes nothing of the configuration (the
	// disconnection of a TCP/IP connection): no Flush follows it.
	NoFlush bool
}

// flushConfig asks the server to write its configuration to disk now (the
// server otherwise does it every 5 minutes or at an orderly shutdown), once,
// detached from the cancellation of the browser's request. It returns the
// error of the Flush (nil when it succeeded) and records the outcome in the global "not saved"
// warning (see saveState): a failure lights it, a success that started after
// the latest failure turns it off (a Flush saves everything). A failure
// changes nothing else: the outcome of the write stays what it was.
// The caller already holds a gate mode; this must never acquire rpcGate
// itself.
func (s *Server) flushConfig(ctx context.Context, wr writeReq) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancel()
	ticket := s.saved.start()
	// IntValue is the size written, 0 when nothing changed: not an outcome.
	_, err := s.d.API.Flush(ctx, wr.Cred, rpcapi.Test{})
	if err == nil {
		s.saved.succeeded(ticket)
		s.d.Audit.Slog().Debug("configuration saved", "method", wr.Method)
		return nil
	}
	s.saved.failed(ticket)
	s.auditFlushFailed(ctx, wr)
	s.d.Audit.Slog().Warn("configuration not saved", "method", wr.Method, "err", err.Error())
	return err
}

// markUnsaved lights the global "not saved" warning, as a failed Flush taken
// now, and audits config_flush as failed under wr.Method. The certificate
// change uses it when no Flush can be sent at all.
func (s *Server) markUnsaved(ctx context.Context, wr writeReq) {
	s.saved.mark()
	s.auditFlushFailed(ctx, wr)
}

// auditFlushFailed audits config_flush as failed under wr.Method. Within a
// request wrapped by deferFlushAudit the event waits until the handler has
// returned, so that it follows the handler's own audit of the write;
// elsewhere it is written at once.
func (s *Server) auditFlushFailed(ctx context.Context, wr writeReq) {
	role := wr.Role
	if role == "" {
		role = roleServerAdmin
	}
	e := audit.Event{Action: "config_flush", Role: role, Method: wr.Method, Result: "failed"}
	if wr.R == nil {
		s.d.Audit.Log(ctx, e)
		return
	}
	if p, ok := wr.R.Context().Value(pendingAuditKey{}).(*pendingAudit); ok {
		e.RemoteIP = ClientIP(wr.R)
		p.add(e)
		return
	}
	s.audit(wr.R, e)
}

type pendingAuditKey struct{}

// pendingAudit holds the config_flush events of one request until its
// handler returns.
type pendingAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (p *pendingAudit) add(e audit.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, e)
}

func (p *pendingAudit) take() []audit.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	events := p.events
	p.events = nil
	return events
}

// deferFlushAudit writes the config_flush events of a request after its
// handler has returned, whatever the path it returned by: the handler audits
// the write itself only after the Flush that follows it.
func (s *Server) deferFlushAudit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := &pendingAudit{}
		r = r.WithContext(context.WithValue(r.Context(), pendingAuditKey{}, p))
		defer func() {
			ctx := context.WithoutCancel(r.Context())
			for _, e := range p.take() {
				s.d.Audit.Log(ctx, e)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// unsaved reports whether the global warning is on: the server may hold
// changes made by the panel that are not on disk yet.
func (s *Server) unsaved() bool { return s.saved.unsaved() }

// saveFailedParam=saveFailedValue in the query of a page says that the
// "Save now" that led back to it failed: the warning then says so.
const (
	saveFailedParam = "flush"
	saveFailedValue = "failed"
)

// configFlush serves the "Save now" button of the global warning: one Flush
// with the session's credential, under the shared RPC gate, then back to the
// page the user was on. A success turns the warning off. A failure keeps it,
// is audited like any other (config_flush, Method "Flush") and is handled
// like the failure of any other action: a credential that no longer works
// ends the session, an unreachable server or a certificate mismatch lead to
// their pages, anything else leads back with a notice.
func (s *Server) configFlush(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	// saveNowBack yields a local path that safeNext keeps as it is, so it
	// parses; saveBack drops its one-shot parameters (an old notice).
	u, _ := url.Parse(saveNowBack(r.PostFormValue("back")))
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		return s.flushConfig(ctx, writeReq{R: r, Cred: sess.Cred, Method: "Flush"})
	})
	if err == nil {
		s.redirect(w, r, saveNowBack(saveBack(u)))
		return
	}
	var mm *rpc.CertMismatchError
	if errors.Is(err, rpc.ErrUnauthorized) || errors.Is(err, rpc.ErrUnreachable) || errors.As(err, &mm) {
		s.failRPC(w, r, sess, "Flush", callError(gen, err))
		return
	}
	v := *u // keeps the escaped path (RawPath), see saveBack
	q := v.Query()
	dropOneShot(q)
	q.Set(saveFailedParam, saveFailedValue)
	v.RawQuery = q.Encode()
	s.redirect(w, r, saveNowBack(v.RequestURI()))
}

// saveNowBack is the local page that the "Save now" button leads back to:
// back itself when it is a same-site path that safeNext keeps as it is,
// otherwise the dashboard. configFlush applies it both to the posted value
// and, again, to the final target of its redirect.
func saveNowBack(back string) string {
	if safeNext(back) != back || back == "/" || back == "/config/flush" {
		return "/dashboard"
	}
	return back
}
