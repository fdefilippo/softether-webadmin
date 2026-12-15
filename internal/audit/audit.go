// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package audit writes the security-relevant events of the web admin as JSON
// lines through log/slog. An Event has a fixed set of short fields and no
// free-form attributes, so a password, token or session ID cannot be logged
// by accident through it.
package audit

import (
	"context"
	"io"
	"log/slog"
)

// Event is one audit record. Empty fields are omitted.
type Event struct {
	Action   string // e.g. login_failed, setup_completed
	Role     string // e.g. server_admin
	Hub      string // virtual Hub concerned, if any
	Object   string // name of the object acted on (a cascade connection; the new name for cascade_renamed), if any
	Detail   string // qualifier from a closed set (the tab saved) or a public identifier (a certificate fingerprint), never a value
	Address  string // canonical network address of the object (ip/n; net/n via gateway metric m), rebuilt from parsed values, never raw input
	RemoteIP string // client address
	Method   string // JSON-RPC method involved, if any
	Result   string // short outcome code, never free text from the user
}

// Logger writes audit events. A nil *Logger is valid and discards everything.
type Logger struct {
	l   *slog.Logger // audit events: always written
	ops *slog.Logger // operational messages: filtered by level
}

// New returns a Logger writing JSON lines to w (os.Stderr in production),
// with operational messages from the info level up.
func New(w io.Writer) *Logger { return NewWithLevel(w, slog.LevelInfo) }

// NewWithLevel is New with operational messages from level up. Audit events
// are written whatever the level. Both streams write to w, one Write per
// line: w must be safe for concurrent use (the daemon wraps stderr in a
// mutex).
func NewWithLevel(w io.Writer, level slog.Leveler) *Logger {
	return &Logger{
		l:   slog.New(slog.NewJSONHandler(w, nil)),
		ops: slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})),
	}
}

// Log records e.
func (l *Logger) Log(ctx context.Context, e Event) {
	if l == nil {
		return
	}
	attrs := make([]slog.Attr, 0, 8)
	add := func(k, v string) {
		if v != "" {
			attrs = append(attrs, slog.String(k, v))
		}
	}
	add("action", e.Action)
	add("role", e.Role)
	add("hub", e.Hub)
	add("object", e.Object)
	add("detail", e.Detail)
	add("address", e.Address)
	add("remote_ip", e.RemoteIP)
	add("method", e.Method)
	add("result", e.Result)
	l.l.LogAttrs(ctx, slog.LevelInfo, "audit", attrs...)
}

// Always returns a logger whose messages are written whatever the level, like
// audit events: for what the operator needs in the journal in any case (the
// setup token, the adminip.txt warning at start-up, the listening address and
// certificate). On a nil Logger it discards everything.
func (l *Logger) Always() *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l.l
}

// Slog returns the logger for operational messages (template errors, probe
// failures, debug traces) that share the audit stream, filtered by the level
// given to NewWithLevel. Callers must never put passwords, tokens or form
// values in its attributes. On a nil Logger it returns a logger that discards
// everything.
func (l *Logger) Slog() *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l.ops
}
