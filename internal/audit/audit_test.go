// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestLogWritesJSONWithFixedFields(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.Log(context.Background(), Event{
		Action: "login_failed", Role: "server_admin", Hub: "DEFAULT",
		RemoteIP: "192.0.2.7", Method: "Test", Result: "unauthorized",
	})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, buf.String())
	}
	for k, want := range map[string]string{
		"action": "login_failed", "role": "server_admin", "hub": "DEFAULT",
		"remote_ip": "192.0.2.7", "method": "Test", "result": "unauthorized",
	} {
		if m[k] != want {
			t.Errorf("%s = %v, want %q", k, m[k], want)
		}
	}
}

func TestLogObjectAndDetail(t *testing.T) {
	var buf bytes.Buffer
	New(&buf).Log(context.Background(), Event{Action: "cascade_saved", Hub: "DEFAULT", Object: "to-milan", Detail: "proxy", Result: "ok"})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, buf.String())
	}
	if m["object"] != "to-milan" || m["detail"] != "proxy" || m["hub"] != "DEFAULT" {
		t.Errorf("object/detail/hub: %v", m)
	}
	buf.Reset()
	New(&buf).Log(context.Background(), Event{Action: "logout"})
	for _, k := range []string{`"object"`, `"detail"`} {
		if strings.Contains(buf.String(), k) {
			t.Errorf("empty field %s present: %s", k, buf.String())
		}
	}
}

func TestLogOmitsEmptyFields(t *testing.T) {
	var buf bytes.Buffer
	New(&buf).Log(context.Background(), Event{Action: "logout"})
	s := buf.String()
	for _, k := range []string{`"hub"`, `"method"`, `"role"`, `"remote_ip"`, `"result"`} {
		if strings.Contains(s, k) {
			t.Errorf("empty field %s present: %s", k, s)
		}
	}
}

func TestNilLoggerIsNoop(t *testing.T) {
	var l *Logger
	l.Log(context.Background(), Event{Action: "x"})
	l.Slog().Error("x") // must not panic
}

func TestSlogSharesStream(t *testing.T) {
	var buf bytes.Buffer
	New(&buf).Slog().Error("template error", "page", "dashboard")
	if !strings.Contains(buf.String(), `"page":"dashboard"`) {
		t.Fatalf("got %s", buf.String())
	}
}

// The level only filters operational messages: audit events are always
// written, even at the error level.
func TestLevelFiltersOperationalNotAudit(t *testing.T) {
	var buf bytes.Buffer
	l := NewWithLevel(&buf, slog.LevelError)
	l.Log(context.Background(), Event{Action: "login_failed"})
	l.Slog().Info("probe ok")
	l.Slog().Warn("adminip unreadable")
	l.Slog().Error("rpc call failed")
	s := buf.String()
	if !strings.Contains(s, `"action":"login_failed"`) {
		t.Errorf("audit event dropped at level error:\n%s", s)
	}
	if strings.Contains(s, "probe ok") || strings.Contains(s, "adminip unreadable") {
		t.Errorf("operational message below the level written:\n%s", s)
	}
	if !strings.Contains(s, "rpc call failed") {
		t.Errorf("error message missing:\n%s", s)
	}

	buf.Reset()
	d := NewWithLevel(&buf, slog.LevelDebug)
	d.Slog().Debug("rpc call", "method", "Test")
	if !strings.Contains(buf.String(), `"msg":"rpc call"`) {
		t.Errorf("debug message missing at level debug:\n%s", buf.String())
	}
	buf.Reset()
	New(&buf).Slog().Debug("rpc call")
	if buf.Len() != 0 {
		t.Errorf("New logs debug messages: %s", buf.String())
	}
}

func TestLogAddress(t *testing.T) {
	var buf bytes.Buffer
	New(&buf).Log(context.Background(), Event{Action: "l3_interface_added", Address: "10.1.0.1/24"})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, buf.String())
	}
	if m["address"] != "10.1.0.1/24" {
		t.Errorf("address = %v, want 10.1.0.1/24", m["address"])
	}
	buf.Reset()
	New(&buf).Log(context.Background(), Event{Action: "logout"})
	if strings.Contains(buf.String(), `"address"`) {
		t.Errorf("empty address present: %s", buf.String())
	}
}
