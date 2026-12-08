// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package logsink

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"unicode/utf8"
)

// EventSink is where EventWriter sends its messages; *eventlog.Log from
// golang.org/x/sys/windows/svc/eventlog satisfies it.
type EventSink interface {
	Info(eid uint32, msg string) error
	Warning(eid uint32, msg string) error
	Error(eid uint32, msg string) error
}

// eventID is the event ID of every message the daemon writes.
const eventID = 1

// hiddenToken replaces the value of a "token" key: the setup token must stay
// out of the Event Log, which other accounts can read. The installer does not
// put the program on the PATH, so the command names it in full (the default
// install folder, as on the last page of the installer).
const hiddenToken = `(hidden: run "%ProgramFiles%\softether-webadmin\softether-webadmin.exe" setup-token from an elevated Command Prompt)`

// maxEventText is the longest text sent to the Event Log, in UTF-16 units
// as Windows counts them: ReportEvent takes about 31,839 characters per
// string. A longer text is cut there, on a character boundary, and ends
// with truncatedMark.
const maxEventText = 31000

// truncatedMark ends a text cut to maxEventText.
const truncatedMark = " …(truncated)"

type eventWriter struct{ s EventSink }

// NewEventWriter returns a writer that takes the JSON lines of the audit
// package and sends each to s: DEBUG and INFO as Info, WARN as Warning,
// ERROR as Error, with event ID 1. The text is the msg (formatted with
// fmt.Sprint if it is not a string) followed by the other keys as
// " key=value" in alphabetical order; numbers keep all their digits. The
// value of a key named "token", at any depth, is replaced by a hint to use
// the setup-token command. A line that is not JSON goes to Info as it is.
// A text longer than maxEventText is truncated, after the redaction.
func NewEventWriter(s EventSink) io.Writer { return eventWriter{s} }

func (w eventWriter) Write(p []byte) (int, error) {
	var first error
	for _, line := range bytes.Split(p, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if err := w.send(line); err != nil && first == nil {
			first = err
		}
	}
	return len(p), first
}

// decodeLine decodes line, a JSON object alone, with numbers kept as
// json.Number: a float64 would round integers above 2^53. ok is false if
// line is anything else.
func decodeLine(line []byte) (m map[string]any, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false // something after the object
	}
	return m, true
}

func (w eventWriter) send(line []byte) error {
	m, ok := decodeLine(line)
	if !ok {
		return w.s.Info(eventID, truncate(string(line)))
	}
	var lvl slog.Level
	if s, _ := m["level"].(string); s != "" {
		if err := lvl.UnmarshalText([]byte(s)); err != nil {
			lvl = slog.LevelInfo
		}
	}
	redact(m) // first: a msg that is not a string may hold a token too
	var msg string
	switch v := m["msg"].(type) {
	case nil:
	case string:
		msg = v
	default:
		msg = fmt.Sprint(v)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		switch k {
		case "time", "level", "msg":
		default:
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(msg)
	for _, k := range keys {
		b.WriteByte(' ')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(format(m[k]))
	}
	text := truncate(b.String())
	switch {
	case lvl >= slog.LevelError:
		return w.s.Error(eventID, text)
	case lvl >= slog.LevelWarn:
		return w.s.Warning(eventID, text)
	default:
		return w.s.Info(eventID, text)
	}
}

// truncate returns s as it is if it holds at most maxEventText UTF-16
// units, otherwise its longest prefix of whole characters within that limit
// followed by truncatedMark.
func truncate(s string) string {
	units := 0
	for i, r := range s {
		n := 1
		if r > 0xFFFF && r <= utf8.MaxRune {
			n = 2 // a surrogate pair
		}
		if units+n > maxEventText {
			return s[:i] + truncatedMark
		}
		units += n
	}
	return s
}

// redact replaces the value of every "token" key, in nested groups and in
// arrays of them too.
func redact(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if k == "token" {
				x[k] = hiddenToken
			} else {
				redact(e)
			}
		}
	case []any:
		for _, e := range x {
			redact(e)
		}
	}
}

func format(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}
