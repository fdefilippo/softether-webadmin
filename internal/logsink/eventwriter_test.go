// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package logsink

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
)

type call struct {
	level string
	eid   uint32
	msg   string
}

type fakeSink struct {
	mu    sync.Mutex
	calls []call
}

func (f *fakeSink) add(l string, eid uint32, msg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{l, eid, msg})
	return nil
}
func (f *fakeSink) Info(eid uint32, msg string) error    { return f.add("info", eid, msg) }
func (f *fakeSink) Warning(eid uint32, msg string) error { return f.add("warning", eid, msg) }
func (f *fakeSink) Error(eid uint32, msg string) error   { return f.add("error", eid, msg) }

func TestEventWriterRedactsToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "log")
	r, err := NewRotating(path, 1<<20, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	fake := &fakeSink{}
	a := audit.NewWithLevel(Tee(r, NewEventWriter(fake)), slog.LevelInfo)
	a.Always().Warn("setup token generated", "token", "SECRET123")

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "SECRET123") {
		t.Fatalf("file lacks the token: %q", b)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("calls = %v", fake.calls)
	}
	c := fake.calls[0]
	if c.level != "warning" || c.eid != 1 ||
		!strings.Contains(c.msg, "setup token generated") || !strings.Contains(c.msg, "token=(hidden:") {
		t.Fatalf("call = %+v", c)
	}
	// The program is not on the PATH: the hint names it in full.
	if want := `"%ProgramFiles%\softether-webadmin\softether-webadmin.exe" setup-token`; !strings.Contains(c.msg, want) {
		t.Errorf("hint %q lacks the full command %s", c.msg, want)
	}
	for _, c := range fake.calls {
		if strings.Contains(c.msg, "SECRET123") {
			t.Fatalf("token leaked: %q", c.msg)
		}
	}
}

func TestEventWriterRedactsNestedToken(t *testing.T) {
	fake := &fakeSink{}
	w := NewEventWriter(fake)
	line := `{"time":"t","level":"INFO","msg":"m","g":{"token":"SECRET123","a":1}}` + "\n"
	if n, err := w.Write([]byte(line)); err != nil || n != len(line) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if len(fake.calls) != 1 || strings.Contains(fake.calls[0].msg, "SECRET123") {
		t.Fatalf("calls = %+v", fake.calls)
	}
}

func TestEventWriterRedactsTokenInArray(t *testing.T) {
	fake := &fakeSink{}
	line := `{"level":"WARN","msg":"m","items":[{"id":1},{"token":"SECRET123"},[{"token":"SECRET456"}]]}`
	if _, err := NewEventWriter(fake).Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("calls = %+v", fake.calls)
	}
	msg := fake.calls[0].msg
	if strings.Contains(msg, "SECRET") || strings.Count(msg, `"token":"(hidden:`) != 2 {
		t.Errorf("msg = %q, want both tokens hidden", msg)
	}
}

// One Write may carry several JSON lines: each becomes its own event, with
// its own level; blank lines and CRLF endings are ignored.
func TestEventWriterSeveralLines(t *testing.T) {
	fake := &fakeSink{}
	p := `{"level":"INFO","msg":"one"}` + "\n\n" +
		`{"level":"ERROR","msg":"two","k":"v"}` + "\r\n" +
		`{"level":"WARN","msg":"three","token":"SECRET123"}` + "\n"
	if n, err := NewEventWriter(fake).Write([]byte(p)); err != nil || n != len(p) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(p))
	}
	want := []call{
		{"info", 1, "one"},
		{"error", 1, "two k=v"},
		{"warning", 1, "three token=" + hiddenToken},
	}
	if len(fake.calls) != len(want) {
		t.Fatalf("calls = %+v", fake.calls)
	}
	for i := range want {
		if fake.calls[i] != want[i] {
			t.Errorf("call %d = %+v, want %+v", i, fake.calls[i], want[i])
		}
	}
}

// A msg that is not a string is formatted, not dropped; a token inside it
// is still hidden. Integers above 2^53 keep all their digits.
func TestEventWriterFormatting(t *testing.T) {
	fake := &fakeSink{}
	w := NewEventWriter(fake)
	for _, line := range []string{
		`{"level":"INFO","msg":42}`,
		`{"level":"INFO","msg":true}`,
		`{"level":"INFO","msg":{"token":"SECRET123"}}`,
		`{"level":"INFO","msg":"big","n":9007199254740993,"g":{"m":12345678901234567890},"f":1.5}`,
		`{"level":"INFO"}`,
		`{"level":"INFO","msg":"m"} trailing`,
	} {
		if _, err := w.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"42",
		"true",
		"map[token:" + hiddenToken + "]",
		`big f=1.5 g={"m":12345678901234567890} n=9007199254740993`,
		"",
		`{"level":"INFO","msg":"m"} trailing`, // not one JSON object: as it is
	}
	if len(fake.calls) != len(want) {
		t.Fatalf("calls = %+v", fake.calls)
	}
	for i := range want {
		if fake.calls[i].msg != want[i] {
			t.Errorf("call %d = %q, want %q", i, fake.calls[i].msg, want[i])
		}
	}
}

// A text over the Event Log limit is cut to maxEventText UTF-16 units, on a
// character boundary, with a mark; the token stays hidden.
func TestEventWriterTruncates(t *testing.T) {
	fake := &fakeSink{}
	w := NewEventWriter(fake)
	long := strings.Repeat("x", 40000)
	line := `{"level":"WARN","msg":"` + long + `","token":"SECRET123"}`
	if _, err := w.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	// Characters outside the BMP count twice: a surrogate pair each.
	wide := strings.Repeat("😀", 20000)
	if _, err := w.Write([]byte("plain " + wide)); err != nil {
		t.Fatal(err)
	}
	short := `{"level":"INFO","msg":"` + strings.Repeat("y", maxEventText) + `"}`
	if _, err := w.Write([]byte(short)); err != nil {
		t.Fatal(err)
	}
	if len(fake.calls) != 3 {
		t.Fatalf("%d calls", len(fake.calls))
	}
	for i, c := range fake.calls[:2] {
		if !strings.HasSuffix(c.msg, truncatedMark) {
			t.Errorf("call %d: no truncation mark", i)
		}
		body := strings.TrimSuffix(c.msg, truncatedMark)
		if n := len(utf16.Encode([]rune(body))); n > maxEventText || n < maxEventText-1 {
			t.Errorf("call %d: %d UTF-16 units before the mark, want %d (or one less)", i, n, maxEventText)
		}
		if !utf8.ValidString(c.msg) {
			t.Errorf("call %d: a character was cut", i)
		}
		if strings.Contains(c.msg, "SECRET123") {
			t.Errorf("call %d: token leaked", i)
		}
	}
	if c := fake.calls[0]; c.level != "warning" || !strings.HasPrefix(c.msg, "xxx") {
		t.Errorf("call 0 = %.40q (level %s)", c.msg, c.level)
	}
	if c := fake.calls[2]; c.msg != strings.Repeat("y", maxEventText) {
		t.Errorf("text of exactly %d characters changed (%d bytes)", maxEventText, len(c.msg))
	}
}

func TestEventWriterLevels(t *testing.T) {
	fake := &fakeSink{}
	a := audit.NewWithLevel(NewEventWriter(fake), slog.LevelDebug)
	a.Slog().Info("i")
	a.Slog().Warn("w", "b", 2, "a", "x y")
	a.Slog().Error("e")
	a.Slog().Debug("d")
	w := NewEventWriter(fake)
	if _, err := w.Write([]byte("plain text\n")); err != nil {
		t.Fatal(err)
	}

	want := []call{
		{"info", 1, "i"},
		{"warning", 1, "w a=x y b=2"},
		{"error", 1, "e"},
		{"info", 1, "d"},
		{"info", 1, "plain text"},
	}
	if len(fake.calls) != len(want) {
		t.Fatalf("calls = %+v", fake.calls)
	}
	for i := range want {
		if fake.calls[i] != want[i] {
			t.Errorf("call %d = %+v, want %+v", i, fake.calls[i], want[i])
		}
	}
}
