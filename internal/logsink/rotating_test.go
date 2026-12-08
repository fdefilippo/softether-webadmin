// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package logsink

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/securefs"
)

// mustWrite writes p to r and fails the test on an error or a short write.
func mustWrite(t *testing.T, r *Rotating, p string) {
	t.Helper()
	if n, err := r.Write([]byte(p)); err != nil || n != len(p) {
		t.Fatalf("Write(%q) = %d, %v", p, n, err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRotatingRotates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "log")
	r, err := NewRotating(path, 100, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		line := []byte(strings.Repeat(string(rune('a'+i)), 29) + "\n")
		if n, err := r.Write(line); err != nil || n != 30 {
			t.Fatalf("write %d: %d %v", i, n, err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if len(names) != 3 {
		t.Fatalf("files = %v, want log, log.1, log.2", names)
	}
	want := map[string]string{
		"log":   "j",
		"log.1": "ghi",
		"log.2": "def",
	}
	for name, letters := range want {
		got := readFile(t, filepath.Join(dir, name))
		if len(got) > 100 {
			t.Errorf("%s is %d bytes", name, len(got))
		}
		var exp string
		for _, c := range letters {
			exp += strings.Repeat(string(c), 29) + "\n"
		}
		if got != exp {
			t.Errorf("%s = %q, want %q", name, got, exp)
		}
	}
}

func TestRotatingAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "log")
	r, err := NewRotating(path, 1000, 3)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, r, "one\n")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = NewRotating(path, 1000, 3)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, r, "two\n")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, path); got != "one\ntwo\n" {
		t.Fatalf("got %q", got)
	}
}

func TestRotatingCreatesParent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a", "b", "log")
	r, err := NewRotating(path, 1000, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	mustWrite(t, r, "x\n")
	if got := readFile(t, path); got != "x\n" {
		t.Fatalf("got %q", got)
	}
}

func TestRotatingKeepsWritingWhenRotationFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "log")
	// Closed, as NewRotating would make it (an open one would be refused on
	// Windows).
	if _, err := securefs.MkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	// log.1 is a non-empty directory: renaming the file onto it fails.
	if err := os.MkdirAll(filepath.Join(dir, "log.1", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := NewRotating(path, 50, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	line := strings.Repeat("z", 29) + "\n"
	for i := 0; i < 5; i++ {
		if _, err := r.Write([]byte(line)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if got := readFile(t, path); got != strings.Repeat(line, 5) {
		t.Fatalf("log = %q", got)
	}
	// Once the obstacle is gone, the next write rotates.
	if err := os.RemoveAll(filepath.Join(dir, "log.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Write([]byte("last\n")); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, path); got != "last\n" {
		t.Fatalf("log = %q", got)
	}
	if got := readFile(t, path+".1"); got != strings.Repeat(line, 5) {
		t.Fatalf("log.1 = %q", got)
	}
}

func TestRotatingSingleFileTruncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "log")
	r, err := NewRotating(path, 50, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	line := strings.Repeat("z", 29) + "\n"
	mustWrite(t, r, line)
	mustWrite(t, r, line)
	if got := readFile(t, path); got != line {
		t.Fatalf("log = %q", got)
	}
}

func TestRotatingConcurrent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "log")
	r, err := NewRotating(path, 500, 4)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if _, err := r.Write([]byte(strings.Repeat("q", 19) + "\n")); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		got := readFile(t, filepath.Join(dir, e.Name()))
		if len(got) > 500 || strings.Trim(got, "q\n") != "" || len(got)%20 != 0 {
			t.Errorf("%s: %d bytes, bad content", e.Name(), len(got))
		}
	}
	if len(ents) > 4 {
		t.Errorf("%d files", len(ents))
	}
}

// After Close, Write fails with os.ErrClosed and does not reopen the file.
func TestRotatingWriteAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "log")
	r, err := NewRotating(path, 1000, 3)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, r, "before\n")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	n, err := r.Write([]byte("after\n"))
	if !errors.Is(err, os.ErrClosed) || n != 0 {
		t.Errorf("Write after Close = %d, %v; want 0, os.ErrClosed", n, err)
	}
	if got := readFile(t, path); got != "before\n" {
		t.Errorf("log = %q, want only what was written before Close", got)
	}
	if err := r.Close(); err != nil {
		t.Errorf("second Close = %v, want nil", err)
	}
	if r.f != nil {
		t.Error("file reopened after Close")
	}
}

// With maxBytes <= 0 the file is never rotated.
func TestRotatingNoLimit(t *testing.T) {
	for _, max := range []int64{0, -1} {
		dir := filepath.Join(t.TempDir(), "logs")
		path := filepath.Join(dir, "log")
		r, err := NewRotating(path, max, 3)
		if err != nil {
			t.Fatal(err)
		}
		line := strings.Repeat("n", 99) + "\n"
		for i := 0; i < 20; i++ {
			mustWrite(t, r, line)
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, path); got != strings.Repeat(line, 20) {
			t.Errorf("maxBytes %d: log is %d bytes, want all %d", max, len(got), 20*len(line))
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 1 {
			t.Errorf("maxBytes %d: %d files, want 1", max, len(ents))
		}
	}
}

// A log folder removed while the file is closed (a failed reopen) is
// recreated by the next Write.
func TestRotatingRecreatesFolderOnReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "log")
	r, err := NewRotating(path, 1000, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	mustWrite(t, r, "one\n")
	// The state a failed reopen leaves: no open file.
	r.mu.Lock()
	r.f.Close()
	r.f = nil
	r.mu.Unlock()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, r, "two\n")
	if got := readFile(t, path); got != "two\n" {
		t.Errorf("log = %q, want the folder recreated with the new line", got)
	}
}

// A log folder removed while the file is open (possible on Unix only:
// Windows does not remove a folder with an open file) is recreated at the
// next rotation.
func TestRotatingRecreatesFolderOnRotation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not remove a folder holding an open file")
	}
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "log")
	r, err := NewRotating(path, 50, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	line := strings.Repeat("r", 29) + "\n"
	mustWrite(t, r, line)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, r, line) // rotates: the folder is gone
	if got := readFile(t, path); got != line {
		t.Errorf("log = %q, want the folder recreated with the new line", got)
	}
}
