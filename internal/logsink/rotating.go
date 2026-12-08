// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package logsink holds the writers behind the daemon's log: a size-rotated
// file, a Tee over several writers, and an adapter that feeds the audit JSON
// lines to the Windows Event Log without the setup token.
package logsink

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/fdefilippo/softether-webadmin/internal/securefs"
)

// Defaults for the daemon's log file.
const (
	LogMaxBytes = 10 << 20
	LogFiles    = 5
)

// Rotating is an append-only log file that is rotated by size: path.1 is the
// previous file, path.2 the one before, up to files files in all. It is safe
// for concurrent use.
type Rotating struct {
	path     string
	maxBytes int64
	files    int

	mu     sync.Mutex
	f      *os.File
	size   int64
	closed bool
}

// NewRotating opens path for appending (creating its directory with
// securefs.MkdirAll) and returns the writer. A Write that would take a
// non-empty file past maxBytes first rotates; with maxBytes <= 0 the file is
// never rotated. files is the number of files kept, the current one
// included.
func NewRotating(path string, maxBytes int64, files int) (*Rotating, error) {
	if files < 1 {
		files = 1
	}
	r := &Rotating{path: path, maxBytes: maxBytes, files: files}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

// open opens the file for appending. Its directory is created first, with
// securefs.MkdirAll, every time: after a rotation or a failure the folder
// may have been removed since the last open, and is then recreated, closed.
// restricted is ignored, as by the other callers under serve: the daemon
// creates the log directory itself before NewRotating (openLogOutput) and
// reports a restriction there.
func (r *Rotating) open() error {
	if _, err := securefs.MkdirAll(filepath.Dir(r.path)); err != nil {
		return fmt.Errorf("log directory: %w", err)
	}
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	r.f, r.size = f, st.Size()
	return nil
}

// Write appends p to the current file, rotating first if it would grow past
// the limit. p is never split across two files. A failed rotation is not an
// error for the caller: logging goes on in the current file and the next
// Write tries again. After Close, Write returns os.ErrClosed and does not
// reopen the file.
func (r *Rotating) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, os.ErrClosed
	}
	if r.f != nil && r.maxBytes > 0 && r.size > 0 && r.size+int64(len(p)) > r.maxBytes {
		r.rotate()
	}
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// rotate shifts path.(n-1) to path.n ... path to path.1 and reopens path.
// On any failure it stops, reopens the current file and leaves the rest to a
// later attempt. The caller holds r.mu.
func (r *Rotating) rotate() {
	// The file must be closed to be renamed on Windows.
	r.f.Close()
	r.f = nil
	if r.files <= 1 {
		os.Remove(r.path)
	} else {
		for i := r.files - 1; i >= 1; i-- {
			from := r.path
			if i > 1 {
				from = fmt.Sprintf("%s.%d", r.path, i-1)
			}
			err := os.Rename(from, fmt.Sprintf("%s.%d", r.path, i))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				break
			}
		}
	}
	// Reopen whatever the outcome: either the new empty file or, if a rename
	// failed, the old one (appended to, to retry on the next Write). If even
	// this fails, Write tries again.
	if err := r.open(); err != nil {
		r.f = nil
	}
}

// Close closes the file; any later Write fails with os.ErrClosed. Closing
// again does nothing.
func (r *Rotating) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
