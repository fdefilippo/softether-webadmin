// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package logsink

import "io"

type tee []io.Writer

// Tee returns a writer that writes to all of ws, whether or not one fails,
// and returns the first error. It always reports len(p) bytes written: each
// writer is given all of p.
func Tee(ws ...io.Writer) io.Writer { return tee(ws) }

func (t tee) Write(p []byte) (int, error) {
	var first error
	for _, w := range t {
		n, err := w.Write(p)
		if err == nil && n < len(p) {
			err = io.ErrShortWrite
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return len(p), first
}
