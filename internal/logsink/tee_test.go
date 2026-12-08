// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package logsink

import (
	"bytes"
	"errors"
	"testing"
)

type failWriter struct{}

func (failWriter) Write(p []byte) (int, error) { return 0, errors.New("boom") }

func TestTeeWritesAllOnError(t *testing.T) {
	var b bytes.Buffer
	n, err := Tee(failWriter{}, &b).Write([]byte("hello"))
	if err == nil || err.Error() != "boom" {
		t.Fatalf("err = %v", err)
	}
	if n != 5 {
		t.Errorf("n = %d", n)
	}
	if b.String() != "hello" {
		t.Fatalf("second writer got %q", b.String())
	}
}

func TestTeeAllOK(t *testing.T) {
	var a, b bytes.Buffer
	n, err := Tee(&a, &b).Write([]byte("hi"))
	if err != nil || n != 2 || a.String() != "hi" || b.String() != "hi" {
		t.Fatalf("n=%d err=%v a=%q b=%q", n, err, a.String(), b.String())
	}
}
