// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"sync/atomic"
	"testing"
)

func TestObjectLocksSerializeSameKey(t *testing.T) {
	var l ObjectLocks
	u := l.Lock("x")
	var active atomic.Int32
	active.Add(1)
	same := make(chan struct{})
	other := make(chan struct{})
	go func() {
		v := l.Lock("x")
		if active.Add(1) != 1 {
			t.Error("overlap")
		}
		active.Add(-1)
		v()
		close(same)
	}()
	go func() { v := l.Lock("y"); v(); close(other) }()
	await(t, other)
	select {
	case <-same:
		t.Fatal("escaped")
	default:
	}
	active.Add(-1)
	u()
	await(t, same)
}
