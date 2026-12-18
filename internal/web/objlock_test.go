// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"sync/atomic"
	"testing"
	"time"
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

func TestObjectLocksTryLock(t *testing.T) {
	var l ObjectLocks
	unlock, ok := l.TryLock("x")
	if !ok || unlock == nil {
		t.Fatal("a free key was busy")
	}
	if _, ok := l.TryLock("x"); ok {
		t.Fatal("a held key was free")
	}
	// Independent keys do not see each other.
	other, ok := l.TryLock("y")
	if !ok {
		t.Fatal("another key was busy")
	}
	other()
	unlock()
	again, ok := l.TryLock("x")
	if !ok {
		t.Fatal("a released key was busy")
	}
	// Lock waits for a key TryLock holds, and TryLock finds a key Lock holds busy.
	got := make(chan struct{})
	go func() { v := l.Lock("x"); close(got); v() }()
	select {
	case <-got:
		t.Fatal("Lock did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	again()
	await(t, got)
	held := l.Lock("z")
	if _, ok := l.TryLock("z"); ok {
		t.Error("a key held by Lock was free")
	}
	held()
}
