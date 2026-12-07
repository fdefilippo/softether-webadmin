// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import "sync"

// ObjectLocks serializes changes to an object, while independent objects proceed.
// Keys are a bounded set of administration objects and are retained for reuse.
type ObjectLocks struct {
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func (l *ObjectLocks) Lock(key string) func() {
	l.mu.Lock()
	if l.locks == nil {
		l.locks = make(map[string]*sync.Mutex)
	}
	m := l.locks[key]
	if m == nil {
		m = &sync.Mutex{}
		l.locks[key] = m
	}
	l.mu.Unlock()
	m.Lock()
	return m.Unlock
}
