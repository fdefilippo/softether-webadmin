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
	m := l.mutex(key)
	m.Lock()
	return m.Unlock
}

// mutex is the mutex of key, made on first use.
func (l *ObjectLocks) mutex(key string) *sync.Mutex {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locks == nil {
		l.locks = make(map[string]*sync.Mutex)
	}
	m := l.locks[key]
	if m == nil {
		m = &sync.Mutex{}
		l.locks[key] = m
	}
	return m
}

// TryLock is Lock that does not wait: it takes the lock of key and returns
// its release function, or reports false at once if another holder has it.
func (l *ObjectLocks) TryLock(key string) (unlock func(), ok bool) {
	m := l.mutex(key)
	if !m.TryLock() {
		return nil, false
	}
	return m.Unlock, true
}
