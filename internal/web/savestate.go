// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import "sync"

// saveState is the global "not saved" warning, kept right when Flushes of
// different sessions overlap. Every Flush takes a ticket when it starts; its
// outcome is recorded under that ticket. A Flush saves everything the server
// held when it ran, so the warning is on while the latest failure started
// after the latest success: a success that started before a failure (and
// ends after it) does not turn the warning off, and a failure that started
// before a success (and ends after it) does not turn it on.
type saveState struct {
	mu          sync.Mutex
	next        uint64 // the last ticket handed out
	lastFailure uint64 // the highest ticket of a failure, 0 for none
	lastSuccess uint64 // the highest ticket of a success, 0 for none
}

// start hands out the ticket of a Flush that is about to be sent.
func (st *saveState) start() uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.next++
	return st.next
}

// succeeded records that the Flush with ticket t succeeded.
func (st *saveState) succeeded(t uint64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastSuccess = max(st.lastSuccess, t)
}

// failed records that the Flush with ticket t failed.
func (st *saveState) failed(t uint64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastFailure = max(st.lastFailure, t)
}

// mark records a failure taken now: changes are known not to be on disk and
// no Flush could be sent for them.
func (st *saveState) mark() { st.failed(st.start()) }

// unsaved reports whether the warning is on.
func (st *saveState) unsaved() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.lastFailure > st.lastSuccess
}
