// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import "testing"

// A successful Flush that started before another session's write must not
// turn off the warning lit by that session's later, failed Flush: the
// success did not save the second write.
func TestSaveStateLateSuccessKeepsLaterFailure(t *testing.T) {
	var st saveState
	a := st.start() // session A's Flush starts
	b := st.start() // session B writes, its Flush starts after A's
	st.failed(b)    // B's Flush fails first
	st.succeeded(a) // A's Flush, started earlier, ends last
	if !st.unsaved() {
		t.Fatal("a success that started before the failure turned the warning off")
	}
	st.succeeded(st.start()) // a Flush started after the failure saves it
	if st.unsaved() {
		t.Fatal("a success that started after the failure left the warning on")
	}
}

// A failure that started before a success ends after it: the success saved
// the write the failure was for, so the warning stays off.
func TestSaveStateLateFailureBeforeSuccess(t *testing.T) {
	var st saveState
	a := st.start()
	b := st.start()
	st.succeeded(b)
	st.failed(a)
	if st.unsaved() {
		t.Fatal("a failure older than a success lit the warning")
	}
}

// markUnsaved is a failure taken when it is called.
func TestSaveStateMark(t *testing.T) {
	var st saveState
	a := st.start()
	st.mark()
	st.succeeded(a)
	if !st.unsaved() {
		t.Fatal("a success that started before mark turned the warning off")
	}
	st.succeeded(st.start())
	if st.unsaved() {
		t.Fatal("warning still on after a later success")
	}
}
