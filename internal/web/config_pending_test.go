// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"testing"
	"time"
)

func TestPendingStore(t *testing.T) {
	clk := newClock()
	st := newPendingStore(clk.Now)

	if _, ok := st.Get("a"); ok {
		t.Fatal("Get of an empty store found something")
	}
	// No restore awaiting confirmation: nothing to mark, nothing appears.
	st.MarkBackup("a", clk.Now(), 7)
	if _, ok := st.Get("a"); ok {
		t.Fatal("MarkBackup created a restore")
	}

	st.Put("a", &pendingRestore{Sum: "one", Created: clk.Now()})
	got, ok := st.Get("a")
	if !ok || got.Sum != "one" || !got.BackupAt.IsZero() {
		t.Fatalf("Get = %+v, %v", got, ok)
	}
	if _, ok := st.Get("b"); ok {
		t.Fatal("another session sees the restore")
	}
	// The copy is the caller's: changing it changes nothing in the store.
	got.Sum = "changed"
	if again, _ := st.Get("a"); again.Sum != "one" {
		t.Fatalf("store changed through a copy: %q", again.Sum)
	}

	// A download that started before the upload does not count.
	st.MarkBackup("a", clk.Now().Add(-time.Second), 3)
	if got, _ := st.Get("a"); !got.BackupAt.IsZero() {
		t.Fatalf("download before the upload counted: %+v", got)
	}
	clk.Add(time.Minute)
	st.MarkBackup("a", clk.Now(), 5)
	if got, _ := st.Get("a"); !got.BackupAt.Equal(clk.Now()) || got.BackupRevision != 5 {
		t.Fatalf("after MarkBackup: %+v", got)
	}

	// Put replaces, and the copy of the old one does not carry over.
	st.Put("a", &pendingRestore{Sum: "two", Created: clk.Now()})
	if got, _ := st.Get("a"); got.Sum != "two" || !got.BackupAt.IsZero() || got.BackupRevision != 0 {
		t.Fatalf("after a second Put: %+v", got)
	}

	// Ten minutes after its upload the restore is gone, and stays gone.
	clk.Add(pendingTTL - time.Second)
	if _, ok := st.Get("a"); !ok {
		t.Fatal("expired a second early")
	}
	clk.Add(time.Second)
	st.MarkBackup("a", clk.Now(), 9)
	if _, ok := st.Get("a"); ok {
		t.Fatal("still there after 10 minutes")
	}
	if len(st.bySession) != 0 {
		t.Fatalf("the expired restore was not deleted: %d left", len(st.bySession))
	}

	// Put sweeps the expired restores of the other sessions.
	st.Put("old", &pendingRestore{Sum: "old", Created: clk.Now()})
	clk.Add(pendingTTL)
	st.Put("new", &pendingRestore{Sum: "new", Created: clk.Now()})
	if _, ok := st.bySession["old"]; ok {
		t.Fatal("Put kept an expired restore of another session")
	}

	st.Drop("new")
	if _, ok := st.Get("new"); ok {
		t.Fatal("still there after Drop")
	}
	st.Drop("nobody") // no restore: nothing happens
}

// Put keeps its own copy: the caller's struct (which the upload renders) is
// never the one MarkBackup writes.
func TestPendingStorePutCopies(t *testing.T) {
	clk := newClock()
	st := newPendingStore(clk.Now)
	p := &pendingRestore{Sum: "one", Created: clk.Now()}
	st.Put("a", p)
	st.MarkBackup("a", clk.Now(), 4)
	if !p.BackupAt.IsZero() || p.BackupRevision != 0 {
		t.Fatalf("MarkBackup wrote the caller's struct: %+v", p)
	}
	p.Sum = "changed"
	if got, _ := st.Get("a"); got.Sum != "one" || got.BackupRevision != 4 {
		t.Fatalf("store %+v", got)
	}
}

// Ruling R9: Sweep drops the restores of sessions that are gone and the
// expired ones; the others stay.
func TestPendingStoreSweep(t *testing.T) {
	clk := newClock()
	st := newPendingStore(clk.Now)
	st.Put("live", &pendingRestore{Created: clk.Now()})
	st.Put("gone", &pendingRestore{Created: clk.Now()})
	st.Put("old", &pendingRestore{Created: clk.Now().Add(-pendingTTL)})
	st.Sweep(func(id string) bool { return id != "gone" })
	if _, ok := st.Get("live"); !ok {
		t.Error("the restore of a live session is gone")
	}
	st.mu.Lock()
	n := len(st.bySession)
	st.mu.Unlock()
	if n != 1 {
		t.Errorf("%d restores left, want 1", n)
	}
}
