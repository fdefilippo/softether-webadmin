// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"sync"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

// pendingTTL is how long an uploaded configuration waits for its
// confirmation (spec 6b, 5.3).
const pendingTTL = 10 * time.Minute

// pendingRestore is a configuration that passed the checks of the upload and
// waits for its confirmation: the restore awaiting confirmation of a session.
// It lives in memory only, never on disk nor in a log.
type pendingRestore struct {
	// D is what SetConfig will be sent: the file without its BOM and the
	// panel's comment line. Sum is its SHA-256, lowercase hex: the
	// confirmation form carries it, and a confirmation of another file is
	// refused.
	D         []byte
	Sum       string
	Integrity softcfg.Integrity
	File      softcfg.Summary
	Diff      softcfg.Diff
	// Name and Size are the name the browser gave the file and its size in
	// bytes, as uploaded.
	Name    string
	Size    int
	Created time.Time
	// BackupAt is when a download of the current configuration that started
	// after the upload was served (zero: none yet), and BackupRevision the
	// ConfigRevision of the file it served.
	BackupAt       time.Time
	BackupRevision uint32
}

// pendingStore holds the restore awaiting confirmation of each session, at
// most one, for pendingTTL. A restart of the daemon forgets them all.
type pendingStore struct {
	now func() time.Time

	mu        sync.Mutex
	bySession map[string]*pendingRestore
}

func newPendingStore(now func() time.Time) *pendingStore {
	return &pendingStore{now: now, bySession: map[string]*pendingRestore{}}
}

// expired tells whether p is too old at now.
func (p *pendingRestore) expired(now time.Time) bool {
	return !now.Before(p.Created.Add(pendingTTL))
}

// Put makes a copy of p the restore awaiting confirmation of the session, in
// place of any other: no caller shares a struct with the store, which
// MarkBackup writes under its lock (Get returns copies too). It also drops the expired ones of every session: a session that
// ended without a logout leaves its file behind until then.
func (s *pendingStore) Put(sessID string, p *pendingRestore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, q := range s.bySession {
		if q.expired(now) {
			delete(s.bySession, id)
		}
	}
	c := *p
	s.bySession[sessID] = &c
}

// Get returns a copy of the restore awaiting confirmation of the session; an
// expired one is dropped and is not there.
func (s *pendingStore) Get(sessID string) (*pendingRestore, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.bySession[sessID]
	if !ok {
		return nil, false
	}
	if p.expired(s.now()) {
		delete(s.bySession, sessID)
		return nil, false
	}
	c := *p
	return &c, true
}

// MarkBackup records that a download of the current configuration, started
// at at and whose file has the ConfigRevision revision, was served to the
// session. It counts only for a restore awaiting confirmation created no
// later than at: a download that started before the upload is not a copy of
// what the restore would replace. Without one it does nothing.
func (s *pendingStore) MarkBackup(sessID string, at time.Time, revision uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.bySession[sessID]
	if !ok || p.expired(s.now()) || at.Before(p.Created) {
		return
	}
	p.BackupAt, p.BackupRevision = at, revision
}

// ClearBackups forgets the downloaded copy of every restore awaiting
// confirmation: each needs a new download before it is confirmed.
func (s *pendingStore) ClearBackups() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.bySession {
		p.BackupAt, p.BackupRevision = time.Time{}, 0
	}
}

// Sweep drops the expired restores and those of the sessions live does not
// report as live: the file holds password hashes and a private key, which
// must not outlive the session (Server.sweepSessions). live is called with
// the store's lock held.
func (s *pendingStore) Sweep(live func(sessID string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, p := range s.bySession {
		if p.expired(now) || !live(id) {
			delete(s.bySession, id)
		}
	}
}

// Drop forgets the restore awaiting confirmation of the session, if any.
func (s *pendingStore) Drop(sessID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.bySession, sessID)
}
