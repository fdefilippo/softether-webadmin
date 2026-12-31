// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"sync"
	"time"
)

// certBundleTTL is how long a certificate just created, with its key, waits
// for its download.
const certBundleTTL = 10 * time.Minute

// certBundle is a certificate just created with its private key, as the file
// the browser downloads: a ZIP or a PKCS#12. It lives in memory only, never on
// disk nor in a log, and it is the only place the key is: once the file is
// gone the key does not exist any more.
type certBundle struct {
	// Data is the file, Name the name the browser saves it with, Type its
	// media type and Format what the audit says of it: zip or p12. Size is
	// the length of the file, which Peek keeps.
	Data               []byte
	Size               int
	Name, Type, Format string
	// Hub is the Virtual Hub whose page created the certificate, as the server
	// spells it. Use is what it was created for (download, ca or user) and
	// User the user it was given to: the pages that offer the download.
	Hub, Use, User string
	Created        time.Time
}

// expired tells whether b is too old at now.
func (b *certBundle) expired(now time.Time) bool {
	return !now.Before(b.Created.Add(certBundleTTL))
}

// certBundleStore holds the certificate awaiting download of each session, at
// most one, for certBundleTTL. The file of a session is given to that session
// only, once. A restart of the daemon forgets them all.
type certBundleStore struct {
	now func() time.Time

	mu        sync.Mutex
	bySession map[string]*certBundle
}

func newCertBundleStore(now func() time.Time) *certBundleStore {
	return &certBundleStore{now: now, bySession: map[string]*certBundle{}}
}

// Put makes b the certificate awaiting download of the session, in place of
// any other (whose key is lost with it), dated now. It also drops the expired
// ones of every session.
func (s *certBundleStore) Put(sessID string, b certBundle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, q := range s.bySession {
		if q.expired(now) {
			delete(s.bySession, id)
		}
	}
	b.Created, b.Size = now, len(b.Data)
	s.bySession[sessID] = &b
}

// Peek returns what the pages say of the certificate awaiting download of the
// session: a copy without the file. An expired one is dropped and is not
// there.
func (s *certBundleStore) Peek(sessID string) (certBundle, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.live(sessID)
	if !ok {
		return certBundle{}, false
	}
	c := *b
	c.Data = nil
	return c, true
}

// Take removes the certificate awaiting download of the session, created in
// the Virtual Hub hub (compared as the server does, without regard to ASCII
// case), and returns it: the caller serves it, and nobody gets it again. An
// expired one, or one of another Hub, is not there.
func (s *certBundleStore) Take(sessID, hub string) (certBundle, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.live(sessID)
	if !ok || !asciiEqualFold(b.Hub, hub) {
		return certBundle{}, false
	}
	delete(s.bySession, sessID)
	return *b, true
}

// Restore puts back a certificate that Take gave and that did not reach the
// browser, with the age it had, unless the session has created another one in
// the meantime.
func (s *certBundleStore) Restore(sessID string, b certBundle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.bySession[sessID]; taken || b.expired(s.now()) {
		return
	}
	s.bySession[sessID] = &b
}

// live is the certificate of the session, if it has not expired; an expired
// one is dropped. The caller holds the lock.
func (s *certBundleStore) live(sessID string) (*certBundle, bool) {
	b, ok := s.bySession[sessID]
	if !ok {
		return nil, false
	}
	if b.expired(s.now()) {
		delete(s.bySession, sessID)
		return nil, false
	}
	return b, true
}

// Sweep drops the expired certificates and those of the sessions live does
// not report as live: the file holds a private key, which must not outlive
// the session (Server.sweepSessions). live is called with the store's lock
// held.
func (s *certBundleStore) Sweep(live func(sessID string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, b := range s.bySession {
		if b.expired(now) || !live(id) {
			delete(s.bySession, id)
		}
	}
}

// Drop forgets the certificate awaiting download of the session, if any.
func (s *certBundleStore) Drop(sessID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.bySession, sessID)
}
