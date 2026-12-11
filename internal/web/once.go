// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"crypto/subtle"
	"slices"
	"sync"
	"time"
)

const (
	// onceTTL is how long a token of a form lasts.
	onceTTL = time.Hour
	// oncePerSession is how many tokens a session holds at most: one more
	// pushes out the oldest.
	oncePerSession = 20
)

// onceTokens are the one-time tokens of the forms that must not act twice
// (the New client form of WireGuard, spec 6.6): a form sent again, by a
// refresh of the page its POST answered, finds its token spent. They live in
// memory, per session; a restart of the daemon forgets them, which only costs
// a new form.
type onceTokens struct {
	now func() time.Time

	mu        sync.Mutex
	bySession map[string][]onceToken // oldest first
}

type onceToken struct {
	value   string
	expires time.Time
}

func newOnceTokens(now func() time.Time) *onceTokens {
	return &onceTokens{now: now, bySession: map[string][]onceToken{}}
}

// Issue returns a new token of the session: 32 random bytes in URL base64,
// valid for an hour. A session keeps at most oncePerSession tokens: the
// oldest goes.
func (o *onceTokens) Issue(sessionID string) string {
	tok := randomToken()
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now()
	o.sweepLocked(now)
	list := append(o.bySession[sessionID], onceToken{value: tok, expires: now.Add(onceTTL)})
	if len(list) > oncePerSession {
		list = slices.Delete(list, 0, len(list)-oncePerSession)
	}
	o.bySession[sessionID] = list
	return tok
}

// Use spends the token tok of the session: true only the first time, for a
// token Issue gave to that session less than an hour ago.
func (o *onceTokens) Use(sessionID, tok string) bool {
	if tok == "" {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sweepLocked(o.now())
	list := o.bySession[sessionID]
	i := slices.IndexFunc(list, func(t onceToken) bool {
		return subtle.ConstantTimeCompare([]byte(t.value), []byte(tok)) == 1
	})
	if i < 0 {
		return false
	}
	if list = slices.Delete(list, i, i+1); len(list) == 0 {
		delete(o.bySession, sessionID)
	} else {
		o.bySession[sessionID] = list
	}
	return true
}

// sweepLocked drops the expired tokens of every session, so that the tokens
// of the sessions that ended do not stay. The caller holds o.mu.
func (o *onceTokens) sweepLocked(now time.Time) {
	for id, list := range o.bySession {
		list = slices.DeleteFunc(list, func(t onceToken) bool { return !now.Before(t.expires) })
		if len(list) == 0 {
			delete(o.bySession, id)
		} else {
			o.bySession[id] = list
		}
	}
}
