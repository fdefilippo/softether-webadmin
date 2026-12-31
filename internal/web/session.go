// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package web holds the HTTP layer of softether-webadmin: sessions, security
// middleware, i18n and page rendering.
package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
)

// Session is one logged-in administrator. It lives only in memory and holds
// the SoftEther credential used for that user's JSON-RPC calls. A credential
// with a user name is a Virtual Hub Administrator's (see roleOf).
type Session struct {
	ID, CSRF string
	Cred     rpc.Credential
	// Hub is the Virtual Hub of a Virtual Hub Administrator, spelled as the
	// server spells it (Cred.Username is what was typed); "" for the server
	// administrator. It is not a secret.
	Hub string
	// Lang is the language negotiated at login. It is informational only:
	// pages are always rendered in Negotiate(r), so that the swa_lang cookie
	// takes effect immediately, even in an existing session.
	Lang     string
	Created  time.Time
	LastSeen time.Time
	// adminMsgDue says that the message of the server for the administrator
	// has not been asked for yet in this session (TakeAdminMsg).
	adminMsgDue bool
	// pwChange is there while the session changes the password of its own
	// Hub (BeginPasswordChange) and is closed when the change is over.
	pwChange chan struct{}
}

// String, GoString and LogValue never include the credential password, the
// session ID or the CSRF token, even when a Session is printed as a value
// (rpc.Credential's own redaction does not apply to fields of an outer
// struct printed with %+v).
func (s Session) String() string {
	return fmt.Sprintf("Session{User:%q Hub:%q Lang:%q Created:%s LastSeen:%s ID:<redacted> CSRF:<redacted> Password:<redacted>}",
		s.Cred.Username, s.Hub, s.Lang, s.Created.Format(time.RFC3339), s.LastSeen.Format(time.RFC3339))
}

// GoString implements fmt.GoStringer; see String.
func (s Session) GoString() string { return s.String() }

// LogValue implements slog.LogValuer; see String.
func (s Session) LogValue() slog.Value { return slog.StringValue(s.String()) }

// SessionStore keeps the sessions in memory. It is safe for concurrent use.
type SessionStore struct {
	idle, max time.Duration
	now       func() time.Time

	mu       sync.Mutex
	sessions map[string]*Session
	sweepAt  time.Time
}

// NewSessionStore returns a store whose sessions expire after idle without
// use, or max after creation, whichever comes first. now is the clock
// (time.Now in production).
func NewSessionStore(idle, max time.Duration, now func() time.Time) *SessionStore {
	if now == nil {
		now = time.Now
	}
	return &SessionStore{idle: idle, max: max, now: now, sessions: map[string]*Session{}}
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("web: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Create starts a new session for cred and returns a copy of it.
func (st *SessionStore) Create(cred rpc.Credential, lang string) *Session {
	return st.CreateWithHub(cred, "", lang)
}

// CreateWithHub is Create for the Virtual Hub Administrator of hub (the
// name as the server spells it).
func (st *SessionStore) CreateWithHub(cred rpc.Credential, hub, lang string) *Session {
	now := st.now()
	// The message is for the server administrator alone.
	s := &Session{ID: randomToken(), CSRF: randomToken(), Cred: cred, Hub: hub, Lang: lang, Created: now, LastSeen: now, adminMsgDue: cred.Username == ""}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepLocked(now)
	st.sessions[s.ID] = s
	c := *s
	return &c
}

// Get returns a copy of the session with the given ID and refreshes its
// LastSeen. Expired sessions are removed and reported as not found.
func (st *SessionStore) Get(id string) (*Session, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[id]
	if !ok {
		return nil, false
	}
	now := st.now()
	if st.expired(s, now) {
		delete(st.sessions, id)
		return nil, false
	}
	s.LastSeen = now
	c := *s
	return &c, true
}

// SetPassword replaces the password of the credential of the session, if it
// is still there: a Virtual Hub Administrator who changed the password of
// their Hub goes on with the new one. It reports whether the session was
// there.
func (st *SessionStore) SetPassword(id, password string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[id]
	if ok {
		s.Cred.Password = password
	}
	return ok
}

// BeginPasswordChange marks the session as changing the password of its own
// Hub, from before the request reaches the server until end is called, when
// the session holds the new password (SetPassword) or the change is known to
// have failed. In between, the server may already refuse the password the
// session holds: a request that got 401 with it waits for the end
// (PasswordChanging) before the session is judged. end may be called more
// than once; for a session that is not there it does nothing.
func (st *SessionStore) BeginPasswordChange(id string) (end func()) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[id]
	if !ok {
		return func() {}
	}
	ch := make(chan struct{})
	s.pwChange = ch
	var once sync.Once
	return func() {
		once.Do(func() {
			st.mu.Lock()
			if cur, ok := st.sessions[id]; ok && cur.pwChange == ch {
				cur.pwChange = nil
			}
			st.mu.Unlock()
			close(ch)
		})
	}
}

// PasswordChanging returns a channel closed when the password change the
// session is making is over, or nil when it is making none.
func (st *SessionStore) PasswordChanging(id string) <-chan struct{} {
	st.mu.Lock()
	defer st.mu.Unlock()
	if s, ok := st.sessions[id]; ok && s.pwChange != nil {
		return s.pwChange
	}
	return nil
}

// TakeAdminMsg reports whether the message of the server for the
// administrator is still to be asked for in the session, and marks it as
// asked: it is true once for each session of the server administrator, and
// never for a session that is not there or is a Virtual Hub Administrator's.
func (st *SessionStore) TakeAdminMsg(id string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[id]
	if !ok || !s.adminMsgDue {
		return false
	}
	s.adminMsgDue = false
	return true
}

// DestroyIfPassword removes the session if its credential still has
// password, and reports whether the session is gone (removed now, or not
// there anymore). A session that holds another password by now is kept: the
// password that failed is an old one.
func (st *SessionStore) DestroyIfPassword(id, password string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[id]
	if !ok {
		return true
	}
	if s.Cred.Password != password {
		return false
	}
	delete(st.sessions, id)
	return true
}

// DestroyOthers removes every session but keep, and returns how many it
// removed: after a restore of the configuration the Virtual Hubs and the
// passwords the other sessions hold may be gone.
func (st *SessionStore) DestroyOthers(keep string) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for id := range st.sessions {
		if id != keep {
			delete(st.sessions, id)
			n++
		}
	}
	return n
}

// DestroyHubAdmins removes the sessions of the Virtual Hub Administrators, and
// returns how many it removed: after a change of the role of the server in a
// cluster their Virtual Hub may be gone, or out of their reach.
func (st *SessionStore) DestroyHubAdmins() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for id, s := range st.sessions {
		if s.Hub != "" {
			delete(st.sessions, id)
			n++
		}
	}
	return n
}

// Live tells whether the session is there and not expired, without
// refreshing its LastSeen as Get does.
func (st *SessionStore) Live(id string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[id]
	return ok && !st.expired(s, st.now())
}

// Destroy removes the session, if present.
func (st *SessionStore) Destroy(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.sessions, id)
}

func (st *SessionStore) expired(s *Session, now time.Time) bool {
	return now.Sub(s.LastSeen) > st.idle || now.Sub(s.Created) > st.max
}

// Sweep removes every expired session now. The probe loop calls it so that
// sessions nobody presents again do not keep the SoftEther password in
// memory until the next Create.
func (st *SessionStore) Sweep() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepAt = time.Time{}
	st.sweepLocked(st.now())
}

// sweepLocked drops expired sessions at most once a minute so that sessions
// that are never presented again do not accumulate.
func (st *SessionStore) sweepLocked(now time.Time) {
	if now.Before(st.sweepAt) {
		return
	}
	st.sweepAt = now.Add(time.Minute)
	for id, s := range st.sessions {
		if st.expired(s, now) {
			delete(st.sessions, id)
		}
	}
}

type ctxKey struct{}

// withSession returns ctx carrying s; RequireSession uses it so that CSRF and
// the Renderer can find the session without a second lookup.
func withSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, ctxKey{}, s)
}

// SessionFrom returns the session placed in ctx by RequireSession.
func SessionFrom(ctx context.Context) (*Session, bool) {
	s, ok := ctx.Value(ctxKey{}).(*Session)
	return s, ok && s != nil
}
