// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
)

type fakeClock struct{ t time.Time }

func newClock() *fakeClock               { return &fakeClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)} }
func (c *fakeClock) Now() time.Time      { return c.t }
func (c *fakeClock) Add(d time.Duration) { c.t = c.t.Add(d) }

func TestSessionCreateGet(t *testing.T) {
	clk := newClock()
	st := NewSessionStore(30*time.Minute, 8*time.Hour, clk.Now)
	s := st.Create(rpc.Credential{Password: "pw"}, "it")
	if len(s.ID) != 43 || len(s.CSRF) != 43 { // 32 bytes, unpadded base64url
		t.Fatalf("ID/CSRF length = %d/%d, want 43/43", len(s.ID), len(s.CSRF))
	}
	if s.ID == s.CSRF {
		t.Fatal("ID and CSRF must differ")
	}
	got, ok := st.Get(s.ID)
	if !ok || got.CSRF != s.CSRF || got.Lang != "it" || got.Cred.Password != "pw" {
		t.Fatalf("Get = %+v, %v", got, ok)
	}
	if _, ok := st.Get("nope"); ok {
		t.Fatal("unknown id must not be valid")
	}
}

func TestSessionIdleExpiry(t *testing.T) {
	clk := newClock()
	st := NewSessionStore(30*time.Minute, 8*time.Hour, clk.Now)
	s := st.Create(rpc.Credential{}, "en")

	clk.Add(29 * time.Minute)
	if _, ok := st.Get(s.ID); !ok {
		t.Fatal("session expired before the idle timeout")
	}
	// Get refreshed LastSeen: another 29 minutes is still fine.
	clk.Add(29 * time.Minute)
	if _, ok := st.Get(s.ID); !ok {
		t.Fatal("Get must refresh LastSeen")
	}
	clk.Add(31 * time.Minute)
	if _, ok := st.Get(s.ID); ok {
		t.Fatal("session must expire after more than 30 minutes idle")
	}
	// Once expired it stays gone.
	clk.Add(-31 * time.Minute)
	if _, ok := st.Get(s.ID); ok {
		t.Fatal("expired session must be destroyed")
	}
}

func TestSessionMaxExpiry(t *testing.T) {
	clk := newClock()
	st := NewSessionStore(30*time.Minute, 8*time.Hour, clk.Now)
	s := st.Create(rpc.Credential{}, "en")
	for i := 0; i < 15; i++ { // 15 x 29 min = 7h15
		clk.Add(29 * time.Minute)
		if _, ok := st.Get(s.ID); !ok {
			t.Fatalf("session expired early at step %d", i)
		}
	}
	for i := 0; i < 3; i++ { // keep it busy past 8h
		clk.Add(29 * time.Minute)
		if _, ok := st.Get(s.ID); !ok {
			if clk.Now().Sub(s.Created) <= 8*time.Hour {
				t.Fatalf("expired before the absolute limit (%v)", clk.Now().Sub(s.Created))
			}
			return
		}
	}
	t.Fatal("session survived past 8 hours of continuous use")
}

func TestSessionDestroy(t *testing.T) {
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	s := st.Create(rpc.Credential{}, "en")
	st.Destroy(s.ID)
	if _, ok := st.Get(s.ID); ok {
		t.Fatal("destroyed session must not be valid")
	}
	st.Destroy("unknown") // must not panic
}

// A Virtual Hub Administrator who changes the password of their Hub goes on
// with the new one: the session keeps everything else.
func TestSessionSetPassword(t *testing.T) {
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	s := st.CreateWithHub(rpc.Credential{Username: "hq", Password: "old"}, "HQ", "it")
	if !st.SetPassword(s.ID, "new") {
		t.Fatal("SetPassword on a live session reported none")
	}
	got, ok := st.Get(s.ID)
	if !ok || got.Cred.Password != "new" || got.Cred.Username != "hq" || got.Hub != "HQ" || got.CSRF != s.CSRF || got.Lang != "it" {
		t.Fatalf("after SetPassword: %v, ok %v, password updated %v", got, ok, got != nil && got.Cred.Password == "new")
	}
	if s.Cred.Password != "old" {
		t.Error("the copy handed out changed")
	}
	// An old password does not end the session; its own password does.
	if st.DestroyIfPassword(s.ID, "old") {
		t.Fatal("DestroyIfPassword with the old password reported the session gone")
	}
	if _, ok := st.Get(s.ID); !ok {
		t.Fatal("the session was destroyed with the old password")
	}
	if !st.DestroyIfPassword(s.ID, "new") {
		t.Fatal("DestroyIfPassword with the session's password kept it")
	}
	if _, ok := st.Get(s.ID); ok {
		t.Fatal("the session survived")
	}
	if !st.DestroyIfPassword(s.ID, "new") {
		t.Error("a session that is not there is not gone")
	}
	if st.SetPassword(s.ID, "again") {
		t.Error("SetPassword on a destroyed session reported one")
	}
}

func TestSessionDoesNotLeakPassword(t *testing.T) {
	const pw = "s3cr3t-pw é"
	st := NewSessionStore(time.Minute, time.Hour, newClock().Now)
	s := st.Create(rpc.Credential{Username: "alice", Password: pw}, "en")
	for _, out := range []string{
		fmt.Sprintf("%+v", *s), fmt.Sprintf("%#v", *s), fmt.Sprintf("%v", s),
		fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), fmt.Sprint(s), fmt.Sprintf("%s", s),
	} {
		if strings.Contains(out, pw) {
			t.Errorf("password leaked: %s", out)
		}
		if strings.Contains(out, s.ID) || strings.Contains(out, s.CSRF) {
			t.Errorf("session secrets leaked: %s", out)
		}
	}
}

func TestSessionSweepDropsExpired(t *testing.T) {
	clk := newClock()
	st := NewSessionStore(30*time.Minute, 8*time.Hour, clk.Now)
	old := st.Create(rpc.Credential{Password: "secret"}, "en")
	clk.Add(20 * time.Minute)
	fresh := st.Create(rpc.Credential{}, "en") // Create sweeps at most once a minute
	clk.Add(15 * time.Minute)                  // old idle 35 min, fresh idle 15 min

	st.Sweep()

	st.mu.Lock()
	_, oldThere := st.sessions[old.ID]
	_, freshThere := st.sessions[fresh.ID]
	st.mu.Unlock()
	if oldThere {
		t.Fatal("expired session still in memory after Sweep")
	}
	if !freshThere {
		t.Fatal("live session was removed by Sweep")
	}
}

func TestDestroyOthers(t *testing.T) {
	clk := newClock()
	st := NewSessionStore(30*time.Minute, 8*time.Hour, clk.Now)
	a := st.Create(rpc.Credential{Password: "a"}, "en")
	b := st.Create(rpc.Credential{Password: "b"}, "en")
	c := st.CreateWithHub(rpc.Credential{Username: "c", Password: "c"}, "HQ", "en")
	if n := st.DestroyOthers(a.ID); n != 2 {
		t.Errorf("DestroyOthers = %d, want 2", n)
	}
	if _, ok := st.Get(a.ID); !ok {
		t.Error("the kept session is gone")
	}
	for _, s := range []*Session{b, c} {
		if _, ok := st.Get(s.ID); ok {
			t.Errorf("session %s is still there", s.Cred.Username)
		}
	}
	if n := st.DestroyOthers(a.ID); n != 0 {
		t.Errorf("again: %d", n)
	}
}

func TestSessionLive(t *testing.T) {
	clk := newClock()
	st := NewSessionStore(30*time.Minute, 8*time.Hour, clk.Now)
	a := st.Create(rpc.Credential{Password: "a"}, "en")
	if !st.Live(a.ID) || st.Live("nope") {
		t.Fatal("Live of a session and of none")
	}
	clk.Add(20 * time.Minute)
	if !st.Live(a.ID) {
		t.Fatal("not live after 20 minutes")
	}
	clk.Add(15 * time.Minute)
	// Live did not refresh LastSeen: 35 minutes idle.
	if st.Live(a.ID) {
		t.Fatal("Live refreshed the session")
	}
}
