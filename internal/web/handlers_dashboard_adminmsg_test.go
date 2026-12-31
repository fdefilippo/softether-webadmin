// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
)

// adminMsgShown tells whether the dashboard r shows the message of the server.
func adminMsgShown(r interface{ String() string }) bool {
	return strings.Contains(r.String(), `id="admin-msg"`)
}

func TestDashboardAdminMsg(t *testing.T) {
	t.Run("shown once in a session", func(t *testing.T) {
		e := configured(t)
		e.fake.SetAdminMsg("Welcome to <b>this</b> server.\r\n\r\nSecond & last line.\r\n")
		b := e.browser()
		b.mustLogin(adminPassword)
		// The login does not ask for it: the dashboard does.
		if n := e.fake.MethodCount("GetAdminMsg"); n != 0 {
			t.Fatalf("GetAdminMsg called %d times by the login", n)
		}
		r := b.get("/dashboard")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		// The text of the server as it is, its lines kept, never as HTML.
		wantBody(t, r, `id="admin-msg"`, "<h2>"+e.tr("dashboard.admin_msg")+"</h2>",
			"<pre>Welcome to &lt;b&gt;this&lt;/b&gt; server.\n\nSecond &amp; last line.</pre>")
		if body := r.Body.String(); strings.Contains(body, "<b>this</b>") || strings.Contains(body, "<details") {
			t.Errorf("the message as HTML, or folded:\n%s", body)
		}
		// Not a second time in the session, and the server is not asked again.
		for i := 0; i < 2; i++ {
			if r := b.get("/dashboard"); r.Code != http.StatusOK || adminMsgShown(r.Body) {
				t.Errorf("visit %d: code %d, message shown again", i+2, r.Code)
			}
		}
		if n := e.fake.MethodCount("GetAdminMsg"); n != 1 {
			t.Errorf("GetAdminMsg called %d times, want 1", n)
		}
		// Another session has it again.
		c := e.browser()
		c.mustLogin(adminPassword)
		if r := c.get("/dashboard"); !adminMsgShown(r.Body) {
			t.Errorf("a new session does not show the message:\n%s", r.Body.String())
		}
		// In Italian the title is translated, the text of the server is not.
		d := e.browser()
		d.mustLogin(adminPassword)
		r = d.do(http.MethodGet, "/dashboard", nil, map[string]string{"Accept-Language": "it"})
		wantBody(t, r, "<h2>Messaggio del VPN Server</h2>", "Second &amp; last line.")
	})

	t.Run("no message", func(t *testing.T) {
		for name, msg := range map[string]string{"empty": "", "white space": " \r\n\t\r\n "} {
			e := configured(t)
			e.fake.SetAdminMsg(msg)
			b := e.browser()
			b.mustLogin(adminPassword)
			if r := b.get("/dashboard"); r.Code != http.StatusOK || adminMsgShown(r.Body) {
				t.Errorf("%s: code %d, a message shown\n%s", name, r.Code, r.Body.String())
			}
			// It was asked for, and is not asked for again.
			b.get("/dashboard")
			if n := e.fake.MethodCount("GetAdminMsg"); n != 1 {
				t.Errorf("%s: GetAdminMsg called %d times, want 1", name, n)
			}
		}
	})

	t.Run("folded past ten lines", func(t *testing.T) {
		e := configured(t)
		var lines []string
		for i := 1; i <= 13; i++ {
			lines = append(lines, fmt.Sprintf("line %d", i))
		}
		e.fake.SetAdminMsg(strings.Join(lines, "\r\n"))
		b := e.browser()
		b.mustLogin(adminPassword)
		r := b.get("/dashboard")
		wantBody(t, r, "<pre>"+strings.Join(lines[:10], "\n")+"</pre>",
			"<details><summary>"+e.tr("dashboard.admin_msg_more", 3)+"</summary>",
			"<pre>"+strings.Join(lines[10:], "\n")+"</pre></details>")

		// Ten lines are not folded.
		e.fake.SetAdminMsg(strings.Join(lines[:10], "\n"))
		c := e.browser()
		c.mustLogin(adminPassword)
		r = c.get("/dashboard")
		wantBody(t, r, "<pre>"+strings.Join(lines[:10], "\n")+"</pre>")
		if strings.Contains(r.Body.String(), "<details") {
			t.Errorf("ten lines are folded:\n%s", r.Body.String())
		}
	})

	t.Run("after the first access", func(t *testing.T) {
		e := newEnv(t)
		e.fake.SetAdminMsg("Hello from the first access.")
		e.srv.ProbeOnce(context.Background())
		b := e.browser()
		wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")
		wantBody(t, b.get("/dashboard"), `id="admin-msg"`, "Hello from the first access.")
		if r := b.get("/dashboard"); adminMsgShown(r.Body) {
			t.Error("shown twice after the first access")
		}
	})

	t.Run("not for the Virtual Hub Administrator", func(t *testing.T) {
		e := hubAdminEnv(t)
		e.fake.SetAdminMsg("For the server administrator.")
		hub := e.browser()
		hub.mustHubLogin()
		// The dashboard is not theirs, and neither is the message.
		wantRedirect(t, hub.get("/dashboard"), "/hub/status?hub=HQ")
		if r := hub.get("/hub/status?hub=HQ"); r.Code != http.StatusOK || strings.Contains(r.Body.String(), "For the server administrator.") {
			t.Errorf("code %d, or the message on the page of the Hub\n%s", r.Code, r.Body.String())
		}
		if n := e.fake.MethodCount("GetAdminMsg"); n != 0 {
			t.Errorf("GetAdminMsg called %d times for a Virtual Hub Administrator", n)
		}
		if e.srv.d.Sessions.TakeAdminMsg(hub.cookies[SessionCookie]) {
			t.Error("the session of a Virtual Hub Administrator has a message to ask for")
		}
	})

	t.Run("a dashboard that fails keeps the message for the next", func(t *testing.T) {
		e := configured(t)
		e.fake.SetAdminMsg("Still to be read.")
		b := e.browser()
		b.mustLogin(adminPassword)
		e.fake.RefuseOnce("GetServerStatus", 2)
		if r := b.get("/dashboard"); r.Code == http.StatusOK {
			t.Fatalf("the dashboard with a failed read: code %d", r.Code)
		}
		wantBody(t, b.get("/dashboard"), `id="admin-msg"`, "Still to be read.")
	})
}

// A server that does not answer GetAdminMsg has no message: the login and the
// dashboard go on, and the failure is in the log at debug level only.
func TestDashboardAdminMsgErrors(t *testing.T) {
	for name, fail := range map[string]func(*env){
		"not supported": func(e *env) { e.fake.Unsupported("GetAdminMsg") },
		"refused":       func(e *env) { e.fake.RefuseOnce("GetAdminMsg", 2) },
		"malformed":     func(e *env) { e.fake.MalformedAfter("GetAdminMsg") },
	} {
		t.Run(name, func(t *testing.T) {
			for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo} {
				fake := rpctest.New(t)
				dir := t.TempDir()
				pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
				if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
					t.Fatal(err)
				}
				e := newEnvLevel(t, fake, pins, dir, level)
				e.fake.SetPassword(adminPassword)
				e.writeAdminIP("127.0.0.1/32\n::1/128\n")
				e.srv.ProbeOnce(context.Background())
				e.fake.SetAdminMsg("Never shown.")
				fail(e)
				b := e.browser()
				b.mustLogin(adminPassword)
				r := b.get("/dashboard")
				if r.Code != http.StatusOK || adminMsgShown(r.Body) {
					t.Fatalf("code %d, or a message shown\n%s", r.Code, r.Body.String())
				}
				wantBody(t, r, e.tr("dashboard.server"))
				logged := strings.Contains(e.audit.String(), "message for the administrator not read")
				if want := level == slog.LevelDebug; logged != want {
					t.Errorf("level %v: failure logged %v, want %v\n%s", level, logged, want, e.audit.String())
				}
				// The session had its one time: the server is not asked again.
				before := e.fake.MethodCount("GetAdminMsg")
				if r := b.get("/dashboard"); r.Code != http.StatusOK || adminMsgShown(r.Body) {
					t.Errorf("second visit: code %d, or a message shown", r.Code)
				}
				if n := e.fake.MethodCount("GetAdminMsg") - before; n != 0 {
					t.Errorf("GetAdminMsg called %d more times", n)
				}
			}
		})
	}
}

func TestNewAdminMsgView(t *testing.T) {
	eleven := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11"
	for _, c := range []struct {
		name, in string
		want     adminMsgView
	}{
		{"empty", "", adminMsgView{}},
		{"spaces", " \r\n \t\n", adminMsgView{}},
		{"one line", "hello", adminMsgView{Head: "hello"}},
		{"CRLF and the lines around", "\r\n\r\n  indented\r\nsecond\r\n\r\n", adminMsgView{Head: "  indented\nsecond"}},
		{"a lone CR", "a\rb", adminMsgView{Head: "a\nb"}},
		{"not UTF-8", "caf\xe9", adminMsgView{Head: "caf\uFFFD"}},
		{"eleven lines", eleven, adminMsgView{Head: strings.TrimSuffix(eleven, "\n11"), Rest: "11", More: 1}},
	} {
		if got := newAdminMsgView(c.in); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestSessionTakeAdminMsg(t *testing.T) {
	st := NewSessionStore(30*time.Minute, 8*time.Hour, newClock().Now)
	admin := st.Create(rpc.Credential{Password: "pw"}, "en")
	if !st.TakeAdminMsg(admin.ID) {
		t.Fatal("a new session of the server administrator has nothing to ask for")
	}
	if st.TakeAdminMsg(admin.ID) {
		t.Fatal("taken twice")
	}
	if got, ok := st.Get(admin.ID); !ok || got.adminMsgDue {
		t.Fatalf("Get after the take: %v %v", got, ok)
	}
	hub := st.CreateWithHub(rpc.Credential{Username: "HQ", Password: "pw"}, "HQ", "en")
	if st.TakeAdminMsg(hub.ID) {
		t.Fatal("a Virtual Hub Administrator's session has a message to ask for")
	}
	if st.TakeAdminMsg("nope") {
		t.Fatal("a session that is not there has a message to ask for")
	}
	other := st.Create(rpc.Credential{Password: "pw"}, "en")
	st.Destroy(other.ID)
	if st.TakeAdminMsg(other.ID) {
		t.Fatal("a destroyed session has a message to ask for")
	}
}
