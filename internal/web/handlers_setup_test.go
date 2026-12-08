// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

func TestSetupFlush(t *testing.T) {
	e := newEnv(t)
	e.srv.ProbeOnce(context.Background())
	b := e.browser()
	wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")
	if n := e.fake.MethodCount("SetServerPassword"); n != 1 {
		t.Fatalf("SetServerPassword called %d times", n)
	}
	if n := e.fake.MethodCount("Flush"); n != 1 {
		t.Errorf("Flush called %d times, want 1", n)
	}
	if flushFailures(e) != 0 || e.srv.unsaved() {
		t.Errorf("a successful Flush lit the warning\n%s", e.audit.String())
	}
	if r := b.get("/dashboard"); r.Code != 200 || unsavedShown(e, "en", r) {
		t.Errorf("/dashboard (%d) shows the warning", r.Code)
	}
}

func TestSetupFlushFailed(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e := newEnv(t)
			e.srv.ProbeOnce(context.Background())
			b := e.browser()
			b.cookies[LangCookie] = lang
			e.fake.RefuseOnce("Flush", 1)
			wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")
			if n := e.fake.MethodCount("Flush"); n != 1 {
				t.Errorf("Flush called %d times, want 1", n)
			}
			wantAudit(t, e, `"action":"setup_completed"`, `"result":"ok"`)
			found := false
			for _, line := range strings.Split(e.audit.String(), "\n") {
				if strings.Contains(line, `"action":"config_flush"`) && strings.Contains(line, `"role":"setup"`) &&
					strings.Contains(line, `"method":"SetServerPassword"`) && strings.Contains(line, `"result":"failed"`) {
					found = true
				}
			}
			if !found {
				t.Errorf("no config_flush event for the setup\n%s", e.audit.String())
			}
			if strings.Contains(e.audit.String(), adminPassword) {
				t.Error("password in the audit log")
			}
			if r := b.get("/dashboard"); r.Code != 200 || !unsavedShown(e, lang, r) {
				t.Errorf("/dashboard (%d) lacks the warning\n%s", r.Code, r.Body.String())
			}
		})
	}
}

// The setup page says where to read the token: on Windows the program is not
// on the PATH, so the command names its full path.
func TestSetupIntroCommand(t *testing.T) {
	e := newEnv(t)
	e.srv.ProbeOnce(context.Background())
	for _, lang := range []string{"en", "it"} {
		b := e.browser()
		b.cookies[LangCookie] = lang
		r := b.get("/setup")
		if r.Code != 200 {
			t.Fatalf("%s: GET /setup = %d", lang, r.Code)
		}
		body := r.Body.String()
		want, notWant := "softether-webadmin setup-token", ".exe"
		if runtime.GOOS == "windows" {
			want, notWant = `%ProgramFiles%\softether-webadmin\softether-webadmin.exe&#34; setup-token`, "journal"
		}
		if !strings.Contains(body, want) || strings.Contains(body, notWant) {
			t.Errorf("%s: setup page lacks %q or has %q:\n%s", lang, want, notWant, body)
		}
	}
}
