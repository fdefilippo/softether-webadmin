// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html/template"
	"net/http"
	"strings"
	"testing"
)

// The global "not saved" warning is a state of the server that only the server
// administrator can act on: the Virtual Hub Administrator's pages do not show
// it, nor "Save now"; the header names the role and the Hub.
func TestHubAdminLayout(t *testing.T) {
	e := hubAdminEnv(t)
	e.srv.saved.mark() // a failed Flush of the server administrator
	hub := e.browser()
	hub.mustHubLogin()
	server := e.browser()
	server.mustLogin(adminPassword)
	for _, lang := range []string{"en", "it"} {
		hub.cookies[LangCookie] = lang
		rec := hub.get("/server/listeners") // a page with the layout (403)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: code %d", lang, rec.Code)
		}
		body := rec.Body.String()
		if unsavedShown(e, lang, rec) || strings.Contains(body, `action="/config/flush"`) || strings.Contains(body, e.trLang(lang, "unsaved.save_now")) {
			t.Errorf("%s: the Virtual Hub Administrator sees the warning\n%s", lang, body)
		}
		wantBody(t, rec, e.trLang(lang, "role.hub_admin"), "<bdi>HQ</bdi>")
		if strings.Contains(body, `<span class="role">`+template.HTMLEscapeString(e.trLang(lang, "role.server_admin"))) {
			t.Errorf("%s: header says server administrator\n%s", lang, body)
		}
	}
	rec := server.get("/dashboard")
	if !unsavedShown(e, "en", rec) || !strings.Contains(rec.Body.String(), `action="/config/flush"`) {
		t.Errorf("the server administrator does not see the warning\n%s", rec.Body.String())
	}
}

// The Virtual Hub Administrator has no dashboard: / and /dashboard lead to the
// Status page of their Hub; the server's pages stay forbidden.
func TestHubAdminRoot(t *testing.T) {
	e := hubAdminEnv(t)
	b := e.browser()
	b.mustHubLogin()
	wantRedirect(t, b.get("/"), "/hub/status?hub=HQ")
	wantRedirect(t, b.get("/dashboard"), "/hub/status?hub=HQ")
	if rec := b.get("/server/listeners"); rec.Code != http.StatusForbidden {
		t.Fatalf("/server/listeners: code %d, want 403", rec.Code)
	}
	if n := e.fake.MethodCount("GetServerInfo"); n != 0 {
		t.Fatalf("GetServerInfo called %d times", n)
	}
	// A Hub name that needs escaping in the query.
	e.fake.SetHubs("R&D")
	e.fake.SetHubPassword("R&D", hubPassword)
	b2 := e.browser()
	wantRedirect(t, b2.hubLogin("r&d", hubPassword), "/hub/status?hub=R%26D")
	wantRedirect(t, b2.get("/"), "/hub/status?hub=R%26D")
}
