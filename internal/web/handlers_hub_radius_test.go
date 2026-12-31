// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const radiusSecret = "TopSecret-42"

// radiusInput is the <input> of the form whose name is name, or "".
func radiusInput(form, name string) string {
	return regexp.MustCompile(`<input[^>]*name="` + name + `"[^>]*>`).FindString(form)
}

func TestHubRadiusPage(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetHubRadiusState("HQ", rpcapi.Radius{
		RadiusServerName: "r1.example;r2.example", RadiusPort: 1645,
		RadiusSecret: radiusSecret, RadiusRetryInterval: 3000,
	})
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get("/hub/properties/radius?hub=hq")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, "<h1><bdi>HQ</bdi></h1>",
				`href="/hub/properties/radius?hub=HQ" aria-current="page">`+e.tr("hubprops.tab_radius"),
				e.tr("hubradius.title"), e.tr("hubradius.state_on"), e.tr("hubradius.pap"),
				e.tr("hubradius.secret_empty"), "between 1000 and 15000")
			if strings.Contains(body, radiusSecret) {
				t.Error("the shared secret is in the page")
			}
			// Six tabs, the RADIUS server the current one.
			nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
			if n := strings.Count(nav, "<a "); n != 6 || strings.Count(nav, `aria-current="page"`) != 1 {
				t.Errorf("tabs: %d links\n%s", n, nav)
			}
			f := formOf(body, "/hub/properties/radius")
			if f == "" || !strings.Contains(f, `name="hub" value="HQ"`) || !strings.Contains(f, `name="csrf"`) {
				t.Fatalf("form:\n%s", f)
			}
			if in := radiusInput(f, "use"); !strings.Contains(in, `type="checkbox"`) || !strings.Contains(in, " checked") {
				t.Errorf("use box: %s", in)
			}
			for field, want := range map[string]string{"host": "r1.example;r2.example", "port": "1645", "interval": "3000"} {
				if in := radiusInput(f, field); !strings.Contains(in, `value="`+want+`"`) {
					t.Errorf("%s: %s, want value %q", field, in, want)
				}
			}
			for _, field := range []string{"secret", "secret2"} {
				in := radiusInput(f, field)
				if !strings.Contains(in, `type="password"`) || strings.Contains(in, "value=") {
					t.Errorf("%s: %s", field, in)
				}
				// Password managers neither fill nor offer to save the secret.
				for _, attr := range []string{`autocomplete="new-password"`, " data-1p-ignore", ` data-lpignore="true"`, " data-bwignore"} {
					if !strings.Contains(in, attr) {
						t.Errorf("%s: %s, want %s", field, in, attr)
					}
				}
			}
			wantBody(t, r, `<label for="port">`+e.tr("hubradius.port")+`</label>`)
			if in := radiusInput(f, "empty_secret"); !strings.Contains(in, `type="checkbox"`) || strings.Contains(in, "checked") {
				t.Errorf("empty secret box: %s", in)
			}
		})
	}
	if e.tr("hubradius.port") != "Port (UDP)" || e.trLang("it", "hubradius.port") != "Porta (UDP)" {
		t.Errorf("port label %q / %q", e.tr("hubradius.port"), e.trLang("it", "hubradius.port"))
	}
	// Server Manager's S_RADIUS_6, and the separators the Hub splits the host on.
	for key, want := range map[string][2]string{
		"hubradius.pap": {"Il server RADIUS deve accettare le richieste dagli indirizzi IP di questo VPN Server, e l'autenticazione PAP deve essere abilitata.",
			"The RADIUS server must accept requests from the IP addresses of this VPN Server. Also, authentication by Password Authentication Protocol (PAP) must be enabled."},
		"hubradius.host_hint": {"Uno o più nomi o indirizzi, separati da , o ; (anche spazi e tabulazioni separano i nomi). Il Virtual Hub prova il successivo se uno non risponde.",
			"One or more names or addresses, separated by , or ; (spaces and tabs also separate names). The Virtual Hub tries the next one when one does not answer."},
	} {
		if got := e.trLang("it", key); got != want[0] {
			t.Errorf("it %s %q", key, got)
		}
		if got := e.tr(key); got != want[1] {
			t.Errorf("en %s %q", key, got)
		}
	}
	// Another Hub is refused before any call.
	before := e.fake.Requests()
	if r := hub.get("/hub/properties/radius?hub=Branch"); r.Code != http.StatusForbidden {
		t.Fatalf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}
	if r := server.get("/hub/properties/radius?hub=GHOST"); r.Code != http.StatusNotFound {
		t.Fatalf("GHOST: code %d", r.Code)
	}
	// The other tabs lead here.
	wantBody(t, server.get(adminOptsHQ), `href="/hub/properties/radius?hub=HQ"`)
}

func TestHubRadiusPageNotInUse(t *testing.T) {
	e, server, _ := propsEnv(t)
	r := server.get("/hub/properties/radius?hub=HQ")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubradius.state_off"))
	f := formOf(r.Body.String(), "/hub/properties/radius")
	if in := radiusInput(f, "use"); strings.Contains(in, "checked") {
		t.Errorf("use box checked with no RADIUS server: %s", in)
	}
	for field, want := range map[string]string{"host": "", "port": "1812", "interval": "1000"} {
		if in := radiusInput(f, field); !strings.Contains(in, `value="`+want+`"`) {
			t.Errorf("%s: %s, want value %q", field, in, want)
		}
	}
	if strings.Contains(r.Body.String(), e.tr("hubradius.secret_keep")) {
		t.Error("tells to keep a secret that is not there")
	}
}

func TestHubRadiusPageClusterMember(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	t.Run("server", func(t *testing.T) {
		// A Cluster Member refuses GetHub (46) before anything about the
		// RADIUS server is read: the page of every Virtual Hub page there.
		r := server.get("/hub/properties/radius?hub=HQ")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `id="hub-member"`, e.tr("hubmember.title"))
		if strings.Contains(r.Body.String(), `action="/hub/properties/radius"`) {
			t.Error("a form on the page of a cluster member")
		}
		if n := e.fake.MethodCount("GetHubRadius"); n != 0 {
			t.Errorf("GetHubRadius called %d times on a member", n)
		}
	})
	t.Run("hub", func(t *testing.T) {
		// The member refuses the Virtual Hub Administrator: the session ends.
		wantRedirect(t, hub.get("/hub/properties/radius?hub=HQ"), "/login?notice="+noticeSessionExpired)
	})
}

func TestHubRadiusPageGetRefusedMember(t *testing.T) {
	// On a cluster member the read of the RADIUS server itself can be the
	// call refused with 33 (the Admin Options read went through).
	e, server, _ := propsEnv(t)
	e.fake.RefuseOnce("GetHubRadius", 33)
	r := server.get(radiusHQ)
	if r.Code != http.StatusConflict {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantErrorPage(t, r, propsHQ)
	wantBody(t, r, e.tr("hubradius.member"))
	if strings.Contains(r.Body.String(), `action="/hub/properties/radius"`) {
		t.Error("a form on the page of a cluster member")
	}
}

const (
	radiusHQ    = "/hub/properties/radius?hub=HQ"
	radiusHosts = "a.example, b.example;c.example"
	// typedSecret is a secret typed into the form; like radiusSecret it must
	// never come out of the panel.
	typedSecret = "Typed-Secret-77"
)

// radiusInUse is a RADIUS server set on HQ, with the secret radiusSecret.
var radiusInUse = rpcapi.Radius{RadiusServerName: "r1.example", RadiusPort: 1812, RadiusSecret: radiusSecret, RadiusRetryInterval: 3000}

// radiusPost posts the RADIUS form of HQ with b's CSRF token and the pairs
// kv; a name given twice is sent twice.
func radiusPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	f := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return b.post("/hub/properties/radius", f)
}

// radiusOn is the form that keeps radiusInUse as it is, secret fields empty,
// followed by more.
func radiusOn(more ...string) []string {
	return append([]string{"use", "1", "host", "r1.example", "port", "1812", "interval", "3000"}, more...)
}

// radiusSaved is the tab of HQ with the notice key.
func radiusSaved(key string) string { return withNotice(radiusHQ, key) }

// wantNoRadiusSecret fails when one of the secrets is in body.
func wantNoRadiusSecret(t *testing.T, what, body string, secrets ...string) {
	t.Helper()
	for _, s := range append([]string{radiusSecret, typedSecret}, secrets...) {
		if s == "" {
			continue
		}
		if strings.Contains(body, s) || strings.Contains(body, html.EscapeString(s)) {
			t.Errorf("%s holds the secret %q", what, s)
		}
	}
}

// inputValueRe is the value of an <input>.
var inputValueRe = regexp.MustCompile(` value="([^"]*)"`)

// hiddenFieldsRe is a hidden field of the confirmation page.
var hiddenFieldsRe = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// confirmForm is what the confirmation page body posts to the tab: the hidden
// fields of its form.
func confirmForm(body string) url.Values {
	f := url.Values{}
	for _, m := range hiddenFieldsRe.FindAllStringSubmatch(formOf(body, "/hub/properties/radius"), -1) {
		f.Add(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	return f
}

func TestHubRadiusSave(t *testing.T) {
	cases := []struct {
		name   string
		before rpcapi.Radius
		form   []string
		notice string
		after  rpcapi.Radius
	}{
		{
			name:   "on from off",
			form:   []string{"use", "1", "host", radiusHosts, "port", "1812", "secret", " s3 cr€t ", "secret2", " s3 cr€t ", "interval", "2000"},
			notice: "hubradius.saved",
			after:  rpcapi.Radius{RadiusServerName: radiusHosts, RadiusPort: 1812, RadiusSecret: " s3 cr€t ", RadiusRetryInterval: 2000},
		},
		{
			name:   "host trimmed at the edges",
			form:   []string{"use", "1", "host", " \t r1.example ; r2.example \t", "port", "1812", "secret", "Trim-Case-Secret", "secret2", "Trim-Case-Secret", "interval", "1000"},
			notice: "hubradius.saved",
			after:  rpcapi.Radius{RadiusServerName: "r1.example ; r2.example", RadiusPort: 1812, RadiusSecret: "Trim-Case-Secret", RadiusRetryInterval: 1000},
		},
		{
			name:   "limits",
			form:   []string{"use", "1", "host", strings.Repeat("h", 255), "port", "65535", "secret", strings.Repeat("s", 255), "secret2", strings.Repeat("s", 255), "interval", "15000"},
			notice: "hubradius.saved",
			after:  rpcapi.Radius{RadiusServerName: strings.Repeat("h", 255), RadiusPort: 65535, RadiusSecret: strings.Repeat("s", 255), RadiusRetryInterval: 15000},
		},
		{
			name:   "empty secret from off",
			form:   []string{"use", "1", "host", "r1.example", "port", "1", "empty_secret", "1", "interval", "1000"},
			notice: "hubradius.saved",
			after:  rpcapi.Radius{RadiusServerName: "r1.example", RadiusPort: 1, RadiusRetryInterval: 1000},
		},
		{
			name:   "port only, secret kept",
			before: radiusInUse,
			form:   []string{"use", "1", "host", "r1.example", "port", "1645", "secret", "", "secret2", "", "interval", "3000"},
			notice: "hubradius.saved",
			after:  rpcapi.Radius{RadiusServerName: "r1.example", RadiusPort: 1645, RadiusSecret: radiusSecret, RadiusRetryInterval: 3000},
		},
		{
			name:   "new secret",
			before: radiusInUse,
			form:   radiusOn("secret", typedSecret, "secret2", typedSecret),
			notice: "hubradius.saved",
			after:  rpcapi.Radius{RadiusServerName: "r1.example", RadiusPort: 1812, RadiusSecret: typedSecret, RadiusRetryInterval: 3000},
		},
		{
			name:   "empty secret",
			before: radiusInUse,
			form:   radiusOn("empty_secret", "1"),
			notice: "hubradius.saved",
			after:  rpcapi.Radius{RadiusServerName: "r1.example", RadiusPort: 1812, RadiusRetryInterval: 3000},
		},
		{
			name:   "off when already off",
			form:   []string{"host", "", "port", "1812", "interval", "1000"},
			notice: "hubradius.removed",
		},
		{
			// Nothing typed: turning off reads neither the port nor the
			// interval. Something typed is TestHubRadiusSaveUseRequired.
			name:   "off when already off, nothing typed",
			form:   []string{"host", " \t ", "port", "abc", "interval", ""},
			notice: "hubradius.removed",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, server, _ := propsEnv(t)
			e.fake.SetHubRadiusState("HQ", c.before)
			flushes, sets := e.fake.MethodCount("Flush"), e.fake.MethodCount("SetHubRadius")
			wantRedirect(t, radiusPost(server, c.form...), radiusSaved(c.notice))
			if got := e.fake.HubRadius("HQ"); got != c.after {
				t.Errorf("state %+v, want %+v", got, c.after)
			}
			if e.fake.MethodCount("SetHubRadius") != sets+1 {
				t.Error("not one SetHubRadius")
			}
			if e.fake.MethodCount("Flush") != flushes+1 {
				t.Error("no Flush after the write of the server administrator")
			}
			r := server.get(radiusSaved(c.notice))
			wantBody(t, r, `class="alert ok"`, e.tr(c.notice))
			wantNoRadiusSecret(t, "the page", r.Body.String(), c.after.RadiusSecret)
		})
	}
}

func TestHubRadiusSaveOffSends(t *testing.T) {
	// Turning off sends what Server Manager sends: all empty, all zero.
	e, server, _ := propsEnv(t)
	wantRedirect(t, radiusPost(server, "host", "", "port", "1812", "interval", "1000"), radiusSaved("hubradius.removed"))
	var p rpcapi.Radius
	if err := json.Unmarshal(e.fake.LastParams("SetHubRadius"), &p); err != nil {
		t.Fatal(err)
	}
	if want := (rpcapi.Radius{HubName: "HQ"}); p != want {
		t.Errorf("sent %+v, want %+v", p, want)
	}
}

func TestHubRadiusSaveUseRequired(t *testing.T) {
	// RADIUS off and the Use box not ticked: settings typed are not thrown
	// away with a "removed", the form comes back asking for the box.
	cases := []struct {
		name  string
		form  []string
		host  string
		typed bool // a secret typed, to be typed again
	}{
		{name: "host", form: []string{"host", "r1.example", "port", "1812", "interval", "1000"}, host: "r1.example"},
		{name: "host with spaces", form: []string{"host", " r1.example ", "port", "1812", "interval", "1000"}, host: " r1.example "},
		{name: "host control", form: []string{"host", "\x01", "port", "1812", "interval", "1000"}},
		{name: "secret", form: []string{"host", "", "port", "1812", "interval", "1000", "secret", typedSecret}, typed: true},
		{name: "confirmation", form: []string{"host", "", "port", "1812", "interval", "1000", "secret2", typedSecret}, typed: true},
		{name: "empty secret box", form: []string{"host", "", "port", "1812", "interval", "1000", "empty_secret", "1"}},
		{name: "everything", form: []string{"host", radiusHosts, "port", "1645", "interval", "2000", "secret", typedSecret, "secret2", typedSecret}, host: radiusHosts, typed: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, server, _ := propsEnv(t)
			sets := e.fake.MethodCount("SetHubRadius")
			r := radiusPost(server, c.form...)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, "use", e.tr("hubradius.use_required"))
			body := r.Body.String()
			wantNoRadiusSecret(t, "the form", body)
			if c.typed {
				wantFieldError(t, r, "secret", e.tr("hubradius.secret_retype"))
			} else if strings.Contains(body, e.tr("hubradius.secret_retype")) {
				t.Error("asks to type again a secret that was not typed")
			}
			f := formOf(body, "/hub/properties/radius")
			if in := radiusInput(f, "use"); strings.Contains(in, "checked") {
				t.Errorf("use box ticked by the panel: %s", in)
			}
			if c.host != "" {
				if m := inputValueRe.FindStringSubmatch(radiusInput(f, "host")); m == nil || html.UnescapeString(m[1]) != c.host {
					t.Errorf("host not shown as typed: %s", radiusInput(f, "host"))
				}
			}
			if slices.Contains(c.form, "empty_secret") && !strings.Contains(radiusInput(f, "empty_secret"), "checked") {
				t.Error("the empty secret box is not ticked as sent")
			}
			if e.fake.MethodCount("SetHubRadius") != sets || e.fake.HubRadius("HQ") != (rpcapi.Radius{}) {
				t.Error("written")
			}
			if strings.Contains(e.audit.String(), "hub_radius_set") {
				t.Errorf("audit of a write not made:\n%s", e.audit.String())
			}
		})
	}
	e, _, _ := propsEnv(t)
	for key, want := range map[string][2]string{
		"hubradius.use_required":  {"Spunta «Usa un server RADIUS» per impostarlo.", "Tick “Use a RADIUS server” to set it."},
		"hubradius.secret_retype": {"Scrivi di nuovo il segreto: per sicurezza non viene mai rimandato alla pagina.", "Type the secret again: for security it is never sent back to the page."},
	} {
		if got := e.trLang("it", key); got != want[0] {
			t.Errorf("it %s %q", key, got)
		}
		if got := e.tr(key); got != want[1] {
			t.Errorf("en %s %q", key, got)
		}
	}
}

func TestHubRadiusSaveTwice(t *testing.T) {
	// The same form sent twice (a double click) is saved both times.
	e, server, _ := propsEnv(t)
	form := []string{"use", "1", "host", radiusHosts, "port", "1812", "secret", typedSecret, "secret2", typedSecret, "interval", "2000"}
	for i := range 2 {
		if r := radiusPost(server, form...); r.Code != http.StatusSeeOther || r.Header().Get("Location") != radiusSaved("hubradius.saved") {
			t.Fatalf("post %d: code %d Location %q", i+1, r.Code, r.Header().Get("Location"))
		}
	}
	if got, want := e.fake.HubRadius("HQ"), (rpcapi.Radius{RadiusServerName: radiusHosts, RadiusPort: 1812, RadiusSecret: typedSecret, RadiusRetryInterval: 2000}); got != want {
		t.Errorf("state %+v", got)
	}
	// And once in use, the same form with the secret fields left empty too.
	for i := range 2 {
		wantRedirect(t, radiusPost(server, "use", "1", "host", radiusHosts, "port", "1812", "interval", "2000"), radiusSaved("hubradius.saved"))
		if e.fake.HubRadius("HQ").RadiusSecret != typedSecret {
			t.Fatalf("post %d: secret lost", i+1)
		}
	}
}

func TestHubRadiusSaveFieldErrors(t *testing.T) {
	long := strings.Repeat("a", 256)
	cases := []struct {
		name   string
		before rpcapi.Radius
		host   string
		port   string
		ival   string
		more   []string
		field  string
		key    string
		args   []any
	}{
		{name: "host empty", field: "host", key: "hubradius.host_required"},
		{name: "host spaces", host: "  \t ", field: "host", key: "hubradius.host_required"},
		{name: "host separators", host: ",;", field: "host", key: "hubradius.host_required"},
		{name: "host spaced separator", host: " , ", field: "host", key: "hubradius.host_required"},
		{name: "host too long", host: long, field: "host", key: "hubradius.host_too_long"},
		{name: "host too long after trim", host: " " + long + " ", field: "host", key: "hubradius.host_too_long"},
		{name: "host control", host: "r1.example\x01", field: "host", key: "hubradius.host_bad"},
		{name: "host newline", host: "r1.example\nr2.example", field: "host", key: "hubradius.host_bad"},
		{name: "port 0", port: "0", field: "port", key: "hubradius.port_bad"},
		{name: "port 65536", port: "65536", field: "port", key: "hubradius.port_bad"},
		{name: "port abc", port: "abc", field: "port", key: "hubradius.port_bad"},
		{name: "port empty", port: "", field: "port", key: "hubradius.port_bad"},
		{name: "port sign", port: "+1812", field: "port", key: "hubradius.port_bad"},
		{name: "interval 999", ival: "999", field: "interval", key: "hubradius.interval_bad", args: []any{1000, 15000}},
		{name: "interval 15001", ival: "15001", field: "interval", key: "hubradius.interval_bad", args: []any{1000, 15000}},
		{name: "interval empty", ival: "", field: "interval", key: "hubradius.interval_bad", args: []any{1000, 15000}},
		{name: "secrets differ", more: []string{"secret", typedSecret, "secret2", typedSecret + "x"}, field: "secret2", key: "hubradius.secret_mismatch"},
		{name: "confirmation only", before: radiusInUse, more: []string{"secret2", typedSecret}, field: "secret2", key: "hubradius.secret_mismatch"},
		{name: "secret too long", more: []string{"secret", typedSecret + long, "secret2", typedSecret + long}, field: "secret", key: "hubradius.secret_too_long"},
		{name: "secret control", more: []string{"secret", typedSecret + "\x07", "secret2", typedSecret + "\x07"}, field: "secret", key: "hubradius.secret_bad"},
		{name: "secret and empty", before: radiusInUse, more: []string{"secret", typedSecret, "secret2", typedSecret, "empty_secret", "1"}, field: "secret", key: "hubradius.secret_conflict"},
		{name: "secret required", field: "secret", key: "hubradius.secret_required"},
		// A new secret typed twice is lost when the form comes back for
		// another field: the secret field says to type it again.
		{name: "new secret and bad port", before: radiusInUse, port: "0", more: []string{"secret", typedSecret, "secret2", typedSecret}, field: "port", key: "hubradius.port_bad"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, server, _ := propsEnv(t)
			e.fake.SetHubRadiusState("HQ", c.before)
			host, port, ival := "r1.example", "1812", "3000"
			if c.field == "host" {
				host = c.host
			}
			if c.field == "port" {
				port = c.port
			}
			if c.field == "interval" {
				ival = c.ival
			}
			more := c.more
			if more == nil && c.key != "hubradius.secret_required" {
				more = []string{"secret", typedSecret, "secret2", typedSecret}
			}
			sets := e.fake.MethodCount("SetHubRadius")
			r := radiusPost(server, append([]string{"use", "1", "host", host, "port", port, "interval", ival}, more...)...)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, c.field, e.tr(c.key, c.args...))
			body := r.Body.String()
			wantNoRadiusSecret(t, "the form", body)
			// A secret typed and not shown again: the secret field asks for
			// it again, unless it has an error of its own.
			if typed := slices.Contains(more, "secret") || slices.Contains(more, "secret2"); typed && c.field != "secret" {
				wantFieldError(t, r, "secret", e.tr("hubradius.secret_retype"))
			} else if strings.Contains(body, e.tr("hubradius.secret_retype")) {
				t.Error("asks to type again a secret that was not typed, or hides the error of the secret")
			}
			f := formOf(body, "/hub/properties/radius")
			if in := radiusInput(f, "use"); !strings.Contains(in, " checked") {
				t.Errorf("use box: %s", in)
			}
			typed := map[string]string{"port": port, "interval": ival}
			if !hasControl(host) {
				typed["host"] = host
			}
			for field, want := range typed {
				in := radiusInput(f, field)
				if m := inputValueRe.FindStringSubmatch(in); m == nil || html.UnescapeString(m[1]) != want {
					t.Errorf("%s: %s, want value %q", field, in, want)
				}
			}
			for _, field := range []string{"secret", "secret2"} {
				if in := radiusInput(f, field); in == "" || strings.Contains(in, "value=") {
					t.Errorf("%s: %s", field, in)
				}
			}
			if c.key == "hubradius.secret_conflict" && !strings.Contains(radiusInput(f, "empty_secret"), "checked") {
				t.Error("the empty secret box is not ticked as sent")
			}
			if e.fake.MethodCount("SetHubRadius") != sets {
				t.Error("SetHubRadius called for a bad form")
			}
			if got := e.fake.HubRadius("HQ"); got != c.before {
				t.Errorf("state %+v", got)
			}
		})
	}
}

func TestHubRadiusRemove(t *testing.T) {
	e, server, _ := propsEnv(t)
	e.fake.SetHubRadiusState("HQ", radiusInUse)
	sets := e.fake.MethodCount("SetHubRadius")

	// Turning off a RADIUS server in use asks first, and writes nothing.
	r := radiusPost(server, "host", "r1.example", "port", "1812", "interval", "3000", "secret", typedSecret, "secret2", typedSecret)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, "btn danger", `action="/hub/properties/radius"`, `name="confirm" value="yes"`, `name="hub" value="HQ"`,
		e.tr("hubradius.off_head", isolate("HQ")), e.tr("hubradius.off_body"), `href="`+radiusHQ+`"`)
	if e.tr("hubradius.off_body") != "Users with RADIUS authentication will no longer be able to sign in to this Virtual Hub." {
		t.Errorf("off_body %q", e.tr("hubradius.off_body"))
	}
	if got := e.trLang("it", "hubradius.off_body"); got != "Gli utenti con autenticazione RADIUS non potranno più accedere a questo Virtual Hub." {
		t.Errorf("it off_body %q", got)
	}
	wantNoRadiusSecret(t, "the confirmation", body)
	if strings.Contains(body, `name="use"`) || strings.Contains(body, `name="empty_secret"`) {
		t.Errorf("the confirmation turns RADIUS on:\n%s", body)
	}
	// Turning off reads no field: the confirmation carries none, so it is not
	// "something typed" should RADIUS be off by the time it is posted.
	for _, field := range []string{"host", "port", "interval"} {
		if strings.Contains(body, `name="`+field+`"`) {
			t.Errorf("the confirmation carries %s", field)
		}
	}
	if e.fake.MethodCount("SetHubRadius") != sets || e.fake.HubRadius("HQ") != radiusInUse {
		t.Fatal("written before the confirmation")
	}

	// The confirmation posts it again with confirm=yes: off.
	form := confirmForm(body)
	if form.Get("confirm") != "yes" || form.Get("csrf") == "" {
		t.Fatalf("confirmation form %v", form)
	}
	wantRedirect(t, server.post("/hub/properties/radius", form), radiusSaved("hubradius.removed"))
	if got := e.fake.HubRadius("HQ"); got != (rpcapi.Radius{}) {
		t.Errorf("state %+v", got)
	}
	if !auditLine(e, `"action":"hub_radius_set"`, `"role":"server_admin"`, `"hub":"HQ"`, `"object":"off"`, `"method":"SetHubRadius"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	r = server.get(radiusSaved("hubradius.removed"))
	wantBody(t, r, e.tr("hubradius.removed"), e.tr("hubradius.state_off"))
	wantNoRadiusSecret(t, "the audit and log", e.audit.String())

	// Turned off by someone else between the confirmation and its post: the
	// confirmation still turns off, it is not a form with settings typed.
	e.fake.SetHubRadiusState("HQ", radiusInUse)
	r = radiusPost(server, "host", "r1.example", "port", "1812", "interval", "3000")
	e.fake.SetHubRadiusState("HQ", rpcapi.Radius{})
	wantRedirect(t, server.post("/hub/properties/radius", confirmForm(r.Body.String())), radiusSaved("hubradius.removed"))
}

func TestHubRadiusOutcomes(t *testing.T) {
	t.Run("not applied", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetHubRadiusState("HQ", radiusInUse)
		e.fake.ReplyOnce("SetHubRadius", nil)
		wantRedirect(t, radiusPost(server, "use", "1", "host", "r1.example", "port", "1645", "interval", "3000"), radiusSaved("hubradius.not_applied"))
		if e.fake.HubRadius("HQ") != radiusInUse {
			t.Error("state changed")
		}
		wantBody(t, server.get(radiusSaved("hubradius.not_applied")), `class="alert warn"`, e.tr("hubradius.not_applied"))
		// Only the secret differs: not applied either.
		e.fake.ReplyOnce("SetHubRadius", nil)
		wantRedirect(t, radiusPost(server, radiusOn("secret", typedSecret, "secret2", typedSecret)...), radiusSaved("hubradius.not_applied"))
		// Turning off that leaves a server: not applied.
		e.fake.ReplyOnce("SetHubRadius", nil)
		wantRedirect(t, radiusPost(server, "confirm", "yes"), radiusSaved("hubradius.not_applied"))
		// A notice that is not in the list is not shown.
		if r := server.get(radiusSaved("hubradius.other")); strings.Contains(r.Body.String(), "hubradius.other") {
			t.Error("a notice outside the list")
		}
	})
	t.Run("unverified", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetHubRadiusState("HQ", radiusInUse)
		// The read under the lock goes through, the read back is refused.
		e.fake.RefuseAfter("GetHubRadius", 1, 1)
		wantRedirect(t, radiusPost(server, "use", "1", "host", "r1.example", "port", "1645", "interval", "3000"), radiusSaved("hubradius.unverified"))
		if e.fake.HubRadius("HQ").RadiusPort != 1645 {
			t.Error("not written")
		}
		wantBody(t, server.get(radiusSaved("hubradius.unverified")), `class="alert warn"`, e.tr("hubradius.unverified"))
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetHubRadiusState("HQ", radiusInUse)
		e.fake.DropAfter("SetHubRadius")
		sets := e.fake.MethodCount("SetHubRadius")
		r := radiusPost(server, "use", "1", "host", radiusHosts, "port", "1645", "interval", "3000", "secret", typedSecret, "secret2", typedSecret)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubradius.current", isolate("HQ"), isolate(radiusHosts), 1645))
		wantNoRadiusSecret(t, "the page of an uncertain write", r.Body.String())
		if e.fake.MethodCount("SetHubRadius") != sets+1 {
			t.Error("SetHubRadius retried")
		}
		if e.tr("hubradius.current", "HQ", "h", 1) != "Virtual Hub HQ now uses the RADIUS server h, port 1." {
			t.Errorf("current %q", e.tr("hubradius.current", "HQ", "h", 1))
		}
		if got := e.trLang("it", "hubradius.current", "HQ", "h", 1); got != "Il Virtual Hub HQ usa ora il server RADIUS h, porta 1." {
			t.Errorf("it current %q", got)
		}
		// Turning off, uncertain: the page says there is no server now.
		e.fake.DropAfter("SetHubRadius")
		r = radiusPost(server, "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubradius.current_none", isolate("HQ")))
		wantNoRadiusSecret(t, "the page of an uncertain write", r.Body.String())
		wantNoRadiusSecret(t, "the audit and log", e.audit.String())
	})
}

func TestHubRadiusSaveRefused(t *testing.T) {
	t.Run("restricted", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetRadiusRestricted(true)
		r := radiusPost(server, radiusOn("secret", typedSecret, "secret2", typedSecret)...)
		wantErrorPage(t, r, radiusHQ)
		wantBody(t, r, e.tr("error.api", 147), e.tr("hubradius.restricted"))
		wantNoRadiusSecret(t, "the error page", r.Body.String())
		if got := e.trLang("it", "hubradius.restricted"); got != "Questa installazione di SoftEther non permette l'autenticazione RADIUS (funzioni enterprise limitate sull'open source)." {
			t.Errorf("it restricted %q", got)
		}
		if e.fake.HubRadius("HQ") != (rpcapi.Radius{}) {
			t.Error("state changed")
		}
		if !auditLine(e, `"action":"hub_radius_set"`, `"object":"r1.example:1812"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		// Turning off stays allowed.
		wantRedirect(t, radiusPost(server, "confirm", "yes"), radiusSaved("hubradius.removed"))
	})
	t.Run("member", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetHubRadiusState("HQ", radiusInUse)
		e.fake.RefuseOnce("SetHubRadius", 33)
		r := radiusPost(server, "use", "1", "host", "r1.example", "port", "1645", "interval", "3000")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantErrorPage(t, r, propsHQ)
		wantBody(t, r, e.tr("hubradius.member"))
		// A member refuses the read under the lock already: nothing is sent.
		e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
		sets := e.fake.MethodCount("SetHubRadius")
		r = radiusPost(server, "use", "1", "host", "r1.example", "port", "1645", "interval", "3000")
		if r.Code != http.StatusConflict {
			t.Fatalf("member: code %d", r.Code)
		}
		wantBody(t, r, `id="hub-member"`)
		if e.fake.MethodCount("SetHubRadius") != sets {
			t.Error("SetHubRadius sent on a member")
		}
	})
	t.Run("hub gone", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("SetHubRadius", 8)
		if r := radiusPost(server, radiusOn("empty_secret", "1")...); r.Code != http.StatusNotFound {
			t.Errorf("deleted Hub: code %d", r.Code)
		}
		if r := server.post("/hub/properties/radius", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"GHOST"}, "use": {"1"}}); r.Code != http.StatusNotFound {
			t.Errorf("GHOST: code %d", r.Code)
		}
	})
	t.Run("other error", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("SetHubRadius", 58)
		r := radiusPost(server, radiusOn("secret", typedSecret, "secret2", typedSecret)...)
		wantErrorPage(t, r, "")
		wantBody(t, r, e.tr("error.api", 58))
		wantNoRadiusSecret(t, "the error page", r.Body.String())
	})
}

func TestHubRadiusSaveHubAdmin(t *testing.T) {
	e, _, hub := propsEnv(t)
	flushes := e.fake.MethodCount("Flush")
	wantRedirect(t, radiusPost(hub, "use", "1", "host", radiusHosts, "port", "1812", "secret", typedSecret, "secret2", typedSecret, "interval", "2000"), radiusSaved("hubradius.saved"))
	if got, want := e.fake.HubRadius("HQ"), (rpcapi.Radius{RadiusServerName: radiusHosts, RadiusPort: 1812, RadiusSecret: typedSecret, RadiusRetryInterval: 2000}); got != want {
		t.Errorf("state %+v", got)
	}
	if e.fake.MethodCount("Flush") != flushes {
		t.Error("Flush for the Virtual Hub Administrator")
	}
	if !auditLine(e, `"action":"hub_radius_set"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"object":"`+radiusHosts+`:1812"`, `"method":"SetHubRadius"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	// Turning off, with the confirmation.
	r := radiusPost(hub)
	wantBody(t, r, e.tr("hubradius.off_head", isolate("HQ")))
	wantRedirect(t, hub.post("/hub/properties/radius", confirmForm(r.Body.String())), radiusSaved("hubradius.removed"))
	if e.fake.HubRadius("HQ").RadiusServerName != "" {
		t.Error("still in use")
	}
	// Another Hub in the form: refused before any call.
	before := e.fake.Requests()
	if r := hub.post("/hub/properties/radius", url.Values{"csrf": {hub.sessionCSRF()}, "hub": {"Branch"}, "use": {"1"}}); r.Code != http.StatusForbidden {
		t.Errorf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}
	// A 52 of the server is the page of a denied write.
	e.fake.RefuseOnce("SetHubRadius", 52)
	r = radiusPost(hub, "use", "1", "host", "r1.example", "port", "1812", "interval", "1000", "empty_secret", "1")
	if r.Code != http.StatusForbidden {
		t.Fatalf("52: code %d", r.Code)
	}
	wantBody(t, r, e.tr("hub.denied"))
	wantNoRadiusSecret(t, "the audit and log", e.audit.String())
}

func TestHubRadiusSaveBadRequests(t *testing.T) {
	e, server, _ := propsEnv(t)
	e.fake.SetHubRadiusState("HQ", radiusInUse)
	sets := e.fake.MethodCount("SetHubRadius")
	// No CSRF token.
	if r := server.post("/hub/properties/radius", url.Values{"hub": {"HQ"}, "use": {"1"}, "host": {"x"}, "port": {"1"}, "interval": {"1000"}, "empty_secret": {"1"}}); r.Code != http.StatusForbidden {
		t.Errorf("no CSRF: code %d", r.Code)
	}
	// A field sent twice, or a box with another value.
	for _, form := range [][]string{
		radiusOn("use", "1"),
		radiusOn("host", "r2.example"),
		radiusOn("interval", "2000"),
		radiusOn("secret", "a", "secret", "a", "secret2", "a"),
		radiusOn("secret", "a", "secret2", "a", "secret2", "a"),
		radiusOn("empty_secret", "1", "empty_secret", "1"),
		radiusOn("confirm", "yes", "confirm", "yes"),
		{"use", "on", "host", "r1.example", "port", "1812", "interval", "3000"},
		radiusOn("empty_secret", "yes"),
		{"confirm", "no"},
	} {
		if r := radiusPost(server, form...); r.Code != http.StatusBadRequest {
			t.Errorf("%q: code %d", form, r.Code)
		}
	}
	if e.fake.MethodCount("SetHubRadius") != sets || e.fake.HubRadius("HQ") != radiusInUse {
		t.Error("written")
	}
}

func TestParseRadiusForm(t *testing.T) {
	f, ok := parseRadiusForm(url.Values{"use": {"1"}, "empty_secret": {"1"}, "host": {" h "}, "port": {"1"}, "interval": {"2"}, "secret": {" s "}, "secret2": {" t "}})
	if want := (radiusForm{Use: true, EmptySecret: true, Host: " h ", Port: "1", Interval: "2", Secret: " s ", Secret2: " t "}); !ok || f != want {
		t.Errorf("got %+v %v", f, ok)
	}
	if f, ok := parseRadiusForm(url.Values{}); !ok || f != (radiusForm{}) {
		t.Errorf("empty: %+v %v", f, ok)
	}
	for _, v := range []url.Values{{"port": {"1", "2"}}, {"use": {"yes"}}, {"empty_secret": {"0"}}, {"secret2": {"", ""}}} {
		if _, ok := parseRadiusForm(v); ok {
			t.Errorf("%v accepted", v)
		}
	}
}

func TestHubRadiusNoSecretLogged(t *testing.T) {
	// Every path of the tab, with the operational log at debug level: the
	// secrets never reach a page, the audit or the log.
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e := newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	e.fake.SetPassword(adminPassword)
	e.writeAdminIP("127.0.0.1/32\n::1/128\n")
	e.srv.ProbeOnce(context.Background())
	e.fake.SetHubs("HQ")
	e.fake.SetHubRadiusState("HQ", radiusInUse)
	b := e.browser()
	b.mustLogin(adminPassword)

	const other = "Other-Secret-99"
	with := func(s string) []string {
		return []string{"use", "1", "host", radiusHosts, "port", "1812", "interval", "2000", "secret", s, "secret2", s}
	}
	var pages []string
	add := func(r *httptest.ResponseRecorder) { pages = append(pages, r.Body.String()) }
	add(b.get(radiusHQ))
	add(radiusPost(b, radiusOn()...))                                                             // keep
	add(radiusPost(b, append(with(typedSecret)[:8], "secret", typedSecret, "secret2", other)...)) // 400 mismatch
	add(radiusPost(b, with(typedSecret+"\x07")...))                                               // 400
	add(radiusPost(b, with(typedSecret)...))                                                      // saved
	add(b.get(radiusSaved("hubradius.saved")))
	e.fake.ReplyOnce("SetHubRadius", nil)
	add(radiusPost(b, with(other)...)) // not applied
	e.fake.RefuseAfter("GetHubRadius", 1, 1)
	add(radiusPost(b, with(other)...)) // unverified
	e.fake.DropAfter("SetHubRadius")
	add(radiusPost(b, with(other)...)) // uncertain
	e.fake.RefuseOnce("SetHubRadius", 58)
	add(radiusPost(b, with(typedSecret)...)) // refused
	e.fake.SetRadiusRestricted(true)
	add(radiusPost(b, with(typedSecret)...)) // 147
	e.fake.SetRadiusRestricted(false)
	add(radiusPost(b, "secret", other, "secret2", other)) // confirmation
	add(radiusPost(b, "confirm", "yes", "secret", other, "secret2", other))
	for i, p := range pages {
		wantNoRadiusSecret(t, fmt.Sprintf("page %d", i), p, other)
	}
	log := e.audit.String()
	if !strings.Contains(log, `"level":"DEBUG"`) && !strings.Contains(log, "level=DEBUG") {
		t.Fatalf("no debug log captured:\n%s", log)
	}
	wantNoRadiusSecret(t, "the audit and log", log, other)
}
