// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"crypto/tls"
	"errors"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/setup"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

const (
	// factoryHub and factoryUser are what the test adds to the server, and
	// Restore to Factory Default must erase.
	factoryHub  = "EXTRA"
	factoryUser = "mario"

	factoryPage = "/server/config/factory"
)

// factoryNameRe finds the name the page asks the administrator to type.
var factoryNameRe = regexp.MustCompile(`<label for="confirm">[^<]*<code class="fp">([^<]+)</code>`)

// factoryText is the text of the outcome alert of the page.
func factoryText(body string) string {
	m := regexp.MustCompile(`(?s)id="factory-result".*?</div></div>`).FindString(body)
	return strings.Join(strings.Fields(html.UnescapeString(tagRe.ReplaceAllString(m, " "))), " ")
}

// TestRealFactoryReset drives Restore to Factory Default against the real
// server, on the Developer Edition and the Stable Edition. The server has one
// more Virtual Hub with a user in it; after the reset asked from the panel it
// has the Virtual Hub DEFAULT alone, the administrator password of the session
// is still its password (and no other is accepted), the panel trusts its new
// certificate and goes on working without passing through /setup or /login.
//
// The subtests share the server and run in this order: "tls13" resets with the
// switch on (TLS 1.2 is then refused), "plain" resets again with the switch
// off (TLS 1.2 is accepted again: the reset undoes the switch too) and then
// kills the server, to prove that the password the panel set again is on the
// disk and not only in the memory of the server.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealFactoryReset
func TestRealFactoryReset(t *testing.T) {
	for _, edition := range []struct {
		name  string
		start func(*testing.T) (VPNServer, func())
	}{
		{"developer", func(t *testing.T) (VPNServer, func()) { return StartVPNServerNamed(t) }},
		{"stable", func(t *testing.T) (VPNServer, func()) { return StartStableVPNServerNamed(t) }},
	} {
		t.Run(edition.name, func(t *testing.T) {
			testRealFactoryReset(t, edition.start)
		})
	}
}

func testRealFactoryReset(t *testing.T, start func(*testing.T) (VPNServer, func())) {
	srv, _ := start(t)
	log := &logBuffer{}
	d := newDaemonLog(t, srv.APIURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	cred := rpc.Credential{Password: adminPassword}

	// api is a client of its own for each call: the checks must not lean on
	// what a connection of the panel learnt, and the pin is read again.
	api := func() rpcapi.API { return rpcapi.New(rpc.NewClient(srv.APIURL, d.pins, false)) }
	hubs := func(t *testing.T) []string {
		t.Helper()
		got, err := api().EnumHub(callCtx(t), cred)
		if err != nil {
			t.Fatalf("EnumHub: %v", err)
		}
		var names []string
		for _, h := range got.HubList {
			names = append(names, h.HubName)
		}
		return names
	}
	addHub := func(t *testing.T) {
		t.Helper()
		ctx := callCtx(t)
		if _, err := api().CreateHub(ctx, cred, rpcapi.CreateHub{HubName: factoryHub, AdminPasswordPlainText: usersHubPwd, Online: true}); err != nil {
			t.Fatalf("CreateHub %s: %v", factoryHub, err)
		}
		if _, err := api().CreateUser(ctx, cred, rpcapi.SetUser{HubName: factoryHub, Name: factoryUser, AuthType: rpcapi.UserAuthTypeAnonymous}); err != nil {
			t.Fatalf("CreateUser %s: %v", factoryUser, err)
		}
	}
	pin := func(t *testing.T) string {
		t.Helper()
		fp, ok, err := d.pins.Load()
		if err != nil || !ok {
			t.Fatalf("the pin of the panel = %q (found %v), %v", fp, ok, err)
		}
		return fp
	}
	// reset is what the administrator does: the page, the download, the name
	// typed, the switch as asked. It returns the answer and how long it took.
	reset := func(t *testing.T, d *daemon, tls13 bool) (*httptest.ResponseRecorder, time.Duration) {
		t.Helper()
		if rec := d.do("GET", "/server/config/download", nil); rec.Code != http.StatusOK {
			t.Fatalf("download: %s", brief(rec))
		}
		page := d.do("GET", factoryPage, nil)
		if page.Code != http.StatusOK {
			t.Fatalf("GET %s: %s", factoryPage, brief(page))
		}
		body := page.Body.String()
		m := factoryNameRe.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("the page does not say what to type:\n%s", body)
		}
		form := formFromPage(t, body, factoryPage)
		if form.Get("tls13only") != "on" {
			t.Error("the switch of TLS 1.3 is not on when the page opens")
		}
		form.Set("confirm", html.UnescapeString(m[1]))
		if !tls13 {
			form.Del("tls13only")
		}
		began := time.Now()
		rec := d.do("POST", factoryPage, form)
		return rec, time.Since(began)
	}
	// wantReset checks what every reset must leave, whatever the switch.
	wantReset := func(t *testing.T, d *daemon, rec *httptest.ResponseRecorder, oldPin string, off int) {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s: %s", factoryPage, brief(rec))
		}
		text := factoryText(rec.Body.String())
		if want := catalogText(t, "factory.outcome.done"); !strings.Contains(text, want) {
			t.Fatalf("the outcome is %q, want %q in it", text, want)
		}
		noSecret(t, "the result page", rec.Body.String(), adminPassword)

		if got := hubs(t); len(got) != 1 || got[0] != "DEFAULT" {
			t.Errorf("Virtual Hubs after the reset = %q, want DEFAULT alone", got)
		}
		// The password of the session is the password of the server, and
		// the server has one: no other is accepted, not even the empty one.
		for what, c := range map[string]rpc.Credential{"a wrong password": {Password: "not " + adminPassword}, "no password": {}} {
			if _, err := api().Test(callCtx(t), c, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnauthorized) {
				t.Errorf("Test with %s: err = %v, want ErrUnauthorized", what, err)
			}
		}
		// The new certificate is pinned: it is another one, the one the
		// server presents, and the one the page shows.
		newPin := pin(t)
		if newPin == oldPin {
			t.Error("the pin of the panel did not change: the certificate of a reset server is new")
		}
		if shown, err := rpc.PresentedFingerprint(callCtx(t), srv.APIURL); err != nil || shown != newPin {
			t.Errorf("the server presents %q (%v), the panel trusts %q", shown, err, newPin)
		}
		if !strings.Contains(text, newPin) {
			t.Errorf("the outcome does not show the new fingerprint: %q", text)
		}

		// The panel goes on with the same session: no first access, no login.
		if st := d.probe(); st != softether.StatePasswordSet {
			t.Errorf("probe after the reset = %v, want password-set", st)
		}
		if page := d.do("GET", "/hubs", nil); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "DEFAULT") || strings.Contains(page.Body.String(), factoryHub) {
			t.Errorf("GET /hubs after the reset: %s", brief(page))
		}
		if _, err := setup.ReadTokenFile(d.cfg.RuntimeDir); err == nil {
			t.Error("a setup token is on the disk after a reset that set the password again")
		}

		var reset, password bool
		for _, l := range log.since(t, off) {
			switch l["action"] {
			case "server_factory_reset":
				reset = l["result"] == "done" && l["role"] == "server_admin" && l["method"] == "RebootServer" && l["detail"] == newPin
			case "server_password_restored":
				password = l["result"] == "ok" && l["method"] == "SetServerPassword"
			}
		}
		if !reset || !password {
			t.Errorf("the audit lacks the reset (%v) or the password set again (%v)", reset, password)
		}
	}

	t.Run("tls13", func(t *testing.T) {
		d := d.with(t)
		addHub(t)
		if !tlsHandshake(t, srv.APIURL, tls.VersionTLS10, tls.VersionTLS12) {
			t.Fatal("the server refuses TLS 1.2 before the reset: the test proves nothing")
		}
		oldPin, off := pin(t), log.mark()

		// Without the download of this session nothing is sent.
		page := d.do("GET", factoryPage, nil)
		form := formFromPage(t, page.Body.String(), factoryPage)
		if m := factoryNameRe.FindStringSubmatch(page.Body.String()); m != nil {
			form.Set("confirm", html.UnescapeString(m[1]))
		}
		if rec := d.do("POST", factoryPage, form); rec.Code != http.StatusConflict {
			t.Fatalf("reset without the download: %s", brief(rec))
		}
		if got := hubs(t); len(got) != 2 {
			t.Fatalf("Virtual Hubs after a refused reset = %q, want DEFAULT and %s", got, factoryHub)
		}

		rec, took := reset(t, d, true)
		t.Logf("reset with TLS 1.3 only: %s", took.Round(time.Millisecond))
		wantReset(t, d, rec, oldPin, off)
		if want := catalogText(t, "factory.tls13.done"); !strings.Contains(factoryText(rec.Body.String()), want) {
			t.Errorf("the outcome is %q, want %q in it", factoryText(rec.Body.String()), want)
		}
		if tlsHandshake(t, srv.APIURL, tls.VersionTLS10, tls.VersionTLS12) {
			t.Error("the server still accepts a TLS version before 1.3")
		}
		if !tlsHandshake(t, srv.APIURL, tls.VersionTLS13, tls.VersionTLS13) {
			t.Error("the server refuses TLS 1.3")
		}
		var tlsLine bool
		for _, l := range log.since(t, off) {
			if l["action"] == "server_tls_versions" {
				tlsLine = l["result"] == "done" && l["role"] == "server_admin" && strings.HasSuffix(l["detail"], "->1.3")
			}
		}
		if !tlsLine {
			t.Error("the audit lacks the change of the TLS versions")
		}
	})

	t.Run("plain", func(t *testing.T) {
		d := d.with(t)
		addHub(t)
		oldPin, off := pin(t), log.mark()
		rec, took := reset(t, d, false)
		t.Logf("reset: %s", took.Round(time.Millisecond))
		wantReset(t, d, rec, oldPin, off)
		// The reset undoes "TLS 1.3 only" as it undoes everything else.
		if !tlsHandshake(t, srv.APIURL, tls.VersionTLS10, tls.VersionTLS12) {
			t.Error("the reset server refuses TLS 1.2, and the switch was off")
		}
		for _, l := range log.since(t, off) {
			if l["action"] == "server_tls_versions" {
				t.Errorf("the TLS versions were changed with the switch off: %v", l)
			}
		}

		// A crash right after: the server reads its file again, and the file
		// must hold the password, or the server would come back open.
		CrashVPNServer(t, srv)
		if _, err := api().Test(callCtx(t), rpc.Credential{}, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnauthorized) {
			t.Errorf("after a crash, Test with no password: err = %v, want ErrUnauthorized (the password was not saved to the disk)", err)
		}
		if got := hubs(t); len(got) != 1 || got[0] != "DEFAULT" {
			t.Errorf("Virtual Hubs after the crash = %q, want DEFAULT alone", got)
		}
	})

	if strings.Contains(log.String(), adminPassword) {
		t.Error("the log of the panel holds the administrator password")
	}
}
