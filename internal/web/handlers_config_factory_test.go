// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/setup"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// factoryHost is the host name the fake tells, which the confirmation asks
// to type.
const factoryHost = "fake-vpnserver"

// switchOn is the "TLS 1.3 only" switch of the tab when it is on.
const switchOn = `name="tls13only" value="on" aria-describedby="tls13only-d" checked>`

// factoryEnv is a server with a password and the Virtual Hubs HQ and Branch,
// a panel that logs everything it can (the debug level: every call of the
// client too), and a server administrator logged in. The wait for a restart
// is short.
func factoryEnv(t *testing.T) (e *env, server *browser) {
	t.Helper()
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e = newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	e.fake.SetPassword(adminPassword)
	e.fake.SetHubs("HQ", "Branch")
	e.fake.SetHubPassword("HQ", hubPassword)
	e.writeAdminIP("127.0.0.1/32\n::1/128\n")
	e.srv.ProbeOnce(context.Background())
	fastRestart(e, 3*time.Second)
	server = e.browser()
	server.mustLogin(adminPassword)
	return e, server
}

// factoryForm is the confirmation form: the name typed and the "TLS 1.3
// only" switch.
func factoryForm(b *browser, confirm string, tls13 bool) url.Values {
	f := url.Values{"csrf": {b.sessionCSRF()}, "confirm": {confirm}}
	if tls13 {
		f.Set("tls13only", "on")
	}
	return f
}

// factoryReady downloads the configuration, which the reset needs.
func factoryReady(t *testing.T, b *browser) {
	t.Helper()
	downloadConfig(t, b)
}

// noPasswordIn fails if the administrator password is in text, as it is or
// in one of the forms a log, a URL, a page or a header would carry it in.
func noPasswordIn(t *testing.T, what, text string) {
	t.Helper()
	quoted, _ := json.Marshal(adminPassword)
	for name, form := range map[string]string{
		"plain":       adminPassword,
		"query":       url.QueryEscape(adminPassword),
		"path":        url.PathEscape(adminPassword),
		"html":        html.EscapeString(adminPassword),
		"json":        strings.Trim(string(quoted), `"`),
		"quoted":      strings.Trim(strconv.QuoteToASCII(adminPassword), `"`),
		"basic":       base64.StdEncoding.EncodeToString([]byte(":" + adminPassword)),
		"base64":      base64.StdEncoding.EncodeToString([]byte(adminPassword)),
		"plain piece": "ss è long",
	} {
		if strings.Contains(text, form) {
			t.Errorf("%s holds the administrator password (%s)", what, name)
		}
	}
}

// noPasswordAnywhere checks the log and the audit of the panel, and every
// response given, headers and body.
func noPasswordAnywhere(t *testing.T, e *env, recs ...*httptest.ResponseRecorder) {
	t.Helper()
	noPasswordIn(t, "the log of the panel", e.audit.String())
	for i, r := range recs {
		var hdr strings.Builder
		_ = r.Header().Write(&hdr)
		noPasswordIn(t, "the headers of response "+strconv.Itoa(i), hdr.String())
		noPasswordIn(t, "the body of response "+strconv.Itoa(i), r.Body.String())
	}
}

// serverPassword tells what the fake holds: "set" when it refuses a wrong
// password and takes the administrator's, "empty" when it takes any, "other"
// when it refuses the administrator's too.
func serverPassword(t *testing.T, e *env) string {
	t.Helper()
	api := rpcapi.New(rpc.NewClient(e.fake.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "state", "pin")}, true))
	ctx := context.Background()
	if _, err := api.Test(ctx, rpc.Credential{Password: "not the password"}, rpcapi.Test{}); err == nil {
		return "empty"
	}
	if _, err := api.Test(ctx, rpc.Credential{Password: adminPassword}, rpcapi.Test{}); err != nil {
		return "other"
	}
	return "set"
}

// pinned is the fingerprint the panel trusts.
func pinned(t *testing.T, e *env) string {
	t.Helper()
	fp, ok, err := e.pins.Load()
	if err != nil || !ok {
		t.Fatalf("pin: %v, %v", ok, err)
	}
	return fp
}

// tabCurrent is the tab of the page that is marked as the current one.
func tabCurrent(body string) string {
	tabs := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
	m := regexp.MustCompile(`<a href="([^"]+)" aria-current="page">`).FindStringSubmatch(tabs)
	if m == nil {
		return ""
	}
	return m[1]
}

func TestFactoryPage(t *testing.T) {
	e, server := factoryEnv(t)
	hub := e.browser()
	hub.mustHubLogin()

	r := server.get("/server/config/factory")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("config.title"), e.tr("factory.title"), e.tr("factory.help"), e.tr("factory.erased.hubs"),
		e.tr("factory.erased.network"), e.tr("factory.erased.cert"), e.tr("factory.kept.password"), e.tr("factory.kept.adminip"),
		e.tr("factory.step_backup_help"), e.tr("config.backup_none"), e.tr("factory.confirm_host"), e.tr("setup.tls13"),
		e.tr("factory.tls13_desc"), e.tr("factory.submit"))
	for _, w := range []string{
		`action="/server/config/factory"`, `name="confirm"`, `<code class="fp">` + factoryHost + `</code>`,
		`href="/server/config/download"`, `class="btn danger"`, switchOn,
	} {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %s", w)
		}
	}
	if got := tabCurrent(body); got != "/server/config/factory" {
		t.Errorf("current tab %q", got)
	}
	if strings.Contains(body, `value="`+factoryHost) {
		t.Error("the name to type is already in the field")
	}
	// The menu item of the page is the current one on its second tab too.
	side := regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(body)
	if !regexp.MustCompile(`<a href="/server/config" aria-current="true"`).MatchString(side) {
		t.Error("the Backup menu item is not the current one")
	}

	t.Run("tabs of the first page", func(t *testing.T) {
		r := server.get("/server/config")
		wantBody(t, r, e.tr("config.tab_backup"), e.tr("config.tab_factory"), `href="/server/config/factory"`)
		if got := tabCurrent(r.Body.String()); got != "/server/config" {
			t.Errorf("current tab %q", got)
		}
		// A page of the first tab rendered by one of its forms.
		r = uploadConfig(t, server, "x.config", []byte("hello\r\n"))
		if got := tabCurrent(r.Body.String()); r.Code != http.StatusBadRequest || got != "/server/config" {
			t.Errorf("after a refused upload: code %d, current tab %q", r.Code, got)
		}
	})

	t.Run("port of the panel", func(t *testing.T) {
		// The fake listens on a port of its own, which the initial
		// configuration does not have.
		port := strconv.FormatUint(uint64(e.srv.protectedPort), 10)
		wantBody(t, r, e.tr("factory.port_warning", e.srv.protectedPort, "443, 992, 1194, 5555"))
		if !strings.Contains(body, `id="factory-port"`) || !strings.Contains(body, port) {
			t.Error("no warning about the port")
		}
		e.srv.protectedPort = 5555
		defer func() { e.srv.protectedPort = protectedListenerPort(e.cfg.SoftEtherURL) }()
		if r := server.get("/server/config/factory"); strings.Contains(r.Body.String(), `id="factory-port"`) {
			t.Error("a warning about port 5555")
		}
	})

	t.Run("downloaded copy", func(t *testing.T) {
		factoryReady(t, server)
		r := server.get("/server/config/factory")
		wantBody(t, r, e.tr("factory.backup_done"))
		if strings.Contains(r.Body.String(), e.tr("config.backup_none")) {
			t.Error("the copy is shown as not downloaded")
		}
	})

	t.Run("a server that tells no host name", func(t *testing.T) {
		e.fake.ReplyOnce("GetServerInfo", rpcapi.ServerInfo{})
		r := server.get("/server/config/factory")
		wantBody(t, r, e.tr("factory.confirm_word"), `<code class="fp">`+factoryWord+`</code>`)
	})

	t.Run("italian", func(t *testing.T) {
		r := server.do("GET", "/server/config/factory", nil, map[string]string{"Accept-Language": "it"})
		wantBody(t, r, e.trLang("it", "config.tab_backup"), "Restore to Factory Default", e.trLang("it", "factory.erased_title"),
			e.trLang("it", "factory.erased.network"), "Virtual Hub DEFAULT", "Cascade Connection", "SSL Certificate")
	})

	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		if r := hub.get("/server/config/factory"); r.Code != http.StatusForbidden {
			t.Errorf("GET: code %d", r.Code)
		}
		r := hub.post("/server/config/factory", factoryForm(hub, factoryHost, false))
		if r.Code != http.StatusForbidden || e.fake.MethodCount("RebootServer") != 0 {
			t.Errorf("POST: code %d, %d RebootServer calls", r.Code, e.fake.MethodCount("RebootServer"))
		}
	})

	t.Run("no session", func(t *testing.T) {
		wantRedirect(t, e.browser().get("/server/config/factory"), "/login")
	})
	noPasswordAnywhere(t, e, r)
}

// Every text an outcome can show is in both catalogs.
func TestFactoryTexts(t *testing.T) {
	e := newEnv(t)
	var keys []string
	for _, o := range []factoryOutcome{factoryDone, factoryPasswordNotRestored, factoryPasswordRefused, factoryFailed} {
		keys = append(keys, (&factoryResult{Outcome: o}).Key())
	}
	for _, reason := range []string{factoryNoAnswer, factoryOldCertificate, factoryPinNotSaved, factoryPasswordUnknown, factoryCheckFailed, factoryNotDefault} {
		keys = append(keys, (&factoryResult{Outcome: factoryUnverified, Reason: reason}).Key())
	}
	for _, tls := range []string{factoryTLSDone, factoryTLSNotApplied, factoryTLSUnverified, factoryTLSUnsupported} {
		keys = append(keys, (&factoryResult{TLS: tls}).TLSKey())
	}
	keys = append(keys, factoryData{}.Erased()...)
	keys = append(keys, factoryData{}.Kept()...)
	keys = append(keys, noticeFactoryNoPassword, noticeFactoryRefused, "factory.confirm_wrong", "factory.need_backup",
		"factory.backup_stale", "factory.current_unreadable")
	for _, k := range keys {
		for _, lang := range []string{"en", "it"} {
			if _, ok := e.cat[lang][k]; !ok {
				t.Errorf("%s: no text for %s", lang, k)
			}
		}
	}
	// The outcomes that leave the server without a password are dangers, the
	// ones that only want a look are warnings.
	for res, want := range map[*factoryResult]string{
		{Outcome: factoryDone}:                                                           "ok",
		{Outcome: factoryDone, TLS: factoryTLSDone}:                                      "ok",
		{Outcome: factoryDone, TLS: factoryTLSNotApplied}:                                "warn",
		{Outcome: factoryUnverified, Reason: factoryCheckFailed, PasswordSet: true}:      "warn",
		{Outcome: factoryUnverified, Reason: factoryOldCertificate}:                      "warn",
		{Outcome: factoryUnverified, Reason: factoryNoAnswer}:                            "danger",
		{Outcome: factoryUnverified, Reason: factoryPinNotSaved}:                         "danger",
		{Outcome: factoryUnverified, Reason: factoryPasswordUnknown, Fingerprint: "abc"}: "danger",
		{Outcome: factoryFailed}:                                                         "danger",
	} {
		if got := res.Alert(); got != want {
			t.Errorf("%+v: alert %q, want %q", *res, got, want)
		}
	}
}

func TestFactoryRefusedBeforeSend(t *testing.T) {
	e, server := factoryEnv(t)
	post := func(f url.Values) *httptest.ResponseRecorder { return server.post("/server/config/factory", f) }
	untouched := func(t *testing.T) {
		t.Helper()
		if n := e.fake.MethodCount("RebootServer"); n != 0 {
			t.Fatalf("%d RebootServer calls", n)
		}
		if got := configAudit(e, "server_factory_reset"); len(got) != 0 {
			t.Errorf("audit %q", got)
		}
	}

	t.Run("no downloaded copy", func(t *testing.T) {
		r := post(factoryForm(server, factoryHost, true))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("factory.need_backup"), `id="factory-e"`)
		if got := tabCurrent(r.Body.String()); got != "/server/config/factory" {
			t.Errorf("current tab %q", got)
		}
		untouched(t)
	})

	factoryReady(t, server)
	for name, typed := range map[string]string{"wrong name": "another-server", "empty": "", "the word": factoryWord, "a piece": "fake"} {
		t.Run(name, func(t *testing.T) {
			f := factoryForm(server, typed, false)
			r := post(f)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("factory.confirm_wrong", factoryHost), `aria-invalid="true"`, `id="confirm-e"`)
			// The switch is shown as it was sent.
			if strings.Contains(r.Body.String(), switchOn) {
				t.Error("the switch sent off is shown on")
			}
			untouched(t)
		})
	}

	t.Run("bad form", func(t *testing.T) {
		for _, f := range []url.Values{
			{"csrf": {server.sessionCSRF()}, "confirm": {factoryHost, factoryHost}},
			{"csrf": {server.sessionCSRF()}, "confirm": {factoryHost}, "tls13only": {"1"}},
			{"csrf": {server.sessionCSRF()}, "confirm": {factoryHost}, "tls13only": {"on", "on"}},
		} {
			if r := post(f); r.Code != http.StatusBadRequest {
				t.Errorf("%v: code %d", f, r.Code)
			}
		}
		if r := post(url.Values{"confirm": {factoryHost}}); r.Code != http.StatusForbidden {
			t.Errorf("without the CSRF token: code %d", r.Code)
		}
		if r := server.get("/server/config/factory?confirm=" + factoryHost); r.Code != http.StatusOK || e.fake.MethodCount("RebootServer") != 0 {
			t.Errorf("a GET with the name: code %d", r.Code)
		}
		untouched(t)
	})

	t.Run("copy of an older configuration", func(t *testing.T) {
		e.fake.BumpConfigRevision()
		r := post(factoryForm(server, factoryHost, true))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("factory.backup_stale"))
		untouched(t)
	})

	t.Run("copy of another session", func(t *testing.T) {
		other := e.browser()
		other.mustLogin(adminPassword)
		factoryReady(t, server)
		r := other.post("/server/config/factory", factoryForm(other, factoryHost, true))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("factory.need_backup"))
		untouched(t)
	})

	t.Run("configuration the panel cannot read", func(t *testing.T) {
		factoryReady(t, server)
		e.fake.ReplyOnce("GetConfig", rpcapi.Config{FileName: "x", FileData: []byte("hello\r\n")})
		r := post(factoryForm(server, factoryHost, true))
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("factory.current_unreadable"))
		untouched(t)
	})

	t.Run("pin store unreadable", func(t *testing.T) {
		factoryReady(t, server)
		pins := e.srv.d.Pins
		e.srv.d.Pins = rpc.PinStore{Path: t.TempDir()}
		defer func() { e.srv.d.Pins = pins }()
		r := post(factoryForm(server, factoryHost, true))
		if r.Code != http.StatusInternalServerError {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		untouched(t)
	})

	// A server whose password was taken away behind the panel's back takes
	// any password: the one of the session is not known to be the server's,
	// and is not what a reset would set again. The first access instead.
	t.Run("server without a password", func(t *testing.T) {
		factoryReady(t, server)
		e.fake.SetPassword("")
		defer func() {
			e.fake.SetPassword(adminPassword)
			e.srv.ProbeOnce(context.Background())
		}()
		wantRedirect(t, post(factoryForm(server, factoryHost, true)), "/setup")
		if e.stateNow() != softether.StateEmptyPassword || !e.srv.d.Setup.Active() {
			t.Errorf("state %v, setup token active %v", e.stateNow(), e.srv.d.Setup.Active())
		}
		untouched(t)
	})
	if got := serverPassword(t, e); got != "set" {
		t.Errorf("the password of the server is %s", got)
	}
	noPasswordAnywhere(t, e)
}

func TestFactoryDone(t *testing.T) {
	e, server := factoryEnv(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	hub := e.browser()
	hub.mustHubLogin()
	createHub(t, e, "TEMP")
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "HQ", Device: "eth0"})
	old := pinned(t, e)
	factoryReady(t, server)
	factoryReady(t, other)

	// The name in another case: host names have none.
	r := server.post("/server/config/factory", factoryForm(server, " "+strings.ToUpper(factoryHost)+" ", false))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	fp := rpc.Fingerprint(e.fake.Cert().Raw)
	wantBody(t, r, e.tr("factory.result_title"), e.tr("factory.outcome.done"), e.tr("factory.cert_new"), `<code class="fp">`+fp+`</code>`,
		e.tr("config.sessions_closed", 2), `class="alert ok"`)
	if strings.Contains(r.Body.String(), "factory.tls13") || strings.Contains(r.Body.String(), e.tr("factory.tls13.done")) {
		t.Error("the outcome speaks of TLS 1.3, which was not asked for")
	}

	// The server: reset once, with the password of the session again.
	if n, resets := e.fake.MethodCount("RebootServer"), e.fake.Resets(); n != 1 || resets != 1 || e.fake.Restarts() != 1 {
		t.Errorf("%d RebootServer calls, %d resets, %d restarts", n, resets, e.fake.Restarts())
	}
	var sent rpcapi.Test
	if err := json.Unmarshal(e.fake.LastParams("RebootServer"), &sent); err != nil || sent.IntValue != 1 {
		t.Errorf("RebootServer was sent %s", e.fake.LastParams("RebootServer"))
	}
	if got := serverPassword(t, e); got != "set" {
		t.Errorf("the password of the server is %s", got)
	}
	if n := e.fake.MethodCount("SetServerPassword"); n != 1 {
		t.Errorf("%d SetServerPassword calls", n)
	}
	if e.fake.MethodCount("Flush") == 0 {
		t.Error("the password set again was not saved")
	}
	if got := fakeHubNames(e); strings.Join(got, ",") != "DEFAULT" || len(e.fake.Bridges()) != 0 {
		t.Errorf("hubs of the server %q, %d bridges", got, len(e.fake.Bridges()))
	}
	if e.fake.TLSDisabled() != [4]bool{} || e.fake.MethodCount("SetConfig") != 0 {
		t.Error("the TLS versions were changed")
	}

	// The panel: the new certificate is the trusted one, the server is in
	// its normal state, nobody was offered the first access.
	if got := pinned(t, e); got != fp || got == old {
		t.Errorf("pin %s, certificate %s, old %s", got, fp, old)
	}
	if e.stateNow() != softether.StatePasswordSet || e.srv.d.Setup.Active() {
		t.Errorf("state %v, setup token active %v", e.stateNow(), e.srv.d.Setup.Active())
	}
	if _, err := setup.ReadTokenFile(e.cfg.RuntimeDir); err == nil {
		t.Error("a setup token was written")
	}
	if strings.Contains(e.audit.String(), softether.StateEmptyPassword.String()) {
		t.Errorf("the panel saw the server without a password\n%s", e.audit.String())
	}

	// The sessions: the others are closed, the own one goes on, on pages
	// that call the server.
	if sessionLive(e, other) || sessionLive(e, hub) || !sessionLive(e, server) {
		t.Errorf("sessions live: other %v, hub %v, own %v", sessionLive(e, other), sessionLive(e, hub), sessionLive(e, server))
	}
	wantRedirect(t, other.get("/dashboard"), "/login")
	for _, page := range []string{"/dashboard", "/hubs", "/server/certificate", "/server/config/factory"} {
		if r := server.get(page); r.Code != http.StatusOK {
			t.Errorf("own session, %s: code %d location %q", page, r.Code, r.Header().Get("Location"))
		}
	}

	// The audit.
	got := configAudit(e, "server_factory_reset")
	if len(got) != 1 {
		t.Fatalf("audit %q", got)
	}
	for _, w := range []string{`"method":"RebootServer"`, `"detail":"` + fp + `"`, `"result":"done"`, `"role":"` + roleServerAdmin + `"`, `"remote_ip":"192.0.2.1"`} {
		if !strings.Contains(got[0], w) {
			t.Errorf("audit %s lacks %s", got[0], w)
		}
	}
	if pw := configAudit(e, "server_password_restored"); len(pw) != 1 || !strings.Contains(pw[0], `"result":"ok"`) || !strings.Contains(pw[0], `"method":"SetServerPassword"`) {
		t.Errorf("audit of the password %q", pw)
	}
	if tls := configAudit(e, "server_tls_versions"); len(tls) != 0 {
		t.Errorf("audit of the TLS versions %q", tls)
	}
	if !regexp.MustCompile(`"msg":"factory reset".*"outcome":"done".*"password_tries":1.*"sessions_closed":2`).MatchString(e.audit.String()) {
		t.Errorf("no log line of the reset\n%s", e.audit.String())
	}

	// The copies downloaded before are of a configuration that is gone, for
	// every session: a second reset needs a new one.
	r2 := server.post("/server/config/factory", factoryForm(server, factoryHost, false))
	if r2.Code != http.StatusConflict || e.fake.MethodCount("RebootServer") != 1 {
		t.Errorf("second confirmation: code %d, %d RebootServer calls", r2.Code, e.fake.MethodCount("RebootServer"))
	}
	wantBody(t, r2, e.tr("factory.need_backup"))
	noPasswordAnywhere(t, e, r, r2)
}

// A password the server did not confirm saving is in its memory only: the
// outcome says what an abnormal stop would leave, and is not shown as plain
// success. With "TLS 1.3 only" applied the server restarted from a file that
// holds the password, and there is nothing left to warn about.
func TestFactoryPasswordUnsaved(t *testing.T) {
	t.Run("unsaved", func(t *testing.T) {
		e, server := factoryEnv(t)
		factoryReady(t, server)
		e.fake.RefuseOnce("Flush", 1)
		r := server.post("/server/config/factory", factoryForm(server, factoryHost, false))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("factory.outcome.done"), e.tr("factory.password_unsaved"), `class="alert warn" role="alert" id="factory-result"`,
			e.tr("unsaved.title"), e.tr("unsaved.save_now"))
		if got := serverPassword(t, e); got != "set" {
			t.Errorf("the password of the server is %s", got)
		}
		noPasswordAnywhere(t, e)
	})
	t.Run("saved by the second restart", func(t *testing.T) {
		e, server := factoryEnv(t)
		factoryReady(t, server)
		e.fake.RefuseOnce("Flush", 1)
		r := server.post("/server/config/factory", factoryForm(server, factoryHost, true))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("factory.outcome.done"), e.tr("factory.tls13.done"), `class="alert ok"`)
		if strings.Contains(r.Body.String(), e.tr("factory.password_unsaved")) {
			t.Error("the outcome warns about a password that the second restart read from the file")
		}
	})
}

func TestFactoryDoneTLS13(t *testing.T) {
	e, server := factoryEnv(t)
	factoryReady(t, server)
	r := server.post("/server/config/factory", factoryForm(server, factoryHost, true))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("factory.outcome.done"), e.tr("factory.tls13.done"), `class="alert ok"`)
	if e.fake.Resets() != 1 || e.fake.Restarts() != 2 || e.fake.MethodCount("SetConfig") != 1 {
		t.Errorf("%d resets, %d restarts, %d SetConfig calls", e.fake.Resets(), e.fake.Restarts(), e.fake.MethodCount("SetConfig"))
	}
	if got := e.fake.TLSDisabled(); got != [4]bool{true, true, true, false} {
		t.Errorf("TLS versions off: %v", got)
	}
	// The second restart kept the password and the certificate.
	if got := serverPassword(t, e); got != "set" {
		t.Errorf("the password of the server is %s", got)
	}
	if got, fp := pinned(t, e), rpc.Fingerprint(e.fake.Cert().Raw); got != fp {
		t.Errorf("pin %s, certificate %s", got, fp)
	}
	if e.stateNow() != softether.StatePasswordSet || e.srv.d.Setup.Active() || !sessionLive(e, server) {
		t.Errorf("state %v, setup token active %v, session live %v", e.stateNow(), e.srv.d.Setup.Active(), sessionLive(e, server))
	}
	tls := configAudit(e, "server_tls_versions")
	if len(tls) != 1 {
		t.Fatalf("audit of the TLS versions %q", tls)
	}
	for _, w := range []string{`"result":"done"`, `"detail":"1.0,1.1,1.2,1.3->1.3"`, `"role":"` + roleServerAdmin + `"`, `"method":"SetConfig"`} {
		if !strings.Contains(tls[0], w) {
			t.Errorf("audit %s lacks %s", tls[0], w)
		}
	}
	// In order: the reset is recorded last, with its whole outcome.
	log := e.audit.String()
	if i, j, k := strings.Index(log, `"action":"server_password_restored"`), strings.Index(log, `"action":"server_tls_versions"`), strings.Index(log, `"action":"server_factory_reset"`); i < 0 || j < i || k < j {
		t.Errorf("audit order: password %d, TLS %d, reset %d", i, j, k)
	}
	if r := server.get("/dashboard"); r.Code != http.StatusOK {
		t.Errorf("own session: code %d", r.Code)
	}
	noPasswordAnywhere(t, e, r)
}

// A server that did not use TLS 1.3 with the panel keeps the other versions,
// as at the first access: it would come back accepting none.
func TestFactoryTLS13Unsupported(t *testing.T) {
	e, server := factoryEnv(t)
	e.fake.SetMaxTLSVersion(tls.VersionTLS12)
	factoryReady(t, server)
	r := server.post("/server/config/factory", factoryForm(server, factoryHost, true))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("factory.outcome.done"), e.tr("factory.tls13.unsupported"), `class="alert warn"`)
	if e.fake.MethodCount("SetConfig") != 0 || e.fake.Restarts() != 1 || e.fake.TLSDisabled() != [4]bool{} {
		t.Errorf("%d SetConfig calls, %d restarts", e.fake.MethodCount("SetConfig"), e.fake.Restarts())
	}
	if tls := configAudit(e, "server_tls_versions"); len(tls) != 1 || !strings.Contains(tls[0], `"result":"no_tls13"`) {
		t.Errorf("audit of the TLS versions %q", tls)
	}
	if got := serverPassword(t, e); got != "set" {
		t.Errorf("the password of the server is %s", got)
	}
}

// RebootServer refused: nothing changed, nothing is closed, and the copy
// downloaded still counts.
func TestFactoryFailed(t *testing.T) {
	e, server := factoryEnv(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	old := pinned(t, e)
	factoryReady(t, server)

	e.fake.RefuseOnce("RebootServer", 52)
	r := server.post("/server/config/factory", factoryForm(server, factoryHost, true))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("factory.outcome.failed"), e.tr("error.api", 52), `class="alert danger"`)
	if e.fake.Restarts() != 0 || strings.Join(fakeHubNames(e), ",") != "HQ,Branch" || pinned(t, e) != old {
		t.Errorf("%d restarts, hubs %q", e.fake.Restarts(), fakeHubNames(e))
	}
	if !sessionLive(e, other) || !sessionLive(e, server) || strings.Contains(r.Body.String(), "config.sessions_closed") {
		t.Error("a session was closed")
	}
	if got := configAudit(e, "server_factory_reset"); len(got) != 1 || !strings.Contains(got[0], `"result":"failed"`) {
		t.Errorf("audit %q", got)
	}
	if n := e.fake.MethodCount("SetServerPassword"); n != 0 {
		t.Errorf("%d SetServerPassword calls", n)
	}

	// A server that is not there: the page of that, and nothing recorded as
	// a reset.
	e.fake.Stop()
	wantRedirect(t, server.post("/server/config/factory", factoryForm(server, factoryHost, true)), "/unreachable")
	e.fake.Start()
	e.srv.ProbeOnce(context.Background())
	if got := configAudit(e, "server_factory_reset"); len(got) != 1 {
		t.Errorf("audit %q", got)
	}

	// The copy downloaded still counts: the same confirmation goes through.
	r = server.post("/server/config/factory", factoryForm(server, factoryHost, false))
	if r.Code != http.StatusOK || e.fake.Resets() != 1 {
		t.Fatalf("code %d, %d resets\n%s", r.Code, e.fake.Resets(), r.Body.String())
	}
	wantBody(t, r, e.tr("factory.outcome.done"))
	noPasswordAnywhere(t, e, r)
}

// The server takes the reset and does not come back in time: the panel says
// what the server is like when it does, and shows it when it does.
func TestFactoryNoAnswer(t *testing.T) {
	e, server := factoryEnv(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	fastRestart(e, 300*time.Millisecond)
	old := pinned(t, e)
	factoryReady(t, server)

	// The server stays down longer than the panel waits.
	down := make(chan struct{})
	e.fake.OnRestart(func() { <-down })
	r := server.post("/server/config/factory", factoryForm(server, factoryHost, true))
	if r.Code != http.StatusOK {
		close(down)
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("factory.unverified.no_answer"), e.tr("config.sessions_closed", 1), `class="alert danger"`)
	if strings.Contains(r.Body.String(), e.tr("factory.cert_new")) {
		t.Error("the outcome shows a certificate the panel does not trust")
	}
	if pinned(t, e) != old || e.fake.MethodCount("SetServerPassword") != 0 {
		t.Errorf("pin changed, or %d SetServerPassword calls", e.fake.MethodCount("SetServerPassword"))
	}
	if e.stateNow() != softether.StateUnreachable || e.srv.d.Setup.Active() {
		t.Errorf("state %v, setup token active %v", e.stateNow(), e.srv.d.Setup.Active())
	}
	if sessionLive(e, other) || !sessionLive(e, server) {
		t.Errorf("sessions live: other %v, own %v", sessionLive(e, other), sessionLive(e, server))
	}
	if got := configAudit(e, "server_factory_reset"); len(got) != 1 || !strings.Contains(got[0], `"result":"unverified"`) {
		t.Errorf("audit %q", got)
	}
	if !regexp.MustCompile(`"msg":"factory reset".*"outcome":"unverified","reason":"no_answer"`).MatchString(e.audit.String()) {
		t.Errorf("no log line of the reset\n%s", e.audit.String())
	}
	if pw := configAudit(e, "server_password_restored"); len(pw) != 0 {
		t.Errorf("audit of the password %q", pw)
	}

	// The server comes back, reset: a certificate the panel does not trust,
	// as the outcome said.
	close(down)
	waitFor(t, "the reset server", func() bool {
		fp, err := rpc.PresentedFingerprint(context.Background(), e.fake.URL())
		return err == nil && fp != old
	})
	e.clock.Add(time.Minute)
	wantRedirect(t, server.get("/dashboard"), "/certmismatch")
	if got := serverPassword(t, e); got != "empty" {
		t.Errorf("the password of the server is %s", got)
	}
	noPasswordAnywhere(t, e, r)
}

// The server answers the call and does not restart: the certificate of
// before, nothing changed as far as the panel can tell.
func TestFactoryOldCertificate(t *testing.T) {
	e, server := factoryEnv(t)
	fastRestart(e, 300*time.Millisecond)
	old := pinned(t, e)
	factoryReady(t, server)

	e.fake.ReplyOnce("RebootServer", rpcapi.Test{IntValue: 1}) // answered, not applied
	r := server.post("/server/config/factory", factoryForm(server, factoryHost, true))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("factory.unverified.old_certificate"), `class="alert warn"`)
	if pinned(t, e) != old || e.fake.MethodCount("SetServerPassword") != 0 || e.fake.MethodCount("SetConfig") != 0 {
		t.Error("the pin, the password or the TLS versions were touched")
	}
	if got := serverPassword(t, e); got != "set" || strings.Join(fakeHubNames(e), ",") != "HQ,Branch" {
		t.Errorf("password %s, hubs %q", got, fakeHubNames(e))
	}
	if e.stateNow() != softether.StatePasswordSet || !sessionLive(e, server) {
		t.Errorf("state %v, own session live %v", e.stateNow(), sessionLive(e, server))
	}
	if !regexp.MustCompile(`"msg":"factory reset".*"reason":"old_certificate"`).MatchString(e.audit.String()) {
		t.Errorf("no log line of the reset\n%s", e.audit.String())
	}
	noPasswordAnywhere(t, e, r)
}

// The password is sent again to a server that still has none, and is checked
// whatever the reply.
func TestFactoryPasswordSentAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		arm   func(*rpctest.FakeServer)
		calls int
	}{
		"refused once":       {func(f *rpctest.FakeServer) { f.RefuseOnce("SetServerPassword", 1) }, 2},
		"lost before":        {func(f *rpctest.FakeServer) { f.DropBefore("SetServerPassword") }, 2},
		"applied, no reply":  {func(f *rpctest.FakeServer) { f.DropAfter("SetServerPassword") }, 1},
		"applied, bad reply": {func(f *rpctest.FakeServer) { f.MalformedAfter("SetServerPassword") }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			e, server := factoryEnv(t)
			factoryReady(t, server)
			tc.arm(e.fake)
			r := server.post("/server/config/factory", factoryForm(server, factoryHost, false))
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("factory.outcome.done"))
			if got := serverPassword(t, e); got != "set" {
				t.Errorf("the password of the server is %s", got)
			}
			if n := e.fake.MethodCount("SetServerPassword"); n != tc.calls {
				t.Errorf("%d SetServerPassword calls, want %d", n, tc.calls)
			}
			if !strings.Contains(e.audit.String(), `"password_tries":`+strconv.Itoa(tc.calls)) {
				t.Errorf("no log of %d tries\n%s", tc.calls, e.audit.String())
			}
			if e.stateNow() != softether.StatePasswordSet || e.srv.d.Setup.Active() {
				t.Errorf("state %v, setup token active %v", e.stateNow(), e.srv.d.Setup.Active())
			}
			noPasswordAnywhere(t, e, r)
		})
	}
}

// The server is reset and does not take the password: it has none, the panel
// says so where the password is set, and nobody keeps a session.
func TestFactoryPasswordNotRestored(t *testing.T) {
	e, server := factoryEnv(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	factoryReady(t, server)

	e.fake.Unsupported("SetServerPassword")
	r := server.post("/server/config/factory", factoryForm(server, factoryHost, true))
	notice := "/setup?notice=" + url.QueryEscape(noticeFactoryNoPassword)
	wantRedirect(t, r, notice)
	if _, ok := server.cookies[SessionCookie]; ok || sessionLive(e, other) {
		t.Error("a session is left")
	}
	if got := serverPassword(t, e); got != "empty" || e.fake.Resets() != 1 {
		t.Errorf("the password of the server is %s, %d resets", got, e.fake.Resets())
	}
	if n := e.fake.MethodCount("SetServerPassword"); n != factoryPasswordTries {
		t.Errorf("%d SetServerPassword calls", n)
	}
	// TLS 1.3 was asked for: not on a server the panel has no password of.
	if e.fake.MethodCount("SetConfig") != 0 {
		t.Error("SetConfig was called")
	}
	if e.stateNow() != softether.StateEmptyPassword || !e.srv.d.Setup.Active() {
		t.Errorf("state %v, setup token active %v", e.stateNow(), e.srv.d.Setup.Active())
	}
	fp := rpc.Fingerprint(e.fake.Cert().Raw)
	if got := configAudit(e, "server_factory_reset"); len(got) != 1 || !strings.Contains(got[0], `"result":"password_not_restored"`) || !strings.Contains(got[0], `"detail":"`+fp+`"`) {
		t.Errorf("audit %q", got)
	}
	if pw := configAudit(e, "server_password_restored"); len(pw) != 1 || !strings.Contains(pw[0], `"result":"empty"`) {
		t.Errorf("audit of the password %q", pw)
	}

	// The first access says what happened, and works: the new certificate
	// is trusted.
	page := server.get(notice)
	if page.Code != http.StatusOK {
		t.Fatalf("setup page: code %d", page.Code)
	}
	wantBody(t, page, e.tr(noticeFactoryNoPassword), `class="alert warn"`)
	if p := server.get("/setup?notice=config.title"); strings.Contains(p.Body.String(), `class="alert`) {
		t.Error("the setup page shows a notice it does not know")
	}
	wantRedirect(t, e.browser().get("/dashboard"), "/setup")
	noPasswordAnywhere(t, e, r, page)
}

// Somebody else set a password while the server had none: the session of the
// panel does not have it.
func TestFactoryPasswordRefused(t *testing.T) {
	e, server := factoryEnv(t)
	factoryReady(t, server)
	e.fake.OnRestart(func() { e.fake.SetPassword(otherPassword) })
	r := server.post("/server/config/factory", factoryForm(server, factoryHost, true))
	notice := "/login?notice=" + url.QueryEscape(noticeFactoryRefused)
	wantRedirect(t, r, notice)
	if _, ok := server.cookies[SessionCookie]; ok {
		t.Error("the session is left")
	}
	if got := serverPassword(t, e); got != "other" {
		t.Errorf("the password of the server is %s", got)
	}
	if e.stateNow() != softether.StatePasswordSet || e.srv.d.Setup.Active() || e.fake.MethodCount("SetConfig") != 0 {
		t.Errorf("state %v, setup token active %v", e.stateNow(), e.srv.d.Setup.Active())
	}
	if got := configAudit(e, "server_factory_reset"); len(got) != 1 || !strings.Contains(got[0], `"result":"password_refused"`) {
		t.Errorf("audit %q", got)
	}
	if pw := configAudit(e, "server_password_restored"); len(pw) != 1 || !strings.Contains(pw[0], `"result":"refused"`) {
		t.Errorf("audit of the password %q", pw)
	}
	page := server.get(notice)
	wantBody(t, page, e.tr(noticeFactoryRefused), `class="alert warn"`)
	noPasswordAnywhere(t, e, r, page)
	if strings.Contains(e.audit.String(), otherPassword) {
		t.Error("the log holds the other password")
	}
}

// The password is set again, and the check of what the server has fails or
// finds something else: said, with the password known to be set.
func TestFactoryCheck(t *testing.T) {
	t.Run("not read", func(t *testing.T) {
		e, server := factoryEnv(t)
		factoryReady(t, server)
		e.fake.RefuseOnce("EnumHub", 1)
		r := server.post("/server/config/factory", factoryForm(server, factoryHost, false))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("factory.unverified.check_failed"), e.tr("factory.cert_new"), `class="alert warn"`)
		if got := serverPassword(t, e); got != "set" || !sessionLive(e, server) || e.stateNow() != softether.StatePasswordSet {
			t.Errorf("password %s, session live %v, state %v", got, sessionLive(e, server), e.stateNow())
		}
		if got := configAudit(e, "server_factory_reset"); len(got) != 1 || !strings.Contains(got[0], `"result":"unverified"`) {
			t.Errorf("audit %q", got)
		}
	})
	t.Run("not the default", func(t *testing.T) {
		e, server := factoryEnv(t)
		factoryReady(t, server)
		e.fake.OnRestart(func() { e.fake.SetHubs("DEFAULT", "LEFT") })
		r := server.post("/server/config/factory", factoryForm(server, factoryHost, false))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("factory.unverified.not_default"), `class="alert warn"`)
		if got := serverPassword(t, e); got != "set" || !sessionLive(e, server) {
			t.Errorf("password %s, session live %v", got, sessionLive(e, server))
		}
	})
}

// A panel that cannot write its pin file cannot trust the reset server: said
// as what it is, a server left without a password.
func TestFactoryPinNotSaved(t *testing.T) {
	e, _ := factoryEnv(t)
	// A directory where the file goes: the pin of before is not what the
	// server presents, and the one it presents cannot be saved.
	e.srv.d.Pins = rpc.PinStore{Path: t.TempDir()}
	fp, reason := e.srv.waitFactory(context.Background(), strings.Repeat("0", 64))
	if fp != "" || reason != factoryPinNotSaved {
		t.Fatalf("waitFactory = %q, %q", fp, reason)
	}
	if !strings.Contains(e.audit.String(), "not pinned") {
		t.Errorf("the failure is not logged\n%s", e.audit.String())
	}
}

// While the server is reset and has no password yet, nothing else of the
// panel reaches it or learns its state: the other requests and the probe
// wait, nobody is sent to the first access, no setup token exists.
func TestFactoryWindowIsClosed(t *testing.T) {
	e, server := factoryEnv(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	factoryReady(t, server)

	arrived, release := e.fake.HoldMethod("SetServerPassword")
	done := postAsync(e, server, "/server/config/factory", factoryForm(server, factoryHost, false))
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("SetServerPassword was not sent")
	}
	// Now: the server is reset, has no password, and the panel is about to
	// set it.
	if got := serverPassword(t, e); got != "empty" {
		t.Fatalf("the password of the server is %s", got)
	}
	// Later than any cached state of the server is good for.
	e.clock.Add(time.Minute)
	page := make(chan *httptest.ResponseRecorder, 1)
	go func() { page <- other.get("/hubs") }()
	probe := make(chan softether.State, 1)
	go func() { probe <- e.srv.ProbeOnce(context.Background()) }()
	status := make(chan *httptest.ResponseRecorder, 1)
	go func() { status <- e.browser().get("/status") }()
	// A visitor is sent to the login page, as for any server with a password.
	wantRedirect(t, e.browser().get("/"), "/login")
	wantRedirect(t, e.browser().get("/setup"), "/login")
	select {
	case r := <-page:
		t.Fatalf("a page was served in the window: code %d", r.Code)
	case st := <-probe:
		t.Fatalf("a probe ran in the window: %v", st)
	case r := <-status:
		t.Fatalf("the status was served in the window: %s", r.Body.String())
	case <-time.After(300 * time.Millisecond):
	}
	if e.stateNow() != softether.StatePasswordSet || e.srv.d.Setup.Active() {
		t.Fatalf("in the window: state %v, setup token active %v", e.stateNow(), e.srv.d.Setup.Active())
	}
	release()
	r := <-done
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("factory.outcome.done"))
	if st := <-probe; st != softether.StatePasswordSet {
		t.Errorf("the probe that waited found %v", st)
	}
	if s := <-status; strings.Contains(s.Body.String(), softether.StateEmptyPassword.String()) {
		t.Errorf("the status that waited: %s", s.Body.String())
	}
	// The page that waited is of a session the reset closed: it was already
	// let in, and is answered by the reset server.
	if p := <-page; p.Code != http.StatusOK {
		t.Errorf("the page that waited: code %d", p.Code)
	}
	if e.srv.d.Setup.Active() || strings.Contains(e.audit.String(), softether.StateEmptyPassword.String()) {
		t.Errorf("the panel saw the server without a password\n%s", e.audit.String())
	}
	if got := serverPassword(t, e); got != "set" {
		t.Errorf("the password of the server is %s", got)
	}
	noPasswordAnywhere(t, e, r)
}

// A browser that goes away once the reset is sent does not leave the server
// without its password: the rest runs detached from the request.
func TestFactoryBrowserGone(t *testing.T) {
	e, server := factoryEnv(t)
	factoryReady(t, server)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.fake.OnRestart(cancel) // the browser goes while the server is down

	form := factoryForm(server, factoryHost, true)
	req := httptest.NewRequest("POST", "/server/config/factory", strings.NewReader(form.Encode())).WithContext(ctx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range server.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	e.srv.ServeHTTP(httptest.NewRecorder(), req)
	if ctx.Err() == nil {
		t.Fatal("the request was not cancelled")
	}
	if got := serverPassword(t, e); got != "set" {
		t.Errorf("the password of the server is %s", got)
	}
	if got, fp := pinned(t, e), rpc.Fingerprint(e.fake.Cert().Raw); got != fp {
		t.Errorf("pin %s, certificate %s", got, fp)
	}
	if got := e.fake.TLSDisabled(); got != [4]bool{true, true, true, false} {
		t.Errorf("TLS versions off: %v", got)
	}
	if got := configAudit(e, "server_factory_reset"); len(got) != 1 || !strings.Contains(got[0], `"result":"done"`) {
		t.Errorf("audit %q", got)
	}
	if e.stateNow() != softether.StatePasswordSet || e.srv.d.Setup.Active() {
		t.Errorf("state %v, setup token active %v", e.stateNow(), e.srv.d.Setup.Active())
	}
	noPasswordAnywhere(t, e)
}

// Two confirmations at once (a double click, two tabs): one reset.
func TestFactoryTwice(t *testing.T) {
	e, server := factoryEnv(t)
	factoryReady(t, server)
	arrived, release := e.fake.HoldMethod("RebootServer")
	first := postAsync(e, server, "/server/config/factory", factoryForm(server, factoryHost, false))
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("RebootServer was not sent")
	}
	second := postAsync(e, server, "/server/config/factory", factoryForm(server, factoryHost, false))
	time.Sleep(100 * time.Millisecond) // the second is queued on the lock by now, or will find no copy either way
	release()
	a, b := <-first, <-second
	if a.Code != http.StatusOK || b.Code != http.StatusConflict {
		t.Fatalf("codes %d and %d\n%s", a.Code, b.Code, b.Body.String())
	}
	wantBody(t, a, e.tr("factory.outcome.done"))
	wantBody(t, b, e.tr("factory.need_backup"))
	if e.fake.MethodCount("RebootServer") != 1 || e.fake.Resets() != 1 {
		t.Errorf("%d RebootServer calls, %d resets", e.fake.MethodCount("RebootServer"), e.fake.Resets())
	}
}
