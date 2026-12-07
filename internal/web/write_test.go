// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/setup"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"html/template"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func await(t *testing.T, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(3 * time.Second):
		t.Fatal("barrier timeout")
	}
}
func TestExecWriteOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name string
		want WriteOutcome
	}{{"ok", WriteOK}, {"api53", WriteRefused}, {"closed", WriteRefused}, {"before", WriteUncertain}, {"after", WriteUncertain}, {"malformed", WriteUncertain}, {"unauthorized", WriteRefused}} {
		t.Run(tc.name, func(t *testing.T) {
			e := configured(t)
			m := "CreateListener"
			switch tc.name {
			case "api53":
				m = "DeleteListener"
			case "closed":
				e.fake.Stop()
			case "before":
				e.fake.DropBefore(m)
			case "after":
				e.fake.DropAfter(m)
			case "malformed":
				e.fake.MalformedAfter(m)
			case "unauthorized":
				e.fake.SetPassword("changed")
			}
			calls := 0
			out, err := e.srv.execWrite(context.Background(), writeReq{Cred: rpc.Credential{Password: adminPassword}, Method: m}, func(ctx context.Context) error {
				calls++
				if m == "DeleteListener" {
					_, err := e.srv.d.API.DeleteListener(ctx, rpc.Credential{Password: adminPassword}, rpcapi.Listener{Port: 8443})
					return err
				}
				_, err := e.srv.d.API.CreateListener(ctx, rpc.Credential{Password: adminPassword}, rpcapi.Listener{Port: 8443})
				return err
			})
			if out != tc.want {
				t.Fatal(out, err)
			}
			if calls != 1 || e.fake.MethodCount(m) > 1 {
				t.Fatal("retry")
			}
			if tc.name == "api53" {
				var api *rpc.APIError
				if !errors.As(err, &api) || api.Code != 53 {
					t.Fatal(err)
				}
			}
			if tc.name == "after" || tc.name == "malformed" {
				l, err := e.srv.d.API.EnumListener(context.Background(), rpc.Credential{Password: adminPassword})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, v := range l.ListenerList {
					found = found || v.Ports == 8443
				}
				if !found {
					t.Fatal("not applied")
				}
			}
		})
	}
}
func TestExecWriteDetachedContext(t *testing.T) {
	e := configured(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err := e.srv.execWrite(ctx, writeReq{Cred: rpc.Credential{Password: adminPassword}, Method: "CreateListener"}, func(ctx context.Context) error {
		if ctx.Err() != nil {
			t.Error(ctx.Err())
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 30*time.Second {
			t.Error("unbounded")
		}
		_, err := e.srv.d.API.CreateListener(ctx, rpc.Credential{Password: adminPassword}, rpcapi.Listener{Port: 8443})
		return err
	})
	if out != WriteOK || err != nil {
		t.Fatal(out, err)
	}
}
func TestExclusiveWriteDoesNotReenterGate(t *testing.T) {
	e := configured(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := e.srv.exclusiveRPC(context.Background(), func(ctx context.Context) error {
			out, err := e.srv.execWriteLocked(ctx, func(ctx context.Context) error {
				_, err := e.srv.d.API.CreateListener(ctx, rpc.Credential{Password: adminPassword}, rpcapi.Listener{Port: 8443})
				return err
			})
			if out != WriteOK {
				t.Error(out)
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	}()
	await(t, done)
	if e.fake.MethodCount("CreateListener") != 1 {
		t.Fatal("count")
	}
}
func TestExclusiveRPCWaitsAndBlocks(t *testing.T) {
	e := configured(t)
	arrived, release := e.fake.HoldMethod("GetServerInfo")
	defer release()
	read := make(chan struct{})
	go func() {
		defer close(read)
		_, err := e.srv.withRPC(context.Background(), func(ctx context.Context) error {
			_, err := e.srv.d.API.GetServerInfo(ctx, rpc.Credential{Password: adminPassword})
			return err
		})
		if err != nil {
			t.Error(err)
		}
	}()
	await(t, arrived)
	entered := make(chan struct{})
	finish := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = e.srv.exclusiveRPC(context.Background(), func(context.Context) error { close(entered); <-finish; return nil })
	}()
	awaitWriterQueued(t, e.srv)
	select {
	case <-entered:
		t.Fatal("passed held RPC")
	default:
	}
	release()
	await(t, read)
	await(t, entered)
	second := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		_, _ = e.srv.withRPC(context.Background(), func(context.Context) error { close(second); return nil })
	}()
	await(t, started)
	select {
	case <-second:
		t.Fatal("passed exclusive")
	default:
	}
	close(finish)
	await(t, done)
	await(t, second)
}
func TestExclusiveRPCAdvancesOnError(t *testing.T) {
	s := &Server{}
	want := errors.New("callback")
	if err := s.exclusiveRPC(context.Background(), func(context.Context) error { return want }); err != want {
		t.Fatal(err)
	}
	gen, _ := s.withRPC(context.Background(), func(context.Context) error { return nil })
	if gen != 1 {
		t.Fatal(gen)
	}
}
func TestStaleHandlerErrorDiscarded(t *testing.T) {
	e := configured(t)
	gen, _ := e.srv.withRPC(context.Background(), func(context.Context) error { return nil })
	mm := &rpc.CertMismatchError{Pinned: "old", Presented: "other"}
	_ = e.srv.exclusiveRPC(context.Background(), func(context.Context) error { e.srv.setState(softether.StatePasswordSet, nil, nil); return nil })
	if _, ok := e.srv.observe(gen, mm); ok {
		t.Fatal("stale published")
	}
	st, _, _ := e.srv.snapshot()
	if st != softether.StatePasswordSet {
		t.Fatal(st)
	}
	gen, _ = e.srv.withRPC(context.Background(), func(context.Context) error { return nil })
	if page, ok := e.srv.observe(gen, mm); !ok || page != "/certmismatch" {
		t.Fatal(page, ok)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, httptest.NewRequest("GET", "/dashboard", nil))
	if w.Header().Get("Location") != "/certmismatch" {
		t.Fatal("not gated")
	}
}
func TestStaleProbeDiscarded(t *testing.T) {
	e := configured(t)
	e.fake.SetPassword("")
	var observed softether.State
	gen, err := e.srv.withRPC(context.Background(), func(ctx context.Context) error { var err error; observed, err = e.srv.d.Prober.Probe(ctx); return err })
	if err != nil || observed != softether.StateEmptyPassword {
		t.Fatal(observed, err)
	}
	// The RPC has completed before this local publication barrier.
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var returned softether.State
	go func() {
		defer close(done)
		close(ready)
		<-release
		returned = e.srv.publishProbe(context.Background(), gen, observed, err)
	}()
	await(t, ready)
	_ = e.srv.exclusiveRPC(context.Background(), func(context.Context) error {
		e.fake.SetPassword(adminPassword)
		e.srv.setState(softether.StatePasswordSet, nil, nil)
		return nil
	})
	close(release)
	await(t, done)
	if returned != softether.StatePasswordSet {
		t.Fatal("stale publication returned", returned)
	}
	st, _, _ := e.srv.snapshot()
	if st != softether.StatePasswordSet {
		t.Fatal(st)
	}
	if e.srv.d.Setup.Active() {
		t.Fatal("stale probe invoked Refresh and created a token")
	}
	if _, err := os.Stat(filepath.Join(e.cfg.RuntimeDir, "setup-token")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale token file", err)
	}
}

// The real Manager.Refresh logs token generation while still inside its
// operation. This handler provides a test-owned barrier inside that operation.
type refreshBarrier struct {
	entered, release chan struct{}
	once             *sync.Once
}

func (h refreshBarrier) Enabled(context.Context, slog.Level) bool { return true }
func (h refreshBarrier) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "setup token generated" {
		h.once.Do(func() { close(h.entered) })
		<-h.release
	}
	return nil
}
func (h refreshBarrier) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h refreshBarrier) WithGroup(string) slog.Handler      { return h }

// An RWMutex rejects TryRLock when a writer is queued or holds it. The
// currently held publication read rules out the latter, proving actual waiting.
func awaitWriterQueued(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if !s.rpcGate.TryRLock() {
			return
		}
		s.rpcGate.RUnlock()
		if time.Now().After(deadline) {
			t.Fatal("writer never queued")
		}
		runtime.Gosched()
	}
}
func TestProbePublicationBlocksRotation(t *testing.T) {
	e := configured(t)
	e.fake.SetPassword("")
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	h := refreshBarrier{entered: entered, release: release, once: &sync.Once{}}
	e.srv.d.Setup = setup.NewManager(e.cfg.RuntimeDir, e.srv.d.API, e.srv.d.Prober, slog.New(h))
	go func() { defer close(done); e.srv.ProbeOnce(context.Background()) }()
	await(t, entered) // Actual ProbeOnce has validated, published, and entered Refresh.
	rotated := make(chan struct{})
	go func() {
		_ = e.srv.exclusiveRPC(context.Background(), func(context.Context) error { close(rotated); return nil })
	}()
	awaitWriterQueued(t, e.srv)
	select {
	case <-rotated:
		t.Fatal("rotation passed in-flight Refresh")
	default:
	}
	close(release)
	await(t, done)
	await(t, rotated)
	if !e.srv.d.Setup.Active() {
		t.Fatal("real Refresh not completed")
	}
}

func TestRenderWriteResultAPIErrorLocalized(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e := configured(t)
			r := httptest.NewRequest("POST", "/server/listeners", nil)
			r.Header.Set("Accept-Language", lang)
			w := httptest.NewRecorder()
			e.srv.renderWriteResult(w, r, nil, "CreateListener", WriteRefused, &rpc.APIError{Code: 54, Message: "secret"}, nil)
			if !strings.Contains(w.Body.String(), e.cat.T(lang, "error.api", 54)) || strings.Contains(w.Body.String(), "secret") {
				t.Fatal(w.Body.String())
			}
		})
	}
}
func TestRenderWriteResultUncertainShowsReread(t *testing.T) {
	e := configured(t)
	r := httptest.NewRequest("POST", "/server/listeners", nil)
	e.fake.DropAfter("CreateListener")
	out, err := e.srv.execWrite(r.Context(), writeReq{R: r, Cred: rpc.Credential{Password: adminPassword}, Method: "CreateListener"}, func(ctx context.Context) error {
		_, err := e.srv.d.API.CreateListener(ctx, rpc.Credential{Password: adminPassword}, rpcapi.Listener{Port: 8443})
		return err
	})
	var display *WriteDisplay
	if !e.srv.reconcile(r.Context(), func(ctx context.Context) error {
		l, err := e.srv.d.API.EnumListener(ctx, rpc.Credential{Password: adminPassword})
		if err == nil {
			for _, v := range l.ListenerList {
				if v.Ports == 8443 {
					display = &WriteDisplay{Text: "8443 enabled"}
				}
			}
		}
		return err
	}) {
		t.Fatal("reread")
	}
	w := httptest.NewRecorder()
	e.srv.renderWriteResult(w, r, nil, "CreateListener", out, err, display)
	if !strings.Contains(w.Body.String(), "8443 enabled") || !strings.Contains(e.audit.String(), "write_uncertain") {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	e.srv.renderWriteResult(w, r, nil, "CreateListener", out, err, nil)
	if !strings.Contains(w.Body.String(), e.tr("write.uncertain_unreadable")) {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	e.srv.renderWriteResult(w, r, nil, "SetServerCert", out, err, rpcapi.KeyPair{Key: []byte("secret")})
	if strings.Contains(w.Body.String(), "secret") {
		t.Fatal("key leaked")
	}
}
func TestConfirmPageRepostsWithCSRF(t *testing.T) {
	e := configured(t)
	sess := e.srv.d.Sessions.Create(rpc.Credential{Password: adminPassword}, "en")
	r := httptest.NewRequest("POST", "/server/listeners", nil)
	r = r.WithContext(withSession(r.Context(), sess))
	w := httptest.NewRecorder()
	e.srv.confirm(w, r, ConfirmData{TitleKey: "error.api", Args: []any{54}, Action: "/server/listeners", Fields: map[string]string{"port": "443", "text": "<script>"}})
	for _, want := range []string{`name="confirm" value="yes"`, `name="port" value="443"`, sess.CSRF, `action="/server/listeners"`, "&lt;script&gt;", e.tr("error.api", 54)} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("missing %q: %s", want, w.Body.String())
		}
	}
	if strings.Contains(w.Body.String(), "<script>") {
		t.Fatal("inline script")
	}
	w = httptest.NewRecorder()
	e.srv.confirm(w, r, ConfirmData{Action: "/server/listeners", Fields: map[string]string{"csrf": "shadow"}})
	if w.Code != http.StatusBadRequest {
		t.Fatal(w.Code)
	}
}

func TestConfirmNotes(t *testing.T) {
	e := configured(t)
	sess := e.srv.d.Sessions.Create(rpc.Credential{Password: adminPassword}, "en")
	r := httptest.NewRequest("POST", "/hubs/delete", nil)
	r = r.WithContext(withSession(r.Context(), sess))
	w := httptest.NewRecorder()
	e.srv.confirm(w, r, ConfirmData{Action: "/hubs/delete", Notes: []ConfirmNote{
		{Text: "<b>one</b>", Href: "/server/protocols/etherip", LinkKey: "hubs.open_etherip"},
		{Text: "two"},
	}})
	body := w.Body.String()
	for _, want := range []string{`<ul class="confirm-notes">`, "&lt;b&gt;one&lt;/b&gt;", `<a href="/server/protocols/etherip">` + e.tr("hubs.open_etherip") + `</a>`, "<li>two</li>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "<b>") {
		t.Fatal("HTML in a note was not escaped")
	}
	// No notes, no list; a link that leaves the site is refused.
	w = httptest.NewRecorder()
	e.srv.confirm(w, r, ConfirmData{Action: "/hubs/delete"})
	if strings.Contains(w.Body.String(), "confirm-notes") {
		t.Fatal("an empty list")
	}
	w = httptest.NewRecorder()
	e.srv.confirm(w, r, ConfirmData{Action: "/hubs/delete", Notes: []ConfirmNote{{Text: "x", Href: "//evil.example/", LinkKey: "hubs.open_wgk"}}})
	if w.Code != http.StatusBadRequest {
		t.Fatal(w.Code)
	}
}

func TestNavMenuOnlyWithSession(t *testing.T) {
	e := configured(t)
	for _, tc := range []struct {
		user          string
		session, want bool
	}{{"", false, false}, {"", true, true}, {"hub-admin", true, false}} {
		r := httptest.NewRequest("GET", "/dashboard", nil)
		if tc.session {
			sess := e.srv.d.Sessions.Create(rpc.Credential{Username: tc.user}, "en")
			r = r.WithContext(withSession(r.Context(), sess))
		}
		w := httptest.NewRecorder()
		e.srv.rnd.Page(w, r, "login", formData{})
		if strings.Contains(w.Body.String(), `href="/server/listeners"`) != tc.want {
			t.Fatal(tc, w.Body.String())
		}
		if tc.want && !strings.Contains(w.Body.String(), `aria-current="page"`) {
			t.Fatal("active missing")
		}
	}
}
func TestRequireServerAdmin(t *testing.T) {
	e := configured(t)
	for _, user := range []string{"", "hub"} {
		r := httptest.NewRequest("GET", "/server/listeners", nil)
		r = r.WithContext(withSession(r.Context(), &Session{Cred: rpc.Credential{Username: user}}))
		w := httptest.NewRecorder()
		e.srv.requireServerAdmin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, r)
		want := 204
		if user != "" {
			want = 403
		}
		if w.Code != want {
			t.Fatal(w.Code)
		}
	}
}

func TestStaleUnauthorizedDoesNotExpireSession(t *testing.T) {
	e := configured(t)
	sess := e.srv.d.Sessions.Create(rpc.Credential{Password: adminPassword}, "en")
	gen, _ := e.srv.withRPC(context.Background(), func(context.Context) error { return nil })
	_ = e.srv.exclusiveRPC(context.Background(), func(context.Context) error { return nil })
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/dashboard", nil)
	e.srv.failRPC(w, r, sess, "GetServerInfo", callError(gen, rpc.ErrUnauthorized))
	if _, ok := e.srv.d.Sessions.Get(sess.ID); !ok {
		t.Fatal("stale unauthorized expired session")
	}
	if w.Code != 502 {
		t.Fatal(w.Code)
	}
	gen, _ = e.srv.withRPC(context.Background(), func(context.Context) error { return nil })
	w = httptest.NewRecorder()
	e.srv.failRPC(w, r, sess, "GetServerInfo", callError(gen, rpc.ErrUnauthorized))
	if _, ok := e.srv.d.Sessions.Get(sess.ID); ok {
		t.Fatal("current unauthorized kept session")
	}
	if w.Header().Get("Location") != "/login?notice=session_expired" {
		t.Fatal(w.Header())
	}
}

func TestConfirmBackDefaultsToDashboard(t *testing.T) {
	e, _ := listenerBrowser(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	e.srv.confirm(w, r, ConfirmData{TitleKey: "cert.generate", BodyKey: "cert.generate_confirm", Args: []any{"x"}, Action: "/server/certificate/generate"})
	wantBody(t, w, `<a class="btn" href="/dashboard">`+e.tr("confirm.cancel"))
}

func TestConfirmHeadAndCrumb(t *testing.T) {
	e := configured(t)
	sess := e.srv.d.Sessions.Create(rpc.Credential{Password: adminPassword}, "en")
	r := httptest.NewRequest("POST", "/hubs/delete", nil)
	r = r.WithContext(withSession(r.Context(), sess))
	w := httptest.NewRecorder()
	e.srv.confirm(w, r, ConfirmData{TitleKey: "hubs.delete_head", BodyKey: "hubs.confirm_delete", Args: []any{"<Sede>"}, Action: "/hubs/delete", Back: "/hubs"})
	body := w.Body.String()
	crumb := `<p class="breadcrumb">` + e.tr("nav.group.network") + ` / <a href="/hubs">` + e.tr("nav.hubs") + `</a> / ` + e.tr("confirm.submit") + `</p>`
	head := `<h1>` + template.HTMLEscapeString(e.tr("hubs.delete_head", "<Sede>")) + `</h1>`
	for _, want := range []string{crumb, head, `<p>` + template.HTMLEscapeString(e.tr("hubs.confirm_delete")) + `</p>`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "%!") || strings.Contains(body, "<Sede>") {
		t.Fatalf("bad formatting or unescaped subject: %s", body)
	}

	// A sub-page leads to its menu item; no body key, no empty paragraph.
	w = httptest.NewRecorder()
	e.srv.confirm(w, r, ConfirmData{TitleKey: "etherip.confirm_delete", Args: []any{"x"}, Action: "/server/protocols/etherip/delete", Back: "/server/protocols/etherip"})
	body = w.Body.String()
	if !strings.Contains(body, e.tr("nav.group.server")+` / <a href="/server/protocols">`+e.tr("nav.protocols")+`</a>`) {
		t.Fatalf("sub-page crumb: %s", body)
	}
	if strings.Contains(body, "<p></p>") {
		t.Fatal("empty body paragraph")
	}

	// Back empty: the dashboard.
	w = httptest.NewRecorder()
	e.srv.confirm(w, r, ConfirmData{TitleKey: "listeners.confirm_delete", Args: []any{443}, Action: "/server/listeners/delete"})
	if !strings.Contains(w.Body.String(), `<a href="/dashboard">`+e.tr("nav.overview")+`</a>`) {
		t.Fatalf("dashboard crumb: %s", w.Body.String())
	}
}

// Every confirmation the handlers build has a title that is a question about
// its object and a body (when any) without format verbs left unfilled.
func TestConfirmKeysWellFormed(t *testing.T) {
	e := configured(t)
	for _, c := range []struct {
		title, body string
		arg         any
	}{
		{"listeners.confirm_delete", "", 443},
		{"etherip.confirm_delete", "", "id"},
		{"wireguard.confirm_delete", "", "key"},
		{"cert.generate_head", "cert.generate_effect", "cn"},
		{"hubs.offline_head", "hubs.confirm_offline", "Sede"},
		{"hubs.delete_head", "hubs.confirm_delete", "Sede"},
	} {
		for _, lang := range []string{"it", "en"} {
			title := e.trLang(lang, c.title, c.arg)
			if !strings.HasSuffix(title, "?") || !strings.Contains(title, fmt.Sprint(c.arg)) || strings.Contains(title, "%!") {
				t.Errorf("%s %s: %q", lang, c.title, title)
			}
			if c.body != "" {
				if b := e.trLang(lang, c.body); strings.Contains(b, "%") || b == c.body {
					t.Errorf("%s %s: %q", lang, c.body, b)
				}
			}
		}
	}
}

// R9b: write_uncertain names the role and the Hub of the session.
func TestWriteUncertainAuditRole(t *testing.T) {
	e := hubAdminEnv(t)
	b := e.browser()
	b.mustHubLogin()
	sess := b.session()
	r := httptest.NewRequest("POST", "/hub/settings", nil)
	e.srv.renderWriteResult(httptest.NewRecorder(), r, sess, "SetHub", WriteUncertain, errors.New("dropped"), nil)
	if !auditLine(e, `"action":"write_uncertain"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"method":"SetHub"`) {
		t.Fatalf("audit:\n%s", e.audit.String())
	}
}
