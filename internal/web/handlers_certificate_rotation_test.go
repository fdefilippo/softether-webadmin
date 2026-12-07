// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

func rotationPair(t *testing.T) ([]byte, []byte, string) {
	t.Helper()
	c, k, err := certutil.SelfSigned("rotation.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(c)
	return c, k, rpc.Fingerprint(p.Bytes)
}
func rotationResult(t *testing.T, ch <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("rotation request timed out")
		return nil
	}
}
func assertRotationPin(t *testing.T, e *env, want string) {
	t.Helper()
	got, ok, err := e.pins.Load()
	if err != nil || !ok || got != want {
		t.Fatalf("pin=%q present=%v err=%v want=%q", got, ok, err, want)
	}
}
func TestRotationWaitsForInFlightRequest(t *testing.T) {
	e, b := listenerBrowser(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	orig := certificateFP(t, b)
	c, k, fp := rotationPair(t)
	arrived, release := e.fake.HoldMethod("GetServerInfo")
	defer release()
	read := make(chan *httptest.ResponseRecorder, 1)
	go func() { read <- other.get("/dashboard") }()
	await(t, arrived)
	rotated := make(chan *httptest.ResponseRecorder, 1)
	go func() { rotated <- certificateUpload(b, c, k, orig, "yes") }()
	awaitWriterQueued(t, e.srv)
	if e.fake.MethodCount("SetServerCert") != 0 {
		t.Fatal("rotation passed in-flight request")
	}
	release()
	if r := rotationResult(t, read); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	r := rotationResult(t, rotated)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("cert.applied"))
	assertRotationPin(t, e, fp)
}

// awaitRotationReaderBlocked observes the actual request goroutine parked in
// the shared RPC gate. The bounded stack barrier avoids treating scheduling or
// a started signal as evidence that the request reached the lock. No production
// hooks, source line numbers, unsafe access or timed sleeps are required.
func awaitRotationReaderBlocked(t *testing.T, id string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	buffer := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buffer, true)
		if n == len(buffer) {
			buffer = make([]byte, len(buffer)*2)
			continue
		}
		for _, stack := range strings.Split(string(buffer[:n]), "\n\n") {
			if strings.HasPrefix(stack, "goroutine "+id+" [") &&
				strings.Contains(stack, "runtime_SemacquireRWMutexR") &&
				strings.Contains(stack, "(*Server).withRPC") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("request never blocked in RPC read gate")
		}
		runtime.Gosched()
	}
}
func TestRequestDuringRotationWaitsThenSucceeds(t *testing.T) {
	e, b := listenerBrowser(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	orig := certificateFP(t, b)
	c, k, fp := rotationPair(t)
	arrived, release := e.fake.HoldMethod("SetServerCert")
	defer release()
	rotated := make(chan *httptest.ResponseRecorder, 1)
	go func() { rotated <- certificateUpload(b, c, k, orig, "yes") }()
	await(t, arrived)
	baseline := e.fake.MethodCount("GetServerInfo")
	started := make(chan string, 1)
	read := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		var stack [256]byte
		n := runtime.Stack(stack[:], false)
		started <- strings.Fields(string(stack[:n]))[1]
		read <- other.get("/dashboard")
	}()
	var readerID string
	select {
	case readerID = <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("reader did not start")
	}
	awaitRotationReaderBlocked(t, readerID)
	select {
	case r := <-read:
		t.Fatalf("request completed during rotation: %d", r.Code)
	default:
	}
	if e.fake.MethodCount("GetServerInfo") != baseline {
		t.Fatal("request RPC passed rotation")
	}
	release()
	r := rotationResult(t, rotated)
	wantBody(t, r, e.tr("cert.applied"))
	if r = rotationResult(t, read); r.Code != 200 {
		t.Fatal(r.Code, r.Header(), r.Body.String())
	}
	assertRotationPin(t, e, fp)
}
func TestProbeStartedBeforeRotationIsDiscarded(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, fp := rotationPair(t)
	e.fake.SetPassword("")
	var observed softether.State
	gen, err := e.srv.withRPC(context.Background(), func(ctx context.Context) error { var err error; observed, err = e.srv.d.Prober.Probe(ctx); return err })
	if err != nil || observed != softether.StateEmptyPassword {
		t.Fatal(observed, err)
	}
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var returned softether.State
	go func() {
		defer close(done)
		close(ready)
		<-release
		returned = e.srv.publishProbe(context.Background(), gen, observed, err)
	}()
	await(t, ready)
	e.fake.SetPassword(adminPassword)
	r := certificateUpload(b, c, k, orig, "yes")
	wantBody(t, r, e.tr("cert.applied"))
	assertRotationPin(t, e, fp)
	close(release)
	await(t, done)
	st, _, _ := e.srv.snapshot()
	if returned != softether.StatePasswordSet || st != softether.StatePasswordSet {
		t.Fatal(returned, st)
	}
	if e.srv.d.Setup.Active() {
		t.Fatal("stale probe activated setup")
	}
	if _, err := os.Stat(filepath.Join(e.cfg.RuntimeDir, "setup-token")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale setup token", err)
	}
}
func TestExternalCertChangeDetected(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := rotationPair(t)
	_, err := e.srv.d.API.SetServerCert(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.KeyPair{Cert: c, Key: k})
	if err != nil {
		t.Fatal(err)
	}
	assertRotationPin(t, e, orig)
	if st := e.srv.ProbeOnce(context.Background()); st != softether.StateCertMismatch {
		t.Fatal(st)
	}
	wantRedirect(t, b.get("/dashboard"), "/certmismatch")
}
func TestCertificateConflictAfterAnotherBrowserRotates(t *testing.T) {
	e, b := listenerBrowser(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	stale := certificateFP(t, b)
	orig := certificateFP(t, other)
	c, k, fp := rotationPair(t)
	wantBody(t, certificateUpload(other, c, k, orig, "yes"), e.tr("cert.applied"))
	c, k, _ = rotationPair(t)
	r := certificateUpload(b, c, k, stale, "yes")
	if r.Code != 409 {
		t.Fatal(r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("cert.conflict"), fp)
	assertRotationPin(t, e, fp)
	if n := e.fake.MethodCount("SetServerCert"); n != 1 {
		t.Fatal("stale write sent", n)
	}
}
func TestCertificateStopAfterClearsHealthyState(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, _ := rotationPair(t)
	e.fake.StopAfter("SetServerCert")
	r := certificateUpload(b, c, k, orig, "yes")
	wantBody(t, r, e.tr("cert.uncertain"))
	st, _, _ := e.srv.snapshot()
	if st != softether.StateUnreachable {
		t.Fatal("healthy cache survived unreachable reconciliation", st)
	}
	assertRotationPin(t, e, orig)
	if n := e.fake.MethodCount("SetServerCert"); n != 1 {
		t.Fatal("write count", n)
	}
}

func TestCertificatePinSaveFailureClearsHealthyState(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, fp := rotationPair(t)
	arrived, release := e.fake.HoldMethod("SetServerCert")
	defer release()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- certificateUpload(b, c, k, orig, "yes") }()
	await(t, arrived)
	// Replace only the destination after the authenticated write has reached the
	// fixture. Rename-to-directory fails deterministically even when run as root.
	saved := e.pins.Path + ".old"
	if err := os.Rename(e.pins.Path, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.pins.Path, 0700); err != nil {
		t.Fatal(err)
	}
	release()
	r := rotationResult(t, done)
	wantBody(t, r, e.tr("cert.uncertain"), e.tr("cert.presented"), fp)
	st, _, _ := e.srv.snapshot()
	if st == softether.StatePasswordSet {
		t.Fatal("healthy cache survived pin persistence failure")
	}
	if n := e.fake.MethodCount("SetServerCert"); n != 1 {
		t.Fatal("write count", n)
	}
	previous, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	if string(previous) != orig+"\n" {
		t.Fatal("old pin was modified")
	}
}

// This isolates recovery's unexpected-fingerprint branch by directing only its
// TLS discovery URL to an independent endpoint. It does not model the timing
// of a second administrator changing the actual SoftEther server mid-rotation.
func TestCertificateRecoveryUnexpectedThirdFingerprint(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, newFP := rotationPair(t)
	third := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer third.Close()
	thirdFP := rpc.Fingerprint(third.Certificate().Raw)
	if thirdFP == orig || thirdFP == newFP {
		t.Fatal("third fixture fingerprint is not distinct")
	}
	e.srv.d.Cfg.SoftEtherURL = third.URL
	r := certificateUpload(b, c, k, orig, "yes")
	wantBody(t, r, e.tr("cert.uncertain"), e.tr("cert.presented"), thirdFP)
	assertRotationPin(t, e, orig)
	st, _, _ := e.srv.snapshot()
	if st != softether.StateCertMismatch {
		t.Fatal("healthy cache survived unexpected fingerprint", st)
	}
	if n := e.fake.MethodCount("SetServerCert"); n != 1 {
		t.Fatal("write count", n)
	}
}

func TestRotationTestUnauthorizedRedirectsToLoginWithNotice(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	c, k, fp := rotationPair(t)
	sessionID := b.cookies[SessionCookie]
	arrived, release := e.fake.HoldMethod("SetServerCert")
	defer release()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- certificateUpload(b, c, k, orig, "yes") }()
	await(t, arrived)
	// The write is already authenticated; the follow-up Test will be refused.
	e.fake.SetPassword("changed-password")
	release()
	r := rotationResult(t, done)
	wantRedirect(t, r, "/login?notice=cert.applied_relogin")
	if strings.Contains(r.Body.String(), "csrf") {
		t.Fatal("page rendered with the destroyed session:", r.Body.String())
	}
	if _, ok := e.srv.d.Sessions.Get(sessionID); ok {
		t.Fatal("session survived the 401")
	}
	assertRotationPin(t, e, fp)
	if n := e.fake.MethodCount("SetServerCert"); n != 1 {
		t.Fatal("write count", n)
	}
	for _, lang := range []string{"en", "it"} {
		if e.cat.T(lang, "cert.applied_relogin") == "cert.applied_relogin" {
			t.Fatal("missing catalog entry", lang)
		}
	}
	wantBody(t, e.browser().get("/login?notice=cert.applied_relogin"), e.tr("cert.applied_relogin"))
}
