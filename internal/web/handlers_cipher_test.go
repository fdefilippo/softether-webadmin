// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"fmt"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"net/url"
	"strings"
	"testing"
	"time"
)

func cipherPost(b *browser, cipher, orig string) int {
	return b.post("/server/cipher", url.Values{"csrf": {b.sessionCSRF()}, "cipher": {cipher}, "orig": {orig}}).Code
}
func TestCipherPageListsOptions(t *testing.T) {
	_, b := listenerBrowser(t)
	r := b.get("/server/cipher")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `name="orig" value="AES128-SHA"`, `value="AES128-SHA" selected`, `value="AES256-SHA"`, b.sessionCSRF())
}

// The page says that the choice applies to TLS 1.2 and earlier only: with
// TLS 1.3 the server uses OpenSSL's default cipher suites and its own key
// exchange groups, whatever is chosen here.
func TestCipherTLS13Note(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/server/cipher")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `id="cipher-tls13-note"`, `aria-describedby="cipher-tls13-note"`, e.tr("cipher.tls13_note"))
}
func TestCipherChange(t *testing.T) {
	e, b := listenerBrowser(t)
	if c := cipherPost(b, "AES256-SHA", "AES128-SHA"); c != 303 {
		t.Fatal(c)
	}
	got, err := e.srv.d.API.GetServerCipher(context.Background(), rpc.Credential{Password: adminPassword})
	if err != nil || got.String != "AES256-SHA" {
		t.Fatal(got, err)
	}
	if e.fake.MethodCount("SetServerCipher") != 1 {
		t.Fatal("write count")
	}
	wantRedirect(t, b.lastRec, "/server/cipher?notice=cipher.saved")
}
func TestCipherConflict(t *testing.T) {
	e, b := listenerBrowser(t)
	b.get("/server/cipher")
	_, err := e.srv.d.API.SetServerCipher(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.Str{String: "AES256-SHA"})
	if err != nil {
		t.Fatal(err)
	}
	n := e.fake.MethodCount("SetServerCipher")
	if c := cipherPost(b, "AES128-SHA", "AES128-SHA"); c != 409 {
		t.Fatal(c)
	}
	wantBody(t, b.lastRec, `name="orig" value="AES256-SHA"`, `value="AES256-SHA" selected`)
	if e.fake.MethodCount("SetServerCipher") != n {
		t.Fatal("conflict write")
	}
}
func TestCipherUnknownRejected(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, v := range []string{"bogus", " AES256-SHA", "AES256-SHA ", "aes256-sha"} {
		if c := cipherPost(b, v, "AES128-SHA"); c != 400 {
			t.Fatal(v, c)
		}
	}
	if e.fake.MethodCount("SetServerCipher") != 0 {
		t.Fatal("write")
	}
}
func TestCipherEmptyRejected(t *testing.T) {
	e, b := listenerBrowser(t)
	if c := cipherPost(b, "", "AES128-SHA"); c != 400 {
		t.Fatal(c)
	}
	if e.fake.MethodCount("SetServerCipher") != 0 {
		t.Fatal("write")
	}
}
func TestCipherUnchangedNoWrite(t *testing.T) {
	e, b := listenerBrowser(t)
	if c := cipherPost(b, "AES128-SHA", "AES128-SHA"); c != 303 {
		t.Fatal(c)
	}
	wantRedirect(t, b.lastRec, "/server/cipher?notice=cipher.unchanged")
	if e.fake.MethodCount("SetServerCipher") != 0 {
		t.Fatal("write")
	}
}
func TestCipherUncertain(t *testing.T) {
	for _, mode := range []string{"before", "after", "malformed", "stop"} {
		t.Run(mode, func(t *testing.T) {
			e, b := listenerBrowser(t)
			switch mode {
			case "before":
				e.fake.DropBefore("SetServerCipher")
			case "after":
				e.fake.DropAfter("SetServerCipher")
			case "malformed":
				e.fake.MalformedAfter("SetServerCipher")
			case "stop":
				e.fake.StopAfter("SetServerCipher")
			}
			if c := cipherPost(b, "AES256-SHA", "AES128-SHA"); c != 200 {
				t.Fatal(c)
			}
			wantBody(t, b.lastRec, e.tr("write.uncertain"))
			if mode == "stop" {
				wantBody(t, b.lastRec, e.tr("write.uncertain_unreadable"))
			} else {
				current := "AES256-SHA"
				if mode == "before" {
					current = "AES128-SHA"
				}
				wantBody(t, b.lastRec, e.tr("cipher.current", current))
			}
			if e.fake.MethodCount("SetServerCipher") != 1 {
				t.Fatal("retry")
			}
			if !strings.Contains(e.audit.String(), `"result":"uncertain"`) {
				t.Fatal("audit")
			}
		})
	}
}

func TestCipherListOrderAndFreshValidation(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetCipherList(";AES256-SHA;;AES128-SHA;")
	r := b.get("/server/cipher")
	body := r.Body.String()
	if strings.Index(body, `value="AES256-SHA"`) > strings.Index(body, `value="AES128-SHA" selected`) || strings.Contains(body, `<option value=""`) {
		t.Fatal(body)
	}
	e.fake.SetCipherList("AES128-SHA")
	if c := cipherPost(b, "AES256-SHA", "AES128-SHA"); c != 400 {
		t.Fatal(c)
	}
	if e.fake.MethodCount("SetServerCipher") != 0 {
		t.Fatal("stale list write")
	}
}
func TestCipherMalformedFields(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, v := range []url.Values{
		{"cipher": {"AES256-SHA"}},
		{"cipher": {"AES256-SHA", "AES128-SHA"}, "orig": {"AES128-SHA"}},
		{"cipher": {"AES256-SHA"}, "orig": {"AES128-SHA", "AES128-SHA"}},
	} {
		v.Set("csrf", b.sessionCSRF())
		r := b.post("/server/cipher", v)
		if r.Code != 400 && r.Code != 409 {
			t.Fatal(r.Code)
		}
		if len(v["orig"]) == 0 {
			wantBody(t, r, `name="orig" value="AES128-SHA"`)
		}
	}
	if e.fake.MethodCount("SetServerCipher") != 0 {
		t.Fatal("write")
	}
}
func TestCipherSecurity(t *testing.T) {
	e, b := listenerBrowser(t)
	if c := e.browser().get("/server/cipher").Code; c != 303 {
		t.Fatal(c)
	}
	if c := e.browser().post("/server/cipher", url.Values{}).Code; c != 303 {
		t.Fatal(c)
	}
	if c := b.post("/server/cipher", url.Values{"cipher": {"AES256-SHA"}, "orig": {"AES128-SHA"}}).Code; c != 403 {
		t.Fatal(c)
	}
	sess, _ := e.srv.d.Sessions.Get(b.cookies[SessionCookie])
	sess.Cred.Username = "hub"
	sess = e.srv.d.Sessions.Create(sess.Cred, "en")
	b.cookies[SessionCookie] = sess.ID
	if c := b.get("/server/cipher").Code; c != 403 {
		t.Fatal(c)
	}
	if c := cipherPost(b, "AES256-SHA", "AES128-SHA"); c != 403 {
		t.Fatal(c)
	}
	if e.fake.MethodCount("SetServerCipher") != 0 {
		t.Fatal("write")
	}
}
func TestCipherTranslationsNoticesAndAudit(t *testing.T) {
	e, b := listenerBrowser(t)
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		for _, key := range []string{"cipher.saved", "cipher.unchanged"} {
			wantBody(t, b.get("/server/cipher?notice="+key), e.cat.T(lang, key))
		}
		if strings.Contains(b.get("/server/cipher?notice=setup.title").Body.String(), e.cat.T(lang, "setup.title")) {
			t.Fatal("arbitrary notice")
		}
		if c := cipherPost(b, "bogus", "AES128-SHA"); c != 400 {
			t.Fatal(c)
		}
		wantBody(t, b.lastRec, e.cat.T(lang, "cipher.unknown"))
		if c := cipherPost(b, "AES256-SHA", "stale"); c != 409 {
			t.Fatal(c)
		}
		wantBody(t, b.lastRec, e.cat.T(lang, "cipher.conflict", "AES128-SHA"))
	}
	cipherPost(b, "AES256-SHA", "AES128-SHA")
	for _, s := range []string{`"action":"cipher_changed"`, `"method":"SetServerCipher"`, `"result":"ok"`} {
		if !strings.Contains(e.audit.String(), s) {
			t.Fatal(s)
		}
	}
	if strings.Contains(e.audit.String(), "AES256-SHA") || strings.Contains(e.audit.String(), "AES128-SHA") {
		t.Fatal("cipher in audit")
	}
}
func TestCipherConcurrentStaleForms(t *testing.T) {
	e, b := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	arrived, release := e.fake.HoldMethod("SetServerCipher")
	defer release()
	done := make(chan int, 1)
	go func() { done <- cipherPost(b, "AES256-SHA", "AES128-SHA") }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("write not reached")
	}
	done2 := make(chan int, 1)
	go func() { done2 <- cipherPost(b2, "ECDHE-RSA-AES256-GCM-SHA384", "AES128-SHA") }()
	release()
	if c := <-done; c != 303 {
		t.Fatal(c)
	}
	if c := <-done2; c != 409 {
		t.Fatal(c)
	}
	if e.fake.MethodCount("SetServerCipher") != 1 {
		t.Fatal("stale write")
	}
}
func TestCipherSuccessfulWriteReadFailure(t *testing.T) {
	e, b := listenerBrowser(t)
	arrived, release := e.fake.HoldMethod("SetServerCipher")
	defer release()
	done := make(chan int, 1)
	go func() { done <- cipherPost(b, "AES256-SHA", "AES128-SHA") }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("write not reached")
	}
	e.fake.MalformedAfter("GetServerCipher")
	release()
	if c := <-done; c != 502 {
		t.Fatal(c)
	}
	if e.fake.MethodCount("SetServerCipher") != 1 {
		t.Fatal("retry")
	}
	if strings.Contains(e.audit.String(), `"result":"uncertain"`) || strings.Contains(b.lastRec.Body.String(), e.tr("write.uncertain")) {
		t.Fatal("known success marked uncertain")
	}
}

func TestCipherUncertainUnreadableReread(t *testing.T) {
	e, b := listenerBrowser(t)
	arrived, release := e.fake.HoldMethod("SetServerCipher")
	defer release()
	e.fake.DropAfter("SetServerCipher")
	done := make(chan int, 1)
	go func() { done <- cipherPost(b, "AES256-SHA", "AES128-SHA") }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("write not reached")
	}
	e.fake.MalformedAfter("GetServerCipher")
	release()
	if c := <-done; c != 200 {
		t.Fatal(c)
	}
	wantBody(t, b.lastRec, e.tr("write.uncertain_unreadable"))
	if e.fake.MethodCount("SetServerCipher") != 1 {
		t.Fatal("retry")
	}
}
func TestCipherLockCoversReconciliation(t *testing.T) {
	e, b := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	// Hold the write to arm a read hold only after the initial read has completed.
	arrivedWrite, releaseWrite := e.fake.HoldMethod("SetServerCipher")
	defer releaseWrite()
	e.fake.DropAfter("SetServerCipher")
	first := make(chan int, 1)
	go func() { first <- cipherPost(b, "AES256-SHA", "AES128-SHA") }()
	select {
	case <-arrivedWrite:
	case <-time.After(5 * time.Second):
		t.Fatal("write not reached")
	}
	arrivedRead, releaseRead := e.fake.HoldMethod("GetServerCipher")
	defer releaseRead()
	releaseWrite()
	select {
	case <-arrivedRead:
	case <-time.After(5 * time.Second):
		t.Fatal("reconciliation not reached")
	}
	reads := e.fake.MethodCount("GetServerCipher")
	second := make(chan int, 1)
	go func() { second <- cipherPost(b2, "AES128-SHA", "AES256-SHA") }()
	select {
	case c := <-second:
		t.Fatalf("bypassed reconciliation: %d", c)
	case <-time.After(100 * time.Millisecond):
	}
	if e.fake.MethodCount("GetServerCipher") != reads || e.fake.MethodCount("SetServerCipher") != 1 {
		t.Fatal("same object bypassed lock")
	}
	releaseRead()
	if c := <-first; c != 200 {
		t.Fatal(c)
	}
	if c := <-second; c != 303 {
		t.Fatal(c)
	}
}

func TestCipherListFailureReportsMethod(t *testing.T) {
	for _, post := range []bool{false, true} {
		t.Run(fmt.Sprint("post=", post), func(t *testing.T) {
			e, b := listenerBrowser(t)
			e.fake.MalformedAfter("GetServerCipherList")
			var code int
			if post {
				code = cipherPost(b, "AES256-SHA", "AES128-SHA")
			} else {
				code = b.get("/server/cipher").Code
			}
			if code != 502 {
				t.Fatal(code)
			}
			if !strings.Contains(e.audit.String(), `"msg":"rpc call failed","method":"GetServerCipherList"`) {
				t.Fatal(e.audit.String())
			}
			if e.fake.MethodCount("SetServerCipher") != 0 {
				t.Fatal("write after list failure")
			}
		})
	}
}
