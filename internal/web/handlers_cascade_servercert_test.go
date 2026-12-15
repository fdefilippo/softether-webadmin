// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// scURL is the Server certificate tab of verso-b, with a notice.
func scURL(notice string) string {
	u := cascadeURL("/cascades/servercert", "DEFAULT", "verso-b")
	if notice != "" {
		u += "&notice=" + notice
	}
	return u
}

// scCheck sends the check form with the switch on or off, as the page sends it.
func scCheck(b *browser, on bool, kv ...string) *httptest.ResponseRecorder {
	f := actForm(b)
	if on {
		f.Set("check", "1")
	}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return b.post("/cascades/servercert", f)
}

// scUpload sends the upload form with file as the certificate.
func scUpload(b *browser, file []byte, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	fields := map[string]string{"csrf": b.sessionCSRF(), "hub": "DEFAULT", "name": "verso-b"}
	for i := 0; i+1 < len(kv); i += 2 {
		fields[kv[i]] = kv[i+1]
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	p, _ := mw.CreateFormFile("cert", "server.pem")
	_, _ = p.Write(file)
	_ = mw.Close()
	r := httptest.NewRequest("POST", "https://web.test/cascades/servercert/upload", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, r)
	return rec
}

// unpinned seeds verso-b without a pinned certificate and with the check off.
func unpinned(l *rpcapi.CreateLink) { l.CheckServerCert, l.ServerCert = false, nil }

// sentDER is the certificate the last SetLink carried.
func sentDER(t *testing.T, e *env) []byte {
	t.Helper()
	return sentLink(t, e).ServerCert
}

func TestCascadeServerCertPage(t *testing.T) {
	t.Run("pinned", func(t *testing.T) {
		e, b := listenerBrowser(t)
		cfg := seedConn(t, e)
		sum, err := certutil.Summarize(cfg.ServerCert)
		if err != nil {
			t.Fatal(err)
		}
		page := b.get(scURL(""))
		wantBody(t, page, `href="/hub/certs?hub=DEFAULT"`, e.tr("cascades.sc_certs_link"), e.tr("cascades.sc_title"), sum.SHA256, sum.Subject, `action="/cascades/servercert/remove"`, `action="/cascades/servercert/upload"`, `name="check" value="1" checked`)
		if strings.Contains(page.Body.String(), e.tr("cascades.check_without_cert")) {
			t.Error("the warning is shown with a certificate pinned")
		}
		if strings.Contains(page.Body.String(), `action="/cascades/servercert/presented"`) {
			t.Error("an offline cascade offers the presented certificate")
		}
		if tag := tabTag(page.Body.String(), html.EscapeString(scURL(""))); !strings.Contains(tag, `aria-current="page"`) {
			t.Errorf("tab: %q", tag)
		}
	})
	t.Run("check on, nothing pinned", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, func(l *rpcapi.CreateLink) { l.ServerCert = nil })
		page := b.get(scURL(""))
		wantBody(t, page, e.tr("cascades.check_without_cert"), e.tr("cascades.sc_none"), `href="/hub/certs?hub=DEFAULT"`)
		if strings.Contains(page.Body.String(), `action="/cascades/servercert/remove"`) {
			t.Error("there is nothing to remove")
		}
	})
	t.Run("check off, nothing pinned", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, unpinned)
		page := b.get(scURL(""))
		if strings.Contains(page.Body.String(), e.tr("cascades.check_without_cert")) {
			t.Error("the warning is shown with the check off")
		}
		if strings.Contains(page.Body.String(), `name="check" value="1" checked`) {
			t.Error("the switch is on")
		}
	})
	t.Run("connected, the certificate presented", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, unpinned)
		setOnline(t, e, "DEFAULT", "verso-b")
		e.fake.SetLinkState("DEFAULT", "verso-b", true, 0)
		certPEM, _ := rsaPair(t, "presented.example")
		der := pemDER(t, certPEM)
		e.fake.SetLinkServerCert("DEFAULT", "verso-b", der)
		sum, _ := certutil.Summarize(der)
		page := b.get(scURL(""))
		wantBody(t, page, e.tr("cascades.presented"), sum.SHA256, `action="/cascades/servercert/presented"`)
	})
	t.Run("connecting, no certificate to offer", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, unpinned)
		setOnline(t, e, "DEFAULT", "verso-b")
		page := b.get(scURL(""))
		if strings.Contains(page.Body.String(), `action="/cascades/servercert/presented"`) {
			t.Error("a cascade that is not connected offers a certificate")
		}
	})
}

func TestCascadeServerCertCheck(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, scCheck(b, false), scURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.CheckServerCert = false })
		wantAudit(t, e, `"action":"cascade_saved"`, `"detail":"servercert"`, `"object":"verso-b"`, `"result":"ok"`)
	})
	t.Run("on", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, unpinned)
		wantRedirect(t, scCheck(b, true), scURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.CheckServerCert = true })
		// On with nothing pinned is allowed: the Hub may trust a CA. The page warns.
		wantBody(t, b.get(scURL("cascades.saved")), e.tr("cascades.check_without_cert"))
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, scCheck(b, false), scURL("cascades.saved_online"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.CheckServerCert = false })
		if e.fake.MethodCount("SetLinkOffline") != 0 {
			t.Error("the cascade was taken offline")
		}
	})
	t.Run("bad forms", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			kv   []string
			skip string // a field of the form to leave out
		}{
			{"check that is not 1", []string{"check", "2"}, ""},
			{"check repeated", []string{"+check", "1"}, ""},
			{"missing Hub", []string{"hub", ""}, ""},
			{"bad Hub", []string{"hub", "a/b"}, ""},
			{"blank name", []string{"name", " "}, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e, b := listenerBrowser(t)
				seedConn(t, e)
				n := e.fake.Requests()
				f := actForm(b, "check", "1")
				for i := 0; i+1 < len(tc.kv); i += 2 {
					if k := tc.kv[i]; strings.HasPrefix(k, "+") {
						f.Add(k[1:], tc.kv[i+1])
					} else {
						f.Set(k, tc.kv[i+1])
					}
				}
				if tc.skip != "" {
					f.Del(tc.skip)
				}
				if r := b.post("/cascades/servercert", f); r.Code != 400 {
					t.Fatalf("%d\n%s", r.Code, r.Body.String())
				}
				if e.fake.Requests() != n {
					t.Error("the server was called")
				}
			})
		}
	})
}

func TestCascadeServerCertUpload(t *testing.T) {
	certPEM, keyPEM := rsaPair(t, "new.example")
	der := pemDER(t, certPEM)
	otherPEM, _ := rsaPair(t, "second.example")
	sum, _ := certutil.Summarize(der)
	t.Run("PEM is stored as DER", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, func(l *rpcapi.CreateLink) { l.ServerCert = nil })
		wantRedirect(t, scUpload(b, certPEM), scURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.ServerCert = der })
		// What was sent is DER, not PEM: the server would drop PEM without a word.
		if got := sentDER(t, e); !bytes.Equal(got, der) {
			t.Errorf("sent %d bytes that are not the DER of the certificate", len(got))
		}
		if _, err := x509.ParseCertificate(sentDER(t, e)); err != nil {
			t.Error(err)
		}
		page := b.get(scURL("cascades.saved"))
		wantBody(t, page, sum.SHA256, sum.Subject)
		wantAudit(t, e, `"detail":"servercert"`, `"result":"ok"`)
	})
	t.Run("the check stays as it is", func(t *testing.T) {
		for _, on := range []bool{true, false} {
			e, b := listenerBrowser(t)
			seedConn(t, e, func(l *rpcapi.CreateLink) { l.CheckServerCert = on })
			wantRedirect(t, scUpload(b, certPEM), scURL("cascades.saved"))
			if got := onlyLink(t, e).Config.CheckServerCert; got != on {
				t.Errorf("the check was %v and is %v", on, got)
			}
		}
	})
	t.Run("DER", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, scUpload(b, der), scURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.ServerCert = der })
	})
	t.Run("the first of a chain", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, scUpload(b, append(append([]byte{}, certPEM...), otherPEM...)), scURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.ServerCert = der })
	})
	t.Run("a certificate that replaces the pinned one", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, scUpload(b, certPEM), scURL("cascades.saved"))
		if bytes.Equal(onlyLink(t, e).Config.ServerCert, before.ServerCert) {
			t.Error("the old certificate is still pinned")
		}
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, scUpload(b, certPEM), scURL("cascades.saved_online"))
	})
	for _, tc := range []struct {
		name string
		file []byte
		key  string
	}{
		{"junk", []byte("not a certificate at all"), "cert.invalid_pem"},
		{"PEM block that is not a certificate", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), "cert.invalid_pem"},
		{"DER cut short", der[:len(der)-5], "cert.invalid_pem"},
		{"empty", nil, "cert.no_cert"},
		{"a private key", keyPEM, "cert.no_cert"},
	} {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			before := seedConn(t, e)
			writes := setLinks(e)
			r := scUpload(b, tc.file)
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, "cert", e.tr(tc.key))
			if setLinks(e) != writes {
				t.Error("SetLink was called")
			}
			wantConfig(t, e, before, nil)
			// The tab is the page that refuses, with the pinned certificate still shown.
			if tag := tabTag(r.Body.String(), html.EscapeString(scURL(""))); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("tab: %q", tag)
			}
			if strings.Contains(r.Body.String(), "BEGIN") {
				t.Error("the page shows PEM")
			}
		})
	}
	t.Run("too large", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		n := e.fake.Requests()
		big := append(append([]byte{}, certPEM...), bytes.Repeat([]byte("#"), certificateFileLimit)...)
		r := scUpload(b, big)
		if r.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cert.too_large"))
		if e.fake.Requests() != n {
			t.Error("the server was called")
		}
		wantConfig(t, e, before, nil)
	})
	t.Run("exactly the limit is taken", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		file := append(append([]byte{}, certPEM...), bytes.Repeat([]byte(" "), certificateFileLimit-len(certPEM))...)
		wantRedirect(t, scUpload(b, file), scURL("cascades.saved"))
	})
	t.Run("a field that is not part of the form", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		if r := scUpload(b, certPEM, "extra", "x"); r.Code != 400 {
			t.Fatalf("%d", r.Code)
		}
	})
	t.Run("no CSRF token", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		if r := scUpload(b, certPEM, "csrf", "wrong"); r.Code != http.StatusForbidden {
			t.Fatalf("%d", r.Code)
		}
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
}

func TestCascadeServerCertPresented(t *testing.T) {
	presented := func(t *testing.T, e *env) []byte {
		certPEM, _ := rsaPair(t, "presented.example")
		der := pemDER(t, certPEM)
		e.fake.SetLinkState("DEFAULT", "verso-b", true, 0)
		e.fake.SetLinkServerCert("DEFAULT", "verso-b", der)
		return der
	}
	t.Run("pinned and the check turned on", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, unpinned)
		setOnline(t, e, "DEFAULT", "verso-b")
		der := presented(t, e)
		wantRedirect(t, actPost(b, "/cascades/servercert/presented"), scURL("cascades.saved_online"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.ServerCert, c.CheckServerCert = der, true })
		if got := sentDER(t, e); !bytes.Equal(got, der) {
			t.Error("what was sent is not the DER presented")
		}
		if l := onlyLink(t, e); !l.Online {
			t.Error("the save took the cascade offline")
		}
		wantAudit(t, e, `"action":"cascade_saved"`, `"detail":"servercert"`, `"result":"ok"`)
		sum, _ := certutil.Summarize(der)
		wantBody(t, b.get(scURL("cascades.saved_online")), sum.SHA256)
	})
	t.Run("from the Status tab", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, unpinned)
		setOnline(t, e, "DEFAULT", "verso-b")
		der := presented(t, e)
		page := b.get(statusURL(""))
		wantBody(t, page, `action="/cascades/servercert/presented"`)
		wantRedirect(t, actPost(b, "/cascades/servercert/presented"), scURL("cascades.saved_online"))
		if !bytes.Equal(onlyLink(t, e).Config.ServerCert, der) {
			t.Error("not pinned")
		}
	})
	t.Run("the certificate of the moment of the click", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, unpinned)
		setOnline(t, e, "DEFAULT", "verso-b")
		presented(t, e)
		_ = b.get(statusURL("")) // the page showed the first one
		secondPEM, _ := rsaPair(t, "second.example")
		e.fake.SetLinkServerCert("DEFAULT", "verso-b", pemDER(t, secondPEM))
		wantRedirect(t, actPost(b, "/cascades/servercert/presented"), scURL("cascades.saved_online"))
		if !bytes.Equal(onlyLink(t, e).Config.ServerCert, pemDER(t, secondPEM)) {
			t.Error("what the server presents now is not what was pinned")
		}
	})
	t.Run("replaces the pinned one", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		der := presented(t, e)
		wantRedirect(t, actPost(b, "/cascades/servercert/presented"), scURL("cascades.saved_online"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.ServerCert, c.CheckServerCert = der, true })
	})
	noCert := func(t *testing.T, e *env, b *browser, before rpcapi.CreateLink) {
		t.Helper()
		wantRedirect(t, actPost(b, "/cascades/servercert/presented"), scURL("cascades.no_presented_cert"))
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
		wantConfig(t, e, before, nil)
		page := b.get(scURL("cascades.no_presented_cert"))
		wantBody(t, page, e.tr("cascades.no_presented_cert"), `<div class="alert warn" role="status">`)
	}
	t.Run("offline", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		noCert(t, e, b, before)
		if e.fake.MethodCount("GetLinkStatus") != 0 {
			t.Error("the status of an offline cascade was asked")
		}
	})
	t.Run("online but not connected", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		noCert(t, e, b, before)
	})
	t.Run("connected, the server presents nothing", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		e.fake.SetLinkState("DEFAULT", "verso-b", true, 0)
		noCert(t, e, b, before)
	})
	t.Run("connected, what it presents is not a certificate", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		e.fake.SetLinkState("DEFAULT", "verso-b", true, 0)
		e.fake.SetLinkServerCert("DEFAULT", "verso-b", []byte("junk"))
		noCert(t, e, b, before)
	})
	t.Run("offline since the list was read", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		presented(t, e)
		e.fake.RefuseOnce("GetLinkStatus", 61)
		noCert(t, e, b, before)
	})
	t.Run("the status is refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		presented(t, e)
		e.fake.RefuseOnce("GetLinkStatus", 52)
		if r := actPost(b, "/cascades/servercert/presented"); r.Code == http.StatusSeeOther {
			t.Fatalf("redirected to %s", r.Header().Get("Location"))
		}
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
		wantConfig(t, e, before, nil)
	})
	t.Run("gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, actPost(b, "/cascades/servercert/presented"), "/cascades?notice=cascades.not_found")
		if e.fake.MethodCount("GetLinkStatus") != 0 || setLinks(e) != 0 {
			t.Error("the server was written or asked the status")
		}
	})
	t.Run("deleted before the status", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		presented(t, e)
		e.fake.RefuseOnce("GetLinkStatus", 29)
		wantRedirect(t, actPost(b, "/cascades/servercert/presented"), "/cascades?notice=cascades.not_found")
	})
	t.Run("not stand-alone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
		if r := actPost(b, "/cascades/servercert/presented"); r.Code != http.StatusConflict {
			t.Fatalf("%d", r.Code)
		}
		for _, m := range []string{"GetLink", "GetLinkStatus", "SetLink"} {
			if e.fake.MethodCount(m) != 0 {
				t.Errorf("%s was called", m)
			}
		}
	})
	t.Run("uncertain write", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, unpinned)
		setOnline(t, e, "DEFAULT", "verso-b")
		der := presented(t, e)
		e.fake.DropAfter("SetLink") // applied, the answer lost
		wantRedirect(t, actPost(b, "/cascades/servercert/presented"), scURL("cascades.saved_online"))
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
		if !bytes.Equal(onlyLink(t, e).Config.ServerCert, der) {
			t.Error("not pinned")
		}
	})
	t.Run("uncertain write that was not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, unpinned)
		setOnline(t, e, "DEFAULT", "verso-b")
		presented(t, e)
		e.fake.DropBefore("SetLink")
		r := actPost(b, "/cascades/servercert/presented")
		wantBody(t, r, e.tr("cascades.save_not_applied", isolate("verso-b")))
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
		wantConfig(t, e, before, nil)
	})
	t.Run("bad forms", func(t *testing.T) {
		for name, kv := range map[string][]string{"missing Hub": {"hub", ""}, "bad name": {"name", "a\x00b"}} {
			e, b := listenerBrowser(t)
			seedConn(t, e)
			n := e.fake.Requests()
			if r := actPost(b, "/cascades/servercert/presented", kv...); r.Code != 400 {
				t.Errorf("%s: %d", name, r.Code)
			}
			if e.fake.Requests() != n {
				t.Errorf("%s: the server was called", name)
			}
		}
	})
}

// The status is read under the lock of the cascade: a save of another tab that
// comes in meanwhile waits, so that what is pinned is what is configured when it
// is written.
func TestCascadeServerCertPresentedLock(t *testing.T) {
	e, b1 := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	seedConn(t, e, unpinned)
	setOnline(t, e, "DEFAULT", "verso-b")
	certPEM, _ := rsaPair(t, "presented.example")
	e.fake.SetLinkState("DEFAULT", "verso-b", true, 0)
	e.fake.SetLinkServerCert("DEFAULT", "verso-b", pemDER(t, certPEM))
	arrived, release := e.fake.HoldMethod("GetLinkStatus")
	defer release()
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- actPost(b1, "/cascades/servercert/presented") }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the status was not asked")
	}
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() { second <- connPost(b2, nil, "port", "444") }()
	select {
	case <-second:
		t.Fatal("a save finished while the first held the lock")
	case <-time.After(150 * time.Millisecond):
	}
	if n := setLinks(e); n != 0 {
		t.Fatalf("SetLink reached %d times while the lock was held", n)
	}
	release()
	for i, c := range []chan *httptest.ResponseRecorder{first, second} {
		select {
		case r := <-c:
			if r.Code != http.StatusSeeOther {
				t.Fatalf("save %d: %d\n%s", i+1, r.Code, r.Body.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("save %d did not finish", i+1)
		}
	}
	got := onlyLink(t, e).Config
	if got.Port != 444 || len(got.ServerCert) == 0 || !got.CheckServerCert {
		t.Errorf("the saves did not run one after the other: port %d, pinned %d bytes, check %v", got.Port, len(got.ServerCert), got.CheckServerCert)
	}
}

func TestCascadeServerCertRemove(t *testing.T) {
	t.Run("removed, the check stays", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, actPost(b, "/cascades/servercert/remove"), scURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.ServerCert = nil })
		if len(sentDER(t, e)) != 0 {
			t.Error("a certificate was sent")
		}
		// With the check still on, the page says that the connection will fail.
		wantBody(t, b.get(scURL("cascades.saved")), e.tr("cascades.check_without_cert"), e.tr("cascades.sc_none"))
		wantAudit(t, e, `"detail":"servercert"`, `"result":"ok"`)
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, actPost(b, "/cascades/servercert/remove"), scURL("cascades.saved_online"))
	})
	t.Run("gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, actPost(b, "/cascades/servercert/remove"), "/cascades?notice=cascades.not_found")
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
	t.Run("not stand-alone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		if r := actPost(b, "/cascades/servercert/remove"); r.Code != http.StatusConflict {
			t.Fatalf("%d", r.Code)
		}
		if e.fake.MethodCount("GetLink") != 0 {
			t.Error("the server was asked")
		}
	})
	t.Run("bad form", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		if r := actPost(b, "/cascades/servercert/remove", "name", ""); r.Code != 400 {
			t.Fatalf("%d", r.Code)
		}
	})
}

func TestCascadeServerCertTabGone(t *testing.T) {
	e, b := listenerBrowser(t)
	wantRedirect(t, b.get(scURL("")), "/cascades?notice=cascades.not_found")
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	wantRedirect(t, b.get(scURL("")), "/cascades")
}

// The pinned certificate is not a secret, but the raw bytes of what the server
// presents are not shown either: the page describes it.
func TestCascadeServerCertPageNoRawBytes(t *testing.T) {
	e, b := listenerBrowser(t)
	seedConn(t, e, unpinned)
	setOnline(t, e, "DEFAULT", "verso-b")
	certPEM, _ := rsaPair(t, "presented.example")
	e.fake.SetLinkState("DEFAULT", "verso-b", true, 0)
	e.fake.SetLinkServerCert("DEFAULT", "verso-b", pemDER(t, certPEM))
	for _, page := range []*httptest.ResponseRecorder{b.get(scURL("")), b.get(statusURL(""))} {
		for _, s := range []string{string(certPEM), string(pemDER(t, certPEM))} {
			if leaksSecret(page.Body.String(), s) {
				t.Error("the raw certificate is in the page")
			}
		}
		raw, _ := json.Marshal(pemDER(t, certPEM))
		if strings.Contains(page.Body.String(), strings.Trim(string(raw), `"`)) {
			t.Error("the certificate is in the page in base64")
		}
	}
}
