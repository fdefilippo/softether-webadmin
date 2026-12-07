// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

func TestRealCipherManagement(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	d := newDaemon(t, apiURL)
	if state := d.probe(); state != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", state)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api := d.prober.API // Reuse the daemon's pinned TLS client.
	cred := rpc.Credential{Password: adminPassword}
	read := func() string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		value, err := api.GetServerCipher(ctx, cred)
		if err != nil {
			t.Fatalf("GetServerCipher: %v", err)
		}
		return value.String
	}
	initial := read()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	list, err := api.GetServerCipherList(ctx, cred)
	cancel()
	if err != nil {
		t.Fatalf("real GetServerCipherList RPC_STR response: %v", err)
	}
	supported := strings.Split(list.String, ";")
	choice := ""
	for _, cipher := range supported {
		if cipher != "" && cipher != initial && choice == "" {
			choice = cipher
		}
		if cipher == "ECDHE-RSA-AES256-GCM-SHA384" && cipher != initial {
			choice = cipher
			break
		}
	}
	if initial == "" || choice == "" {
		t.Fatalf("no noncurrent cipher: current=%q list=%q", initial, list.String)
	}
	t.Logf("real RPC_STR String_str: current=%q, candidate=%q, list=%q", initial, choice, list.String)
	origRE := regexp.MustCompile(`name="orig" value="([^"]*)"`)
	checkForm := func(body, want string) {
		t.Helper()
		match := origRE.FindStringSubmatch(body)
		if match == nil || html.UnescapeString(match[1]) != want {
			t.Fatalf("form orig does not match %q: %s", want, body)
		}
	}
	page := d.do("GET", "/server/cipher", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("cipher GET = %d: %s", page.Code, page.Body.String())
	}
	checkForm(page.Body.String(), initial)
	for _, cipher := range supported {
		if cipher != "" && !strings.Contains(page.Body.String(), `value="`+html.EscapeString(cipher)+`"`) {
			t.Errorf("server cipher %q absent from select", cipher)
		}
	}
	post := func(cipher, orig string) *httptest.ResponseRecorder {
		t.Helper()
		return d.do("POST", "/server/cipher", url.Values{"csrf": {d.csrf("/server/cipher")}, "cipher": {cipher}, "orig": {orig}})
	}
	notice := func(rec *httptest.ResponseRecorder, want string) {
		t.Helper()
		location, err := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusSeeOther || err != nil || location.Path != "/server/cipher" || location.Query().Get("notice") != want {
			t.Fatalf("POST = %d Location=%q: %s; want PRG %s", rec.Code, rec.Header().Get("Location"), rec.Body.String(), want)
		}
		followed := d.do("GET", location.String(), nil)
		if followed.Code != http.StatusOK {
			t.Fatalf("follow redirect = %d: %s", followed.Code, followed.Body.String())
		}
	}
	notice(post(choice, initial), "cipher.saved")
	if got := read(); got != choice {
		t.Fatalf("UI write current=%q; want %q", got, choice)
	}
	notice(post(choice, choice), "cipher.unchanged")
	for _, invalid := range []string{"FORGED-UNKNOWN-CIPHER", ""} {
		rec := post(invalid, choice)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid %q = %d: %s", invalid, rec.Code, rec.Body.String())
		}
		if got := read(); got != choice {
			t.Fatalf("invalid %q changed current to %q", invalid, got)
		}
	}
	// Simulate a second administrator changing only this disposable container.
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	_, err = api.SetServerCipher(ctx, cred, rpcapi.Str{String: initial})
	cancel()
	if err != nil {
		t.Fatalf("external restore of initial cipher: %v", err)
	}
	if got := read(); got != initial {
		t.Fatalf("external write current=%q; want %q", got, initial)
	}
	conflict := post(choice, choice)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("stale orig = %d: %s", conflict.Code, conflict.Body.String())
	}
	checkForm(conflict.Body.String(), initial)
	if got := read(); got != initial {
		t.Fatalf("stale orig changed current to %q", got)
	}
}
