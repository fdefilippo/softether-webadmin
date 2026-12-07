// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

func TestRealListenerManagement(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	d := newDaemon(t, apiURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api := d.prober.API
	read := func() map[uint32]rpcapi.ListenerListItem {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		list, err := api.EnumListener(ctx, rpc.Credential{Password: adminPassword})
		if err != nil {
			t.Fatalf("EnumListener: %v", err)
		}
		got := make(map[uint32]rpcapi.ListenerListItem)
		for _, item := range list.ListenerList {
			got[item.Ports] = item
		}
		return got
	}
	before := read()
	u, err := url.Parse(apiURL)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	// Pick an unused container-only port; the harness publishes only RPC 5555.
	port := uint32(8888)
	for ; port < 8900; port++ {
		if _, exists := before[port]; !exists && int(port) != protected {
			break
		}
	}
	if port == 8900 {
		t.Fatal("no unused test listener port in 8888..8899")
	}
	portText := strconv.FormatUint(uint64(port), 10)
	page := func() string {
		t.Helper()
		rec := d.do("GET", "/server/listeners", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("listeners GET = %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	action := func(name, p string, confirmed bool) *http.Response {
		t.Helper()
		form := url.Values{"csrf": {d.csrf("/server/listeners")}, "port": {p}}
		if confirmed {
			form.Set("confirm", "yes")
		}
		return d.do("POST", "/server/listeners/"+name, form).Result()
	}
	success := func(name string, confirmed bool) {
		t.Helper()
		rec := action(name, portText, confirmed)
		loc, err := rec.Location()
		if rec.StatusCode != http.StatusSeeOther || err != nil || loc.Path != "/server/listeners" || loc.Query().Get("notice") == "" {
			t.Fatalf("%s = %d Location=%q; want PRG with notice", name, rec.StatusCode, rec.Header.Get("Location"))
		}
		followed := d.do("GET", loc.String(), nil)
		if followed.Code != http.StatusOK {
			t.Fatalf("follow %s = %d: %s", name, followed.Code, followed.Body.String())
		}
	}
	page()
	success("create", false)
	if item, ok := read()[port]; !ok || !item.Enables {
		t.Fatalf("created listener absent or disabled: %+v, present=%v", item, ok)
	}
	if !strings.Contains(page(), portText) {
		t.Fatal("created listener missing from page")
	}
	duplicate := d.do("POST", "/server/listeners/create", url.Values{"csrf": {d.csrf("/server/listeners")}, "port": {portText}})
	if duplicate.Code != http.StatusBadGateway || !strings.Contains(duplicate.Body.String(), "54") {
		t.Fatalf("duplicate = %d: %s; want API error 54", duplicate.Code, duplicate.Body.String())
	}
	success("disable", false)
	if item, ok := read()[port]; !ok || item.Enables {
		t.Fatalf("disable not applied: %+v, present=%v", item, ok)
	}
	success("enable", false)
	if item, ok := read()[port]; !ok || !item.Enables {
		t.Fatalf("enable not applied: %+v, present=%v", item, ok)
	}
	confirmation := action("delete", portText, false)
	if confirmation.StatusCode != http.StatusOK {
		t.Fatalf("delete confirmation = %d", confirmation.StatusCode)
	}
	if _, ok := read()[port]; !ok {
		t.Fatal("delete without confirmation removed listener")
	}
	success("delete", true)
	if _, ok := read()[port]; ok {
		t.Fatal("confirmed delete left listener present")
	}
	// The configured protected port is the host mapping, not container RPC 5555.
	// Forged requests exercise protection without touching an existing listener.
	for _, name := range []string{"disable", "delete"} {
		if rec := action(name, strconv.Itoa(protected), true); rec.StatusCode != http.StatusConflict {
			t.Fatalf("protected %s = %d", name, rec.StatusCode)
		}
	}
	after := read()
	if len(after) != len(before) {
		t.Fatalf("existing listener count changed: before=%v after=%v", before, after)
	}
	for p, want := range before {
		if got, ok := after[p]; !ok || got != want {
			t.Errorf("existing listener %d changed: want=%+v got=%+v present=%v", p, want, got, ok)
		}
	}
	page()
}
