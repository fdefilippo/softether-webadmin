// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// The Hubs test keeps the Hub and EtherIP passwords out of its failure
// messages: it names methods, notices and counts only.

// catalogText is the English text of a catalog key, as the page shows it.
func catalogText(t *testing.T, key string, args ...any) string {
	t.Helper()
	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	return cat.T("en", key, args...)
}

// hubsT is what the subtests of TestRealHubs use: the daemon, the generated
// API and the helpers, all bound to one *testing.T. A subtest calls at(t) with
// its own t, so a failure stops that subtest and not its parent.
type hubsT struct {
	t    *testing.T
	d    *daemon
	api  rpcapi.API
	cred rpc.Credential
}

func (h hubsT) at(t *testing.T) hubsT {
	h.t, h.d = t, h.d.with(t)
	return h
}

// ctx is a context for one RPC call. Its timer is released when the subtest
// ends, not before.
func (h hubsT) ctx() context.Context {
	h.t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	h.t.Cleanup(cancel)
	return c
}

func (h hubsT) get(path string) string {
	h.t.Helper()
	rec := h.d.do("GET", path, nil)
	if rec.Code != http.StatusOK {
		h.t.Fatalf("GET %s: %s", path, brief(rec))
	}
	return rec.Body.String()
}

// hubs reads the Hubs by name.
func (h hubsT) hubs() map[string]rpcapi.EnumHubItem {
	h.t.Helper()
	l, err := h.api.EnumHub(h.ctx(), h.cred)
	if err != nil {
		h.t.Fatalf("EnumHub: %v", err)
	}
	m := map[string]rpcapi.EnumHubItem{}
	for _, hub := range l.HubList {
		m[hub.HubName] = hub
	}
	return m
}

// wantNotice checks the redirect of a successful (or benign) write and that
// the page the redirect points to renders.
func (h hubsT) wantNotice(rec *httptest.ResponseRecorder, what, notice string) {
	h.t.Helper()
	want := "/hubs?notice=" + notice
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		h.t.Fatalf("%s: %s; want 303 %s", what, brief(rec), want)
	}
	h.get(want)
}

// asHubAdmin tries the administrator credential of the Hub.
func (h hubsT) asHubAdmin(hub, password string) error {
	h.t.Helper()
	_, err := h.api.EnumUser(h.ctx(), rpc.Credential{Username: hub, Password: password}, rpcapi.EnumUser{HubName: hub})
	return err
}

// needHub skips the subtest when the Hub the "create" subtest makes is not
// there: what follows depends on it.
func (h hubsT) needHub(hub string) {
	h.t.Helper()
	if _, ok := h.hubs()[hub]; !ok {
		h.t.Skipf("Hub %s is missing: the create subtest did not make it", hub)
	}
}

// TestRealHubs drives the Virtual Hubs page against the real server: create,
// refuse, switch online, and delete a Hub that other objects name.
func TestRealHubs(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	d := newDaemon(t, apiURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	// With an empty server password the server takes any credential: the Hub
	// administrator checks below mean nothing until a password is set.
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api := d.prober.API
	cred := rpc.Credential{Password: adminPassword}

	const (
		hubName     = "Sede"
		hubPassword = "HubSegreta9!"
		etherPwd    = "PwdSegreta1"
	)
	root := hubsT{t: t, d: d, api: api, cred: cred}
	initial := root.hubs()

	t.Run("create", func(t *testing.T) {
		h := root.at(t)
		page := h.get("/hubs/new")
		noSecret(t, "the create page", page, hubPassword)
		form := formFromPage(t, page, "/hubs/new")
		form.Set("name", hubName)
		form.Set("password", hubPassword)
		form.Del("online") // offline
		form.Set("noenum", "1")
		rec := h.d.do("POST", "/hubs/new", form)
		h.wantNotice(rec, "create", "hubs.created")
		noSecret(t, "the create response", rec.Body.String(), hubPassword)

		item, ok := h.hubs()[hubName]
		if !ok || item.Online {
			t.Fatalf("EnumHub: Hub present %v, online %v; want present and offline", ok, item.Online)
		}
		got, err := h.api.GetHub(h.ctx(), h.cred, rpcapi.CreateHub{HubName: hubName})
		if err != nil {
			t.Fatalf("GetHub: %v", err)
		}
		if !got.NoEnum || got.Online {
			t.Errorf("GetHub: NoEnum %v, Online %v; want hidden and offline", got.NoEnum, got.Online)
		}
		noSecret(t, "the list", h.get("/hubs"), hubPassword)
		noSecret(t, "the list with the notice", h.get("/hubs?notice=hubs.created"), hubPassword)

		if err := h.asHubAdmin(hubName, hubPassword); err != nil {
			t.Errorf("Hub administrator with the right password: %v", err)
		}
		if err := h.asHubAdmin(hubName, "not-"+hubPassword); !errors.Is(err, rpc.ErrUnauthorized) {
			t.Errorf("Hub administrator with a wrong password: err = %v, want ErrUnauthorized", err)
		}
	})

	t.Run("exists", func(t *testing.T) {
		h := root.at(t)
		h.needHub(hubName)
		// Hub names do not distinguish case.
		form := formFromPage(t, h.get("/hubs/new"), "/hubs/new")
		form.Set("name", "sede")
		form.Set("password", hubPassword)
		rec := h.d.do("POST", "/hubs/new", form)
		if rec.Code != http.StatusConflict || !strings.Contains(brief(rec), catalogText(t, "hubs.exists")) {
			t.Fatalf("create sede: %s; want 409 \"already exists\"", brief(rec))
		}
		noSecret(t, "the 409 page", rec.Body.String(), hubPassword)
		if _, ok := h.hubs()["sede"]; ok {
			t.Error("a second Hub spelled sede exists")
		}
	})

	t.Run("name too long", func(t *testing.T) {
		h := root.at(t)
		// The server would cut a long name without a word: the form refuses it.
		before := len(h.hubs())
		form := formFromPage(t, h.get("/hubs/new"), "/hubs/new")
		form.Set("name", strings.Repeat("H", 256))
		rec := h.d.do("POST", "/hubs/new", form)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("create 256 characters: %s; want 400", brief(rec))
		}
		if after := len(h.hubs()); after != before {
			t.Errorf("EnumHub has %d Hubs, was %d", after, before)
		}
	})

	t.Run("online", func(t *testing.T) {
		h := root.at(t)
		h.needHub(hubName)
		csrf := h.d.csrf("/hubs")
		online := func() *httptest.ResponseRecorder {
			return h.d.do("POST", "/hubs/online", url.Values{"csrf": {csrf}, "hub": {hubName}, "online": {"1"}})
		}
		h.wantNotice(online(), "online", "hubs.online_done")
		if !h.hubs()[hubName].Online {
			t.Error("EnumHub reports the Hub offline")
		}
		// Again: nothing to do.
		h.wantNotice(online(), "online again", "hubs.unchanged")

		// Offline asks first: the question changes nothing, the answer does.
		offline := func(confirm bool) *httptest.ResponseRecorder {
			f := url.Values{"csrf": {csrf}, "hub": {hubName}, "online": {"0"}}
			if confirm {
				f.Set("confirm", "yes")
			}
			return h.d.do("POST", "/hubs/online", f)
		}
		rec := offline(false)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "hubs.offline_head", hubName))) {
			t.Fatalf("offline without confirmation: %s; want the confirmation page", brief(rec))
		}
		if !h.hubs()[hubName].Online {
			t.Fatal("the Hub went offline before the confirmation")
		}
		h.wantNotice(offline(true), "offline", "hubs.offline_done")
		if h.hubs()[hubName].Online {
			t.Error("EnumHub reports the Hub online after the confirmed switch")
		}
		h.wantNotice(offline(true), "offline again", "hubs.unchanged")
		h.wantNotice(online(), "online after offline", "hubs.online_done")
		if !h.hubs()[hubName].Online {
			t.Error("EnumHub reports the Hub offline after it was switched back")
		}
	})

	t.Run("delete", func(t *testing.T) {
		h := root.at(t)
		h.needHub(hubName)
		// The Hub is the IPsec default, and an EtherIP ID and a WireGuard key
		// name it.
		ipsec, err := h.api.GetIPsecServices(h.ctx(), h.cred)
		if err != nil {
			t.Fatalf("GetIPsecServices: %v", err)
		}
		ipsec.L2TP_DefaultHub = hubName
		if _, err := h.api.SetIPsecServices(h.ctx(), h.cred, ipsec); err != nil {
			t.Fatalf("SetIPsecServices: %v", err)
		}
		if _, err := h.api.AddEtherIpId(h.ctx(), h.cred, rpcapi.EtherIpId{Id: "r1", HubName: hubName, UserName: "alice", Password: etherPwd}); err != nil {
			t.Fatalf("AddEtherIpId: %v", err)
		}
		wgKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
		if _, err := h.api.AddWgk(h.ctx(), h.cred, softether.EncodeWgk(softether.WireGuardKey{Key: wgKey, Hub: hubName, User: "alice"})); err != nil {
			t.Fatalf("AddWgk: %v", err)
		}

		// The confirmation counts what the deletion leaves behind.
		csrf := h.d.csrf("/hubs")
		rec := h.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {hubName}})
		if rec.Code != http.StatusOK {
			t.Fatalf("delete confirmation: %s", brief(rec))
		}
		body := rec.Body.String()
		for _, key := range []string{"hubs.orphans_etherip", "hubs.orphans_wgk"} {
			if !strings.Contains(body, template.HTMLEscapeString(catalogText(t, key, 1))) {
				t.Errorf("the confirmation lacks %s with a count of 1", key)
			}
		}
		if !strings.Contains(body, template.HTMLEscapeString(catalogText(t, "hubs.ipsec_default"))) {
			t.Error("the confirmation does not warn about the IPsec default Hub")
		}
		noSecret(t, "the delete confirmation", body, etherPwd)
		if _, ok := h.hubs()[hubName]; !ok {
			t.Fatal("the Hub was deleted before the confirmation")
		}

		h.wantNotice(h.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {hubName}, "confirm": {"yes"}}), "delete", "hubs.deleted")
		if _, ok := h.hubs()[hubName]; ok {
			t.Error("EnumHub still lists the Hub")
		}
		if got := len(h.hubs()); got != len(initial) {
			t.Errorf("EnumHub has %d Hubs, want the initial %d", got, len(initial))
		}
		after, err := h.api.GetIPsecServices(h.ctx(), h.cred)
		if err != nil {
			t.Fatalf("GetIPsecServices: %v", err)
		}
		if after.L2TP_DefaultHub != "DEFAULT" {
			t.Errorf("IPsec default Hub after the deletion = %q, want DEFAULT", after.L2TP_DefaultHub)
		}
		// The orphans stay.
		ids, err := h.api.EnumEtherIpId(h.ctx(), h.cred)
		if err != nil {
			t.Fatalf("EnumEtherIpId: %v", err)
		}
		if len(ids.Settings) != 1 || ids.Settings[0].Id != "r1" {
			t.Errorf("EtherIP IDs after the deletion: %d, want the one orphan", len(ids.Settings))
		}
		keys, err := h.api.EnumWgk(h.ctx(), h.cred)
		if err != nil {
			t.Fatalf("EnumWgk: %v", err)
		}
		if len(keys.Key) != 1 || keys.Key[0] != wgKey {
			t.Errorf("WireGuard keys after the deletion: %d, want the one orphan", len(keys.Key))
		}

		// Again: already gone.
		h.wantNotice(h.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {hubName}, "confirm": {"yes"}}), "delete again", "hubs.already_deleted")
	})

	// Observed on vpnserver 5.2.5189: the IPsec default Hub of a deleted Hub
	// becomes DEFAULT while the Hub DEFAULT exists, and is empty when DEFAULT
	// itself is deleted or is already gone.
	t.Run("delete DEFAULT", func(t *testing.T) {
		h := root.at(t)
		ipsec, err := h.api.GetIPsecServices(h.ctx(), h.cred)
		if err != nil {
			t.Fatalf("GetIPsecServices: %v", err)
		}
		if ipsec.L2TP_DefaultHub != "DEFAULT" {
			t.Fatalf("IPsec default Hub before = %q, want DEFAULT", ipsec.L2TP_DefaultHub)
		}
		csrf := h.d.csrf("/hubs")
		rec := h.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {"DEFAULT"}})
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, template.HTMLEscapeString(catalogText(t, "hubs.ipsec_gone"))) {
			t.Fatalf("delete confirmation: %s; want the note that the IPsec default is left empty", brief(rec))
		}
		if strings.Contains(body, template.HTMLEscapeString(catalogText(t, "hubs.ipsec_default"))) {
			t.Error("the confirmation says the default goes back to DEFAULT")
		}
		h.wantNotice(h.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {"DEFAULT"}, "confirm": {"yes"}}), "delete DEFAULT", "hubs.deleted")
		after, err := h.api.GetIPsecServices(h.ctx(), h.cred)
		if err != nil {
			t.Fatalf("GetIPsecServices: %v", err)
		}
		if after.L2TP_DefaultHub != "" {
			t.Errorf("IPsec default Hub after deleting DEFAULT = %q, want empty", after.L2TP_DefaultHub)
		}

		// With DEFAULT gone there is nothing to fall back to either.
		const other = "Altro"
		if _, err := h.api.CreateHub(h.ctx(), h.cred, rpcapi.CreateHub{HubName: other, Online: true}); err != nil {
			t.Fatalf("CreateHub: %v", err)
		}
		after.L2TP_DefaultHub = other
		if _, err := h.api.SetIPsecServices(h.ctx(), h.cred, after); err != nil {
			t.Fatalf("SetIPsecServices: %v", err)
		}
		rec = h.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {other}})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "hubs.ipsec_gone"))) {
			t.Fatalf("delete confirmation of %s: %s; want the note that the IPsec default is left empty", other, brief(rec))
		}
		h.wantNotice(h.d.do("POST", "/hubs/delete", url.Values{"csrf": {csrf}, "hub": {other}, "confirm": {"yes"}}), "delete "+other, "hubs.deleted")
		after, err = h.api.GetIPsecServices(h.ctx(), h.cred)
		if err != nil {
			t.Fatalf("GetIPsecServices: %v", err)
		}
		if after.L2TP_DefaultHub != "" {
			t.Errorf("IPsec default Hub after deleting %s without DEFAULT = %q, want empty", other, after.L2TP_DefaultHub)
		}
	})
}
