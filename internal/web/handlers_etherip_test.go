// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// seedEtherIP adds r1 (Hub DEFAULT, user alice, a secret password) to the
// fake server.
func seedEtherIP(t *testing.T, e *env, id, password string) {
	t.Helper()
	in := rpcapi.EtherIpId{Id: id, HubName: "DEFAULT", UserName: "alice", Password: password}
	if _, err := e.srv.d.API.AddEtherIpId(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
}

func etherIPForm(b *browser, id, hub, user, password string) url.Values {
	return url.Values{"csrf": {b.sessionCSRF()}, "id": {id}, "hub": {hub}, "user": {user}, "password": {password}}
}

func TestEtherIPList(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedEtherIP(t, e, "r1", "PwdSegreta1")
			r := b.get("/server/protocols/etherip")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, "r1", "DEFAULT", "alice",
				`<table class="data">`, `class="table-wrap"`,
				`action="/server/protocols/etherip/add"`, `action="/server/protocols/etherip/delete"`,
				`<a href="/server/protocols">`, e.cat.T(lang, "protocols.etherip_ids"), b.sessionCSRF())
			wantNoSecret(t, r.Body.String(), "PwdSegreta1")
			body := r.Body.String()
			if tag := inputTag(t, body, "password"); !strings.Contains(tag, `type="password"`) || !strings.Contains(tag, `autocomplete="new-password"`) || !strings.Contains(tag, `value=""`) {
				t.Errorf("password: %s", tag)
			}
		})
	}
}

func TestEtherIPAdd(t *testing.T) {
	e, b := listenerBrowser(t)
	wantRedirect(t, b.post("/server/protocols/etherip/add", etherIPForm(b, "*", "DEFAULT", "bob", "PwdNuova9")), "/server/protocols/etherip?notice=etherip.added")
	got := e.fake.EtherIP()
	if len(got) != 1 || got[0].Id != "*" || got[0].HubName != "DEFAULT" || got[0].UserName != "bob" || got[0].Password != "PwdNuova9" {
		t.Fatalf("fake has %+v", got)
	}
	for _, want := range []string{`"action":"etherip_added"`, `"method":"AddEtherIpId"`, `"result":"ok"`, `"hub":"DEFAULT"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	for _, secret := range []string{"PwdNuova9", `"*"`, "bob"} {
		if strings.Contains(e.audit.String(), secret) {
			t.Errorf("audit contains %q", secret)
		}
	}
	r := b.get("/server/protocols/etherip?notice=etherip.added")
	wantBody(t, r, e.tr("etherip.added"))
}

func TestEtherIPAddExisting(t *testing.T) {
	e, b := listenerBrowser(t)
	seedEtherIP(t, e, "r1", "PwdSegreta1")
	r := b.post("/server/protocols/etherip/add", etherIPForm(b, "r1", "DEFAULT", "bob", "PwdNuova9"))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "id", e.tr("etherip.exists"))
	wantNoSecret(t, r.Body.String(), "PwdNuova9")
	wantNoSecret(t, r.Body.String(), "PwdSegreta1")
	got := e.fake.EtherIP()
	if len(got) != 1 || got[0].Password != "PwdSegreta1" || got[0].UserName != "alice" {
		t.Fatalf("fake has %+v", got)
	}
	if n := e.fake.MethodCount("AddEtherIpId"); n != 1 { // only the seed
		t.Errorf("AddEtherIpId called %d times", n)
	}
}

func TestEtherIPAddInvalidNoEcho(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.post("/server/protocols/etherip/add", etherIPForm(b, "r2", "NOPE", "bob", "PwdNuova9"))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantFieldError(t, r, "hub", e.tr("protocols.hub_unknown"))
	wantNoSecret(t, r.Body.String(), "PwdNuova9")
	if tag := inputTag(t, r.Body.String(), "id"); !strings.Contains(tag, `value="r2"`) {
		t.Errorf("id: %s", tag)
	}
	if tag := inputTag(t, r.Body.String(), "user"); !strings.Contains(tag, `value="bob"`) {
		t.Errorf("user: %s", tag)
	}
	if tag := inputTag(t, r.Body.String(), "password"); strings.Contains(tag, "PwdNuova9") {
		t.Errorf("password: %s", tag)
	}
	if len(e.fake.EtherIP()) != 0 || e.fake.MethodCount("AddEtherIpId") != 0 {
		t.Fatal("a write was made")
	}
}

func TestEtherIPAddValidation(t *testing.T) {
	e, b := listenerBrowser(t)
	for name, tc := range map[string]struct {
		form  url.Values
		field string
	}{
		"empty id":      {etherIPForm(b, "", "DEFAULT", "bob", "p"), "id"},
		"id control":    {etherIPForm(b, "a\x01b", "DEFAULT", "bob", "p"), "id"},
		"id del":        {etherIPForm(b, "a\x7fb", "DEFAULT", "bob", "p"), "id"},
		"id too long":   {etherIPForm(b, strings.Repeat("a", 512), "DEFAULT", "bob", "p"), "id"},
		"empty user":    {etherIPForm(b, "r1", "DEFAULT", "", "p"), "user"},
		"user too long": {etherIPForm(b, "r1", "DEFAULT", strings.Repeat("u", 256), "p"), "user"},
		"pwd too long":  {etherIPForm(b, "r1", "DEFAULT", "bob", strings.Repeat("p", 256)), "password"},
	} {
		t.Run(name, func(t *testing.T) {
			r := b.post("/server/protocols/etherip/add", tc.form)
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, tc.field, "")
		})
	}
	// Limits are inclusive and an empty password is allowed.
	wantRedirect(t, b.post("/server/protocols/etherip/add", etherIPForm(b, strings.Repeat("a", 511), "DEFAULT", strings.Repeat("u", 255), "")), "/server/protocols/etherip?notice=etherip.added")
	if len(e.fake.EtherIP()) != 1 {
		t.Fatal("not added")
	}
}

func TestEtherIPNoHubs(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs()
	r := b.get("/server/protocols/etherip")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("etherip.no_hubs"))
	if strings.Contains(r.Body.String(), `action="/server/protocols/etherip/add"`) {
		t.Error("the add form is shown with no Hub")
	}
}

func TestEtherIPDelete(t *testing.T) {
	e, b := listenerBrowser(t)
	seedEtherIP(t, e, "r*1", "PwdSegreta1")
	del := func(confirm bool) url.Values {
		v := url.Values{"csrf": {b.sessionCSRF()}, "id": {"r*1"}}
		if confirm {
			v.Set("confirm", "yes")
		}
		return v
	}
	r := b.post("/server/protocols/etherip/delete", del(false))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `btn danger`, `name="id" value="r*1"`, `href="/server/protocols/etherip"`, "r*1")
	if len(e.fake.EtherIP()) != 1 || e.fake.MethodCount("DeleteEtherIpId") != 0 {
		t.Fatal("deleted without confirmation")
	}
	wantRedirect(t, b.post("/server/protocols/etherip/delete", del(true)), "/server/protocols/etherip?notice=etherip.deleted")
	if len(e.fake.EtherIP()) != 0 {
		t.Fatal("not deleted")
	}
	for _, want := range []string{`"action":"etherip_deleted"`, `"method":"DeleteEtherIpId"`, `"result":"ok"`, `"hub":"DEFAULT"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	if strings.Contains(e.audit.String(), "r*1") || strings.Contains(e.audit.String(), "PwdSegreta1") {
		t.Error("audit holds the ID or the password")
	}
	wantRedirect(t, b.post("/server/protocols/etherip/delete", del(true)), "/server/protocols/etherip?notice=etherip.already_deleted")
	if !strings.Contains(e.audit.String(), `"result":"refused"`) {
		t.Error("no refused audit for the second delete")
	}
	wantBody(t, b.get("/server/protocols/etherip?notice=etherip.already_deleted"), e.tr("etherip.already_deleted"))
}

func TestEtherIPDeleteBadID(t *testing.T) {
	_, b := listenerBrowser(t)
	for _, id := range []string{"", "a\x01", strings.Repeat("a", 512)} {
		r := b.post("/server/protocols/etherip/delete", url.Values{"csrf": {b.sessionCSRF()}, "id": {id}, "confirm": {"yes"}})
		if r.Code != 400 {
			t.Errorf("%q: %d", id, r.Code)
		}
	}
}

func TestEtherIPUncertain(t *testing.T) {
	t.Run("add", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.StopAfter("AddEtherIpId")
		r := b.post("/server/protocols/etherip/add", etherIPForm(b, "r1", "DEFAULT", "bob", "PwdNuova9"))
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("write.uncertain"))
		wantNoSecret(t, r.Body.String(), "PwdNuova9")
		if e.fake.MethodCount("AddEtherIpId") != 1 || !strings.Contains(e.audit.String(), `"result":"uncertain"`) {
			t.Fatal("retry or audit")
		}
	})
	t.Run("add, reread says present", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("AddEtherIpId")
		r := b.post("/server/protocols/etherip/add", etherIPForm(b, "r1", "DEFAULT", "bob", "PwdNuova9"))
		wantBody(t, r, e.tr("write.uncertain"), e.tr("etherip.current_present", "r1"))
		wantNoSecret(t, r.Body.String(), "PwdNuova9")
	})
	t.Run("delete, reread says absent", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedEtherIP(t, e, "r1", "PwdSegreta1")
		e.fake.DropAfter("DeleteEtherIpId")
		r := b.post("/server/protocols/etherip/delete", url.Values{"csrf": {b.sessionCSRF()}, "id": {"r1"}, "confirm": {"yes"}})
		wantBody(t, r, e.tr("write.uncertain"), e.tr("etherip.current_absent", "r1"))
		wantNoSecret(t, r.Body.String(), "PwdSegreta1")
		if e.fake.MethodCount("DeleteEtherIpId") != 1 {
			t.Fatal("retried")
		}
	})
}

func TestEtherIPRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("AddEtherIpId", 38)
	r := b.post("/server/protocols/etherip/add", etherIPForm(b, "r1", "DEFAULT", "bob", "PwdNuova9"))
	if r.Code == 200 || r.Code == 303 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, "/server/protocols/etherip")
	wantNoSecret(t, r.Body.String(), "PwdNuova9")
	if !strings.Contains(e.audit.String(), `"result":"refused"`) || len(e.fake.EtherIP()) != 0 {
		t.Fatal("audit or state")
	}
}

// The delete reads only the IDs: a failing Hub list does not stop it, and
// the audit still carries the Hub of the reread row.
func TestEtherIPDeleteReadsOnlyIDs(t *testing.T) {
	e, b := listenerBrowser(t)
	seedEtherIP(t, e, "r1", "PwdSegreta1")
	e.fake.RefuseOnce("EnumHub", 52)
	wantRedirect(t, b.post("/server/protocols/etherip/delete", url.Values{"csrf": {b.sessionCSRF()}, "id": {"r1"}, "confirm": {"yes"}}), "/server/protocols/etherip?notice=etherip.deleted")
	if e.fake.MethodCount("EnumHub") != 0 {
		t.Errorf("EnumHub called %d times", e.fake.MethodCount("EnumHub"))
	}
	if !strings.Contains(e.audit.String(), `"hub":"DEFAULT"`) {
		t.Errorf("audit lacks the Hub: %s", e.audit.String())
	}
	if len(e.fake.EtherIP()) != 0 {
		t.Fatal("not deleted")
	}
}
