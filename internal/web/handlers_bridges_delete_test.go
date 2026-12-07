// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// bridgeDeletePost sends the deletion form of the list: by default the
// physical bridge from DEFAULT to eth0, changed by kv (name, value pairs).
func bridgeDeletePost(b *browser, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	form := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"DEFAULT"}, "device": {"eth0"}, "tap": {"0"}}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	return b.post("/bridges/delete", form)
}

// sentDelete is the last DeleteLocalBridge request.
func sentDelete(t *testing.T, e *env) rpcapi.LocalBridge {
	t.Helper()
	var p rpcapi.LocalBridge
	if err := json.Unmarshal(e.fake.LastParams("DeleteLocalBridge"), &p); err != nil {
		t.Fatalf("no DeleteLocalBridge request: %v", err)
	}
	return p
}

func noBridgeDeleted(t *testing.T, e *env) {
	t.Helper()
	if n := e.fake.MethodCount("DeleteLocalBridge"); n != 0 {
		t.Errorf("DeleteLocalBridge called %d times", n)
	}
}

func TestBridgesDeleteConfirm(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "lab", Tap: true})
			r := bridgeDeletePost(b)
			if r.Code != 200 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.trLang(lang, "bridges.delete_head", isolate("DEFAULT"), isolate("eth0")), e.trLang(lang, "bridges.confirm_delete"),
				`action="/bridges/delete"`, `name="hub" value="DEFAULT"`, `name="device" value="eth0"`, `name="tap" value="0"`,
				`name="confirm" value="yes"`, `name="csrf" value="`+b.sessionCSRF()+`"`, `href="/bridges"`)
			if !strings.Contains(r.Body.String(), `class="btn danger"`) {
				t.Error("the button is not the dangerous one")
			}
			if strings.Contains(r.Body.String(), e.trLang(lang, "bridges.ambiguous_note", isolate("DEFAULT"), isolate("eth0"))) {
				t.Error("the ambiguity note without an ambiguity")
			}
			// A TAP says so.
			r = bridgeDeletePost(b, "device", "lab", "tap", "1")
			wantBody(t, r, e.trLang(lang, "bridges.delete_head_tap", isolate("DEFAULT"), isolate("lab")), `name="tap" value="1"`)
			noBridgeDeleted(t, e)
			if len(e.fake.Bridges()) != 2 {
				t.Fatal("deleted without the confirmation")
			}
		})
	}
	// Names as the server writes them, whatever the form says; gone: the list.
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	wantBody(t, bridgeDeletePost(b, "hub", "default", "device", "ETH0"), `name="hub" value="DEFAULT"`, `name="device" value="eth0"`)
	wantRedirect(t, bridgeDeletePost(b, "device", "eth1"), "/bridges?notice=bridges.already_deleted")
	// The same names of the other type are not this bridge.
	wantRedirect(t, bridgeDeletePost(b, "tap", "1"), "/bridges?notice=bridges.already_deleted")
	noBridgeDeleted(t, e)
	// A server without Local Bridges has nothing to delete: the list says so.
	e.fake.SetBridgeSupported(false)
	wantRedirect(t, bridgeDeletePost(b), "/bridges")
	noBridgeDeleted(t, e)
}

func TestBridgesDelete(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "LAB", Device: "lab", Tap: true})
	// Hub and adapter go as the server writes them.
	wantRedirect(t, bridgeDeletePost(b, "hub", "default", "device", "ETH0", "confirm", "yes"), "/bridges?notice=bridges.deleted")
	if p := sentDelete(t, e); p.HubNameLB != "DEFAULT" || p.DeviceName != "eth0" || p.TapMode {
		t.Errorf("sent %+v", p)
	}
	if got := e.fake.Bridges(); len(got) != 1 || got[0].Hub != "LAB" {
		t.Errorf("bridges %+v", got)
	}
	wantAudit(t, e, `"action":"bridge_deleted"`, `"hub":"DEFAULT"`, `"object":"eth0"`, `"detail":"physical"`, `"method":"DeleteLocalBridge"`, `"result":"ok"`)
	wantBody(t, b.get("/bridges?notice=bridges.deleted"), e.tr("bridges.deleted"))
	wantRedirect(t, bridgeDeletePost(b, "hub", "LAB", "device", "lab", "tap", "1", "confirm", "yes"), "/bridges?notice=bridges.deleted")
	if p := sentDelete(t, e); !p.TapMode || p.DeviceName != "lab" {
		t.Errorf("sent %+v", p)
	}
	wantAudit(t, e, `"object":"lab"`, `"detail":"tap"`)
	if len(e.fake.Bridges()) != 0 {
		t.Error("bridges left")
	}
}

func TestBridgesDeleteGone(t *testing.T) {
	e, b := listenerBrowser(t)
	wantRedirect(t, bridgeDeletePost(b, "confirm", "yes"), "/bridges?notice=bridges.already_deleted")
	noBridgeDeleted(t, e)
	wantBody(t, b.get("/bridges?notice=bridges.already_deleted"), e.tr("bridges.already_deleted"))
	// Deleted between the read and the write: 29.
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	e.fake.RefuseOnce("DeleteLocalBridge", 29)
	wantRedirect(t, bridgeDeletePost(b, "confirm", "yes"), "/bridges?notice=bridges.already_deleted")
	if e.fake.MethodCount("DeleteLocalBridge") != 1 {
		t.Error("repeated")
	}
	wantAudit(t, e, `"action":"bridge_deleted"`, `"result":"refused"`)
}

func TestBridgesDeleteAmbiguous(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			// The TAP first: the server removes it, whatever type is asked.
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0", Tap: true})
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
			wantBody(t, bridgeDeletePost(b), e.trLang(lang, "bridges.ambiguous_note", isolate("DEFAULT"), isolate("eth0")))
			noBridgeDeleted(t, e)
			wantRedirect(t, bridgeDeletePost(b, "confirm", "yes"), "/bridges?notice=bridges.deleted_other")
			got := e.fake.Bridges()
			if len(got) != 1 || got[0].Tap {
				t.Errorf("bridges %+v: the physical one should be left", got)
			}
			wantAudit(t, e, `"action":"bridge_deleted"`, `"detail":"physical"`, `"result":"ok"`)
			wantBody(t, b.get("/bridges?notice=bridges.deleted_other"), e.trLang(lang, "bridges.deleted_other"))
		})
	}
	// The one asked for first: it is the one that goes.
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "default", Device: "ETH0", Tap: true})
	wantBody(t, bridgeDeletePost(b), e.tr("bridges.ambiguous_note", isolate("DEFAULT"), isolate("eth0")))
	wantRedirect(t, bridgeDeletePost(b, "confirm", "yes"), "/bridges?notice=bridges.deleted")
	if got := e.fake.Bridges(); len(got) != 1 || !got[0].Tap {
		t.Errorf("bridges %+v: the TAP should be left", got)
	}
}

func TestBridgesDeleteUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
		e.fake.DropAfter("DeleteLocalBridge")
		r := bridgeDeletePost(b, "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("bridges.delete_current_absent", isolate("DEFAULT"), isolate("eth0")))
		if e.fake.MethodCount("DeleteLocalBridge") != 1 || len(e.fake.Bridges()) != 0 {
			t.Error("retried, or still there")
		}
		wantAudit(t, e, `"action":"bridge_deleted"`, `"result":"uncertain"`)
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "lab", Tap: true})
		e.fake.DropBefore("DeleteLocalBridge")
		r := bridgeDeletePost(b, "device", "lab", "tap", "1", "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("bridges.delete_current_exists", isolate("DEFAULT"), isolate("lab")))
		if e.fake.MethodCount("DeleteLocalBridge") != 1 || len(e.fake.Bridges()) != 1 {
			t.Error("retried, or deleted")
		}
	})
}

func TestBridgesDeleteRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	e.fake.RefuseOnce("DeleteLocalBridge", 52)
	r := bridgeDeletePost(b, "confirm", "yes")
	if r.Code != http.StatusBadGateway {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, softetherErrorText("en", 52))
	if e.fake.MethodCount("DeleteLocalBridge") != 1 || len(e.fake.Bridges()) != 1 {
		t.Error("repeated, or deleted")
	}
	// A failed read stops it before any write, on the confirmation and the write.
	for _, confirm := range []string{"", "yes"} {
		e.fake.RefuseOnce("EnumLocalBridge", 52)
		if r := bridgeDeletePost(b, "confirm", confirm); r.Code != http.StatusBadGateway {
			t.Errorf("confirm %q: a failed read: %d", confirm, r.Code)
		}
	}
	if e.fake.MethodCount("DeleteLocalBridge") != 1 {
		t.Error("deleted after a failed read")
	}
}

func TestBridgesDeleteBadRequest(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	for _, kv := range [][]string{
		{"tap", "2"}, {"tap", ""}, {"hub", ""}, {"device", ""}, {"confirm", "no"},
	} {
		if r := bridgeDeletePost(b, kv...); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", kv, r.Code)
		}
	}
	for _, f := range []string{"hub", "device", "tap", "confirm"} {
		form := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"DEFAULT"}, "device": {"eth0"}, "tap": {"0"}, "confirm": {"yes"}}
		form.Add(f, form.Get(f))
		if r := b.post("/bridges/delete", form); r.Code != http.StatusBadRequest {
			t.Errorf("a repeated %s: %d", f, r.Code)
		}
	}
	form := url.Values{"csrf": {b.sessionCSRF()}, "device": {"eth0"}, "tap": {"0"}, "confirm": {"yes"}}
	if r := b.post("/bridges/delete", form); r.Code != http.StatusBadRequest {
		t.Errorf("no hub: %d", r.Code)
	}
	noBridgeDeleted(t, e)
}

func TestBridgesDeleteCSRF(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	form := url.Values{"hub": {"DEFAULT"}, "device": {"eth0"}, "tap": {"0"}, "confirm": {"yes"}}
	if r := b.post("/bridges/delete", form); r.Code != http.StatusForbidden {
		t.Errorf("without a token: %d", r.Code)
	}
	form.Set("csrf", "wrong")
	if r := b.post("/bridges/delete", form); r.Code != http.StatusForbidden {
		t.Errorf("a wrong token: %d", r.Code)
	}
	noBridgeDeleted(t, e)
	if len(e.fake.Bridges()) != 1 {
		t.Error("deleted")
	}
}

// M-1: the Hub of a deletion is a lock key only when it can be the name of a
// Hub. A bridge registered with another name (by vpncmd) stays deletable.
func TestBridgesDeleteOddHubName(t *testing.T) {
	e, b := listenerBrowser(t)
	long := strings.Repeat("h", 300)
	for _, hub := range []string{"bad/hub", long} {
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: hub, Device: "eth0"})
		wantRedirect(t, bridgeDeletePost(b, "hub", hub, "confirm", "yes"), "/bridges?notice=bridges.deleted")
		if p := sentDelete(t, e); p.HubNameLB != hub {
			t.Errorf("sent %.20q", p.HubNameLB)
		}
	}
	if len(e.fake.Bridges()) != 0 {
		t.Errorf("bridges left: %+v", e.fake.Bridges())
	}
	for k := range e.srv.objects.locks {
		if strings.HasPrefix(k, "hub:") {
			t.Errorf("a lock for a name that is no Hub: %.30q", k)
		}
	}
	if _, ok := e.srv.objects.locks[bridgesLock]; !ok {
		t.Error("the bridges lock was not taken")
	}
	// A real Hub name still takes the lock of the Hub.
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	wantRedirect(t, bridgeDeletePost(b, "confirm", "yes"), "/bridges?notice=bridges.deleted")
	if _, ok := e.srv.objects.locks[hubLock("DEFAULT")]; !ok {
		t.Error("the lock of the Hub was not taken")
	}
}

// M-3: the texts about two entries with the same Hub and name do not assume
// that the other one is of the other type.
func TestBridgesAmbiguousTextsTypeNeutral(t *testing.T) {
	e, b := listenerBrowser(t)
	for lang, bad := range map[string]string{"en": "other type", "it": "altro tipo"} {
		for _, k := range []string{"bridges.ambiguous_note", "bridges.deleted_other", "bridges.deleted_unsure"} {
			if strings.Contains(e.trLang(lang, k, "H", "d"), bad) {
				t.Errorf("%s %s says %q", lang, k, bad)
			}
		}
	}
	// Two physical entries whose Hub differs only in case.
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "default", Device: "eth0"})
	wantBody(t, bridgeDeletePost(b), e.tr("bridges.ambiguous_note", isolate("DEFAULT"), isolate("eth0")))
}

// The re-read after a deletion that went through fails: with a name another
// entry shares, which one went is not known; with a unique name it is.
func TestBridgesDeleteUnsure(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0", Tap: true})
			e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
			e.fake.RefuseAfter("EnumLocalBridge", 1, 52) // the read after the write
			wantRedirect(t, bridgeDeletePost(b, "confirm", "yes"), "/bridges?notice=bridges.deleted_unsure")
			if e.fake.MethodCount("DeleteLocalBridge") != 1 || len(e.fake.Bridges()) != 1 {
				t.Errorf("deletions %d, bridges %+v", e.fake.MethodCount("DeleteLocalBridge"), e.fake.Bridges())
			}
			wantAudit(t, e, `"action":"bridge_deleted"`, `"result":"ok"`)
			wantBody(t, b.get("/bridges?notice=bridges.deleted_unsure"), e.trLang(lang, "bridges.deleted_unsure"))
		})
	}
	e, b := listenerBrowser(t)
	e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "DEFAULT", Device: "eth0"})
	e.fake.RefuseAfter("EnumLocalBridge", 1, 52)
	wantRedirect(t, bridgeDeletePost(b, "confirm", "yes"), "/bridges?notice=bridges.deleted")
}
