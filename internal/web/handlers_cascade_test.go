// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// seedConnected creates the cascade verso-b in DEFAULT with encryption on and
// puts it online and connected to a server that presents a certificate; it
// returns the DER of that certificate.
func seedConnected(t *testing.T, e *env) []byte {
	t.Helper()
	in := rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "verso-b", Hostname: "vpn.b.example.it", Port: 443,
		HubName: "SEDE", Username: "u", UseEncrypt: true, UseCompress: true, AuthType: rpcapi.ClientAuthTypeAnonymous}
	if _, err := e.srv.d.API.CreateLink(context.Background(), rpc.Credential{Password: adminPassword}, in); err != nil {
		t.Fatal(err)
	}
	setOnline(t, e, "DEFAULT", "verso-b")
	certPEM, _ := rsaPair(t, "b.example.it")
	der := pemDER(t, certPEM)
	e.fake.SetLinkState("DEFAULT", "verso-b", true, 0)
	e.fake.SetLinkServerCert("DEFAULT", "verso-b", der)
	return der
}

// actForm is the form of a cascade action: the CSRF token, the Hub and the
// cascade, and kv (pairs) added or replacing them.
func actForm(b *browser, kv ...string) url.Values {
	f := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"DEFAULT"}, "name": {"verso-b"}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return f
}

// post sends the action form to path.
func actPost(b *browser, path string, kv ...string) *httptest.ResponseRecorder {
	return b.post(path, actForm(b, kv...))
}

func statusURL(notice string) string {
	u := "/cascades/status?hub=DEFAULT&name=verso-b"
	if notice != "" {
		u += "&notice=" + notice
	}
	return u
}

func TestCascadeStatus(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run("connected "+lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			der := seedConnected(t, e)
			r := b.get("/cascades/status?hub=DEFAULT&name=verso-b")
			if r.Code != 200 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			sum, err := certutil.Summarize(der)
			if err != nil {
				t.Fatal(err)
			}
			wantBody(t, r, "verso-b", "vpn.b.example.it", "SoftEther VPN Server (Fake)", "AES128-SHA",
				e.cat.T(lang, "cascades.connected"), e.cat.T(lang, "cascades.session_3"),
				sum.SHA256, "b.example.it", e.cat.T(lang, "cascades.presented"), e.cat.T(lang, "cascades.reconnect"),
				e.cat.T(lang, "cascades.go_offline"), e.cat.T(lang, "cascades.delete"), "5189")
			body := r.Body.String()
			if strings.Contains(body, "!cascades.") {
				t.Error("a catalog key is missing")
			}
			// The title, and the breadcrumb of the page of a cascade.
			if !strings.Contains(body, "<h1><bdi>verso-b</bdi></h1>") {
				t.Errorf("no title\n%s", body)
			}
			crumb := regexp.MustCompile(`(?s)<[a-z]+ class="breadcrumb"[^>]*>.*?</(p|nav)>`).FindString(body)
			for _, want := range []string{e.cat.T(lang, "nav.group.network"), `<a href="/cascades">` + e.cat.T(lang, "nav.cascades") + `</a>`, "\u2068verso-b\u2069 (Hub \u2068DEFAULT\u2069)"} {
				if !strings.Contains(crumb, want) {
					t.Errorf("breadcrumb lacks %q: %s", want, crumb)
				}
			}
			// The six tabs, by Hub and name; the Status tab is the current one.
			for _, p := range []string{"status", "connection", "servercert", "proxy", "advanced", "policy"} {
				tag := tabTag(body, "/cascades/"+p+"?hub=DEFAULT&amp;name=verso-b")
				if tag == "" {
					t.Errorf("no tab %s", p)
				}
				if got := strings.Contains(tag, `aria-current="page"`); got != (p == "status") {
					t.Errorf("tab %s: %q", p, tag)
				}
			}
			// The presented certificate can be used: a POST form, nothing else.
			form := regexp.MustCompile(`(?s)<form method="post" action="/cascades/servercert/presented">.*?</form>`).FindString(body)
			if form == "" {
				t.Fatalf("no form to use the presented certificate\n%s", body)
			}
			for _, want := range []string{`name="csrf" value="` + b.sessionCSRF() + `"`, `name="hub" value="DEFAULT"`, `name="name" value="verso-b"`} {
				if !strings.Contains(form, want) {
					t.Errorf("form lacks %s: %s", want, form)
				}
			}
			// The actions: take offline and reconnect have their forms, back to the page.
			for _, action := range []string{"/cascades/online", "/cascades/reconnect", "/cascades/delete"} {
				if !strings.Contains(body, `action="`+action+`"`) {
					t.Errorf("no form to %s", action)
				}
			}
			if !strings.Contains(body, `name="back" value="status"`) {
				t.Error("the actions do not come back to the page")
			}
		})
	}

	t.Run("online, not connected", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "10.0.0.9", "SEDE")
		setOnline(t, e, "DEFAULT", "verso-b")
		e.fake.SetLinkState("DEFAULT", "verso-b", false, 85)
		r := b.get("/cascades/status?hub=DEFAULT&name=verso-b")
		wantBody(t, r, e.tr("cascades.connecting"), softetherErrorText("en", 85), e.tr("cascades.session_4"), e.tr("cascades.reconnect"))
		if strings.Contains(r.Body.String(), `action="/cascades/servercert/presented"`) {
			t.Error("a certificate to use while not connected")
		}
	})

	t.Run("offline", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "10.0.0.9", "SEDE")
		calls := e.fake.MethodCount("GetLinkStatus")
		r := b.get("/cascades/status?hub=DEFAULT&name=verso-b")
		if r.Code != 200 {
			t.Fatalf("%d", r.Code)
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("cascades.offline"), e.tr("cascades.go_online"), "10.0.0.9")
		for _, unwanted := range []string{e.tr("cascades.reconnect"), `action="/cascades/servercert/presented"`, e.tr("cascades.go_offline")} {
			if strings.Contains(body, unwanted) {
				t.Errorf("an offline cascade shows %q", unwanted)
			}
		}
		if e.fake.MethodCount("GetLinkStatus") != calls {
			t.Error("the status of an offline cascade was asked: it answers 61")
		}
		if strings.Contains(body, "!cascades.") {
			t.Error("a catalog key is missing")
		}
	})

	t.Run("goes offline between the reads", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		e.fake.RefuseOnce("GetLinkStatus", 61)
		r := b.get("/cascades/status?hub=DEFAULT&name=verso-b")
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cascades.offline"))
	})

	t.Run("a name with special characters", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "a&b <c> \"d\"", "h.example.it", "X")
		r := b.get(cascadeURL("/cascades/status", "DEFAULT", "a&b <c> \"d\""))
		if r.Code != 200 {
			t.Fatalf("%d", r.Code)
		}
		wantBody(t, r, "a&b <c> \"d\"")
		if strings.Contains(r.Body.String(), "<c>") {
			t.Error("not escaped")
		}
	})
}

func TestCascadeStatusNotFound(t *testing.T) {
	e, b := listenerBrowser(t)
	seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
	for _, target := range []string{
		"/cascades/status?hub=DEFAULT&name=other",
		"/cascades/status?hub=NOHUB&name=verso-b",
	} {
		wantRedirect(t, b.get(target), "/cascades?notice=cascades.not_found")
	}
	if n := e.fake.MethodCount("GetLinkStatus"); n != 0 {
		t.Errorf("GetLinkStatus called %d times", n)
	}
	// The list says what happened.
	wantBody(t, b.get("/cascades?notice=cascades.not_found"), e.tr("cascades.not_found"))
	// Another spelling of the Hub and of the cascade is the same cascade.
	if r := b.get("/cascades/status?hub=default&name=VERSO-B"); r.Code != 200 {
		t.Errorf("another spelling: %d", r.Code)
	} else {
		wantBody(t, r, "<h1><bdi>verso-b</bdi></h1>") // the name as the server has it
	}
	// Bad parameters are a bad request, not a missing cascade.
	for _, target := range []string{
		"/cascades/status", "/cascades/status?hub=DEFAULT", "/cascades/status?name=verso-b",
		"/cascades/status?hub=DEFAULT&name=a&name=b", "/cascades/status?hub=DEFAULT&hub=LAB&name=a",
		"/cascades/status?hub=DEFAULT&name=%00x", "/cascades/status?hub=DEFAULT&name=%FF", "/cascades/status?hub=DEFAULT&name=%20%09",
		"/cascades/status?hub=a%2Fb&name=a",
	} {
		if r := b.get(target); r.Code != 400 {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
}

func TestCascadeStatusNotStandalone(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	wantRedirect(t, b.get("/cascades/status?hub=DEFAULT&name=verso-b"), "/cascades")
	if n := e.fake.MethodCount("GetLink") + e.fake.MethodCount("EnumLink"); n != 0 {
		t.Errorf("%d calls", n)
	}
}

func TestCascadeStatusNotice(t *testing.T) {
	e, b := listenerBrowser(t)
	seedConnected(t, e)
	for _, key := range []string{"cascades.created", "cascades.created_offline"} {
		wantBody(t, b.get(statusURL(key)), e.tr(key))
	}
	r := b.get(statusURL("hubs.created"))
	if strings.Contains(r.Body.String(), e.tr("hubs.created")) {
		t.Error("a notice outside the closed set is shown")
	}
	if r := b.get(statusURL("<b>x</b>")); strings.Contains(r.Body.String(), "<b>x</b>") {
		t.Error("an unknown notice is shown")
	}
}

func TestCascadeOnlineOffline(t *testing.T) {
	t.Run("online needs no confirmation", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		wantRedirect(t, actPost(b, "/cascades/online", "online", "1", "back", "status"), statusURL("cascades.online_done"))
		if l := onlyLink(t, e); !l.Online {
			t.Error("offline")
		}
		wantAudit(t, e, `"action":"cascade_online"`, `"hub":"DEFAULT"`, `"object":"verso-b"`, `"method":"SetLinkOnline"`, `"result":"ok"`)
		// Back to the list when it came from there.
		wantRedirect(t, actPost(b, "/cascades/online", "online", "0", "confirm", "yes", "back", "list"), "/cascades?notice=cascades.offline_done")
		wantAudit(t, e, `"action":"cascade_offline"`)
	})
	t.Run("offline asks first", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		r := actPost(b, "/cascades/online", "online", "0", "back", "status")
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cascades.offline_head", isolate("verso-b"), isolate("DEFAULT")), e.tr("cascades.confirm_offline"),
			`action="/cascades/online"`, `name="confirm" value="yes"`, `name="online" value="0"`, `name="back" value="status"`,
			`name="hub" value="DEFAULT"`, `name="name" value="verso-b"`)
		if e.fake.MethodCount("SetLinkOffline") != 0 {
			t.Error("taken offline without the confirmation")
		}
		if l := onlyLink(t, e); !l.Online {
			t.Error("offline")
		}
		// Cancel leads back to the cascade, and the crumb is the cascades menu item.
		wantBody(t, r, `href="`+strings.ReplaceAll(statusURL(""), "&", "&amp;")+`"`, `<a href="/cascades">`+e.tr("nav.cascades")+`</a>`)
		wantRedirect(t, actPost(b, "/cascades/online", "online", "0", "confirm", "yes", "back", "status"), statusURL("cascades.offline_done"))
		if l := onlyLink(t, e); l.Online {
			t.Error("still online")
		}
		wantAudit(t, e, `"action":"cascade_offline"`, `"method":"SetLinkOffline"`)
	})
	t.Run("unchanged", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		wantRedirect(t, actPost(b, "/cascades/online", "online", "0", "back", "status"), statusURL("cascades.unchanged"))
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, actPost(b, "/cascades/online", "online", "1", "back", "list"), "/cascades?notice=cascades.unchanged")
		if e.fake.MethodCount("SetLinkOnline") != 1 || e.fake.MethodCount("SetLinkOffline") != 0 {
			t.Error("a write for a state the cascade is in")
		}
	})
	t.Run("not found", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, actPost(b, "/cascades/online", "online", "1"), "/cascades?notice=cascades.not_found")
		wantRedirect(t, actPost(b, "/cascades/online", "online", "0", "confirm", "yes", "hub", "NOHUB"), "/cascades?notice=cascades.not_found")
		if e.fake.MethodCount("SetLinkOnline")+e.fake.MethodCount("SetLinkOffline") != 0 {
			t.Error("a write")
		}
	})
	t.Run("gone during the write", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		e.fake.RefuseOnce("SetLinkOnline", 29)
		wantRedirect(t, actPost(b, "/cascades/online", "online", "1"), "/cascades?notice=cascades.not_found")
	})
	t.Run("refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		e.fake.RefuseOnce("SetLinkOnline", 52)
		r := actPost(b, "/cascades/online", "online", "1")
		if r.Code != http.StatusBadGateway {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantAudit(t, e, `"action":"cascade_online"`, `"result":"refused"`)
	})
	t.Run("another spelling", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		wantRedirect(t, actPost(b, "/cascades/online", "online", "1", "name", "VERSO-B", "hub", "default", "back", "list"), "/cascades?notice=cascades.online_done")
		if !strings.Contains(string(e.fake.LastParams("SetLinkOnline")), `"verso-b"`) {
			t.Errorf("the write does not use the name of the server: %s", e.fake.LastParams("SetLinkOnline"))
		}
	})
	t.Run("uncertain, applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		e.fake.DropAfter("SetLinkOnline")
		wantRedirect(t, actPost(b, "/cascades/online", "online", "1", "back", "status"), statusURL("cascades.online_done"))
		if e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("repeated")
		}
		wantAudit(t, e, `"result":"uncertain"`)
	})
	t.Run("uncertain, not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		e.fake.DropBefore("SetLinkOnline")
		r := actPost(b, "/cascades/online", "online", "1")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("cascades.current_offline", isolate("verso-b")))
		if e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("repeated")
		}
	})
}

func TestCascadeReconnect(t *testing.T) {
	e, b := listenerBrowser(t)
	seedConnected(t, e)
	r := actPost(b, "/cascades/reconnect", "back", "status")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("cascades.reconnect_head", isolate("verso-b"), isolate("DEFAULT")), `action="/cascades/reconnect"`, `name="confirm" value="yes"`)
	if e.fake.MethodCount("SetLinkOffline") != 0 || e.fake.MethodCount("SetLinkOnline") != 1 { // 1: seedConnected
		t.Fatal("reconnected without the confirmation")
	}
	wantRedirect(t, actPost(b, "/cascades/reconnect", "confirm", "yes"), statusURL("cascades.reconnected"))
	// Two calls, the offline one first.
	if e.fake.MethodCount("SetLinkOffline") != 1 || e.fake.MethodCount("SetLinkOnline") != 2 { // 2: seedConnected put it online
		t.Errorf("offline %d, online %d", e.fake.MethodCount("SetLinkOffline"), e.fake.MethodCount("SetLinkOnline"))
	}
	if l := onlyLink(t, e); !l.Online {
		t.Error("not online")
	}
	out := e.audit.String()
	if !strings.Contains(out, `"action":"cascade_reconnected"`) || !strings.Contains(out, `"object":"verso-b"`) {
		t.Errorf("audit\n%s", out)
	}
	if strings.Index(out, `"method":"SetLinkOffline"`) > strings.LastIndex(out, `"method":"SetLinkOnline"`) {
		t.Error("the calls are not in order")
	}
	// An offline cascade has nothing to reconnect.
	e2, b2 := listenerBrowser(t)
	seedCascade(t, e2, "DEFAULT", "verso-b", "h.example.it", "X")
	wantRedirect(t, actPost(b2, "/cascades/reconnect", "confirm", "yes"), statusURL("cascades.reconnect_offline"))
	if e2.fake.MethodCount("SetLinkOffline")+e2.fake.MethodCount("SetLinkOnline") != 0 {
		t.Error("a write")
	}
	// A missing one.
	wantRedirect(t, actPost(b2, "/cascades/reconnect", "confirm", "yes", "name", "none"), "/cascades?notice=cascades.not_found")
}

// Review Focus 4: offline done, online uncertain or refused. The second call is
// never repeated and the page says what the cascade is now.
func TestCascadeReconnectUncertain(t *testing.T) {
	t.Run("online applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		e.fake.DropAfter("SetLinkOnline")
		wantRedirect(t, actPost(b, "/cascades/reconnect", "confirm", "yes"), statusURL("cascades.reconnected"))
		if e.fake.MethodCount("SetLinkOffline") != 1 || e.fake.MethodCount("SetLinkOnline") != 2 {
			t.Errorf("offline %d, online %d: a third call", e.fake.MethodCount("SetLinkOffline"), e.fake.MethodCount("SetLinkOnline"))
		}
		wantAudit(t, e, `"action":"cascade_reconnected"`, `"result":"uncertain"`)
	})
	t.Run("online not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		e.fake.DropBefore("SetLinkOnline")
		wantRedirect(t, actPost(b, "/cascades/reconnect", "confirm", "yes"), statusURL("cascades.reconnect_left_offline"))
		if e.fake.MethodCount("SetLinkOnline") != 2 {
			t.Error("repeated")
		}
		if l := onlyLink(t, e); l.Online {
			t.Error("online")
		}
	})
	t.Run("online refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		e.fake.RefuseOnce("SetLinkOnline", 52)
		wantRedirect(t, actPost(b, "/cascades/reconnect", "confirm", "yes"), statusURL("cascades.reconnect_left_offline"))
		if e.fake.MethodCount("SetLinkOnline") != 2 {
			t.Error("repeated")
		}
		wantAudit(t, e, `"result":"refused"`)
	})
	t.Run("offline uncertain", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		e.fake.DropAfter("SetLinkOffline")
		r := actPost(b, "/cascades/reconnect", "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("cascades.current_offline", isolate("verso-b")))
		if e.fake.MethodCount("SetLinkOffline") != 1 || e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("repeated, or put online after an uncertain offline")
		}
	})
	t.Run("offline refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		e.fake.RefuseOnce("SetLinkOffline", 52)
		if r := actPost(b, "/cascades/reconnect", "confirm", "yes"); r.Code != http.StatusBadGateway {
			t.Fatalf("%d", r.Code)
		}
		if e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("put online after a refused offline")
		}
	})
	t.Run("server gone after the online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		e.fake.StopAfter("SetLinkOnline")
		r := actPost(b, "/cascades/reconnect", "confirm", "yes")
		e.fake.Start()
		wantBody(t, r, e.tr("write.uncertain"))
		if e.fake.MethodCount("SetLinkOnline") != 2 {
			t.Error("repeated")
		}
	})
}

func TestCascadeDelete(t *testing.T) {
	e, b := listenerBrowser(t)
	seedConnected(t, e)
	seedCascade(t, e, "DEFAULT", "other", "h.example.it", "X")
	r := actPost(b, "/cascades/delete", "back", "status")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("cascades.delete_head", isolate("verso-b"), isolate("DEFAULT")), e.tr("cascades.confirm_delete"),
		e.tr("cascades.delete_active"), `action="/cascades/delete"`, `name="confirm" value="yes"`)
	if !strings.Contains(r.Body.String(), `class="btn danger"`) {
		t.Error("the button is not the dangerous one")
	}
	if e.fake.MethodCount("DeleteLink") != 0 || len(e.fake.Links()) != 2 {
		t.Fatal("deleted without the confirmation")
	}
	wantRedirect(t, actPost(b, "/cascades/delete", "confirm", "yes"), "/cascades?notice=cascades.deleted")
	if l := e.fake.Links(); len(l) != 1 || l[0].Config.AccountName != "other" {
		t.Errorf("links %+v", l)
	}
	wantAudit(t, e, `"action":"cascade_deleted"`, `"hub":"DEFAULT"`, `"object":"verso-b"`, `"method":"DeleteLink"`, `"result":"ok"`)
	wantBody(t, b.get("/cascades?notice=cascades.deleted"), e.tr("cascades.deleted"))
	// Gone: already deleted, on the confirmation and on the write.
	wantRedirect(t, actPost(b, "/cascades/delete"), "/cascades?notice=cascades.already_deleted")
	wantRedirect(t, actPost(b, "/cascades/delete", "confirm", "yes"), "/cascades?notice=cascades.already_deleted")
	if e.fake.MethodCount("DeleteLink") != 1 {
		t.Error("a second DeleteLink")
	}
	// Deleted between the read and the write.
	e.fake.RefuseOnce("DeleteLink", 29)
	wantRedirect(t, actPost(b, "/cascades/delete", "confirm", "yes", "name", "other"), "/cascades?notice=cascades.already_deleted")
	// An offline one has no note about an active connection.
	seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
	if r := actPost(b, "/cascades/delete"); strings.Contains(r.Body.String(), e.tr("cascades.delete_active")) {
		t.Error("the note of an active connection on an offline cascade")
	}
}

func TestCascadeDeleteUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		e.fake.DropAfter("DeleteLink")
		wantRedirect(t, actPost(b, "/cascades/delete", "confirm", "yes"), "/cascades?notice=cascades.deleted")
		if e.fake.MethodCount("DeleteLink") != 1 {
			t.Error("repeated")
		}
		wantAudit(t, e, `"action":"cascade_deleted"`, `"result":"uncertain"`)
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		e.fake.DropBefore("DeleteLink")
		r := actPost(b, "/cascades/delete", "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("cascades.current_present", isolate("verso-b")))
		if e.fake.MethodCount("DeleteLink") != 1 || len(e.fake.Links()) != 1 {
			t.Error("repeated, or deleted")
		}
	})
}

func TestCascadeActionsBadForm(t *testing.T) {
	e, b := listenerBrowser(t)
	seedConnected(t, e)
	methods := []string{"GetFarmSetting", "GetLink", "EnumLink", "GetLinkStatus", "SetLinkOnline", "SetLinkOffline", "DeleteLink"}
	before := map[string]int{}
	for _, m := range methods {
		before[m] = e.fake.MethodCount(m)
	}
	var common, onlineOnly []url.Values
	add := func(list *[]url.Values, kv ...string) { *list = append(*list, actForm(b, kv...)) }
	add(&common, "name", "")
	add(&common, "name", "bad\x00name")
	add(&common, "name", "bad\xffname")
	add(&common, "name", " \t ")
	add(&common, "name", strings.Repeat("n", 256))
	add(&common, "hub", "")
	add(&common, "hub", "a/b")
	add(&common, "hub", strings.Repeat("h", 300))
	add(&common, "back", "elsewhere")
	add(&common, "back", "/cascades")
	add(&common, "back", "")
	add(&onlineOnly, "online", "2")
	add(&onlineOnly, "online", "")
	repeat := func(list *[]url.Values, field string) {
		v := actForm(b, "online", "0", "confirm", "yes", "back", "status")
		v.Add(field, v.Get(field))
		*list = append(*list, v)
	}
	for _, f := range []string{"hub", "name", "confirm", "back"} {
		repeat(&common, f)
	}
	repeat(&onlineOnly, "online")
	for _, path := range []string{"/cascades/online", "/cascades/reconnect", "/cascades/delete"} {
		forms := common
		if path == "/cascades/online" {
			forms = append(append([]url.Values(nil), common...), onlineOnly...)
		}
		for i, f := range forms {
			r := b.post(path, f)
			if r.Code != 400 {
				t.Errorf("%s form %d %v: %d", path, i, f, r.Code)
				continue
			}
			if strings.Contains(r.Body.String(), `name="confirm"`) {
				t.Errorf("%s form %d: a confirmation page for a bad form", path, i)
			}
		}
	}
	// A bad form is refused before the server is asked anything.
	for _, m := range methods {
		if n := e.fake.MethodCount(m) - before[m]; n != 0 {
			t.Errorf("%s called %d times", m, n)
		}
	}
}

func TestCascadeActionsNotStandalone(t *testing.T) {
	for _, path := range []string{"/cascades/online", "/cascades/reconnect", "/cascades/delete"} {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		r := actPost(b, path, "online", "1", "confirm", "yes")
		if r.Code != http.StatusConflict {
			t.Fatalf("%s: %d\n%s", path, r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cascades.not_standalone"))
		for _, m := range []string{"SetLinkOnline", "SetLinkOffline", "DeleteLink", "EnumLink", "GetLink"} {
			if n := e.fake.MethodCount(m); n != 0 {
				t.Errorf("%s: %s called %d times", path, m, n)
			}
		}
	}
}

// Two writes to the same cascade, with another spelling of its name and of the
// Hub, do not overlap.
func TestCascadeActionLock(t *testing.T) {
	e, b1 := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
	setOnline(t, e, "DEFAULT", "verso-b")
	arrived, release := e.fake.HoldMethod("SetLinkOffline")
	defer release()
	send := func(b *browser, hub, name string) <-chan *httptest.ResponseRecorder {
		c := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			c <- actPost(b, "/cascades/online", "online", "0", "confirm", "yes", "hub", hub, "name", name, "back", "list")
		}()
		return c
	}
	first := send(b1, "DEFAULT", "verso-b")
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the first write did not arrive")
	}
	second := send(b2, "default", "VERSO-B")
	select {
	case <-second:
		t.Fatal("the second request finished while the first held the lock")
	case <-time.After(150 * time.Millisecond):
	}
	if n := e.fake.MethodCount("SetLinkOffline"); n != 1 {
		t.Fatalf("SetLinkOffline reached %d times while the lock was held", n)
	}
	release()
	for i, c := range []<-chan *httptest.ResponseRecorder{first, second} {
		select {
		case r := <-c:
			// The second one finds the cascade offline already.
			wantRedirect(t, r, []string{"/cascades?notice=cascades.offline_done", "/cascades?notice=cascades.unchanged"}[i])
		case <-time.After(5 * time.Second):
			t.Fatalf("request %d did not finish", i+1)
		}
	}
	if n := e.fake.MethodCount("SetLinkOffline"); n != 1 {
		t.Errorf("SetLinkOffline called %d times", n)
	}
}

// The list has the actions of every row, back to the list.
func TestCascadesListActions(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedCascade(t, e, "DEFAULT", "off", "h.example.it", "X")
			seedCascade(t, e, "DEFAULT", "on & <b>", "h.example.it", "X")
			setOnline(t, e, "DEFAULT", "on & <b>")
			r := b.get("/cascades")
			body := r.Body.String()
			wantBody(t, r, e.cat.T(lang, "cascades.go_online"), e.cat.T(lang, "cascades.go_offline"), e.cat.T(lang, "cascades.delete"))
			rows := regexp.MustCompile(`(?s)<tr><td><a href.*?</tr>`).FindAllString(body, -1)
			if len(rows) != 2 {
				t.Fatalf("%d rows\n%s", len(rows), body)
			}
			for _, row := range rows {
				on := strings.Contains(row, "on &amp; &lt;b&gt;")
				for _, action := range []string{"/cascades/online", "/cascades/delete"} {
					f := regexp.MustCompile(`(?s)<form method="post" action="` + action + `">.*?</form>`).FindString(row)
					if f == "" {
						t.Errorf("no %s form in %s", action, row)
						continue
					}
					for _, want := range []string{`name="csrf" value="` + b.sessionCSRF() + `"`, `name="hub" value="DEFAULT"`, `name="back" value="list"`} {
						if !strings.Contains(f, want) {
							t.Errorf("%s lacks %s: %s", action, want, f)
						}
					}
					if action == "/cascades/online" {
						want := map[bool]string{true: `name="online" value="0"`, false: `name="online" value="1"`}[on]
						if !strings.Contains(f, want) {
							t.Errorf("online form: %s, want %s", f, want)
						}
					}
				}
			}
			if strings.Contains(body, "<b>") {
				t.Error("not escaped")
			}
			// The action leads somewhere that works.
			name := "on & <b>"
			wantRedirect(t, actPost(b, "/cascades/online", "online", "0", "confirm", "yes", "name", name, "back", "list"), "/cascades?notice=cascades.offline_done")
		})
	}
	// A server that is not stand-alone has no action.
	e, b := listenerBrowser(t)
	e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
	if strings.Contains(b.get("/cascades").Body.String(), "/cascades/online") {
		t.Error("an action on a server that is not stand-alone")
	}
}

// Nothing a cascade holds secret reaches a page, the log or the audit: not the
// password (nor its hash), the client key, the proxy password, the custom header,
// the host key, the session key and the raw certificates.
func TestCascadeStatusNoSecrets(t *testing.T) {
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e := newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	e.writeAdminIP("127.0.0.1/32\n")
	e.srv.ProbeOnce(context.Background())
	b := e.browser()
	wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")

	certPEM, keyPEM := rsaPair(t, "casc.example")
	keyDER, err := certutil.KeyDER(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	certDER := pemDER(t, certPEM)
	srvPEM, _ := rsaPair(t, "srv.example")
	srvDER := pemDER(t, srvPEM)
	const (
		proxyPw = "Proxy-Segreta-77"
		header  = "X-Token: tok-9f8e7d6c5b"
		hostKey = "HOSTKEY-0123456789ab"
		plain   = "Plain-Segreta-55"
	)
	ctx := context.Background()
	cred := rpc.Credential{Password: adminPassword}
	for _, l := range []rpcapi.CreateLink{
		{HubName_Ex: "DEFAULT", AccountName: "pw", Hostname: "h1.example.it", Port: 443, HubName: "X", Username: "casc", AuthType: rpcapi.ClientAuthTypeSHA0_Hashed_Password,
			HashedPassword: []byte("0123456789abcdefghij"), ProxyType: rpcapi.ProxyTypeHTTP, ProxyName: "proxy.example.it", ProxyPort: 8080, ProxyUsername: "pu", ProxyPassword: proxyPw,
			CustomHttpHeader: header, HostUniqueKey: []byte(hostKey), UseEncrypt: true, CheckServerCert: true, ServerCert: srvDER},
		{HubName_Ex: "DEFAULT", AccountName: "radius", Hostname: "h2.example.it", Port: 443, HubName: "X", Username: "rad", AuthType: rpcapi.ClientAuthTypePlainPassword,
			PlainPassword: plain, CustomHttpHeader: header, HostUniqueKey: []byte(hostKey), UseEncrypt: true},
		{HubName_Ex: "DEFAULT", AccountName: "cert", Hostname: "h3.example.it", Port: 443, HubName: "X", Username: "cu", AuthType: rpcapi.ClientAuthTypeCert,
			ClientX: certDER, ClientK: keyDER, ProxyType: rpcapi.ProxyTypeSOCKS, ProxyName: "p2", ProxyPort: 1080, ProxyPassword: proxyPw, UseEncrypt: true},
	} {
		if _, err := e.srv.d.API.CreateLink(ctx, cred, l); err != nil {
			t.Fatal(err)
		}
	}
	var pages []string
	for _, name := range []string{"pw", "radius", "cert"} {
		setOnline(t, e, "DEFAULT", name)
		e.fake.SetLinkState("DEFAULT", name, true, 0)
		e.fake.SetLinkServerCert("DEFAULT", name, srvDER)
		pages = append(pages, b.get(cascadeURL("/cascades/status", "DEFAULT", name)).Body.String())
		pages = append(pages, b.get("/cascades").Body.String())
	}
	// Not connected, and offline.
	e.fake.SetLinkState("DEFAULT", "pw", false, 85)
	pages = append(pages, b.get(cascadeURL("/cascades/status", "DEFAULT", "pw")).Body.String())
	pages = append(pages, actPost(b, "/cascades/online", "hub", "DEFAULT", "name", "pw", "online", "0").Body.String())
	pages = append(pages, actPost(b, "/cascades/reconnect", "hub", "DEFAULT", "name", "radius").Body.String())
	pages = append(pages, actPost(b, "/cascades/reconnect", "hub", "DEFAULT", "name", "radius", "confirm", "yes").Body.String())
	pages = append(pages, actPost(b, "/cascades/delete", "hub", "DEFAULT", "name", "cert").Body.String())
	e.fake.DropAfter("SetLinkOffline")
	pages = append(pages, actPost(b, "/cascades/online", "hub", "DEFAULT", "name", "radius", "online", "0", "confirm", "yes").Body.String())
	e.fake.DropAfter("DeleteLink")
	pages = append(pages, actPost(b, "/cascades/delete", "hub", "DEFAULT", "name", "cert", "confirm", "yes").Body.String())
	pages = append(pages, b.get(cascadeURL("/cascades/status", "DEFAULT", "pw")).Body.String())

	secrets := []string{
		proxyPw, header, hostKey, plain, rpctest.LinkSessionKey, keyBody(keyPEM),
		base64.StdEncoding.EncodeToString([]byte("0123456789abcdefghij")),
		base64.StdEncoding.EncodeToString([]byte(rpctest.LinkSessionKey)),
		base64.StdEncoding.EncodeToString([]byte(hostKey)),
		base64.StdEncoding.EncodeToString(keyDER), base64.StdEncoding.EncodeToString(certDER), base64.StdEncoding.EncodeToString(srvDER),
	}
	out := e.audit.String()
	for _, s := range secrets {
		if leaksInLog(out, s) {
			t.Errorf("a secret of %d bytes is in the log", len(s))
		}
		for i, p := range pages {
			if leaksSecret(p, s) {
				t.Errorf("a secret of %d bytes is in page %d", len(s), i)
			}
		}
	}
	// The pages do show the certificate the server presents, in summary.
	srvSum, err := certutil.Summarize(srvDER)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pages[0], srvSum.SHA256) {
		t.Error("the presented certificate is not shown")
	}
	for _, want := range []string{`"action":"cascade_offline"`, `"action":"cascade_reconnected"`, `"action":"cascade_deleted"`, `"object":"radius"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s", want)
		}
	}
}

// The view models hold no raw secret and no type that carries one.
func TestCascadeViewHoldsNoSecret(t *testing.T) {
	banned := regexp.MustCompile(`(?i)hashed|plainpassword|clientk|proxypassword|customhttp|hostunique|sessionkey|_bin|clientx|serverx`)
	for _, v := range []any{cascadeView{}, cascadeStatus{}, cascadeData{}} {
		typ := reflect.TypeOf(v)
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if !strings.HasPrefix(f.Name, "Has") && banned.MatchString(f.Name) {
				t.Errorf("%s.%s", typ.Name(), f.Name)
			}
			if f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s.%s is raw bytes", typ.Name(), f.Name)
			}
			if f.Type == reflect.TypeOf(rpcapi.CreateLink{}) || f.Type == reflect.TypeOf(rpcapi.LinkStatus{}) {
				t.Errorf("%s.%s carries the RPC type", typ.Name(), f.Name)
			}
		}
	}
	// What viewOf makes of a link with every secret set.
	l := rpcapi.CreateLink{
		AccountName: "x", HashedPassword: []byte("h"), PlainPassword: "p", ClientK: []byte("k"), ProxyPassword: "pp",
		CustomHttpHeader: "hd", HostUniqueKey: []byte("hk"), AuthType: rpcapi.ClientAuthTypeSHA0_Hashed_Password,
	}
	v := viewOf("H", l, true)
	if !v.HasPassword || !v.HasProxyPassword {
		t.Errorf("%+v", v)
	}
	// The raw secrets are in no field.
	dump := reflectDump(reflect.ValueOf(v))
	for _, s := range []string{"h", "p", "k", "pp", "hd", "hk"} {
		if strings.Contains(dump, "\x00"+s+"\x00") {
			t.Errorf("%q is in the view", s)
		}
	}
}

// reflectDump lists the string and byte values of v, each between NULs.
func reflectDump(v reflect.Value) string {
	var sb strings.Builder
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			sb.WriteString("\x00" + v.String() + "\x00")
		case reflect.Slice:
			if v.Type().Elem().Kind() == reflect.Uint8 {
				sb.WriteString("\x00" + string(v.Bytes()) + "\x00")
				return
			}
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() {
					walk(v.Field(i))
				}
			}
		case reflect.Pointer:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Map:
			for _, k := range v.MapKeys() {
				walk(k)
				walk(v.MapIndex(k))
			}
		}
	}
	walk(v)
	return sb.String()
}

func TestCascadeViewOf(t *testing.T) {
	der := pemDER(t, func() []byte { c, _ := rsaPair(t, "srv.example"); return c }())
	l := rpcapi.CreateLink{
		AccountName: "x", Hostname: "h", Port: 4443, HubName: "R", Username: "u", AuthType: rpcapi.ClientAuthTypeCert,
		ClientX: der, CheckServerCert: true, ServerCert: der, ProxyType: rpcapi.ProxyTypeSOCKS, ProxyName: "px", ProxyPort: 1080, ProxyUsername: "pu",
		MaxConnection: 8, AdditionalConnectionInterval: 2, ConnectionDisconnectSpan: 3, HalfConnection: true, UseEncrypt: true, UseCompress: true,
		DisableQoS: true, NoUdpAcceleration: true, PolicyMaxMac: 7, PolicyCheckMac: true, PolicyVLanId: 99,
	}
	v := viewOf("DEFAULT", l, true)
	if v.Hub != "DEFAULT" || v.Name != "x" || v.Host != "h" || v.Port != 4443 || v.RemoteHub != "R" || v.Username != "u" || !v.Online ||
		v.Auth != rpcapi.ClientAuthTypeCert || v.ProxyHost != "px" || v.ProxyPort != 1080 || v.ProxyUser != "pu" || v.ProxyType != rpcapi.ProxyTypeSOCKS ||
		v.MaxConnection != 8 || v.AdditionalInterval != 2 || v.DisconnectSpan != 3 ||
		!v.HalfConnection || !v.UseEncrypt || !v.UseCompress || !v.DisableQoS || !v.NoUdpAccel || !v.CheckServerCert {
		t.Errorf("%+v", v)
	}
	if v.ClientCert == nil || v.ServerCert == nil || v.ClientCert.SHA256 != rpc.Fingerprint(der) {
		t.Errorf("certificates %+v %+v", v.ClientCert, v.ServerCert)
	}
	if v.Policies["MaxMac"] != 7 || v.Policies["CheckMac"] != 1 || v.Policies["VLanId"] != 99 || v.Policies["DHCPFilter"] != 0 || len(v.Policies) != 25 {
		t.Errorf("policies %v", v.Policies)
	}
	if v.HasPassword || v.HasProxyPassword {
		t.Error("a password that is not there")
	}
	// A certificate that is not one is not described, and not shown raw.
	l.ClientX, l.ServerCert = []byte("junk"), []byte("junk")
	if v := viewOf("H", l, false); v.ClientCert != nil || v.ServerCert != nil || v.Online {
		t.Errorf("%+v", v)
	}
}

// A cascade made elsewhere (vpncmd) can have a name this UI would not create:
// it stays openable, switchable and deletable.
func TestCascadeExistingOddNames(t *testing.T) {
	for _, name := range []string{"tab\there", "ctl\x01\x7f", "emoji \U0001F600", "rtl \u202e x", "<b>\x01</b>", strings.Repeat("\u00e8", 255)} {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			seedCascade(t, e, "DEFAULT", name, "h.example.it", "X")
			r := b.get(cascadeURL("/cascades/status", "DEFAULT", name))
			if r.Code != 200 {
				t.Fatalf("status: %d\n%s", r.Code, r.Body.String())
			}
			if strings.Contains(r.Body.String(), "<b>") {
				t.Error("the name is not escaped in the page")
			}
			wantRedirect(t, actPost(b, "/cascades/online", "name", name, "online", "1"), cascadeURL("/cascades/status", "DEFAULT", name)+"&notice=cascades.online_done")
			if l := onlyLink(t, e); !l.Online {
				t.Error("not online")
			}
			if r := actPost(b, "/cascades/online", "name", name, "online", "0"); r.Code != 200 {
				t.Fatalf("offline confirmation: %d", r.Code)
			}
			wantRedirect(t, actPost(b, "/cascades/online", "name", name, "online", "0", "confirm", "yes", "back", "list"), "/cascades?notice=cascades.offline_done")
			wantRedirect(t, actPost(b, "/cascades/delete", "name", name, "confirm", "yes"), "/cascades?notice=cascades.deleted")
			if n := len(e.fake.Links()); n != 0 {
				t.Errorf("%d cascades left", n)
			}
		})
	}
}

// Review I1: the server refusing the status of an online cascade does not hide
// the page, which is the way to take the cascade offline or delete it.
func TestCascadeStatusRefused(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedConnected(t, e)
			e.fake.RefuseOnce("GetLinkStatus", 52)
			r := b.get("/cascades/status?hub=DEFAULT&name=verso-b")
			if r.Code != 200 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.cat.T(lang, "cascades.status_failed", 52, softetherErrorText(lang, 52)),
				"<h1><bdi>verso-b</bdi></h1>", "vpn.b.example.it", e.cat.T(lang, "cascades.go_offline"), e.cat.T(lang, "cascades.delete"))
			body := r.Body.String()
			if strings.Contains(body, "<dt>"+e.cat.T(lang, "cascades.st_encryption")+"</dt>") || strings.Contains(body, `action="/cascades/servercert/presented"`) {
				t.Error("session details without a session")
			}
			if strings.Contains(body, "!cascades.") {
				t.Error("a catalog key is missing")
			}
		})
	}
	// A code without a text of its own still shows the code.
	e, b := listenerBrowser(t)
	seedConnected(t, e)
	e.fake.RefuseOnce("GetLinkStatus", 9999)
	wantBody(t, b.get("/cascades/status?hub=DEFAULT&name=verso-b"), e.tr("cascades.status_failed_unknown", 9999))
	// A dropped connection is still a failed read.
	e, b = listenerBrowser(t)
	seedConnected(t, e)
	e.fake.DropBefore("GetLinkStatus")
	if r := b.get("/cascades/status?hub=DEFAULT&name=verso-b"); r.Code == 200 {
		t.Errorf("a dropped connection was shown as a page\n%s", r.Body.String())
	}
}

// Review I1: a cascade deleted between the reads is not found, not an error.
func TestCascadeStatusDeletedBetweenReads(t *testing.T) {
	for _, m := range []string{"GetLink", "GetLinkStatus"} {
		e, b := listenerBrowser(t)
		seedConnected(t, e)
		e.fake.RefuseOnce(m, 29)
		wantRedirect(t, b.get("/cascades/status?hub=DEFAULT&name=verso-b"), "/cascades?notice=cascades.not_found")
		e.fake.RefuseOnce(m, 8)
		wantRedirect(t, b.get("/cascades/status?hub=DEFAULT&name=verso-b"), "/cascades?notice=cascades.not_found")
	}
}

// Review I2: a name with a right-to-left override is isolated wherever it is
// formatted into a sentence or shown as a node of its own.
func TestCascadeNameIsolated(t *testing.T) {
	const name = "evil \u202e txt"
	e, b := listenerBrowser(t)
	seedCascade(t, e, "DEFAULT", name, "h.example.it", "X")
	setOnline(t, e, "DEFAULT", name)
	iso := "\u2068" + name + "\u2069"
	r := b.get(cascadeURL("/cascades/status", "DEFAULT", name))
	body := r.Body.String()
	crumb := regexp.MustCompile(`(?s)<p class="breadcrumb">.*?</p>`).FindString(body)
	if !strings.Contains(crumb, iso+" (Hub \u2068DEFAULT\u2069)") {
		t.Errorf("crumb not isolated: %q", crumb)
	}
	if !strings.Contains(body, "<h1><bdi>"+name+"</bdi></h1>") {
		t.Error("title not isolated")
	}
	if !strings.Contains(b.get("/cascades").Body.String(), "<strong><bdi>"+name+"</bdi></strong>") {
		t.Error("list cell not isolated")
	}
	for _, path := range []string{"/cascades/online", "/cascades/reconnect", "/cascades/delete"} {
		r := actPost(b, path, "name", name, "online", "0")
		if r.Code != 200 || !strings.Contains(r.Body.String(), iso) {
			t.Errorf("%s: question not isolated (%d)", path, r.Code)
		}
	}
	e.fake.DropBefore("DeleteLink")
	r = actPost(b, "/cascades/delete", "name", name, "confirm", "yes")
	if !strings.Contains(r.Body.String(), iso) {
		t.Error("the current state text is not isolated")
	}
}

// SoftEther writes 1970-01-01T09:00:00Z (Unix 32400) for a date it does not
// have, not the epoch.
func TestRealTime(t *testing.T) {
	zero := time.Unix(32400, 0).UTC()
	if got := realTime(rpcapi.Time{Time: zero}); !got.IsZero() {
		t.Errorf("the SoftEther zero time is %v", got)
	}
	if got := realTime(rpcapi.Time{Time: time.Unix(0, 0)}); !got.IsZero() {
		t.Errorf("the epoch is %v", got)
	}
	when := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	if got := realTime(rpcapi.Time{Time: when}); !got.Equal(when) {
		t.Errorf("a real time is %v", got)
	}
}
