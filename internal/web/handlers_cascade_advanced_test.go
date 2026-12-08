// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/base64"
	"html"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func advURL(notice string) string {
	u := cascadeURL("/cascades/advanced", "DEFAULT", "verso-b")
	if notice != "" {
		u += "&notice=" + notice
	}
	return u
}

// advSeed is the options of the cascade of these tests: values a page can have
// saved, with a mix of switches on and off.
func advSeed(l *rpcapi.CreateLink) {
	l.MaxConnection, l.AdditionalConnectionInterval, l.ConnectionDisconnectSpan = 8, 2, 600
	l.HalfConnection, l.UseEncrypt, l.UseCompress, l.DisableQoS, l.NoUdpAcceleration = true, true, false, false, true
}

// advPost sends the Advanced form as the page sends it back for the cascade of
// advSeed, changed by kv. A name that starts with "-" is left out of the form,
// which is how a browser sends a switch that is off.
func advPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	f := actForm(b, "max_connection", "8", "additional_interval", "2", "disconnect_span", "600",
		"half_connection", "1", "use_encrypt", "1", "no_udp_accel", "1")
	for i := 0; i+1 < len(kv); i += 2 {
		if strings.HasPrefix(kv[i], "-") {
			f.Del(kv[i][1:])
			continue
		}
		f.Set(kv[i], kv[i+1])
	}
	return b.post("/cascades/advanced", f)
}

func TestCascadeAdvancedPage(t *testing.T) {
	t.Run("as it is", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, advSeed)
		page := b.get(advURL(""))
		if page.Code != 200 {
			t.Fatalf("%d", page.Code)
		}
		body := page.Body.String()
		wantBody(t, page, e.tr("cascades.adv_title"), `name="max_connection"`, `value="8"`, `name="additional_interval"`, `value="2"`,
			`name="disconnect_span"`, `value="600"`)
		for name, on := range map[string]bool{"half_connection": true, "use_encrypt": true, "use_compress": false, "disable_qos": false, "no_udp_accel": true} {
			tag := inputTag(t, body, name)
			if got := strings.Contains(tag, " checked"); got != on {
				t.Errorf("%s: checked = %v, want %v: %s", name, got, on, tag)
			}
		}
		if tag := tabTag(body, html.EscapeString(advURL(""))); !strings.Contains(tag, `aria-current="page"`) {
			t.Errorf("tab: %q", tag)
		}
		// The server has no "no TLS 1.0" (spec 3.18): nothing offers it.
		for _, no := range []string{"no_tls1", "NoTls1", "TLS 1.0", "TLS1"} {
			if strings.Contains(body, no) {
				t.Errorf("the page mentions %q", no)
			}
		}
		if strings.Contains(body, "!cascades.") {
			t.Error("a catalog key is missing")
		}
	})
	t.Run("a value that no page could have saved is shown as it is", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, func(l *rpcapi.CreateLink) { l.MaxConnection, l.ConnectionDisconnectSpan = 4294967295, 4294967295 })
		wantBody(t, b.get(advURL("")), `value="4294967295"`)
	})
	t.Run("both languages", func(t *testing.T) {
		for _, lang := range []string{"en", "it"} {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedConn(t, e, advSeed)
			page := b.get(advURL(""))
			for _, k := range []string{"adv_title", "adv_max", "adv_interval", "adv_span", "adv_half", "adv_encrypt", "adv_compress", "adv_qos", "adv_udp"} {
				wantBody(t, page, e.cat.T(lang, "cascades."+k))
			}
		}
	})
}

func TestCascadeAdvancedSave(t *testing.T) {
	t.Run("the values of the form", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, advSeed)
		wantRedirect(t, advPost(b, "max_connection", "16", "additional_interval", "5", "disconnect_span", "3600",
			"-half_connection", "", "-use_encrypt", "", "use_compress", "1", "disable_qos", "1", "-no_udp_accel", ""), advURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.MaxConnection, c.AdditionalConnectionInterval, c.ConnectionDisconnectSpan = 16, 5, 3600
			c.HalfConnection, c.UseEncrypt, c.UseCompress, c.DisableQoS, c.NoUdpAcceleration = false, false, true, true, false
		})
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
		wantAudit(t, e, `"action":"cascade_saved"`, `"hub":"DEFAULT"`, `"object":"verso-b"`, `"detail":"advanced"`, `"method":"SetLink"`, `"result":"ok"`)
		page := b.get(advURL("cascades.saved"))
		wantBody(t, page, e.tr("cascades.saved"), `value="16"`, `value="3600"`)
		if strings.Contains(page.Body.String(), `action="/cascades/reconnect"`) {
			t.Error("a Reconnect button on an offline cascade")
		}
	})
	t.Run("nothing changed", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, advSeed)
		wantRedirect(t, advPost(b), advURL("cascades.saved"))
		wantConfig(t, e, before, nil)
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, advSeed)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, advPost(b, "max_connection", "9"), advURL("cascades.saved_online"))
		wantBody(t, b.get(advURL("cascades.saved_online")), e.tr("cascades.saved_online"), `action="/cascades/reconnect"`)
		if e.fake.MethodCount("SetLinkOffline") != 0 {
			t.Error("the cascade was reconnected")
		}
	})
	// The limits of spec 3.19, each side of each boundary. The server keeps any
	// value: the page is what holds them.
	t.Run("the limits are inclusive", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			kv   []string
			want func(c *rpcapi.CreateLink)
		}{
			{"1 connection, no half", []string{"max_connection", "1", "-half_connection", ""}, func(c *rpcapi.CreateLink) { c.MaxConnection, c.HalfConnection = 1, false }},
			{"32 connections", []string{"max_connection", "32"}, func(c *rpcapi.CreateLink) { c.MaxConnection = 32 }},
			{"half with 2 connections", []string{"max_connection", "2"}, func(c *rpcapi.CreateLink) { c.MaxConnection = 2 }},
			{"interval 1", []string{"additional_interval", "1"}, func(c *rpcapi.CreateLink) { c.AdditionalConnectionInterval = 1 }},
			{"the longest interval", []string{"additional_interval", "4294967295"}, func(c *rpcapi.CreateLink) { c.AdditionalConnectionInterval = 4294967295 }},
			{"life 0", []string{"disconnect_span", "0"}, func(c *rpcapi.CreateLink) { c.ConnectionDisconnectSpan = 0 }},
			{"the longest life", []string{"disconnect_span", "4294967295"}, func(c *rpcapi.CreateLink) { c.ConnectionDisconnectSpan = 4294967295 }},
			{"leading zeros", []string{"max_connection", "08"}, func(c *rpcapi.CreateLink) { c.MaxConnection = 8 }},
			{"spaces around the numbers", []string{"max_connection", " 8 ", "additional_interval", "7 ", "disconnect_span", "\t60"}, func(c *rpcapi.CreateLink) {
				c.MaxConnection, c.AdditionalConnectionInterval, c.ConnectionDisconnectSpan = 8, 7, 60
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e, b := listenerBrowser(t)
				before := seedConn(t, e, advSeed)
				wantRedirect(t, advPost(b, tc.kv...), advURL("cascades.saved"))
				wantConfig(t, e, before, tc.want)
			})
		}
	})
}

func TestCascadeAdvancedBadForm(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kv    []string
		field string
		key   string
	}{
		{"0 connections", []string{"max_connection", "0", "-half_connection", ""}, "max_connection", "cascades.adv_max_bad"},
		{"33 connections", []string{"max_connection", "33"}, "max_connection", "cascades.adv_max_bad"},
		{"1000 connections", []string{"max_connection", "1000"}, "max_connection", "cascades.adv_max_bad"},
		{"4294967295 connections", []string{"max_connection", "4294967295"}, "max_connection", "cascades.adv_max_bad"},
		{"connections empty", []string{"max_connection", ""}, "max_connection", "cascades.adv_max_bad"},
		{"connections text", []string{"max_connection", "otto"}, "max_connection", "cascades.adv_max_bad"},
		{"connections negative", []string{"max_connection", "-1"}, "max_connection", "cascades.adv_max_bad"},
		{"connections with a sign", []string{"max_connection", "+8"}, "max_connection", "cascades.adv_max_bad"},
		{"connections with a space inside", []string{"max_connection", "8 8"}, "max_connection", "cascades.adv_max_bad"},
		{"connections only spaces", []string{"max_connection", "  "}, "max_connection", "cascades.adv_max_bad"},
		{"connections decimal", []string{"max_connection", "8.0"}, "max_connection", "cascades.adv_max_bad"},
		{"connections huge", []string{"max_connection", "99999999999999999999"}, "max_connection", "cascades.adv_max_bad"},
		{"interval 0", []string{"additional_interval", "0"}, "additional_interval", "cascades.adv_interval_bad"},
		{"interval empty", []string{"additional_interval", ""}, "additional_interval", "cascades.adv_interval_bad"},
		{"interval text", []string{"additional_interval", "x"}, "additional_interval", "cascades.adv_interval_bad"},
		{"interval over 32 bits", []string{"additional_interval", "4294967296"}, "additional_interval", "cascades.adv_interval_bad"},
		{"life empty", []string{"disconnect_span", ""}, "disconnect_span", "cascades.adv_span_bad"},
		{"life negative", []string{"disconnect_span", "-1"}, "disconnect_span", "cascades.adv_span_bad"},
		{"life over 32 bits", []string{"disconnect_span", "4294967296"}, "disconnect_span", "cascades.adv_span_bad"},
		{"life text", []string{"disconnect_span", "1h"}, "disconnect_span", "cascades.adv_span_bad"},
		{"half with 1 connection", []string{"max_connection", "1"}, "half_connection", "cascades.adv_half_few"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			before := seedConn(t, e, advSeed)
			writes := setLinks(e)
			r := advPost(b, tc.kv...)
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, tc.field, e.tr(tc.key))
			if setLinks(e) != writes {
				t.Error("SetLink was called")
			}
			wantConfig(t, e, before, nil)
			if tag := tabTag(r.Body.String(), html.EscapeString(advURL(""))); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("the Advanced tab is not the current one: %q", tag)
			}
			if strings.Contains(e.audit.String(), `"detail":"advanced"`) {
				t.Error("a save that was refused before the server was asked is in the audit")
			}
		})
	}
	t.Run("half with a connection count that is not a number says only that", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, advSeed)
		r := advPost(b, "max_connection", "x")
		wantFieldError(t, r, "max_connection", e.tr("cascades.adv_max_bad"))
		if strings.Contains(r.Body.String(), e.tr("cascades.adv_half_few")) {
			t.Error("the half-connection message is shown without a count to judge it by")
		}
	})
	t.Run("every problem at once, and what was typed is shown again", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, advSeed)
		r := advPost(b, "max_connection", "99", "additional_interval", "0", "disconnect_span", "x", "-use_encrypt", "", "disable_qos", "1")
		if r.Code != 400 {
			t.Fatalf("%d", r.Code)
		}
		for _, f := range []string{"max_connection", "additional_interval", "disconnect_span"} {
			wantBody(t, r, `<span class="err" id="`+f+`-e">`)
		}
		body := r.Body.String()
		wantBody(t, r, `value="99"`, `value="0"`, `value="x"`)
		if strings.Contains(inputTag(t, body, "use_encrypt"), " checked") || !strings.Contains(inputTag(t, body, "disable_qos"), " checked") {
			t.Error("the switches are not shown as they were sent")
		}
	})
	t.Run("a form that no page makes", func(t *testing.T) {
		for name, kv := range map[string][]string{
			"switch with another value": {"use_compress", "yes"},
			"switch repeated":           {"+use_compress", "1"},
			"missing Hub":               {"hub", ""},
			"bad Hub":                   {"hub", "a/b"},
			"blank name":                {"name", " "},
		} {
			t.Run(name, func(t *testing.T) {
				e, b := listenerBrowser(t)
				seedConn(t, e, advSeed)
				n := e.fake.Requests()
				f := actForm(b, "max_connection", "8", "additional_interval", "2", "disconnect_span", "600")
				for i := 0; i+1 < len(kv); i += 2 {
					if strings.HasPrefix(kv[i], "+") {
						f.Add(kv[i][1:], kv[i+1])
						f.Add(kv[i][1:], kv[i+1])
					} else {
						f.Set(kv[i], kv[i+1])
					}
				}
				if r := b.post("/cascades/advanced", f); r.Code != 400 {
					t.Errorf("%d", r.Code)
				}
				if e.fake.Requests() != n {
					t.Error("the server was called")
				}
			})
		}
	})
}

func TestCascadeAdvancedGone(t *testing.T) {
	t.Run("deleted", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, advPost(b), "/cascades?notice=cascades.not_found")
		wantRedirect(t, b.get(advURL("")), "/cascades?notice=cascades.not_found")
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
	t.Run("not stand-alone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		if r := advPost(b); r.Code != 409 {
			t.Fatalf("%d", r.Code)
		}
		wantRedirect(t, b.get(advURL("")), "/cascades")
		if e.fake.MethodCount("GetLink") != 0 || setLinks(e) != 0 {
			t.Error("the server was asked")
		}
	})
	t.Run("no CSRF token", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, advSeed)
		if r := advPost(b, "csrf", "wrong"); r.Code != 403 {
			t.Fatalf("%d", r.Code)
		}
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
	t.Run("refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, advSeed)
		e.fake.RefuseOnce("SetLink", 52)
		if r := advPost(b, "max_connection", "9"); r.Code == 303 {
			t.Fatalf("redirected to %s", r.Header().Get("Location"))
		}
		wantConfig(t, e, before, nil)
		wantAudit(t, e, `"detail":"advanced"`, `"result":"refused"`)
	})
	t.Run("an answer lost", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, advSeed)
		e.fake.DropAfter("SetLink")
		wantRedirect(t, advPost(b, "max_connection", "9"), advURL("cascades.saved"))
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
		e2, b2 := listenerBrowser(t)
		before := seedConn(t, e2, advSeed)
		e2.fake.DropBefore("SetLink")
		wantBody(t, advPost(b2, "max_connection", "9"), e2.tr("cascades.save_not_applied", isolate("verso-b")))
		wantConfig(t, e2, before, nil)
	})
}

// The secrets of the cascade are in no page of the tab and no log line, saved or
// not.
func TestCascadeAdvancedNoSecrets(t *testing.T) {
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

	seedConn(t, e, advSeed)
	var pages []string
	add := func(r *httptest.ResponseRecorder) { pages = append(pages, r.Body.String()) }
	add(b.get(advURL("")))
	add(advPost(b, "max_connection", "9"))
	add(b.get(advURL("cascades.saved")))
	add(advPost(b, "max_connection", "99")) // 400
	fake.RefuseOnce("SetLink", 52)
	add(advPost(b, "max_connection", "10"))
	fake.DropAfter("SetLink")
	add(advPost(b, "max_connection", "11"))
	fake.DropBefore("SetLink")
	add(advPost(b, "max_connection", "12"))
	add(b.get(advURL("")))

	secrets := []string{
		connProxyPw, connHeader, connHostKey, cascadePw,
		base64.StdEncoding.EncodeToString([]byte(connProxyPw)), base64.StdEncoding.EncodeToString([]byte(connHostKey)),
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
	for _, want := range []string{`"action":"cascade_saved"`, `"detail":"advanced"`, `"msg":"rpc call","method":"SetLink"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s", want)
		}
	}
}
