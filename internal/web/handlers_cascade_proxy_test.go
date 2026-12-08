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

func proxyURL(notice string) string {
	u := cascadeURL("/cascades/proxy", "DEFAULT", "verso-b")
	if notice != "" {
		u += "&notice=" + notice
	}
	return u
}

// proxyPost sends the Proxy form: an HTTP proxy with a user, the password left
// empty (as the page sends it back), changed by kv.
func proxyPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	all := append([]string{"proxy_type", "http", "proxy_host", "proxy.example.it", "proxy_port", "3128", "proxy_user", "pu", "proxy_password", ""}, kv...)
	return actPost(b, "/cascades/proxy", all...)
}

func TestCascadeProxyPage(t *testing.T) {
	t.Run("as it is", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		page := b.get(proxyURL(""))
		wantBody(t, page, e.tr("cascades.proxy_title"), `<option value="socks4" selected>`, `value="proxy.example.it"`, `value="1080"`, `value="pu"`, e.tr("cascades.proxy_password_set"))
		if strings.Contains(page.Body.String(), connProxyPw) {
			t.Error("the proxy password is in the page")
		}
		for _, v := range []string{"direct", "http", "socks5"} {
			if strings.Contains(page.Body.String(), `<option value="`+v+`" selected>`) {
				t.Errorf("%s is selected", v)
			}
		}
		if tag := tabTag(page.Body.String(), html.EscapeString(proxyURL(""))); !strings.Contains(tag, `aria-current="page"`) {
			t.Errorf("tab: %q", tag)
		}
		// The four types of the form, SOCKS5 included.
		wantBody(t, page, `<option value="direct"`, `<option value="http"`, `<option value="socks4"`, `<option value="socks5"`)
	})
	t.Run("direct", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.ProxyType, l.ProxyName, l.ProxyPort, l.ProxyUsername, l.ProxyPassword = rpcapi.ProxyTypeDirect, "", 0, "", ""
		})
		page := b.get(proxyURL(""))
		wantBody(t, page, `<option value="direct" selected>`, e.tr("cascades.proxy_password_hint"))
		if strings.Contains(page.Body.String(), `name="proxy_port" inputmode="numeric" value="0"`) {
			t.Error("the port 0 is shown")
		}
	})
	t.Run("a type that is not one of the four", func(t *testing.T) {
		e, b := listenerBrowser(t)
		cfg := seedConn(t, e)
		cfg.HubName_Ex, cfg.ProxyType = "DEFAULT", rpcapi.ProxyType(9)
		if _, err := e.srv.d.API.SetLink(context.Background(), rpc.Credential{Password: adminPassword}, cfg); err != nil {
			t.Fatal(err)
		}
		page := b.get(proxyURL(""))
		for _, v := range []string{"direct", "http", "socks4", "socks5"} {
			if strings.Contains(page.Body.String(), `<option value="`+v+`" selected>`) {
				t.Errorf("%s is selected", v)
			}
		}
		wantBody(t, page, `<option value="" selected>`+e.tr("cascades.auth_choose"))
		writes := setLinks(e)
		r := proxyPost(b, "proxy_type", "")
		if r.Code != 400 {
			t.Fatalf("%d", r.Code)
		}
		wantFieldError(t, r, "proxy_type", e.tr("cascades.proxy_type_bad"))
		if setLinks(e) != writes {
			t.Error("SetLink was called")
		}
	})
}

func TestCascadeProxySave(t *testing.T) {
	t.Run("HTTP with a user and a password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		const pw = "Nuova-Proxy-Segreta-31"
		wantRedirect(t, proxyPost(b, "proxy_password", pw), proxyURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.ProxyType, c.ProxyName, c.ProxyPort, c.ProxyUsername, c.ProxyPassword = rpcapi.ProxyTypeHTTP, "proxy.example.it", 3128, "pu", pw
		})
		wantAudit(t, e, `"action":"cascade_saved"`, `"detail":"proxy"`, `"object":"verso-b"`, `"method":"SetLink"`, `"result":"ok"`)
		if strings.Contains(e.audit.String(), pw) {
			t.Error("the password is in the audit")
		}
	})
	t.Run("an empty password is unchanged", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, proxyPost(b, "proxy_port", "3129"), proxyURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.ProxyType, c.ProxyPort = rpcapi.ProxyTypeHTTP, 3129
		})
		if got := sentLink(t, e).ProxyPassword; got != connProxyPw {
			t.Error("the password sent is not the one the cascade has")
		}
	})
	t.Run("SOCKS5", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, proxyPost(b, "proxy_type", "socks5"), proxyURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.ProxyType, c.ProxyName, c.ProxyPort = rpcapi.ProxyType(3), "proxy.example.it", 3128
		})
		page := b.get(proxyURL(""))
		wantBody(t, page, `<option value="socks5" selected>`)
	})
	t.Run("SOCKS4", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, func(l *rpcapi.CreateLink) { l.ProxyType = rpcapi.ProxyTypeHTTP })
		wantRedirect(t, proxyPost(b, "proxy_type", "socks4"), proxyURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.ProxyType, c.ProxyName, c.ProxyPort = rpcapi.ProxyTypeSOCKS, "proxy.example.it", 3128
		})
	})
	t.Run("a user without a password, and the other way", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, func(l *rpcapi.CreateLink) { l.ProxyPassword = "" })
		wantRedirect(t, proxyPost(b, "proxy_user", ""), proxyURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.ProxyType, c.ProxyName, c.ProxyPort, c.ProxyUsername = rpcapi.ProxyTypeHTTP, "proxy.example.it", 3128, ""
		})
	})
	t.Run("direct clears host, port, user and password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		// What the other fields hold does not matter, a typed password included.
		wantRedirect(t, proxyPost(b, "proxy_type", "direct", "proxy_port", "0", "proxy_host", "a b", "proxy_password", "typed-and-dropped"), proxyURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.ProxyType, c.ProxyName, c.ProxyPort, c.ProxyUsername, c.ProxyPassword = rpcapi.ProxyTypeDirect, "", 0, "", ""
		})
		sent := sentLink(t, e)
		if sent.ProxyName != "" || sent.ProxyPort != 0 || sent.ProxyUsername != "" || sent.ProxyPassword != "" {
			t.Errorf("what was sent still has a proxy: %q %d %q", sent.ProxyName, sent.ProxyPort, sent.ProxyUsername)
		}
		wantBody(t, b.get(proxyURL("")), e.tr("cascades.proxy_password_hint"))
	})
	t.Run("a password typed after direct is new, not the old one", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		wantRedirect(t, proxyPost(b, "proxy_type", "direct"), proxyURL("cascades.saved"))
		wantRedirect(t, proxyPost(b), proxyURL("cascades.saved"))
		if got := onlyLink(t, e).Config.ProxyPassword; got != "" {
			t.Errorf("the password of before direct came back: %q", got)
		}
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, proxyPost(b), proxyURL("cascades.saved_online"))
		if e.fake.MethodCount("SetLinkOffline") != 0 {
			t.Error("the cascade was reconnected")
		}
	})
	t.Run("the limits are inclusive", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		wantRedirect(t, proxyPost(b, "proxy_port", "65535", "proxy_host", strings.Repeat("h", 255), "proxy_user", strings.Repeat("u", 255), "proxy_password", strings.Repeat("p", 255)), proxyURL("cascades.saved"))
		wantRedirect(t, proxyPost(b, "proxy_port", "1"), proxyURL("cascades.saved"))
	})
}

func TestCascadeProxyBadForm(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kv    []string
		field string
		key   string
	}{
		{"port 0", []string{"proxy_port", "0"}, "proxy_port", "cascades.port_bad"},
		{"port 65536", []string{"proxy_port", "65536"}, "proxy_port", "cascades.port_bad"},
		{"port negative", []string{"proxy_port", "-1"}, "proxy_port", "cascades.port_bad"},
		{"port text", []string{"proxy_port", "abc"}, "proxy_port", "cascades.port_bad"},
		{"port empty", []string{"proxy_port", ""}, "proxy_port", "cascades.port_bad"},
		{"port huge", []string{"proxy_port", "99999999999999999999"}, "proxy_port", "cascades.port_bad"},
		{"host empty", []string{"proxy_host", ""}, "proxy_host", "cascades.proxy_host_empty"},
		{"host long", []string{"proxy_host", strings.Repeat("h", 256)}, "proxy_host", "cascades.host_long"},
		{"host with a space", []string{"proxy_host", "a b"}, "proxy_host", "cascades.host_bad"},
		{"host with a control character", []string{"proxy_host", "a\tb"}, "proxy_host", "cascades.host_bad"},
		{"host not UTF-8", []string{"proxy_host", "a\xffb"}, "proxy_host", "cascades.host_bad"},
		{"user long", []string{"proxy_user", strings.Repeat("u", 256)}, "proxy_user", "cascades.user_long"},
		{"user with a control character", []string{"proxy_user", "a\x00b"}, "proxy_user", "cascades.user_bad"},
		{"password long", []string{"proxy_password", strings.Repeat("p", 256)}, "proxy_password", "hubs.password_long"},
		{"user with invalid UTF-8", []string{"proxy_user", "a\xffb"}, "proxy_user", "cascades.user_bad"},
		{"password with invalid UTF-8", []string{"proxy_password", "a\xffb"}, "proxy_password", "hubs.password_bad"},
		{"password with a control character", []string{"proxy_password", "a\x00b"}, "proxy_password", "hubs.password_bad"},
		{"type empty", []string{"proxy_type", ""}, "proxy_type", "cascades.proxy_type_bad"},
		{"type unknown", []string{"proxy_type", "socks6"}, "proxy_type", "cascades.proxy_type_bad"},
		{"type a number", []string{"proxy_type", "3"}, "proxy_type", "cascades.proxy_type_bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			before := seedConn(t, e)
			writes := setLinks(e)
			r := proxyPost(b, tc.kv...)
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, tc.field, e.tr(tc.key))
			if setLinks(e) != writes {
				t.Error("SetLink was called")
			}
			wantConfig(t, e, before, nil)
			if tag := tabTag(r.Body.String(), html.EscapeString(proxyURL(""))); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("tab: %q", tag)
			}
		})
	}
	t.Run("what was typed is shown again, not the password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		r := proxyPost(b, "proxy_type", "socks5", "proxy_host", "typed.example.it", "proxy_port", "0", "proxy_user", "typed-user", "proxy_password", "Typed-Secret-1")
		if r.Code != 400 {
			t.Fatalf("%d", r.Code)
		}
		wantBody(t, r, `<option value="socks5" selected>`, `value="typed.example.it"`, `value="0"`, `value="typed-user"`)
		if strings.Contains(r.Body.String(), "Typed-Secret-1") || strings.Contains(r.Body.String(), connProxyPw) {
			t.Error("a password is in the page")
		}
	})
	t.Run("a form that no page makes", func(t *testing.T) {
		for name, kv := range map[string][]string{"missing Hub": {"hub", ""}, "bad Hub": {"hub", "a/b"}, "blank name": {"name", " "}} {
			e, b := listenerBrowser(t)
			seedConn(t, e)
			n := e.fake.Requests()
			f := actForm(b, "proxy_type", "http", "proxy_host", "h", "proxy_port", "1")
			for i := 0; i+1 < len(kv); i += 2 {
				f.Set(kv[i], kv[i+1])
			}
			r := b.post("/cascades/proxy", f)
			if r.Code != 400 {
				t.Errorf("%s: %d", name, r.Code)
			}
			if e.fake.Requests() != n {
				t.Errorf("%s: the server was called", name)
			}
		}
	})
}

func TestCascadeProxyGone(t *testing.T) {
	t.Run("deleted", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, proxyPost(b), "/cascades?notice=cascades.not_found")
		wantRedirect(t, b.get(proxyURL("")), "/cascades?notice=cascades.not_found")
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
	t.Run("not stand-alone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		if r := proxyPost(b); r.Code != 409 {
			t.Fatalf("%d", r.Code)
		}
		wantRedirect(t, b.get(proxyURL("")), "/cascades")
		if e.fake.MethodCount("GetLink") != 0 || setLinks(e) != 0 {
			t.Error("the server was asked")
		}
	})
	t.Run("no CSRF token", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		if r := proxyPost(b, "csrf", "wrong"); r.Code != 403 {
			t.Fatalf("%d", r.Code)
		}
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
	t.Run("refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		e.fake.RefuseOnce("SetLink", 52)
		if r := proxyPost(b); r.Code == 303 {
			t.Fatalf("redirected to %s", r.Header().Get("Location"))
		}
		wantConfig(t, e, before, nil)
		wantAudit(t, e, `"detail":"proxy"`, `"result":"refused"`)
	})
}

// A save that comes back with an answer lost is reconciled, and the password
// that was typed is in no page.
func TestCascadeProxyUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.DropAfter("SetLink")
		wantRedirect(t, proxyPost(b, "proxy_port", "3129"), proxyURL("cascades.saved"))
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		e.fake.DropBefore("SetLink")
		r := proxyPost(b, "proxy_port", "3129")
		wantBody(t, r, e.tr("cascades.save_not_applied", isolate("verso-b")))
		wantConfig(t, e, before, nil)
	})
	t.Run("only the password changed", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.DropBefore("SetLink")
		// The user, the host and the port are as they were: nothing that is shown
		// says whether the new password was written.
		r := proxyPost(b, "proxy_type", "socks4", "proxy_host", "proxy.example.it", "proxy_port", "1080", "proxy_password", "Typed-Secret-2")
		wantBody(t, r, e.tr("cascades.save_unsure", isolate("verso-b")))
		if strings.Contains(r.Body.String(), "Typed-Secret-2") {
			t.Error("the password is in the page")
		}
	})
}

func TestCascadeProxyNoSecrets(t *testing.T) {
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

	const newPw = "Nuova-Proxy-Segreta-31"
	seedConn(t, e)
	var pages []string
	add := func(r *httptest.ResponseRecorder) { pages = append(pages, r.Body.String()) }
	add(b.get(proxyURL("")))
	add(proxyPost(b, "proxy_password", newPw))
	add(b.get(proxyURL("cascades.saved")))
	add(proxyPost(b, "proxy_port", "0", "proxy_password", newPw+"x")) // 400
	add(proxyPost(b, "proxy_password", strings.Repeat("q", 256)))     // 400
	fake.RefuseOnce("SetLink", 52)
	add(proxyPost(b, "proxy_password", newPw+"y"))
	fake.DropAfter("SetLink")
	add(proxyPost(b, "proxy_port", "3129", "proxy_password", newPw+"z"))
	fake.DropBefore("SetLink")
	add(proxyPost(b, "proxy_port", "3130", "proxy_password", newPw+"w"))
	add(proxyPost(b, "proxy_type", "direct", "proxy_password", newPw+"v"))
	add(b.get(proxyURL("")))
	add(b.get(connURL("")))
	add(b.get(statusURL("")))

	secrets := []string{
		connProxyPw, newPw, newPw + "x", newPw + "y", newPw + "z", newPw + "w", newPw + "v", strings.Repeat("q", 256),
		connHeader, connHostKey,
		base64.StdEncoding.EncodeToString([]byte(connProxyPw)), base64.StdEncoding.EncodeToString([]byte(newPw)),
		base64.StdEncoding.EncodeToString([]byte(connHostKey)),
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
	for _, want := range []string{`"action":"cascade_saved"`, `"detail":"proxy"`, `"msg":"rpc call","method":"SetLink"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s", want)
		}
	}
}
