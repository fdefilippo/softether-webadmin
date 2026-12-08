// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The values of the other tabs of the cascade seedConn creates: a save of the
// Connection tab leaves them as they are.
const (
	connProxyPw = "Proxy-Segreta-77"
	connHeader  = "X-Token: tok-9f8e7d6c5b"
	connHostKey = "HOSTKEY-0123456789ab"
)

// connDefaults is the Connection form of the cascade seedConn creates, as the
// page shows it and a browser sends it back unchanged (the password empty).
var connDefaults = [][2]string{
	{"hub", "DEFAULT"}, {"name", "verso-b"}, {"host", "vpn.b.example.it"}, {"port", "443"},
	{"remote_hub", "SEDE"}, {"auth", "password"}, {"username", "casc"}, {"password", ""},
}

// seedConn creates the cascade verso-b in DEFAULT, with password
// authentication and with every field of the configuration that the server
// keeps as it is set to a value that is not the zero one (fillLink), and returns
// the configuration the server keeps. A save that loses a field of another tab
// then shows in the comparison with it.
func seedConn(t *testing.T, e *env, mod ...func(*rpcapi.CreateLink)) rpcapi.CreateLink {
	t.Helper()
	srvPEM, _ := rsaPair(t, "srv.example")
	l := rpcapi.CreateLink{
		HubName_Ex: "DEFAULT", AccountName: "verso-b", Hostname: "vpn.b.example.it", Port: 443, HubName: "SEDE",
		Username: "casc", AuthType: rpcapi.ClientAuthTypeSHA0_Hashed_Password,
		HashedPassword: softether.HashCascadePassword("casc", cascadePw),
		ProxyType:      rpcapi.ProxyTypeSOCKS, ProxyName: "proxy.example.it", ProxyPort: 1080, ProxyUsername: "pu", ProxyPassword: connProxyPw,
		CustomHttpHeader: connHeader, HostUniqueKey: []byte(connHostKey),
		CheckServerCert: true, ServerCert: pemDER(t, srvPEM),
		PolicyVer3: true, PolicyDHCPFilter: true, PolicyMaxMac: 12, PolicyVLanId: 77, PolicyRAFilter: true, PolicyCheckIPv6: true, PolicyMaxIPv6: 9,
		BindLocalIP: "192.0.2.7",
	}
	fillLink(t, &l)
	for _, m := range mod {
		m(&l)
	}
	if _, err := e.srv.d.API.CreateLink(context.Background(), rpc.Credential{Password: adminPassword}, l); err != nil {
		t.Fatal(err)
	}
	// CreateLink forces NoBridge, NoRouting, MonitorPort and FixPassword to false
	// (NormalizeLinkPolicy); SetLink stores them as they come (spec 3.17). A
	// cascade of the real server can hold them true, and a save of another tab
	// must keep them, so the fixture holds them true too.
	e.fake.ChangeLink("DEFAULT", "verso-b", func(c *rpcapi.CreateLink) {
		c.PolicyNoBridge, c.PolicyNoRouting, c.PolicyMonitorPort, c.PolicyFixPassword = true, true, true, true
	})
	return onlyLink(t, e).Config
}

// fillLink sets every field of l that is still zero to a value that is not:
// true, a number, a text, some bytes. The values the server checks (the types,
// the certificates, the hash) are set by the caller first.
func fillLink(t *testing.T, l *rpcapi.CreateLink) {
	t.Helper()
	v := reflect.ValueOf(l).Elem()
	for i := 0; i < v.NumField(); i++ {
		f, name := v.Field(i), v.Type().Field(i).Name
		if !f.IsZero() {
			continue
		}
		switch f.Kind() {
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Uint32:
			f.SetUint(uint64(1000 + i))
		case reflect.String:
			f.SetString("fill-" + name)
		case reflect.Slice:
			f.SetBytes([]byte("fill-" + name))
		default:
			t.Fatalf("fillLink: field %s is a %s", name, f.Kind())
		}
	}
}

// What the server does not keep as it is, or keeps only for some types of
// authentication: such a field of the configuration it returns may be zero.
var linkNotKept = map[string]bool{
	"Online": true, "NoTls1": true, "HubName_Ex": true, "RequireMonitorMode": true,
	"PlainPassword": true, "ClientX": true, "ClientK": true, // the secrets of the other types
}

// The fixture is only worth something if every field it can set is set: a field
// that is zero in it is one the comparisons of the other tabs cannot see lost.
func TestSeedConnIsExhaustive(t *testing.T) {
	e, _ := listenerBrowser(t)
	got := reflect.ValueOf(seedConn(t, e))
	for i := 0; i < got.NumField(); i++ {
		if name := got.Type().Field(i).Name; got.Field(i).IsZero() && !linkNotKept[name] {
			t.Errorf("the seeded cascade has %s at zero", name)
		}
	}
}

// sentLink is the configuration the last SetLink carried, as the server got it:
// the fake keeps only the secrets of the type it stores, so what was sent is the
// only proof that the secrets of the other types were dropped.
func sentLink(t *testing.T, e *env) rpcapi.CreateLink {
	t.Helper()
	var l rpcapi.CreateLink
	raw := e.fake.LastParams("SetLink")
	if raw == nil {
		t.Fatal("SetLink was not called")
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

// wantSentSecrets fails unless the SetLink sent carried exactly the secrets
// named in keep, of "hash", "plain", "cert" and "key", and no other.
func wantSentSecrets(t *testing.T, e *env, keep ...string) {
	t.Helper()
	l := sentLink(t, e)
	has := map[string]bool{"hash": len(l.HashedPassword) > 0, "plain": l.PlainPassword != "", "cert": len(l.ClientX) > 0, "key": len(l.ClientK) > 0}
	for k, got := range has {
		if want := slices.Contains(keep, k); got != want {
			t.Errorf("the SetLink sent %s: %v, want %v", k, got, want)
		}
	}
}

// connPost sends the Connection form (the defaults changed by kv).
func connPost(b *browser, files map[string][]byte, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, formRequest(b, "/cascades/connection", connDefaults, files, kv...))
	return rec
}

func connURL(notice string) string {
	u := cascadeURL("/cascades/connection", "DEFAULT", "verso-b")
	if notice != "" {
		u += "&notice=" + notice
	}
	return u
}

// asJSON is a configuration as the server would send it: comparable byte for
// byte, nil and empty alike.
func asJSON(t *testing.T, c rpcapi.CreateLink) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// wantConfig fails unless the configuration the server keeps is want, with the
// fields mod changes: nothing else of it may differ.
func wantConfig(t *testing.T, e *env, want rpcapi.CreateLink, mod func(*rpcapi.CreateLink)) {
	t.Helper()
	if mod != nil {
		mod(&want)
	}
	if got := onlyLink(t, e).Config; asJSON(t, got) != asJSON(t, want) {
		t.Errorf("the configuration is not the expected one\n got %s\nwant %s", asJSON(t, got), asJSON(t, want))
	}
}

// connTabCurrent reports whether the Connection tab of verso-b is the current one.
func connTabCurrent(body string) bool {
	return strings.Contains(tabTag(body, html.EscapeString(connURL(""))), `aria-current="page"`)
}

func setLinks(e *env) int { return e.fake.MethodCount("SetLink") }

// A save changes the host and the port and nothing else: the secrets, the
// proxy, the options, the policies and the pinned certificate stay as they are.
func TestCascadeConnectionSave(t *testing.T) {
	t.Run("offline", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, connPost(b, nil, "host", "new.b.example.it", "port", "8443"), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.Hostname, c.Port = "new.b.example.it", 8443 })
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
		wantAudit(t, e, `"action":"cascade_saved"`, `"hub":"DEFAULT"`, `"object":"verso-b"`, `"detail":"connection"`, `"method":"SetLink"`, `"result":"ok"`)
		page := b.get(connURL("cascades.saved"))
		wantBody(t, page, e.tr("cascades.saved"))
		if strings.Contains(page.Body.String(), `action="/cascades/reconnect"`) {
			t.Error("an offline cascade offers to reconnect")
		}
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, connPost(b, nil, "remote_hub", "ALTRA"), connURL("cascades.saved_online"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.HubName = "ALTRA" })
		if l := onlyLink(t, e); !l.Online {
			t.Error("the save took the cascade offline")
		}
		if e.fake.MethodCount("SetLinkOffline") != 0 || e.fake.MethodCount("SetLinkOnline") != 1 {
			t.Error("a save reconnected the cascade")
		}
		page := b.get(connURL("cascades.saved_online"))
		wantBody(t, page, e.tr("cascades.saved_online"), `action="/cascades/reconnect"`, e.tr("cascades.reconnect"))
		// The notice is the one that asks for attention.
		wantBody(t, page, `<div class="alert warn" role="status">`)
		// The button is the existing one: it asks to confirm.
		rec := actPost(b, "/cascades/reconnect")
		wantBody(t, rec, e.tr("cascades.reconnect_head", isolate("verso-b"), isolate("DEFAULT")))
	})
	t.Run("name spelled otherwise", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		// The cascade is named in another spelling: the URL has the server's, and the
		// Hub as the form spelled it.
		rec := connPost(b, nil, "name", "VERSO-B", "hub", "default", "port", "444")
		wantRedirect(t, rec, cascadeURL("/cascades/connection", "default", "verso-b")+"&notice=cascades.saved")
		if onlyLink(t, e).Config.Port != 444 {
			t.Error("not saved")
		}
	})
	t.Run("other cascades are not touched", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		seedCascade(t, e, "DEFAULT", "altra", "x.example.it", "X")
		wantRedirect(t, connPost(b, nil, "port", "444"), connURL("cascades.saved"))
		for _, l := range e.fake.Links() {
			if l.Config.AccountName == "altra" && (l.Config.Port != 443 || l.Config.Hostname != "x.example.it") {
				t.Errorf("the other cascade changed: %+v", l.Config)
			}
		}
	})
}

// A secret left empty is unchanged.
func TestCascadeConnectionKeepSecret(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, connPost(b, nil, "port", "444"), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.Port = 444 })
	})
	t.Run("RADIUS password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.PlainPassword = rpcapi.ClientAuthTypePlainPassword, nil, "Plain-Segreta-55"
		})
		// The password is stored in clear: another user does not need it again.
		wantRedirect(t, connPost(b, nil, "auth", "radius", "username", "other"), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.Username = "other" })
	})
	t.Run("key of a certificate", func(t *testing.T) {
		e, b := listenerBrowser(t)
		certPEM, keyPEM := rsaPair(t, "casc.example")
		keyDER, err := certutil.RSAKeyDER(keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		before := seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.ClientX, l.ClientK = rpcapi.ClientAuthTypeCert, nil, pemDER(t, certPEM), keyDER
		})
		wantRedirect(t, connPost(b, nil, "auth", "cert", "host", "new.b.example.it"), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.Hostname = "new.b.example.it" })
		if len(onlyLink(t, e).Config.ClientK) == 0 {
			t.Error("the key is gone")
		}
	})
}

// The hash depends on the user name (spec 3.4): a user changed without the
// password typed again would leave the server with the hash of the old user.
func TestCascadeConnectionUserNeedsPassword(t *testing.T) {
	e, b := listenerBrowser(t)
	before := seedConn(t, e)
	r := connPost(b, nil, "username", "other")
	if r.Code != 400 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantFieldError(t, r, "password", e.tr("cascades.password_needed"))
	if setLinks(e) != 0 {
		t.Error("SetLink was called")
	}
	wantConfig(t, e, before, nil)
	// The new user is shown again; the old password is not.
	wantBody(t, r, `value="other"`)
	wantNoSecret(t, r.Body.String(), cascadePw)
	if !connTabCurrent(r.Body.String()) {
		t.Error("the connection tab is not the current one")
	}
	// With the password, the hash is the one of the new user.
	wantRedirect(t, connPost(b, nil, "username", "other", "password", cascadePw), connURL("cascades.saved"))
	wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
		c.Username, c.HashedPassword = "other", softether.HashCascadePassword("other", cascadePw)
	})
	// Typed again for the same user: replaced, and by the same hash if the same password.
	wantRedirect(t, connPost(b, nil, "username", "other", "password", "Nuova-Password"), connURL("cascades.saved"))
	if got := onlyLink(t, e).Config.HashedPassword; !bytes.Equal(got, softether.HashCascadePassword("other", "Nuova-Password")) {
		t.Error("the new password was not hashed with the user name")
	}
}

func TestCascadeConnectionTypeChange(t *testing.T) {
	t.Run("password to RADIUS needs the password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		r := connPost(b, nil, "auth", "radius")
		if r.Code != 400 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "password", e.tr("cascades.secret_needed"))
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
		wantConfig(t, e, before, nil)
		// The type chosen is shown again.
		wantBody(t, r, `<option value="radius" selected>`)
	})
	t.Run("password to RADIUS", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, connPost(b, nil, "auth", "radius", "password", cascadePw), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.AuthType, c.PlainPassword, c.HashedPassword = rpcapi.ClientAuthTypePlainPassword, cascadePw, nil
		})
		wantSentSecrets(t, e, "plain") // not the hash of the old type
	})
	t.Run("RADIUS to password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.PlainPassword = rpcapi.ClientAuthTypePlainPassword, nil, "Plain-Segreta-55"
		})
		r := connPost(b, nil, "auth", "password")
		wantFieldError(t, r, "password", e.tr("cascades.secret_needed"))
		wantRedirect(t, connPost(b, nil, "auth", "password", "password", cascadePw), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.AuthType, c.PlainPassword, c.HashedPassword = rpcapi.ClientAuthTypeSHA0_Hashed_Password, "", softether.HashCascadePassword("casc", cascadePw)
		})
		wantSentSecrets(t, e, "hash") // not the clear password of the old type
	})
	t.Run("to anonymous drops the secrets", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, connPost(b, nil, "auth", "anonymous", "password", "ignored"), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.AuthType, c.HashedPassword = rpcapi.ClientAuthTypeAnonymous, nil })
		wantSentSecrets(t, e)
	})
	t.Run("RADIUS to anonymous drops the password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.PlainPassword = rpcapi.ClientAuthTypePlainPassword, nil, "Plain-Segreta-55"
		})
		wantRedirect(t, connPost(b, nil, "auth", "anonymous"), connURL("cascades.saved"))
		wantSentSecrets(t, e)
	})
	t.Run("certificate to anonymous drops the key", func(t *testing.T) {
		e, b := listenerBrowser(t)
		certPEM, keyPEM := rsaPair(t, "casc.example")
		keyDER, _ := certutil.RSAKeyDER(keyPEM)
		seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.ClientX, l.ClientK = rpcapi.ClientAuthTypeCert, nil, pemDER(t, certPEM), keyDER
		})
		wantRedirect(t, connPost(b, nil, "auth", "anonymous"), connURL("cascades.saved"))
		wantSentSecrets(t, e)
	})
	t.Run("RADIUS to certificate drops the password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.PlainPassword = rpcapi.ClientAuthTypePlainPassword, nil, "Plain-Segreta-55"
		})
		certPEM, keyPEM := rsaPair(t, "casc.example")
		wantRedirect(t, connPost(b, map[string][]byte{"cert": certPEM, "key": keyPEM}, "auth", "cert"), connURL("cascades.saved"))
		wantSentSecrets(t, e, "cert", "key")
	})
	t.Run("certificate to password drops the key", func(t *testing.T) {
		e, b := listenerBrowser(t)
		certPEM, keyPEM := rsaPair(t, "casc.example")
		keyDER, _ := certutil.RSAKeyDER(keyPEM)
		before := seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.ClientX, l.ClientK = rpcapi.ClientAuthTypeCert, nil, pemDER(t, certPEM), keyDER
		})
		wantRedirect(t, connPost(b, nil, "auth", "password", "password", cascadePw), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.AuthType, c.ClientX, c.ClientK = rpcapi.ClientAuthTypeSHA0_Hashed_Password, nil, nil
			c.HashedPassword = softether.HashCascadePassword("casc", cascadePw)
		})
		wantSentSecrets(t, e, "hash") // neither the certificate nor its key of the old type
	})
	t.Run("to certificate needs the pair", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		r := connPost(b, nil, "auth", "cert")
		if r.Code != 400 {
			t.Fatalf("%d", r.Code)
		}
		wantFieldError(t, r, "cert", e.tr("cert.no_cert"))
		wantFieldError(t, r, "key", e.tr("cert.no_key"))
		wantConfig(t, e, before, nil)
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
}

// A cascade whose authentication type is not one of the four (a configuration
// written by something else) is not shown as anonymous: no type is selected,
// and a save does not choose one for the user. Saving it as anonymous would
// drop its secrets without a word.
func TestCascadeConnectionUnknownAuthType(t *testing.T) {
	seed := func(t *testing.T) (*env, *browser) {
		e, b := listenerBrowser(t)
		cfg := seedConn(t, e)
		cfg.HubName_Ex, cfg.AuthType = "DEFAULT", rpcapi.ClientAuthType(9)
		if _, err := e.srv.d.API.SetLink(context.Background(), rpc.Credential{Password: adminPassword}, cfg); err != nil {
			t.Fatal(err)
		}
		return e, b
	}
	t.Run("the page selects nothing", func(t *testing.T) {
		e, b := seed(t)
		page := b.get(connURL(""))
		if page.Code != 200 {
			t.Fatalf("%d", page.Code)
		}
		body := page.Body.String()
		for _, v := range []string{"anonymous", "password", "radius", "cert"} {
			if strings.Contains(body, `<option value="`+v+`" selected>`) {
				t.Errorf("the type %s is selected", v)
			}
		}
		wantBody(t, page, `<option value="" selected>`+e.tr("cascades.auth_choose"))
	})
	t.Run("a known type shows no blank choice", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		page := b.get(connURL(""))
		if strings.Contains(page.Body.String(), `<option value=""`) {
			t.Error("the page offers no type to choose")
		}
		wantBody(t, page, `<option value="password" selected>`)
	})
	t.Run("a save without a type is refused", func(t *testing.T) {
		e, b := seed(t)
		writes := setLinks(e)
		r := connPost(b, nil, "auth", "", "port", "444")
		if r.Code != 400 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "auth", e.tr("cascades.auth_bad"))
		if setLinks(e) != writes {
			t.Error("SetLink was called")
		}
		// The choice is still open on the page that refuses.
		wantBody(t, r, `<option value="" selected>`)
	})
	t.Run("a type chosen is saved", func(t *testing.T) {
		e, b := seed(t)
		wantRedirect(t, connPost(b, nil, "auth", "anonymous", "port", "444"), connURL("cascades.saved"))
		if got := onlyLink(t, e).Config; got.AuthType != rpcapi.ClientAuthTypeAnonymous || got.Port != 444 {
			t.Errorf("auth %d, port %d", got.AuthType, got.Port)
		}
	})
}

func TestCascadeConnectionCert(t *testing.T) {
	certPEM, keyPEM := rsaPair(t, "casc.example")
	_, otherKey := rsaPair(t, "other.example")
	ecCert, ecKey := ecPair(t)
	encrypted := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"}, Bytes: []byte("not a key at all, but long enough")})
	t.Run("a new pair", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, connPost(b, map[string][]byte{"cert": certPEM, "key": keyPEM}, "auth", "cert"), connURL("cascades.saved"))
		// The server keeps the key as PKCS#1 DER.
		keyDER := x509.MarshalPKCS1PrivateKey(parseRSA(t, keyPEM))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			c.AuthType, c.HashedPassword, c.ClientX, c.ClientK = rpcapi.ClientAuthTypeCert, nil, pemDER(t, certPEM), keyDER
		})
		// The page describes the certificate and never the key.
		page := b.get(connURL(""))
		sum, err := certutil.Summarize(pemDER(t, certPEM))
		if err != nil {
			t.Fatal(err)
		}
		wantBody(t, page, e.tr("cascades.conn_cert_now"), sum.SHA256, sum.Subject)
		wantNoSecret(t, page.Body.String(), keyBody(keyPEM))
		wantNoSecret(t, page.Body.String(), base64.StdEncoding.EncodeToString(keyDER))
	})
	t.Run("the pair of another type is replaced", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		wantRedirect(t, connPost(b, map[string][]byte{"cert": certPEM, "key": keyPEM}, "auth", "cert"), connURL("cascades.saved"))
		other, otherK := rsaPair(t, "newer.example")
		wantRedirect(t, connPost(b, map[string][]byte{"cert": other, "key": otherK}, "auth", "cert"), connURL("cascades.saved"))
		if !bytes.Equal(onlyLink(t, e).Config.ClientX, pemDER(t, other)) {
			t.Error("the certificate was not replaced")
		}
	})
	for _, tc := range []struct {
		name  string
		files map[string][]byte
		field string
		key   string
	}{
		{"key of another certificate", map[string][]byte{"cert": certPEM, "key": otherKey}, "key", "cert.key_mismatch"},
		{"certificate only", map[string][]byte{"cert": certPEM}, "key", "cert.no_key"},
		{"key only", map[string][]byte{"key": keyPEM}, "cert", "cert.no_cert"},
		{"EC key", map[string][]byte{"cert": ecCert, "key": ecKey}, "key", "cascades.key_not_rsa"},
		{"encrypted key", map[string][]byte{"cert": certPEM, "key": encrypted}, "key", "cert.encrypted_key"},
		{"certificate not PEM", map[string][]byte{"cert": []byte("junk"), "key": keyPEM}, "cert", "cert.invalid_pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			before := seedConn(t, e)
			r := connPost(b, tc.files, "auth", "cert")
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, tc.field, e.tr(tc.key))
			if setLinks(e) != 0 {
				t.Error("SetLink was called")
			}
			wantConfig(t, e, before, nil)
			for _, secret := range []string{keyBody(keyPEM), keyBody(otherKey), keyBody(ecKey), cascadePw} {
				wantNoSecret(t, r.Body.String(), secret)
			}
			if strings.Contains(r.Body.String(), "BEGIN") {
				t.Error("the page shows PEM")
			}
		})
	}
	t.Run("both files empty keeps a pair that is set", func(t *testing.T) {
		e, b := listenerBrowser(t)
		keyDER, _ := certutil.RSAKeyDER(keyPEM)
		before := seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.ClientX, l.ClientK = rpcapi.ClientAuthTypeCert, nil, pemDER(t, certPEM), keyDER
		})
		wantRedirect(t, connPost(b, nil, "auth", "cert", "port", "444"), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.Port = 444 })
	})
	t.Run("only the key of a pair that is set is refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		keyDER, _ := certutil.RSAKeyDER(keyPEM)
		seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.ClientX, l.ClientK = rpcapi.ClientAuthTypeCert, nil, pemDER(t, certPEM), keyDER
		})
		r := connPost(b, map[string][]byte{"key": keyPEM}, "auth", "cert")
		wantFieldError(t, r, "cert", e.tr("cert.no_cert"))
	})
}

func TestCascadeConnectionBadForm(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kv    []string
		field string
		key   string
	}{
		{"empty host", []string{"host", ""}, "host", "cascades.host_empty"},
		{"long host", []string{"host", strings.Repeat("h", 256)}, "host", "cascades.host_long"},
		{"space in host", []string{"host", "a b"}, "host", "cascades.host_bad"},
		{"empty port", []string{"port", ""}, "port", "cascades.port_bad"},
		{"port 0", []string{"port", "0"}, "port", "cascades.port_bad"},
		{"port 65536", []string{"port", "65536"}, "port", "cascades.port_bad"},
		{"port text", []string{"port", "https"}, "port", "cascades.port_bad"},
		{"empty remote Hub", []string{"remote_hub", ""}, "remote_hub", "hubs.name_empty"},
		{"remote Hub with a slash", []string{"remote_hub", "a/b"}, "remote_hub", "hubs.name_chars"},
		{"unknown authentication", []string{"auth", "kerberos"}, "auth", "cascades.auth_bad"},
		{"password without user", []string{"username", ""}, "username", "cascades.user_needed"},
		{"long user", []string{"username", strings.Repeat("u", 256), "password", cascadePw}, "username", "cascades.user_long"},
		{"NUL in user", []string{"username", "c\x00x", "password", cascadePw}, "username", "cascades.user_bad"},
		{"long password", []string{"password", strings.Repeat("p", 256)}, "password", "hubs.password_long"},
		{"invalid UTF-8 in user", []string{"username", "c\xffx", "password", cascadePw}, "username", "cascades.user_bad"},
		{"invalid UTF-8 in password", []string{"password", "ab\xffcd"}, "password", "hubs.password_bad"},
		{"control character in password", []string{"password", "ab\ncd"}, "password", "hubs.password_bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			before := seedConn(t, e)
			r := connPost(b, nil, tc.kv...)
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, tc.field, e.tr(tc.key))
			if setLinks(e) != 0 {
				t.Error("SetLink was called")
			}
			wantConfig(t, e, before, nil)
			wantNoSecret(t, r.Body.String(), cascadePw)
			if !connTabCurrent(r.Body.String()) {
				t.Error("the connection tab is not the current one")
			}
			// The page of the cascade, with its head.
			wantBody(t, r, `<bdi>verso-b</bdi>`)
		})
	}
	t.Run("what was typed is shown again, the password is not", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		r := connPost(b, nil, "host", "typed.example.it", "port", "99999", "remote_hub", "TYPED", "username", "typed-user", "password", cascadePw, "auth", "radius")
		wantFieldError(t, r, "port", e.tr("cascades.port_bad"))
		wantBody(t, r, `value="typed.example.it"`, `value="99999"`, `value="TYPED"`, `value="typed-user"`, `<option value="radius" selected>`)
		wantNoSecret(t, r.Body.String(), cascadePw)
	})
}

// A request no page makes is refused before the server is asked anything.
func TestCascadeConnectionMalformed(t *testing.T) {
	for _, tc := range []struct {
		name string
		kv   []string
		code int
	}{
		{"unknown field", []string{"+evil", "1"}, 400},
		{"repeated host", []string{"+host", "x.example.it"}, 400},
		{"repeated name", []string{"+name", "other"}, 400},
		{"missing Hub", []string{"hub", ""}, 400},
		{"bad Hub", []string{"hub", "a/b"}, 400},
		{"blank name", []string{"name", "  "}, 400},
		{"NUL in name", []string{"name", "a\x00b"}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			seedConn(t, e)
			n := e.fake.Requests()
			r := connPost(b, nil, tc.kv...)
			if r.Code != tc.code {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			if e.fake.Requests() != n {
				t.Error("the server was called")
			}
		})
	}
	t.Run("no CSRF token", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		rec := httptest.NewRecorder()
		req := formRequest(b, "/cascades/connection", connDefaults, nil, "csrf", "wrong")
		e.srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || setLinks(e) != 0 {
			t.Errorf("%d", rec.Code)
		}
	})
	t.Run("not logged in", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		req := formRequest(b, "/cascades/connection", connDefaults, nil)
		req.Header.Del("Cookie")
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		if rec.Code == 200 || setLinks(e) != 0 {
			t.Errorf("%d", rec.Code)
		}
	})
	t.Run("not multipart", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		rec := b.post("/cascades/connection", actForm(b, "host", "x.example.it"))
		if rec.Code != 400 || setLinks(e) != 0 {
			t.Errorf("%d", rec.Code)
		}
	})
	t.Run("file too large", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		rec := connPost(b, map[string][]byte{"cert": bytes.Repeat([]byte("A"), certificateFileLimit+1)}, "auth", "cert")
		if rec.Code != http.StatusRequestEntityTooLarge || setLinks(e) != 0 {
			t.Errorf("%d", rec.Code)
		}
	})
}

func TestCascadeConnectionGone(t *testing.T) {
	t.Run("deleted", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, connPost(b, nil), "/cascades?notice=cascades.not_found")
		wantRedirect(t, b.get(connURL("")), "/cascades?notice=cascades.not_found")
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
	t.Run("Hub gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, connPost(b, nil, "hub", "NOPE"), "/cascades?notice=cascades.not_found")
		wantRedirect(t, b.get(cascadeURL("/cascades/connection", "NOPE", "verso-b")), "/cascades?notice=cascades.not_found")
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
	t.Run("deleted while it was saved", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.RefuseOnce("SetLink", 29)
		wantRedirect(t, connPost(b, nil, "port", "444"), "/cascades?notice=cascades.not_found")
	})
}

func TestCascadeConnectionNotStandalone(t *testing.T) {
	for _, st := range []rpcapi.ServerType{rpcapi.ServerTypeFarmController, rpcapi.ServerTypeFarmMember} {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(st)
		r := connPost(b, nil)
		if r.Code != http.StatusConflict {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cascades.not_standalone"))
		rn := b.post("/cascades/rename", actForm(b, "new_name", "x"))
		if rn.Code != http.StatusConflict {
			t.Fatalf("rename: %d\n%s", rn.Code, rn.Body.String())
		}
		wantRedirect(t, b.get(connURL("")), "/cascades")
		for _, m := range []string{"GetLink", "SetLink", "RenameLink"} {
			if n := e.fake.MethodCount(m); n != 0 {
				t.Errorf("%s called %d times", m, n)
			}
		}
	}
}

// The tab shows the cascade as it is, with no secret.
func TestCascadeConnectionPage(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		r := b.get(connURL(""))
		if r.Code != 200 {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r,
			`action="/cascades/connection" enctype="multipart/form-data"`, `action="/cascades/rename"`,
			`name="hub" value="DEFAULT"`, `name="name" value="verso-b"`,
			`value="vpn.b.example.it"`, `value="443"`, `value="SEDE"`, `<option value="password" selected>`, `value="casc"`,
			e.tr("cascades.conn_password_set"), b.sessionCSRF(),
			e.tr("cascades.crumb", isolate("verso-b"), isolate("DEFAULT")), `<h1><bdi>verso-b</bdi></h1>`)
		body := r.Body.String()
		if !strings.Contains(body, `id="password" name="password" type="password" value=""`) {
			t.Error("the password field is not empty")
		}
		if !connTabCurrent(body) {
			t.Error("the connection tab is not the current one")
		}
		if strings.Contains(body, `action="/cascades/reconnect"`) {
			t.Error("an offline cascade offers to reconnect")
		}
		if e.fake.MethodCount("GetLinkStatus") != 0 {
			t.Error("the status was read for a tab that does not show it")
		}
		for _, secret := range []string{cascadePw, connProxyPw, connHeader, connHostKey, base64.StdEncoding.EncodeToString(softether.HashCascadePassword("casc", cascadePw))} {
			wantNoSecret(t, body, secret)
		}
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantBody(t, b.get(connURL("")), `action="/cascades/reconnect"`)
	})
	t.Run("name is isolated and escaped", func(t *testing.T) {
		e, b := listenerBrowser(t)
		name := `<b>"x"</b> & 'y'`
		seedCascade(t, e, "DEFAULT", name, "h.example.it", "X")
		r := b.get(cascadeURL("/cascades/connection", "DEFAULT", name))
		if r.Code != 200 || strings.Contains(r.Body.String(), "<b>") {
			t.Fatalf("%d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cascades.crumb", isolate(name), isolate("DEFAULT")))
	})
	t.Run("without a password", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "verso-b", "h.example.it", "X")
		r := b.get(connURL(""))
		wantBody(t, r, e.tr("cascades.new_password_hint"), `<option value="anonymous" selected>`)
		if strings.Contains(r.Body.String(), e.tr("cascades.conn_password_set")) {
			t.Error("a cascade with no password says it has one")
		}
	})
	t.Run("certificate", func(t *testing.T) {
		e, b := listenerBrowser(t)
		certPEM, keyPEM := rsaPair(t, "casc.example")
		keyDER, _ := certutil.RSAKeyDER(keyPEM)
		seedConn(t, e, func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.ClientX, l.ClientK = rpcapi.ClientAuthTypeCert, nil, pemDER(t, certPEM), keyDER
		})
		sum, err := certutil.Summarize(pemDER(t, certPEM))
		if err != nil {
			t.Fatal(err)
		}
		r := b.get(connURL(""))
		wantBody(t, r, `<option value="cert" selected>`, sum.SHA256, sum.NotAfterText())
		wantNoSecret(t, r.Body.String(), keyBody(keyPEM))
		wantNoSecret(t, r.Body.String(), base64.StdEncoding.EncodeToString(keyDER))
	})
	t.Run("bad request", func(t *testing.T) {
		_, b := listenerBrowser(t)
		if r := b.get("/cascades/connection?hub=DEFAULT"); r.Code != 400 {
			t.Errorf("%d", r.Code)
		}
	})
}

func TestCascadeConnectionUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		e.fake.DropAfter("SetLink")
		wantRedirect(t, connPost(b, nil, "port", "444"), connURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.Port = 444 })
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
		wantAudit(t, e, `"action":"cascade_saved"`, `"result":"uncertain"`)
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		e.fake.DropBefore("SetLink")
		r := connPost(b, nil, "port", "444", "password", cascadePw+"-new")
		if r.Code == http.StatusSeeOther {
			t.Fatalf("redirected to %s", r.Header().Get("Location"))
		}
		wantBody(t, r, e.tr("write.uncertain"), e.tr("cascades.save_not_applied", isolate("verso-b")))
		wantNoSecret(t, r.Body.String(), cascadePw+"-new")
		wantConfig(t, e, before, nil)
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
	})
	// Only the password changed: nothing a page shows tells whether it was applied.
	for _, hook := range []string{"DropAfter", "DropBefore"} {
		t.Run("a secret only, "+hook, func(t *testing.T) {
			e, b := listenerBrowser(t)
			seedConn(t, e)
			if hook == "DropAfter" {
				e.fake.DropAfter("SetLink")
			} else {
				e.fake.DropBefore("SetLink")
			}
			r := connPost(b, nil, "password", cascadePw+"-new")
			wantBody(t, r, e.tr("write.uncertain"), e.tr("cascades.save_unsure", isolate("verso-b")))
			wantNoSecret(t, r.Body.String(), cascadePw+"-new")
			if setLinks(e) != 1 {
				t.Errorf("SetLink called %d times", setLinks(e))
			}
		})
	}
	t.Run("server gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.StopAfter("SetLink")
		r := connPost(b, nil, "port", "444", "password", cascadePw+"-new")
		e.fake.Start()
		wantBody(t, r, e.tr("write.uncertain"))
		wantNoSecret(t, r.Body.String(), cascadePw+"-new")
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
	})
}

func TestCascadeConnectionRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	before := seedConn(t, e)
	e.fake.RefuseOnce("SetLink", 52)
	r := connPost(b, nil, "port", "444", "password", cascadePw+"-new")
	if r.Code == http.StatusSeeOther || r.Code == 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, "52")
	wantNoSecret(t, r.Body.String(), cascadePw+"-new")
	wantConfig(t, e, before, nil)
	wantAudit(t, e, `"action":"cascade_saved"`, `"result":"refused"`)
}

// A save and an action on the same cascade exclude each other.
func TestCascadeConnectionLock(t *testing.T) {
	e, b1 := listenerBrowser(t)
	b2 := e.browser()
	b2.mustLogin(adminPassword)
	seedConn(t, e)
	arrived, release := e.fake.HoldMethod("SetLink")
	defer release()
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- connPost(b1, nil, "port", "444") }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the first write did not arrive")
	}
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() { second <- connPost(b2, nil, "name", "VERSO-B", "hub", "default", "port", "445") }()
	select {
	case <-second:
		t.Fatal("the second save finished while the first held the lock")
	case <-time.After(150 * time.Millisecond):
	}
	if n := setLinks(e); n != 1 {
		t.Fatalf("SetLink reached %d times while the lock was held", n)
	}
	release()
	for i, c := range []chan *httptest.ResponseRecorder{first, second} {
		select {
		case r := <-c:
			wantRedirect(t, r, cascadeURL("/cascades/connection", []string{"DEFAULT", "default"}[i], "verso-b")+"&notice=cascades.saved")
		case <-time.After(5 * time.Second):
			t.Fatalf("save %d did not finish", i+1)
		}
	}
	if got := onlyLink(t, e).Config.Port; got != 445 {
		t.Errorf("port %d: the saves did not run one after the other", got)
	}
}

func renamePost(b *browser, kv ...string) *httptest.ResponseRecorder {
	return b.post("/cascades/rename", actForm(b, kv...))
}

func renamedURL(name string) string {
	return cascadeURL("/cascades/connection", "DEFAULT", name) + "&notice=cascades.renamed"
}

func linkNames(e *env) []string {
	var names []string
	for _, l := range e.fake.Links() {
		names = append(names, l.Config.AccountName)
	}
	return names
}

func TestCascadeRename(t *testing.T) {
	t.Run("renamed", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		wantRedirect(t, renamePost(b, "new_name", "verso-c"), renamedURL("verso-c"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) { c.AccountName = "verso-c" })
		wantAudit(t, e, `"action":"cascade_renamed"`, `"hub":"DEFAULT"`, `"object":"verso-c"`, `"method":"RenameLink"`, `"result":"ok"`)
		if strings.Contains(e.audit.String(), `"detail"`) {
			t.Error("a rename has no detail")
		}
		// The page goes on under the new name.
		page := b.get(renamedURL("verso-c"))
		wantBody(t, page, e.tr("cascades.renamed"), `<h1><bdi>verso-c</bdi></h1>`, `name="name" value="verso-c"`)
		wantRedirect(t, b.get(connURL("")), "/cascades?notice=cascades.not_found")
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, renamePost(b, "new_name", "verso-c"), renamedURL("verso-c"))
		if l := onlyLink(t, e); !l.Online || l.Config.AccountName != "verso-c" {
			t.Errorf("%+v", l)
		}
	})
	t.Run("name with special characters", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		name := ` à/b "q" &x=1+2 `
		wantRedirect(t, renamePost(b, "new_name", name), renamedURL(name))
		if got := linkNames(e); len(got) != 1 || got[0] != name {
			t.Errorf("names %q", got)
		}
	})
	t.Run("old name spelled otherwise", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		wantRedirect(t, renamePost(b, "name", "VERSO-B", "hub", "default", "new_name", "verso-c"),
			cascadeURL("/cascades/connection", "default", "verso-c")+"&notice=cascades.renamed")
	})
	t.Run("letters that fold only in ASCII are another name", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedCascade(t, e, "DEFAULT", "Città", "h.example.it", "X")
		wantRedirect(t, renamePost(b, "name", "Città", "new_name", "CITTÀ"), cascadeURL("/cascades/connection", "DEFAULT", "CITTÀ")+"&notice=cascades.renamed")
		if got := linkNames(e); len(got) != 1 || got[0] != "CITTÀ" {
			t.Errorf("names %q", got)
		}
	})
	t.Run("a name that is taken", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		seedCascade(t, e, "DEFAULT", "Taken", "h.example.it", "X")
		for _, name := range []string{"Taken", "TAKEN", "taken"} {
			r := renamePost(b, "new_name", name)
			if r.Code != http.StatusConflict {
				t.Fatalf("%q: %d\n%s", name, r.Code, r.Body.String())
			}
			wantFieldError(t, r, "new_name", e.tr("cascades.exists"))
			// The page goes on under the real name, with what was typed.
			wantBody(t, r, `value="`+name+`"`, `<h1><bdi>verso-b</bdi></h1>`, `name="name" value="verso-b"`)
			if !connTabCurrent(r.Body.String()) {
				t.Error("the connection tab is not the current one")
			}
		}
		if got := linkNames(e); len(got) != 2 || got[0] != "verso-b" || got[1] != "Taken" {
			t.Errorf("names %q", got)
		}
		wantAudit(t, e, `"action":"cascade_renamed"`, `"result":"refused"`)
	})
	t.Run("not found", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, renamePost(b, "new_name", "verso-c"), "/cascades?notice=cascades.not_found")
		if e.fake.MethodCount("RenameLink") != 0 {
			t.Error("RenameLink called for a cascade that is not there")
		}
	})
	t.Run("deleted meanwhile", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.RefuseOnce("RenameLink", 29)
		wantRedirect(t, renamePost(b, "new_name", "verso-c"), "/cascades?notice=cascades.not_found")
	})
	t.Run("Hub gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, renamePost(b, "hub", "NOPE", "new_name", "verso-c"), "/cascades?notice=cascades.not_found")
		if e.fake.MethodCount("RenameLink") != 0 {
			t.Error("RenameLink called")
		}
	})
	t.Run("other refusal", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.RefuseOnce("RenameLink", 52)
		r := renamePost(b, "new_name", "verso-c")
		if r.Code == 200 || r.Code == http.StatusSeeOther {
			t.Fatalf("%d", r.Code)
		}
		wantBody(t, r, "52")
	})
}

// A new name that differs only in the case of ASCII letters is refused before a
// write: the server answers ok to it and does nothing (spec 3.22).
func TestCascadeRenameSame(t *testing.T) {
	for _, name := range []string{"verso-b", "VERSO-B", "Verso-b"} {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			before := seedConn(t, e)
			r := renamePost(b, "new_name", name)
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, "new_name", e.tr("cascades.rename_same"))
			wantBody(t, r, `value="`+name+`"`)
			if n := e.fake.MethodCount("RenameLink"); n != 0 {
				t.Errorf("RenameLink called %d times", n)
			}
			wantConfig(t, e, before, nil)
			if strings.Contains(e.audit.String(), "cascade_renamed") {
				t.Error("a rename that was not made is in the audit")
			}
		})
	}
}

func TestCascadeRenameBadName(t *testing.T) {
	for _, tc := range []struct {
		name, key string
	}{
		{"", "cascades.name_empty"},
		{"  \t", "cascades.name_empty"},
		{strings.Repeat("n", 256), "cascades.name_long"},
		{"a\x01b", "cascades.name_chars"},
		{"a\U0001F600", "cascades.name_chars"},
	} {
		e, b := listenerBrowser(t)
		before := seedConn(t, e)
		r := renamePost(b, "new_name", tc.name)
		if r.Code != 400 {
			t.Fatalf("%q: %d\n%s", tc.name, r.Code, r.Body.String())
		}
		wantFieldError(t, r, "new_name", e.tr(tc.key))
		if e.fake.MethodCount("RenameLink") != 0 {
			t.Error("RenameLink called")
		}
		wantConfig(t, e, before, nil)
	}
}

func TestCascadeRenameMalformed(t *testing.T) {
	for _, kv := range [][]string{
		{"name", ""}, {"name", "a\x00b"}, {"hub", "a/b"}, {"hub", ""}, {"+new_name", "y"}, {"+name", "z"},
	} {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		form := actForm(b, "new_name", "x")
		if strings.HasPrefix(kv[0], "+") {
			form.Add(kv[0][1:], kv[1])
		} else {
			form.Set(kv[0], kv[1])
		}
		n := e.fake.Requests()
		if r := b.post("/cascades/rename", form); r.Code != 400 {
			t.Errorf("%q: %d", kv, r.Code)
		}
		if e.fake.Requests() != n {
			t.Errorf("%q: the server was called", kv)
		}
	}
	// No new name at all.
	e, b := listenerBrowser(t)
	seedConn(t, e)
	if r := b.post("/cascades/rename", actForm(b)); r.Code != 400 {
		t.Errorf("no new_name: %d", r.Code)
	}
	if r := b.post("/cascades/rename", url.Values{"hub": {"DEFAULT"}, "name": {"verso-b"}, "new_name": {"x"}}); r.Code != http.StatusForbidden {
		t.Errorf("no CSRF: %d", r.Code)
	}
	if e.fake.MethodCount("RenameLink") != 0 {
		t.Error("RenameLink called")
	}
}

func TestCascadeRenameUncertain(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.DropAfter("RenameLink")
		wantRedirect(t, renamePost(b, "new_name", "verso-c"), renamedURL("verso-c"))
		if e.fake.MethodCount("RenameLink") != 1 {
			t.Error("repeated")
		}
		wantAudit(t, e, `"action":"cascade_renamed"`, `"result":"uncertain"`)
	})
	t.Run("not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.DropBefore("RenameLink")
		r := renamePost(b, "new_name", "verso-c")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("cascades.rename_not_applied", isolate("verso-b")))
		if e.fake.MethodCount("RenameLink") != 1 || linkNames(e)[0] != "verso-b" {
			t.Error("repeated, or renamed")
		}
	})
	t.Run("server gone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		e.fake.StopAfter("RenameLink")
		r := renamePost(b, "new_name", "verso-c")
		e.fake.Start()
		wantBody(t, r, e.tr("write.uncertain"))
		if e.fake.MethodCount("RenameLink") != 1 {
			t.Error("repeated")
		}
	})
}

// Renaming takes the locks of the two names, in the order of their keys: a
// rename excludes the saves and actions of both, and two renames in opposite
// directions cannot wait for each other.
func TestCascadeRenameLock(t *testing.T) {
	t.Run("the new name is locked too", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		unlock := e.srv.objects.Lock(cascadeLock("DEFAULT", "VERSO-C"))
		released := false
		defer func() {
			if !released {
				unlock()
			}
		}()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- renamePost(b, "new_name", "verso-c") }()
		select {
		case <-done:
			t.Fatal("the rename finished while the new name was locked")
		case <-time.After(150 * time.Millisecond):
		}
		if e.fake.MethodCount("RenameLink") != 0 {
			t.Fatal("RenameLink reached the server while the new name was locked")
		}
		released = true
		unlock()
		select {
		case r := <-done:
			wantRedirect(t, r, renamedURL("verso-c"))
		case <-time.After(5 * time.Second):
			t.Fatal("the rename did not finish")
		}
	})
	t.Run("the old name is locked", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		unlock := e.srv.objects.Lock(cascadeLock("DEFAULT", "verso-b"))
		released := false
		defer func() {
			if !released {
				unlock()
			}
		}()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- renamePost(b, "name", "VERSO-B", "new_name", "verso-c") }()
		select {
		case <-done:
			t.Fatal("the rename finished while the cascade was locked")
		case <-time.After(150 * time.Millisecond):
		}
		released = true
		unlock()
		select {
		case r := <-done:
			wantRedirect(t, r, renamedURL("verso-c"))
		case <-time.After(5 * time.Second):
			t.Fatal("the rename did not finish")
		}
	})
	t.Run("opposite renames do not deadlock", func(t *testing.T) {
		e, b1 := listenerBrowser(t)
		b2 := e.browser()
		b2.mustLogin(adminPassword)
		seedCascade(t, e, "DEFAULT", "alfa", "a.example.it", "X")
		seedCascade(t, e, "DEFAULT", "beta", "b.example.it", "X")
		for i := 0; i < 20; i++ {
			c1, c2 := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
			go func() { c1 <- b1.post("/cascades/rename", actForm(b1, "name", "alfa", "new_name", "beta")) }()
			go func() { c2 <- b2.post("/cascades/rename", actForm(b2, "name", "beta", "new_name", "alfa")) }()
			for _, c := range []chan *httptest.ResponseRecorder{c1, c2} {
				select {
				case r := <-c:
					if r.Code != http.StatusConflict { // both names are taken
						t.Fatalf("%d\n%s", r.Code, r.Body.String())
					}
				case <-time.After(5 * time.Second):
					t.Fatal("deadlock")
				}
			}
		}
	})
	t.Run("a swap through a held rename", func(t *testing.T) {
		e, b1 := listenerBrowser(t)
		b2 := e.browser()
		b2.mustLogin(adminPassword)
		seedCascade(t, e, "DEFAULT", "alfa", "a.example.it", "X")
		arrived, release := e.fake.HoldMethod("RenameLink")
		defer release()
		first := make(chan *httptest.ResponseRecorder, 1)
		go func() { first <- b1.post("/cascades/rename", actForm(b1, "name", "alfa", "new_name", "beta")) }()
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatal("the first rename did not arrive")
		}
		second := make(chan *httptest.ResponseRecorder, 1)
		go func() { second <- b2.post("/cascades/rename", actForm(b2, "name", "beta", "new_name", "gamma")) }()
		select {
		case <-second:
			t.Fatal("the second rename finished while the first was in progress")
		case <-time.After(150 * time.Millisecond):
		}
		release()
		wantRedirect(t, <-first, renamedURL("beta"))
		select {
		case r := <-second:
			wantRedirect(t, r, renamedURL("gamma"))
		case <-time.After(5 * time.Second):
			t.Fatal("the second rename did not finish")
		}
		if got := linkNames(e); len(got) != 1 || got[0] != "gamma" {
			t.Errorf("names %q", got)
		}
	})
}

// The password, its hash, the key, the proxy password, the header and the host
// key are in no page and no log of the Connection tab, whatever the outcome.
func TestCascadeConnectionNoSecrets(t *testing.T) {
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
	_, otherKey := rsaPair(t, "other.example")
	keyDER, err := certutil.KeyDER(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	const newPw = "Nuova-Segreta-91"
	seedConn(t, e)
	seedCascade(t, e, "DEFAULT", "second", "s.example.it", "X")
	var pages []string
	add := func(r *httptest.ResponseRecorder) { pages = append(pages, r.Body.String()) }
	good := map[string][]byte{"cert": certPEM, "key": keyPEM}
	add(b.get(connURL("")))
	add(connPost(b, nil, "port", "444"))
	add(connPost(b, nil, "username", "other"))                 // 400
	add(connPost(b, nil, "auth", "radius", "password", newPw)) // plain password
	add(connPost(b, nil, "auth", "radius", "password", strings.Repeat("p", 256)))
	add(connPost(b, map[string][]byte{"cert": certPEM, "key": otherKey}, "auth", "cert")) // mismatch
	add(connPost(b, good, "auth", "cert"))
	withCert := len(pages)
	add(b.get(connURL("cascades.saved")))
	add(connPost(b, nil, "auth", "password", "password", newPw))
	fake.RefuseOnce("SetLink", 52)
	add(connPost(b, nil, "port", "445", "password", newPw))
	fake.DropAfter("SetLink")
	add(connPost(b, nil, "port", "446", "password", newPw))
	fake.DropBefore("SetLink")
	add(connPost(b, nil, "port", "447", "password", newPw))
	fake.DropBefore("SetLink")
	add(connPost(b, nil, "password", newPw+"x"))
	add(renamePost(b, "new_name", "second"))
	add(renamePost(b, "new_name", "VERSO-B"))
	add(b.get(connURL("")))

	hashOld := softether.HashCascadePassword("casc", cascadePw)
	hashNew := softether.HashCascadePassword("casc", newPw)
	secrets := []string{
		cascadePw, newPw, newPw + "x", connProxyPw, connHeader, connHostKey, keyBody(keyPEM), keyBody(otherKey),
		base64.StdEncoding.EncodeToString(hashOld), base64.RawStdEncoding.EncodeToString(hashOld),
		base64.StdEncoding.EncodeToString(hashNew), base64.RawStdEncoding.EncodeToString(hashNew),
		base64.StdEncoding.EncodeToString([]byte(connHostKey)),
		base64.StdEncoding.EncodeToString(keyDER), base64.StdEncoding.EncodeToString(pemDER(t, certPEM)),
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
	// What the page may show of the certificate is its description.
	if sum, err := certutil.Summarize(pemDER(t, certPEM)); err != nil || !strings.Contains(pages[withCert], sum.SHA256) {
		t.Error("the certificate is not described")
	}
	for _, want := range []string{`"action":"cascade_saved"`, `"detail":"connection"`, `"object":"verso-b"`, `"msg":"rpc call","method":"SetLink"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s", want)
		}
	}
}
