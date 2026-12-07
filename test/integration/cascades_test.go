// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"html/template"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The cascade tests keep the passwords, the hash and the private keys out of
// their failure messages: they name methods, notices, counts and field names.

// doMultipart posts a multipart form as a browser does: the fields, and the two
// file inputs "cert" and "key", which are sent empty when no file is chosen.
func (d *daemon) doMultipart(path string, fields url.Values, files map[string][]byte) *httptest.ResponseRecorder {
	d.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for name, values := range fields {
		for _, v := range values {
			if err := mw.WriteField(name, v); err != nil {
				d.t.Fatal(err)
			}
		}
	}
	for _, name := range []string{"cert", "key"} {
		part, err := mw.CreateFormFile(name, name+".pem")
		if err != nil {
			d.t.Fatal(err)
		}
		if _, err := part.Write(files[name]); err != nil {
			d.t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		d.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for k, v := range d.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	d.srv.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(d.cookies, c.Name)
		} else {
			d.cookies[c.Name] = c.Value
		}
	}
	return rec
}

const (
	cascadeHub  = "DEFAULT" // the local Hub on A, and the remote Hub on B
	cascadeUser = "casc"
	cascadePwd  = "Segreta-B1+/"
)

// cascT is what the subtests of TestRealCascades use: the web admin of server
// A, the generated APIs of A and of B, and the helpers, all bound to one
// *testing.T (see hubsT). cur is the name of the cascade the subtests follow,
// shared by all of them: a rename changes it.
type cascT struct {
	t     *testing.T
	d     *daemon
	api   rpcapi.API
	cred  rpc.Credential
	bAPI  rpcapi.API
	bHost string
	cur   *string
}

func (c cascT) at(t *testing.T) cascT {
	c.t, c.d = t, c.d.with(t)
	return c
}

func (c cascT) ctx() context.Context {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	c.t.Cleanup(cancel)
	return ctx
}

func (c cascT) get(path string) string {
	c.t.Helper()
	rec := c.d.do("GET", path, nil)
	if rec.Code != http.StatusOK {
		c.t.Fatalf("GET %s: %s", path, brief(rec))
	}
	return rec.Body.String()
}

// pageURL is the URL of a page of cascade name, with a notice if it is not empty.
func pageURL(path, name, notice string) string {
	u := path + "?" + url.Values{"hub": {cascadeHub}, "name": {name}}.Encode()
	if notice != "" {
		u += "&notice=" + notice
	}
	return u
}

// wantLocation checks that rec is a redirect to want, and that the page it
// leads to renders.
func (c cascT) wantLocation(rec *httptest.ResponseRecorder, what, want string) string {
	c.t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		c.t.Fatalf("%s: %s; want 303 %s", what, brief(rec), want)
	}
	return c.get(want)
}

// links reads the cascades of the local Hub of A.
func (c cascT) links() []rpcapi.EnumLinkItem {
	c.t.Helper()
	l, err := c.api.EnumLink(c.ctx(), c.cred, rpcapi.EnumLink{HubName: cascadeHub})
	if err != nil {
		c.t.Fatalf("EnumLink: %v", err)
	}
	return l.LinkList
}

// link is the cascade name, if A has it.
func (c cascT) link(name string) (rpcapi.EnumLinkItem, bool) {
	c.t.Helper()
	for _, l := range c.links() {
		if l.AccountName == name {
			return l, true
		}
	}
	return rpcapi.EnumLinkItem{}, false
}

// waitLink polls EnumLink until the cascade name satisfies ok, for at most a
// minute.
func (c cascT) waitLink(name, what string, ok func(rpcapi.EnumLinkItem) bool) rpcapi.EnumLinkItem {
	c.t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		item, present := c.link(name)
		if present && ok(item) {
			return item
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("cascade %s: %s not reached in a minute; present %v, online %v, connected %v, last error %d",
				name, what, present, item.Online, item.Connected, item.LastError)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (c cascT) waitConnected(name string) rpcapi.EnumLinkItem {
	c.t.Helper()
	return c.waitLink(name, "connected", func(l rpcapi.EnumLinkItem) bool { return l.Online && l.Connected })
}

// getLink reads the configuration of the cascade name from A.
func (c cascT) getLink(name string) rpcapi.CreateLink {
	c.t.Helper()
	l, err := c.api.GetLink(c.ctx(), c.cred, rpcapi.CreateLink{HubName_Ex: cascadeHub, AccountName: name})
	if err != nil {
		c.t.Fatalf("GetLink: %v", err)
	}
	return l
}

// status reads the session of the cascade name from A.
func (c cascT) status(name string) rpcapi.LinkStatus {
	c.t.Helper()
	ls, err := c.api.GetLinkStatus(c.ctx(), c.cred, rpcapi.LinkStatus{HubName_Ex: cascadeHub, AccountName: name})
	if err != nil {
		c.t.Fatalf("GetLinkStatus: %v", err)
	}
	return ls
}

// needCascade skips the subtest when the cascade the "create" subtest makes is
// not there: what follows depends on it.
func (c cascT) needCascade() string {
	c.t.Helper()
	if _, ok := c.link(*c.cur); !ok {
		c.t.Skipf("cascade %s is missing: an earlier subtest did not leave it", *c.cur)
	}
	return *c.cur
}

// reconnect presses "Reconnect now" on the Status tab, answers the question,
// and checks the redirect.
func (c cascT) reconnect(name string) {
	c.t.Helper()
	form := formFromPage(c.t, c.get(pageURL("/cascades/status", name, "")), "/cascades/reconnect")
	ask := c.d.do("POST", "/cascades/reconnect", form)
	if ask.Code != http.StatusOK {
		c.t.Fatalf("reconnect question: %s; want the confirmation page", brief(ask))
	}
	answer := formFromPage(c.t, ask.Body.String(), "/cascades/reconnect")
	if answer.Get("confirm") != "yes" {
		c.t.Fatal("the confirmation page does not carry confirm=yes")
	}
	c.wantLocation(c.d.do("POST", "/cascades/reconnect", answer), "reconnect", pageURL("/cascades/status", name, "cascades.reconnected"))
}

// waitNewSession polls GetLinkStatus until the cascade is connected in a
// session that started after prev: a reconnection that took effect.
func (c cascT) waitNewSession(name string, prev time.Time) rpcapi.LinkStatus {
	c.t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		ls, err := c.api.GetLinkStatus(c.ctx(), c.cred, rpcapi.LinkStatus{HubName_Ex: cascadeHub, AccountName: name})
		if err == nil && ls.Connected && !ls.StartTime.Equal(prev) {
			return ls
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("cascade %s: no new connected session in a minute (error %v)", name, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// tabs are the six tabs of the page of a cascade.
var cascadeTabPaths = []string{"status", "connection", "servercert", "proxy", "advanced", "policy"}

// noSecretInPages loads the list and every tab of the cascade and fails when
// one of them holds a secret.
func (c cascT) noSecretInPages(name string, secrets ...string) {
	c.t.Helper()
	pages := map[string]string{"/cascades": c.get("/cascades")}
	for _, tab := range cascadeTabPaths {
		path := "/cascades/" + tab
		pages[path] = c.get(pageURL(path, name, ""))
	}
	for path, body := range pages {
		for _, s := range secrets {
			noSecret(c.t, "the page "+path, body, s)
		}
	}
}

// diffFields names the fields in which two configurations differ. It names
// them and never prints a value: a configuration holds secrets.
func diffFields(a, b rpcapi.CreateLink) []string {
	var names []string
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	for i := 0; i < va.NumField(); i++ {
		x, y := va.Field(i).Interface(), vb.Field(i).Interface()
		// A nil and an empty slice are the same thing on the wire.
		if xb, ok := x.([]byte); ok {
			if bytes.Equal(xb, y.([]byte)) {
				continue
			}
		} else if reflect.DeepEqual(x, y) {
			continue
		}
		names = append(names, va.Type().Field(i).Name)
	}
	return names
}

// TestRealCascades drives the Cascade connections pages against two real
// servers on one container network: A, which the daemon administers, cascades
// to B. It creates a cascade with a password, pins the certificate B presents,
// changes the port while the cascade is up, round-trips every policy and
// option, renames, refuses a duplicate, deletes, and signs in with a
// certificate.
func TestRealCascades(t *testing.T) {
	a, b, bHost := StartVPNServerPair(t)

	d := newDaemon(t, a.APIURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe of A = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	// B is administered through the daemon's own client too, as a fixture: only
	// its API is used.
	db := newDaemon(t, b.APIURL)
	if st := db.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe of B = %v", st)
	}
	db.wantRedirect(db.setupPassword(adminPassword), "/dashboard")

	cred := rpc.Credential{Password: adminPassword}
	bAPI := db.prober.API
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := bAPI.CreateUser(ctx, cred, rpcapi.SetUser{
		HubName: cascadeHub, Name: cascadeUser, AuthType: rpcapi.UserAuthTypePassword, Auth_Password: cascadePwd,
	}); err != nil {
		t.Fatalf("CreateUser on B: %v", err)
	}
	pair, err := bAPI.GetServerCert(ctx, cred)
	if err != nil {
		t.Fatalf("GetServerCert of B: %v", err)
	}
	bCert := pair.Cert
	bSummary, err := certutil.Summarize(bCert)
	if err != nil {
		t.Fatalf("summary of the certificate of B: %v", err)
	}
	hash := softether.HashCascadePassword(cascadeUser, cascadePwd)
	hashB64 := base64.StdEncoding.EncodeToString(hash)

	cur := "verso-b"
	root := cascT{t: t, d: d, api: d.prober.API, cred: cred, bAPI: bAPI, bHost: bHost, cur: &cur}

	t.Run("create", func(t *testing.T) {
		h := root.at(t)
		page := h.get("/cascades/new")
		noSecret(t, "the create page", page, cascadePwd)
		form := formFromPage(t, page, "/cascades/new")
		form.Del("cert")
		form.Del("key")
		for k, v := range map[string]string{
			"name": cur, "hub": cascadeHub, "host": bHost, "port": "443", "remote_hub": cascadeHub,
			"auth": "password", "username": cascadeUser, "password": cascadePwd, "online": "1",
		} {
			form.Set(k, v)
		}
		rec := h.d.doMultipart("/cascades/new", form, nil)
		body := h.wantLocation(rec, "create", pageURL("/cascades/status", cur, "cascades.created"))
		noSecret(t, "the create response", rec.Body.String(), cascadePwd)
		noSecret(t, "the status page after the create", body, cascadePwd)

		h.waitConnected(cur)
		l := h.getLink(cur)
		if l.HubName_Ex != cascadeHub || l.HubName != cascadeHub || l.Hostname != bHost || l.Port != 443 || l.Username != cascadeUser {
			t.Errorf("GetLink: local Hub %q, remote Hub %q, host %q, port %d, user %q", l.HubName_Ex, l.HubName, l.Hostname, l.Port, l.Username)
		}
		if l.AuthType != rpcapi.ClientAuthTypeSHA0_Hashed_Password || !bytes.Equal(l.HashedPassword, hash) {
			t.Errorf("GetLink: authentication type %d, hash as computed %v", l.AuthType, bytes.Equal(l.HashedPassword, hash))
		}
		if l.MaxConnection != 8 || !l.UseEncrypt || l.AdditionalConnectionInterval != 1 || l.CheckServerCert {
			t.Errorf("GetLink: %d connections, encryption %v, interval %d, check %v; want the vpncmd defaults 8, true, 1, false",
				l.MaxConnection, l.UseEncrypt, l.AdditionalConnectionInterval, l.CheckServerCert)
		}
		h.noSecretInPages(cur, cascadePwd, hashB64)
	})

	t.Run("pin", func(t *testing.T) {
		h := root.at(t)
		name := h.needCascade()
		body := h.get(pageURL("/cascades/status", name, ""))
		if !strings.Contains(body, bSummary.SHA256) {
			t.Fatal("the Status tab does not show the fingerprint of the certificate B presents")
		}
		form := formFromPage(t, body, "/cascades/servercert/presented")
		before := h.status(name).StartTime.Time
		page := h.wantLocation(h.d.do("POST", "/cascades/servercert/presented", form), "use this certificate",
			pageURL("/cascades/servercert", name, "cascades.saved_online"))
		if !strings.Contains(page, bSummary.SHA256) {
			t.Error("the Server certificate tab does not show the pinned fingerprint")
		}
		l := h.getLink(name)
		if !l.CheckServerCert || !bytes.Equal(l.ServerCert, bCert) {
			t.Errorf("GetLink: check %v, pinned certificate is the one of B %v", l.CheckServerCert, bytes.Equal(l.ServerCert, bCert))
		}
		// The change counts from the next connection.
		h.reconnect(name)
		ls := h.waitNewSession(name, before)
		if !bytes.Equal(ls.ServerX, bCert) {
			t.Error("GetLinkStatus: the certificate presented after the reconnection is not the one of B")
		}
		h.waitConnected(name)
	})

	t.Run("edit online", func(t *testing.T) {
		h := root.at(t)
		name := h.needCascade()
		save := func(port string) {
			t.Helper()
			form := formFromPage(t, h.get(pageURL("/cascades/connection", name, "")), "/cascades/connection")
			form.Del("cert")
			form.Del("key")
			form.Set("port", port)
			h.wantLocation(h.d.doMultipart("/cascades/connection", form, nil), "save the port "+port,
				pageURL("/cascades/connection", name, "cascades.saved_online"))
			if got := h.getLink(name); got.Port != mustPort(t, port) {
				t.Fatalf("GetLink: port %d, want %s", got.Port, port)
			}
		}
		before := h.status(name).StartTime.Time

		// A port nothing listens on: the cascade keeps its connection...
		save("4443")
		if item, _ := h.link(name); !item.Online || !item.Connected {
			t.Errorf("after the save: online %v, connected %v; want the connection kept", item.Online, item.Connected)
		}
		if got := h.status(name).StartTime; !got.Equal(before) {
			t.Error("the session was replaced by a save, which must count from the next connection only")
		}
		// ...until it reconnects.
		h.reconnect(name)
		item := h.waitLink(name, "not connected, with an error", func(l rpcapi.EnumLinkItem) bool {
			return l.Online && !l.Connected && l.LastError != 0
		})
		page := h.get(pageURL("/cascades/status", name, ""))
		if !strings.Contains(page, template.HTMLEscapeString(catalogText(t, "cascades.connecting"))) ||
			!strings.Contains(page, template.HTMLEscapeString(catalogText(t, "cascades.st_last_error"))) {
			t.Errorf("the Status tab does not say that it is connecting, with the last error %d", item.LastError)
		}
		// The right port again.
		save("443")
		h.reconnect(name)
		h.waitConnected(name)
	})

	t.Run("proxy secret", func(t *testing.T) {
		h := root.at(t)
		name := h.needCascade()
		const proxyPwd = "Proxy-Segreta-7+/"
		before := h.getLink(name)
		post := func(f map[string]string) {
			t.Helper()
			form := formFromPage(t, h.get(pageURL("/cascades/proxy", name, "")), "/cascades/proxy")
			for k, v := range f {
				form.Set(k, v)
			}
			h.wantLocation(h.d.do("POST", "/cascades/proxy", form), "save the proxy", pageURL("/cascades/proxy", name, "cascades.saved_online"))
		}
		post(map[string]string{"proxy_type": "http", "proxy_host": "proxy.invalid", "proxy_port": "3128", "proxy_user": "pu", "proxy_password": proxyPwd})
		l := h.getLink(name)
		if l.ProxyType != rpcapi.ProxyTypeHTTP || l.ProxyName != "proxy.invalid" || l.ProxyPort != 3128 || l.ProxyUsername != "pu" || l.ProxyPassword != proxyPwd {
			t.Errorf("GetLink: proxy type %d, host %q, port %d, user %q, password as sent %v", l.ProxyType, l.ProxyName, l.ProxyPort, l.ProxyUsername, l.ProxyPassword == proxyPwd)
		}
		h.noSecretInPages(name, proxyPwd, cascadePwd, hashB64)
		// Left empty, the password stays.
		post(map[string]string{"proxy_port": "3129"})
		if l := h.getLink(name); l.ProxyPassword != proxyPwd || l.ProxyPort != 3129 {
			t.Errorf("GetLink after a save with the password empty: port %d, password kept %v", l.ProxyPort, l.ProxyPassword == proxyPwd)
		}
		post(map[string]string{"proxy_type": "direct"})
		after := h.getLink(name)
		if after.ProxyType != rpcapi.ProxyTypeDirect || after.ProxyName != "" || after.ProxyPort != 0 || after.ProxyUsername != "" || after.ProxyPassword != "" {
			t.Error("GetLink: the proxy of a direct cascade is not cleared")
		}
		if d := diffFields(before, after); len(d) > 0 {
			t.Errorf("the proxy saves changed other fields: %v", d)
		}
		// The connection was not touched: still the one it was.
		h.waitConnected(name)
	})

	t.Run("policy round trip", func(t *testing.T) {
		h := root.at(t)
		name := h.needCascade()

		// NoBridge, NoRouting, MonitorPort and FixPassword are not on any page,
		// and CreateLink forces them false. SetLink does not (spec 3.17): set
		// them directly, and see them kept through what the pages save.
		l := h.getLink(name)
		l.PolicyNoBridge, l.PolicyNoRouting, l.PolicyMonitorPort, l.PolicyFixPassword = true, true, true, true
		if _, err := h.api.SetLink(h.ctx(), h.cred, l); err != nil {
			t.Fatalf("SetLink with the four policies the pages do not edit: %v", err)
		}
		before := h.getLink(name)
		if !before.PolicyNoBridge || !before.PolicyNoRouting || !before.PolicyMonitorPort || !before.PolicyFixPassword {
			t.Fatalf("the server did not keep NoBridge %v, NoRouting %v, MonitorPort %v, FixPassword %v set by SetLink",
				before.PolicyNoBridge, before.PolicyNoRouting, before.PolicyMonitorPort, before.PolicyFixPassword)
		}

		// The Advanced tab: a mix of switches on and off.
		adv := formFromPage(t, h.get(pageURL("/cascades/advanced", name, "")), "/cascades/advanced")
		for k, v := range map[string]string{"max_connection": "5", "additional_interval": "3", "disconnect_span": "600",
			"half_connection": "1", "use_compress": "1", "disable_qos": "1"} {
			adv.Set(k, v)
		}
		adv.Del("use_encrypt")
		adv.Del("no_udp_accel")
		h.wantLocation(h.d.do("POST", "/cascades/advanced", adv), "advanced", pageURL("/cascades/advanced", name, "cascades.saved_online"))

		// The Policy tab: all 25.
		numbers := map[string]uint32{"MaxMac": 111, "MaxIP": 222, "MaxIPv6": 333, "MaxUpload": 4444444, "MaxDownload": 5555555, "VLanId": 77}
		pol := formFromPage(t, h.get(pageURL("/cascades/policy", name, "")), "/cascades/policy")
		for _, p := range softether.CascadePolicies {
			if n, ok := numbers[p.Name]; ok {
				pol.Set("policy_"+p.Name, strconv.FormatUint(uint64(n), 10))
			} else if p.Numeric {
				t.Fatalf("policy %s is numeric and has no value here", p.Name)
			} else {
				pol.Set("policy_"+p.Name, "1")
			}
		}
		if len(numbers) != 6 {
			t.Fatal("the numeric policies of the form changed")
		}
		h.wantLocation(h.d.do("POST", "/cascades/policy", pol), "policy", pageURL("/cascades/policy", name, "cascades.saved_online"))

		// What the real server keeps: the local Hub, every option, every policy.
		after := h.getLink(name)
		if after.HubName_Ex != cascadeHub {
			t.Errorf("GetLink: local Hub %q, want %s", after.HubName_Ex, cascadeHub)
		}
		want := before
		want.MaxConnection, want.AdditionalConnectionInterval, want.ConnectionDisconnectSpan = 5, 3, 600
		want.HalfConnection, want.UseEncrypt, want.UseCompress, want.DisableQoS, want.NoUdpAcceleration = true, false, true, true, false
		for _, p := range softether.CascadePolicies {
			v := uint32(1)
			if n, ok := numbers[p.Name]; ok {
				v = n
			}
			if err := softether.SetPolicy(&want, p.Name, v); err != nil {
				t.Fatalf("policy %s: %v", p.Name, err)
			}
		}
		want.PolicyVer3 = true
		if d := diffFields(want, after); len(d) > 0 {
			t.Errorf("GetLink after the saves differs from what the pages sent in %v", d)
		}
		// The four names the generated file had wrong (spec 3.14), by field.
		if !after.PolicyCheckMac || !after.PolicyCheckIP || !after.PolicyRAFilter || !after.PolicyCheckIPv6 {
			t.Errorf("GetLink: CheckMac %v, CheckIP %v, RAFilter %v, CheckIPv6 %v; want all true",
				after.PolicyCheckMac, after.PolicyCheckIP, after.PolicyRAFilter, after.PolicyCheckIPv6)
		}
		// The ones no page edits survived the SetLink of the pages.
		if !after.PolicyNoBridge || !after.PolicyNoRouting || !after.PolicyMonitorPort || !after.PolicyFixPassword {
			t.Errorf("GetLink: NoBridge %v, NoRouting %v, MonitorPort %v, FixPassword %v; want all kept true",
				after.PolicyNoBridge, after.PolicyNoRouting, after.PolicyMonitorPort, after.PolicyFixPassword)
		}
		if !after.PolicyAccess || after.PolicyMaxConnection != 32 || after.PolicyTimeOut != 20 {
			t.Errorf("GetLink: Access %v, MaxConnection %d, TimeOut %d; want true, 32, 20", after.PolicyAccess, after.PolicyMaxConnection, after.PolicyTimeOut)
		}
		// The authentication and the pinned certificate are what they were.
		if !bytes.Equal(after.HashedPassword, hash) || !after.CheckServerCert || !bytes.Equal(after.ServerCert, bCert) {
			t.Error("GetLink: the authentication or the pinned certificate changed")
		}

		// The pages read it back as it is.
		back := formFromPage(t, h.get(pageURL("/cascades/policy", name, "")), "/cascades/policy")
		for _, p := range softether.CascadePolicies {
			want := "1"
			if n, ok := numbers[p.Name]; ok {
				want = strconv.FormatUint(uint64(n), 10)
			}
			if got := back.Get("policy_" + p.Name); got != want {
				t.Errorf("the Policy tab shows policy_%s = %q, want %q", p.Name, got, want)
			}
		}
		advBack := formFromPage(t, h.get(pageURL("/cascades/advanced", name, "")), "/cascades/advanced")
		for k, v := range map[string]string{"max_connection": "5", "additional_interval": "3", "disconnect_span": "600",
			"half_connection": "1", "use_compress": "1", "disable_qos": "1", "use_encrypt": "", "no_udp_accel": ""} {
			if got := advBack.Get(k); got != v {
				t.Errorf("the Advanced tab shows %s = %q, want %q", k, got, v)
			}
		}
		// The connection went on through all of it.
		h.waitConnected(name)
	})

	t.Run("rename", func(t *testing.T) {
		h := root.at(t)
		name := h.needCascade()
		form := formFromPage(t, h.get(pageURL("/cascades/connection", name, "")), "/cascades/rename")
		// The server would say yes and do nothing for a change of case.
		form.Set("new_name", strings.ToUpper(name))
		rec := h.d.do("POST", "/cascades/rename", form)
		if rec.Code != http.StatusBadRequest || !strings.Contains(brief(rec), catalogText(t, "cascades.rename_same")) {
			t.Fatalf("rename to the same name in capitals: %s; want 400 with the explanation", brief(rec))
		}
		if _, ok := h.link(name); !ok {
			t.Fatal("the cascade went missing")
		}
		const renamed = "verso-b-ren"
		form.Set("new_name", renamed)
		h.wantLocation(h.d.do("POST", "/cascades/rename", form), "rename", pageURL("/cascades/connection", renamed, "cascades.renamed"))
		*h.cur = renamed
		if _, ok := h.link(name); ok {
			t.Error("EnumLink still lists the old name")
		}
		// Renamed while up: the connection goes on.
		item := h.waitConnected(renamed)
		if !item.Online {
			t.Error("the renamed cascade is offline")
		}
	})

	t.Run("duplicate", func(t *testing.T) {
		h := root.at(t)
		name := h.needCascade()
		create := func(newName string, fields map[string]string) *httptest.ResponseRecorder {
			t.Helper()
			form := formFromPage(t, h.get("/cascades/new"), "/cascades/new")
			form.Del("cert")
			form.Del("key")
			for k, v := range map[string]string{"name": newName, "hub": cascadeHub, "host": bHost, "port": "443", "remote_hub": cascadeHub} {
				form.Set(k, v)
			}
			for k, v := range fields {
				form.Set(k, v)
			}
			return h.d.doMultipart("/cascades/new", form, nil)
		}
		// The same name in capitals, with a password: 59 from the server, shown
		// under the name.
		before := len(h.links())
		rec := create(strings.ToUpper(name), map[string]string{"auth": "password", "username": cascadeUser, "password": cascadePwd})
		if rec.Code != http.StatusConflict || !strings.Contains(brief(rec), catalogText(t, "cascades.exists")) {
			t.Fatalf("create %s: %s; want 409 with the name already exists", strings.ToUpper(name), brief(rec))
		}
		noSecret(t, "the 409 page", rec.Body.String(), cascadePwd)
		if got := len(h.links()); got != before {
			t.Errorf("EnumLink has %d cascades, was %d", got, before)
		}

		// A second cascade, and a rename onto the first: 59 under the new name.
		h.wantLocation(create("altra", map[string]string{"auth": "anonymous"}), "create the second cascade", pageURL("/cascades/status", "altra", "cascades.created"))
		form := formFromPage(t, h.get(pageURL("/cascades/connection", "altra", "")), "/cascades/rename")
		form.Set("new_name", strings.ToUpper(name))
		rec = h.d.do("POST", "/cascades/rename", form)
		if rec.Code != http.StatusConflict || !strings.Contains(brief(rec), catalogText(t, "cascades.exists")) {
			t.Fatalf("rename onto %s: %s; want 409 with the name already exists", name, brief(rec))
		}
		if _, ok := h.link("altra"); !ok {
			t.Error("the cascade that was renamed onto an existing name is gone")
		}
		// It is the one that goes: asks first, and deletes.
		delForm := formFromPage(t, h.get(pageURL("/cascades/status", "altra", "")), "/cascades/delete")
		ask := h.d.do("POST", "/cascades/delete", delForm)
		if ask.Code != http.StatusOK {
			t.Fatalf("delete question: %s", brief(ask))
		}
		h.wantLocation(h.d.do("POST", "/cascades/delete", formFromPage(t, ask.Body.String(), "/cascades/delete")), "delete the second cascade", "/cascades?notice=cascades.deleted")
		if _, ok := h.link("altra"); ok {
			t.Error("EnumLink still lists the second cascade")
		}
	})

	t.Run("delete", func(t *testing.T) {
		h := root.at(t)
		name := h.needCascade()
		form := formFromPage(t, h.get(pageURL("/cascades/status", name, "")), "/cascades/delete")
		ask := h.d.do("POST", "/cascades/delete", form)
		if ask.Code != http.StatusOK || !strings.Contains(ask.Body.String(), template.HTMLEscapeString(catalogText(t, "cascades.delete_active"))) {
			t.Fatalf("delete question: %s; want the confirmation page with the note on an active connection", brief(ask))
		}
		if _, ok := h.link(name); !ok {
			t.Fatal("the cascade was deleted before the answer")
		}
		answer := formFromPage(t, ask.Body.String(), "/cascades/delete")
		page := h.wantLocation(h.d.do("POST", "/cascades/delete", answer), "delete", "/cascades?notice=cascades.deleted")
		if !strings.Contains(page, template.HTMLEscapeString(catalogText(t, "cascades.deleted"))) {
			t.Error("the list does not show the notice that the cascade was deleted")
		}
		if got := h.links(); len(got) != 0 {
			t.Errorf("EnumLink has %d cascades after the delete, want none", len(got))
		}
		// Again: already gone.
		h.wantLocation(h.d.do("POST", "/cascades/delete", answer), "delete again", "/cascades?notice=cascades.already_deleted")
	})

	// A user with a certificate on B, a cascade made on the Nuova page with the
	// certificate and the key uploaded as PEM: the page sends them as DER, which
	// is the only form the server signs in with (spec 3.20).
	t.Run("cert auth", func(t *testing.T) {
		h := root.at(t)
		const (
			certUser = "certuser"
			name     = "verso-b-cert"
		)
		certPEM, keyPEM, err := certutil.SelfSigned("casc-client.example", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		certDER, err := certutil.FirstCertificate(certPEM)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := certutil.RSAKeyDER(keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		keyLine := strings.TrimSpace(strings.Split(string(keyPEM), "\n")[1])
		if _, err := h.bAPI.CreateUser(h.ctx(), h.cred, rpcapi.SetUser{
			HubName: cascadeHub, Name: certUser, AuthType: rpcapi.UserAuthTypeUserCert, UserX: certDER,
		}); err != nil {
			t.Fatalf("CreateUser with a certificate on B: %v", err)
		}

		form := formFromPage(t, h.get("/cascades/new"), "/cascades/new")
		form.Del("cert")
		form.Del("key")
		for k, v := range map[string]string{
			"name": name, "hub": cascadeHub, "host": bHost, "port": "443", "remote_hub": cascadeHub,
			"auth": "cert", "username": certUser, "online": "1",
		} {
			form.Set(k, v)
		}
		rec := h.d.doMultipart("/cascades/new", form, map[string][]byte{"cert": certPEM, "key": keyPEM})
		h.wantLocation(rec, "create with a certificate", pageURL("/cascades/status", name, "cascades.created"))
		noSecret(t, "the create response", rec.Body.String(), keyLine)

		h.waitConnected(name)
		l := h.getLink(name)
		if l.AuthType != rpcapi.ClientAuthTypeCert || l.Username != certUser {
			t.Errorf("GetLink: authentication type %d, user %q", l.AuthType, l.Username)
		}
		if !bytes.Equal(l.ClientX, certDER) {
			t.Error("GetLink: the client certificate is not the one uploaded")
		}
		// The server keeps the key as PKCS#1 DER whichever form it was sent in.
		if got, err := x509.ParsePKCS1PrivateKey(l.ClientK); err != nil {
			t.Errorf("GetLink: the client key is not PKCS#1 DER: %v", err)
		} else if want, err := x509.ParsePKCS8PrivateKey(keyDER); err != nil {
			t.Errorf("the page sent a key that is not PKCS#8 DER: %v", err)
		} else if !got.Equal(want) {
			t.Error("GetLink: the client key is not the one uploaded")
		}
		// The Connection tab describes the certificate; no page holds the key.
		sum, err := certutil.Summarize(certDER)
		if err != nil {
			t.Fatal(err)
		}
		if page := h.get(pageURL("/cascades/connection", name, "")); !strings.Contains(page, sum.SHA256) {
			t.Error("the Connection tab does not describe the client certificate")
		}
		h.noSecretInPages(name, keyLine, base64.StdEncoding.EncodeToString(keyDER), base64.StdEncoding.EncodeToString(l.ClientK))

		// The session on B is the user's.
		sessions, err := h.bAPI.EnumSession(h.ctx(), h.cred, rpcapi.EnumSession{HubName: cascadeHub})
		if err != nil {
			t.Fatalf("EnumSession on B: %v", err)
		}
		found := false
		for _, s := range sessions.SessionList {
			found = found || s.Username == certUser
		}
		if !found {
			t.Errorf("B has no session of the user %s", certUser)
		}
	})
}

// mustPort parses a port the test wrote.
func mustPort(t *testing.T, s string) uint32 {
	t.Helper()
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(n)
}
