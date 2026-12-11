// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// At debug level the journal gains the RPC trace, the probe results and the
// write outcomes, and still no password, setup token, session or CSRF token,
// private key or form value.
func TestDebugLogNoSecrets(t *testing.T) {
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e := newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	e.writeAdminIP("127.0.0.1/32\n")
	e.srv.ProbeOnce(context.Background())
	tok := e.setupToken()
	b := e.browser()
	b.postSetup("WRONG-"+tok, adminPassword, adminPassword)
	wantRedirect(t, b.postSetup(tok, adminPassword, adminPassword), "/dashboard")
	firstSession, firstCSRF := b.cookies[SessionCookie], b.sessionCSRF()
	b.post("/logout", url.Values{"csrf": {firstCSRF}})
	b.login("not-the-" + adminPassword)
	b.mustLogin(adminPassword)

	listenerPost(b, "create", "7777")
	listenerPost(b, "create", "7777") // refused: already exists
	cipherPost(b, "AES256-SHA", "AES128-SHA")
	orig := certificateFP(t, b)
	c, k, _ := certutil.SelfSigned("debug.example", time.Now())
	certificateUpload(b, c, k, orig, "yes")
	// An uncertain write whose reconciliation is skipped: the server is gone.
	fake.StopAfter("CreateListener")
	listenerPost(b, "create", "7778")
	fake.Start()

	out := e.audit.String()
	keyBody := strings.TrimSpace(strings.Split(string(k), "\n")[1])
	for _, secret := range []string{adminPassword, "not-the-" + adminPassword, tok, "WRONG-" + tok, firstSession, firstCSRF, b.cookies[SessionCookie], b.sessionCSRF(), keyBody, "debug.example"} {
		if secret != "" && leaksInLog(out, secret) {
			t.Fatalf("debug log contains a secret %q:\n%s", secret, out)
		}
	}
	for _, want := range []string{`"msg":"rpc call","method":"CreateListener"`, `"result":"api_error","code":54`, `"msg":"probe"`, `"msg":"write outcome","outcome":"ok"`, `"msg":"write outcome","outcome":"refused"`, `"msg":"write outcome","outcome":"uncertain"`, `"msg":"reconcile skipped"`, `"action":"login_succeeded"`} {
		if !strings.Contains(out, want) {
			t.Errorf("debug log lacks %s:\n%s", want, out)
		}
	}
}

// At info level none of the debug lines are written.
func TestInfoLogHasNoDebug(t *testing.T) {
	e, b := listenerBrowser(t)
	listenerPost(b, "create", "7777")
	out := e.audit.String()
	for _, unwanted := range []string{`"msg":"rpc call"`, `"msg":"probe"`, `"msg":"write outcome"`, `"level":"DEBUG"`} {
		if strings.Contains(out, unwanted) {
			t.Errorf("info log contains %s:\n%s", unwanted, out)
		}
	}
	if !strings.Contains(out, `"action":"listener_created"`) {
		t.Errorf("audit event missing:\n%s", out)
	}
}

// leaksInLog reports whether log contains secret in any form it could take
// on its way: as typed, as the JSON encoder writes it (a "+" or "/" may be
// escaped there), URL-encoded as in a form body, or in base64 with and
// without the final NUL (the Value_bin form of a protocol option on the
// wire).
func leaksInLog(log, secret string) bool {
	escaped, err := json.Marshal(secret)
	if err != nil {
		panic(err)
	}
	for _, form := range []string{
		secret,
		strings.Trim(string(escaped), `"`),
		url.QueryEscape(secret),
		base64.StdEncoding.EncodeToString([]byte(secret)),
		base64.StdEncoding.EncodeToString([]byte(secret + "\x00")),
	} {
		if strings.Contains(log, form) {
			return true
		}
	}
	return false
}

func TestLeaksInLog(t *testing.T) {
	const secret = "ab+c/d"
	for _, tc := range []struct {
		log  string
		want bool
	}{
		{`"x":"ab+c/d"`, true},
		{`psk=ab%2Bc%2Fd`, true},
		{`"Value_bin":"` + base64.StdEncoding.EncodeToString([]byte(secret)) + `"`, true},
		{`"Value_bin":"` + base64.StdEncoding.EncodeToString([]byte(secret+"\x00")) + `"`, true},
		{`"x":"other"`, false},
	} {
		if got := leaksInLog(tc.log, secret); got != tc.want {
			t.Errorf("%q: %v", tc.log, got)
		}
	}
}

// The protocols pages at debug level: the IPsec and WireGuard pre-shared
// keys, an EtherIP ID with its password, a client key and the private key of
// the server never reach the RPC trace, the write outcomes or the audit. The
// messages name nothing but the secrets' lengths.
func TestProtocolsDebugLogNoSecrets(t *testing.T) {
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e := newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	fake.SetPassword(adminPassword)
	e.writeAdminIP("127.0.0.1/32\n::1/128\n")
	e.srv.ProbeOnce(context.Background())
	b := e.browser()
	b.mustLogin(adminPassword)

	// Keys whose base64 holds "+" and "/", which an encoder may escape.
	wgKey := func(c byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, 32)) }
	wgPSK, clientKey := wgKey(0xfb), wgKey(0xfe)
	const (
		ipsecPSK = "ipsec-PSK-Secret/1+x"
		etherID  = "etherip-id-Secret/7"
		etherPwd = "etherip-pwd-Secret+9"
		etherUsr = "etherip-user-Secret"
	)
	addHubUsers(e, "alice")
	privateKey := fakeSecret(t, e, "PrivateKey")
	secrets := []string{ipsecPSK, wgPSK, clientKey, etherID, etherPwd, etherUsr, privateKey, adminPassword}
	for _, s := range []string{wgPSK, clientKey} {
		if !strings.ContainsAny(s, "+/") {
			t.Fatalf("test key without + or /: it would not exercise escaping")
		}
	}

	off := [2]bool{false, false}
	wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, [2]bool{true, false}, off, off, "DEFAULT", "DEFAULT", ipsecPSK)), "/server/protocols?notice=protocols.saved")
	// A secret typed with an invalid field is refused, and not logged either.
	if r := b.post("/server/protocols/ipsec", ipsecForm(b, [2]bool{true, true}, off, off, "NOPE", "DEFAULT", ipsecPSK+"2")); r.Code != 400 {
		t.Fatalf("ipsec with an unknown hub = %d", r.Code)
	}
	secrets = append(secrets, ipsecPSK+"2")
	wantRedirect(t, b.post("/server/protocols/wireguard/psk", wgPSKForm(b, wgPSK, false)), "/server/protocols/wireguard?notice=wireguard.psk_saved")
	wantRedirect(t, b.post("/server/protocols/wireguard/add", wgAddForm(b, clientKey, "DEFAULT", "alice")), wgClients("DEFAULT", "wireguard.added"))
	wantRedirect(t, b.post("/server/protocols/etherip/add", etherIPForm(b, etherID, "DEFAULT", etherUsr, etherPwd)), "/server/protocols/etherip?notice=etherip.added")
	// The same ID again is refused by the page (409), the password with it.
	if r := b.post("/server/protocols/etherip/add", etherIPForm(b, etherID, "DEFAULT", etherUsr, etherPwd+"2")); r.Code != 409 {
		t.Fatalf("etherip add of an existing ID = %d", r.Code)
	}
	secrets = append(secrets, etherPwd+"2")
	for _, page := range []string{"/server/protocols", "/server/protocols/etherip", "/server/protocols/wireguard", "/server/protocols/wireguard/clients"} {
		if r := b.get(page); r.Code != 200 {
			t.Fatalf("GET %s = %d", page, r.Code)
		}
	}
	wantRedirect(t, b.post("/server/protocols/wireguard/delete", url.Values{"csrf": {b.sessionCSRF()}, "key": {clientKey}, "confirm": {"yes"}}), wgClients("DEFAULT", "wireguard.deleted"))
	wantRedirect(t, b.post("/server/protocols/etherip/delete", url.Values{"csrf": {b.sessionCSRF()}, "id": {etherID}, "confirm": {"yes"}}), "/server/protocols/etherip?notice=etherip.deleted")

	out := e.audit.String()
	for i, secret := range secrets {
		if secret != "" && leaksInLog(out, secret) {
			t.Errorf("debug log contains secret #%d (%d bytes)", i, len(secret))
		}
	}
	for _, want := range []string{
		`"msg":"rpc call","method":"SetIPsecServices"`, `"msg":"rpc call","method":"SetProtoOptions"`,
		`"msg":"rpc call","method":"AddWgk"`, `"msg":"rpc call","method":"AddEtherIpId"`,
		`"msg":"write outcome","outcome":"ok"`,
		`"action":"ipsec_changed"`, `"action":"wireguard_psk_changed"`, `"action":"wireguard_key_added"`, `"action":"etherip_added"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("debug log lacks %s", want)
		}
	}
}

// The Virtual Hubs pages at debug level: the Hub administrator password, from
// a creation that works, one refused for its name and one refused because the
// Hub exists, and the password of an EtherIP ID that the delete confirmation
// reads to count the orphans, never reach the RPC trace, the write outcomes or
// the audit.
func TestHubsDebugLogNoSecrets(t *testing.T) {
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e := newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	fake.SetPassword(adminPassword)
	e.writeAdminIP("127.0.0.1/32\n::1/128\n")
	e.srv.ProbeOnce(context.Background())
	b := e.browser()
	b.mustLogin(adminPassword)

	// A password whose JSON and URL forms differ from the plain one.
	const (
		hubPassword  = "HubSegreta9+/x"
		etherPwd     = "PwdSegreta1"
		hubPassword2 = "HubSegreta9+/y"
		hubPassword3 = "HubSegreta9+/z"
	)
	wantRedirect(t, b.post("/hubs/new", hubForm(b, "name", "Sede", "password", hubPassword, "online", "1")), "/hubs?notice=hubs.created")
	if r := b.post("/hubs/new", hubForm(b, "name", "a/b", "password", hubPassword2)); r.Code != 400 {
		t.Fatalf("create with a bad name = %d", r.Code)
	}
	if r := b.post("/hubs/new", hubForm(b, "name", "sede", "password", hubPassword3)); r.Code != 409 {
		t.Fatalf("create of an existing Hub = %d", r.Code)
	}

	// The Hub is the IPsec default and has an EtherIP ID and a WireGuard key.
	seedHubRefsOf(t, e, "Sede", etherPwd)
	r := b.post("/hubs/delete", hubForm(b, "hub", "Sede"))
	if r.Code != 200 {
		t.Fatalf("delete confirmation = %d", r.Code)
	}
	wantBody(t, r, e.tr("hubs.orphans_etherip", 1), e.tr("hubs.orphans_wgk", 1), e.tr("hubs.ipsec_default"))
	wantRedirect(t, b.post("/hubs/delete", hubForm(b, "hub", "Sede", "confirm", "yes")), "/hubs?notice=hubs.deleted")

	out := e.audit.String()
	for i, secret := range []string{hubPassword, hubPassword2, hubPassword3, etherPwd, adminPassword} {
		if leaksInLog(out, secret) {
			t.Errorf("debug log contains secret #%d (%d bytes)", i, len(secret))
		}
	}
	for _, want := range []string{
		`"msg":"rpc call","method":"CreateHub"`, `"msg":"rpc call","method":"EnumEtherIpId"`, `"msg":"rpc call","method":"DeleteHub"`,
		`"msg":"write outcome","outcome":"ok"`,
		`"action":"hub_created"`, `"action":"hub_deleted"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("debug log lacks %s", want)
		}
	}
}

// seedHubRefsOf binds an EtherIP ID (with password), a WireGuard key and the
// IPsec default Hub setting to the Hub.
func seedHubRefsOf(t *testing.T, e *env, hub, etherPwd string) {
	t.Helper()
	ctx, cred := context.Background(), rpc.Credential{Password: adminPassword}
	if _, err := e.srv.d.API.AddEtherIpId(ctx, cred, rpcapi.EtherIpId{Id: "r1", HubName: hub, UserName: "alice", Password: etherPwd}); err != nil {
		t.Fatal(err)
	}
	l := softether.EncodeWgk(softether.WireGuardKey{Key: wgKeyOf(0xfb), Hub: hub, User: "alice"})
	if _, err := e.srv.d.API.AddWgk(ctx, cred, l); err != nil {
		t.Fatal(err)
	}
	ip := e.fake.IPsec()
	ip.L2TP_DefaultHub = hub
	if _, err := e.srv.d.API.SetIPsecServices(ctx, cred, ip); err != nil {
		t.Fatal(err)
	}
}

// The Cascade connections pages at debug level: the password of a cascade (as
// typed, and as the hash SHA-0 makes of it), the private key of a client
// certificate (PEM body and DER), the password of the proxy and the session key
// of GetLinkStatus (raw and base64) never reach the RPC trace, the write
// outcomes or the audit, nor any page. The run creates a cascade with a
// password and one with a certificate and a key, opens every tab of both, shows
// the Status tab of a connected cascade, pins the certificate it presents,
// saves every tab, renames, reconnects, and has two saves fail.
func TestCascadesDebugLogNoSecrets(t *testing.T) {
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

	const (
		pw1     = "Segreta-B1+/<>&"
		pw2     = "Nuova-Segreta-B2+/"
		proxyPw = "Proxy-Segreta-77+/"
	)
	long := strings.Repeat("q", 256)
	certPEM, keyPEM := rsaPair(t, "casc.example")
	keyDER, err := certutil.RSAKeyDER(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKeyPEM := rsaPair(t, "other.example")
	srvPEM, _ := rsaPair(t, "srv.example")
	srvDER := pemDER(t, srvPEM)

	var pages []string
	add := func(r *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		pages = append(pages, r.Body.String())
		return r
	}
	created := func(name string) string {
		return cascadeURL("/cascades/status", "DEFAULT", name) + "&notice=cascades.created"
	}

	// Create with a password and online, then with a certificate and a key; a
	// key that does not belong to the certificate and a password too long are
	// refused, and their pages do not show them either.
	wantRedirect(t, add(cascadePost(b, nil, "auth", "password", "username", "casc", "password", pw1, "online", "1")), created("to-milan"))
	wantRedirect(t, add(cascadePost(b, map[string][]byte{"cert": certPEM, "key": keyPEM}, "name", "with-cert", "auth", "cert", "username", "cu")), created("with-cert"))
	if r := add(cascadePost(b, map[string][]byte{"cert": certPEM, "key": otherKeyPEM}, "name", "bad-key", "auth", "cert", "username", "cu")); r.Code != 400 {
		t.Fatalf("create with a key that does not match: %d", r.Code)
	}
	if r := add(cascadePost(b, nil, "name", "bad-pw", "auth", "password", "username", "casc", "password", long)); r.Code != 400 {
		t.Fatalf("create with a password too long: %d", r.Code)
	}

	// Connected: the Status tab asks GetLinkStatus, which answers with the session key.
	connect := func(name string) {
		e.fake.SetLinkState("DEFAULT", name, true, 0)
		e.fake.SetLinkServerCert("DEFAULT", name, srvDER)
	}
	connect("to-milan")
	tabs := []string{"status", "connection", "servercert", "proxy", "advanced", "policy"}
	openAll := func(name string) {
		t.Helper()
		for _, tab := range tabs {
			if r := add(b.get(cascadeURL("/cascades/"+tab, "DEFAULT", name))); r.Code != 200 {
				t.Fatalf("GET %s of %s: %d", tab, name, r.Code)
			}
		}
		add(b.get("/cascades"))
	}
	openAll("to-milan")
	openAll("with-cert")

	// The "use this certificate" flow, and every other save of the tabs.
	save := func(what string, r *httptest.ResponseRecorder, notice string) {
		t.Helper()
		add(r)
		if r.Code != 303 || !strings.Contains(r.Header().Get("Location"), notice) {
			t.Fatalf("%s: %d %s", what, r.Code, r.Header().Get("Location"))
		}
	}
	save("presented", actPost(b, "/cascades/servercert/presented", "name", "to-milan"), "cascades.saved_online")
	save("check", scCheck(b, true, "name", "to-milan"), "cascades.saved_online")
	save("upload", scUpload(b, srvPEM, "name", "to-milan"), "cascades.saved_online")
	save("proxy", proxyPost(b, "name", "to-milan", "proxy_password", proxyPw), "cascades.saved_online")
	save("advanced", advPost(b, "name", "to-milan"), "cascades.saved_online")
	save("policy", polPost(b, "name", "to-milan"), "cascades.saved_online")
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, formRequest(b, "/cascades/connection", connDefaults, nil, "name", "to-milan", "remote_hub", "DEFAULT", "password", pw2))
	save("connection", rec, "cascades.saved_online")
	rec = httptest.NewRecorder()
	e.srv.ServeHTTP(rec, formRequest(b, "/cascades/connection", connDefaults, map[string][]byte{"cert": certPEM, "key": keyPEM},
		"name", "with-cert", "remote_hub", "DEFAULT", "auth", "cert", "username", "cu"))
	save("connection with a certificate", rec, "cascades.saved")
	save("remove", actPost(b, "/cascades/servercert/remove", "name", "to-milan"), "cascades.saved_online")
	// A save the server refuses, and one whose answer is lost.
	fake.RefuseOnce("SetLink", 52)
	add(advPost(b, "name", "to-milan"))
	fake.DropAfter("SetLink")
	add(polPost(b, "name", "to-milan"))
	fake.DropBefore("SetLink")
	add(proxyPost(b, "name", "to-milan", "proxy_password", proxyPw+"x"))

	// Rename, reconnect (the question, then the answer), and the Status tab of
	// the connected cascade again, under its new name.
	save("rename", renamePost(b, "name", "to-milan", "new_name", "to-rome"), "cascades.renamed")
	add(actPost(b, "/cascades/reconnect", "name", "to-rome"))
	save("reconnect", actPost(b, "/cascades/reconnect", "name", "to-rome", "confirm", "yes"), "cascades.reconnected")
	connect("to-rome")
	openAll("to-rome")
	add(actPost(b, "/cascades/delete", "name", "to-rome"))

	hash1, hash2 := softether.HashCascadePassword("casc", pw1), softether.HashCascadePassword("casc", pw2)
	b64 := base64.StdEncoding.EncodeToString
	secrets := []string{
		pw1, pw2, long, proxyPw, proxyPw + "x", keyBody(keyPEM), keyBody(otherKeyPEM),
		string(keyDER), b64(keyDER), string(hash1), string(hash2), b64(hash1), b64(hash2),
		rpctest.LinkSessionKey, b64([]byte(rpctest.LinkSessionKey)),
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
	if n := e.fake.MethodCount("GetLinkStatus"); n == 0 {
		t.Error("GetLinkStatus was never called: the session key was not exercised")
	}
	for _, want := range []string{
		`"msg":"rpc call","method":"CreateLink"`, `"msg":"rpc call","method":"GetLinkStatus"`, `"msg":"rpc call","method":"SetLink"`,
		`"msg":"rpc call","method":"SetLinkOnline"`, `"msg":"rpc call","method":"SetLinkOffline"`, `"msg":"rpc call","method":"RenameLink"`,
		`"msg":"write outcome","outcome":"ok"`, `"msg":"write outcome","outcome":"refused"`, `"msg":"write outcome","outcome":"uncertain"`,
		`"action":"cascade_created"`, `"action":"cascade_saved"`, `"action":"cascade_renamed"`, `"action":"cascade_reconnected"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("debug log lacks %s", want)
		}
	}
}
