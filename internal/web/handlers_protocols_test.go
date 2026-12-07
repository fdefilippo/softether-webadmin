// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"html/template"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

var currentRe = regexp.MustCompile(`<a href="(/[^"]*)"( aria-current="[a-z]+")?>`)

// navCurrent maps each sidebar link of body to its aria-current attribute.
func navCurrent(body string) map[string]string {
	sidebar := body[strings.Index(body, `id="sidebar"`):]
	sidebar = sidebar[:strings.Index(sidebar, "</nav>")]
	got := map[string]string{}
	for _, m := range currentRe.FindAllStringSubmatch(sidebar, -1) {
		got[m[1]] = strings.TrimSpace(m[2])
	}
	return got
}

func TestProtocolsNavPrefix(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/server/protocols")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	if got := navCurrent(r.Body.String())["/server/protocols"]; got != `aria-current="page"` {
		t.Errorf("on /server/protocols: %q", got)
	}
	sess, _ := e.srv.d.Sessions.Get(b.cookies[SessionCookie])
	for _, tc := range []struct{ path, item, want string }{
		{"/server/protocols/etherip", "/server/protocols", `aria-current="true"`},
		{"/server/protocols/wireguard/delete", "/server/protocols", `aria-current="true"`},
		{"/server/listeners/delete", "/server/listeners", `aria-current="true"`},
		{"/server/listeners", "/server/listeners", `aria-current="page"`},
		{"/status", "/dashboard", ""},
	} {
		req := httptest.NewRequest("GET", tc.path, nil)
		req = req.WithContext(withSession(req.Context(), sess))
		w := httptest.NewRecorder()
		e.srv.rnd.Page(w, req, "login", formData{})
		body := w.Body.String()
		links := navCurrent(body)
		if links[tc.item] != tc.want {
			t.Errorf("%s: %s has %q, want %q", tc.path, tc.item, links[tc.item], tc.want)
		}
		if tc.want == `aria-current="true"` {
			if n := strings.Count(strings.Join(mapValues(links), " "), `aria-current="page"`); n != 0 {
				t.Errorf("%s: %d aria-current=page in the menu, want 0", tc.path, n)
			}
		}
		if tc.path == "/status" {
			for item, v := range links {
				if v != "" {
					t.Errorf("%s: %s is marked %q, want no mark", tc.path, item, v)
				}
			}
		}
	}
}

func mapValues(m map[string]string) []string {
	var vs []string
	for _, v := range m {
		vs = append(vs, v)
	}
	return vs
}

// inputTag is the <input ...> tag of the named field.
func inputTag(t *testing.T, body, name string) string {
	t.Helper()
	m := regexp.MustCompile(`<input [^>]*name="` + name + `"[^>]*>`).FindString(body)
	if m == "" {
		t.Fatalf("no input %q in\n%s", name, body)
	}
	return m
}

func fakeSecret(t *testing.T, e *env, name string) string {
	t.Helper()
	_, v, ok := e.fake.ProtoOption("WireGuard", name)
	if !ok || len(v) < 2 {
		t.Fatalf("fake has no %s", name)
	}
	return string(v[:len(v)-1])
}

func TestProtocolsPageReads(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			r := b.get("/server/protocols")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			for _, name := range []string{"openvpn", "sstp", "wireguard"} {
				tag := inputTag(t, body, name)
				if !strings.Contains(tag, " checked") || !strings.Contains(tag, `role="switch"`) || !strings.Contains(tag, `value="1"`) {
					t.Errorf("%s: %s", name, tag)
				}
			}
			for _, name := range []string{"l2tp_ipsec", "l2tp_raw", "etherip"} {
				if tag := inputTag(t, body, name); strings.Contains(tag, " checked") {
					t.Errorf("%s is on: %s", name, tag)
				}
			}
			priv, psk := fakeSecret(t, e, "PrivateKey"), fakeSecret(t, e, "PresharedKey")
			pub, ok := softether.WireGuardPublicKey(priv)
			if !ok {
				t.Fatal("fake private key invalid")
			}
			wantBody(t, r,
				`value="443,992,1194,5555"`,
				`<option value="DEFAULT" selected>`,
				`name="orig_ports" value="443,992,1194,5555"`,
				`name="orig_openvpn" value="1"`, `name="orig_l2tp_ipsec" value="0"`,
				`name="orig_default_hub" value="DEFAULT"`,
				`action="/server/protocols/compat"`, `action="/server/protocols/ipsec"`, `action="/server/protocols/ports"`,
				`href="/server/protocols/etherip"`, `href="/server/protocols/openvpn"`, `href="/server/protocols/wireguard"`,
				b.sessionCSRF(), e.cat.T(lang, "protocols.wg_psk"))
			// html/template escapes "+" in the base64 key, which wantBody does not try.
			if want := "<code>" + strings.ReplaceAll(pub, "+", "&#43;") + "</code>"; !strings.Contains(body, want) {
				t.Errorf("body lacks %q", want)
			}
			if lang == "it" {
				wantBody(t, r, "Chiave pre-condivisa impostata", "Porte UDP")
			} else {
				wantBody(t, r, "Pre-shared key set", "UDP ports")
			}
			wantNoSecret(t, body, priv)
			wantNoSecret(t, body, psk)
			for _, marker := range []string{`value="vpn"`, "orig_psk"} {
				if strings.Contains(body, marker) {
					t.Errorf("body contains %q", marker)
				}
			}
			if tag := inputTag(t, body, "psk"); !strings.Contains(tag, `type="password"`) || !strings.Contains(tag, `value=""`) {
				t.Errorf("psk: %s", tag)
			}
		})
	}
}

// The OpenVPN card offers the client configuration download, only when
// OpenVPN is on (spec §5.1).
func TestProtocolsOpenVPNDownload(t *testing.T) {
	const link = `<a class="btn" href="/server/protocols/openvpn/config.zip">`
	e, b := listenerBrowser(t)
	r := b.get("/server/protocols")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, link+e.tr("openvpn.download")+`</a>`)
	if _, err := e.srv.d.API.SetOpenVpnSstpConfig(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.OpenVpnSstpConfig{EnableOpenVPN: false, EnableSSTP: true}); err != nil {
		t.Fatal(err)
	}
	r = b.get("/server/protocols")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	if strings.Contains(r.Body.String(), "config.zip") {
		t.Error("the download is offered with OpenVPN off")
	}
	wantBody(t, r, `href="/server/protocols/openvpn"`)
}

func TestProtocolsStaleHub(t *testing.T) {
	e, b := listenerBrowser(t)
	cred := rpc.Credential{Password: adminPassword}
	ip := e.fake.IPsec()
	ip.L2TP_DefaultHub = "GONE"
	if _, err := e.srv.d.API.SetIPsecServices(context.Background(), cred, ip); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "it"} {
		b.cookies[LangCookie] = lang
		r := b.get("/server/protocols")
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r,
			`<option value="GONE" selected>`+e.cat.T(lang, "protocols.hub_stale", "GONE"),
			`<option value="DEFAULT">`, `name="orig_default_hub" value="GONE"`)
	}
}

func TestProtocolsPublicKeyUnavailable(t *testing.T) {
	e, b := listenerBrowser(t)
	for name, opt := range map[string]softether.ProtoOption{
		"empty":   softether.NewStringOption("PrivateKey", ""),
		"invalid": softether.NewStringOption("PrivateKey", "not a key"),
	} {
		e.fake.SetProtoOptionsRaw("WireGuard", softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{
			softether.NewBoolOption("Enabled", true), softether.NewStringOption("PresharedKey", ""), opt,
		}))
		r := b.get("/server/protocols")
		if r.Code != 200 {
			t.Fatal(name, r.Code)
		}
		wantBody(t, r, e.tr("protocols.wg_public_na"))
		if strings.Contains(r.Body.String(), "<code>") {
			t.Errorf("%s: a public key is shown", name)
		}
	}
}

func TestProtocolsMalformedWireGuard(t *testing.T) {
	e, b := listenerBrowser(t)
	raw := softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewBoolOption("Enabled", true)})
	raw.Type = nil // parallel arrays of different lengths
	e.fake.SetProtoOptionsRaw("WireGuard", raw)
	r := b.get("/server/protocols")
	if r.Code != 502 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("error.upstream"))
	wantErrorPage(t, r, "/server/protocols")
	if want := `"msg":"rpc reply malformed","method":"GetProtoOptions"`; !strings.Contains(e.audit.String(), want) {
		t.Errorf("log lacks %s\n%s", want, e.audit.String())
	}
}

func TestProtocolsRequiresServerAdmin(t *testing.T) {
	e := configured(t)
	b := e.browser()
	sess := e.srv.d.Sessions.Create(rpc.Credential{Username: "hub", Password: "x"}, "en")
	b.cookies[SessionCookie] = sess.ID
	if r := b.get("/server/protocols"); r.Code != 403 {
		t.Fatal(r.Code)
	}
}

func TestCanonicalPorts(t *testing.T) {
	in := []uint32{5555, 443, 1194}
	if got := canonicalPorts(in); got != "443,1194,5555" {
		t.Fatal(got)
	}
	if in[0] != 5555 {
		t.Fatal("input reordered")
	}
	if got := canonicalPorts(nil); got != "" {
		t.Fatal(got)
	}
}

var textEscape = template.Must(template.New("text").Parse("{{.}}"))

// leaksSecret reports whether body contains secret, raw or escaped the way
// the pages escape it. template.HTMLEscapeString alone is not enough: the
// context-aware escaper of html/template also turns "+" of a base64 key into
// "&#43;", so the secret is also run through a real template.
func leaksSecret(body, secret string) bool {
	var buf strings.Builder
	if err := textEscape.Execute(&buf, secret); err != nil {
		panic(err)
	}
	for _, form := range []string{secret, template.HTMLEscapeString(secret), buf.String()} {
		if strings.Contains(body, form) {
			return true
		}
	}
	return false
}

// wantNoSecret fails if body contains secret in either form. The secret is
// not printed.
func wantNoSecret(t *testing.T, body, secret string) {
	t.Helper()
	if secret == "" {
		t.Fatal("wantNoSecret: an empty secret matches anything")
	}
	if leaksSecret(body, secret) {
		t.Errorf("body contains a secret (%d bytes)", len(secret))
	}
}

func TestLeaksSecret(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"<code>ab+cd</code>", true},
		{"<code>ab&#43;cd</code>", true},
		{"<code>ab cd</code>", false},
	} {
		if got := leaksSecret(tc.body, "ab+cd"); got != tc.want {
			t.Errorf("%q: %v", tc.body, got)
		}
	}
}

// compatForm is a submission of the Compatibilità card: for each switch the
// value now and the one the page was loaded with.
func compatForm(b *browser, openvpn, sstp, wg [2]bool) url.Values {
	f := url.Values{"csrf": {b.sessionCSRF()}}
	for _, v := range []struct {
		name string
		s    [2]bool
	}{{"openvpn", openvpn}, {"sstp", sstp}, {"wireguard", wg}} {
		if v.s[0] {
			f.Set(v.name, "1")
		}
		f.Set("orig_"+v.name, map[bool]string{true: "1", false: "0"}[v.s[1]])
	}
	return f
}

func protoOptionNames(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var p struct {
		Name []string `json:"Name_str"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return p.Name
}

func TestProtocolsCompatSave(t *testing.T) {
	on, off := [2]bool{true, true}, [2]bool{false, true}
	t.Run("sstp off", func(t *testing.T) {
		e, b := listenerBrowser(t)
		r := b.post("/server/protocols/compat", compatForm(b, on, off, on))
		wantRedirect(t, r, "/server/protocols?notice=protocols.saved")
		if e.fake.MethodCount("SetOpenVpnSstpConfig") != 1 || e.fake.MethodCount("SetProtoOptions") != 0 {
			t.Fatalf("calls: %d %d", e.fake.MethodCount("SetOpenVpnSstpConfig"), e.fake.MethodCount("SetProtoOptions"))
		}
		params := string(e.fake.LastParams("SetOpenVpnSstpConfig"))
		if !strings.Contains(params, `"EnableOpenVPN_bool":true`) || !strings.Contains(params, `"EnableSSTP_bool":false`) {
			t.Fatal(params)
		}
		wantBody(t, b.get("/server/protocols?notice=protocols.saved"), e.tr("protocols.saved"))
		for _, want := range []string{`"action":"protocols_changed"`, `"method":"SetOpenVpnSstpConfig"`, `"result":"ok"`} {
			if !strings.Contains(e.audit.String(), want) {
				t.Errorf("audit lacks %s:\n%s", want, e.audit.String())
			}
		}
	})
	t.Run("wireguard off", func(t *testing.T) {
		e, b := listenerBrowser(t)
		priv, psk := fakeSecret(t, e, "PrivateKey"), fakeSecret(t, e, "PresharedKey")
		r := b.post("/server/protocols/compat", compatForm(b, on, on, off))
		wantRedirect(t, r, "/server/protocols?notice=protocols.saved")
		if e.fake.MethodCount("SetOpenVpnSstpConfig") != 0 || e.fake.MethodCount("SetProtoOptions") != 1 {
			t.Fatalf("calls: %d %d", e.fake.MethodCount("SetOpenVpnSstpConfig"), e.fake.MethodCount("SetProtoOptions"))
		}
		if names := protoOptionNames(t, e.fake.LastParams("SetProtoOptions")); len(names) != 1 || names[0] != "Enabled" {
			t.Fatalf("options sent: %v", names)
		}
		if _, v, _ := e.fake.ProtoOption("WireGuard", "Enabled"); len(v) != 1 || v[0] != 0 {
			t.Fatalf("Enabled = %v", v)
		}
		if !strings.Contains(e.audit.String(), `"method":"SetProtoOptions"`) {
			t.Error("no audit for SetProtoOptions")
		}
		wantNoSecret(t, e.audit.String(), priv)
		wantNoSecret(t, e.audit.String(), psk)
		wantNoSecret(t, string(e.fake.LastParams("SetProtoOptions")), priv)
	})
	t.Run("both, one audit event each", func(t *testing.T) {
		e, b := listenerBrowser(t)
		r := b.post("/server/protocols/compat", compatForm(b, [2]bool{false, true}, on, off))
		wantRedirect(t, r, "/server/protocols?notice=protocols.saved")
		if n := strings.Count(e.audit.String(), `"action":"protocols_changed"`); n != 2 {
			t.Fatalf("%d audit events:\n%s", n, e.audit.String())
		}
	})
	t.Run("nothing changed", func(t *testing.T) {
		e, b := listenerBrowser(t)
		r := b.post("/server/protocols/compat", compatForm(b, on, on, on))
		wantRedirect(t, r, "/server/protocols?notice=protocols.unchanged")
		if e.fake.MethodCount("SetOpenVpnSstpConfig")+e.fake.MethodCount("SetProtoOptions") != 0 {
			t.Fatal("a write was made")
		}
		wantBody(t, b.get("/server/protocols?notice=protocols.unchanged"), e.tr("protocols.unchanged"))
	})
	t.Run("malformed form", func(t *testing.T) {
		e, b := listenerBrowser(t)
		f := compatForm(b, on, on, on)
		f.Del("orig_sstp")
		if r := b.post("/server/protocols/compat", f); r.Code != 400 {
			t.Fatal(r.Code)
		}
		f = compatForm(b, on, on, on)
		f.Add("openvpn", "1")
		if r := b.post("/server/protocols/compat", f); r.Code != 400 {
			t.Fatal(r.Code)
		}
		if e.fake.MethodCount("SetOpenVpnSstpConfig")+e.fake.MethodCount("SetProtoOptions") != 0 {
			t.Fatal("a write was made")
		}
	})
}

func TestProtocolsCompatConflict(t *testing.T) {
	ctx := context.Background()
	cred := rpc.Credential{Password: adminPassword}
	on, off := [2]bool{true, true}, [2]bool{false, true}
	// The form was loaded with everything on; meanwhile the server turned
	// SSTP off (and OpenVPN stays on).
	t.Run("changed field changed on the server", func(t *testing.T) {
		e, b := listenerBrowser(t)
		if _, err := e.srv.d.API.SetOpenVpnSstpConfig(ctx, cred, rpcapi.OpenVpnSstpConfig{EnableOpenVPN: true, EnableSSTP: false}); err != nil {
			t.Fatal(err)
		}
		before := e.fake.MethodCount("SetOpenVpnSstpConfig")
		r := b.post("/server/protocols/compat", compatForm(b, on, off, on))
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, `<div class="alert danger" role="alert">`, e.tr("protocols.conflict"), `name="orig_sstp" value="0"`)
		if e.fake.MethodCount("SetOpenVpnSstpConfig") != before || e.fake.MethodCount("SetProtoOptions") != 0 {
			t.Fatal("a write was made")
		}
	})
	t.Run("changed WireGuard, changed on the server", func(t *testing.T) {
		e, b := listenerBrowser(t)
		opt := softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewBoolOption("Enabled", false)})
		if _, err := e.srv.d.API.SetProtoOptions(ctx, cred, opt); err != nil {
			t.Fatal(err)
		}
		r := b.post("/server/protocols/compat", compatForm(b, on, on, off))
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		if e.fake.MethodCount("SetOpenVpnSstpConfig") != 0 {
			t.Fatal("OpenVPN was written although the form conflicts")
		}
	})
	t.Run("untouched field changed on the server is kept", func(t *testing.T) {
		e, b := listenerBrowser(t)
		// The server turned OpenVPN off; this form only switches SSTP off.
		if _, err := e.srv.d.API.SetOpenVpnSstpConfig(ctx, cred, rpcapi.OpenVpnSstpConfig{EnableOpenVPN: false, EnableSSTP: true}); err != nil {
			t.Fatal(err)
		}
		r := b.post("/server/protocols/compat", compatForm(b, on, off, on))
		wantRedirect(t, r, "/server/protocols?notice=protocols.saved")
		params := string(e.fake.LastParams("SetOpenVpnSstpConfig"))
		if !strings.Contains(params, `"EnableOpenVPN_bool":false`) || !strings.Contains(params, `"EnableSSTP_bool":false`) {
			t.Fatalf("the reread OpenVPN value was not kept: %s", params)
		}
	})
}

func TestProtocolsCompatPartial(t *testing.T) {
	on, off := [2]bool{true, true}, [2]bool{false, true}
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.RefuseOnce("SetProtoOptions", 52)
			r := b.post("/server/protocols/compat", compatForm(b, on, off, off))
			if r.Code != 502 {
				t.Fatal(r.Code)
			}
			wantErrorPage(t, r, "/server/protocols")
			wantBody(t, r, e.cat.T(lang, "protocols.partial"), e.cat.T(lang, "error.api", 52), softetherErrorText(lang, 52))
			if cfg, err := e.srv.d.API.GetOpenVpnSstpConfig(context.Background(), rpc.Credential{Password: adminPassword}); err != nil || cfg.EnableSSTP {
				t.Fatalf("SSTP on the server: %+v %v", cfg, err)
			}
			for _, want := range []string{`"method":"SetOpenVpnSstpConfig"`, `"method":"SetProtoOptions"`, `"result":"ok"`, `"result":"refused"`} {
				if !strings.Contains(e.audit.String(), want) {
					t.Errorf("audit lacks %s", want)
				}
			}
			if n := strings.Count(e.audit.String(), `"action":"protocols_changed"`); n != 2 {
				t.Errorf("%d audit events", n)
			}
		})
	}
	t.Run("unknown code", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("SetProtoOptions", 9999)
		r := b.post("/server/protocols/compat", compatForm(b, on, off, off))
		if r.Code != 502 {
			t.Fatal(r.Code)
		}
		if softetherErrorText("en", 9999) != "" {
			t.Fatal("9999 has a text: pick another unknown code")
		}
		wantErrorPage(t, r, "/server/protocols")
		wantBody(t, r, e.tr("protocols.partial"), e.tr("error.api", 9999))
	})
	for _, lang := range []string{"en", "it"} {
		t.Run("uncertain second call "+lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			e.fake.DropAfter("SetProtoOptions")
			r := b.post("/server/protocols/compat", compatForm(b, on, off, off))
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, e.cat.T(lang, "write.uncertain"), `<pre class="fp">`+template.HTMLEscapeString(e.cat.T(lang, "protocols.partial_uncertain")))
			if strings.Contains(r.Body.String(), e.cat.T(lang, "protocols.partial")) {
				t.Error("the uncertain page says WireGuard was not applied")
			}
			if e.fake.MethodCount("SetProtoOptions") != 1 {
				t.Fatal("retry")
			}
		})
	}
}

func TestProtocolsCompatUncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.StopAfter("SetOpenVpnSstpConfig")
	r := b.post("/server/protocols/compat", compatForm(b, [2]bool{true, true}, [2]bool{false, true}, [2]bool{true, true}))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("write.uncertain"), e.tr("write.uncertain_unreadable"))
	if e.fake.MethodCount("SetOpenVpnSstpConfig") != 1 || e.fake.MethodCount("SetProtoOptions") != 0 {
		t.Fatal("retry or second call")
	}
	for _, want := range []string{`"action":"protocols_changed"`, `"result":"uncertain"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func portsForm(b *browser, ports, orig string) url.Values {
	return url.Values{"csrf": {b.sessionCSRF()}, "ports": {ports}, "orig_ports": {orig}}
}

func TestProtocolsPortsSave(t *testing.T) {
	const orig = "443,992,1194,5555"
	t.Run("one port", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/protocols/ports", portsForm(b, "1194", orig)), "/server/protocols?notice=protocols.saved")
		if got := e.fake.PortsUDP(); len(got) != 1 || got[0] != 1194 {
			t.Fatal(got)
		}
		for _, want := range []string{`"action":"udp_ports_changed"`, `"method":"SetPortsUDP"`, `"result":"ok"`} {
			if !strings.Contains(e.audit.String(), want) {
				t.Errorf("audit lacks %s", want)
			}
		}
		if strings.Contains(e.audit.String(), "1194") {
			t.Error("a port value is in the audit")
		}
	})
	t.Run("empty list is sent as [] never null", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/protocols/ports", portsForm(b, "", orig)), "/server/protocols?notice=protocols.saved")
		params := string(e.fake.LastParams("SetPortsUDP"))
		if !strings.Contains(params, `"Ports_u32":[]`) || strings.Contains(params, "null") {
			t.Fatal(params)
		}
		if len(e.fake.PortsUDP()) != 0 {
			t.Fatal(e.fake.PortsUDP())
		}
		// The empty list reads back and shows as an empty field.
		r := b.get("/server/protocols")
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, `name="orig_ports" value=""`)
	})
	t.Run("sorted", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/protocols/ports", portsForm(b, "5555 1194", orig)), "/server/protocols?notice=protocols.saved")
		if got := e.fake.PortsUDP(); len(got) != 2 || got[0] != 1194 || got[1] != 5555 {
			t.Fatal(got)
		}
	})
	t.Run("same list is not written", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/protocols/ports", portsForm(b, "5555, 1194 992 443", orig)), "/server/protocols?notice=protocols.unchanged")
		if e.fake.MethodCount("SetPortsUDP") != 0 {
			t.Fatal("a write was made")
		}
	})
	for _, lang := range []string{"en", "it"} {
		for _, tc := range []struct{ in, key string }{
			{"70000", "protocols.ports_bad"}, {"a", "protocols.ports_bad"}, {"1194,1194", "protocols.ports_duplicate"},
		} {
			t.Run(lang+" "+tc.in, func(t *testing.T) {
				e, b := listenerBrowser(t)
				b.cookies[LangCookie] = lang
				r := b.post("/server/protocols/ports", portsForm(b, tc.in, orig))
				if r.Code != 400 {
					t.Fatal(r.Code)
				}
				wantFieldError(t, r, "ports", e.cat.T(lang, tc.key))
				wantBody(t, r, `value="`+tc.in+`"`, `name="orig_ports" value="`+orig+`"`)
				if e.fake.MethodCount("SetPortsUDP") != 0 {
					t.Fatal("a write was made")
				}
			})
		}
	}
	t.Run("too long is not shown again", func(t *testing.T) {
		e, b := listenerBrowser(t)
		long := strings.Repeat("9", 300)
		r := b.post("/server/protocols/ports", portsForm(b, long, orig))
		if r.Code != 400 {
			t.Fatal(r.Code)
		}
		wantFieldError(t, r, "ports", e.tr("protocols.ports_bad"))
		if strings.Contains(r.Body.String(), long) {
			t.Error("the long input is shown again")
		}
	})
	t.Run("malformed form", func(t *testing.T) {
		_, b := listenerBrowser(t)
		f := portsForm(b, "1194", orig)
		f.Del("orig_ports")
		if r := b.post("/server/protocols/ports", f); r.Code != 400 {
			t.Fatal(r.Code)
		}
		f = portsForm(b, "1194", orig)
		f.Add("ports", "5555")
		if r := b.post("/server/protocols/ports", f); r.Code != 400 {
			t.Fatal(r.Code)
		}
	})
}

func TestProtocolsPortsConflict(t *testing.T) {
	const orig = "443,992,1194,5555"
	e, b := listenerBrowser(t)
	form := portsForm(b, "1194", orig)
	wantRedirect(t, b.post("/server/protocols/ports", form), "/server/protocols?notice=protocols.saved")
	// The same, stale form again, with a different value.
	form.Set("ports", "8000")
	r := b.post("/server/protocols/ports", form)
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `<div class="alert danger" role="alert">`, e.tr("protocols.ports_conflict", "1194"), `name="orig_ports" value="1194"`)
	if e.fake.MethodCount("SetPortsUDP") != 1 {
		t.Fatalf("%d writes", e.fake.MethodCount("SetPortsUDP"))
	}
	if got := e.fake.PortsUDP(); len(got) != 1 || got[0] != 1194 {
		t.Fatal(got)
	}
	// A typed value is not carried over a conflict: the page shows the server's.
	if strings.Contains(r.Body.String(), `value="8000"`) {
		t.Error("stale input shown")
	}
}

func TestProtocolsPortsUncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.StopAfter("SetPortsUDP")
	r := b.post("/server/protocols/ports", portsForm(b, "1194", "443,992,1194,5555"))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("write.uncertain"))
	if e.fake.MethodCount("SetPortsUDP") != 1 || !strings.Contains(e.audit.String(), `"action":"udp_ports_changed"`) {
		t.Fatal("retry or audit")
	}
	// The connection drops after the write is applied: the reread works and
	// the page says what the ports are now.
	for _, tc := range []struct{ name, ports, shown string }{{"one port", "1194", "1194"}, {"empty", "", ""}} {
		t.Run("reconciled, "+tc.name, func(t *testing.T) {
			for _, lang := range []string{"en", "it"} {
				e, b := listenerBrowser(t)
				b.cookies[LangCookie] = lang
				e.fake.DropAfter("SetPortsUDP")
				r := b.post("/server/protocols/ports", portsForm(b, tc.ports, "443,992,1194,5555"))
				if r.Code != 200 {
					t.Fatal(r.Code)
				}
				shown := tc.shown
				if shown == "" {
					shown = e.cat.T(lang, "protocols.ports_none")
				}
				wantBody(t, r, e.cat.T(lang, "write.uncertain"), e.cat.T(lang, "protocols.ports_current", shown))
				if e.fake.MethodCount("SetPortsUDP") != 1 {
					t.Fatal("retry")
				}
			}
		})
	}
}

// ipsecForm builds the IPsec form: each switch is {on, original}.
func ipsecForm(b *browser, ipsec, raw, eip [2]bool, hub, origHub, psk string) url.Values {
	f := url.Values{"csrf": {b.sessionCSRF()}, "psk": {psk}, "default_hub": {hub}, "orig_default_hub": {origHub}}
	for _, v := range []struct {
		name string
		s    [2]bool
	}{{"l2tp_ipsec", ipsec}, {"l2tp_raw", raw}, {"etherip", eip}} {
		if v.s[0] {
			f.Set(v.name, "1")
		}
		f.Set("orig_"+v.name, map[bool]string{true: "1", false: "0"}[v.s[1]])
	}
	return f
}

func TestProtocolsIPsecSave(t *testing.T) {
	e, b := listenerBrowser(t)
	off, on := [2]bool{false, false}, [2]bool{true, false}
	wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, on, off, off, "DEFAULT", "DEFAULT", "nuova")), "/server/protocols?notice=protocols.saved")
	if ip := e.fake.IPsec(); !ip.L2TP_IPsec || ip.L2TP_Raw || ip.EtherIP_IPsec || ip.IPsec_Secret != "nuova" || ip.L2TP_DefaultHub != "DEFAULT" {
		t.Fatalf("%+v", ip)
	}
	// Only L2TP raw changes, with an empty key: the key just read is sent back.
	wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, [2]bool{true, true}, on, off, "DEFAULT", "DEFAULT", "")), "/server/protocols?notice=protocols.saved")
	if ip := e.fake.IPsec(); !ip.L2TP_IPsec || !ip.L2TP_Raw || ip.IPsec_Secret != "nuova" {
		t.Fatalf("%+v", ip)
	}
	// A switch left alone keeps the value read under the lock.
	cred := rpc.Credential{Password: adminPassword}
	ip := e.fake.IPsec()
	ip.EtherIP_IPsec = true
	if _, err := e.srv.d.API.SetIPsecServices(context.Background(), cred, ip); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, [2]bool{true, true}, [2]bool{false, true}, off, "DEFAULT", "DEFAULT", "")), "/server/protocols?notice=protocols.saved")
	if ip := e.fake.IPsec(); !ip.EtherIP_IPsec || ip.L2TP_Raw {
		t.Fatalf("%+v", ip)
	}
	t.Run("default Hub", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs("DEFAULT", "OTHER")
		wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "OTHER", "DEFAULT", "")), "/server/protocols?notice=protocols.saved")
		if ip := e.fake.IPsec(); ip.L2TP_DefaultHub != "OTHER" || ip.IPsec_Secret != "vpn" {
			t.Fatalf("%+v", ip)
		}
		if !strings.Contains(e.audit.String(), `"hub":"OTHER"`) {
			t.Errorf("audit lacks the Hub: %s", e.audit.String())
		}
	})
	t.Run("nothing changed", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "DEFAULT", "DEFAULT", "")), "/server/protocols?notice=protocols.unchanged")
		if e.fake.MethodCount("SetIPsecServices") != 0 {
			t.Fatal("a write was made")
		}
	})
	t.Run("malformed form", func(t *testing.T) {
		_, b := listenerBrowser(t)
		for name, mutate := range map[string]func(url.Values){
			"no orig switch": func(f url.Values) { f.Del("orig_etherip") },
			"odd orig":       func(f url.Values) { f.Set("orig_l2tp_raw", "yes") },
			"no orig hub":    func(f url.Values) { f.Del("orig_default_hub") },
			"two hubs":       func(f url.Values) { f.Add("default_hub", "X") },
			"two keys":       func(f url.Values) { f.Add("psk", "x") },
			"control orig":   func(f url.Values) { f.Set("orig_default_hub", "A\x01") },
			"long orig":      func(f url.Values) { f.Set("orig_default_hub", strings.Repeat("a", 512)) },
		} {
			f := ipsecForm(b, off, off, off, "DEFAULT", "DEFAULT", "")
			mutate(f)
			if r := b.post("/server/protocols/ipsec", f); r.Code != 400 {
				t.Errorf("%s: %d", name, r.Code)
			}
		}
	})
}

func TestProtocolsIPsecSecretNotEchoed(t *testing.T) {
	const secret = "SegretoX1"
	off := [2]bool{false, false}
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			r := b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "NOPE", "DEFAULT", secret))
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, "default_hub", e.cat.T(lang, "protocols.hub_unknown"))
			wantNoSecret(t, r.Body.String(), secret)
			if tag := inputTag(t, r.Body.String(), "psk"); !strings.Contains(tag, `value=""`) {
				t.Errorf("psk: %s", tag)
			}
			if e.fake.MethodCount("SetIPsecServices") != 0 {
				t.Fatal("a write was made")
			}
		})
	}
}

// The pre-shared key on the server is not in the page: not on a GET, not on
// a page shown again after a field error, not on a conflict page.
func TestProtocolsIPsecServerSecretNotShown(t *testing.T) {
	const secret = "Srv-IPsec+Secret/42"
	e, b := listenerBrowser(t)
	ip := e.fake.IPsec()
	ip.IPsec_Secret = secret
	if _, err := e.srv.d.API.SetIPsecServices(context.Background(), rpc.Credential{Password: adminPassword}, ip); err != nil {
		t.Fatal(err)
	}
	if e.fake.IPsec().IPsec_Secret != secret {
		t.Fatal("the fake did not take the secret")
	}
	off, on := [2]bool{false, false}, [2]bool{true, false}
	r := b.get("/server/protocols")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantNoSecret(t, r.Body.String(), secret)
	r = b.post("/server/protocols/ipsec", ipsecForm(b, on, off, off, "NOPE", "DEFAULT", ""))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantNoSecret(t, r.Body.String(), secret)
	// The form says L2TP over IPsec was on: the server has it off.
	r = b.post("/server/protocols/ipsec", ipsecForm(b, [2]bool{false, true}, off, off, "DEFAULT", "DEFAULT", ""))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	wantNoSecret(t, r.Body.String(), secret)
	if e.fake.IPsec().IPsec_Secret != secret {
		t.Fatal("the secret changed")
	}
}

func TestProtocolsIPsecPSKInvalid(t *testing.T) {
	off := [2]bool{false, false}
	long := strings.Repeat("k", 512)
	for name, psk := range map[string]string{
		"too long": long, "newline": "ab\ncd", "NUL": "ab\x00cd", "DEL": "ab\x7fcd", "tab": "ab\tcd",
	} {
		t.Run(name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			r := b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "DEFAULT", "DEFAULT", psk))
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, "psk", e.tr("protocols.psk_bad"))
			wantNoSecret(t, r.Body.String(), psk)
			if e.fake.MethodCount("SetIPsecServices") != 0 {
				t.Fatal("a write was made")
			}
		})
	}
	t.Run("511 bytes", func(t *testing.T) {
		e, b := listenerBrowser(t)
		psk := long[:511]
		wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "DEFAULT", "DEFAULT", psk)), "/server/protocols?notice=protocols.saved")
		if e.fake.IPsec().IPsec_Secret != psk {
			t.Fatal("not saved")
		}
	})
}

func TestProtocolsIPsecStaleHubKept(t *testing.T) {
	e, b := listenerBrowser(t)
	cred := rpc.Credential{Password: adminPassword}
	ip := e.fake.IPsec()
	ip.L2TP_DefaultHub = "GONE"
	if _, err := e.srv.d.API.SetIPsecServices(context.Background(), cred, ip); err != nil {
		t.Fatal(err)
	}
	off := [2]bool{false, false}
	wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, off, [2]bool{true, false}, off, "GONE", "GONE", "")), "/server/protocols?notice=protocols.saved")
	if ip := e.fake.IPsec(); ip.L2TP_DefaultHub != "GONE" || !ip.L2TP_Raw {
		t.Fatalf("%+v", ip)
	}
}

func TestProtocolsIPsecConflict(t *testing.T) {
	cred := rpc.Credential{Password: adminPassword}
	off, on := [2]bool{false, false}, [2]bool{true, false}
	t.Run("switch", func(t *testing.T) {
		e, b := listenerBrowser(t)
		ip := e.fake.IPsec()
		ip.L2TP_IPsec = true
		if _, err := e.srv.d.API.SetIPsecServices(context.Background(), cred, ip); err != nil {
			t.Fatal(err)
		}
		before := e.fake.MethodCount("SetIPsecServices")
		r := b.post("/server/protocols/ipsec", ipsecForm(b, on, off, off, "DEFAULT", "DEFAULT", "nuova"))
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, `<div class="alert danger" role="alert">`, e.tr("protocols.ipsec_conflict"), `name="orig_l2tp_ipsec" value="1"`)
		wantNoSecret(t, r.Body.String(), "nuova")
		if e.fake.MethodCount("SetIPsecServices") != before || e.fake.IPsec().IPsec_Secret != "vpn" {
			t.Fatal("a write was made")
		}
	})
	t.Run("default Hub", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs("DEFAULT", "OTHER", "THIRD")
		ip := e.fake.IPsec()
		ip.L2TP_DefaultHub = "OTHER"
		if _, err := e.srv.d.API.SetIPsecServices(context.Background(), cred, ip); err != nil {
			t.Fatal(err)
		}
		before := e.fake.MethodCount("SetIPsecServices")
		r := b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "THIRD", "DEFAULT", ""))
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, `name="orig_default_hub" value="OTHER"`)
		if e.fake.MethodCount("SetIPsecServices") != before {
			t.Fatal("a write was made")
		}
	})
	t.Run("untouched switch changed on the server is not a conflict", func(t *testing.T) {
		e, b := listenerBrowser(t)
		ip := e.fake.IPsec()
		ip.L2TP_IPsec = true
		if _, err := e.srv.d.API.SetIPsecServices(context.Background(), cred, ip); err != nil {
			t.Fatal(err)
		}
		wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, off, on, off, "DEFAULT", "DEFAULT", "")), "/server/protocols?notice=protocols.saved")
		if ip := e.fake.IPsec(); !ip.L2TP_IPsec || !ip.L2TP_Raw {
			t.Fatalf("%+v", ip)
		}
	})
	t.Run("a 400 keeps the submitted original", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs("DEFAULT", "OTHER")
		ip := e.fake.IPsec()
		ip.L2TP_IPsec = true
		if _, err := e.srv.d.API.SetIPsecServices(context.Background(), cred, ip); err != nil {
			t.Fatal(err)
		}
		r := b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "NOPE", "DEFAULT", ""))
		if r.Code != 400 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, `name="orig_l2tp_ipsec" value="0"`, `name="orig_default_hub" value="DEFAULT"`,
			`<option value="NOPE" selected>`+e.tr("protocols.hub_stale", "NOPE")+`</option>`)
		// The switches show what was submitted, not what was reread.
		if tag := inputTag(t, r.Body.String(), "l2tp_ipsec"); strings.Contains(tag, " checked") {
			t.Errorf("l2tp_ipsec shows the reread value: %s", tag)
		}
		// The corrected form, with the original it carried, meets the change.
		r = b.post("/server/protocols/ipsec", ipsecForm(b, on, off, off, "OTHER", "DEFAULT", ""))
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		if e.fake.IPsec().L2TP_DefaultHub != "DEFAULT" {
			t.Fatal("a write was made")
		}
	})
}

// After a field error the IPsec card shows the switches and the Hub as
// submitted, with the submitted originals: correcting the Hub and saving
// again keeps the switch the user turned on.
func TestProtocolsIPsecFieldErrorKeepsInput(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "OTHER")
	off, on := [2]bool{false, false}, [2]bool{true, false}
	r := b.post("/server/protocols/ipsec", ipsecForm(b, off, on, off, "NOPE", "DEFAULT", ""))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	body := r.Body.String()
	wantFieldError(t, r, "default_hub", e.tr("protocols.hub_unknown"))
	if tag := inputTag(t, body, "l2tp_raw"); !strings.Contains(tag, " checked") {
		t.Errorf("l2tp_raw: %s", tag)
	}
	for _, name := range []string{"l2tp_ipsec", "etherip"} {
		if tag := inputTag(t, body, name); strings.Contains(tag, " checked") {
			t.Errorf("%s: %s", name, tag)
		}
	}
	wantBody(t, r, `name="orig_l2tp_raw" value="0"`, `name="orig_default_hub" value="DEFAULT"`,
		`<option value="NOPE" selected>`+e.tr("protocols.hub_stale", "NOPE")+`</option>`,
		`<option value="DEFAULT">DEFAULT</option>`, `<option value="OTHER">OTHER</option>`)
	if e.fake.MethodCount("SetIPsecServices") != 0 {
		t.Fatal("a write was made")
	}
	wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, off, on, off, "OTHER", "DEFAULT", "")), "/server/protocols?notice=protocols.saved")
	if ip := e.fake.IPsec(); !ip.L2TP_Raw || ip.L2TP_IPsec || ip.L2TP_DefaultHub != "OTHER" {
		t.Fatalf("%+v", ip)
	}
	t.Run("malformed Hub is not shown again", func(t *testing.T) {
		_, b := listenerBrowser(t)
		r := b.post("/server/protocols/ipsec", ipsecForm(b, off, off, off, "BAD\x01HUB", "DEFAULT", ""))
		if r.Code != 400 {
			t.Fatal(r.Code)
		}
		if strings.Contains(r.Body.String(), "BAD") {
			t.Error("the malformed Hub is shown again")
		}
		wantBody(t, r, `<option value="DEFAULT" selected>DEFAULT</option>`)
	})
}

func TestProtocolsIPsecAudit(t *testing.T) {
	e, b := listenerBrowser(t)
	off, on := [2]bool{false, false}, [2]bool{true, false}
	wantRedirect(t, b.post("/server/protocols/ipsec", ipsecForm(b, on, off, off, "DEFAULT", "DEFAULT", "SegretoX1")), "/server/protocols?notice=protocols.saved")
	for _, want := range []string{`"action":"ipsec_changed"`, `"method":"SetIPsecServices"`, `"result":"ok"`, `"hub":"DEFAULT"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	wantNoSecret(t, e.audit.String(), "SegretoX1")
}

func TestProtocolsIPsecUncertain(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.StopAfter("SetIPsecServices")
	off, on := [2]bool{false, false}, [2]bool{true, false}
	r := b.post("/server/protocols/ipsec", ipsecForm(b, on, off, off, "DEFAULT", "DEFAULT", "SegretoX1"))
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("write.uncertain"))
	wantNoSecret(t, r.Body.String(), "SegretoX1")
	if e.fake.MethodCount("SetIPsecServices") != 1 || !strings.Contains(e.audit.String(), `"action":"ipsec_changed"`) {
		t.Fatal("retry or audit")
	}
}

func TestProtocolsIPsecRefused(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.RefuseOnce("SetIPsecServices", 38)
	off, on := [2]bool{false, false}, [2]bool{true, false}
	r := b.post("/server/protocols/ipsec", ipsecForm(b, on, off, off, "DEFAULT", "DEFAULT", ""))
	if r.Code == 200 || r.Code == 303 {
		t.Fatal(r.Code)
	}
	if !strings.Contains(e.audit.String(), `"result":"refused"`) || e.fake.IPsec().L2TP_IPsec {
		t.Fatal("audit or state")
	}
}

func TestProtocolsPortsKeepsSubmittedOrig(t *testing.T) {
	const orig = "443,992,1194,5555"
	e, b := listenerBrowser(t)
	if _, err := e.srv.d.API.SetPortsUDP(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.UDPPorts{Ports: []uint32{8000}}); err != nil {
		t.Fatal(err)
	}
	r := b.post("/server/protocols/ports", portsForm(b, "70000", orig))
	if r.Code != 400 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, `name="orig_ports" value="`+orig+`"`)
	r = b.post("/server/protocols/ports", portsForm(b, "1194", orig))
	if r.Code != 409 {
		t.Fatal(r.Code)
	}
	if got := e.fake.PortsUDP(); len(got) != 1 || got[0] != 8000 {
		t.Fatal(got)
	}
	t.Run("malformed orig", func(t *testing.T) {
		for _, bad := range []string{"a", "1194\n", strings.Repeat("1,", 200)} {
			if r := b.post("/server/protocols/ports", portsForm(b, "1194", bad)); r.Code != 400 {
				t.Errorf("%q: %d", bad, r.Code)
			}
		}
	})
}
