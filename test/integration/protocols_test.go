// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// The protocols tests keep values out of their failure messages: the server
// holds pre-shared keys, a WireGuard private key and EtherIP passwords. They
// name keys, options and fields only.

// TestRealProtocolsPreserveFields is the field-preservation check of design
// 5.5 for the protocol methods, against the real server. Each Get/Set pair is
// checked at three levels (see TestRealSetMethodsPreserveFields):
//
//  1. raw JSON: Get, Set with the map exactly as read, Get again; identical;
//  2. type coverage: every key the server returns is a JSON tag of the rpcapi
//     type;
//  3. typed round trip, compared with reflect.DeepEqual.
func TestRealProtocolsPreserveFields(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	d := newDaemon(t, apiURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	client := rpc.NewClient(apiURL, d.pins, false)
	api := rpcapi.New(client)
	cred := rpc.Credential{Password: adminPassword}

	call := func(method string, params any) map[string]any {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out := map[string]any{}
		if err := client.Call(ctx, cred, method, params, &out); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return out
	}
	proto := func(name string) func(*testing.T) bool {
		get := func(ctx context.Context, c rpc.Credential) (rpcapi.ProtoOptions, error) {
			return api.GetProtoOptions(ctx, c, rpcapi.ProtoOptions{Protocol: name})
		}
		set := func(ctx context.Context, c rpc.Credential, v rpcapi.ProtoOptions) (rpcapi.ProtoOptions, error) {
			// The request names the protocol; the answer need not echo it.
			v.Protocol = name
			return api.SetProtoOptions(ctx, c, v)
		}
		return func(t *testing.T) bool { return typedRoundTrip(t, cred, get, set) }
	}

	type pair struct {
		name     string
		get, set string
		getArg   func() any                      // the request of the Get, nil for none
		setArg   func(before map[string]any) any // the request of the Set, the Get answer when nil
		typ      reflect.Type
		typed    func(t *testing.T) bool
	}
	cases := []pair{
		{
			name: "ipsec", get: "GetIPsecServices", set: "SetIPsecServices", typ: reflect.TypeOf(rpcapi.IPsecServices{}),
			typed: func(t *testing.T) bool { return typedRoundTrip(t, cred, api.GetIPsecServices, api.SetIPsecServices) },
		},
		{
			name: "openvpn-sstp-config", get: "GetOpenVpnSstpConfig", set: "SetOpenVpnSstpConfig", typ: reflect.TypeOf(rpcapi.OpenVpnSstpConfig{}),
			typed: func(t *testing.T) bool {
				return typedRoundTrip(t, cred, api.GetOpenVpnSstpConfig, api.SetOpenVpnSstpConfig)
			},
		},
		{
			name: "ports-udp", get: "GetPortsUDP", set: "SetPortsUDP", typ: reflect.TypeOf(rpcapi.UDPPorts{}),
			typed: func(t *testing.T) bool { return typedRoundTrip(t, cred, api.GetPortsUDP, api.SetPortsUDP) },
		},
	}
	for _, p := range []string{"OpenVPN", "SSTP", "WireGuard"} {
		cases = append(cases, pair{
			name: "proto-" + p, get: "GetProtoOptions", set: "SetProtoOptions", typ: reflect.TypeOf(rpcapi.ProtoOptions{}),
			getArg: func() any { return map[string]any{"Protocol_str": p} },
			setArg: func(before map[string]any) any {
				// SetProtoOptions names the protocol; the Get answer may not.
				req := map[string]any{"Protocol_str": p}
				for k, v := range before {
					req[k] = v
				}
				return req
			},
			typed: proto(p),
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var arg any
			if tc.getArg != nil {
				arg = tc.getArg()
			}
			before := call(tc.get, arg)
			keys := make([]string, 0, len(before))
			for key := range before {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			t.Logf("%s returns keys %v", tc.get, keys)

			setArg := any(before)
			if tc.setArg != nil {
				setArg = tc.setArg(before)
			}
			setResult := call(tc.set, setArg)
			after := call(tc.get, arg)
			if diff := differingKeys(before, after); len(diff) > 0 {
				t.Errorf("%s then %s changed keys %v", tc.set, tc.get, diff)
			}

			if missing := missingKeys(before, tc.typ); len(missing) > 0 {
				t.Errorf("%s returned keys absent from rpcapi.%s: %v; add them to internal/rpcapi/gen/extra.json and run go generate ./...", tc.get, tc.typ.Name(), missing)
			}
			if missing := missingKeys(setResult, tc.typ); len(missing) > 0 {
				t.Errorf("%s answered with keys absent from rpcapi.%s: %v; add them to internal/rpcapi/gen/extra.json and run go generate ./...", tc.set, tc.typ.Name(), missing)
			}

			if !tc.typed(t) {
				t.Errorf("typed %s then %s changed the value (fields differ)", tc.set, tc.get)
			}
		})
	}
}

// --- helpers of TestRealProtocolPages -----------------------------------

var (
	formRe    = regexp.MustCompile(`(?s)<form [^>]*>.*?</form>`)
	inputRe   = regexp.MustCompile(`<input [^>]*>`)
	selectRe  = regexp.MustCompile(`(?s)<select [^>]*name="([^"]*)"[^>]*>(.*?)</select>`)
	optionRe  = regexp.MustCompile(`<option value="([^"]*)"([^>]*)>`)
	textRe    = regexp.MustCompile(`(?s)<textarea [^>]*name="([^"]*)"[^>]*>(.*?)</textarea>`)
	attrRe    = regexp.MustCompile(`([a-z-]+)="([^"]*)"`)
	alertRe   = regexp.MustCompile(`(?s)<div class="alert [^"]*"[^>]*>.*?<div>(.*?)</div></div>`)
	errRe     = regexp.MustCompile(`<span class="err" id="([^"]*)">([^<]*)</span>`)
	tagRe     = regexp.MustCompile(`<[^>]*>`)
	checkedRe = regexp.MustCompile(`\schecked(\s|>|=)`)
)

// attrs returns the attributes of one tag.
func attrs(tag string) map[string]string {
	m := map[string]string{}
	for _, a := range attrRe.FindAllStringSubmatch(tag, -1) {
		m[a[1]] = html.UnescapeString(a[2])
	}
	return m
}

// formFromPage returns what a browser would submit for the form of body whose
// action is action: hidden, text and password inputs with their value, the
// checked checkboxes, the selected option of each select. The fields start
// as the page shows them.
func formFromPage(t *testing.T, body, action string) url.Values {
	t.Helper()
	for _, f := range formRe.FindAllString(body, -1) {
		open := f[:strings.Index(f, ">")+1]
		if attrs(open)["action"] != action {
			continue
		}
		v := url.Values{}
		for _, tag := range inputRe.FindAllString(f, -1) {
			a := attrs(tag)
			name := a["name"]
			switch a["type"] {
			case "checkbox":
				if name != "" && checkedRe.MatchString(tag) {
					v.Set(name, a["value"])
				}
			case "submit", "button", "":
				if a["type"] == "" && name != "" {
					v.Set(name, a["value"])
				}
			default:
				if name != "" {
					v.Set(name, a["value"])
				}
			}
		}
		for _, ta := range textRe.FindAllStringSubmatch(f, -1) {
			v.Set(ta[1], html.UnescapeString(ta[2]))
		}
		for _, s := range selectRe.FindAllStringSubmatch(f, -1) {
			for _, o := range optionRe.FindAllStringSubmatch(s[2], -1) {
				if strings.Contains(o[2], "selected") {
					v.Set(s[1], html.UnescapeString(o[1]))
				}
			}
		}
		return v
	}
	t.Fatalf("no form with action %q on the page", action)
	return nil
}

// brief describes a response without echoing anything a secret could be in:
// the status, the Location and the alert and field-error texts.
func brief(rec *httptest.ResponseRecorder) string {
	var texts []string
	for _, m := range alertRe.FindAllStringSubmatch(rec.Body.String(), -1) {
		texts = append(texts, html.UnescapeString(tagRe.ReplaceAllString(m[1], " ")))
	}
	for _, m := range errRe.FindAllStringSubmatch(rec.Body.String(), -1) {
		texts = append(texts, m[1]+": "+html.UnescapeString(m[2]))
	}
	return "status " + strconv.Itoa(rec.Code) + ", Location " + strconv.Quote(rec.Header().Get("Location")) + ", messages " + strconv.Quote(strings.Join(texts, " | "))
}

// noSecret fails when body contains secret, raw or as html/template escapes
// it (HTMLEscapeString, and "+" as &#43;, which HTMLEscapeString leaves
// alone). It never prints the secret.
func noSecret(t *testing.T, what, body, secret string) {
	t.Helper()
	if secret == "" {
		t.Fatalf("%s: empty secret would match anything", what)
	}
	escaped := template.HTMLEscapeString(secret)
	if strings.Contains(body, secret) || strings.Contains(body, escaped) || strings.Contains(body, strings.ReplaceAll(escaped, "+", "&#43;")) {
		t.Errorf("%s contains a secret (%d bytes)", what, len(secret))
	}
}

func TestRealProtocolPages(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	d := newDaemon(t, apiURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api := d.prober.API
	cred := rpc.Credential{Password: adminPassword}
	ctx := func() context.Context {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		t.Cleanup(cancel)
		return c
	}

	// get loads a page, which must be a 200.
	get := func(path string) string {
		t.Helper()
		rec := d.do("GET", path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %s", path, brief(rec))
		}
		return rec.Body.String()
	}
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		return d.do("POST", path, form)
	}
	// wantNotice checks the redirect of a successful (or benign) write.
	wantNotice := func(rec *httptest.ResponseRecorder, path, notice string) {
		t.Helper()
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != path+sep+"notice="+notice {
			t.Fatalf("POST: %s; want 303 %s%snotice=%s", brief(rec), path, sep, notice)
		}
		// The page the redirect points to renders with that notice.
		get(path + sep + "notice=" + notice)
	}
	// options reads the protocol options by name.
	options := func(protocol string) map[string]softether.ProtoOption {
		t.Helper()
		raw, err := api.GetProtoOptions(ctx(), cred, rpcapi.ProtoOptions{Protocol: protocol})
		if err != nil {
			t.Fatalf("GetProtoOptions(%s): %v", protocol, err)
		}
		opts, err := softether.DecodeProtoOptions(raw)
		if err != nil {
			t.Fatalf("decode %s options: %v", protocol, err)
		}
		m := map[string]softether.ProtoOption{}
		for _, o := range opts {
			m[o.Name] = o
		}
		return m
	}
	boolOpt := func(protocol, name string) bool {
		t.Helper()
		o, ok := options(protocol)[name]
		if !ok {
			t.Fatalf("%s has no option %s", protocol, name)
		}
		v, err := o.Bool()
		if err != nil {
			t.Fatalf("%s.%s: %v", protocol, name, err)
		}
		return v
	}
	stringOpt := func(protocol, name string) string {
		t.Helper()
		o, ok := options(protocol)[name]
		if !ok {
			t.Fatalf("%s has no option %s", protocol, name)
		}
		v, err := o.String()
		if err != nil {
			t.Fatalf("%s.%s: %v", protocol, name, err)
		}
		return v
	}
	sstpConfig := func() rpcapi.OpenVpnSstpConfig {
		t.Helper()
		c, err := api.GetOpenVpnSstpConfig(ctx(), cred)
		if err != nil {
			t.Fatalf("GetOpenVpnSstpConfig: %v", err)
		}
		return c
	}
	ipsec := func() rpcapi.IPsecServices {
		t.Helper()
		v, err := api.GetIPsecServices(ctx(), cred)
		if err != nil {
			t.Fatalf("GetIPsecServices: %v", err)
		}
		return v
	}
	ports := func() []uint32 {
		t.Helper()
		p, err := api.GetPortsUDP(ctx(), cred)
		if err != nil {
			t.Fatalf("GetPortsUDP: %v", err)
		}
		return p.Ports
	}
	etherIDs := func() map[string]rpcapi.EtherIpId {
		t.Helper()
		l, err := api.EnumEtherIpId(ctx(), cred)
		if err != nil {
			t.Fatalf("EnumEtherIpId: %v", err)
		}
		m := map[string]rpcapi.EtherIpId{}
		for _, e := range l.Settings {
			m[e.Id] = e
		}
		return m
	}
	wgKeys := func() map[string]softether.WireGuardKey {
		t.Helper()
		l, err := api.EnumWgk(ctx(), cred)
		if err != nil {
			t.Fatalf("EnumWgk: %v", err)
		}
		keys, err := softether.DecodeWgk(l)
		if err != nil {
			t.Fatalf("decode EnumWgk: %v", err)
		}
		m := map[string]softether.WireGuardKey{}
		for _, k := range keys {
			m[k.Key] = k
		}
		return m
	}
	// A real hub for the Hub selects.
	hubs, err := api.EnumHub(ctx(), cred)
	if err != nil || len(hubs.HubList) == 0 {
		t.Fatalf("EnumHub: %d hubs, %v; the form tests need one", len(hubs.HubList), err)
	}
	hub := hubs.HubList[0].HubName
	// Import key chooses the user among the users of the Hub.
	if _, err := api.CreateUser(ctx(), cred, rpcapi.SetUser{HubName: hub, Name: "bob", AuthType: rpcapi.UserAuthTypeAnonymous}); err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}

	// newKey returns a random WireGuard key pair's public key, base64.
	newKey := func() string {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	}

	// --- Compatibilità --------------------------------------------------
	const protocolsPath = "/server/protocols"
	compat := func(openvpn, sstp, wireguard bool) *httptest.ResponseRecorder {
		t.Helper()
		form := formFromPage(t, get(protocolsPath), protocolsPath+"/compat")
		for name, on := range map[string]bool{"openvpn": openvpn, "sstp": sstp, "wireguard": wireguard} {
			if on {
				form.Set(name, "1")
			} else {
				form.Del(name)
			}
		}
		return post(protocolsPath+"/compat", form)
	}
	startCfg := sstpConfig()
	t.Logf("initial: OpenVPN %v, SSTP %v, WireGuard %v", startCfg.EnableOpenVPN, startCfg.EnableSSTP, boolOpt("WireGuard", "Enabled"))

	// WireGuard off, on, off from the card; OpenVPN and SSTP stay as they were.
	startWG := boolOpt("WireGuard", "Enabled")
	first := "protocols.saved"
	if !startWG {
		first = "protocols.unchanged"
	}
	wantNotice(compat(startCfg.EnableOpenVPN, startCfg.EnableSSTP, false), protocolsPath, first)
	if boolOpt("WireGuard", "Enabled") {
		t.Fatal("WireGuard Enabled is true after the card switched it off")
	}
	wantNotice(compat(startCfg.EnableOpenVPN, startCfg.EnableSSTP, true), protocolsPath, "protocols.saved")
	if !boolOpt("WireGuard", "Enabled") {
		t.Fatal("WireGuard Enabled is false after the card switched it on")
	}
	wantNotice(compat(startCfg.EnableOpenVPN, startCfg.EnableSSTP, false), protocolsPath, "protocols.saved")
	if boolOpt("WireGuard", "Enabled") {
		t.Fatal("WireGuard Enabled is true after the card switched it off")
	}
	if got := sstpConfig(); got.EnableOpenVPN != startCfg.EnableOpenVPN || got.EnableSSTP != startCfg.EnableSSTP {
		t.Fatalf("the WireGuard switch changed OpenVPN/SSTP: %+v -> %+v", startCfg, got)
	}
	// Nothing changed: the page says so and writes nothing.
	wantNotice(compat(startCfg.EnableOpenVPN, startCfg.EnableSSTP, false), protocolsPath, "protocols.unchanged")

	// OpenVPN off: the configuration download is refused by the server
	// (error 142) and the page reports it, not a broken zip.
	wantNotice(compat(false, startCfg.EnableSSTP, false), protocolsPath, "protocols.saved")
	if sstpConfig().EnableOpenVPN || boolOpt("OpenVPN", "Enabled") {
		t.Fatal("OpenVPN still enabled after the card switched it off")
	}
	if rec := d.do("GET", "/server/protocols/openvpn/config.zip", nil); rec.Code != http.StatusBadGateway || strings.Contains(rec.Header().Get("Content-Type"), "zip") {
		t.Fatalf("config.zip with OpenVPN off: %s, Content-Type %q; want a 502 error page", brief(rec), rec.Header().Get("Content-Type"))
	} else if !strings.Contains(rec.Body.String(), "142") {
		t.Errorf("config.zip with OpenVPN off: the error page does not name SoftEther error 142: %s", brief(rec))
	}
	// OpenVPN on again, through the card; the two views of Enabled agree.
	wantNotice(compat(true, startCfg.EnableSSTP, false), protocolsPath, "protocols.saved")
	if !sstpConfig().EnableOpenVPN || !boolOpt("OpenVPN", "Enabled") {
		t.Fatal("OpenVPN not enabled after the card switched it on")
	}

	// --- Porte UDP -------------------------------------------------------
	// The form is on the Listeners page; the Protocols page keeps a line
	// with the list and a link there.
	const listenersPath = "/server/listeners"
	portsForm := func(value string) url.Values {
		t.Helper()
		form := formFromPage(t, get(listenersPath), listenersPath+"/udp")
		form.Set("ports", value)
		return form
	}
	defaultPorts := ports()
	t.Logf("initial UDP ports: %v", defaultPorts)
	wantNotice(post(listenersPath+"/udp", portsForm("1194")), listenersPath, "listeners.udp_saved")
	if got := ports(); !slices.Equal(got, []uint32{1194}) {
		t.Fatalf("GetPortsUDP after saving 1194 = %v", got)
	}
	if body := get(listenersPath); !strings.Contains(body, `name="orig_ports" value="1194"`) {
		t.Error("the Listeners page does not carry orig_ports=1194 after the save")
	}
	if body := get(protocolsPath); !strings.Contains(body, `<span class="mono">1194</span>`) || !strings.Contains(body, `<a href="/server/listeners">`) || strings.Contains(body, `name="ports"`) {
		t.Error("the Protocols page does not show the line with 1194 and the link to the Listeners page, or still has the form")
	}
	// An empty list: the daemon sends "Ports_u32":[]; the server answers {}.
	wantNotice(post(listenersPath+"/udp", portsForm("")), listenersPath, "listeners.udp_saved")
	raw := map[string]any{}
	if err := rpc.NewClient(apiURL, d.pins, false).Call(ctx(), cred, "GetPortsUDP", nil, &raw); err != nil {
		t.Fatalf("raw GetPortsUDP: %v", err)
	}
	if _, has := raw["Ports_u32"]; has || len(raw) != 0 {
		keys := make([]string, 0, len(raw))
		for k := range raw {
			keys = append(keys, k)
		}
		t.Errorf("raw GetPortsUDP with an empty list has keys %v; the design expects {}", keys)
	}
	if got := ports(); len(got) != 0 {
		t.Fatalf("GetPortsUDP with an empty list decodes to %v, want none", got)
	}
	emptyPage := d.do("GET", listenersPath, nil)
	if emptyPage.Code != http.StatusOK {
		t.Fatalf("Listeners page with no UDP ports: %s", brief(emptyPage))
	}
	if tag := regexp.MustCompile(`<input [^>]*name="ports"[^>]*>`).FindString(emptyPage.Body.String()); !strings.Contains(tag, `value=""`) {
		t.Errorf("the ports field is not empty with no UDP port: %s", tag)
	}
	if !strings.Contains(emptyPage.Body.String(), `name="orig_ports" value=""`) {
		t.Error("orig_ports is not empty with no UDP port")
	}
	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	if want := cat.T("en", "listeners.udp_empty"); !strings.Contains(html.UnescapeString(emptyPage.Body.String()), want) {
		t.Errorf("the Listeners page with no UDP port does not say %q", want)
	}
	// Saving the empty field again changes nothing.
	wantNotice(post(listenersPath+"/udp", portsForm("")), listenersPath, "listeners.udp_unchanged")
	// Back to the server's own list, from the empty one; typed in any order.
	var back []string
	for _, p := range defaultPorts {
		back = append(back, strconv.FormatUint(uint64(p), 10))
	}
	slices.Reverse(back)
	wantNotice(post(listenersPath+"/udp", portsForm(strings.Join(back, ", "))), listenersPath, "listeners.udp_saved")
	if got := slices.Clone(ports()); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(defaultPorts))) {
		t.Fatalf("GetPortsUDP after restoring the list = %v, want %v", got, defaultPorts)
	}

	// --- IPsec -----------------------------------------------------------
	const psk = "abc123"
	ipsecBefore := ipsec()
	form := formFromPage(t, get(protocolsPath), protocolsPath+"/ipsec")
	form.Set("l2tp_ipsec", "1")
	form.Set("psk", psk)
	rec := post(protocolsPath+"/ipsec", form)
	wantNotice(rec, protocolsPath, "protocols.saved")
	got := ipsec()
	if !got.L2TP_IPsec || got.IPsec_Secret != psk {
		t.Fatalf("after saving L2TP/IPsec with a key: L2TP_IPsec %v, key equals the typed one %v", got.L2TP_IPsec, got.IPsec_Secret == psk)
	}
	if got.L2TP_Raw != ipsecBefore.L2TP_Raw || got.EtherIP_IPsec != ipsecBefore.EtherIP_IPsec || got.L2TP_DefaultHub != ipsecBefore.L2TP_DefaultHub {
		t.Fatal("saving L2TP/IPsec changed L2TP_Raw, EtherIP_IPsec or L2TP_DefaultHub")
	}
	page := get(protocolsPath)
	noSecret(t, "the protocols page after saving the IPsec key", page, psk)
	noSecret(t, "the redirect after saving the IPsec key", rec.Body.String(), psk)
	// Another switch with the key field left empty keeps the key.
	form = formFromPage(t, page, protocolsPath+"/ipsec")
	if form.Get("psk") != "" {
		t.Error("the psk field of the page is not empty")
	}
	form.Set("l2tp_raw", "1")
	wantNotice(post(protocolsPath+"/ipsec", form), protocolsPath, "protocols.saved")
	if got := ipsec(); !got.L2TP_Raw || got.IPsec_Secret != psk {
		t.Fatalf("after switching L2TP_Raw with an empty key field: L2TP_Raw %v, key kept %v", got.L2TP_Raw, got.IPsec_Secret == psk)
	}

	// --- ID EtherIP -----------------------------------------------------
	const etherPath = "/server/protocols/etherip"
	const etherID, etherPwd1, etherPwd2 = "site-a", "pw-one-Secret", "pw-two-Secret"
	etherAdd := func(password string) *httptest.ResponseRecorder {
		t.Helper()
		form := formFromPage(t, get(etherPath), etherPath+"/add")
		form.Set("id", etherID)
		form.Set("hub", hub)
		form.Set("user", "alice")
		form.Set("password", password)
		return post(etherPath+"/add", form)
	}
	rec = etherAdd(etherPwd1)
	wantNotice(rec, etherPath, "etherip.added")
	if e, ok := etherIDs()[etherID]; !ok || e.HubName != hub || e.UserName != "alice" || e.Password != etherPwd1 {
		t.Fatalf("EnumEtherIpId after the add: present %v, hub/user/password as sent %v", ok, ok && e.HubName == hub && e.UserName == "alice" && e.Password == etherPwd1)
	}
	// The server overwrites in silence; the page refuses, and the first password stays.
	rec = etherAdd(etherPwd2)
	if rec.Code != http.StatusConflict {
		t.Fatalf("second add of the same ID: %s; want 409", brief(rec))
	}
	if !strings.Contains(rec.Body.String(), `id="id-e"`) {
		t.Error("second add of the same ID: no field error on id")
	}
	noSecret(t, "the 409 page", rec.Body.String(), etherPwd2)
	noSecret(t, "the 409 page", rec.Body.String(), etherPwd1)
	if e := etherIDs()[etherID]; e.Password != etherPwd1 {
		t.Fatal("the second add replaced the password of the ID on the server")
	}
	list := get(etherPath)
	noSecret(t, "the EtherIP page", list, etherPwd1)
	if !strings.Contains(list, etherID) {
		t.Error("the EtherIP page does not list the ID")
	}
	etherDel := func(confirm bool) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"csrf": {d.csrf(etherPath)}, "id": {etherID}}
		if confirm {
			form.Set("confirm", "yes")
		}
		return post(etherPath+"/delete", form)
	}
	if rec := etherDel(false); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
		t.Fatalf("delete without confirm: %s; want the confirmation page", brief(rec))
	}
	if _, ok := etherIDs()[etherID]; !ok {
		t.Fatal("the confirmation page deleted the ID")
	}
	wantNotice(etherDel(true), etherPath, "etherip.deleted")
	if _, ok := etherIDs()[etherID]; ok {
		t.Fatal("EnumEtherIpId still has the ID after the delete")
	}
	// A second delete reaches the real error 29 and takes the refused path.
	wantNotice(etherDel(true), etherPath, "etherip.already_deleted")

	// --- WireGuard -------------------------------------------------------
	const wgPath = "/server/protocols/wireguard"
	privateBefore := stringOpt("WireGuard", "PrivateKey")
	if privateBefore == "" {
		t.Fatal("the server has no WireGuard PrivateKey: the unchanged-key checks would prove nothing")
	}
	pub, ok := softether.WireGuardPublicKey(privateBefore)
	if !ok {
		t.Fatal("the WireGuard PrivateKey of the server is not a valid key")
	}
	wgPage := get(wgPath)
	// html/template writes the "+" of base64 as "&#43;"; HTMLEscapeString
	// leaves it as is. The key is random, so either may be on the page.
	if shown := ">" + template.HTMLEscapeString(pub) + "</code>"; !strings.Contains(wgPage, shown) && !strings.Contains(wgPage, strings.ReplaceAll(shown, "+", "&#43;")) {
		t.Error("the WireGuard page does not show the server public key")
	}
	noSecret(t, "the WireGuard page", wgPage, privateBefore)
	noSecret(t, "the protocols page", get(protocolsPath), privateBefore)

	// A key for a client, added from the Client tab of its Hub and listed there.
	wgClients := wgPath + "/clients"
	wgHubClients := wgClients + "?" + url.Values{"hub": {hub}}.Encode()
	clientKey := newKey()
	if !softether.ValidWireGuardKey(clientKey) {
		t.Fatal("generated client key is not valid")
	}
	wgAdd := func(key string) *httptest.ResponseRecorder {
		t.Helper()
		form := formFromPage(t, get(wgHubClients), wgPath+"/add")
		form.Set("key", key)
		form.Set("hub", hub)
		form.Set("user", "bob")
		return post(wgPath+"/add", form)
	}
	wantNotice(wgAdd(clientKey), wgHubClients, "wireguard.added")
	if k, ok := wgKeys()[clientKey]; !ok || k.Hub != hub || k.User != "bob" {
		t.Fatalf("EnumWgk after the add: present %v, hub/user as sent %v", ok, ok && k.Hub == hub && k.User == "bob")
	}
	if rec := wgAdd(clientKey); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `id="key-e"`) {
		t.Fatalf("second add of the same key: %s; want 409 with a field error on key", brief(rec))
	}
	if n := len(wgKeys()); n != 1 {
		t.Fatalf("EnumWgk has %d keys after a refused duplicate, want 1", n)
	}

	// Replacing the pre-shared key leaves the private key alone.
	newPSK := newKey()
	postPSK := func(psk string, remove bool) *httptest.ResponseRecorder {
		t.Helper()
		form := formFromPage(t, get(wgPath), wgPath+"/psk")
		form.Set("psk", psk)
		if remove {
			form.Set("psk_remove", "1")
		}
		return post(wgPath+"/psk", form)
	}
	rec = postPSK(newPSK, false)
	wantNotice(rec, wgPath, "wireguard.psk_saved")
	if stringOpt("WireGuard", "PresharedKey") != newPSK {
		t.Fatal("PresharedKey on the server is not the one saved through the page")
	}
	if stringOpt("WireGuard", "PrivateKey") != privateBefore {
		t.Fatal("replacing the pre-shared key changed the server PrivateKey")
	}
	wgPage = get(wgPath)
	for _, secret := range []string{newPSK, privateBefore} {
		noSecret(t, "the WireGuard page after the pre-shared key save", wgPage, secret)
		noSecret(t, "the redirect after the pre-shared key save", rec.Body.String(), secret)
	}
	// Removing it empties PresharedKey, again without touching the private key.
	wantNotice(postPSK("", true), wgPath, "wireguard.psk_removed")
	if stringOpt("WireGuard", "PresharedKey") != "" {
		t.Fatal("PresharedKey is still set after the removal")
	}
	if stringOpt("WireGuard", "PrivateKey") != privateBefore {
		t.Fatal("removing the pre-shared key changed the server PrivateKey")
	}

	wgDel := func() *httptest.ResponseRecorder {
		t.Helper()
		return post(wgPath+"/delete", url.Values{"csrf": {d.csrf(wgPath)}, "key": {clientKey}, "confirm": {"yes"}})
	}
	wantNotice(wgDel(), wgHubClients, "wireguard.deleted")
	if n := len(wgKeys()); n != 0 {
		t.Fatalf("EnumWgk has %d keys after the delete, want 0", n)
	}
	// A second delete reaches the real error 29 and takes the refused path;
	// the key is known neither to the server nor to the registry, so the
	// way back is the tab of the first Hub.
	wantNotice(wgDel(), wgClients, "wireguard.already_deleted")

	// --- OpenVPN ---------------------------------------------------------
	const ovpnPath = "/server/protocols/openvpn"
	beforeOpts := options("OpenVPN")
	if o, ok := beforeOpts["Timeout"]; !ok {
		t.Fatal("OpenVPN has no Timeout option")
	} else if v, err := o.Uint32(); err != nil || v == 60000 {
		t.Fatalf("OpenVPN Timeout is not a uint32 different from 60000 to start with: %v", err)
	}
	ovpnForm := formFromPage(t, get(ovpnPath), ovpnPath)
	ovpnForm.Set("opt_Timeout", "60000")
	wantNotice(post(ovpnPath, ovpnForm), ovpnPath, "openvpn.saved")
	afterOpts := options("OpenVPN")
	if v, err := afterOpts["Timeout"].Uint32(); err != nil || v != 60000 {
		t.Fatalf("OpenVPN Timeout after the save = %d, %v; want 60000", v, err)
	}
	for name, o := range beforeOpts {
		if name == "Timeout" {
			continue
		}
		if a, ok := afterOpts[name]; !ok || a.Type != o.Type || !bytes.Equal(a.Value, o.Value) {
			t.Errorf("saving Timeout changed the OpenVPN option %s", name)
		}
	}
	if len(afterOpts) != len(beforeOpts) {
		t.Errorf("saving Timeout changed the number of OpenVPN options: %d -> %d", len(beforeOpts), len(afterOpts))
	}
	// The same form again: its orig_Timeout is stale, the page refuses.
	if rec := post(ovpnPath, ovpnForm); rec.Code != http.StatusConflict {
		t.Fatalf("stale OpenVPN form: %s; want 409", brief(rec))
	}

	// The configuration package: a zip with an .ovpn file that has a remote line.
	zipRec := d.do("GET", ovpnPath+"/config.zip", nil)
	if zipRec.Code != http.StatusOK {
		t.Fatalf("config.zip: %s", brief(zipRec))
	}
	if ct := zipRec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Errorf("config.zip Content-Type = %q", ct)
	}
	if cc := zipRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("config.zip Cache-Control = %q, want no-store", cc)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipRec.Body.Bytes()), int64(zipRec.Body.Len()))
	if err != nil {
		t.Fatalf("config.zip is not a zip: %v", err)
	}
	var ovpn []string
	for _, f := range zr.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".ovpn") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		content, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		if regexp.MustCompile(`(?m)^remote\s+\S+\s+\d+`).Match(content) {
			ovpn = append(ovpn, f.Name)
		} else {
			t.Errorf("%s has no remote line", f.Name)
		}
		// The sample <key> block is commented out: no private key is live
		// in the file. A comment line starts with '#' or ';'.
		for i, line := range strings.Split(string(content), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			if strings.Contains(trimmed, "PRIVATE KEY-----") {
				t.Errorf("%s line %d: an uncommented private key marker", f.Name, i+1)
			}
		}
	}
	if len(ovpn) == 0 {
		t.Error("config.zip has no .ovpn file with a remote line")
	}
}
