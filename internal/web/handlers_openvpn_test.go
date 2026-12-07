// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

const ovpnPath = "/server/protocols/openvpn"

var ovpnKnown = []string{"DefaultClientOption", "Obfuscation", "ObfuscationMask", "PingSendInterval", "PushDummyIPv4AddressOnL2Mode", "Timeout"}

// ovpnOptions reads the OpenVPN options of the fake server through the API.
func ovpnOptions(t *testing.T, e *env) []softether.ProtoOption {
	t.Helper()
	raw, err := e.srv.d.API.GetProtoOptions(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.ProtoOptions{Protocol: "OpenVPN"})
	if err != nil {
		t.Fatal(err)
	}
	opts, err := softether.DecodeProtoOptions(raw)
	if err != nil {
		t.Fatal(err)
	}
	return opts
}

// ovpnSetServer changes options on the fake server behind the browser's back.
func ovpnSetServer(t *testing.T, e *env, opts ...softether.ProtoOption) {
	t.Helper()
	if _, err := e.srv.d.API.SetProtoOptions(context.Background(), rpc.Credential{Password: adminPassword}, softether.EncodeProtoOptions("OpenVPN", opts)); err != nil {
		t.Fatal(err)
	}
}

// ovpnForm is the form the page would send with nothing touched: every known
// option as it is on the server now, with its original.
func ovpnForm(t *testing.T, e *env, b *browser) url.Values {
	t.Helper()
	f := url.Values{"csrf": {b.sessionCSRF()}}
	for _, o := range ovpnOptions(t, e) {
		if o.Name == "Enabled" {
			continue
		}
		var v string
		switch o.Type {
		case softether.ProtoOptionBool:
			if on, _ := o.Bool(); on {
				v = "1"
				f.Set("opt_"+o.Name, "1")
			} else {
				v = "0"
			}
		case softether.ProtoOptionUint32:
			n, _ := o.Uint32()
			v = strconv.FormatUint(uint64(n), 10)
			f.Set("opt_"+o.Name, v)
		default:
			v, _ = o.String()
			f.Set("opt_"+o.Name, v)
		}
		f.Set("orig_"+o.Name, v)
	}
	return f
}

// sentOptions is the Name list of the last SetProtoOptions request.
func sentOptions(t *testing.T, e *env) []string {
	t.Helper()
	var p rpcapi.ProtoOptions
	if err := json.Unmarshal(e.fake.LastParams("SetProtoOptions"), &p); err != nil {
		t.Fatal(err)
	}
	return p.Name
}

func TestOpenVPNOptionsPage(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			r := b.get(ovpnPath)
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			for _, name := range ovpnKnown {
				if name == "DefaultClientOption" {
					textareaTag(t, body, "opt_"+name)
				} else {
					inputTag(t, body, "opt_"+name)
				}
				inputTag(t, body, "orig_"+name)
				if label := e.cat.T(lang, "proto.OpenVPN."+name); strings.HasPrefix(label, "!") || !strings.Contains(body, html.EscapeString(label)) {
					t.Errorf("%s: no label %q", name, label)
				}
				if hint := e.cat.T(lang, "proto.OpenVPN."+name+".hint"); strings.HasPrefix(hint, "!") || !strings.Contains(body, html.EscapeString(hint)) {
					t.Errorf("%s: no hint", name)
				}
			}
			if strings.Contains(body, `name="opt_Enabled"`) || strings.Contains(body, `name="orig_Enabled"`) {
				t.Error("Enabled is rendered as an option")
			}
			if tag := inputTag(t, body, "opt_Timeout"); !strings.Contains(tag, `value="30000"`) || !strings.Contains(tag, `inputmode="numeric"`) || !strings.Contains(tag, `id="opt_Timeout"`) {
				t.Errorf("Timeout: %s", tag)
			}
			if tag := inputTag(t, body, "opt_PingSendInterval"); !strings.Contains(tag, `value="3000"`) {
				t.Errorf("PingSendInterval: %s", tag)
			}
			if tag := inputTag(t, body, "opt_Obfuscation"); !strings.Contains(tag, `class="switch"`) || !strings.Contains(tag, `type="checkbox"`) || strings.Contains(tag, "checked") {
				t.Errorf("Obfuscation: %s", tag)
			}
			if tag := inputTag(t, body, "opt_PushDummyIPv4AddressOnL2Mode"); !strings.Contains(tag, "checked") {
				t.Errorf("PushDummy: %s", tag)
			}
			// The long client option is a text area; its original stays a
			// hidden field.
			if tag := textareaTag(t, body, "opt_DefaultClientOption"); !strings.Contains(tag, `class="input mono"`) || !strings.Contains(tag, `rows="3"`) ||
				!strings.Contains(tag, `id="opt_DefaultClientOption"`) || !strings.Contains(tag, `aria-describedby="opt_DefaultClientOption-h"`) || !strings.Contains(tag, "tls-client</textarea>") {
				t.Errorf("DefaultClientOption: %s", tag)
			}
			if tag := inputTag(t, body, "orig_DefaultClientOption"); !strings.Contains(tag, `type="hidden"`) || !strings.Contains(tag, "tls-client") {
				t.Errorf("orig_DefaultClientOption: %s", tag)
			}
			if tag := inputTag(t, body, "orig_Obfuscation"); !strings.Contains(tag, `value="0"`) {
				t.Errorf("orig_Obfuscation: %s", tag)
			}
			wantBody(t, r, `<a href="/server/protocols">`, `action="`+ovpnPath+`"`, `href="`+ovpnPath+`/config.zip"`, b.sessionCSRF())
		})
	}
}

// textareaTag is the <textarea ...>...</textarea> element of the named field.
func textareaTag(t *testing.T, body, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<textarea [^>]*name="` + name + `"[^>]*>.*?</textarea>`).FindString(body)
	if m == "" {
		t.Fatalf("no textarea %q in\n%s", name, body)
	}
	return m
}

func TestOpenVPNOptionsReadOnly(t *testing.T) {
	e, b := listenerBrowser(t)
	opts := append(ovpnOptions(t, e),
		softether.NewStringOption("FutureThing", "tomorrow"),
		softether.ProtoOption{Name: "Weird", Type: 9, Value: []byte{1, 2}})
	e.fake.SetProtoOptionsRaw("OpenVPN", softether.EncodeProtoOptions("OpenVPN", opts))
	r := b.get(ovpnPath)
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	body := r.Body.String()
	wantBody(t, r, "FutureThing", "tomorrow", "Weird", e.tr("openvpn.readonly"))
	for _, name := range []string{"FutureThing", "Weird"} {
		if strings.Contains(body, `name="opt_`+name+`"`) || strings.Contains(body, `name="orig_`+name+`"`) {
			t.Errorf("%s has an input", name)
		}
	}
	inputTag(t, body, "opt_Timeout")

	// A form that names the unknown options is ignored for them.
	f := ovpnForm(t, e, b)
	f.Set("opt_FutureThing", "x")
	f.Set("orig_FutureThing", "y")
	f.Set("opt_Timeout", "60000")
	wantRedirect(t, b.post(ovpnPath, f), ovpnPath+"?notice=openvpn.saved")
	if got := sentOptions(t, e); len(got) != 1 || got[0] != "Timeout" {
		t.Fatalf("sent %v", got)
	}
}

func TestOpenVPNOptionsDisabled(t *testing.T) {
	e, b := listenerBrowser(t)
	ovpnSetServer(t, e, softether.NewBoolOption("Enabled", false))
	r := b.get(ovpnPath)
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	if strings.Contains(r.Body.String(), "config.zip") {
		t.Error("download button with OpenVPN off")
	}
	wantBody(t, r, e.tr("openvpn.disabled"), `name="opt_Timeout"`)
}

func TestOpenVPNOptionsSave(t *testing.T) {
	e, b := listenerBrowser(t)
	f := ovpnForm(t, e, b)
	f.Set("opt_Timeout", "60000")
	wantRedirect(t, b.post(ovpnPath, f), ovpnPath+"?notice=openvpn.saved")
	if got := sentOptions(t, e); len(got) != 1 || got[0] != "Timeout" {
		t.Fatalf("sent %v", got)
	}
	if typ, v, _ := e.fake.ProtoOption("OpenVPN", "Timeout"); typ != softether.ProtoOptionUint32 || binary.LittleEndian.Uint32(v) != 60000 {
		t.Fatalf("Timeout is %v", v)
	}
	if !strings.Contains(e.audit.String(), `"action":"openvpn_options_changed"`) || !strings.Contains(e.audit.String(), `"method":"SetProtoOptions"`) || !strings.Contains(e.audit.String(), `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	if strings.Contains(e.audit.String(), "60000") {
		t.Error("a value is in the audit")
	}
	wantBody(t, b.get(ovpnPath+"?notice=openvpn.saved"), e.tr("openvpn.saved"), `value="60000"`)

	// A switch, a string and a number together; the other options are not sent.
	f = ovpnForm(t, e, b)
	f.Set("opt_Obfuscation", "1")
	f.Set("opt_ObfuscationMask", "xor-mask")
	f.Set("opt_PingSendInterval", "5000")
	f.Del("opt_PushDummyIPv4AddressOnL2Mode") // on -> off
	wantRedirect(t, b.post(ovpnPath, f), ovpnPath+"?notice=openvpn.saved")
	got := sentOptions(t, e)
	if len(got) != 4 {
		t.Fatalf("sent %v", got)
	}
	for _, name := range []string{"Obfuscation", "ObfuscationMask", "PingSendInterval", "PushDummyIPv4AddressOnL2Mode"} {
		if !contains(got, name) {
			t.Errorf("%s not sent", name)
		}
	}
	if _, v, _ := e.fake.ProtoOption("OpenVPN", "Obfuscation"); len(v) != 1 || v[0] != 1 {
		t.Errorf("Obfuscation %v", v)
	}
	if _, v, _ := e.fake.ProtoOption("OpenVPN", "PushDummyIPv4AddressOnL2Mode"); len(v) != 1 || v[0] != 0 {
		t.Errorf("PushDummy %v", v)
	}
	if _, v, _ := e.fake.ProtoOption("OpenVPN", "ObfuscationMask"); string(v) != "xor-mask\x00" {
		t.Errorf("mask %q", v)
	}
	if e.fake.MethodCount("SetProtoOptions") != 2 {
		t.Errorf("%d writes", e.fake.MethodCount("SetProtoOptions"))
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestOpenVPNOptionsUnchanged(t *testing.T) {
	e, b := listenerBrowser(t)
	f := ovpnForm(t, e, b)
	f.Set("opt_Timeout", "030000") // the same number, written differently
	wantRedirect(t, b.post(ovpnPath, f), ovpnPath+"?notice=openvpn.unchanged")
	if e.fake.MethodCount("SetProtoOptions") != 0 {
		t.Fatal("a write was made")
	}
	wantBody(t, b.get(ovpnPath+"?notice=openvpn.unchanged"), e.tr("openvpn.unchanged"))
	// Unknown notice keys are not shown.
	if strings.Contains(b.get(ovpnPath+"?notice=wireguard.added").Body.String(), `alert ok`) {
		t.Error("unknown notice shown")
	}
}

func TestOpenVPNOptionsInvalid(t *testing.T) {
	for _, tc := range []struct{ name, field, value, msg string }{
		{"negative", "Timeout", "-1", "openvpn.uint_bad"},
		{"too big", "Timeout", "99999999999", "openvpn.uint_bad"},
		{"text", "PingSendInterval", "soon", "openvpn.uint_bad"},
		{"empty", "Timeout", "", "openvpn.uint_bad"},
		{"control", "ObfuscationMask", "a\x01b", "openvpn.string_bad"},
		{"newline", "DefaultClientOption", "a\nb", "openvpn.string_bad"},
		{"long", "ObfuscationMask", strings.Repeat("x", 4097), "openvpn.string_bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			f := ovpnForm(t, e, b)
			f.Set("opt_"+tc.field, tc.value)
			f.Set("opt_Obfuscation", "1") // a valid change next to the invalid one
			r := b.post(ovpnPath, f)
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantFieldError(t, r, "opt_"+tc.field, e.tr(tc.msg))
			if e.fake.MethodCount("SetProtoOptions") != 0 {
				t.Fatal("a write was made")
			}
			// The originals are kept so that a corrected form still meets a change.
			if tag := inputTag(t, r.Body.String(), "orig_"+tc.field); !strings.Contains(tag, `value="`) || (tc.value != "" && strings.Contains(tag, tc.value)) {
				t.Errorf("orig: %s", tag)
			}
		})
	}
	t.Run("text area: a newline is refused and the field error is marked", func(t *testing.T) {
		e, b := listenerBrowser(t)
		f := ovpnForm(t, e, b)
		f.Set("opt_DefaultClientOption", "dev-type tun,\r\nlink-mtu 1500")
		r := b.post(ovpnPath, f)
		if r.Code != 400 {
			t.Fatal(r.Code)
		}
		tag := textareaTag(t, r.Body.String(), "opt_DefaultClientOption")
		if !strings.Contains(tag, `aria-invalid="true" aria-describedby="opt_DefaultClientOption-e"`) {
			t.Errorf("textarea: %s", tag)
		}
		wantFieldError(t, r, "opt_DefaultClientOption", e.tr("openvpn.string_bad"))
	})
	t.Run("input kept", func(t *testing.T) {
		e, b := listenerBrowser(t)
		f := ovpnForm(t, e, b)
		f.Set("opt_Timeout", "-1")
		r := b.post(ovpnPath, f)
		if tag := inputTag(t, r.Body.String(), "opt_Timeout"); !strings.Contains(tag, `value="-1"`) {
			t.Errorf("Timeout: %s", tag)
		}
		if tag := inputTag(t, r.Body.String(), "orig_Timeout"); !strings.Contains(tag, `value="30000"`) {
			t.Errorf("orig_Timeout: %s", tag)
		}
	})
	t.Run("invalid value that is not changed", func(t *testing.T) {
		// Only changed fields are validated: a string the server holds and
		// the form did not touch is not refused.
		e, b := listenerBrowser(t)
		ovpnSetServer(t, e, softether.NewStringOption("ObfuscationMask", "a\x01b"))
		f := ovpnForm(t, e, b)
		f.Set("opt_Timeout", "60000")
		wantRedirect(t, b.post(ovpnPath, f), ovpnPath+"?notice=openvpn.saved")
	})
}

func TestOpenVPNOptionsBadForm(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(url.Values)
	}{
		{"missing orig", func(f url.Values) { f.Del("orig_Timeout") }},
		{"orig not a number", func(f url.Values) { f.Set("orig_Timeout", "abc") }},
		{"orig too big", func(f url.Values) { f.Set("orig_Timeout", "4294967296") }},
		{"orig bool odd", func(f url.Values) { f.Set("orig_Obfuscation", "yes") }},
		{"orig repeated", func(f url.Values) { f.Add("orig_Timeout", "30000") }},
		{"missing value", func(f url.Values) { f.Del("opt_Timeout") }},
		{"repeated value", func(f url.Values) { f.Add("opt_Timeout", "1") }},
		{"repeated switch", func(f url.Values) { f.Add("opt_Obfuscation", "1"); f.Add("opt_Obfuscation", "1") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			f := ovpnForm(t, e, b)
			f.Set("opt_ObfuscationMask", "changed")
			tc.mod(f)
			r := b.post(ovpnPath, f)
			if r.Code != 400 {
				t.Fatal(r.Code)
			}
			wantBody(t, r, e.tr("error.bad_request"))
			if e.fake.MethodCount("SetProtoOptions") != 0 {
				t.Fatal("a write was made")
			}
		})
	}
}

func TestOpenVPNOptionsConflict(t *testing.T) {
	t.Run("changed option changed on the server", func(t *testing.T) {
		e, b := listenerBrowser(t)
		f := ovpnForm(t, e, b) // loaded with Timeout 30000
		ovpnSetServer(t, e, softether.NewUint32Option("Timeout", 40000))
		f.Set("opt_Timeout", "50000")
		r := b.post(ovpnPath, f)
		if r.Code != 409 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, `<div class="alert danger" role="alert">`, e.tr("openvpn.conflict"), `name="orig_Timeout" value="40000"`)
		if tag := inputTag(t, r.Body.String(), "opt_Timeout"); !strings.Contains(tag, `value="40000"`) {
			t.Errorf("the page does not show the current value: %s", tag)
		}
		if strings.Contains(r.Body.String(), "50000") {
			t.Error("the stale input is shown")
		}
		if e.fake.MethodCount("SetProtoOptions") != 1 { // the test's own
			t.Fatalf("%d writes", e.fake.MethodCount("SetProtoOptions"))
		}
		if _, v, _ := e.fake.ProtoOption("OpenVPN", "Timeout"); binary.LittleEndian.Uint32(v) != 40000 {
			t.Fatal("Timeout was overwritten")
		}
	})
	t.Run("second submission of the same form", func(t *testing.T) {
		e, b := listenerBrowser(t)
		f := ovpnForm(t, e, b)
		f.Set("opt_Timeout", "60000")
		wantRedirect(t, b.post(ovpnPath, f), ovpnPath+"?notice=openvpn.saved")
		f.Set("opt_Timeout", "70000")
		if r := b.post(ovpnPath, f); r.Code != 409 {
			t.Fatal(r.Code)
		}
		if _, v, _ := e.fake.ProtoOption("OpenVPN", "Timeout"); binary.LittleEndian.Uint32(v) != 60000 {
			t.Fatal("Timeout was overwritten")
		}
		if e.fake.MethodCount("SetProtoOptions") != 1 {
			t.Fatal("second write")
		}
	})
	t.Run("a string option", func(t *testing.T) {
		e, b := listenerBrowser(t)
		f := ovpnForm(t, e, b)
		ovpnSetServer(t, e, softether.NewStringOption("ObfuscationMask", "other"))
		f.Set("opt_ObfuscationMask", "mine")
		if r := b.post(ovpnPath, f); r.Code != 409 {
			t.Fatal(r.Code)
		}
	})
	t.Run("untouched option changed on the server is kept", func(t *testing.T) {
		e, b := listenerBrowser(t)
		f := ovpnForm(t, e, b)
		ovpnSetServer(t, e, softether.NewUint32Option("PingSendInterval", 4000))
		f.Set("opt_Timeout", "60000")
		wantRedirect(t, b.post(ovpnPath, f), ovpnPath+"?notice=openvpn.saved")
		if got := sentOptions(t, e); len(got) != 1 || got[0] != "Timeout" {
			t.Fatalf("sent %v", got)
		}
		if _, v, _ := e.fake.ProtoOption("OpenVPN", "PingSendInterval"); binary.LittleEndian.Uint32(v) != 4000 {
			t.Fatal("PingSendInterval was overwritten")
		}
	})
	t.Run("changed to the value the server has", func(t *testing.T) {
		// Another tab already made the same change: still a conflict, the page
		// shows the current state.
		e, b := listenerBrowser(t)
		f := ovpnForm(t, e, b)
		ovpnSetServer(t, e, softether.NewUint32Option("Timeout", 60000))
		f.Set("opt_Timeout", "60000")
		if r := b.post(ovpnPath, f); r.Code != 409 {
			t.Fatal(r.Code)
		}
	})
}

func TestOpenVPNOptionsRefusedAndUncertain(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.RefuseOnce("SetProtoOptions", 52)
		f := ovpnForm(t, e, b)
		f.Set("opt_Timeout", "60000")
		r := b.post(ovpnPath, f)
		if r.Code != 502 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("error.api", 52))
		wantErrorPage(t, r, ovpnPath)
		if !strings.Contains(e.audit.String(), `"result":"refused"`) {
			t.Error("no refused audit")
		}
	})
	t.Run("uncertain and applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropAfter("SetProtoOptions")
		f := ovpnForm(t, e, b)
		f.Set("opt_Timeout", "60000")
		f.Set("opt_ObfuscationMask", "m")
		r := b.post(ovpnPath, f)
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("write.uncertain"), e.tr("openvpn.applied", "ObfuscationMask, Timeout"))
		if strings.Contains(r.Body.String(), "60000") {
			t.Error("a value is shown")
		}
		if e.fake.MethodCount("SetProtoOptions") != 1 {
			t.Fatal("retry")
		}
		if !strings.Contains(e.audit.String(), `"result":"uncertain"`) {
			t.Error("no uncertain audit")
		}
	})
	t.Run("uncertain and not applied", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.DropBefore("SetProtoOptions")
		f := ovpnForm(t, e, b)
		f.Set("opt_Timeout", "60000")
		r := b.post(ovpnPath, f)
		if r.Code != 200 {
			t.Fatal(r.Code)
		}
		wantBody(t, r, e.tr("openvpn.not_applied"))
		if e.fake.MethodCount("SetProtoOptions") != 1 {
			t.Fatal("retry")
		}
	})
}

func TestOpenVPNMalformed(t *testing.T) {
	e, b := listenerBrowser(t)
	f := ovpnForm(t, e, b)
	good := ovpnOptions(t, e)
	raw := softether.EncodeProtoOptions("OpenVPN", good)
	raw.Type = raw.Type[:len(raw.Type)-1] // parallel arrays of different lengths
	e.fake.SetProtoOptionsRaw("OpenVPN", raw)
	r := b.get(ovpnPath)
	if r.Code != 502 {
		t.Fatal(r.Code)
	}
	wantBody(t, r, e.tr("error.upstream"))
	wantErrorPage(t, r, ovpnPath)
	f.Set("opt_Timeout", "60000")
	r = b.post(ovpnPath, f)
	if r.Code != 502 {
		t.Fatal(r.Code)
	}
	wantErrorPage(t, r, ovpnPath)
	if e.fake.MethodCount("SetProtoOptions") != 0 {
		t.Fatal("a write was made")
	}

	// A known option of the wrong shape.
	raw = softether.EncodeProtoOptions("OpenVPN", append(slices.Clone(good), softether.ProtoOption{Name: "Bad", Type: softether.ProtoOptionBool, Value: []byte{7}}))
	e.fake.SetProtoOptionsRaw("OpenVPN", raw)
	if r := b.get(ovpnPath); r.Code != 502 {
		t.Fatal(r.Code)
	}
	// A repeated name.
	raw = softether.EncodeProtoOptions("OpenVPN", append(slices.Clone(good), softether.NewUint32Option("Timeout", 1)))
	e.fake.SetProtoOptionsRaw("OpenVPN", raw)
	if r := b.get(ovpnPath); r.Code != 502 {
		t.Fatal(r.Code)
	}
}

func TestOpenVPNConfigDownload(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get(ovpnPath + "/config.zip")
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	for k, want := range map[string]string{
		"Content-Type":        "application/zip",
		"Content-Disposition": `attachment; filename="openvpn-config.zip"`,
		"Cache-Control":       "no-store",
		"Content-Length":      strconv.Itoa(r.Body.Len()),
	} {
		if got := r.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	zr, err := zip.NewReader(bytes.NewReader(r.Body.Bytes()), int64(r.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range zr.File {
		found = found || strings.HasSuffix(f.Name, ".ovpn")
	}
	if !found {
		t.Error("no .ovpn in the archive")
	}
	if !strings.Contains(e.audit.String(), `"action":"openvpn_config_downloaded"`) || !strings.Contains(e.audit.String(), `"method":"MakeOpenVpnConfigFile"`) || !strings.Contains(e.audit.String(), `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestOpenVPNConfigDownloadOff(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			ovpnSetServer(t, e, softether.NewBoolOption("Enabled", false))
			r := b.get(ovpnPath + "/config.zip")
			if r.Code != 502 {
				t.Fatal(r.Code)
			}
			if ct := r.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Fatal(ct)
			}
			wantErrorPage(t, r, ovpnPath)
			wantBody(t, r, e.cat.T(lang, "error.api", 142), softetherErrorText(lang, 142))
			if softetherErrorText(lang, 142) == "" {
				t.Fatal("no text for 142")
			}
			var lines []string
			for _, l := range strings.Split(e.audit.String(), "\n") {
				if strings.Contains(l, `"action":"openvpn_config_downloaded"`) {
					lines = append(lines, l)
				}
			}
			if len(lines) != 1 || !strings.Contains(lines[0], `"result":"refused"`) || !strings.Contains(lines[0], `"method":"MakeOpenVpnConfigFile"`) {
				t.Errorf("audit: %q", lines)
			}
		})
	}
}

func TestOpenVPNRoutesNeedLogin(t *testing.T) {
	e := configured(t)
	b := e.browser()
	for _, p := range []string{ovpnPath, ovpnPath + "/config.zip"} {
		if r := b.get(p); r.Code != 303 {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
	if r := b.post(ovpnPath, url.Values{}); r.Code == 200 || r.Code == 303 && !strings.HasPrefix(r.Header().Get("Location"), "/login") {
		t.Errorf("post: %d", r.Code)
	}
}
