// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/base64"
	"html"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

func polURL(notice string) string {
	u := cascadeURL("/cascades/policy", "DEFAULT", "verso-b")
	if notice != "" {
		u += "&notice=" + notice
	}
	return u
}

// polNumbers are the numeric policies of the form and a value for each; every
// other policy of the form is a switch.
var polNumbers = map[string]uint32{"MaxMac": 100, "MaxIP": 200, "MaxIPv6": 300, "MaxUpload": 1000000, "MaxDownload": 2000000, "VLanId": 42}

// polAll is the form of the page with every one of the 25 policies set: the
// switches on, the numbers as in polNumbers.
func polAll() map[string]string {
	f := map[string]string{}
	for _, p := range softether.CascadePolicies {
		if n, ok := polNumbers[p.Name]; ok {
			f["policy_"+p.Name] = strconv.FormatUint(uint64(n), 10)
		} else {
			f["policy_"+p.Name] = "1"
		}
	}
	return f
}

// setAllPolicies is what a save of polAll leaves in the configuration, field by
// field and not through the helpers of the package that are under test.
func setAllPolicies(c *rpcapi.CreateLink) {
	c.PolicyDHCPFilter, c.PolicyDHCPNoServer, c.PolicyDHCPForce = true, true, true
	c.PolicyCheckMac, c.PolicyCheckIP, c.PolicyArpDhcpOnly = true, true, true
	c.PolicyPrivacyFilter, c.PolicyNoServer, c.PolicyNoBroadcastLimiter = true, true, true
	c.PolicyRSandRAFilter, c.PolicyRAFilter, c.PolicyDHCPv6Filter, c.PolicyDHCPv6NoServer = true, true, true, true
	c.PolicyCheckIPv6, c.PolicyNoServerV6 = true, true
	c.PolicyFilterIPv4, c.PolicyFilterIPv6, c.PolicyFilterNonIP, c.PolicyNoIPv6DefaultRouterInRA = true, true, true, true
	c.PolicyMaxMac, c.PolicyMaxIP, c.PolicyMaxIPv6 = 100, 200, 300
	c.PolicyMaxUpload, c.PolicyMaxDownload, c.PolicyVLanId = 1000000, 2000000, 42
}

// clearPolicies sets the 25 policies of a cascade to zero or false.
func clearPolicies(t *testing.T) func(*rpcapi.CreateLink) {
	return func(l *rpcapi.CreateLink) {
		for _, p := range softether.CascadePolicies {
			if err := softether.SetPolicy(l, p.Name, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// polPost sends the Policy form: polAll, changed by kv. A name that starts with
// "-" is left out, which is how a browser sends a switch that is off.
func polPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	f := actForm(b)
	for k, v := range polAll() {
		f.Set(k, v)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if strings.HasPrefix(kv[i], "-") {
			f.Del(kv[i][1:])
			continue
		}
		f.Set(kv[i], kv[i+1])
	}
	return b.post("/cascades/policy", f)
}

func TestCascadePolicyPage(t *testing.T) {
	t.Run("as it is", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, clearPolicies(t), func(l *rpcapi.CreateLink) {
			l.PolicyDHCPFilter, l.PolicyRAFilter, l.PolicyCheckIPv6, l.PolicyMaxMac, l.PolicyVLanId, l.PolicyMaxUpload = true, true, true, 12, 77, 4294967295
		})
		page := b.get(polURL(""))
		if page.Code != 200 {
			t.Fatalf("%d", page.Code)
		}
		body := page.Body.String()
		for _, p := range softether.CascadePolicies {
			tag := inputTag(t, body, "policy_"+p.Name)
			if p.Numeric != strings.Contains(tag, `inputmode="numeric"`) {
				t.Errorf("%s: %s", p.Name, tag)
			}
			if !p.Numeric && !strings.Contains(tag, `type="checkbox"`) {
				t.Errorf("%s is not a check box: %s", p.Name, tag)
			}
		}
		for name, on := range map[string]bool{"DHCPFilter": true, "RAFilter": true, "CheckIPv6": true, "CheckMac": false, "FilterNonIP": false} {
			if got := strings.Contains(inputTag(t, body, "policy_"+name), " checked"); got != on {
				t.Errorf("%s: checked = %v, want %v", name, got, on)
			}
		}
		for name, v := range map[string]string{"MaxMac": "12", "VLanId": "77", "MaxUpload": "4294967295", "MaxIP": "0"} {
			if tag := inputTag(t, body, "policy_"+name); !strings.Contains(tag, `value="`+v+`"`) {
				t.Errorf("%s: %s, want value %s", name, tag, v)
			}
		}
		wantBody(t, page, e.tr("cascades.pol_title"), e.tr("cascades.pol_note"))
		if tag := tabTag(body, html.EscapeString(polURL(""))); !strings.Contains(tag, `aria-current="page"`) {
			t.Errorf("tab: %q", tag)
		}
		// The policies a cascade does not use, and those the page does not edit,
		// are not in the form.
		for _, no := range []string{"Access", "NoBridge", "NoRouting", "MonitorPort", "MaxConnection", "TimeOut", "FixPassword",
			"MultiLogins", "NoQoS", "NoRoutingV6", "NoSavePassword", "AutoDisconnect", "NoIPv6DefaultRouterInRAWhenIPv6", "Ver3"} {
			if strings.Contains(body, `name="policy_`+no+`"`) {
				t.Errorf("the form has policy_%s", no)
			}
		}
		if strings.Contains(body, "!cascades.") {
			t.Error("a catalog key is missing")
		}
	})
	// The name and the explanation of every policy, in the language of the page.
	for _, lang := range []string{"en", "it"} {
		t.Run("texts "+lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedConn(t, e)
			page := b.get(polURL(""))
			for _, p := range softether.CascadePolicies {
				wantBody(t, page, e.cat.T(lang, "policy."+p.Name), e.cat.T(lang, "policy."+p.Name+"_help"))
			}
		})
	}
	t.Run("the four policies whose JSON names were wrong are read", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, clearPolicies(t), func(l *rpcapi.CreateLink) {
			l.PolicyCheckMac, l.PolicyCheckIP, l.PolicyRAFilter, l.PolicyCheckIPv6 = true, true, true, true
		})
		body := b.get(polURL("")).Body.String()
		for _, n := range []string{"CheckMac", "CheckIP", "RAFilter", "CheckIPv6"} {
			if !strings.Contains(inputTag(t, body, "policy_"+n), " checked") {
				t.Errorf("%s is not shown as on", n)
			}
		}
	})
}

func TestCascadePolicySave(t *testing.T) {
	t.Run("spaces around a number are ignored, spaces alone are 0", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, clearPolicies(t))
		wantRedirect(t, polPost(b, "policy_MaxMac", " 12 ", "policy_VLanId", "77\t", "policy_MaxIP", "   "), polURL("cascades.saved"))
		wantConfig(t, e, before, func(c *rpcapi.CreateLink) {
			setAllPolicies(c)
			c.PolicyMaxMac, c.PolicyVLanId, c.PolicyMaxIP = 12, 77, 0
		})
	})
	t.Run("all 25 set", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, clearPolicies(t))
		wantRedirect(t, polPost(b), polURL("cascades.saved"))
		// The four of spec 3.14 are in setAllPolicies like the others.
		wantConfig(t, e, before, setAllPolicies)
		if got := onlyLink(t, e).Config; !got.PolicyCheckMac || !got.PolicyCheckIP || !got.PolicyRAFilter || !got.PolicyCheckIPv6 {
			t.Error("a policy of spec 3.14 was not stored")
		}
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
		wantAudit(t, e, `"action":"cascade_saved"`, `"hub":"DEFAULT"`, `"object":"verso-b"`, `"detail":"policy"`, `"method":"SetLink"`, `"result":"ok"`)
		// What the page shows afterwards is what was saved.
		body := b.get(polURL("cascades.saved")).Body.String()
		for _, p := range softether.CascadePolicies {
			tag := inputTag(t, body, "policy_"+p.Name)
			if n, ok := polNumbers[p.Name]; ok {
				if !strings.Contains(tag, `value="`+strconv.FormatUint(uint64(n), 10)+`"`) {
					t.Errorf("%s: %s", p.Name, tag)
				}
			} else if !strings.Contains(tag, " checked") {
				t.Errorf("%s is not shown as on", p.Name)
			}
		}
	})
	t.Run("a switch that is not checked is 0, a number left empty is 0", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, func(l *rpcapi.CreateLink) { setAllPolicies(l) })
		kv := []string{}
		for _, p := range softether.CascadePolicies {
			if _, ok := polNumbers[p.Name]; ok {
				kv = append(kv, "policy_"+p.Name, "")
			} else {
				kv = append(kv, "-policy_"+p.Name, "")
			}
		}
		wantRedirect(t, polPost(b, kv...), polURL("cascades.saved"))
		wantConfig(t, e, before, clearPolicies(t))
	})
	t.Run("one policy at a time", func(t *testing.T) {
		for _, p := range softether.CascadePolicies {
			t.Run(p.Name, func(t *testing.T) {
				e, b := listenerBrowser(t)
				before := seedConn(t, e, clearPolicies(t))
				kv := []string{}
				for _, q := range softether.CascadePolicies {
					if q.Name != p.Name {
						if q.Numeric {
							kv = append(kv, "policy_"+q.Name, "")
						} else {
							kv = append(kv, "-policy_"+q.Name, "")
						}
					}
				}
				v := "1"
				if p.Numeric {
					v = "7"
				}
				kv = append(kv, "policy_"+p.Name, v)
				wantRedirect(t, polPost(b, kv...), polURL("cascades.saved"))
				want := before
				if err := softether.SetPolicy(&want, p.Name, 1); err != nil {
					t.Fatal(err)
				}
				if p.Numeric {
					if err := softether.SetPolicy(&want, p.Name, 7); err != nil {
						t.Fatal(err)
					}
				}
				wantConfig(t, e, want, nil)
			})
		}
	})
	t.Run("what the page does not edit stays, and version 3 is always sent", func(t *testing.T) {
		e, b := listenerBrowser(t)
		before := seedConn(t, e, clearPolicies(t))
		// The fixture holds the policies the page does not edit, all at values
		// that are not zero: Access, MaxConnection, TimeOut, MultiLogins,
		// AutoDisconnect, NoBridge, NoRouting, MonitorPort, FixPassword, NoQoS and
		// the others (TestSeedConnIsExhaustive).
		for _, zero := range []bool{before.PolicyAccess == false, before.PolicyMaxConnection == 0, before.PolicyTimeOut == 0, before.PolicyNoBridge == false,
			before.PolicyNoRouting == false, before.PolicyMonitorPort == false, before.PolicyFixPassword == false, before.PolicyMultiLogins == 0,
			before.PolicyAutoDisconnect == 0, before.PolicyNoQoS == false, before.PolicyNoRoutingV6 == false, before.PolicyNoSavePassword == false,
			before.PolicyNoIPv6DefaultRouterInRAWhenIPv6 == false} {
			if zero {
				t.Fatal("the fixture has a policy the page does not edit at zero")
			}
		}
		wantRedirect(t, polPost(b), polURL("cascades.saved"))
		wantConfig(t, e, before, setAllPolicies)
		sent := sentLink(t, e)
		if !sent.PolicyVer3 {
			t.Error("the version 3 policies were sent without PolicyVer3")
		}
		if sent.PolicyMaxConnection != before.PolicyMaxConnection || sent.PolicyTimeOut != before.PolicyTimeOut || !sent.PolicyAccess {
			t.Error("Access, MaxConnection or TimeOut was not sent as it was")
		}
	})
	// GetLink always reads version 3 as true, so no request can show it: the edit
	// is asked directly with a configuration that says false.
	t.Run("version 3 is set whatever was read", func(t *testing.T) {
		e, _ := listenerBrowser(t)
		r := httptest.NewRequest("POST", "/cascades/policy", nil)
		r.PostForm = url.Values{}
		var l rpcapi.CreateLink
		if errs := e.srv.policyEdit(r, map[string]bool{})(&l); len(errs) != 0 {
			t.Fatal(errs)
		}
		if !l.PolicyVer3 {
			t.Error("PolicyVer3 is false")
		}
	})
	t.Run("online", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		setOnline(t, e, "DEFAULT", "verso-b")
		wantRedirect(t, polPost(b), polURL("cascades.saved_online"))
		wantBody(t, b.get(polURL("cascades.saved_online")), e.tr("cascades.saved_online"), `action="/cascades/reconnect"`)
		if e.fake.MethodCount("SetLinkOffline") != 0 {
			t.Error("the cascade was reconnected")
		}
	})
	// Each limit of spec 3.24, on both sides.
	t.Run("the limits are inclusive", func(t *testing.T) {
		for name, max := range map[string]uint64{"MaxMac": 65535, "MaxIP": 65535, "MaxIPv6": 65535, "VLanId": 4095, "MaxUpload": 4294967295, "MaxDownload": 4294967295} {
			t.Run(name, func(t *testing.T) {
				e, b := listenerBrowser(t)
				seedConn(t, e, clearPolicies(t))
				field := "policy_" + name
				wantRedirect(t, polPost(b, field, strconv.FormatUint(max, 10)), polURL("cascades.saved"))
				stored := onlyLink(t, e).Config
				got, _ := softether.PolicyValue(&stored, name)
				if uint64(got) != max {
					t.Errorf("stored %d, want %d", got, max)
				}
				writes := setLinks(e)
				r := polPost(b, field, strconv.FormatUint(max+1, 10))
				if r.Code != 400 {
					t.Fatalf("%d", r.Code)
				}
				key := "policy.number_bad_zero"
				if name == "VLanId" {
					key = "policy.number_bad_vlan" // 0 is no tag, not no limit
				}
				wantFieldError(t, r, field, e.tr(key, 1, max))
				if setLinks(e) != writes {
					t.Error("SetLink was called")
				}
			})
		}
	})
}

func TestCascadePolicyBadForm(t *testing.T) {
	for _, tc := range []struct {
		name, field, value string
	}{
		{"text", "policy_MaxMac", "molti"},
		{"negative", "policy_MaxIP", "-1"},
		{"a sign", "policy_MaxIPv6", "+5"},
		{"decimal", "policy_MaxUpload", "1.5"},
		{"a space inside", "policy_MaxDownload", "5 5"},
		{"hexadecimal", "policy_MaxMac", "0x10"},
		{"an exponent", "policy_MaxMac", "1e3"},
		{"an Arabic digit", "policy_MaxMac", "٣"},
		{"VLAN 4096", "policy_VLanId", "4096"},
		{"VLAN 70000", "policy_VLanId", "70000"},
		{"MAC 65536", "policy_MaxMac", "65536"},
		{"IP 99999999999999999999", "policy_MaxIP", "99999999999999999999"},
		{"bandwidth over 32 bits", "policy_MaxDownload", "4294967296"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			before := seedConn(t, e)
			writes := setLinks(e)
			r := polPost(b, tc.field, tc.value)
			if r.Code != 400 {
				t.Fatalf("%d\n%s", r.Code, r.Body.String())
			}
			// The error is under the field of the number, and says its limit.
			wantFieldError(t, r, tc.field, "")
			// html/template writes a plus sign in an attribute as &#43;.
			if !strings.Contains(r.Body.String(), strings.ReplaceAll(html.EscapeString(tc.value), "+", "&#43;")) {
				t.Error("what was typed is not shown again")
			}
			if setLinks(e) != writes {
				t.Error("SetLink was called")
			}
			wantConfig(t, e, before, nil)
			if tag := tabTag(r.Body.String(), html.EscapeString(polURL(""))); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("the Policy tab is not the current one: %q", tag)
			}
			if strings.Contains(e.audit.String(), `"detail":"policy"`) {
				t.Error("a save that was refused before the server was asked is in the audit")
			}
		})
	}
	t.Run("every problem at once, and the switches are shown as sent", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, clearPolicies(t))
		r := polPost(b, "policy_MaxMac", "x", "policy_VLanId", "5000", "-policy_CheckMac", "")
		if r.Code != 400 {
			t.Fatalf("%d", r.Code)
		}
		wantBody(t, r, `<span class="err" id="policy_MaxMac-e">`, `<span class="err" id="policy_VLanId-e">`)
		body := r.Body.String()
		if strings.Contains(inputTag(t, body, "policy_CheckMac"), " checked") || !strings.Contains(inputTag(t, body, "policy_CheckIP"), " checked") {
			t.Error("the switches are not shown as they were sent")
		}
	})
	t.Run("a form that no page makes", func(t *testing.T) {
		for name, kv := range map[string][]string{
			"switch with another value": {"policy_CheckMac", "yes"},
			"switch with 0":             {"policy_CheckMac", "0"},
			"switch repeated":           {"+policy_CheckMac", "1"},
			"number repeated":           {"+policy_MaxMac", "5"},
			"missing Hub":               {"hub", ""},
			"bad Hub":                   {"hub", "a/b"},
			"blank name":                {"name", " "},
		} {
			t.Run(name, func(t *testing.T) {
				e, b := listenerBrowser(t)
				seedConn(t, e)
				n := e.fake.Requests()
				f := actForm(b)
				for i := 0; i+1 < len(kv); i += 2 {
					if strings.HasPrefix(kv[i], "+") {
						f.Add(kv[i][1:], kv[i+1])
						f.Add(kv[i][1:], kv[i+1])
					} else {
						f.Set(kv[i], kv[i+1])
					}
				}
				if r := b.post("/cascades/policy", f); r.Code != 400 {
					t.Errorf("%d", r.Code)
				}
				if e.fake.Requests() != n {
					t.Error("the server was called")
				}
			})
		}
	})
}

func TestCascadePolicyGone(t *testing.T) {
	t.Run("deleted", func(t *testing.T) {
		e, b := listenerBrowser(t)
		wantRedirect(t, polPost(b), "/cascades?notice=cascades.not_found")
		wantRedirect(t, b.get(polURL("")), "/cascades?notice=cascades.not_found")
		if setLinks(e) != 0 {
			t.Error("SetLink was called")
		}
	})
	t.Run("not stand-alone", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		if r := polPost(b); r.Code != 409 {
			t.Fatalf("%d", r.Code)
		}
		wantRedirect(t, b.get(polURL("")), "/cascades")
		if e.fake.MethodCount("GetLink") != 0 || setLinks(e) != 0 {
			t.Error("the server was asked")
		}
	})
	t.Run("no CSRF token", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e)
		if r := polPost(b, "csrf", "wrong"); r.Code != 403 {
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
		if r := polPost(b); r.Code == 303 {
			t.Fatalf("redirected to %s", r.Header().Get("Location"))
		}
		wantConfig(t, e, before, nil)
		wantAudit(t, e, `"detail":"policy"`, `"result":"refused"`)
	})
	t.Run("an answer lost", func(t *testing.T) {
		e, b := listenerBrowser(t)
		seedConn(t, e, clearPolicies(t))
		e.fake.DropAfter("SetLink")
		wantRedirect(t, polPost(b), polURL("cascades.saved"))
		if setLinks(e) != 1 {
			t.Errorf("SetLink called %d times", setLinks(e))
		}
		e2, b2 := listenerBrowser(t)
		before := seedConn(t, e2, clearPolicies(t))
		e2.fake.DropBefore("SetLink")
		wantBody(t, polPost(b2), e2.tr("cascades.save_not_applied", isolate("verso-b")))
		wantConfig(t, e2, before, nil)
	})
}

// Every policy of the form has its name and its explanation in both catalogs:
// the texts of the POL_<id> and POL_EX_<id> entries of the string tables of
// SoftEther. A catalog that lacks one would fall back to English without a word
// (Catalog.T), so the languages are read one by one.
func TestCascadePolicyCatalog(t *testing.T) {
	e, _ := listenerBrowser(t)
	if len(softether.CascadePolicies) != 25 {
		t.Fatalf("%d policies", len(softether.CascadePolicies))
	}
	seen := map[string]string{}
	for _, lang := range []string{"en", "it"} {
		for _, p := range softether.CascadePolicies {
			for _, key := range []string{"policy." + p.Name, "policy." + p.Name + "_help"} {
				text, ok := e.cat[lang][key]
				if !ok || strings.TrimSpace(text) == "" {
					t.Errorf("%s: no %s", lang, key)
					continue
				}
				if strings.ContainsAny(text, "\r\n\t") || text != strings.TrimSpace(text) {
					t.Errorf("%s %s: stray white space: %q", lang, key, text)
				}
				if other, dup := seen[lang+"\x00"+text]; dup {
					t.Errorf("%s: %s and %s have the same text", lang, key, other)
				}
				seen[lang+"\x00"+text] = key
			}
			// An explanation is a sentence, longer than the name it explains.
			if len(e.cat[lang]["policy."+p.Name+"_help"]) <= len(e.cat[lang]["policy."+p.Name]) {
				t.Errorf("%s %s: the explanation is not longer than the name", lang, p.Name)
			}
		}
	}
	// A few texts of the tables, word for word.
	for lang, want := range map[string]map[string]string{
		"en": {"policy.DHCPFilter": "Filter DHCP Packets (IPv4)", "policy.VLanId": "VLAN ID (IEEE802.1Q)", "policy.MaxUpload": "Upload Bandwidth"},
		// The policy names are SoftEther object names: English also in the Italian interface.
		"it": {"policy.DHCPFilter": "Filter DHCP Packets (IPv4)", "policy.VLanId": "VLAN ID (IEEE802.1Q)", "policy.MaxUpload": "Upload Bandwidth"},
	} {
		for key, text := range want {
			if got := e.cat[lang][key]; got != text {
				t.Errorf("%s %s = %q, want %q", lang, key, got, text)
			}
		}
	}
	// The groups of the page hold the 25 policies, each once.
	var count int
	names := map[string]bool{}
	for _, g := range (cascadeData{}).PolicyForm().Groups {
		if _, ok := e.cat["en"][g.Title]; !ok {
			t.Errorf("group title %s has no text", g.Title)
		}
		if _, ok := e.cat["it"][g.Title]; !ok {
			t.Errorf("group title %s has no Italian text", g.Title)
		}
		for _, p := range g.Policies {
			count++
			if names[p.Name] {
				t.Errorf("%s is in two groups", p.Name)
			}
			names[p.Name] = true
		}
	}
	for _, p := range softether.CascadePolicies {
		if !names[p.Name] {
			t.Errorf("%s is in no group", p.Name)
		}
	}
	if count != 25 {
		t.Errorf("%d policies in the groups", count)
	}
}

// The secrets of the cascade are in no page of the tab and no log line.
func TestCascadePolicyNoSecrets(t *testing.T) {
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

	seedConn(t, e)
	var pages []string
	add := func(r *httptest.ResponseRecorder) { pages = append(pages, r.Body.String()) }
	add(b.get(polURL("")))
	add(polPost(b))
	add(b.get(polURL("cascades.saved")))
	add(polPost(b, "policy_MaxMac", "x")) // 400
	fake.RefuseOnce("SetLink", 52)
	add(polPost(b))
	fake.DropAfter("SetLink")
	add(polPost(b))
	fake.DropBefore("SetLink")
	add(polPost(b))
	add(b.get(polURL("")))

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
	for _, want := range []string{`"action":"cascade_saved"`, `"detail":"policy"`, `"msg":"rpc call","method":"SetLink"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s", want)
		}
	}
}
