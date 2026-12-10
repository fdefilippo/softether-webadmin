// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/acl"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// ruleFormRE is the form of the rule page.
var ruleFormRE = regexp.MustCompile(`(?s)<form class="acl-form[^"]*" method="post" action="/hub/access/rule">.*?</form>`)

// ruleFormOf is the form of the rule page in body, or fails.
func ruleFormOf(t *testing.T, body string) string {
	t.Helper()
	f := ruleFormRE.FindString(body)
	if f == "" {
		t.Fatalf("no rule form\n%s", body)
	}
	return f
}

var (
	inputRE  = regexp.MustCompile(`<input\b([^>]*)>`)
	selectRE = regexp.MustCompile(`(?s)<select\b([^>]*)>(.*?)</select>`)
	optionRE = regexp.MustCompile(`<option\b([^>]*)>`)
	attrRE   = regexp.MustCompile(`\s([a-z][a-z-]*)(?:="([^"]*)")?`)
)

// tagAttrs are the attributes of a tag, its values unescaped.
func tagAttrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRE.FindAllStringSubmatch(s, -1) {
		out[m[1]] = html.UnescapeString(m[2])
	}
	return out
}

// has reports whether the attributes hold name.
func has(a map[string]string, name string) bool { _, ok := a[name]; return ok }

// submitted is what a browser sends from form: the controls that are not
// disabled, the boxes and radios only when checked, a select its selected
// option (the first when none is).
func submitted(form string) url.Values {
	v := url.Values{}
	for _, m := range inputRE.FindAllStringSubmatch(form, -1) {
		a := tagAttrs(m[1])
		if has(a, "disabled") || a["name"] == "" {
			continue
		}
		switch a["type"] {
		case "checkbox", "radio":
			if !has(a, "checked") {
				continue
			}
		}
		v.Add(a["name"], a["value"])
	}
	for _, m := range selectRE.FindAllStringSubmatch(form, -1) {
		a := tagAttrs(m[1])
		if has(a, "disabled") || a["name"] == "" {
			continue
		}
		opts := optionRE.FindAllStringSubmatch(m[2], -1)
		if len(opts) == 0 {
			continue
		}
		val := tagAttrs(opts[0][1])["value"]
		for _, o := range opts {
			if oa := tagAttrs(o[1]); has(oa, "selected") {
				val = oa["value"]
			}
		}
		v.Add(a["name"], val)
	}
	return v
}

// controlOf is the attributes of the input or select called name in form.
func controlOf(t *testing.T, form, name string) map[string]string {
	t.Helper()
	for _, m := range inputRE.FindAllStringSubmatch(form, -1) {
		if a := tagAttrs(m[1]); a["name"] == name && a["type"] != "hidden" {
			return a
		}
	}
	for _, m := range selectRE.FindAllStringSubmatch(form, -1) {
		if a := tagAttrs(m[1]); a["name"] == name {
			return a
		}
	}
	t.Fatalf("no control %s\n%s", name, form)
	return nil
}

// ruleGet opens the rule page at query, which must answer 200.
func ruleGet(t *testing.T, b *browser, query string) string {
	t.Helper()
	r := b.get("/hub/access/rule?hub=HQ&" + query)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	return r.Body.String()
}

// rulePost posts form with a fresh csrf.
func rulePost(b *browser, form url.Values) *httptest.ResponseRecorder {
	form.Set("csrf", b.sessionCSRF())
	return b.post("/hub/access/rule", form)
}

// noWrite fails if SetAccessList was called.
func noWrite(t *testing.T, e *env) {
	t.Helper()
	if n := e.fake.MethodCount("SetAccessList"); n != 0 {
		t.Errorf("SetAccessList called %d times", n)
	}
}

// accessDiscardDelay is a Discard rule with a delay the server ignores.
func accessDiscardDelay() rpcapi.Access {
	return acl.ReadForm(rpcapi.Access{Note: "d", Active: true, Priority: 50, Discard: true, Delay: 100, Protocol: 17})
}

func TestHubAccessRuleGet(t *testing.T) {
	e, server, hub := accessEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			ver := pageVer(t, b, accessHQ)
			body := ruleGet(t, b, "id=2&ver="+ver)
			wantBody(t, httptestBody(body), e.tr("hubacl.rule_title", "2", "IPv4"), e.tr("hub.save"))
			f := ruleFormOf(t, body)
			got := submitted(f)
			want := acl.RuleValues(accessFull())
			for _, n := range acl.RuleFields {
				if got.Get(n) != want[n] {
					t.Errorf("%s = %q, want %q", n, got.Get(n), want[n])
				}
			}
			for k, v := range map[string]string{"hub": "HQ", "ver": ver, "id": "2", "ipv6": "0", "clone": ""} {
				if vals, ok := got[k]; !ok || len(vals) != 1 || vals[0] != v {
					t.Errorf("hidden %s = %q, want %q", k, vals, v)
				}
			}
			for _, m := range []string{`class="acl-form`, `data-acl="ports"`, `data-acl="tcp"`, `data-acl="pass"`, `data-acl="src-mac"`, `data-acl="dst-mac"`, `data-acl="number"`} {
				if !strings.Contains(f, m) {
					t.Errorf("the form lacks %s", m)
				}
			}
			for _, sec := range []string{"general", "addresses", "protocol", "users", "mac", "advanced"} {
				if !strings.Contains(body, `href="#acl-`+sec+`"`) || !strings.Contains(f, `id="acl-`+sec+`"`) {
					t.Errorf("no section %s with its link", sec)
				}
			}
			if strings.Contains(f, " disabled") || strings.Contains(f, " readonly") {
				t.Errorf("a control is off\n%s", f)
			}
			if strings.Contains(body, `id="acl-ignored"`) {
				t.Error("values ignored on a rule that has none")
			}
			wantBody(t, httptestBody(body), e.tr("hubacl.help_user"), e.tr("hubacl.help_redirect"), e.tr("hubacl.only_tcp_udp"), e.tr("hubacl.only_tcp"), e.tr("hubacl.only_pass"))
			if strings.Contains(body, e.tr("hubacl.no_cap")) {
				t.Error("a capability is missing")
			}
		})
	}
	t.Run("Discard with a delay: values ignored", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetAccessRules("HQ", []rpcapi.Access{accessDiscardDelay()})
		body := ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))
		_, box, ok := strings.Cut(body, `id="acl-ignored"`)
		if !ok {
			t.Fatalf("no box of values ignored\n%s", body)
		}
		box, _, _ = strings.Cut(box, "</section>")
		if !strings.Contains(box, e.tr("hubacl.delay")) || !strings.Contains(box, html.EscapeString(e.tr("hubacl.ignored_head"))) {
			t.Errorf("the delay is not among the values ignored\n%s", box)
		}
		if got := submitted(ruleFormOf(t, body)); got.Get("delay") != "100" || got.Get("action") != "discard" {
			t.Errorf("delay %q action %q", got.Get("delay"), got.Get("action"))
		}
	})
	t.Run("new rules", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		body := ruleGet(t, server, "new=6")
		wantBody(t, httptestBody(body), e.tr("hubacl.new_title", "IPv6"))
		got := submitted(ruleFormOf(t, body))
		// As the Server Manager: enabled, priority 100 over the highest.
		for k, v := range map[string]string{"ipv6": "1", "id": "", "clone": "", "active": "on", "priority": "300", "src_all": "on", "dst_all": "on", "protocol": "any", "action": "pass"} {
			if got.Get(k) != v {
				t.Errorf("%s = %q, want %q", k, got.Get(k), v)
			}
		}
		if got.Get("ver") != pageVer(t, server, accessHQ) {
			t.Error("the form of a new rule has no ver")
		}
		e.fake.SetAccessRules("HQ", nil)
		if got := submitted(ruleFormOf(t, ruleGet(t, server, "new=4"))); got.Get("priority") != "1000" || got.Get("ipv6") != "0" {
			t.Errorf("empty list: priority %q ipv6 %q", got.Get("priority"), got.Get("ipv6"))
		}
	})
	t.Run("bad queries", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		for name, q := range map[string]string{
			"two ids":      "id=1&id=2&ver=" + ver,
			"id and new":   "id=1&new=4&ver=" + ver,
			"bad new":      "new=5",
			"id not a num": "id=x&ver=" + ver,
			"no such rule": "id=9&ver=" + ver,
		} {
			if r := server.get("/hub/access/rule?hub=HQ&" + q); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		wantRedirect(t, server.get("/hub/access/rule?hub=HQ"), accessHQ)
		// The list changed: ID 1 may be another rule now.
		wantRedirect(t, server.get("/hub/access/rule?hub=HQ&id=1&ver=0000000000000000"), accessHQ+"&notice=hubacl.conflict")
		noWrite(t, e)
	})
}

// httptestBody wraps body for wantBody.
func httptestBody(body string) *httptest.ResponseRecorder {
	r := httptest.NewRecorder()
	r.Body.WriteString(body)
	return r
}

func TestHubAccessRuleCSS(t *testing.T) {
	css, err := os.ReadFile("assets/static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	// The blocks of @supports selector(:has(*)), by brace matching.
	var blocks []string
	s := string(css)
	for {
		i := strings.Index(s, "@supports selector(:has(*))")
		if i < 0 {
			break
		}
		s = s[i:]
		open := strings.IndexByte(s, '{')
		depth, end := 0, -1
		for j := open; j < len(s); j++ {
			switch s[j] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth == 0 {
				end = j
				break
			}
		}
		if end < 0 {
			t.Fatal("an @supports block is not closed")
		}
		blocks = append(blocks, s[:end+1])
		s = s[end+1:]
	}
	var acl string
	for _, b := range blocks {
		if strings.Contains(b, ".acl-form") {
			acl += b
		}
	}
	for _, want := range []string{`.acl-form:has(`, `[data-acl="ports"]`, `[data-acl="tcp"]`, `[data-acl="pass"]`, `[data-acl="src-mac"]`, `[data-acl="dst-mac"]`, `[data-acl="number"]`, `#protocol option[value="number"]:checked`, `:not(.has-err)`} {
		if !strings.Contains(acl, want) {
			t.Errorf("no %s inside @supports selector(:has(*))", want)
		}
	}
	rest := string(css)
	for _, b := range blocks {
		rest = strings.Replace(rest, b, "", 1)
	}
	if strings.Contains(rest, ".acl-form:has(") || strings.Contains(rest, ".acl-form:not(:has(") {
		t.Error("an .acl-form:has( rule outside @supports")
	}
}

func TestHubAccessRuleEdit(t *testing.T) {
	t.Run("Review Focus 1 and 4: the note only", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		const note = "a&b #1% ‏עברית‏"
		form := submitted(ruleFormOf(t, ruleGet(t, server, "id=2&ver="+pageVer(t, server, accessHQ))))
		form.Set("note", note)
		wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
		want := accessFull()
		want.Note = note
		wantRule(t, e, note, want)
		wantRule(t, e, accessNote, accessSimple())
		if n := e.fake.MethodCount("SetAccessList"); n != 1 {
			t.Errorf("SetAccessList called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_access_saved"`, `"object":"2"`, `"detail":"edited"`, `"method":"SetAccessList"`, `"result":"ok"`)
		for _, s := range []string{"עברית", "a&b", "tecnici", "portal.example"} {
			if e.auditHas(s) {
				t.Errorf("%q in the audit", s)
			}
		}
		// The form shows it back as it is.
		body := ruleGet(t, server, "id=2&ver="+pageVer(t, server, accessHQ))
		if got := submitted(ruleFormOf(t, body)).Get("note"); got != note {
			t.Errorf("note shown %q", got)
		}
	})
	t.Run("a note with a character above U+FFFF", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		for _, c := range []struct{ note, key string }{
			{"a&b #1% ‏עברית‏ 𝄞", "hubacl.err_note_nonbmp"},
			{"emoji \U0001F600", "hubacl.err_note_nonbmp"},
			{"a\tb", "hubacl.err_note_bad"},
		} {
			form := submitted(ruleFormOf(t, ruleGet(t, server, "id=2&ver="+pageVer(t, server, accessHQ))))
			form.Set("note", c.note)
			r := rulePost(server, form)
			if r.Code != http.StatusOK {
				t.Fatalf("%q: code %d", c.note, r.Code)
			}
			f := ruleFormOf(t, r.Body.String())
			if a := controlOf(t, f, "note"); a["aria-invalid"] != "true" || !strings.Contains(a["aria-describedby"], "note-e") {
				t.Errorf("%q: note %v", c.note, a)
			}
			wantBody(t, r, `id="note-e">`+html.EscapeString(e.tr(c.key))+"<")
			if got := submitted(f).Get("note"); got != c.note {
				t.Errorf("%q: the form shows %q", c.note, got)
			}
		}
		noWrite(t, e)
		wantRule(t, e, "full", accessFull())
	})
	t.Run("a note above U+FFFF left as it is", func(t *testing.T) {
		// A rule made elsewhere keeps its note when only another field changes.
		e, server, _ := propsEnv(t)
		old := accessSimple()
		old.Note = "vpncmd 𝄞"
		e.fake.SetAccessRules("HQ", []rpcapi.Access{old})
		form := submitted(ruleFormOf(t, ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))))
		form.Set("priority", "101")
		wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
		want := old
		want.Priority = 101
		wantRule(t, e, old.Note, want)
	})
	t.Run("Review Focus 3: Discard with a delay", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetAccessRules("HQ", []rpcapi.Access{accessDiscardDelay()})
		form := submitted(ruleFormOf(t, ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))))
		form.Set("priority", "60")
		wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
		want := accessDiscardDelay()
		want.Priority = 60
		wantRule(t, e, "d", want)
	})
	t.Run("Review Focus 3: a delay changed on a Discard rule", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetAccessRules("HQ", []rpcapi.Access{accessDiscardDelay()})
		form := submitted(ruleFormOf(t, ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))))
		form.Set("delay", "200")
		r := rulePost(server, form)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubacl.err_not_applicable"))
		f := ruleFormOf(t, r.Body.String())
		if a := controlOf(t, f, "delay"); a["aria-invalid"] != "true" || a["value"] != "200" {
			t.Errorf("delay %v", a)
		}
		// The field shows, though the rule is a Discard one.
		if !regexp.MustCompile(`class="[^"]*\bhas-err\b[^"]*" data-acl="pass"`).MatchString(f) {
			t.Errorf("the Advanced part with an error can hide\n%s", f)
		}
		noWrite(t, e)
		wantRule(t, e, "d", accessDiscardDelay())
		if e.auditHas("hub_access_saved") {
			t.Error("an invalid form is in the audit")
		}
	})
	t.Run("invalid form: port 0", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))))
		form.Set("dst_port_start", "0")
		form.Set("note", "kept <here>")
		r := rulePost(server, form)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		f := ruleFormOf(t, r.Body.String())
		a := controlOf(t, f, "dst_port_start")
		if a["aria-invalid"] != "true" || !strings.Contains(a["aria-describedby"], "dst_port_start-e") {
			t.Errorf("dst_port_start %v", a)
		}
		wantBody(t, r, `id="dst_port_start-e">`+e.tr("hubacl.err_port")+"<")
		if got := submitted(f); got.Get("note") != "kept <here>" || got.Get("ver") != form.Get("ver") {
			t.Errorf("the form lost what was sent: note %q ver %q", got.Get("note"), got.Get("ver"))
		}
		if controlOf(t, f, "priority")["aria-invalid"] != "" {
			t.Error("a valid field is marked invalid")
		}
		noWrite(t, e)
	})
	t.Run("invalid form: protocol number 256 never hides", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))))
		form.Set("protocol", "number")
		form.Set("protocol_number", "256")
		r := rulePost(server, form)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		f := ruleFormOf(t, r.Body.String())
		if !regexp.MustCompile(`class="[^"]*\bhas-err\b[^"]*" data-acl="number"`).MatchString(f) {
			t.Errorf("the protocol number with an error can hide\n%s", f)
		}
		if got := submitted(f).Get("protocol_number"); got != "256" {
			t.Errorf("protocol_number shown %q", got)
		}
		noWrite(t, e)
	})
	t.Run("a field twice", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))))
		for _, n := range []string{"note", "ver", "id", "ipv6", "clone", "confirm"} {
			f := url.Values{}
			for k, v := range form {
				f[k] = append([]string(nil), v...)
			}
			f.Add(n, "x")
			if n == "confirm" {
				f.Add(n, "yes")
			}
			if r := rulePost(server, f); r.Code != http.StatusBadRequest {
				t.Errorf("%s twice: code %d", n, r.Code)
			}
		}
		noWrite(t, e)
	})
	t.Run("conflict", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))))
		other := acl.ReadForm(rpcapi.Access{Note: "vpncmd", Active: true, Priority: 1})
		e.fake.SetAccessRules("HQ", []rpcapi.Access{other, accessSimple(), accessFull()})
		form.Set("note", "mine")
		r := rulePost(server, form)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubacl.conflict"), `href="`+html.EscapeString(accessHQ)+`"`, e.tr("hubacl.current_list"))
		f := ruleFormOf(t, r.Body.String())
		if got := submitted(f); got.Get("note") != "mine" || got.Get("priority") != "100" {
			t.Errorf("note %q priority %q", got.Get("note"), got.Get("priority"))
		}
		// Sending it again would fail the same way: no Save button.
		if !regexp.MustCompile(`<button[^>]* disabled aria-describedby="acl-conflict"`).MatchString(f) {
			t.Errorf("Save is on after a conflict\n%s", f)
		}
		noWrite(t, e)
	})
	t.Run("conflict on a new rule: sent again on the list as it is", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, "new=4")))
		e.fake.SetAccessRules("HQ", []rpcapi.Access{accessFull()})
		form.Set("note", "new one")
		r := rulePost(server, form)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		again := submitted(ruleFormOf(t, r.Body.String()))
		if again.Get("ver") == form.Get("ver") {
			t.Fatal("the ver of the list as it was")
		}
		wantRedirect(t, rulePost(server, again), accessHQ+"&notice=hubacl.saved")
		if rules := e.fake.AccessRules("HQ"); len(rules) != 2 {
			t.Errorf("rules %+v", rules)
		}
	})
}

func TestHubAccessRuleNew(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, "new=4")))
		for k, v := range map[string]string{
			"action": "discard", "note": "nuova", "src_all": "", "src_ip": "10.1.0.0", "src_mask": "16",
			"protocol": "tcp", "dst_port_start": "443", "src_user": "tecnici",
		} {
			form.Set(k, v)
		}
		wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
		wantRule(t, e, "nuova", acl.ReadForm(rpcapi.Access{
			Note: "nuova", Active: true, Priority: 300, Discard: true,
			SrcIpAddress: "10.1.0.0", SrcSubnetMask: "255.255.0.0", Protocol: 6,
			DestPortStart: 443, DestPortEnd: 443, SrcUsername: "tecnici",
		}))
		wantRule(t, e, accessNote, accessSimple())
		wantRule(t, e, "full", accessFull())
		wantAudit(t, e, `"action":"hub_access_saved"`, `"detail":"added"`, `"result":"ok"`)
		for _, line := range strings.Split(e.audit.String(), "\n") {
			if strings.Contains(line, `"detail":"added"`) && strings.Contains(line, `"object"`) {
				t.Errorf("an addition with an object: %s", line)
			}
		}
	})
	t.Run("IPv6", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, "new=6")))
		form.Set("note", "v6")
		form.Set("dst_all", "")
		form.Set("dst_ip", "2001:db8::")
		form.Set("dst_mask", "32")
		wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
		var got *rpcapi.Access
		for _, a := range e.fake.AccessRules("HQ") {
			if a.Note == "v6" {
				got = &a
			}
		}
		if got == nil || !got.IsIPv6 || !reflect.DeepEqual(got.DestIpAddress6, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("rule %+v", got)
		}
	})
	t.Run("an IPv4 address on an IPv6 rule", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, "new=6")))
		form.Set("src_all", "")
		form.Set("src_ip", "10.0.0.1")
		form.Set("src_mask", "8")
		r := rulePost(server, form)
		wantBody(t, r, e.tr("hubacl.err_ip_family"), e.tr("hubacl.new_title", "IPv6"))
		noWrite(t, e)
	})
}

func TestHubAccessRuleClone(t *testing.T) {
	e, server, _ := accessEnv(t)
	ver := pageVer(t, server, accessHQ)
	body := ruleGet(t, server, "clone=2&ver="+ver)
	wantBody(t, httptestBody(body), e.tr("hubacl.clone_title", "IPv4", "2"))
	form := submitted(ruleFormOf(t, body))
	// As the Server Manager: the first free priority from the one of the rule.
	if form.Get("clone") != "2" || form.Get("id") != "" || form.Get("priority") != "201" || form.Get("note") != "full" {
		t.Fatalf("clone %q id %q priority %q note %q", form.Get("clone"), form.Get("id"), form.Get("priority"), form.Get("note"))
	}
	wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
	rules := e.fake.AccessRules("HQ")
	if len(rules) != 3 {
		t.Fatalf("rules %+v", rules)
	}
	want := accessFull()
	want.Priority = 201
	if got := rules[2]; !reflect.DeepEqual(withoutID(got), withoutID(want)) {
		t.Errorf("clone\n got %+v\nwant %+v", got, want)
	}
	wantRule(t, e, "full", accessFull())
	wantRule(t, e, accessNote, accessSimple())
	wantAudit(t, e, `"action":"hub_access_saved"`, `"detail":"cloned"`, `"result":"ok"`)
}

func TestHubAccessRuleHubAdmin(t *testing.T) {
	e, server, hub := accessEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_change_access_list", 1)
	ver := pageVer(t, server, accessHQ)
	body := ruleGet(t, hub, "id=2&ver="+ver)
	f := ruleFormOf(t, body)
	wantBody(t, httptestBody(body), html.EscapeString(e.tr("hub.denied_option", "no_change_access_list")))
	if !regexp.MustCompile(`<fieldset[^>]* disabled>`).MatchString(f) {
		t.Errorf("the fields are on\n%s", f)
	}
	if strings.Contains(f, "<button") {
		t.Errorf("a button on a read-only form\n%s", f)
	}
	form := submitted(f) // nothing but the hidden fields: send the values anyway
	for k, v := range acl.RuleValues(accessFull()) {
		form.Set(k, v)
	}
	form.Set("note", "forced")
	r := rulePost(hub, form)
	if r.Code != http.StatusForbidden {
		t.Fatalf("code %d", r.Code)
	}
	wantBody(t, r, html.EscapeString(e.tr("hub.denied_option", "no_change_access_list")))
	noWrite(t, e)
}

func TestHubAccessRuleStrip(t *testing.T) {
	e, server, _ := accessEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_delay_jitter_packet_loss", 1)
	body := ruleGet(t, server, "id=2&ver="+pageVer(t, server, accessHQ))
	f := ruleFormOf(t, body)
	why := e.tr("hubacl.stripped_by", "no_delay_jitter_packet_loss")
	wantBody(t, httptestBody(body), html.EscapeString(why))
	for _, n := range []string{"delay", "jitter", "loss"} {
		a := controlOf(t, f, n)
		// readonly, not disabled: a disabled field is not sent, and
		// ParseRule would read "" for a value nobody touched.
		if !has(a, "readonly") || has(a, "disabled") || !strings.Contains(a["aria-describedby"], "acl-sim-l") {
			t.Errorf("%s %v", n, a)
		}
	}
	if !strings.Contains(body, `id="acl-sim-l">`+html.EscapeString(why)+"<") {
		t.Error("the reason has no id the fields point to")
	}
	// The values travel; the server would drop them: confirmation first.
	form := submitted(f)
	if form.Get("delay") != "100" {
		t.Fatalf("delay %q", form.Get("delay"))
	}
	form.Set("note", "full2")
	r := rulePost(server, form)
	wantBody(t, r, html.EscapeString(e.tr("hubacl.loses_simulation", e.tr("hubacl.rule_n", 2), "no_delay_jitter_packet_loss")))
	noWrite(t, e)
	if !strings.Contains(r.Body.String(), `name="strips" value="10"`) {
		t.Error("the confirmation has no strips mark")
	}
	form.Set("confirm", "yes")
	form.Set("strips", "10")
	wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
	want := accessFull()
	want.Note, want.Delay, want.Jitter, want.Loss = "full2", 0, 0, 0
	wantRule(t, e, "full2", want)
}

func TestHubAccessRuleNoMACCap(t *testing.T) {
	e, server, _ := accessEnv(t)
	e.fake.SetCaps("b_support_check_mac", 0)
	body := ruleGet(t, server, "id=2&ver="+pageVer(t, server, accessHQ))
	f := ruleFormOf(t, body)
	wantBody(t, httptestBody(body), e.tr("hubacl.no_cap"))
	for _, n := range []string{"src_mac_check", "dst_mac_check"} {
		if a := controlOf(t, f, n); !has(a, "disabled") || !strings.Contains(a["aria-describedby"], "acl-mac-l") {
			t.Errorf("%s %v", n, a)
		}
	}
	for _, n := range []string{"src_mac", "src_mac_mask", "dst_mac", "dst_mac_mask"} {
		if a := controlOf(t, f, n); !has(a, "readonly") || has(a, "disabled") {
			t.Errorf("%s %v", n, a)
		}
	}
	form := submitted(f)
	if form.Get("src_mac_check") != "on" || form.Get("src_mac") != "02-00-00-00-00-01" {
		t.Fatalf("the MAC values are not sent: %v", form)
	}
	form.Set("priority", "250")
	wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
	want := accessFull()
	want.Priority = 250
	wantRule(t, e, "full", want)
}

// TestHubAccessRuleNoTCPStateCap: without b_support_check_tcp_state the
// TCP state of a rule is locked and sent by its hidden twin, so a TCP rule
// with Established saves unchanged when only the priority changes.
func TestHubAccessRuleNoTCPStateCap(t *testing.T) {
	e, server, _ := accessEnv(t)
	e.fake.SetCaps("b_support_check_tcp_state", 0)
	body := ruleGet(t, server, "id=2&ver="+pageVer(t, server, accessHQ))
	f := ruleFormOf(t, body)
	if a := controlOf(t, f, "tcp_state"); !has(a, "disabled") || !strings.Contains(a["aria-describedby"], "acl-tcp-l") {
		t.Errorf("tcp_state %v", a)
	}
	form := submitted(f)
	if form.Get("tcp_state") != "established" {
		t.Fatalf("the TCP state is not sent: %v", form)
	}
	form.Set("priority", "250")
	r := rulePost(server, form)
	if strings.Contains(r.Body.String(), e.tr("hubacl.err_not_applicable")) {
		t.Errorf("err_not_applicable on a field left alone")
	}
	wantRedirect(t, r, accessHQ+"&notice=hubacl.saved")
	want := accessFull()
	want.Priority = 250
	wantRule(t, e, "full", want)
}

// TestHubAccessRuleSinglePort: a rule to port 22 shows the end empty, and
// changing the start alone saves a single port again.
func TestHubAccessRuleSinglePort(t *testing.T) {
	e, server, _ := accessEnv(t)
	form := submitted(ruleFormOf(t, ruleGet(t, server, "id=1&ver="+pageVer(t, server, accessHQ))))
	if form.Get("dst_port_start") != "22" || form.Get("dst_port_end") != "" {
		t.Fatalf("port 22 shown as %q-%q", form.Get("dst_port_start"), form.Get("dst_port_end"))
	}
	form.Set("dst_port_start", "80")
	wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
	want := accessSimple()
	want.DestPortStart, want.DestPortEnd = 80, 80
	wantRule(t, e, accessNote, want)
}

// TestHubAccessRuleNoRedirectCap: without b_support_redirect_url_acl the
// redirect is locked and sent as it is, so a rule with one saves unchanged
// when only the priority changes; a URL changed anyway (a forced form) is
// refused, as the server would ignore it (zwi).
func TestHubAccessRuleNoRedirectCap(t *testing.T) {
	e, server, _ := accessEnv(t)
	e.fake.SetCaps("b_support_redirect_url_acl", 0)
	body := ruleGet(t, server, "id=2&ver="+pageVer(t, server, accessHQ))
	f := ruleFormOf(t, body)
	if a := controlOf(t, f, "redirect"); !has(a, "disabled") || !strings.Contains(a["aria-describedby"], "acl-redirect-l") {
		t.Errorf("redirect %v", a)
	}
	if a := controlOf(t, f, "redirect_url"); !has(a, "readonly") || has(a, "disabled") || !strings.Contains(a["aria-describedby"], "acl-redirect-l") {
		t.Errorf("redirect_url %v", a)
	}
	if !strings.Contains(body, `id="acl-redirect-l">`+html.EscapeString(e.tr("hubacl.no_cap"))+"<") {
		t.Error("no reason the fields point to")
	}
	form := submitted(f)
	if form.Get("redirect") != "on" || form.Get("redirect_url") != accessFull().RedirectUrl {
		t.Fatalf("the redirect is not sent: %v", form)
	}
	forced := url.Values{}
	for k, v := range form {
		forced[k] = slices.Clone(v)
	}
	forced.Set("redirect_url", "http://other.example/")
	r := rulePost(server, forced)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	wantBody(t, r, e.tr("hubacl.err_not_applicable"))
	noWrite(t, e)
	form.Set("priority", "250")
	wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
	want := accessFull()
	want.Priority = 250
	wantRule(t, e, "full", want)
}

// TestHubAccessRuleNoSimulationCap: without b_support_ex_acl delay, jitter
// and loss are readonly with the reason, kept when left alone, and refused
// when changed anyway (zwi).
func TestHubAccessRuleNoSimulationCap(t *testing.T) {
	e, server, _ := accessEnv(t)
	e.fake.SetCaps("b_support_ex_acl", 0)
	body := ruleGet(t, server, "id=2&ver="+pageVer(t, server, accessHQ))
	f := ruleFormOf(t, body)
	for _, n := range []string{"delay", "jitter", "loss"} {
		if a := controlOf(t, f, n); !has(a, "readonly") || has(a, "disabled") || !strings.Contains(a["aria-describedby"], "acl-sim-l") {
			t.Errorf("%s %v", n, a)
		}
	}
	if !strings.Contains(body, `id="acl-sim-l">`+html.EscapeString(e.tr("hubacl.no_cap"))+"<") {
		t.Error("no reason the fields point to")
	}
	form := submitted(f)
	if form.Get("delay") != "100" || form.Get("jitter") != "10" || form.Get("loss") != "5" {
		t.Fatalf("the values are not sent: %v", form)
	}
	form.Set("delay", "200")
	r := rulePost(server, form)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	if got := controlOf(t, ruleFormOf(t, r.Body.String()), "delay"); got["aria-invalid"] != "true" {
		t.Errorf("delay %v", got)
	}
	wantBody(t, r, e.tr("hubacl.err_not_applicable"))
	noWrite(t, e)
	form.Set("delay", "100")
	form.Set("priority", "250")
	wantRedirect(t, rulePost(server, form), accessHQ+"&notice=hubacl.saved")
	want := accessFull()
	want.Priority = 250
	wantRule(t, e, "full", want)
}

// TestHubAccessRuleKind: a rule never changes kind. A form of a rule, or of
// a copy, whose ipv6 field was changed is shown again with the form-level
// error and nothing is written (zwi).
func TestHubAccessRuleKind(t *testing.T) {
	for _, query := range []string{"id=1", "clone=1"} {
		e, server, _ := accessEnv(t)
		form := submitted(ruleFormOf(t, ruleGet(t, server, query+"&ver="+pageVer(t, server, accessHQ))))
		if form.Get("ipv6") != "0" {
			t.Fatalf("%s: ipv6 %q", query, form.Get("ipv6"))
		}
		form.Set("ipv6", "1")
		r := rulePost(server, form)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: code %d", query, r.Code)
		}
		wantBody(t, r, `<div class="alert danger" role="alert">`, html.EscapeString(e.tr("hubacl.err_kind")))
		noWrite(t, e)
		wantRule(t, e, accessNote, accessSimple())
	}
}

// TestHubAccessRuleOverLimit: with the rules over max_accesslists, the
// server refuses the save of an edit too: Save is off with the reason, and a
// forced form is shown again filled, not lost in a redirect (s0q).
func TestHubAccessRuleOverLimit(t *testing.T) {
	e, server, hub := accessEnv(t)
	e.fake.SetHubAdminOption("HQ", "max_accesslists", 1)
	reason := html.EscapeString(e.tr("hubacl.over_limit", 2, 1) + " " + e.tr("hubacl.over_delete"))
	body := ruleGet(t, hub, "id=1&ver="+pageVer(t, server, accessHQ))
	f := ruleFormOf(t, body)
	if !regexp.MustCompile(`<button class="btn primary" disabled aria-describedby="acl-limit-why">`).MatchString(f) {
		t.Errorf("Save is on\n%s", f)
	}
	if !strings.Contains(body, `id="acl-limit-why">`+reason+"<") {
		t.Errorf("no reason %q", reason)
	}
	form := submitted(f)
	form.Set("note", "typed")
	r := rulePost(hub, form)
	if r.Code != http.StatusConflict {
		t.Fatalf("code %d", r.Code)
	}
	if got := submitted(ruleFormOf(t, r.Body.String())).Get("note"); got != "typed" {
		t.Errorf("the form lost the note: %q", got)
	}
	wantBody(t, r, reason)
	noWrite(t, e)
	if !e.auditHas(`"reason":"limit"`) {
		t.Errorf("the stop is not in the log\n%s", e.audit.String())
	}
	// A new rule at the limit (the list at max) keeps the old reason.
	e.fake.SetHubAdminOption("HQ", "max_accesslists", 2)
	body = ruleGet(t, hub, "new=4")
	if !strings.Contains(body, `id="acl-limit-why">`+html.EscapeString(e.tr("hubacl.limit_reached"))+"<") {
		t.Error("no limit reason on a new rule at the limit")
	}
	if body := ruleGet(t, hub, "id=1&ver="+pageVer(t, server, accessHQ)); strings.Contains(body, `id="acl-limit-why"`) {
		t.Error("an edit at the limit (not over it) is off")
	}
}
