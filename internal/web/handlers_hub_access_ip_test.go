// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const acHQ = "/hub/access/ip?hub=HQ"

// acHost is entry 1 of acEnv: one address, allowed. The server sends a mask
// for a host entry too.
func acHost() rpcapi.Ac {
	return rpcapi.Ac{Priority: 100, IpAddress: "192.0.2.1", SubnetMask: "0.0.0.0"}
}

// acNet is entry 2 of acEnv: a network, denied.
func acNet() rpcapi.Ac {
	return rpcapi.Ac{Priority: 200, Deny: true, Masked: true, IpAddress: "10.0.0.0", SubnetMask: "255.0.0.0"}
}

// acEnv is propsEnv with the two entries on HQ.
func acEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = propsEnv(t)
	e.fake.SetACRules("HQ", []rpcapi.Ac{acHost(), acNet()})
	return e, server, hub
}

// acFormRE is the form of the entry page.
var acFormRE = regexp.MustCompile(`(?s)<form class="ac-form[^"]*" method="post" action="/hub/access/ip/rule">.*?</form>`)

// acFormOf is the form of the entry page in body, or fails.
func acFormOf(t *testing.T, body string) string {
	t.Helper()
	f := acFormRE.FindString(body)
	if f == "" {
		t.Fatalf("no entry form\n%s", body)
	}
	return f
}

// acGet opens the entry page at query, which must answer 200.
func acGet(t *testing.T, b *browser, query string) string {
	t.Helper()
	r := b.get("/hub/access/ip/rule?hub=HQ&" + query)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	return r.Body.String()
}

// noACWrite fails if SetAcList was called.
func noACWrite(t *testing.T, e *env) {
	t.Helper()
	if n := e.fake.MethodCount("SetAcList"); n != 0 {
		t.Errorf("SetAcList called %d times", n)
	}
}

// oneACWrite fails unless SetAcList was called once.
func oneACWrite(t *testing.T, e *env) {
	t.Helper()
	if n := e.fake.MethodCount("SetAcList"); n != 1 {
		t.Errorf("SetAcList called %d times", n)
	}
}

// acEntry is the entry of HQ with the address, or fails.
func acEntry(t *testing.T, e *env, ip string) rpcapi.Ac {
	t.Helper()
	for _, a := range e.fake.ACRules("HQ") {
		if a.IpAddress == ip {
			return a
		}
	}
	t.Fatalf("no entry %s in %+v", ip, e.fake.ACRules("HQ"))
	return rpcapi.Ac{}
}

func TestHubAccessIPList(t *testing.T) {
	e, server, hub := acEnv(t)
	for name, tc := range map[string]struct {
		b    *browser
		path string
	}{"server": {server, "/hub/access/ip?hub=hq"}, "hub": {hub, "/hub/access/ip"}} {
		t.Run(name, func(t *testing.T) {
			r := tc.b.get(tc.path)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			for _, k := range []string{"hubac.col_id", "hubac.col_priority", "hubac.col_action", "hubac.col_content", "hubac.col_actions"} {
				if !strings.Contains(body, ">"+e.tr(k)+"</th>") {
					t.Errorf("no column %s", k)
				}
			}
			wantBody(t, r,
				`href="/hub/access?hub=HQ" aria-current="true"><svg`, e.tr("nav.hub_access"),
				`href="/hub/access?hub=HQ">`+e.tr("hubacl.tab")+`</a>`,
				`href="/hub/access/ip?hub=HQ" aria-current="page">`+e.tr("hubac.tab")+`</a>`,
				e.tr("hubac.intro"), e.tr("hubac.refresh"), e.tr("hubac.new"),
				`href="/hub/access/ip/rule?hub=HQ&amp;new=1"`, `<div class="table-wrap">`)
			ver := verOf(t, body)
			one := accessRowOf(body, "1")
			for _, want := range []string{
				"<bdi>192.0.2.1</bdi>", ">" + e.tr("hubac.allow") + "<", ">100<",
				`href="/hub/access/ip/rule?hub=HQ&amp;id=1&amp;ver=` + ver + `"`, ">" + e.tr("hubac.edit") + "<",
				`action="/hub/access/ip/delete"`, ">" + e.tr("hubac.delete") + "<",
				`name="id" value="1"`, `name="hub" value="HQ"`, `name="ver" value="` + ver + `"`, `name="csrf"`,
			} {
				if !strings.Contains(one, want) {
					t.Errorf("row 1 lacks %s\n%s", want, one)
				}
			}
			two := accessRowOf(body, "2")
			for _, want := range []string{"<bdi>10.0.0.0/8</bdi>", ">" + e.tr("hubac.deny") + "<", ">200<"} {
				if !strings.Contains(two, want) {
					t.Errorf("row 2 lacks %s\n%s", want, two)
				}
			}
		})
	}
	t.Run("IPv6 network and a mask that is not a prefix", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetACRules("HQ", []rpcapi.Ac{
			{Priority: 1, Masked: true, IpAddress: "2001:db8::", SubnetMask: "ffff:ffff:ffff:ffff::"},
			{Priority: 2, Masked: true, IpAddress: "10.0.0.0", SubnetMask: "255.0.255.0"},
		})
		body := server.get(acHQ).Body.String()
		for _, want := range []string{"<bdi>2001:db8::/64</bdi>", "<bdi>10.0.0.0/255.0.255.0</bdi>"} {
			if !strings.Contains(body, want) {
				t.Errorf("no %s\n%s", want, body)
			}
		}
	})
	t.Run("empty", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		r := server.get(acHQ)
		wantBody(t, r, e.tr("hubac.empty"))
		wantEmptySpansAll(t, r.Body.String())
	})
	t.Run("notices come from a closed list", func(t *testing.T) {
		e, server, _ := acEnv(t)
		for _, k := range []string{"hubac.saved", "hubac.not_applied", "hubac.uncertain", "hubac.conflict"} {
			wantBody(t, server.get(acHQ+"&notice="+k), e.tr(k))
		}
		if strings.Contains(server.get(acHQ+"&notice=hubacl.saved").Body.String(), e.tr("hubacl.saved")) {
			t.Error("a notice of another list is shown")
		}
	})
	t.Run("another Hub", func(t *testing.T) {
		e, _, hub := acEnv(t)
		before := e.fake.Requests()
		for _, path := range []string{"/hub/access/ip?hub=ALTRO", "/hub/access/ip/rule?hub=ALTRO&new=1"} {
			if r := hub.get(path); r.Code != http.StatusForbidden {
				t.Errorf("%s: code %d", path, r.Code)
			}
		}
		if e.fake.Requests() != before {
			t.Error("the server was called")
		}
	})
	t.Run("Cluster Member", func(t *testing.T) {
		e, server, _ := acEnv(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
		// The same answer as the other pages of the Hub: the page of a
		// Cluster Member.
		r, other := server.get(acHQ), server.get("/hub/sessions?hub=HQ")
		if r.Code != http.StatusConflict || r.Code != other.Code {
			t.Fatalf("code %d, the Sessions page %d", r.Code, other.Code)
		}
		wantBody(t, r, `id="hub-member"`)
		wantBody(t, other, `id="hub-member"`)
		noACWrite(t, e)
	})
}

func TestHubAccessIPNew(t *testing.T) {
	for name, login := range map[string]func(server, hub *browser) (*browser, string){
		"server": func(server, _ *browser) (*browser, string) { return server, "server_admin" },
		"hub":    func(_, hub *browser) (*browser, string) { return hub, "hub_admin" },
	} {
		t.Run(name, func(t *testing.T) {
			e, server, hub := acEnv(t)
			b, role := login(server, hub)
			body := acGet(t, b, "new=1")
			wantBody(t, httptestBody(body), e.tr("hubac.new_title"), `href="`+html.EscapeString(acHQ)+`"`)
			f := acFormOf(t, body)
			form := submitted(f)
			// The Server Manager proposes 100 over the highest priority.
			if form.Get("priority") != "300" || form.Get("action") != "allow" || form.Get("scope") != "host" || form.Get("id") != "" {
				t.Fatalf("new entry form %v", form)
			}
			if form.Get("ver") != verOf(t, server.get(acHQ).Body.String()) {
				t.Errorf("ver %q", form.Get("ver"))
			}
			form.Set("ip", "192.0.2.50")
			form.Set("csrf", b.sessionCSRF())
			wantRedirect(t, b.post("/hub/access/ip/rule", form), acHQ+"&notice=hubac.saved")
			oneACWrite(t, e)
			if got := e.fake.ACRules("HQ"); len(got) != 3 {
				t.Fatalf("entries %+v", got)
			}
			if a := acEntry(t, e, "192.0.2.50"); a.Priority != 300 || a.Deny || a.Masked {
				t.Errorf("entry %+v", a)
			}
			wantAudit(t, e, `"action":"hub_ac_saved"`, `"role":"`+role+`"`, `"hub":"HQ"`, `"detail":"added"`, `"method":"SetAcList"`, `"result":"ok"`)
			if e.auditHas(`"object"`) {
				t.Errorf("an object for an addition\n%s", e.audit.String())
			}
			if e.auditHas("192.0.2.50") {
				t.Error("an address in the audit")
			}
			wantBody(t, server.get(acHQ+"&notice=hubac.saved"), e.tr("hubac.saved"))
		})
	}
	t.Run("IPv6 network", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		form := submitted(acFormOf(t, acGet(t, server, "new=1")))
		if form.Get("priority") != "100" {
			t.Errorf("priority on an empty list %q", form.Get("priority"))
		}
		form.Set("ip", "2001:DB8::")
		form.Set("scope", "net")
		form.Set("mask", "48")
		form.Set("action", "deny")
		form.Set("csrf", server.sessionCSRF())
		wantRedirect(t, server.post("/hub/access/ip/rule", form), acHQ+"&notice=hubac.saved")
		if a := acEntry(t, e, "2001:db8::"); !a.Masked || !a.Deny || a.SubnetMask != "ffff:ffff:ffff::" {
			t.Errorf("entry %+v", a)
		}
	})
	t.Run("an IPv4-mapped IPv6 address, reply lost", func(t *testing.T) {
		// The server reads ::ffff:10.0.0.1 back as 10.0.0.1: stored in that
		// form, the entry is found again and the save is confirmed.
		e, server, _ := acEnv(t)
		form := submitted(acFormOf(t, acGet(t, server, "new=1")))
		form.Set("ip", "::ffff:10.0.0.1")
		form.Set("csrf", server.sessionCSRF())
		e.fake.DropAfter("SetAcList")
		wantRedirect(t, server.post("/hub/access/ip/rule", form), acHQ+"&notice=hubac.saved")
		if a := acEntry(t, e, "10.0.0.1"); a.Masked || a.Priority != 300 {
			t.Errorf("entry %+v", a)
		}
	})
	t.Run("bad queries", func(t *testing.T) {
		e, server, _ := acEnv(t)
		ver := pageVer(t, server, acHQ)
		for _, q := range []string{"new=2", "new=1&new=1", "id=1", "id=x&ver=" + ver, "id=9&ver=" + ver, "id=1&new=1&ver=" + ver, "id=1&id=2&ver=" + ver, "id=1&ver=" + ver + "&ver=" + ver} {
			if r := server.get("/hub/access/ip/rule?hub=HQ&" + q); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", q, r.Code)
			}
		}
		wantRedirect(t, server.get("/hub/access/ip/rule?hub=HQ"), acHQ)
		noACWrite(t, e)
	})
}

func TestHubAccessIPEdit(t *testing.T) {
	t.Run("host to network /24", func(t *testing.T) {
		e, server, _ := acEnv(t)
		ver := pageVer(t, server, acHQ)
		body := acGet(t, server, "id=1&ver="+ver)
		wantBody(t, httptestBody(body), html.EscapeString(e.tr("hubac.entry_title", "1")))
		form := submitted(acFormOf(t, body))
		if form.Get("ip") != "192.0.2.1" || form.Get("scope") != "host" || form.Get("mask") != "" || form.Get("priority") != "100" || form.Get("action") != "allow" || form.Get("id") != "1" {
			t.Fatalf("edit form %v", form)
		}
		form.Set("ip", "192.0.2.0")
		form.Set("scope", "net")
		form.Set("mask", "24")
		form.Set("csrf", server.sessionCSRF())
		wantRedirect(t, server.post("/hub/access/ip/rule", form), acHQ+"&notice=hubac.saved")
		oneACWrite(t, e)
		if a := acEntry(t, e, "192.0.2.0"); !a.Masked || a.SubnetMask != "255.255.255.0" || a.Priority != 100 || a.Deny {
			t.Errorf("entry %+v", a)
		}
		if a := acEntry(t, e, "10.0.0.0"); a != (rpcapi.Ac{Id: a.Id, Priority: 200, Deny: true, Masked: true, IpAddress: "10.0.0.0", SubnetMask: "255.0.0.0"}) {
			t.Errorf("the other entry changed: %+v", a)
		}
		if len(e.fake.ACRules("HQ")) != 2 {
			t.Errorf("entries %+v", e.fake.ACRules("HQ"))
		}
		wantAudit(t, e, `"action":"hub_ac_saved"`, `"object":"1"`, `"detail":"edited"`, `"method":"SetAcList"`, `"result":"ok"`)
		if !strings.Contains(server.get(acHQ).Body.String(), "<bdi>192.0.2.0/24</bdi>") {
			t.Error("the list does not show the network")
		}
		// And the form shows it as a network with a prefix.
		again := submitted(acFormOf(t, acGet(t, server, "id=1&ver="+pageVer(t, server, acHQ))))
		if again.Get("scope") != "net" || again.Get("mask") != "24" {
			t.Errorf("form after the edit %v", again)
		}
	})
	t.Run("invalid form: prefix 33", func(t *testing.T) {
		e, server, _ := acEnv(t)
		form := submitted(acFormOf(t, acGet(t, server, "id=1&ver="+pageVer(t, server, acHQ))))
		form.Set("scope", "net")
		form.Set("mask", "33")
		form.Set("priority", "150")
		form.Set("csrf", server.sessionCSRF())
		r := server.post("/hub/access/ip/rule", form)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		f := acFormOf(t, r.Body.String())
		a := controlOf(t, f, "mask")
		if a["aria-invalid"] != "true" || !strings.Contains(a["aria-describedby"], "mask-e") || !has(a, "autofocus") {
			t.Errorf("mask %v", a)
		}
		wantBody(t, r, `id="mask-e">`+e.tr("hubac.err_mask")+"<")
		if got := submitted(f); got.Get("priority") != "150" || got.Get("mask") != "33" || got.Get("scope") != "net" || got.Get("ver") != form.Get("ver") || got.Get("id") != "1" {
			t.Errorf("the form lost what was sent: %v", got)
		}
		if controlOf(t, f, "priority")["aria-invalid"] != "" {
			t.Error("a valid field is marked invalid")
		}
		// The mask with an error never hides.
		if !regexp.MustCompile(`class="[^"]*\bhas-err\b[^"]*" data-ac="mask"`).MatchString(f) {
			t.Errorf("the mask with an error can hide\n%s", f)
		}
		noACWrite(t, e)
		if e.auditHas("hub_ac_saved") {
			t.Error("an invalid form is in the audit")
		}
		if !e.auditHas(`"msg":"source ip address limit list not written"`) {
			t.Errorf("no line in the log\n%s", e.audit.String())
		}
	})
	t.Run("a field twice", func(t *testing.T) {
		e, server, _ := acEnv(t)
		form := submitted(acFormOf(t, acGet(t, server, "id=1&ver="+pageVer(t, server, acHQ))))
		for _, n := range []string{"priority", "action", "ip", "scope", "mask", "ver", "id"} {
			f := url.Values{}
			for k, v := range form {
				f[k] = append([]string(nil), v...)
			}
			f.Add(n, "x")
			f.Set("csrf", server.sessionCSRF())
			if r := server.post("/hub/access/ip/rule", f); r.Code != http.StatusBadRequest {
				t.Errorf("%s twice: code %d", n, r.Code)
			}
		}
		noACWrite(t, e)
	})
	t.Run("conflict", func(t *testing.T) {
		e, server, _ := acEnv(t)
		form := submitted(acFormOf(t, acGet(t, server, "id=1&ver="+pageVer(t, server, acHQ))))
		// vpncmd adds an entry before the others: ID 1 is another entry now.
		e.fake.SetACRules("HQ", []rpcapi.Ac{{Priority: 1, IpAddress: "198.51.100.1"}, acHost(), acNet()})
		form.Set("priority", "120")
		form.Set("csrf", server.sessionCSRF())
		r := server.post("/hub/access/ip/rule", form)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubac.conflict"), `href="`+html.EscapeString(acHQ)+`"`, e.tr("hubac.current_list"))
		f := acFormOf(t, r.Body.String())
		if got := submitted(f); got.Get("priority") != "120" || got.Get("ip") != "192.0.2.1" {
			t.Errorf("the form lost what was sent: %v", got)
		}
		if !regexp.MustCompile(`<button[^>]* disabled aria-describedby="ac-conflict"`).MatchString(f) {
			t.Errorf("Save is on after a conflict\n%s", f)
		}
		noACWrite(t, e)
		if e.auditHas("hub_ac_saved") {
			t.Error("a write stopped by the panel is in the audit")
		}
		if !e.auditHas(`"msg":"source ip address limit list not written"`) {
			t.Errorf("no line in the log\n%s", e.audit.String())
		}
		// The page of an entry opened with an old ver is the list.
		wantRedirect(t, server.get("/hub/access/ip/rule?hub=HQ&id=1&ver="+form.Get("ver")), acHQ+"&notice=hubac.conflict")
	})
	t.Run("conflict on a new entry: sent again on the list as it is", func(t *testing.T) {
		e, server, _ := acEnv(t)
		form := submitted(acFormOf(t, acGet(t, server, "new=1")))
		e.fake.SetACRules("HQ", []rpcapi.Ac{acNet()})
		form.Set("ip", "192.0.2.9")
		form.Set("csrf", server.sessionCSRF())
		r := server.post("/hub/access/ip/rule", form)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		again := submitted(acFormOf(t, r.Body.String()))
		if again.Get("ver") == form.Get("ver") {
			t.Fatal("the ver of the list as it was")
		}
		again.Set("csrf", server.sessionCSRF())
		wantRedirect(t, server.post("/hub/access/ip/rule", again), acHQ+"&notice=hubac.saved")
		if got := e.fake.ACRules("HQ"); len(got) != 2 {
			t.Errorf("entries %+v", got)
		}
	})
}

func TestHubAccessIPDelete(t *testing.T) {
	t.Run("with confirmation", func(t *testing.T) {
		e, server, _ := acEnv(t)
		ver := pageVer(t, server, acHQ)
		r := accessPost(server, "/hub/access/ip/delete", "ver", ver, "id", "2")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		f := formOf(r.Body.String(), "/hub/access/ip/delete")
		for _, want := range []string{`name="confirm" value="yes"`, `name="ver" value="` + ver + `"`, `name="id" value="2"`, `name="hub" value="HQ"`, `class="btn danger"`} {
			if !strings.Contains(f, want) {
				t.Errorf("the confirmation lacks %s\n%s", want, f)
			}
		}
		wantBody(t, r, html.EscapeString(e.tr("hubac.delete_head", 2)), "10.0.0.0/8", e.tr("hubac.deny"))
		noACWrite(t, e)
		wantRedirect(t, accessPost(server, "/hub/access/ip/delete", "ver", ver, "id", "2", "confirm", "yes"), acHQ+"&notice=hubac.saved")
		oneACWrite(t, e)
		got := e.fake.ACRules("HQ")
		if len(got) != 1 || got[0].IpAddress != "192.0.2.1" || got[0].Masked {
			t.Fatalf("entries %+v", got)
		}
		wantAudit(t, e, `"action":"hub_ac_saved"`, `"object":"2"`, `"detail":"deleted"`, `"method":"SetAcList"`, `"result":"ok"`)
	})
	t.Run("the last entry, in a region JP or CN", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetACRules("HQ", []rpcapi.Ac{acHost()})
		e.fake.SetACRestricted(true) // emptying the list stays allowed
		ver := pageVer(t, server, acHQ)
		wantRedirect(t, accessPost(server, "/hub/access/ip/delete", "ver", ver, "id", "1", "confirm", "yes"), acHQ+"&notice=hubac.saved")
		if got := e.fake.ACRules("HQ"); len(got) != 0 {
			t.Errorf("entries %+v", got)
		}
	})
	t.Run("conflict", func(t *testing.T) {
		e, server, _ := acEnv(t)
		ver := pageVer(t, server, acHQ)
		e.fake.SetACRules("HQ", []rpcapi.Ac{acNet()})
		wantRedirect(t, accessPost(server, "/hub/access/ip/delete", "ver", ver, "id", "1"), acHQ+"&notice=hubac.conflict")
		wantRedirect(t, accessPost(server, "/hub/access/ip/delete", "ver", ver, "id", "1", "confirm", "yes"), acHQ+"&notice=hubac.conflict")
		noACWrite(t, e)
		if len(e.fake.ACRules("HQ")) != 1 {
			t.Error("a write was made")
		}
	})
	t.Run("bad forms", func(t *testing.T) {
		e, server, _ := acEnv(t)
		ver := pageVer(t, server, acHQ)
		for name, kv := range map[string][]string{
			"no ver":                {"id", "1"},
			"two ids":               {"ver", ver, "id", "1", "id", "2"},
			"id not number":         {"ver", ver, "id", "x"},
			"unknown id":            {"ver", ver, "id", "9"},
			"unknown id, confirmed": {"ver", ver, "id", "9", "confirm", "yes"},
			"bad confirm":           {"ver", ver, "id", "1", "confirm", "no"},
			"two confirms":          {"ver", ver, "id", "1", "confirm", "yes", "confirm", "yes"},
		} {
			if r := accessPost(server, "/hub/access/ip/delete", kv...); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		noACWrite(t, e)
	})
}

func TestHubAccessIPOutcome(t *testing.T) {
	// save posts a change of entry 1 that the server may or may not apply.
	save := func(t *testing.T, e *env, server *browser) string {
		t.Helper()
		form := submitted(acFormOf(t, acGet(t, server, "id=1&ver="+pageVer(t, server, acHQ))))
		form.Set("priority", "150")
		form.Set("csrf", server.sessionCSRF())
		r := server.post("/hub/access/ip/rule", form)
		oneACWrite(t, e)
		if r.Code != http.StatusSeeOther {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		return r.Header().Get("Location")
	}
	t.Run("reply lost, applied", func(t *testing.T) {
		e, server, _ := acEnv(t)
		e.fake.DropAfter("SetAcList")
		if got := save(t, e, server); got != acHQ+"&notice=hubac.saved" {
			t.Errorf("Location %s", got)
		}
		if a := acEntry(t, e, "192.0.2.1"); a.Priority != 150 {
			t.Errorf("entry %+v", a)
		}
		wantAudit(t, e, `"action":"hub_ac_saved"`, `"result":"uncertain"`)
	})
	t.Run("reply lost, not applied", func(t *testing.T) {
		e, server, _ := acEnv(t)
		e.fake.DropAfter("SetAcList")
		e.fake.IgnoreAccessWrites(true)
		if got := save(t, e, server); got != acHQ+"&notice=hubac.not_applied" {
			t.Errorf("Location %s", got)
		}
		wantBody(t, server.get(acHQ+"&notice=hubac.not_applied"), e.tr("hubac.not_applied"))
	})
	t.Run("reply lost, a third list", func(t *testing.T) {
		e, server, _ := acEnv(t)
		e.fake.DropAfter("SetAcList")
		e.fake.SetACWriteResult("HQ", []rpcapi.Ac{{Priority: 7, IpAddress: "203.0.113.7"}})
		if got := save(t, e, server); got != acHQ+"&notice=hubac.uncertain" {
			t.Errorf("Location %s", got)
		}
		wantBody(t, server.get(acHQ+"&notice=hubac.uncertain"), e.tr("hubac.uncertain"))
	})
	t.Run("reply lost and the list cannot be read", func(t *testing.T) {
		e, server, _ := acEnv(t)
		form := submitted(acFormOf(t, acGet(t, server, "id=1&ver="+pageVer(t, server, acHQ))))
		e.fake.DropAfter("SetAcList")
		e.fake.RefuseAfter("GetAcList", 1, 52) // the read under the lock passes, the check does not
		form.Set("csrf", server.sessionCSRF())
		wantBody(t, server.post("/hub/access/ip/rule", form), e.tr("write.uncertain"))
		oneACWrite(t, e)
	})
	t.Run("region JP or CN: 147", func(t *testing.T) {
		e, server, _ := acEnv(t)
		e.fake.SetACRestricted(true)
		form := submitted(acFormOf(t, acGet(t, server, "id=1&ver="+pageVer(t, server, acHQ))))
		form.Set("priority", "150")
		form.Set("csrf", server.sessionCSRF())
		r := server.post("/hub/access/ip/rule", form)
		wantErrorPage(t, r, acHQ)
		wantBody(t, r, e.tr("hubac.region"), html.EscapeString(e.tr("error.api", 147)))
		oneACWrite(t, e)
		wantAudit(t, e, `"action":"hub_ac_saved"`, `"result":"refused"`)
		if a := acEntry(t, e, "192.0.2.1"); a.Priority != 100 {
			t.Errorf("entry %+v", a)
		}
	})
	t.Run("refused", func(t *testing.T) {
		e, server, _ := acEnv(t)
		e.fake.RefuseOnce("SetAcList", 62)
		form := submitted(acFormOf(t, acGet(t, server, "id=1&ver="+pageVer(t, server, acHQ))))
		form.Set("csrf", server.sessionCSRF())
		r := server.post("/hub/access/ip/rule", form)
		wantErrorPage(t, r, "/hub/access/ip/rule?hub=HQ")
		wantBody(t, r, html.EscapeString(softetherErrorText("en", 62)))
		if strings.Contains(r.Body.String(), html.EscapeString(e.tr("hubac.region"))) {
			t.Error("the region text for another refusal")
		}
	})
}

func TestHubAccessIPHubAdmin(t *testing.T) {
	e, server, hub := acEnv(t)
	e.fake.SetHubAdminOption("HQ", "no_change_access_control_list", 1)
	denied := html.EscapeString(e.tr("hub.denied_option", "no_change_access_control_list"))
	r := hub.get("/hub/access/ip")
	body := r.Body.String()
	wantBody(t, r, denied, ">"+e.tr("hubac.show")+"<")
	for _, no := range []string{`action="/hub/access/ip/delete"`, e.tr("hubac.new"), ">" + e.tr("hubac.edit") + "<"} {
		if strings.Contains(body, no) {
			t.Errorf("the read-only page has %s", no)
		}
	}
	ver := verOf(t, server.get(acHQ).Body.String())
	page := acGet(t, hub, "id=1&ver="+ver)
	f := acFormOf(t, page)
	wantBody(t, httptestBody(page), denied)
	if !regexp.MustCompile(`<fieldset[^>]* disabled>`).MatchString(f) {
		t.Errorf("the fields are on\n%s", f)
	}
	if strings.Contains(f, "<button") {
		t.Errorf("a button on a read-only form\n%s", f)
	}
	// Forced POSTs.
	form := submitted(f)
	for k, v := range map[string]string{"priority": "1", "action": "deny", "ip": "192.0.2.1", "scope": "host", "mask": ""} {
		form.Set(k, v)
	}
	form.Set("csrf", hub.sessionCSRF())
	if r := hub.post("/hub/access/ip/rule", form); r.Code != http.StatusForbidden {
		t.Errorf("save: code %d", r.Code)
	} else {
		wantBody(t, r, denied)
	}
	for _, kv := range [][]string{{"ver", ver, "id", "1"}, {"ver", ver, "id", "1", "confirm", "yes"}} {
		if r := accessPost(hub, "/hub/access/ip/delete", kv...); r.Code != http.StatusForbidden {
			t.Errorf("delete %v: code %d", kv, r.Code)
		}
	}
	noACWrite(t, e)
	if e.auditHas("hub_ac_saved") {
		t.Error("a blocked write is in the audit")
	}
	// The server administrator is not bound by it, nor is the Access List.
	if body := server.get(acHQ).Body.String(); !strings.Contains(body, `action="/hub/access/ip/delete"`) {
		t.Error("the server administrator lost the write buttons")
	}
	if body := hub.get("/hub/access").Body.String(); !strings.Contains(body, `id="acl-new4" href=`) {
		t.Error("no_change_access_control_list closed the Access List")
	}
	// And no_change_access_list does not close this list.
	e.fake.SetHubAdminOption("HQ", "no_change_access_control_list", 0)
	e.fake.SetHubAdminOption("HQ", "no_change_access_list", 1)
	if body := hub.get("/hub/access/ip").Body.String(); !strings.Contains(body, `action="/hub/access/ip/delete"`) {
		t.Error("no_change_access_list closed the Source IP Address Limit List")
	}
}

func TestHubAccessIPNav(t *testing.T) {
	for _, tc := range []struct{ path, back string }{
		{"/hub/access/ip", "/hub/access/ip"},
		{"/hub/access/ip/delete", "/hub/access/ip"},
		{"/hub/access/ip/rule", "/hub/access/ip/rule"},
	} {
		if m, ok := menuPath(tc.path); !ok || m != "/hub/access" {
			t.Errorf("menuPath(%s) = %q %v", tc.path, m, ok)
		}
		if got := backPath(tc.path); got != tc.back {
			t.Errorf("backPath(%s) = %s", tc.path, got)
		}
		if got := (View{Path: tc.path}).HubPageKey(); got != "nav.hub_access" {
			t.Errorf("%s: breadcrumb key %s", tc.path, got)
		}
	}
}

// TestHubAccessIPNoEntryLogged: a form naming an entry the list does not
// hold is a 400, logged at info level (36t).
func TestHubAccessIPNoEntryLogged(t *testing.T) {
	for _, kv := range [][]string{{"id", "9"}, {"id", "9", "confirm", "yes"}} {
		e, server, _ := acEnv(t)
		ver := pageVer(t, server, acHQ)
		if r := accessPost(server, "/hub/access/ip/delete", append([]string{"ver", ver}, kv...)...); r.Code != http.StatusBadRequest {
			t.Errorf("%v: code %d", kv, r.Code)
		}
		if !e.auditHas(`"msg":"source ip address limit list not written"`) || !e.auditHas(`"reason":"no_entry"`) {
			t.Errorf("%v: not in the log\n%s", kv, e.audit.String())
		}
	}
}
