// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/acl"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const accessHQ = "/hub/access?hub=HQ"

// accessNote is the note of the simple rule: characters that HTML, a URL and
// a format string treat specially.
const accessNote = "a&b #1%"

// accessSimple is rule 1 of accessEnv: IPv4, TCP to port 22 from 10.0.0.0/8.
func accessSimple() rpcapi.Access {
	return acl.ReadForm(rpcapi.Access{
		Note: accessNote, Active: true, Priority: 100,
		SrcIpAddress: "10.0.0.0", SrcSubnetMask: "255.0.0.0",
		Protocol: 6, DestPortStart: 22, DestPortEnd: 22,
	})
}

// accessFull is rule 2 of accessEnv: every advanced field set, as the Server
// Manager can make it.
func accessFull() rpcapi.Access {
	return acl.ReadForm(rpcapi.Access{
		Note: "full", Active: true, Priority: 200,
		SrcIpAddress: "192.168.1.0", SrcSubnetMask: "255.255.255.0",
		DestIpAddress: "192.168.2.1", DestSubnetMask: "255.255.255.255",
		Protocol: 6, SrcPortStart: 1000, SrcPortEnd: 2000, DestPortStart: 80, DestPortEnd: 443,
		SrcUsername: "tecnici", DestUsername: "ospiti",
		CheckSrcMac: true, SrcMacAddress: []byte{2, 0, 0, 0, 0, 1}, SrcMacMask: []byte{255, 255, 255, 255, 255, 255},
		CheckDstMac: true, DstMacAddress: []byte{2, 0, 0, 0, 0, 2}, DstMacMask: []byte{255, 255, 255, 0, 0, 0},
		CheckTcpState: true, Established: true,
		Delay: 100, Jitter: 10, Loss: 5,
		RedirectUrl: "http://portal.example/?<INFO>",
	})
}

// accessEnv is propsEnv with the two rules on HQ.
func accessEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = propsEnv(t)
	e.fake.SetAccessRules("HQ", []rpcapi.Access{accessSimple(), accessFull()})
	return e, server, hub
}

var verRE = regexp.MustCompile(`name="ver" value="([0-9a-f]{16})"`)

// pageVer is the ver the forms of the page carry.
func pageVer(t *testing.T, b *browser, path string) string {
	t.Helper()
	m := verRE.FindStringSubmatch(b.get(path).Body.String())
	if m == nil {
		t.Fatalf("no ver on %s", path)
	}
	return m[1]
}

// accessPost posts to path the fields given in pairs after csrf and hub.
func accessPost(b *browser, path string, kv ...string) *httptest.ResponseRecorder {
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return b.post(path, v)
}

// accessRowOf is the row of the rule id, or "".
func accessRowOf(body, id string) string {
	_, rest, ok := strings.Cut(body, `<tr><td class="num">`+id+`</td>`)
	if !ok {
		return ""
	}
	row, _, _ := strings.Cut(rest, "</tr>")
	return row
}

// sumHTML is the summary part key with arg, as the page writes it: the
// argument isolated in <bdi>.
func sumHTML(e *env, key, arg string) string {
	parts := strings.SplitN(e.tr(key, "\x00"), "\x00", 2)
	return html.EscapeString(parts[0]) + "<bdi>" + html.EscapeString(arg) + "</bdi>" + html.EscapeString(parts[1])
}

// withoutID is a with Id 0, for comparing a rule whose position changed.
func withoutID(a rpcapi.Access) rpcapi.Access { a.Id = 0; return a }

// wantRule fails unless the rule stored on HQ with the note is want, field by
// field, apart from Id.
func wantRule(t *testing.T, e *env, note string, want rpcapi.Access) {
	t.Helper()
	for _, a := range e.fake.AccessRules("HQ") {
		if a.Note == note {
			if !reflect.DeepEqual(withoutID(a), withoutID(want)) {
				t.Errorf("rule %q changed:\n got %+v\nwant %+v", note, a, want)
			}
			return
		}
	}
	t.Errorf("rule %q is gone", note)
}

func TestHubAccessList(t *testing.T) {
	e, server, hub := accessEnv(t)
	for name, tc := range map[string]struct {
		b    *browser
		path string
	}{"server": {server, "/hub/access?hub=hq"}, "hub": {hub, "/hub/access"}} {
		t.Run(name, func(t *testing.T) {
			r := tc.b.get(tc.path)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			for _, k := range []string{"hubacl.col_id", "hubacl.col_action", "hubacl.col_state", "hubacl.col_priority", "hubacl.col_note", "hubacl.col_content", "hubacl.col_actions"} {
				if !strings.Contains(body, `<th scope="col"`) || !strings.Contains(body, ">"+e.tr(k)+"</th>") {
					t.Errorf("no column %s", k)
				}
			}
			wantBody(t, r,
				`href="/hub/access?hub=HQ" aria-current="page"><svg`, e.tr("nav.hub_access"),
				`href="/hub/access?hub=HQ" aria-current="page">`+e.tr("hubacl.tab")+`</a>`,
				`href="/hub/access/ip?hub=HQ">`+e.tr("hubac.tab")+`</a>`,
				e.tr("hubacl.refresh"), e.tr("hubacl.new4"), e.tr("hubacl.new6"),
				`href="/hub/access/rule?hub=HQ&amp;new=4"`, `href="/hub/access/rule?hub=HQ&amp;new=6"`,
				`<p class="breadcrumb">`)
			if strings.Contains(body, " disabled") {
				t.Errorf("a disabled control\n%s", body)
			}
			ver := verRE.FindStringSubmatch(body)
			if ver == nil {
				t.Fatal("no ver")
			}
			one := accessRowOf(body, "1")
			if one == "" {
				t.Fatalf("no row 1\n%s", body)
			}
			for _, want := range []string{
				"<bdi>" + html.EscapeString(accessNote) + "</bdi>",
				e.tr("hubacl.pass"), e.tr("hubacl.active"), ">100<",
				sumHTML(e, "hubacl.sum_src", "10.0.0.0/8"), sumHTML(e, "hubacl.sum_proto", "TCP"), sumHTML(e, "hubacl.sum_dst_port", "22"),
				`href="/hub/access/rule?hub=HQ&amp;id=1&amp;ver=` + ver[1] + `"`, ">" + e.tr("hubacl.edit") + "<",
				`href="/hub/access/rule?clone=1&amp;hub=HQ&amp;ver=` + ver[1] + `"`, ">" + e.tr("hubacl.clone") + "<",
				`action="/hub/access/toggle"`, `name="active" value="off"`, ">" + e.tr("hubacl.disable") + "<",
				`action="/hub/access/delete"`, ">" + e.tr("hubacl.delete") + "<",
				`name="id" value="1"`, `name="hub" value="HQ"`, `name="csrf"`,
			} {
				if !strings.Contains(one, want) {
					t.Errorf("row 1 lacks %s\n%s", want, one)
				}
			}
			two := accessRowOf(body, "2")
			for _, want := range []string{
				sumHTML(e, "hubacl.sum_src_user", "tecnici"), sumHTML(e, "hubacl.sum_dst_user", "ospiti"),
				sumHTML(e, "hubacl.sum_src_mac", "02-00-00-00-00-01/FF-FF-FF-FF-FF-FF"), e.tr("hubacl.sum_tcp_established"),
				sumHTML(e, "hubacl.sum_delay", "100"), sumHTML(e, "hubacl.sum_jitter", "10"), sumHTML(e, "hubacl.sum_loss", "5"),
				sumHTML(e, "hubacl.sum_redirect", "http://portal.example/?<INFO>"),
			} {
				if !strings.Contains(two, want) {
					t.Errorf("row 2 lacks %s\n%s", want, two)
				}
			}
		})
	}
	t.Run("a disabled Discard rule, IPv6", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetAccessRules("HQ", []rpcapi.Access{acl.ReadForm(rpcapi.Access{Priority: 5, Discard: true, IsIPv6: true})})
		row := accessRowOf(server.get(accessHQ).Body.String(), "1")
		for _, want := range []string{e.tr("hubacl.discard"), e.tr("hubacl.inactive"), e.tr("hubacl.ipv6"), e.tr("hubacl.sum_all"), `name="active" value="on"`, ">" + e.tr("hubacl.enable") + "<"} {
			if !strings.Contains(row, want) {
				t.Errorf("row lacks %s\n%s", want, row)
			}
		}
	})
	t.Run("empty", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		r := server.get(accessHQ)
		wantBody(t, r, e.tr("hubacl.empty"))
		wantEmptySpansAll(t, r.Body.String())
	})
	t.Run("notices come from a closed list", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		for _, k := range []string{"hubacl.saved", "hubacl.not_applied", "hubacl.uncertain", "hubacl.conflict", "hubacl.limit_reached"} {
			wantBody(t, server.get(accessHQ+"&notice="+k), e.tr(k))
		}
		if strings.Contains(server.get(accessHQ+"&notice=hubusers.deleted").Body.String(), e.tr("hubusers.deleted")) {
			t.Error("a notice of another list is shown")
		}
	})
	t.Run("another Hub", func(t *testing.T) {
		e, _, hub := accessEnv(t)
		before := e.fake.Requests()
		if r := hub.get("/hub/access?hub=ALTRO"); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		if e.fake.Requests() != before {
			t.Error("the server was called")
		}
	})
	t.Run("Cluster Member by capability", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		e.fake.SetCaps("i_max_access_lists", 0)
		r := server.get(accessHQ)
		wantBody(t, r, e.tr("hubacl.cluster"))
		if strings.Contains(r.Body.String(), "<table") || strings.Contains(r.Body.String(), e.tr("hubacl.new4")) {
			t.Error("a table or a write button on a Cluster Member")
		}
		if e.fake.MethodCount("EnumAccess") != 0 {
			t.Error("EnumAccess called")
		}
	})
	t.Run("Cluster Member by server type", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		e.fake.SetServerType(rpcapi.ServerTypeFarmMember)
		// The same answer as the other pages of the Hub: the page of a
		// Cluster Member.
		r, other := server.get(accessHQ), server.get("/hub/sessions?hub=HQ")
		if r.Code != http.StatusConflict || r.Code != other.Code {
			t.Fatalf("code %d, the Sessions page %d", r.Code, other.Code)
		}
		msg := regexp.MustCompile(`(?s)<div class="alert info" role="status" id="hub-member">.*?</div></div>`)
		if got, want := msg.FindString(r.Body.String()), msg.FindString(other.Body.String()); got == "" || got != want {
			t.Errorf("answer %q, the Sessions page %q", got, want)
		}
		if e.fake.MethodCount("SetAccessList") != 0 {
			t.Error("SetAccessList called")
		}
	})
}

func TestHubAccessToggle(t *testing.T) {
	t.Run("disable rule 1", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		r := accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off")
		wantRedirect(t, r, accessHQ+"&notice=hubacl.saved")
		rules := e.fake.AccessRules("HQ")
		if len(rules) != 2 || rules[0].Note != accessNote || rules[0].Active {
			t.Fatalf("rules %+v", rules)
		}
		want := accessSimple()
		want.Active = false
		wantRule(t, e, accessNote, want)
		wantRule(t, e, "full", accessFull())
		if n := e.fake.MethodCount("SetAccessList"); n != 1 {
			t.Errorf("SetAccessList called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_access_saved"`, `"hub":"HQ"`, `"object":"1"`, `"detail":"disabled"`, `"method":"SetAccessList"`, `"result":"ok"`)
		if e.auditHas(accessNote) || e.auditHas("tecnici") || e.auditHas("portal.example") {
			t.Error("a note, a user name or a URL in the audit")
		}
		wantBody(t, server.get(accessHQ+"&notice=hubacl.saved"), e.tr("hubacl.saved"))
		// And back on.
		ver = pageVer(t, server, accessHQ)
		wantRedirect(t, accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "on"), accessHQ+"&notice=hubacl.saved")
		wantRule(t, e, accessNote, accessSimple())
		wantRule(t, e, "full", accessFull())
		wantAudit(t, e, `"detail":"enabled"`)
	})
	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		e, _, hub := accessEnv(t)
		ver := pageVer(t, hub, "/hub/access")
		wantRedirect(t, accessPost(hub, "/hub/access/toggle", "ver", ver, "id", "2", "active", "off"), accessHQ+"&notice=hubacl.saved")
		want := accessFull()
		want.Active = false
		wantRule(t, e, "full", want)
		wantRule(t, e, accessNote, accessSimple())
		wantAudit(t, e, `"action":"hub_access_saved"`, `"role":"hub_admin"`, `"object":"2"`)
	})
	t.Run("Review Focus 2: the list changed", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		// vpncmd adds a rule before the others: ID 1 is another rule now.
		other := acl.ReadForm(rpcapi.Access{Note: "vpncmd", Active: true, Priority: 1})
		e.fake.SetAccessRules("HQ", []rpcapi.Access{other, accessSimple(), accessFull()})
		wantRedirect(t, accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off"), accessHQ+"&notice=hubacl.conflict")
		if n := e.fake.MethodCount("SetAccessList"); n != 0 {
			t.Errorf("SetAccessList called %d times", n)
		}
		if rules := e.fake.AccessRules("HQ"); len(rules) != 3 || !rules[0].Active {
			t.Errorf("rules %+v", rules)
		}
		if e.auditHas("hub_access_saved") {
			t.Error("a write stopped by the panel is in the audit")
		}
		if !e.auditHas(`"msg":"access list not written"`) {
			t.Errorf("no line in the log\n%s", e.audit.String())
		}
		wantBody(t, server.get(accessHQ+"&notice=hubacl.conflict"), e.tr("hubacl.conflict"))
	})
	t.Run("Review Focus 5: reply lost, applied", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		e.fake.DropAfter("SetAccessList")
		wantRedirect(t, accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off"), accessHQ+"&notice=hubacl.saved")
		if n := e.fake.MethodCount("SetAccessList"); n != 1 {
			t.Errorf("SetAccessList called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_access_saved"`, `"result":"uncertain"`)
	})
	t.Run("Review Focus 5: reply lost, not applied", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		e.fake.DropAfter("SetAccessList")
		e.fake.IgnoreAccessWrites(true)
		wantRedirect(t, accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off"), accessHQ+"&notice=hubacl.not_applied")
		if n := e.fake.MethodCount("SetAccessList"); n != 1 {
			t.Errorf("SetAccessList called %d times", n)
		}
		wantBody(t, server.get(accessHQ+"&notice=hubacl.not_applied"), e.tr("hubacl.not_applied"))
	})
	t.Run("Review Focus 5: reply lost, a third list", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		e.fake.DropAfter("SetAccessList")
		e.fake.SetAccessWriteResult("HQ", []rpcapi.Access{acl.ReadForm(rpcapi.Access{Note: "someone else", Priority: 7})})
		wantRedirect(t, accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off"), accessHQ+"&notice=hubacl.uncertain")
		if n := e.fake.MethodCount("SetAccessList"); n != 1 {
			t.Errorf("SetAccessList called %d times", n)
		}
	})
	t.Run("reply lost and the list cannot be read", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		e.fake.DropAfter("SetAccessList")
		e.fake.RefuseAfter("EnumAccess", 1, 52) // the read under the lock passes, the check does not
		r := accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off")
		wantBody(t, r, e.tr("write.uncertain"))
		if n := e.fake.MethodCount("SetAccessList"); n != 1 {
			t.Errorf("SetAccessList called %d times", n)
		}
	})
	t.Run("Cluster Member by capability", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		e.fake.SetCaps("i_max_access_lists", 0)
		wantRedirect(t, accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off"), accessHQ)
		wantRedirect(t, accessPost(server, "/hub/access/delete", "ver", ver, "id", "1"), accessHQ)
		if e.fake.MethodCount("SetAccessList")+e.fake.MethodCount("EnumAccess") != 1 {
			t.Error("the list was read or written on a Cluster Member")
		}
	})
	t.Run("refused", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		e.fake.RefuseOnce("SetAccessList", 62)
		r := accessPost(server, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off")
		wantErrorPage(t, r, accessHQ)
		wantBody(t, r, html.EscapeString(softetherErrorText("en", 62)))
		wantAudit(t, e, `"action":"hub_access_saved"`, `"result":"refused"`)
		wantRule(t, e, accessNote, accessSimple())
	})
	t.Run("bad forms", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		for name, kv := range map[string][]string{
			"no ver":        {"id", "1", "active", "off"},
			"two ids":       {"ver", ver, "id", "1", "id", "2", "active", "off"},
			"id not number": {"ver", ver, "id", "x", "active", "off"},
			"active other":  {"ver", ver, "id", "1", "active", "yes"},
			"two actives":   {"ver", ver, "id", "1", "active", "off", "active", "on"},
			"unknown id":    {"ver", ver, "id", "9", "active", "off"},
			"bad confirm":   {"ver", ver, "id", "1", "active", "off", "confirm", "no"},
		} {
			if r := accessPost(server, "/hub/access/toggle", kv...); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		if e.fake.MethodCount("SetAccessList") != 0 {
			t.Error("SetAccessList called")
		}
	})
}

func TestHubAccessDelete(t *testing.T) {
	t.Run("with confirmation", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		r := accessPost(server, "/hub/access/delete", "ver", ver, "id", "1")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		f := formOf(r.Body.String(), "/hub/access/delete")
		for _, want := range []string{`name="confirm" value="yes"`, `name="ver" value="` + ver + `"`, `name="id" value="1"`, `name="hub" value="HQ"`, `class="btn danger"`} {
			if !strings.Contains(f, want) {
				t.Errorf("the confirmation lacks %s\n%s", want, f)
			}
		}
		wantBody(t, r, html.EscapeString(e.tr("hubacl.delete_head", 1)), "10.0.0.0/8", html.EscapeString(accessNote))
		if e.fake.MethodCount("SetAccessList") != 0 {
			t.Fatal("SetAccessList called before the confirmation")
		}
		wantRedirect(t, accessPost(server, "/hub/access/delete", "ver", ver, "id", "1", "confirm", "yes"), accessHQ+"&notice=hubacl.saved")
		rules := e.fake.AccessRules("HQ")
		if len(rules) != 1 {
			t.Fatalf("rules %+v", rules)
		}
		wantRule(t, e, "full", accessFull())
		wantAudit(t, e, `"action":"hub_access_saved"`, `"object":"1"`, `"detail":"deleted"`, `"result":"ok"`)
	})
	t.Run("conflict", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		e.fake.SetAccessRules("HQ", []rpcapi.Access{accessFull()})
		wantRedirect(t, accessPost(server, "/hub/access/delete", "ver", ver, "id", "1"), accessHQ+"&notice=hubacl.conflict")
		wantRedirect(t, accessPost(server, "/hub/access/delete", "ver", ver, "id", "1", "confirm", "yes"), accessHQ+"&notice=hubacl.conflict")
		if e.fake.MethodCount("SetAccessList") != 0 || len(e.fake.AccessRules("HQ")) != 1 {
			t.Error("a write was made")
		}
	})
}

func TestHubAccessHubAdmin(t *testing.T) {
	t.Run("no_change_access_list", func(t *testing.T) {
		e, server, hub := accessEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_change_access_list", 1)
		r := hub.get("/hub/access")
		body := r.Body.String()
		wantBody(t, r, html.EscapeString(e.tr("hub.denied_option", "no_change_access_list")), ">"+e.tr("hubacl.show")+"<")
		for _, no := range []string{`action="/hub/access/toggle"`, `action="/hub/access/delete"`, e.tr("hubacl.new4"), e.tr("hubacl.new6"), ">" + e.tr("hubacl.clone") + "<", ">" + e.tr("hubacl.edit") + "<"} {
			if strings.Contains(body, no) {
				t.Errorf("the read-only page has %s", no)
			}
		}
		// A forced POST.
		ver := verOf(t, server.get(accessHQ).Body.String())
		for _, path := range []string{"/hub/access/toggle", "/hub/access/delete"} {
			r := accessPost(hub, path, "ver", ver, "id", "1", "active", "off", "confirm", "yes")
			if r.Code != http.StatusForbidden {
				t.Errorf("%s: code %d", path, r.Code)
			}
			wantBody(t, r, html.EscapeString(e.tr("hub.denied_option", "no_change_access_list")))
		}
		if e.fake.MethodCount("SetAccessList") != 0 {
			t.Error("SetAccessList called")
		}
		if e.auditHas("hub_access_saved") {
			t.Error("a blocked write is in the audit")
		}
		// The server administrator is not bound by it.
		if body := server.get(accessHQ).Body.String(); !strings.Contains(body, `action="/hub/access/toggle"`) {
			t.Error("the server administrator lost the write buttons")
		}
	})
	t.Run("max_accesslists", func(t *testing.T) {
		e, server, hub := accessEnv(t)
		e.fake.SetHubAdminOption("HQ", "max_accesslists", 2)
		body := hub.get("/hub/access").Body.String()
		reason := e.tr("hubacl.limit_reached")
		for _, id := range []string{"acl-new4", "acl-new6"} {
			if !regexp.MustCompile(`<button[^>]*id="` + id + `"[^>]* disabled aria-describedby="acl-limit-why"`).MatchString(body) {
				t.Errorf("%s is on\n%s", id, body)
			}
		}
		row := accessRowOf(body, "1")
		if id, txt := reasonOf(body, row); id != "acl-limit-why" || txt != reason {
			t.Errorf("Clone is on or has no reason (%q: %q)\n%s", id, txt, row)
		}
		if strings.Contains(row, "clone=1") {
			t.Error("a Clone link at the limit")
		}
		if !strings.Contains(row, `action="/hub/access/toggle"`) {
			t.Error("Disable is gone at the limit")
		}
		if strings.Contains(server.get(accessHQ).Body.String(), " disabled") {
			t.Error("the server administrator is bound by max_accesslists")
		}
		// Over the limit (rules added by the server administrator): a
		// write is stopped before the call.
		e.fake.SetHubAdminOption("HQ", "max_accesslists", 1)
		ver := pageVer(t, hub, "/hub/access")
		wantRedirect(t, accessPost(hub, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off"), accessHQ+"&notice=hubacl.limit_reached")
		if e.fake.MethodCount("SetAccessList") != 0 {
			t.Error("SetAccessList called over the limit")
		}
	})
}

// verOf is the ver in body.
func verOf(t *testing.T, body string) string {
	t.Helper()
	m := verRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no ver")
	}
	return m[1]
}

func TestHubAccessLosses(t *testing.T) {
	for name, login := range map[string]func(e *env, server, hub *browser) *browser{
		"server": func(_ *env, server, _ *browser) *browser { return server },
		"hub":    func(_ *env, _, hub *browser) *browser { return hub },
	} {
		t.Run(name, func(t *testing.T) {
			e, server, hub := accessEnv(t)
			b := login(e, server, hub)
			e.fake.SetHubAdminOption("HQ", "no_delay_jitter_packet_loss", 1)
			ver := pageVer(t, b, accessHQ)
			// Disabling the other rule rewrites the advanced one too.
			r := accessPost(b, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, html.EscapeString(e.tr("hubacl.loses_simulation", e.tr("hubacl.rule_n", 2), "no_delay_jitter_packet_loss")))
			f := formOf(r.Body.String(), "/hub/access/toggle")
			for _, want := range []string{`name="confirm" value="yes"`, `name="ver" value="` + ver + `"`, `name="id" value="1"`, `name="active" value="off"`, `name="hub" value="HQ"`, `name="strips" value="10"`} {
				if !strings.Contains(f, want) {
					t.Errorf("the confirmation lacks %s\n%s", want, f)
				}
			}
			if e.fake.MethodCount("SetAccessList") != 0 {
				t.Fatal("SetAccessList called before the confirmation")
			}
			if e.auditHas("hub_access_saved") {
				t.Error("a write waiting for confirmation is in the audit")
			}
			wantRedirect(t, accessPost(b, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off", "strips", "10", "confirm", "yes"), accessHQ+"&notice=hubacl.saved")
			want := accessFull()
			want.Delay, want.Jitter, want.Loss = 0, 0, 0
			wantRule(t, e, "full", want)
			if n := e.fake.MethodCount("SetAccessList"); n != 1 {
				t.Errorf("SetAccessList called %d times", n)
			}
		})
	}
	t.Run("delete: the losses are on the confirmation of the deletion", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_delay_jitter_packet_loss", 1)
		ver := pageVer(t, server, accessHQ)
		r := accessPost(server, "/hub/access/delete", "ver", ver, "id", "1")
		wantBody(t, r, html.EscapeString(e.tr("hubacl.loses_simulation", e.tr("hubacl.rule_n", 2), "no_delay_jitter_packet_loss")))
		// Deleting the rule that would lose the values loses nothing.
		r = accessPost(server, "/hub/access/delete", "ver", ver, "id", "2")
		if strings.Contains(r.Body.String(), html.EscapeString(e.tr("hubacl.loses_head"))) {
			t.Error("losses for the rule being deleted")
		}
	})
}

func TestHubAccessNav(t *testing.T) {
	for _, tc := range []struct{ path, menu, back string }{
		{"/hub/access", "/hub/access", "/hub/access"},
		{"/hub/access/toggle", "/hub/access", "/hub/access"},
		{"/hub/access/delete", "/hub/access", "/hub/access"},
		{"/hub/access/rule", "/hub/access", "/hub/access/rule"},
	} {
		if m, ok := menuPath(tc.path); !ok || m != tc.menu {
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

// TestHubAccessOverLimit: max_accesslists lowered under the rules there
// are. The server refuses any list over the limit, so the buttons whose
// write would leave one are off, with the reason, and a forced write is
// stopped before the call (s0q).
func TestHubAccessOverLimit(t *testing.T) {
	third := acl.ReadForm(rpcapi.Access{Note: "third", Active: true, Priority: 300})
	for name, tc := range map[string]struct {
		rules    []rpcapi.Access
		next     string // the second sentence of the reason
		noDelete bool
	}{
		"one over: delete works":  {[]rpcapi.Access{accessSimple(), accessFull()}, "hubacl.over_delete", false},
		"two over: nothing works": {[]rpcapi.Access{accessSimple(), accessFull(), third}, "hubacl.over_locked", true},
	} {
		t.Run(name, func(t *testing.T) {
			e, server, hub := accessEnv(t)
			e.fake.SetAccessRules("HQ", tc.rules)
			e.fake.SetHubAdminOption("HQ", "max_accesslists", 1)
			body := hub.get("/hub/access").Body.String()
			reason := html.EscapeString(e.tr("hubacl.over_limit", len(tc.rules), 1) + " " + e.tr(tc.next))
			row := accessRowOf(body, "1")
			if strings.Contains(row, `action="/hub/access/toggle"`) {
				t.Error("a toggle form over the limit")
			}
			if !regexp.MustCompile(`<button class="btn link sm" disabled aria-describedby="acl-limit-why">` + regexp.QuoteMeta(e.tr("hubacl.disable")) + `</button>`).MatchString(row) {
				t.Errorf("Disable is not off\n%s", row)
			}
			if id, txt := reasonOf(body, row); id != "acl-limit-why" || txt != reason {
				t.Errorf("reason %q: %q, want %q", id, txt, reason)
			}
			if !strings.Contains(row, ">"+e.tr("hubacl.show")+"<") || strings.Contains(row, ">"+e.tr("hubacl.edit")+"<") {
				t.Errorf("Edit over the limit\n%s", row)
			}
			if got := strings.Contains(row, `action="/hub/access/delete"`); got == tc.noDelete {
				t.Errorf("delete form %v\n%s", got, row)
			}
			ver := pageVer(t, server, accessHQ)
			// Forced toggles: stopped, logged, no call.
			wantRedirect(t, accessPost(hub, "/hub/access/toggle", "ver", ver, "id", "1", "active", "off"), accessHQ+"&notice=hubacl.limit_reached")
			if tc.noDelete {
				wantRedirect(t, accessPost(hub, "/hub/access/delete", "ver", ver, "id", "1"), accessHQ+"&notice=hubacl.limit_reached")
				wantRedirect(t, accessPost(hub, "/hub/access/delete", "ver", ver, "id", "1", "confirm", "yes"), accessHQ+"&notice=hubacl.limit_reached")
			}
			if n := e.fake.MethodCount("SetAccessList"); n != 0 {
				t.Errorf("SetAccessList called %d times", n)
			}
			if !e.auditHas(`"reason":"limit"`) {
				t.Errorf("the stop is not in the log\n%s", e.audit.String())
			}
			if !tc.noDelete {
				r := accessPost(hub, "/hub/access/delete", "ver", ver, "id", "1")
				if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `name="confirm" value="yes"`) {
					t.Fatalf("no confirmation of the deletion: %d", r.Code)
				}
				wantRedirect(t, accessPost(hub, "/hub/access/delete", "ver", ver, "id", "1", "confirm", "yes"), accessHQ+"&notice=hubacl.saved")
			}
			// The server administrator is not bound by the Admin Option.
			if body := server.get(accessHQ).Body.String(); strings.Contains(body, " disabled") {
				t.Error("the server administrator is bound by max_accesslists")
			}
		})
	}
}

// TestHubAccessLossesAskAgain: the confirmation of the losses holds for the
// Admin Options it was shown for (the strips mark). One turned on after the
// page was shown asks again, Delete included, which always sends
// confirm=yes (agp).
func TestHubAccessLossesAskAgain(t *testing.T) {
	t.Run("delete", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		f := formOf(accessPost(server, "/hub/access/delete", "ver", ver, "id", "1").Body.String(), "/hub/access/delete")
		if !strings.Contains(f, `name="strips" value="00"`) {
			t.Fatalf("the confirmation has no strips mark\n%s", f)
		}
		e.fake.SetHubAdminOption("HQ", "no_delay_jitter_packet_loss", 1)
		r := accessPost(server, "/hub/access/delete", "ver", ver, "id", "1", "strips", "00", "confirm", "yes")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, html.EscapeString(e.tr("hubacl.loses_simulation", e.tr("hubacl.rule_n", 2), "no_delay_jitter_packet_loss")))
		f = formOf(r.Body.String(), "/hub/access/delete")
		if !strings.Contains(f, `name="strips" value="10"`) || !strings.Contains(f, `name="id" value="1"`) {
			t.Errorf("the new confirmation\n%s", f)
		}
		noWrite(t, e)
		wantRedirect(t, accessPost(server, "/hub/access/delete", "ver", ver, "id", "1", "strips", "10", "confirm", "yes"), accessHQ+"&notice=hubacl.saved")
	})
	t.Run("toggle", func(t *testing.T) {
		e, server, _ := accessEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_delay_jitter_packet_loss", 1)
		ver := pageVer(t, server, accessHQ)
		for name, kv := range map[string][]string{
			"no mark":    {"confirm", "yes"},
			"other mark": {"strips", "01", "confirm", "yes"},
			"two marks":  {"strips", "10", "strips", "10", "confirm", "yes"},
		} {
			r := accessPost(server, "/hub/access/toggle", append([]string{"ver", ver, "id", "1", "active", "off"}, kv...)...)
			if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), html.EscapeString(e.tr("hubacl.loses_head"))) {
				t.Errorf("%s: no confirmation (%d)", name, r.Code)
			}
		}
		noWrite(t, e)
	})
}

// TestHubAccessNoRuleLogged: a form naming a rule the list does not hold is
// a 400, logged at info level (36t).
func TestHubAccessNoRuleLogged(t *testing.T) {
	for _, kv := range [][]string{{"id", "9"}, {"id", "9", "confirm", "yes"}} {
		e, server, _ := accessEnv(t)
		ver := pageVer(t, server, accessHQ)
		if r := accessPost(server, "/hub/access/delete", append([]string{"ver", ver}, kv...)...); r.Code != http.StatusBadRequest {
			t.Errorf("%v: code %d", kv, r.Code)
		}
		if !e.auditHas(`"msg":"access list not written"`) || !e.auditHas(`"reason":"no_rule"`) {
			t.Errorf("%v: not in the log\n%s", kv, e.audit.String())
		}
	}
}

// TestHubAccessDeleteClusterLogged: on a Cluster Member the confirmation of
// a deletion stops as the writes do, and logs it (36t).
func TestHubAccessDeleteClusterLogged(t *testing.T) {
	e, server, _ := accessEnv(t)
	ver := pageVer(t, server, accessHQ)
	e.fake.SetCaps("i_max_access_lists", 0)
	wantRedirect(t, accessPost(server, "/hub/access/delete", "ver", ver, "id", "1"), accessHQ)
	if !e.auditHas(`"reason":"cluster"`) {
		t.Errorf("not in the log\n%s", e.audit.String())
	}
}
