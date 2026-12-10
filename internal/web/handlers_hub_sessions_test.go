// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const (
	oddSession     = "SID-A&B #1%-[X]-3"
	oddSessionUser = "a&b #1%"
)

// sessionsEnv is propsEnv with the sessions of the list tests on HQ: alice (a
// user), SecureNAT, a Cascade, and a session whose name and user hold the
// characters of a URL.
func sessionsEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = propsEnv(t)
	started := time.Date(2026, 3, 2, 10, 11, 12, 0, time.UTC)
	e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{
		Name: "SID-ALICE-1", Username: "alice", ClientIP: "203.0.113.5", Hostname: "pc-alice",
		CurrentNumTcp: 2, MaxNumTcp: 8, PacketSize: 12345678, PacketNum: 4321,
		CreatedTime: rpcapi.Time{Time: started}, LastCommTime: rpcapi.Time{Time: started.Add(90 * time.Minute)}}})
	e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{
		Name: "SID-SECURENAT-1", Username: "SecureNAT", ClientIP: "::", SecureNATMode: true, Client_BridgeMode: true}})
	e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{
		Name: "SID-LINK-1", Username: "Cascade", ClientIP: "::", LinkMode: true, Client_BridgeMode: true}})
	e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{
		Name: oddSession, Username: oddSessionUser, ClientIP: "198.51.100.7", CurrentNumTcp: 1, MaxNumTcp: 1}})
	return e, server, hub
}

// serverTH is the head of the Server column.
func serverTH(e *env) string { return `<th scope="col">` + e.tr("hubsess.col_server") + `</th>` }

// cellsOf are the cells of a table row: name, user, origin, type, TCP, traffic,
// start, last communication, then (with the Server column) server, actions.
func cellsOf(row string) []string { return strings.Split(row, "</td>") }

// wantEmptySpansAll fails unless the empty row of the table in body spans as
// many columns as the table has headings.
func wantEmptySpansAll(t *testing.T, body string) {
	t.Helper()
	m := regexp.MustCompile(`<tr><td colspan="(\d+)">`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no empty row\n%s", body)
	}
	if heads := strings.Count(body, "<th "); m[1] != strconv.Itoa(heads) {
		t.Errorf("the empty row spans %s columns, the table has %d", m[1], heads)
	}
}

var describedByRE = regexp.MustCompile(`aria-describedby="([^"]+)"`)

// reasonOf is the text of the note a disabled button of row points to, found
// in body: "" if the button is on or the note is not there. The reason is
// said once, outside the table, so no row holds it.
func reasonOf(body, row string) (id, text string) {
	m := describedByRE.FindStringSubmatch(row)
	if m == nil {
		return "", ""
	}
	_, rest, ok := strings.Cut(body, `id="`+m[1]+`">`)
	if !ok {
		return m[1], ""
	}
	text, _, _ = strings.Cut(rest, "</p>")
	return m[1], text
}

// noReasonIn fails if a row holds a reason text: the Actions column holds the
// button only, or it grows over the other columns.
func noReasonIn(t *testing.T, row string, texts ...string) {
	t.Helper()
	for _, txt := range texts {
		if strings.Contains(row, txt) {
			t.Errorf("the row holds the reason %q\n%s", txt, row)
		}
	}
}

func TestHubSessionsList(t *testing.T) {
	e, server, hub := sessionsEnv(t)
	for name, tc := range map[string]struct {
		b    *browser
		path string
	}{"server": {server, "/hub/sessions?hub=hq"}, "hub": {hub, "/hub/sessions"}} {
		t.Run(name, func(t *testing.T) {
			r := tc.b.get(tc.path)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("nav.hub_sessions"), e.tr("hubsess.tab_sessions"), e.tr("hubsess.tab_mac"), e.tr("hubsess.tab_ip"))
			for _, link := range []string{"/hub/sessions/mac?hub=HQ", "/hub/sessions/ip?hub=HQ"} {
				if !slices.Contains(hrefs(body), link) {
					t.Errorf("no tab link %s in %q", link, hrefs(body))
				}
			}
			alice := rowOf(body, "SID-ALICE-1")
			cells := cellsOf(alice)
			for i, want := range []string{"SID-ALICE-1", "alice", "203.0.113.5", e.tr("hubsess.kind_user"), "2/8", "11.8 MiB", "2026-03-02<br><span class=\"muted\">10:11:12 UTC</span>", "2026-03-02<br><span class=\"muted\">11:41:12 UTC</span>"} {
				if !strings.Contains(cells[i], want) {
					t.Errorf("alice, cell %d lacks %q\n%s", i, want, cells[i])
				}
			}
			if !strings.Contains(cells[2], "<bdi>pc-alice</bdi>") || !strings.Contains(cells[5], "4321") || !strings.Contains(cells[6], "UTC") {
				t.Errorf("alice: host, packets or UTC\n%s", alice)
			}
			if !strings.Contains(alice, `action="/hub/sessions/disconnect"`) || strings.Contains(alice, "disabled") ||
				!strings.Contains(alice, `name="name" value="SID-ALICE-1"`) || !strings.Contains(alice, `name="hub" value="HQ"`) {
				t.Errorf("alice: the Disconnect form\n%s", alice)
			}
			nat := rowOf(body, "SID-SECURENAT-1")
			cells = cellsOf(nat)
			if !strings.Contains(cells[2], "&ndash;") || !strings.Contains(cells[3], e.tr("hubsess.kind_securenat")) || !strings.Contains(cells[4], "&ndash;") {
				t.Errorf("SecureNAT: origin, type, TCP\n%s", nat)
			}
			if id, txt := reasonOf(body, nat); id != "why-securenat" || !strings.Contains(txt, e.tr("hubsess.block_securenat")) || !strings.Contains(nat, " disabled aria-describedby=") {
				t.Errorf("SecureNAT: Disconnect is on or has no reason (%q: %q)\n%s", id, txt, nat)
			}
			noReasonIn(t, nat, e.tr("hubsess.block_securenat"))
			link := rowOf(body, "SID-LINK-1")
			// The reason is said once, in the note the button points to,
			// with the link; the Actions cell holds the button alone.
			id, txt := reasonOf(body, link)
			if !strings.Contains(link, e.tr("hubsess.kind_cascade")) || id != "why-cascade" || !strings.Contains(txt, e.tr("hubsess.block_cascade")) {
				t.Errorf("Cascade: type, off, reason (%q: %q)\n%s", id, txt, link)
			}
			if !strings.Contains(txt, `href="/cascades?hub=HQ"`) || len(hrefs(link)) != 1 {
				t.Errorf("Cascade: the link is in the note (%q) and not in the row %q", txt, hrefs(link))
			}
			noReasonIn(t, link, e.tr("hubsess.block_cascade"))
			if n := strings.Count(body, e.tr("hubsess.block_securenat")); n != 1 {
				t.Errorf("the SecureNAT reason is said %d times, want 1", n)
			}
			// No Server column without a remote session; the machine name
			// of a local session is not shown.
			if strings.Contains(body, serverTH(e)) {
				t.Error("the Server column without a remote session")
			}
			// Review Focus 3: the name and the user arrive intact.
			if want := sessionURL("HQ", oddSession); !slices.Contains(hrefs(body), want) {
				t.Errorf("no link %s in %q", want, hrefs(body))
			}
			odd := rowOf(body, oddSession)
			if !strings.Contains(odd, "<bdi>"+"a&amp;b #1%"+"</bdi>") || !strings.Contains(odd, `value="`+"SID-A&amp;B #1%-[X]-3"+`"`) {
				t.Errorf("the strange name or user\n%s", odd)
			}
			if e.fake.MethodCount("EnumSession") == 0 {
				t.Error("the list did not read the sessions")
			}
		})
	}
	t.Run("the Server column with a remote session", func(t *testing.T) {
		e, server, _ := sessionsEnv(t)
		e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{
			Name: "SID-REMOTE-1", Username: "bob", ClientIP: "192.0.2.4", RemoteSession: true, RemoteHostname: "member2"}})
		body := server.get(sessionsHQ).Body.String()
		if !strings.Contains(body, serverTH(e)) {
			t.Error("no Server column")
		}
		cells := cellsOf(rowOf(body, "SID-REMOTE-1"))
		if !strings.Contains(cells[8], "member2") {
			t.Errorf("the server cell: %q", cells[8])
		}
		if len(cellsOf(rowOf(body, "SID-ALICE-1"))) != len(cells) {
			t.Error("the rows have different columns")
		}
	})
	t.Run("VLAN and the other system kinds", func(t *testing.T) {
		e, server, hub := sessionsEnv(t)
		e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-VLAN-1", Username: "v", ClientIP: "192.0.2.5", VLanId: 30}})
		e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-BRIDGE-1", Username: "Local Bridge", ClientIP: "::", BridgeMode: true, Client_BridgeMode: true}})
		e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-L3-1", Username: "L3", ClientIP: "::", Layer3Mode: true, Client_BridgeMode: true}})
		body := server.get(sessionsHQ).Body.String()
		if v := rowOf(body, "SID-VLAN-1"); !strings.Contains(v, e.tr("hubsess.vlan", 30)) {
			t.Errorf("no VLAN\n%s", v)
		}
		if v := rowOf(body, "SID-ALICE-1"); strings.Contains(v, "VLAN") {
			t.Errorf("VLAN on a row with none\n%s", v)
		}
		// The administrator of the server is sent to the pages of the Local
		// Bridge and the Layer 3 Switch; the Virtual Hub Administrator, who
		// has no access to them, is only told.
		for name, tc := range map[string]struct {
			b    *browser
			path string
			link bool
		}{"server": {server, sessionsHQ, true}, "hub": {hub, "/hub/sessions", false}} {
			body := tc.b.get(tc.path).Body.String()
			br, l3 := rowOf(body, "SID-BRIDGE-1"), rowOf(body, "SID-L3-1")
			_, brTxt := reasonOf(body, br)
			_, l3Txt := reasonOf(body, l3)
			if !strings.Contains(brTxt, e.tr("hubsess.block_localbridge")) || !strings.Contains(l3Txt, e.tr("hubsess.block_l3switch")) {
				t.Errorf("%s: the reasons\n%q\n%q", name, brTxt, l3Txt)
			}
			if strings.Contains(brTxt, `href="/bridges"`) != tc.link || strings.Contains(l3Txt, `href="/l3switches"`) != tc.link {
				t.Errorf("%s: links to the pages of the Local Bridge and the Layer 3 Switch: %q %q", name, brTxt, l3Txt)
			}
			noReasonIn(t, br, e.tr("hubsess.block_localbridge"))
			noReasonIn(t, l3, e.tr("hubsess.block_l3switch"))
		}
	})
	t.Run("no session", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		wantBody(t, server.get(sessionsHQ), e.tr("hubsess.empty"))
		wantEmptySpansAll(t, server.get(sessionsHQ).Body.String())
	})
	t.Run("the order is the server's", func(t *testing.T) {
		body := server.get(sessionsHQ).Body.String()
		last := -1
		for _, n := range []string{"SID-ALICE-1", "SID-SECURENAT-1", "SID-LINK-1"} {
			i := strings.Index(body, "<bdi>"+n+"</bdi>")
			if i <= last {
				t.Errorf("%s is out of order", n)
			}
			last = i
		}
	})
	t.Run("a Hub that is not there", func(t *testing.T) {
		if r := server.get("/hub/sessions?hub=NOPE"); r.Code != http.StatusNotFound {
			t.Errorf("code %d", r.Code)
		}
	})
	t.Run("notices come from a closed list", func(t *testing.T) {
		wantBody(t, server.get(sessionsHQ+"&notice=hubsess.disconnected"), e.tr("hubsess.disconnected"))
		wantBody(t, server.get(sessionsHQ+"&notice=hubsess.still_connected"), e.tr("hubsess.still_connected"))
		if body := server.get(sessionsHQ + "&notice=hubusers.deleted").Body.String(); strings.Contains(body, e.tr("hubusers.deleted")) {
			t.Error("a notice of another list is shown")
		}
	})
}

const sessionsHQ = "/hub/sessions?hub=HQ"

func TestHubSessionsNoticesCatalog(t *testing.T) {
	e, _, _ := propsEnv(t)
	want := map[string]bool{
		"hubsess.disconnected": false, "hubsess.already_gone": false, "hubsess.still_connected": true, "hubsess.unverified": true, "hubsess.unverified_read": true,
		"hubtable.deleted": false, "hubtable.already_gone": false, "hubtable.changed": true, "hubtable.ambiguous": true, "hubtable.not_deleted": true,
		"hubtable.others_gone": true, "hubtable.relearnt": true, "hubtable.unverified": true,
	}
	if len(hubSessionsNotices) != len(want) {
		t.Errorf("%d notices, want %d", len(hubSessionsNotices), len(want))
	}
	for k, warn := range want {
		if got, ok := hubSessionsNotices[k]; !ok || got != warn {
			t.Errorf("notice %s: %v %v, want %v", k, got, ok, warn)
		}
		for _, lang := range []string{"en", "it"} {
			if txt := e.trLang(lang, k); txt == "" || txt == k {
				t.Errorf("%s: no text in %s", k, lang)
			}
		}
	}
}

// refreshHref is the link of the Refresh button of the page.
func refreshHref(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`id="sessions-refresh" href="([^"]*)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no Refresh button\n%s", body)
	}
	return strings.ReplaceAll(m[1], "&amp;", "&")
}

func TestHubSessionsRefresh(t *testing.T) {
	_, server, hub := sessionsEnv(t)
	if got := refreshHref(t, server.get(sessionsHQ+"&notice=hubsess.disconnected").Body.String()); got != sessionsHQ {
		t.Errorf("server: %q, want the page without the notice", got)
	}
	if got := refreshHref(t, server.get(sessionsHQ).Body.String()); got != sessionsHQ {
		t.Errorf("server: %q", got)
	}
	if got := refreshHref(t, hub.get("/hub/sessions?notice=hubsess.already_gone").Body.String()); got != "/hub/sessions" {
		t.Errorf("hub: %q", got)
	}
}

func TestRefreshURL(t *testing.T) {
	for in, want := range map[string]string{
		"/hub/sessions":                                    "/hub/sessions",
		"/hub/sessions?hub=R%26D":                          "/hub/sessions?hub=R%26D",
		"/hub/sessions?hub=HQ&notice=x":                    "/hub/sessions?hub=HQ",
		"/hub/session?hub=HQ&name=SID-A%26B+%231&notice=x": "/hub/session?hub=HQ&name=SID-A%26B+%231",
		"/hub/sessions?notice=x":                           "/hub/sessions",
	} {
		r, _ := http.NewRequest(http.MethodGet, in, nil)
		if got := refreshURL(r); got != want {
			t.Errorf("refreshURL(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestSessionURL(t *testing.T) {
	if got, want := sessionURL("R&D", oddSession), "/hub/session?hub=R%26D&name=SID-A%26B+%231%25-%5BX%5D-3"; got != want {
		t.Errorf("sessionURL = %s, want %s", got, want)
	}
}

func TestHubSessionsHubAdminOptions(t *testing.T) {
	t.Run("no_enum_session", func(t *testing.T) {
		e, _, hub := sessionsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		r := hub.get("/hub/sessions")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		if n := e.fake.MethodCount("EnumSession"); n != 0 {
			t.Errorf("EnumSession was called %d times", n)
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("hub.blocked_by", "no_enum_session"))
		for _, link := range []string{"/hub/sessions/mac?hub=HQ", "/hub/sessions/ip?hub=HQ"} {
			if !slices.Contains(hrefs(body), link) {
				t.Errorf("no tab link %s in %q", link, hrefs(body))
			}
		}
		if rowOf(body, "SID-ALICE-1") != "" {
			t.Error("a session is listed")
		}
		if strings.Contains(body, e.tr("hubsess.empty")) {
			t.Error("the page says there is no session, which it does not know")
		}
	})
	t.Run("no_enum_session does not bind the server administrator", func(t *testing.T) {
		e, server, _ := sessionsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		if body := server.get(sessionsHQ).Body.String(); rowOf(body, "SID-ALICE-1") == "" {
			t.Error("no sessions")
		}
	})
	t.Run("no_query_session", func(t *testing.T) {
		e, server, hub := sessionsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_query_session", 1)
		body := hub.get("/hub/sessions").Body.String()
		alice := rowOf(body, "SID-ALICE-1")
		if alice == "" || strings.Contains(alice, "<a ") {
			t.Errorf("the name of a session is a link or the row is missing\n%s", alice)
		}
		if slices.Contains(hrefs(body), sessionURL("HQ", "SID-ALICE-1")) {
			t.Error("a link to the page of a session")
		}
		if body := server.get(sessionsHQ).Body.String(); !slices.Contains(hrefs(body), sessionURL("HQ", "SID-ALICE-1")) {
			t.Error("the server administrator has no link")
		}
	})
	t.Run("no_disconnect_session", func(t *testing.T) {
		e, server, hub := sessionsEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_disconnect_session", 1)
		body := hub.get("/hub/sessions").Body.String()
		alice := rowOf(body, "SID-ALICE-1")
		reason := e.tr("hub.blocked_by", "no_disconnect_session")
		if id, txt := reasonOf(body, alice); id != "disconnect-why" || txt != reason || !strings.Contains(alice, " disabled aria-describedby=") {
			t.Errorf("hub admin: Disconnect is on or has no reason (%q: %q)\n%s", id, txt, alice)
		}
		// The reason is said once, above the table, not on every row.
		if n := strings.Count(body, reason); n != 1 {
			t.Errorf("the reason is said %d times, want 1", n)
		}
		noReasonIn(t, alice, reason)
		// The option wins over the kind: the Cascade row points to the same
		// note and there is no note of the kind.
		link := rowOf(body, "SID-LINK-1")
		if id, _ := reasonOf(body, link); id != "disconnect-why" {
			t.Errorf("the option does not win over the kind (%q)\n%s", id, link)
		}
		if strings.Contains(body, e.tr("hubsess.block_cascade")) || strings.Contains(body, e.tr("hubsess.block_securenat")) || strings.Contains(body, `id="why-`) {
			t.Error("the reason of a kind is said under the option")
		}
		// The note is above the table.
		if strings.Index(body, `id="disconnect-why"`) > strings.Index(body, "<table") {
			t.Error("the note is under the table")
		}
		if alice := rowOf(server.get(sessionsHQ).Body.String(), "SID-ALICE-1"); strings.Contains(alice, "disabled") {
			t.Errorf("the server administrator is bound by the option\n%s", alice)
		}
	})
	t.Run("another Hub", func(t *testing.T) {
		e, _, hub := sessionsEnv(t)
		before := e.fake.MethodCount("GetHub")
		if r := hub.get("/hub/sessions?hub=OTHER"); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		if e.fake.MethodCount("EnumSession") != 0 || e.fake.MethodCount("GetHub") != before {
			t.Error("the server was called")
		}
	})
}

const (
	macHQ = "/hub/sessions/mac?hub=HQ"
	ipHQ  = "/hub/sessions/ip?hub=HQ"
	macA  = "5e:ea:d7:a2:09:27"
)

// tablesEnv is propsEnv with entries in the tables of HQ. IP: two IPv4 entries
// with the same key, as SoftEther 5.x gives them, then one of the session
// with the characters of a URL. MAC: two entries with keys of their own.
func tablesEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = propsEnv(t)
	at := time.Date(2026, 3, 2, 10, 11, 12, 0, time.UTC)
	e.fake.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 7, IpAddress: "192.168.30.1", SessionName: "SID-SECURENAT-1",
		CreatedTime: rpcapi.Time{Time: at}, UpdatedTime: rpcapi.Time{Time: at.Add(time.Minute)}, RemoteHostname: "vpn1"})
	e.fake.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 7, IpAddress: "192.168.31.1", SessionName: "SID-CASC-2", DhcpAllocated: true, RemoteHostname: "vpn1"})
	e.fake.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 11, IpAddress: "198.51.100.7", SessionName: oddSession, RemoteHostname: "vpn1"})
	e.fake.AddMac("HQ", rpcapi.EnumMacTableItem{Key: 5, MacAddress: []byte{0x5e, 0xea, 0xd7, 0xa2, 0x09, 0x27}, SessionName: "SID-ALICE-1",
		CreatedTime: rpcapi.Time{Time: at}, UpdatedTime: rpcapi.Time{Time: at.Add(time.Minute)}, RemoteHostname: "vpn1"})
	e.fake.AddMac("HQ", rpcapi.EnumMacTableItem{Key: 6, MacAddress: []byte{0, 0xac, 1, 2, 3, 4}, SessionName: oddSession, RemoteHostname: "vpn1"})
	return e, server, hub
}

// tableRow is the row of the table whose first cell shows addr.
func tableRow(body, addr string) string {
	for _, row := range strings.Split(body, "<tr>") {
		if first, _, _ := strings.Cut(row, "</td>"); strings.Contains(first, ">"+addr+"<") {
			row, _, _ = strings.Cut(row, "</tr>")
			return row
		}
	}
	return ""
}

// tableDelete posts the Delete form of the table ("mac" or "ip") with the
// fields given in pairs after csrf and hub.
func tableDelete(b *browser, table string, kv ...string) *httptest.ResponseRecorder {
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return b.post("/hub/sessions/"+table+"/delete", v)
}

func ipEntries(e *env) []string {
	var out []string
	for _, it := range e.fake.IPTable("HQ") {
		out = append(out, it.IpAddress)
	}
	return out
}

func TestHubTables(t *testing.T) {
	t.Run("the tabs for both roles", func(t *testing.T) {
		e, server, hub := tablesEnv(t)
		for name, tc := range map[string]struct {
			b       *browser
			mac, ip string
		}{"server": {server, "/hub/sessions/mac?hub=hq", "/hub/sessions/ip?hub=hq"}, "hub": {hub, "/hub/sessions/mac", "/hub/sessions/ip"}} {
			t.Run(name, func(t *testing.T) {
				r := tc.b.get(tc.mac)
				if r.Code != http.StatusOK {
					t.Fatalf("MAC: code %d\n%s", r.Code, r.Body.String())
				}
				body := r.Body.String()
				wantBody(t, r, e.tr("hubsess.tab_sessions"), e.tr("hubsess.tab_mac"), e.tr("hubsess.tab_ip"), e.tr("hubtable.col_mac"))
				for _, link := range []string{"/hub/sessions?hub=HQ", "/hub/sessions/ip?hub=HQ"} {
					if !slices.Contains(hrefs(body), link) {
						t.Errorf("no tab link %s in %q", link, hrefs(body))
					}
				}
				row := tableRow(body, macA)
				cells := cellsOf(row)
				for i, want := range []string{macA, "<bdi>SID-ALICE-1</bdi>", "2026-03-02 10:11:12 UTC", "2026-03-02 10:12:12 UTC"} {
					if len(cells) <= i || !strings.Contains(cells[i], want) {
						t.Fatalf("MAC row, cell %d lacks %q\n%s", i, want, row)
					}
				}
				if !slices.Contains(hrefs(row), sessionURL("HQ", "SID-ALICE-1")) {
					t.Errorf("no link to the session\n%s", row)
				}
				if !strings.Contains(row, `action="/hub/sessions/mac/delete"`) || strings.Contains(row, "disabled") ||
					!strings.Contains(row, `name="key" value="5"`) || !strings.Contains(row, `name="addr" value="`+macA+`"`) ||
					!strings.Contains(row, `name="session" value="SID-ALICE-1"`) || !strings.Contains(row, `name="hub" value="HQ"`) ||
					strings.Contains(row, `name="back"`) {
					t.Errorf("the Delete form\n%s", row)
				}
				// No VLAN, no remote entry, no ambiguous key: none of their
				// columns or the note; the machine name of a local entry is
				// not shown.
				for _, no := range []string{e.tr("hubtable.col_vlan"), serverTH(e), e.tr("hubtable.ambiguous_note"), "vpn1"} {
					if strings.Contains(body, no) {
						t.Errorf("the MAC page shows %q", no)
					}
				}
				if got := refreshHref(t, tc.b.get(tc.mac+sep(tc.mac)+"notice=hubtable.deleted").Body.String()); got != tc.mac {
					t.Errorf("Refresh: %q, want %q", got, tc.mac)
				}

				r = tc.b.get(tc.ip)
				if r.Code != http.StatusOK {
					t.Fatalf("IP: code %d\n%s", r.Code, r.Body.String())
				}
				body = r.Body.String()
				wantBody(t, r, e.tr("hubtable.col_ip"), e.tr("hubtable.col_dhcp"))
				first := cellsOf(tableRow(body, "192.168.30.1"))
				if !strings.Contains(first[1], e.tr("hubtable.dhcp_no")) || !strings.Contains(first[2], "SID-SECURENAT-1") {
					t.Errorf("the first IP row: %q", first)
				}
				if second := cellsOf(tableRow(body, "192.168.31.1")); !strings.Contains(second[1], e.tr("hubtable.dhcp_yes")) {
					t.Errorf("the second IP row: %q", second)
				}
				if strings.Contains(body, serverTH(e)) || strings.Contains(body, "vpn1") {
					t.Error("the IP page shows the Server column")
				}
			})
		}
	})
	t.Run("VLAN and Server columns", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		e.fake.AddMac("HQ", rpcapi.EnumMacTableItem{Key: 8, MacAddress: []byte{2, 0, 0, 0, 0, 1}, SessionName: "SID-REMOTE-1", VlanId: 30, RemoteItem: true, RemoteHostname: "member2"})
		e.fake.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 12, IpAddress: "192.0.2.4", SessionName: "SID-REMOTE-1", RemoteItem: true, RemoteHostname: "member2"})
		body := server.get(macHQ).Body.String()
		wantBody(t, server.get(macHQ), e.tr("hubtable.col_vlan"), serverTH(e))
		cells := cellsOf(tableRow(body, "02:00:00:00:00:01"))
		if !strings.Contains(cells[1], "30") || !strings.Contains(cells[5], "member2") {
			t.Errorf("the remote MAC row: %q", cells)
		}
		if len(cellsOf(tableRow(body, macA))) != len(cells) {
			t.Error("the rows have different columns")
		}
		body = server.get(ipHQ).Body.String()
		if !strings.Contains(body, serverTH(e)) || strings.Contains(body, e.tr("hubtable.col_vlan")) {
			t.Error("the IP page: Server column missing or a VLAN column")
		}
		if cells := cellsOf(tableRow(body, "192.0.2.4")); !strings.Contains(cells[5], "member2") {
			t.Errorf("the remote IP row: %q", cells)
		}
	})
	t.Run("empty tables", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		wantBody(t, server.get(macHQ), e.tr("hubtable.empty_mac"))
		wantBody(t, server.get(ipHQ), e.tr("hubtable.empty_ip"))
		wantEmptySpansAll(t, server.get(macHQ).Body.String())
		wantEmptySpansAll(t, server.get(ipHQ).Body.String())
	})
	t.Run("notices come from a closed list", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		wantBody(t, server.get(ipHQ+"&notice=hubtable.ambiguous"), e.tr("hubtable.ambiguous"))
		wantBody(t, server.get(macHQ+"&notice=hubtable.deleted"), e.tr("hubtable.deleted"))
		if body := server.get(ipHQ + "&notice=hubusers.deleted").Body.String(); strings.Contains(body, e.tr("hubusers.deleted")) {
			t.Error("a notice of another list is shown")
		}
	})
	t.Run("Review Focus 1: the second IPv4 entry of a key", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		body := server.get(ipHQ).Body.String()
		first, second := tableRow(body, "192.168.30.1"), tableRow(body, "192.168.31.1")
		if strings.Contains(first, "disabled") {
			t.Errorf("Delete is off on the first\n%s", first)
		}
		// The reason is the note under the table, the button points to it.
		if id, txt := reasonOf(body, second); id != "ambiguous-note-ip" || txt != e.tr("hubtable.ambiguous_note") || !strings.Contains(second, " disabled aria-describedby=") {
			t.Errorf("Delete is on on the second, or has no reason (%q: %q)\n%s", id, txt, second)
		}
		noReasonIn(t, second, e.tr("hubtable.ambiguous_note"))
		if n := strings.Count(body, e.tr("hubtable.ambiguous_note")); n != 1 {
			t.Errorf("the note is said %d times, want 1", n)
		}
		if strings.Index(body, `id="ambiguous-note-ip"`) < strings.Index(body, "</table>") {
			t.Error("the note is above the table")
		}
		// The disabled button got round: nothing is deleted.
		wantRedirect(t, tableDelete(server, "ip", "key", "7", "addr", "192.168.31.1", "session", "SID-CASC-2"), ipHQ+"&notice=hubtable.ambiguous")
		if n := e.fake.MethodCount("DeleteIpTable"); n != 0 {
			t.Fatalf("DeleteIpTable called %d times", n)
		}
		if e.auditHas("hub_ip_deleted") {
			t.Error("an ambiguous entry is in the audit")
		}
		if !e.auditHas(`"msg":"table entry not deleted: ambiguous key"`) {
			t.Errorf("no line in the log\n%s", e.audit.String())
		}
		// The first is the one the server deletes.
		wantRedirect(t, tableDelete(server, "ip", "key", "7", "addr", "192.168.30.1", "session", "SID-SECURENAT-1"), ipHQ+"&notice=hubtable.deleted")
		if got := ipEntries(e); !slices.Equal(got, []string{"192.168.31.1", "198.51.100.7"}) {
			t.Errorf("IP table: %q", got)
		}
		wantAudit(t, e, `"action":"hub_ip_deleted"`, `"object":"192.168.30.1"`, `"method":"DeleteIpTable"`, `"result":"ok"`)
		// Now the second is the first of its key.
		if row := tableRow(server.get(ipHQ).Body.String(), "192.168.31.1"); strings.Contains(row, "disabled") {
			t.Errorf("Delete is off on the entry now first\n%s", row)
		}
	})
	t.Run("Review Focus 2: the table changed", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		// Learnt again by another session.
		wantRedirect(t, tableDelete(server, "ip", "key", "7", "addr", "192.168.30.1", "session", "SID-OTHER-9"), ipHQ+"&notice=hubtable.changed")
		// Gone.
		wantRedirect(t, tableDelete(server, "ip", "key", "7", "addr", "192.168.99.1", "session", "SID-SECURENAT-1"), ipHQ+"&notice=hubtable.changed")
		wantRedirect(t, tableDelete(server, "mac", "key", "99", "addr", macA, "session", "SID-ALICE-1"), macHQ+"&notice=hubtable.changed")
		if e.fake.MethodCount("DeleteIpTable") != 0 || e.fake.MethodCount("DeleteMacTable") != 0 {
			t.Error("a delete was called")
		}
		if len(e.fake.IPTable("HQ")) != 3 || len(e.fake.MacTable("HQ")) != 2 {
			t.Error("an entry was lost")
		}
		wantBody(t, server.get(ipHQ+"&notice=hubtable.changed"), e.tr("hubtable.changed"))
	})
	t.Run("a MAC entry", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		wantRedirect(t, tableDelete(server, "mac", "key", "5", "addr", macA, "session", "SID-ALICE-1"), macHQ+"&notice=hubtable.deleted")
		if l := e.fake.MacTable("HQ"); len(l) != 1 || l[0].Key != 6 {
			t.Errorf("MAC table: %+v", l)
		}
		wantAudit(t, e, `"action":"hub_mac_deleted"`, `"hub":"HQ"`, `"object":"`+macA+`"`, `"method":"DeleteMacTable"`, `"result":"ok"`)
		if e.auditHas("SID-ALICE-1") {
			t.Error("the session name is in the audit")
		}
	})
	t.Run("OK but not deleted", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		e.fake.IgnoreDeletes(true)
		wantRedirect(t, tableDelete(server, "ip", "key", "11", "addr", "198.51.100.7", "session", oddSession), ipHQ+"&notice=hubtable.not_deleted")
		wantRedirect(t, tableDelete(server, "mac", "key", "5", "addr", macA, "session", "SID-ALICE-1"), macHQ+"&notice=hubtable.not_deleted")
		wantBody(t, server.get(ipHQ+"&notice=hubtable.not_deleted"), e.tr("hubtable.not_deleted"))
	})
	t.Run("OK, and learnt again at once", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		// The traffic of the session brings the entry back as soon as it
		// goes, as the virtual host of SecureNAT does on a real server.
		e.fake.RelearnDeletes(true)
		wantRedirect(t, tableDelete(server, "ip", "key", "7", "addr", "192.168.30.1", "session", "SID-SECURENAT-1"), ipHQ+"&notice=hubtable.relearnt")
		wantRedirect(t, tableDelete(server, "mac", "key", "5", "addr", macA, "session", "SID-ALICE-1"), macHQ+"&notice=hubtable.relearnt")
		wantBody(t, server.get(ipHQ+"&notice=hubtable.relearnt"), e.tr("hubtable.relearnt"))
		if e.tr("hubtable.relearnt") == e.tr("hubtable.not_deleted") {
			t.Error("the same text for two different cases")
		}
		wantAudit(t, e, `"action":"hub_ip_deleted"`, `"object":"192.168.30.1"`, `"result":"ok"`)
		// Without a creation time nothing tells a new entry from the old one.
		wantRedirect(t, tableDelete(server, "ip", "key", "11", "addr", "198.51.100.7", "session", oddSession), ipHQ+"&notice=hubtable.not_deleted")
	})
	t.Run("OK, but another entry of the key went too", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		// Every entry of the key goes, as on a Cluster Controller.
		e.fake.DeleteAllOfKey(true)
		wantRedirect(t, tableDelete(server, "ip", "key", "7", "addr", "192.168.30.1", "session", "SID-SECURENAT-1"), ipHQ+"&notice=hubtable.others_gone")
		if got := ipEntries(e); !slices.Equal(got, []string{"198.51.100.7"}) {
			t.Errorf("IP table: %q", got)
		}
		wantBody(t, server.get(ipHQ+"&notice=hubtable.others_gone"), e.tr("hubtable.others_gone"))
		if e.tr("hubtable.others_gone") == e.tr("hubtable.not_deleted") {
			t.Error("the same text for two different cases")
		}
		wantAudit(t, e, `"action":"hub_ip_deleted"`, `"object":"192.168.30.1"`, `"result":"ok"`)
	})
	t.Run("OK, but the check fails", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		e.fake.RefuseAfter("EnumIpTable", 1, 52)
		// The server said OK and the audit says ok: a page of errors would
		// contradict it.
		wantRedirect(t, tableDelete(server, "ip", "key", "7", "addr", "192.168.30.1", "session", "SID-SECURENAT-1"), ipHQ+"&notice=hubtable.unverified")
		wantBody(t, server.get(ipHQ+"&notice=hubtable.unverified"), e.tr("hubtable.unverified"))
		if n := e.fake.MethodCount("DeleteIpTable"); n != 1 {
			t.Errorf("DeleteIpTable called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_ip_deleted"`, `"result":"ok"`)
	})
	t.Run("already gone", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		e.fake.RefuseOnce("DeleteMacTable", 29)
		wantRedirect(t, tableDelete(server, "mac", "key", "5", "addr", macA, "session", "SID-ALICE-1"), macHQ+"&notice=hubtable.already_gone")
		wantBody(t, server.get(macHQ+"&notice=hubtable.already_gone"), e.tr("hubtable.already_gone"))
	})
	t.Run("Virtual Hub Administrator with no_delete_iptable", func(t *testing.T) {
		e, server, hub := tablesEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_delete_iptable", 1)
		row := tableRow(hub.get("/hub/sessions/ip").Body.String(), "198.51.100.7")
		body := hub.get("/hub/sessions/ip").Body.String()
		reason := e.tr("hub.blocked_by", "no_delete_iptable")
		if id, txt := reasonOf(body, row); id != "delete-why-ip" || txt != reason || !strings.Contains(row, " disabled aria-describedby=") {
			t.Errorf("Delete is on or has no reason (%q: %q)\n%s", id, txt, row)
		}
		if n := strings.Count(body, reason); n != 1 {
			t.Errorf("the reason is said %d times, want 1", n)
		}
		noReasonIn(t, row, reason)
		if strings.Index(body, `id="delete-why-ip"`) > strings.Index(body, "<table") {
			t.Error("the note is under the table")
		}
		// The option is the reason, not the key: every button points to it.
		if id, _ := reasonOf(body, tableRow(body, "192.168.31.1")); id != "delete-why-ip" || strings.Contains(body, "ambiguous-note") {
			t.Errorf("the key is the reason under the option (%q)", id)
		}
		if r := tableDelete(hub, "ip", "key", "11", "addr", "198.51.100.7", "session", oddSession); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		if e.fake.MethodCount("DeleteIpTable") != 0 {
			t.Error("DeleteIpTable called")
		}
		if row := tableRow(server.get(ipHQ).Body.String(), "198.51.100.7"); strings.Contains(row, "disabled") {
			t.Errorf("the server administrator is bound by the option\n%s", row)
		}
		for _, opt := range []string{"no_enum_session", "no_query_session", "no_disconnect_session", "no_delete_mactable"} {
			e.fake.SetHubAdminOption("HQ", opt, 1)
		}
		r := hub.get("/hub/sessions/mac")
		if r.Code != http.StatusOK || tableRow(r.Body.String(), macA) == "" {
			t.Fatalf("the MAC table with the five options: code %d\n%s", r.Code, r.Body.String())
		}
		row = tableRow(r.Body.String(), macA)
		if id, txt := reasonOf(r.Body.String(), row); id != "delete-why-mac" || txt != e.tr("hub.blocked_by", "no_delete_mactable") || strings.Contains(row, "<a ") {
			t.Errorf("Delete reason or a session link with no_query_session (%q: %q)\n%s", id, txt, row)
		}
	})
	t.Run("back to the page of the session", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		r := tableDelete(server, "ip", "key", "11", "addr", "198.51.100.7", "session", oddSession, "back", "session")
		wantRedirect(t, r, sessionURL("HQ", oddSession)+"&notice=hubtable.deleted")
		if n, err := url.ParseQuery(strings.TrimPrefix(r.Header().Get("Location"), "/hub/session?")); err != nil || n.Get("name") != oddSession {
			t.Errorf("the name does not arrive intact: %v %v", n, err)
		}
		e.fake.RefuseOnce("DeleteMacTable", 29)
		wantRedirect(t, tableDelete(server, "mac", "key", "6", "addr", "00:ac:01:02:03:04", "session", oddSession, "back", "session"),
			sessionURL("HQ", oddSession)+"&notice=hubtable.already_gone")
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		e.fake.DropAfter("DeleteIpTable")
		r := tableDelete(server, "ip", "key", "11", "addr", "198.51.100.7", "session", oddSession)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubtable.current_absent", "198.51.100.7"))
		if n := e.fake.MethodCount("DeleteIpTable"); n != 1 {
			t.Errorf("DeleteIpTable called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_ip_deleted"`, `"result":"uncertain"`)
	})
	t.Run("bad forms", func(t *testing.T) {
		e, server, _ := tablesEnv(t)
		before := e.fake.Requests()
		for name, kv := range map[string][]string{
			"key not a number": {"key", "abc", "addr", macA, "session", "SID-ALICE-1"},
			"key too large":    {"key", "4294967296", "addr", macA, "session", "SID-ALICE-1"},
			"two keys":         {"key", "5", "key", "6", "addr", macA, "session", "SID-ALICE-1"},
			"no key":           {"addr", macA, "session", "SID-ALICE-1"},
			"no address":       {"key", "5", "session", "SID-ALICE-1"},
			"no session":       {"key", "5", "addr", macA},
			"two sessions":     {"key", "5", "addr", macA, "session", "SID-ALICE-1", "session", "SID-B"},
			"unknown back":     {"key", "5", "addr", macA, "session", "SID-ALICE-1", "back", "elsewhere"},
		} {
			if r := tableDelete(server, "mac", kv...); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		if n := e.fake.Requests() - before; n != 0 {
			t.Errorf("%d requests to the server", n)
		}
	})
}

// sep is the separator of one more query parameter of path.
func sep(path string) string {
	if strings.Contains(path, "?") {
		return "&"
	}
	return "?"
}

// disconnectEnv is sessionsEnv with one more session, SID-BOB-2, that has a
// status: what the confirmation shows of a session when no_enum_session keeps
// the Virtual Hub Administrator from the list.
func disconnectEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = sessionsEnv(t)
	e.fake.AddSession("HQ", rpctest.FakeSession{
		Item: rpcapi.EnumSessionItem{Name: "SID-BOB-2", Username: "bob", ClientIP: "203.0.113.9", Hostname: "pc-bob"},
		Status: rpcapi.SessionStatus{Username: "bob", Client_Ip_Address: "203.0.113.9", SessionStatus_ClientHostName: "pc-bob.example",
			SessionKey: sessionKey()}})
	return e, server, hub
}

// disconnect posts the Disconnect form: confirm and from are left out when "".
func disconnect(b *browser, name, confirm, from string) *httptest.ResponseRecorder {
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "name": {name}}
	if confirm != "" {
		v.Set("confirm", confirm)
	}
	if from != "" {
		v.Set("from", from)
	}
	return b.post("/hub/sessions/disconnect", v)
}

func sessionNames(e *env) []string {
	var out []string
	for _, it := range e.fake.Sessions("HQ") {
		out = append(out, it.Name)
	}
	return out
}

func TestHubSessionDisconnect(t *testing.T) {
	const list = "/hub/sessions?hub=HQ"
	t.Run("confirmation first, then DeleteSession", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		r := disconnect(server, "SID-ALICE-1", "", "")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubsess.disconnect_head", isolate("SID-ALICE-1")), e.tr("hubsess.confirm_disconnect"),
			e.tr("hubsess.confirm_user", isolate("alice")), e.tr("hubsess.confirm_origin", isolate("203.0.113.5 (pc-alice)")),
			e.tr("hubsess.reconnect_note"), `action="/hub/sessions/disconnect"`,
			`name="name" value="SID-ALICE-1"`, `name="hub" value="HQ"`, `name="from" value=""`, `href="`+list+`"`, "btn danger")
		if e.fake.MethodCount("DeleteSession") != 0 {
			t.Fatal("DeleteSession without the confirmation")
		}
		wantRedirect(t, disconnect(server, "SID-ALICE-1", "yes", ""), list+"&notice=hubsess.disconnected")
		if n := e.fake.MethodCount("DeleteSession"); n != 1 {
			t.Errorf("DeleteSession called %d times", n)
		}
		if got := sessionNames(e); slices.Contains(got, "SID-ALICE-1") || len(got) != 4 {
			t.Errorf("sessions: %q", got)
		}
		wantAudit(t, e, `"action":"hub_session_disconnected"`, `"hub":"HQ"`, `"object":"SID-ALICE-1"`, `"method":"DeleteSession"`, `"result":"ok"`)
		wantBody(t, server.get(list+"&notice=hubsess.disconnected"), e.tr("hubsess.disconnected"))
	})
	t.Run("the session key is not in the audit or the pages", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		r := disconnect(server, "SID-BOB-2", "", "")
		wantRedirect(t, disconnect(server, "SID-BOB-2", "yes", ""), list+"&notice=hubsess.disconnected")
		for _, key := range []string{hex.EncodeToString(sessionKey()), base64.StdEncoding.EncodeToString(sessionKey())} {
			if strings.Contains(r.Body.String(), key) || e.auditHas(key) {
				t.Errorf("the session key %s is shown", key)
			}
		}
		if e.auditHas(`"detail":"`) && !e.auditHas(`"detail":""`) {
			t.Errorf("the audit has a detail\n%s", e.audit.String())
		}
	})
	t.Run("Review Focus 3: a name with the characters of a URL", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		r := disconnect(server, oddSession, "", "session")
		wantBody(t, r, `name="name" value="`+html.EscapeString(oddSession)+`"`, `name="from" value="session"`,
			e.tr("hubsess.disconnect_head", isolate(oddSession)), e.tr("hubsess.confirm_user", isolate(oddSessionUser)))
		if !slices.Contains(hrefs(r.Body.String()), sessionURL("HQ", oddSession)) {
			t.Errorf("Cancel does not lead back to the page of the session: %q", hrefs(r.Body.String()))
		}
		wantRedirect(t, disconnect(server, oddSession, "yes", "session"), list+"&notice=hubsess.disconnected")
		if slices.Contains(sessionNames(e), oddSession) {
			t.Error("not disconnected")
		}
	})
	t.Run("a system session, forced", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		for name, key := range map[string]string{"SID-SECURENAT-1": "hubsess.block_securenat", "SID-LINK-1": "hubsess.block_cascade"} {
			for _, confirm := range []string{"", "yes"} {
				r := disconnect(server, name, confirm, "")
				if r.Code != http.StatusConflict {
					t.Errorf("%s %q: code %d", name, confirm, r.Code)
				}
				wantBody(t, r, e.tr(key), `href="`+list+`"`)
			}
		}
		if e.fake.MethodCount("DeleteSession") != 0 || e.auditHas("hub_session_disconnected") {
			t.Error("DeleteSession was called or audited")
		}
	})
	t.Run("the session of the Cascade of another server can be disconnected", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-CASC-2", Username: "casc", ClientIP: "192.0.2.4", Client_BridgeMode: true}})
		wantRedirect(t, disconnect(server, "SID-CASC-2", "yes", ""), list+"&notice=hubsess.disconnected")
	})
	t.Run("Review Focus 4: already disconnected", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		// Before the confirmation page.
		wantRedirect(t, disconnect(server, "SID-NOBODY-9", "", ""), list+"&notice=hubsess.already_gone")
		wantRedirect(t, disconnect(server, "SID-NOBODY-9", "yes", "session"), list+"&notice=hubsess.already_gone")
		if e.fake.MethodCount("DeleteSession") != 0 {
			t.Error("DeleteSession for a session that is not there")
		}
		// Between the page and the click.
		e.fake.RefuseOnce("DeleteSession", 29)
		wantRedirect(t, disconnect(server, "SID-ALICE-1", "yes", "session"), list+"&notice=hubsess.already_gone")
		wantBody(t, server.get(list+"&notice=hubsess.already_gone"), e.tr("hubsess.already_gone"))
	})
	t.Run("OK but still connected", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		e.fake.IgnoreDeletes(true)
		wantRedirect(t, disconnect(server, "SID-ALICE-1", "yes", ""), list+"&notice=hubsess.still_connected")
		wantBody(t, server.get(list+"&notice=hubsess.still_connected"), e.tr("hubsess.still_connected"))
		wantAudit(t, e, `"action":"hub_session_disconnected"`, `"result":"ok"`)
	})
	t.Run("OK, but the check fails", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		e.fake.RefuseAfter("EnumSession", 1, 52)
		// The request went through: the notice does not blame the Admin
		// Options, which are not what failed the check.
		wantRedirect(t, disconnect(server, "SID-ALICE-1", "yes", ""), list+"&notice=hubsess.unverified_read")
		wantBody(t, server.get(list+"&notice=hubsess.unverified_read"), e.tr("hubsess.unverified_read"))
		if strings.Contains(e.tr("hubsess.unverified_read"), "Admin Options") {
			t.Error("the neutral notice names the Admin Options")
		}
		if n := e.fake.MethodCount("DeleteSession"); n != 1 {
			t.Errorf("DeleteSession called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_session_disconnected"`, `"result":"ok"`)
	})
	t.Run("Review Focus 5: no_enum_session", func(t *testing.T) {
		e, _, hub := disconnectEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		r := disconnect(hub, "SID-BOB-2", "", "")
		wantBody(t, r, e.tr("hubsess.confirm_user", isolate("bob")), e.tr("hubsess.confirm_origin", isolate("203.0.113.9 (pc-bob.example)")))
		if e.fake.MethodCount("EnumSession") != 0 {
			t.Error("EnumSession was called")
		}
		// Gone before the confirmation page.
		wantRedirect(t, disconnect(hub, "SID-NOBODY-9", "", ""), list+"&notice=hubsess.already_gone")
		wantRedirect(t, disconnect(hub, "SID-BOB-2", "yes", ""), list+"&notice=hubsess.disconnected")
		if e.fake.MethodCount("EnumSession") != 0 {
			t.Error("EnumSession was called for the check")
		}
		if slices.Contains(sessionNames(e), "SID-BOB-2") {
			t.Error("not disconnected")
		}
		// The check says it is still there.
		e2, _, hub2 := disconnectEnv(t)
		e2.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		e2.fake.IgnoreDeletes(true)
		wantRedirect(t, disconnect(hub2, "SID-BOB-2", "yes", ""), list+"&notice=hubsess.still_connected")
	})
	t.Run("Review Focus 5: no_enum_session and no_query_session", func(t *testing.T) {
		e, _, hub := disconnectEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		e.fake.SetHubAdminOption("HQ", "no_query_session", 1)
		r := disconnect(hub, "SID-BOB-2", "", "")
		wantBody(t, r, e.tr("hubsess.disconnect_head", isolate("SID-BOB-2")), e.tr("hubsess.reconnect_note"))
		if strings.Contains(r.Body.String(), e.tr("hubsess.confirm_user", isolate("bob"))) {
			t.Error("the user is shown")
		}
		wantRedirect(t, disconnect(hub, "SID-BOB-2", "yes", ""), list+"&notice=hubsess.unverified")
		if e.fake.MethodCount("EnumSession") != 0 || e.fake.MethodCount("GetSessionStatus") != 0 {
			t.Errorf("a read was made: EnumSession %d, GetSessionStatus %d", e.fake.MethodCount("EnumSession"), e.fake.MethodCount("GetSessionStatus"))
		}
		if n := e.fake.MethodCount("DeleteSession"); n != 1 {
			t.Errorf("DeleteSession called %d times", n)
		}
	})
	t.Run("no_disconnect_session", func(t *testing.T) {
		e, server, hub := disconnectEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_disconnect_session", 1)
		for _, confirm := range []string{"", "yes"} {
			r := disconnect(hub, "SID-ALICE-1", confirm, "")
			if r.Code != http.StatusForbidden {
				t.Errorf("confirm %q: code %d", confirm, r.Code)
			}
			wantBody(t, r, e.tr("hub.denied_option", "no_disconnect_session"))
		}
		if e.fake.MethodCount("DeleteSession") != 0 {
			t.Error("DeleteSession called")
		}
		// The option binds the Virtual Hub Administrator only.
		wantRedirect(t, disconnect(server, "SID-ALICE-1", "yes", ""), list+"&notice=hubsess.disconnected")
	})
	t.Run("the server refuses with 52 under the option", func(t *testing.T) {
		e, _, hub := disconnectEnv(t)
		e.fake.RefuseOnce("DeleteSession", 52)
		r := disconnect(hub, "SID-ALICE-1", "yes", "")
		if r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("hub.denied_option", "no_disconnect_session"))
		wantAudit(t, e, `"action":"hub_session_disconnected"`, `"result":"refused"`)
	})
	t.Run("a system session the server refuses", func(t *testing.T) {
		// The kind is not known (no_enum_session): the server answers.
		e, _, hub := disconnectEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-SNAT-7", Username: "SecureNAT", ClientIP: "::", SecureNATMode: true, Client_BridgeMode: true}})
		r := disconnect(hub, "SID-SNAT-7", "yes", "")
		if r.Code != http.StatusBadGateway {
			t.Errorf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("error.api", 78), softetherErrorText("en", 78))
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		e.fake.DropAfter("DeleteSession")
		r := disconnect(server, "SID-ALICE-1", "yes", "")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubsess.current_absent", "SID-ALICE-1"))
		if n := e.fake.MethodCount("DeleteSession"); n != 1 {
			t.Errorf("DeleteSession called %d times", n)
		}
		wantAudit(t, e, `"action":"hub_session_disconnected"`, `"result":"uncertain"`)
	})
	t.Run("uncertain, the session is still there", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		e.fake.DropBefore("DeleteSession")
		wantBody(t, disconnect(server, "SID-ALICE-1", "yes", ""), e.tr("write.uncertain"), e.tr("hubsess.current_present", "SID-ALICE-1"))
		if n := e.fake.MethodCount("DeleteSession"); n != 1 {
			t.Errorf("DeleteSession called %d times", n)
		}
	})
	t.Run("uncertain, nothing to check with", func(t *testing.T) {
		e, _, hub := disconnectEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		e.fake.SetHubAdminOption("HQ", "no_query_session", 1)
		e.fake.DropAfter("DeleteSession")
		r := disconnect(hub, "SID-BOB-2", "yes", "")
		wantBody(t, r, e.tr("write.uncertain"))
		if strings.Contains(r.Body.String(), "SID-BOB-2") {
			t.Error("a state is claimed")
		}
	})
	t.Run("bad forms", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		before := e.fake.Requests()
		csrf := server.sessionCSRF()
		for name, v := range map[string]url.Values{
			"confirm maybe": {"hub": {"HQ"}, "name": {"SID-ALICE-1"}, "confirm": {"maybe"}},
			"two names":     {"hub": {"HQ"}, "name": {"SID-ALICE-1", "SID-BOB-2"}, "confirm": {"yes"}},
			"no name":       {"hub": {"HQ"}, "confirm": {"yes"}},
			"empty name":    {"hub": {"HQ"}, "name": {""}, "confirm": {"yes"}},
			"two confirms":  {"hub": {"HQ"}, "name": {"SID-ALICE-1"}, "confirm": {"yes", "yes"}},
			"unknown from":  {"hub": {"HQ"}, "name": {"SID-ALICE-1"}, "from": {"elsewhere"}, "confirm": {"yes"}},
			"two froms":     {"hub": {"HQ"}, "name": {"SID-ALICE-1"}, "from": {"session", "session"}, "confirm": {"yes"}},
			"long name":     {"hub": {"HQ"}, "name": {strings.Repeat("x", maxSessionName+1)}, "confirm": {"yes"}},
		} {
			v.Set("csrf", csrf)
			if r := server.post("/hub/sessions/disconnect", v); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", name, r.Code)
			}
		}
		if n := e.fake.Requests() - before; n != 0 {
			t.Errorf("%d requests to the server", n)
		}
	})
	t.Run("the Hub is gone", func(t *testing.T) {
		e, server, _ := disconnectEnv(t)
		e.fake.RefuseOnce("DeleteSession", 8)
		r := disconnect(server, "SID-ALICE-1", "yes", "")
		if r.Code != http.StatusNotFound {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
	})
}
