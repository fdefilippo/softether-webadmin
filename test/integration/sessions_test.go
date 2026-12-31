// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// The Virtual Hub Sessions pages against a real vpnserver, on both editions:
// the Sessions list and the page of a session, the MAC and IP tables with the
// safe deletion (the IP entries of SoftEther 5.x share one key), the
// disconnection, and the Virtual Hub Administrator with the Admin Options
// that close all of it.

const (
	sessHub     = "B"
	sessHubPw   = "hubpw"
	sessUser    = "casc"
	sessLink    = "toB"
	sessDefault = "DEFAULT"
)

// sessionOptions are the Admin Options that guard the session calls.
var sessionOptions = []string{"no_enum_session", "no_query_session", "no_disconnect_session", "no_delete_mactable", "no_delete_iptable"}

func TestRealHubSessions(t *testing.T) {
	t.Run("developer", func(t *testing.T) {
		apiURL, _ := StartVPNServer(t)
		runHubSessions(t, apiURL, true)
	})
	t.Run("stable", func(t *testing.T) {
		apiURL, _ := StartStableVPNServer(t)
		runHubSessions(t, apiURL, false)
	})
}

// formRows are the rows of the tables of body that have a form (a Delete or a
// Disconnect button), as HTML, in the page's order.
func formRows(body string) []string {
	var rows []string
	for _, r := range rowRe.FindAllString(body, -1) {
		if strings.Contains(r, "<form") {
			rows = append(rows, r)
		}
	}
	return rows
}

// rowOff tells whether the button of a row of formRows is off.
func rowOff(row string) bool { return strings.Contains(row, " disabled") }

func getOK(d *daemon, path string) string {
	d.t.Helper()
	rec := d.do("GET", path, nil)
	if rec.Code != http.StatusOK {
		d.t.Fatalf("GET %s: %s", path, brief(rec))
	}
	return rec.Body.String()
}

func mustContain(t *testing.T, what, body, want string) {
	t.Helper()
	if !strings.Contains(body, want) && !strings.Contains(body, html.EscapeString(want)) {
		t.Errorf("%s lacks %q", what, want)
	}
}

func mustNotContain(t *testing.T, what, body, bad string) {
	t.Helper()
	if strings.Contains(body, bad) || strings.Contains(body, html.EscapeString(bad)) {
		t.Errorf("%s has %q", what, bad)
	}
}

// setHubOptions sends, as the server administrator, the whole list of the
// Admin Options of hub with changes applied.
func setHubOptions(t *testing.T, ctx context.Context, api rpcapi.API, cred rpc.Credential, hub string, changes map[string]uint32) {
	t.Helper()
	got, err := api.GetHubAdminOptions(ctx, cred, rpcapi.RpcAdminOption{HubName: hub})
	if err != nil {
		t.Fatalf("GetHubAdminOptions: %v", err)
	}
	list := got.AdminOptionList
	seen := map[string]bool{}
	for i := range list {
		if v, ok := changes[list[i].Name]; ok {
			list[i].Value = v
			seen[list[i].Name] = true
		}
		list[i].Descrption = ""
	}
	for name := range changes {
		if !seen[name] {
			t.Fatalf("the server does not list the Admin Option %s", name)
		}
	}
	if _, err := api.SetHubAdminOptions(ctx, cred, rpcapi.RpcAdminOption{HubName: hub, AdminOptionList: list}); err != nil {
		t.Fatalf("SetHubAdminOptions: %v", err)
	}
}

func runHubSessions(t *testing.T, apiURL string, developer bool) {
	log := &logBuffer{}
	root := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := root.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	root.wantRedirect(root.setupPassword(adminPassword), "/dashboard")
	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	tr := func(key string, args ...any) string { return cat.T("en", key, args...) }

	api, cred := root.prober.API, rpc.Credential{Password: adminPassword}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	// --- the montage, straight through the API -------------------------------
	step := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err = api.CreateHub(ctx, cred, rpcapi.CreateHub{HubName: sessHub, AdminPasswordPlainText: sessHubPw, Online: true})
	step("CreateHub B", err)
	_, err = api.CreateUser(ctx, cred, rpcapi.SetUser{HubName: sessHub, Name: sessUser, AuthType: rpcapi.UserAuthTypeAnonymous})
	step("CreateUser casc", err)
	opt, err := api.GetSecureNATOption(ctx, cred, rpcapi.VhOption{RpcHubName: sessDefault})
	step("GetSecureNATOption", err)
	opt.RpcHubName = sessDefault
	opt.Ip = "192.168.31.1"
	opt.DhcpLeaseIPStart = "192.168.31.10"
	opt.DhcpLeaseIPEnd = "192.168.31.200"
	opt.DhcpGatewayAddress = "192.168.31.1"
	_, err = api.SetSecureNATOption(ctx, cred, opt)
	step("SetSecureNATOption", err)
	for _, hub := range []string{sessDefault, sessHub} {
		_, err = api.EnableSecureNAT(ctx, cred, rpcapi.Hub{HubName: hub})
		step("EnableSecureNAT "+hub, err)
	}
	_, err = api.CreateLink(ctx, cred, rpcapi.CreateLink{
		HubName_Ex: sessDefault, AccountName: sessLink, Hostname: "127.0.0.1", Port: 443, HubName: sessHub,
		AuthType: rpcapi.ClientAuthTypeAnonymous, Username: sessUser, MaxConnection: 1, UseEncrypt: true,
	})
	step("CreateLink", err)
	_, err = api.SetLinkOnline(ctx, cred, rpcapi.Link{HubName: sessDefault, AccountName: sessLink})
	step("SetLinkOnline", err)

	ipTable := func() []rpcapi.EnumIpTableItem {
		t.Helper()
		got, err := api.EnumIpTable(ctx, cred, rpcapi.EnumIpTable{HubName: sessHub})
		if err != nil {
			t.Fatalf("EnumIpTable: %v", err)
		}
		return got.IpTable
	}
	macTable := func() []rpcapi.EnumMacTableItem {
		t.Helper()
		got, err := api.EnumMacTable(ctx, cred, rpcapi.EnumMacTable{HubName: sessHub})
		if err != nil {
			t.Fatalf("EnumMacTable: %v", err)
		}
		return got.MacTable
	}
	sessions := func(hub string) []rpcapi.EnumSessionItem {
		t.Helper()
		got, err := api.EnumSession(ctx, cred, rpcapi.EnumSession{HubName: hub})
		if err != nil {
			t.Fatalf("EnumSession %s: %v", hub, err)
		}
		return got.SessionList
	}
	for deadline := time.Now().Add(30 * time.Second); len(ipTable()) < 2; {
		if time.Now().After(deadline) {
			t.Fatalf("B has %d IP entries after 30 s, want 2", len(ipTable()))
		}
		time.Sleep(500 * time.Millisecond)
	}

	// The sessions as the server names them.
	var natName, cascName, linkName string
	for _, it := range sessions(sessHub) {
		switch {
		case it.SecureNATMode:
			natName = it.Name
		case it.Username == sessUser:
			cascName = it.Name
		}
	}
	for _, it := range sessions(sessDefault) {
		if it.LinkMode {
			linkName = it.Name
		}
	}
	if natName == "" || cascName == "" || linkName == "" {
		t.Fatalf("sessions: SecureNAT of B %q, %s of B %q, Cascade of DEFAULT %q", natName, sessUser, cascName, linkName)
	}
	hubQ := url.Values{"hub": {sessHub}}.Encode()
	listPath := "/hub/sessions?" + hubQ
	macPath := "/hub/sessions/mac?" + hubQ
	ipPath := "/hub/sessions/ip?" + hubQ
	cascPage := "/hub/session?" + url.Values{"hub": {sessHub}, "name": {cascName}}.Encode()

	t.Run("sessions list", func(t *testing.T) {
		d := root.with(t)
		body := getOK(d, listPath)
		mustContain(t, "the Sessions tab", body, tr("hubsess.title"))
		var nat, casc string
		for _, row := range formRows(body) {
			switch {
			case strings.Contains(row, "<bdi>"+natName+"</bdi>"):
				nat = row
			case strings.Contains(row, "<bdi>"+cascName+"</bdi>"):
				casc = row
			}
		}
		if nat == "" || casc == "" {
			t.Fatalf("the Sessions tab lacks the row of %s (%v) or %s (%v)", natName, nat != "", cascName, casc != "")
		}
		if !rowOff(nat) {
			t.Errorf("Disconnect of the SecureNAT session is on")
		}
		mustContain(t, "the SecureNAT row", nat, "<td>"+tr("hubsess.kind_securenat")+"</td>")
		// The reason is said once, in the note the button points to, and not in
		// the row: the Actions cell holds the button alone.
		mustContain(t, "the SecureNAT row", nat, `aria-describedby="why-securenat"`)
		mustNotContain(t, "the SecureNAT row", nat, tr("hubsess.block_securenat"))
		mustContain(t, "the note of the SecureNAT row", body, `id="why-securenat"`)
		mustContain(t, "the Sessions tab", body, tr("hubsess.block_securenat"))
		if rowOff(casc) {
			t.Errorf("Disconnect of the session of %s is off", sessUser)
		}
		mustContain(t, "the row of "+sessUser, casc, "<td>"+tr("hubsess.kind_bridge")+"</td>")
		mustContain(t, "the row of "+sessUser, casc, `href="`+html.EscapeString("/hub/session?"+url.Values{"hub": {sessHub}, "name": {cascName}}.Encode())+`"`)
		mustNotContain(t, "the Sessions tab", body, "SessionKey")
		if strings.Contains(body, `<th scope="col">`+tr("hubsess.col_server")+`</th>`) {
			t.Error("the Sessions tab has the Server column on a server with no cluster")
		}

		// DEFAULT: the Cascade session cannot be disconnected, and says why.
		dbody := getOK(d, "/hub/sessions?"+url.Values{"hub": {sessDefault}}.Encode())
		var link string
		for _, row := range formRows(dbody) {
			if strings.Contains(row, "<bdi>"+linkName+"</bdi>") {
				link = row
			}
		}
		if link == "" {
			t.Fatalf("the Sessions tab of %s lacks %s", sessDefault, linkName)
		}
		if !rowOff(link) {
			t.Error("Disconnect of the Cascade session is on")
		}
		mustContain(t, "the Cascade row", link, "<td>"+tr("hubsess.kind_cascade")+"</td>")
		mustContain(t, "the Cascade row", link, `aria-describedby="why-cascade"`)
		mustNotContain(t, "the Cascade row", link, tr("hubsess.block_cascade"))
		mustContain(t, "the note of the Cascade row", dbody, `id="why-cascade"`)
		mustContain(t, "the note of the Cascade row", dbody, tr("hubsess.block_cascade"))
		mustContain(t, "the note of the Cascade row", dbody, `href="/cascades?hub=`+sessDefault+`"`)

		// A forced POST for a system session is refused, nothing is changed.
		for _, c := range []struct{ hub, name string }{{sessHub, natName}, {sessDefault, linkName}} {
			rec := d.do("POST", "/hub/sessions/disconnect", url.Values{
				"csrf": {d.csrf(listPath)}, "hub": {c.hub}, "name": {c.name}, "confirm": {"yes"},
			})
			if rec.Code != http.StatusConflict {
				t.Errorf("forced disconnect of %s on %s: %s, want 409", c.name, c.hub, brief(rec))
			}
		}
		if !slices.ContainsFunc(sessions(sessHub), func(it rpcapi.EnumSessionItem) bool { return it.Name == natName }) {
			t.Errorf("the SecureNAT session is gone after the forced POST")
		}
		if !slices.ContainsFunc(sessions(sessDefault), func(it rpcapi.EnumSessionItem) bool { return it.Name == linkName }) {
			t.Errorf("the Cascade session is gone after the forced POST")
		}
	})

	t.Run("session page", func(t *testing.T) {
		d := root.with(t)
		body := getOK(d, cascPage)
		mustContain(t, "the page of the session", body, "<bdi>"+cascName+"</bdi>")
		mustContain(t, "the page of the session", body, "<bdi>"+sessUser+"</bdi>")
		if !regexp.MustCompile(`<dt>` + regexp.QuoteMeta(tr("hubsess.f_cipher")) + `</dt><dd><span class="mono">[^<]+</span>`).MatchString(body) {
			t.Error("the page of the session shows no cipher")
		}
		for _, bad := range []string{tr("hubsess.f_version"), tr("hubsess.f_build")} {
			mustNotContain(t, "the page of the session", body, "<dt>"+bad+"</dt>")
		}
		// The version a Cascade sends is garbage: no page may show it.
		for _, bad := range []string{"4127260672", "1158938624", "SessionKey"} {
			mustNotContain(t, "the page of the session", body, bad)
		}
		// Its entries of the tables are on the page.
		for _, e := range ipTable() {
			if e.SessionName == cascName {
				mustContain(t, "the page of the session", body, `<span class="mono">`+e.IpAddress+`</span>`)
			}
		}
		// An unknown session: not found, with the way back to the list.
		rec := d.do("GET", "/hub/session?"+url.Values{"hub": {sessHub}, "name": {"SID-NOPE-9"}}.Encode(), nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("page of an unknown session: %s, want 404", brief(rec))
		}
		mustContain(t, "the page of an unknown session", rec.Body.String(), tr("hubsess.not_found"))
	})

	t.Run("virtual hub administrator", func(t *testing.T) {
		hub := root.fresh().with(t)
		hub.wantRedirect(hub.loginHub(sessHub, sessHubPw), "/hub/status?hub="+sessHub)
		all := map[string]uint32{}
		for _, o := range sessionOptions {
			all[o] = 1
		}
		setHubOptions(t, ctx, api, cred, sessHub, all)
		t.Cleanup(func() {
			zero := map[string]uint32{}
			for _, o := range sessionOptions {
				zero[o] = 0
			}
			setHubOptions(t, ctx, api, cred, sessHub, zero)
		})

		// The Sessions tab opens and says which Admin Option closes it.
		body := getOK(hub, listPath)
		mustContain(t, "the Sessions tab", body, tr("hub.blocked_by", "no_enum_session"))
		mustNotContain(t, "the Sessions tab", body, cascName)

		// The tables are readable, with Delete off and the reason.
		macBody := getOK(hub, macPath)
		ipBody := getOK(hub, ipPath)
		macRows, ipRows := formRows(macBody), formRows(ipBody)
		if len(macRows) == 0 || len(ipRows) < 2 {
			t.Fatalf("the Virtual Hub Administrator sees %d MAC and %d IP entries", len(macRows), len(ipRows))
		}
		for _, row := range macRows {
			if !rowOff(row) {
				t.Error("Delete of a MAC entry is on")
			}
			mustContain(t, "a MAC row", row, `aria-describedby="delete-why-mac"`)
			mustNotContain(t, "a MAC row", row, tr("hub.blocked_by", "no_delete_mactable"))
		}
		// The reason is said once, above the table.
		mustContain(t, "the MAC table", macBody, `id="delete-why-mac"`)
		mustContain(t, "the MAC table", macBody, tr("hub.blocked_by", "no_delete_mactable"))
		for _, row := range ipRows {
			if !rowOff(row) {
				t.Error("Delete of an IP entry is on")
			}
			mustContain(t, "an IP row", row, `aria-describedby="delete-why-ip"`)
			mustNotContain(t, "an IP row", row, tr("hub.blocked_by", "no_delete_iptable"))
		}
		mustContain(t, "the IP table", ipBody, `id="delete-why-ip"`)
		mustContain(t, "the IP table", ipBody, tr("hub.blocked_by", "no_delete_iptable"))
		mustNotContain(t, "the MAC table", macBody, `href="/hub/session?`)

		// The page of a session opens (GetSessionStatus is closed too), with the
		// disconnection off.
		sbody := getOK(hub, cascPage)
		mustContain(t, "the page of the session", sbody, tr("hub.blocked_by", "no_query_session"))

		// Forced POSTs are answered 403 and change nothing.
		ipBefore, macBefore := ipTable(), macTable()
		for _, c := range []struct {
			what, action, page string
			row                string
		}{
			{"MAC entry", "/hub/sessions/mac/delete", macPath, macRows[0]},
			{"IP entry", "/hub/sessions/ip/delete", ipPath, ipRows[0]},
		} {
			f := formFromPage(t, c.row, c.action)
			if rec := hub.do("POST", c.action, f); rec.Code != http.StatusForbidden {
				t.Errorf("forced delete of a %s: %s, want 403", c.what, brief(rec))
			}
		}
		f := formFromPage(t, sbody, "/hub/sessions/disconnect")
		f.Set("confirm", "yes")
		if rec := hub.do("POST", "/hub/sessions/disconnect", f); rec.Code != http.StatusForbidden {
			t.Errorf("forced disconnection: %s, want 403", brief(rec))
		}
		if !slices.ContainsFunc(sessions(sessHub), func(it rpcapi.EnumSessionItem) bool { return it.Name == cascName }) {
			t.Error("the session is gone after the Virtual Hub Administrator's forced POSTs")
		}
		if got := len(ipTable()); got != len(ipBefore) {
			t.Errorf("IP table has %d entries after the forced POSTs, had %d", got, len(ipBefore))
		}
		if got := macTable(); !slices.ContainsFunc(got, func(e rpcapi.EnumMacTableItem) bool {
			return e.Key == macBefore[0].Key && e.SessionName == macBefore[0].SessionName
		}) {
			t.Error("a MAC entry is gone after the forced POSTs")
		}
	})

	// deleteIPEntry deletes entries[i] of the IP table from the panel, with
	// form, the form of its row, and checks that it went and the others
	// stayed.
	//
	// Both entries are addresses of a virtual host of SecureNAT, which sends
	// every few seconds: the server then learns the address again, before
	// the panel reads the table (the panel says "learnt again", not "not
	// deleted") or after it (the panel says deleted, and the entry is back
	// when the test reads the table). On 5.x the entry that is back has the
	// key of the deleted one, so the two are told apart by the creation
	// time: the deleted entry is gone when no entry of its address and
	// session is as old as it was.
	deleteIPEntry := func(t *testing.T, d *daemon, entries []rpcapi.EnumIpTableItem, i int, form url.Values) {
		t.Helper()
		gone := entries[i]
		same := func(a, b rpcapi.EnumIpTableItem) bool {
			return a.IpAddress == b.IpAddress && a.SessionName == b.SessionName
		}
		rec := d.do("POST", "/hub/sessions/ip/delete", form)
		loc := rec.Header().Get("Location")
		notice := "hubtable.deleted"
		if loc == ipPath+"&notice=hubtable.relearnt" {
			notice = "hubtable.relearnt"
		}
		d.wantRedirect(rec, ipPath+"&notice="+notice)
		mustContain(t, "the page after the deletion", getOK(d, loc), tr(notice))

		got := ipTable()
		want := len(entries) - 1
		switch j := slices.IndexFunc(got, func(e rpcapi.EnumIpTableItem) bool { return same(e, gone) }); {
		case j >= 0 && !got[j].CreatedTime.After(gone.CreatedTime.Time):
			t.Errorf("IP table after deleting %s of %s = %+v: the entry created %v is still there", gone.IpAddress, gone.SessionName, got, gone.CreatedTime.Time)
		case j >= 0:
			want = len(entries)
			t.Logf("%s of %s was learnt again (the panel said %s): created %v, before %v", gone.IpAddress, gone.SessionName, notice, got[j].CreatedTime.Time, gone.CreatedTime.Time)
		case notice == "hubtable.relearnt":
			t.Errorf("the panel said learnt again, but %s of %s is not in the table: %+v", gone.IpAddress, gone.SessionName, got)
		}
		if len(got) != want {
			t.Errorf("IP table after deleting %s of %s = %+v, want %d entries", gone.IpAddress, gone.SessionName, got, want)
		}
		for _, e := range entries {
			if !same(e, gone) && !slices.ContainsFunc(got, func(g rpcapi.EnumIpTableItem) bool { return same(g, e) }) {
				t.Errorf("IP table after deleting %s of %s = %+v, %s of %s is gone", gone.IpAddress, gone.SessionName, got, e.IpAddress, e.SessionName)
			}
		}
	}

	t.Run("ip table", func(t *testing.T) {
		d := root.with(t)
		body := getOK(d, ipPath)
		rows := formRows(body)
		entries := ipTable()
		if len(rows) != len(entries) || len(rows) < 2 {
			t.Fatalf("the IP table page has %d rows, the server %d entries", len(rows), len(entries))
		}
		forms := make([]url.Values, len(rows))
		for i, row := range rows {
			forms[i] = formFromPage(t, row, "/hub/sessions/ip/delete")
			e := entries[i]
			if forms[i].Get("key") != strconv.FormatUint(uint64(e.Key), 10) || forms[i].Get("addr") != e.IpAddress || forms[i].Get("session") != e.SessionName {
				t.Errorf("row %d of the page is %v, the server's entry is %d %s %s", i, forms[i], e.Key, e.IpAddress, e.SessionName)
			}
		}
		first, second := entries[0], entries[1]
		if developer {
			// 5.x: all the IPv4 entries share a key, only the first can be deleted.
			if first.Key != second.Key {
				t.Fatalf("on the Developer Edition the IP entries have keys %d and %d, want one key", first.Key, second.Key)
			}
			if rowOff(rows[0]) || !rowOff(rows[1]) {
				t.Errorf("Delete is off on the first row %v and on the second %v, want on and off", rowOff(rows[0]), rowOff(rows[1]))
			}
			mustContain(t, "the second row", rows[1], `aria-describedby="ambiguous-note-ip"`)
			mustNotContain(t, "the second row", rows[1], tr("hubtable.ambiguous_note"))
			mustContain(t, "the note of the second row", body, `id="ambiguous-note-ip"`)
			mustContain(t, "the IP table", body, tr("hubtable.ambiguous_note"))

			// The disabled button of the second entry is got round: refused.
			rec := d.do("POST", "/hub/sessions/ip/delete", forms[1])
			d.wantRedirect(rec, ipPath+"&notice=hubtable.ambiguous")
			mustContain(t, "the page after the refusal", getOK(d, rec.Header().Get("Location")), tr("hubtable.ambiguous"))
			if got := ipTable(); len(got) != len(entries) {
				t.Fatalf("the IP table has %d entries after the forced POST on the second, want %d", len(got), len(entries))
			}

			// The first one goes, the second stays.
			deleteIPEntry(t, d, entries, 0, forms[0])
			return
		}
		// 4.x: the keys differ, every entry can be deleted, exactly.
		if first.Key == second.Key {
			t.Fatalf("on the Stable Edition the IP entries share the key %d", first.Key)
		}
		for i, row := range rows {
			if rowOff(row) {
				t.Errorf("Delete is off on row %d", i)
			}
		}
		// The second one goes, the first stays.
		deleteIPEntry(t, d, entries, 1, forms[1])
	})

	t.Run("mac table", func(t *testing.T) {
		d := root.with(t)
		body := getOK(d, macPath)
		rows := formRows(body)
		entries := macTable()
		if len(rows) != len(entries) || len(rows) == 0 {
			t.Fatalf("the MAC table page has %d rows, the server %d entries", len(rows), len(entries))
		}
		for i, row := range rows {
			if rowOff(row) {
				t.Errorf("Delete is off on MAC row %d", i)
			}
		}
		f := formFromPage(t, rows[0], "/hub/sessions/mac/delete")
		gone := entries[0]
		if f.Get("key") != strconv.FormatUint(uint64(gone.Key), 10) || f.Get("session") != gone.SessionName {
			t.Fatalf("first row of the page is %v, the server's first entry is %d of %s", f, gone.Key, gone.SessionName)
		}
		// The session keeps sending, so its MAC address may be learnt again
		// at once, before the panel reads the table ("learnt again") or after
		// (the test reads it later). The new entry may even have the same key:
		// the key is the address of the entry in the server's memory. It is
		// told apart by a creation time after the one of the deleted entry.
		rec := d.do("POST", "/hub/sessions/mac/delete", f)
		loc := rec.Header().Get("Location")
		notice := "hubtable.deleted"
		if loc == macPath+"&notice=hubtable.relearnt" {
			notice = "hubtable.relearnt"
		}
		d.wantRedirect(rec, macPath+"&notice="+notice)
		mustContain(t, "the page after the deletion", getOK(d, loc), tr(notice))
		after := macTable()
		isGone := func(e rpcapi.EnumMacTableItem) bool {
			return slices.Equal(e.MacAddress, gone.MacAddress) && e.SessionName == gone.SessionName
		}
		if i := slices.IndexFunc(after, isGone); i >= 0 {
			if !after[i].CreatedTime.After(gone.CreatedTime.Time) {
				t.Errorf("the MAC entry %d is still in the table, created %v", gone.Key, gone.CreatedTime.Time)
			} else {
				t.Logf("the MAC entry was learnt again: created %v, before %v", after[i].CreatedTime.Time, gone.CreatedTime.Time)
			}
		} else if notice == "hubtable.relearnt" {
			t.Errorf("the panel said learnt again, but the MAC entry of %s is not in the table", gone.SessionName)
		}
		for _, e := range entries[1:] {
			if !slices.ContainsFunc(after, func(a rpcapi.EnumMacTableItem) bool { return a.Key == e.Key }) {
				t.Errorf("the MAC entry %d went with the one that was deleted", e.Key)
			}
		}
	})

	t.Run("disconnect", func(t *testing.T) {
		d := root.with(t)
		var row string
		for _, r := range formRows(getOK(d, listPath)) {
			if strings.Contains(r, "<bdi>"+cascName+"</bdi>") {
				row = r
			}
		}
		if row == "" {
			t.Fatalf("the Sessions tab lacks %s", cascName)
		}
		f := formFromPage(t, row, "/hub/sessions/disconnect")
		off := log.mark()

		// Without the confirmation: the question, nothing disconnected.
		rec := d.do("POST", "/hub/sessions/disconnect", f)
		if rec.Code != http.StatusOK {
			t.Fatalf("disconnect without confirmation: %s, want the confirmation page", brief(rec))
		}
		mustContain(t, "the confirmation", rec.Body.String(), tr("hubsess.disconnect_head", "\u2068"+cascName+"\u2069"))
		if !slices.ContainsFunc(sessions(sessHub), func(it rpcapi.EnumSessionItem) bool { return it.Name == cascName }) {
			t.Fatal("the session is gone before the confirmation")
		}
		cf := formFromPage(t, rec.Body.String(), "/hub/sessions/disconnect")
		if cf.Get("confirm") != "yes" || cf.Get("name") != cascName {
			t.Fatalf("confirmation form = %v", cf)
		}
		rec = d.do("POST", "/hub/sessions/disconnect", cf)
		d.wantRedirect(rec, listPath+"&notice=hubsess.disconnected")
		mustContain(t, "the page after the disconnection", getOK(d, rec.Header().Get("Location")), tr("hubsess.disconnected"))
		if slices.ContainsFunc(sessions(sessHub), func(it rpcapi.EnumSessionItem) bool { return it.Name == cascName }) {
			t.Error("the session is still connected")
		}

		// The page of the session that is gone, and a second disconnection.
		rec = d.do("GET", cascPage, nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("page of the disconnected session: %s, want 404", brief(rec))
		}
		mustContain(t, "the page of the disconnected session", rec.Body.String(), tr("hubsess.not_found"))
		rec = d.do("POST", "/hub/sessions/disconnect", cf)
		d.wantRedirect(rec, listPath+"&notice=hubsess.already_gone")

		// The audit event names the session and the method, and no key is logged.
		var found bool
		for _, l := range log.since(t, off) {
			if l["msg"] == "audit" && l["action"] == "hub_session_disconnected" && l["object"] == cascName &&
				l["hub"] == sessHub && l["method"] == "DeleteSession" && l["result"] == "ok" && l["role"] == "server_admin" {
				found = true
			}
		}
		if !found {
			t.Errorf("no audit event hub_session_disconnected for %s:\n%s", cascName, log.String()[off:])
		}
	})

	if strings.Contains(log.String(), "SessionKey") {
		t.Error("the log mentions SessionKey")
	}
}
