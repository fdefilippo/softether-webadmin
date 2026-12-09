// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const aliceHQ = "/hub/session?hub=HQ&name=SID-ALICE-1"

// sessionKey is a session key of known bytes, which no page may show.
func sessionKey() []byte {
	k := make([]byte, 20)
	for i := range k {
		k[i] = byte(0xa3 + 7*i)
	}
	return k
}

// sessionPageEnv is tablesEnv with a complete status on SID-ALICE-1 and an
// entry of each table that belongs to it.
func sessionPageEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = tablesEnv(t)
	started := time.Date(2026, 3, 2, 10, 11, 12, 0, time.UTC)
	e.fake.AddSession("HQ", rpctest.FakeSession{
		Item: rpcapi.EnumSessionItem{Name: "SID-ALICE-1", Username: "alice", ClientIP: "203.0.113.5", Hostname: "pc-alice"},
		Status: rpcapi.SessionStatus{
			Username: "alice", RealUsername: "alice-real", GroupName: "staff", Client_Ip_Address: "203.0.113.5",
			SessionStatus_ClientHostName: "pc-alice.example", Active: true, Connected: true, VLanId: 30,
			UnderlayProtocol: "Standard TCP/IP (IPv4)", UseEncrypt: true, CipherName: "TLS_AES_256_GCM_SHA384", UseCompress: true,
			HalfConnection: true, QoS: true, MaxTcpConnections: 8, NumTcpConnections: 2, NumTcpConnectionsUpload: 1, NumTcpConnectionsDownload: 1,
			IsUdpAccelerationEnabled: true, IsRUDPSession: true,
			StartTime:                      rpcapi.Time{Time: started},
			CurrentConnectionEstablishTime: rpcapi.Time{Time: started.Add(time.Minute)}, NumConnectionsEatablished: 3,
			TotalSendSize: 12345678, TotalRecvSize: 2048, TotalSendSizeReal: 99999999, TotalRecvSizeReal: 5,
			ClientProductName: "SoftEther VPN Client", ClientProductVer: 502, ClientProductBuild: 5189,
			ClientOsName: "Linux", ClientOsVer: "6.12.1", ClientHostname: "pc-alice",
			UniqueId: []byte{0xde, 0xad, 0xbe, 0xef, 0, 1}, SessionKey: sessionKey(),
		}})
	return e, server, hub
}

func TestHubSessionPage(t *testing.T) {
	t.Run("the fields, for both roles, and no session key", func(t *testing.T) {
		e, server, hub := sessionPageEnv(t)
		for name, tc := range map[string]struct {
			b    *browser
			path string
		}{"server": {server, aliceHQ}, "hub": {hub, "/hub/session?name=SID-ALICE-1"}} {
			t.Run(name, func(t *testing.T) {
				r := tc.b.get(tc.path)
				if r.Code != http.StatusOK {
					t.Fatalf("code %d\n%s", r.Code, r.Body.String())
				}
				body := r.Body.String()
				wantBody(t, r, "<h1><bdi>SID-ALICE-1</bdi></h1>", "TLS_AES_256_GCM_SHA384", "Standard TCP/IP (IPv4)",
					"SoftEther VPN Client", "502", "5189", "Linux", "6.12.1", "pc-alice.example", "alice-real", "staff",
					"DEADBEEF0001", "11.8 MiB", "2026-03-02 10:11:12 UTC", "2026-03-02 10:12:12 UTC", e.tr("hubsess.kind_user"),
					"<dt>"+e.tr("hubsess.f_vlan")+"</dt><dd>30</dd>", "2/8", e.tr("hubsess.g_traffic"), e.tr("hubsess.g_client"))
				if !slices.Contains(hrefs(body), "/hub/sessions?hub=HQ") {
					t.Errorf("no breadcrumb link to the list in %q", hrefs(body))
				}
				key := sessionKey()
				for _, enc := range []string{
					base64.StdEncoding.EncodeToString(key), base64.URLEncoding.EncodeToString(key),
					base64.RawStdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key),
					hex.EncodeToString(key), strings.ToUpper(hex.EncodeToString(key)),
				} {
					if strings.Contains(body, enc) {
						t.Errorf("the session key is in the page as %s", enc)
					}
				}
			})
		}
	})
	t.Run("the real user only when it differs", func(t *testing.T) {
		e, server, _ := sessionPageEnv(t)
		e.fake.AddSession("HQ", rpctest.FakeSession{
			Item:   rpcapi.EnumSessionItem{Name: "SID-SAME-1", Username: "bob"},
			Status: rpcapi.SessionStatus{Username: "bob", RealUsername: "bob"}})
		body := server.get("/hub/session?hub=HQ&name=SID-SAME-1").Body.String()
		if strings.Contains(body, e.tr("hubsess.f_realuser")) {
			t.Error("the real user is shown though it is the user")
		}
		if strings.Contains(body, e.tr("hubsess.f_uid")) || strings.Contains(body, e.tr("hubsess.f_version")) {
			t.Error("the unique ID or the version is shown with nothing to show")
		}
	})
	t.Run("a client version out of range", func(t *testing.T) {
		e, server, _ := sessionPageEnv(t)
		e.fake.AddSession("HQ", rpctest.FakeSession{
			Item: rpcapi.EnumSessionItem{Name: "SID-CASCADE-IN", Username: "casc"},
			Status: rpcapi.SessionStatus{Username: "casc", ClientProductName: "Cascade", ClientProductVer: 4127260672, ClientProductBuild: 1158938624,
				UniqueId: make([]byte, 16)}})
		r := server.get("/hub/session?hub=HQ&name=SID-CASCADE-IN")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		body := r.Body.String()
		for _, n := range []string{"4127260672", "1158938624", e.tr("hubsess.f_version"), e.tr("hubsess.f_build"), e.tr("hubsess.f_uid")} {
			if strings.Contains(body, n) {
				t.Errorf("the page shows %q", n)
			}
		}
		wantBody(t, r, "Cascade")
	})
	t.Run("the entries of the session and no others", func(t *testing.T) {
		e, server, _ := sessionPageEnv(t)
		body := server.get(aliceHQ).Body.String()
		if row := tableRow(body, macA); row == "" || !strings.Contains(row, `action="/hub/sessions/mac/delete"`) ||
			!strings.Contains(row, `name="back" value="session"`) || !strings.Contains(row, `name="session" value="SID-ALICE-1"`) || strings.Contains(row, "disabled") {
			t.Errorf("the MAC entry of the session\n%s", row)
		}
		for _, other := range []string{"00:ac:01:02:03:04", "192.168.30.1", "192.168.31.1", "198.51.100.7"} {
			if tableRow(body, other) != "" {
				t.Errorf("the entry %s of another session is shown", other)
			}
		}
		if strings.Contains(body, e.tr("hubsess.no_mac")) || strings.Contains(body, e.tr("hubtable.empty_mac")) {
			t.Error("the MAC table is said empty")
		}
		// The Hub's table is not empty, the session has no entry in it: the
		// text speaks of the session.
		if !strings.Contains(body, e.tr("hubsess.no_ip")) || strings.Contains(body, e.tr("hubtable.empty_ip")) {
			t.Errorf("the empty IP table of the session: %q wanted, not %q", e.tr("hubsess.no_ip"), e.tr("hubtable.empty_ip"))
		}
		if strings.Contains(body, `colspan="8"`) {
			t.Error("a colspan of the old table")
		}
	})
	t.Run("Delete follows the full table", func(t *testing.T) {
		e, server, _ := sessionPageEnv(t)
		for _, n := range []string{"SID-CASC-2", "SID-SECURENAT-1"} {
			e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: n, Username: "c"}, Status: rpcapi.SessionStatus{Username: "c"}})
		}
		for _, q := range []string{"SID-CASC-2", "SID-SECURENAT-1"} {
			body := server.get("/hub/session?hub=HQ&name=" + q).Body.String()
			rows := map[string]string{"SID-CASC-2": "192.168.31.1", "SID-SECURENAT-1": "192.168.30.1"}
			row := tableRow(body, rows[q])
			if row == "" {
				t.Fatalf("%s: no IP row\n%s", q, body)
			}
			disabled := strings.Contains(row, " disabled aria-describedby=")
			if want := q == "SID-CASC-2"; disabled != want {
				t.Errorf("%s: Delete disabled = %v, want %v\n%s", q, disabled, want, row)
			}
			if q == "SID-CASC-2" {
				if id, txt := reasonOf(body, row); id != "ambiguous-note-ip" || txt != e.tr("hubtable.ambiguous_note") {
					t.Errorf("no reason or note for the ambiguous entry (%q: %q)\n%s", id, txt, row)
				}
				noReasonIn(t, row, e.tr("hubtable.ambiguous_note"))
			} else if strings.Contains(body, e.tr("hubtable.ambiguous_note")) {
				t.Errorf("the note without an ambiguous entry")
			}
		}
	})
	t.Run("the Disconnect form", func(t *testing.T) {
		_, server, _ := sessionPageEnv(t)
		body := server.get(aliceHQ).Body.String()
		i := strings.Index(body, `action="/hub/sessions/disconnect"`)
		if i < 0 {
			t.Fatal("no Disconnect form")
		}
		form, _, _ := strings.Cut(body[i:], "</form>")
		for _, want := range []string{`name="hub" value="HQ"`, `name="name" value="SID-ALICE-1"`, `name="from" value="session"`, `name="csrf"`} {
			if !strings.Contains(form, want) {
				t.Errorf("the form lacks %s\n%s", want, form)
			}
		}
		if strings.Contains(form, "disabled") {
			t.Errorf("Disconnect is off\n%s", form)
		}
	})
	t.Run("a system session cannot be disconnected", func(t *testing.T) {
		e, server, _ := sessionPageEnv(t)
		e.fake.AddSession("HQ", rpctest.FakeSession{Item: rpcapi.EnumSessionItem{Name: "SID-LINK-1", Username: "Cascade", LinkMode: true, Client_BridgeMode: true},
			Status: rpcapi.SessionStatus{Username: "Cascade"}})
		r := server.get("/hub/session?hub=HQ&name=SID-LINK-1")
		wantBody(t, r, e.tr("hubsess.kind_cascade"), e.tr("hubsess.block_cascade"), ` disabled aria-describedby="why-disconnect"`, `id="why-disconnect"`)
		if !slices.Contains(hrefs(r.Body.String()), "/cascades?hub=HQ") {
			t.Error("no link to the Cascade Connections")
		}
	})
	t.Run("a session that is not there", func(t *testing.T) {
		e, server, hub := sessionPageEnv(t)
		for name, tc := range map[string]struct {
			b    *browser
			path string
		}{"server": {server, "/hub/session?hub=HQ&name=SID-NOPE"}, "hub": {hub, "/hub/session?name=SID-NOPE"}} {
			r := tc.b.get(tc.path)
			if r.Code != http.StatusNotFound {
				t.Errorf("%s: code %d", name, r.Code)
			}
			wantBody(t, r, e.tr("hubsess.not_found"))
			if !slices.Contains(hrefs(r.Body.String()), "/hub/sessions?hub=HQ") {
				t.Errorf("%s: no link to the list in %q", name, hrefs(r.Body.String()))
			}
		}
	})
	t.Run("a bad name makes no call", func(t *testing.T) {
		e, server, _ := sessionPageEnv(t)
		before := map[string]int{}
		methods := []string{"GetHub", "GetSessionStatus", "EnumSession", "EnumMacTable", "EnumIpTable"}
		for _, m := range methods {
			before[m] = e.fake.MethodCount(m)
		}
		for _, q := range []string{"", "&name=", "&name=%20%20", "&name=a&name=b", "&name=" + strings.Repeat("x", 256)} {
			if r := server.get("/hub/session?hub=HQ" + q); r.Code != http.StatusBadRequest {
				t.Errorf("name %q: code %d", q, r.Code)
			}
		}
		for _, m := range methods {
			if e.fake.MethodCount(m) != before[m] {
				t.Errorf("%s was called", m)
			}
		}
		if r := server.get("/hub/session?hub=HQ&name=" + strings.Repeat("x", 255)); r.Code != http.StatusNotFound {
			t.Errorf("a name of 255 bytes: code %d", r.Code)
		}
	})
	t.Run("a name with the characters of a URL", func(t *testing.T) {
		e, server, _ := sessionsEnv(t)
		e.fake.AddSession("HQ", rpctest.FakeSession{
			Item:   rpcapi.EnumSessionItem{Name: oddSession, Username: oddSessionUser, ClientIP: "198.51.100.7"},
			Status: rpcapi.SessionStatus{Username: oddSessionUser}})
		list := server.get(sessionsHQ).Body.String()
		link := ""
		for _, h := range hrefs(list) {
			if h == sessionURL("HQ", oddSession) {
				link = h
			}
		}
		if link == "" {
			t.Fatalf("no link in the list: %q", hrefs(list))
		}
		r := server.get(link)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, "<h1><bdi>"+html.EscapeString(oddSession)+"</bdi></h1>", `name="name" value="`+html.EscapeString(oddSession)+`"`)
		if got := html.UnescapeString(refreshHref(t, r.Body.String())); got != link {
			t.Errorf("Refresh = %q, want %q", got, link)
		}
	})
	t.Run("the notice and the Refresh button", func(t *testing.T) {
		e, server, _ := sessionPageEnv(t)
		r := server.get(aliceHQ + "&notice=hubtable.deleted")
		wantBody(t, r, e.tr("hubtable.deleted"))
		if got := refreshHref(t, r.Body.String()); got != aliceHQ {
			t.Errorf("Refresh = %q, want %q", got, aliceHQ)
		}
	})
	t.Run("a Hub that is not there", func(t *testing.T) {
		_, server, _ := sessionPageEnv(t)
		if r := server.get("/hub/session?hub=NOPE&name=x"); r.Code != http.StatusNotFound {
			t.Errorf("code %d", r.Code)
		}
	})
}

func TestHubSessionPageAdminOptions(t *testing.T) {
	t.Run("no_enum_session: unknown type, Disconnect on", func(t *testing.T) {
		e, _, hub := sessionPageEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		r := hub.get("/hub/session?name=SID-ALICE-1")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		if e.fake.MethodCount("EnumSession") != 0 {
			t.Error("EnumSession was called")
		}
		wantBody(t, r, e.tr("hubsess.kind_unknown"), "TLS_AES_256_GCM_SHA384")
		body := r.Body.String()
		i := strings.Index(body, `action="/hub/sessions/disconnect"`)
		form, _, _ := strings.Cut(body[i:], "</form>")
		if i < 0 || strings.Contains(form, "disabled") {
			t.Errorf("Disconnect is off or missing\n%s", form)
		}
	})
	t.Run("no_enum_session does not hide a system session from the server administrator", func(t *testing.T) {
		e, server, _ := sessionPageEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_enum_session", 1)
		wantBody(t, server.get(aliceHQ), e.tr("hubsess.kind_user"))
	})
	t.Run("no_query_session: the reason, no GetSessionStatus", func(t *testing.T) {
		e, _, hub := sessionPageEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_query_session", 1)
		r := hub.get("/hub/session?name=SID-ALICE-1")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		if e.fake.MethodCount("GetSessionStatus") != 0 {
			t.Error("GetSessionStatus was called")
		}
		wantBody(t, r, e.tr("hub.blocked_by", "no_query_session"), "<h1><bdi>SID-ALICE-1</bdi></h1>")
		if strings.Contains(r.Body.String(), "TLS_AES_256_GCM_SHA384") {
			t.Error("the status is shown")
		}
	})
	t.Run("no_disconnect_session and no_delete_mactable", func(t *testing.T) {
		e, _, hub := sessionPageEnv(t)
		e.fake.SetHubAdminOption("HQ", "no_disconnect_session", 1)
		e.fake.SetHubAdminOption("HQ", "no_delete_mactable", 1)
		e.fake.SetHubAdminOption("HQ", "no_delete_iptable", 1)
		e.fake.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 9, IpAddress: "10.0.0.9", SessionName: "SID-ALICE-1"})
		e.fake.AddIP("HQ", rpcapi.EnumIpTableItem{Key: 9, IpAddress: "10.0.0.10", SessionName: "SID-ALICE-1"})
		body := hub.get("/hub/session?name=SID-ALICE-1").Body.String()
		i := strings.Index(body, `action="/hub/sessions/disconnect"`)
		form, _, _ := strings.Cut(body[i:], "</form>")
		if !strings.Contains(form, "disabled") || !strings.Contains(body, e.tr("hub.blocked_by", "no_disconnect_session")) {
			t.Errorf("Disconnect is on or has no reason\n%s", form)
		}
		for _, addr := range []string{macA, "10.0.0.9", "10.0.0.10"} {
			if row := tableRow(body, addr); !strings.Contains(row, " disabled aria-describedby=") {
				t.Errorf("%s: Delete is on\n%s", addr, row)
			}
		}
		if !strings.Contains(body, e.tr("hub.blocked_by", "no_delete_mactable")) || !strings.Contains(body, e.tr("hub.blocked_by", "no_delete_iptable")) {
			t.Error("no reason for Delete")
		}
		if strings.Contains(body, e.tr("hubtable.ambiguous_note")) {
			t.Error("the ambiguity note under an Admin Option block")
		}
		// One reason per table, above it, and the buttons point to it.
		for addr, id := range map[string]string{macA: "delete-why-mac", "10.0.0.9": "delete-why-ip", "10.0.0.10": "delete-why-ip"} {
			if got, _ := reasonOf(body, tableRow(body, addr)); got != id {
				t.Errorf("%s: described by %q, want %q", addr, got, id)
			}
		}
		for _, opt := range []string{"no_delete_mactable", "no_delete_iptable"} {
			if n := strings.Count(body, e.tr("hub.blocked_by", opt)); n != 1 {
				t.Errorf("%s is said %d times, want 1", opt, n)
			}
		}
	})
}

func TestClientVersionOK(t *testing.T) {
	for _, tc := range []struct {
		ver, build uint32
		want       bool
	}{
		{502, 5189, true}, {9999, 99999, true}, {0, 5189, true}, {502, 0, true},
		{0, 0, false}, {10000, 5189, false}, {502, 100000, false}, {4127260672, 1158938624, false},
	} {
		if got := clientVersionOK(tc.ver, tc.build); got != tc.want {
			t.Errorf("clientVersionOK(%d, %d) = %v", tc.ver, tc.build, got)
		}
	}
}
