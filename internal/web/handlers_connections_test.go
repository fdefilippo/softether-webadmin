// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const (
	connList       = "/server/connections"
	connDisconnect = "/server/connections/disconnect"
	connFormAction = `action="/server/connections/disconnect"`
)

// connStart is when the oldest connections of connEnv started.
var connStart = time.Date(2026, 12, 31, 9, 30, 0, 0, time.UTC)

// connEnv is a configured server with a signed-in server administrator and
// six connections: a VPN client with the details of its program, two that
// started together (an idle one and a Clustering RPC), one of a third-party
// protocol from an IPv6 peer, one of a type the panel does not know and the
// Management RPC connection of somebody else.
func connEnv(t *testing.T) (*env, *browser) {
	t.Helper()
	e, b := listenerBrowser(t)
	at := func(d time.Duration) rpcapi.Time { return rpcapi.Time{Time: connStart.Add(d)} }
	e.fake.SetConnections(
		rpcapi.ConnectionInfo{Name: "CID-12", Type: rpcapi.ConnectionTypeClient, Hostname: "pc-alice", Ip: "203.0.113.5", Port: 50123, ConnectedTime: at(2 * time.Minute),
			ServerStr: "SoftEther VPN Server", ServerVer: 502, ServerBuild: 5189, ClientStr: "SoftEther VPN Client", ClientVer: 444, ClientBuild: 9807},
		rpcapi.ConnectionInfo{Name: "CID-10", Type: rpcapi.ConnectionTypeFarmRpc, Hostname: "member1", Ip: "198.51.100.7", Port: 41000, ConnectedTime: at(0),
			ServerStr: "SoftEther VPN Server", ServerVer: 502, ServerBuild: 5189},
		rpcapi.ConnectionInfo{Name: "CID-9", Type: rpcapi.ConnectionTypeInit, Hostname: "192.0.2.8", Ip: "192.0.2.8", Port: 40000, ConnectedTime: at(0),
			ServerStr: "SoftEther VPN Server", ServerVer: 502, ServerBuild: 5189},
		rpcapi.ConnectionInfo{Name: "CID-11", Type: connTypeOther, Hostname: "2001:db8::9", Ip: "0.0.0.0", Port: 51820, ConnectedTime: at(time.Minute)},
		rpcapi.ConnectionInfo{Name: "CID-13", Type: 42, Hostname: "192.0.2.77", Ip: "192.0.2.77", Port: 40001, ConnectedTime: at(3 * time.Minute)},
		rpcapi.ConnectionInfo{Name: "CID-14", Type: rpcapi.ConnectionTypeAdminRpc, Hostname: "admin-pc", Ip: "198.51.100.9", Port: 40002, ConnectedTime: at(4 * time.Minute)},
	)
	return e, b
}

// connRowOf is the row of the connection name in the list, "" when it has
// none.
func connRowOf(body, name string) string {
	for _, row := range strings.Split(body, "<tr>") {
		if strings.Contains(row, "<bdi>"+name+"</bdi>") {
			return row
		}
	}
	return ""
}

// connNames are the names of the connections the test set that the fake
// still has: not the calls in progress.
func connNames(e *env) []string {
	var out []string
	for _, c := range e.fake.Connections() {
		if c.Type != rpcapi.ConnectionTypeAdminRpc || c.Name == "CID-14" {
			out = append(out, c.Name)
		}
	}
	return out
}

// tcpDisconnect posts the Disconnect form: confirm and from are left out when "".
func tcpDisconnect(b *browser, name, confirm, from string) *httptest.ResponseRecorder {
	v := url.Values{"csrf": {b.sessionCSRF()}, "name": {name}}
	if confirm != "" {
		v.Set("confirm", confirm)
	}
	if from != "" {
		v.Set("from", from)
	}
	return b.post(connDisconnect, v)
}

// heldCall starts a call of the panel's own RPC client that waits at the
// server, and returns the name the server lists its connection with; the
// function ends the call.
func heldCall(t *testing.T, e *env) (name string, end func()) {
	t.Helper()
	arrived, release := e.fake.HoldMethod("Test")
	done := make(chan error, 1)
	go func() {
		_, err := e.srv.d.API.Test(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.Test{})
		done <- err
	}()
	<-arrived
	for _, c := range e.fake.Connections() {
		if c.Type == rpcapi.ConnectionTypeAdminRpc && c.Name != "CID-14" {
			name = c.Name
		}
	}
	if name == "" {
		t.Fatalf("the call that waits is not a connection: %+v", e.fake.Connections())
	}
	return name, func() {
		release()
		if err := <-done; err != nil {
			t.Errorf("the call that waited: %v", err)
		}
	}
}

func TestConnectionsList(t *testing.T) {
	e, b := connEnv(t)
	r := b.get(connList)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("conn.title"), e.tr("conn.lead"), e.tr("conn.rpc_note"), e.tr("nav.connections"),
		`<div class="table-wrap"><table class="data">`, `class="act-end"`, `id="connections-refresh" href="/server/connections"`)

	t.Run("the rows", func(t *testing.T) {
		row := connRowOf(body, "CID-12")
		for _, want := range []string{`href="/server/connections/info?name=CID-12"`, `<span class="mono">203.0.113.5</span> <bdi>pc-alice</bdi>`,
			e.tr("conn.port", 50123), "2026-12-31", "09:32:00 UTC", e.tr("conn.type_0"),
			connFormAction, `name="name" value="CID-12"`, e.tr("conn.disconnect")} {
			if !strings.Contains(row, want) {
				t.Errorf("CID-12 lacks %q\n%s", want, row)
			}
		}
		if strings.Contains(row, e.tr("conn.own")) {
			t.Errorf("the connection of a client is labelled as the panel's\n%s", row)
		}
		// A host name that is the address is not said twice.
		if row := connRowOf(body, "CID-9"); !strings.Contains(row, `<span class="mono">192.0.2.8</span><br>`) || !strings.Contains(row, e.tr("conn.type_1")) {
			t.Errorf("CID-9\n%s", row)
		}
		// An IPv6 peer has the address 0.0.0.0: its host name alone is shown.
		if row := connRowOf(body, "CID-11"); strings.Contains(row, "0.0.0.0") || !strings.Contains(row, "<bdi>2001:db8::9</bdi>") || !strings.Contains(row, e.tr("conn.type_other")) {
			t.Errorf("CID-11\n%s", row)
		}
		if row := connRowOf(body, "CID-10"); !strings.Contains(row, "Clustering RPC") {
			t.Errorf("CID-10\n%s", row)
		}
		if row := connRowOf(body, "CID-13"); !strings.Contains(row, e.tr("conn.type_unknown", 42)) || !strings.Contains(row, connFormAction) {
			t.Errorf("a type the panel does not know\n%s", row)
		}
		// The Management RPC connection of somebody else can be disconnected.
		if row := connRowOf(body, "CID-14"); !strings.Contains(row, "Management RPC") || !strings.Contains(row, connFormAction) || strings.Contains(row, e.tr("conn.own")) {
			t.Errorf("CID-14\n%s", row)
		}
	})
	t.Run("by start, then by name", func(t *testing.T) {
		at := -1
		for _, name := range []string{"CID-9", "CID-10", "CID-11", "CID-12", "CID-13", "CID-14"} {
			i := strings.Index(body, "<bdi>"+name+"</bdi>")
			if i < at {
				t.Errorf("%s is out of order", name)
			}
			at = i
		}
	})
	t.Run("the request of the panel has a label and no button", func(t *testing.T) {
		var own []string
		for _, row := range strings.Split(body, "<tr>")[2:] {
			if strings.Contains(row, e.tr("conn.own")) {
				own = append(own, row)
			}
		}
		if len(own) == 0 {
			t.Fatalf("no row of the panel\n%s", body)
		}
		for _, row := range own {
			if !strings.Contains(row, "Management RPC") || !strings.Contains(row, `<span class="mono">127.0.0.1</span>`) {
				t.Errorf("the row of the panel\n%s", row)
			}
			if strings.Contains(row, "<form") || strings.Contains(row, "<button") {
				t.Errorf("the row of the panel has a button\n%s", row)
			}
		}
		if n := strings.Count(body, connFormAction); n != 6 {
			t.Errorf("%d Disconnect forms, want one for each of the six other connections", n)
		}
	})
	t.Run("no connection but the panel's", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.SetConnections()
		r := b.get(connList)
		if strings.Contains(r.Body.String(), connFormAction) {
			t.Errorf("a Disconnect form\n%s", r.Body.String())
		}
		wantBody(t, r, e.tr("conn.own"))
	})
	t.Run("a client that knows no connection of its own", func(t *testing.T) {
		// Without the RPC client nothing is the panel's: no row is labelled,
		// and none is refused.
		e, b := connEnv(t)
		e.srv.d.Client = nil
		r := b.get(connList)
		if r.Code != http.StatusOK || strings.Contains(r.Body.String(), e.tr("conn.own")) {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
	})
	t.Run("in Italian", func(t *testing.T) {
		_, b := connEnv(t)
		r := b.do("GET", connList, nil, map[string]string{"Accept-Language": "it"})
		wantBody(t, r, "Connessioni TCP/IP", "Inizializzazione", "Altro", "Management RPC", "Clustering RPC", "richiesta di questo pannello", "Aggiorna", "Disconnetti")
		if got := e.trLang("it", "conn.type_7"); got != "Cambio della password" {
			t.Errorf("Changing Password in Italian: %q", got)
		}
		// The other names of the types are SoftEther's, in both languages.
		for _, n := range []string{"0", "2", "3", "4", "5", "6", "8", "9"} {
			if en, it := e.trLang("en", "conn.type_"+n), e.trLang("it", "conn.type_"+n); en != it || en == "conn.type_"+n {
				t.Errorf("type %s: %q in English, %q in Italian", n, en, it)
			}
		}
	})
	t.Run("the list cannot be read", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.RefuseOnce("EnumConnection", 52)
		if r := b.get(connList); r.Code != http.StatusBadGateway {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
		e.fake.MalformedAfter("EnumConnection")
		if r := b.get(connList); r.Code != http.StatusBadGateway {
			t.Errorf("a reply that does not decode: code %d", r.Code)
		}
	})
	t.Run("notices and Refresh", func(t *testing.T) {
		e, b := connEnv(t)
		r := b.get(connList + "?notice=conn.still_listed")
		wantBody(t, r, e.tr("conn.still_listed"), `class="alert warn"`, `id="connections-refresh" href="/server/connections"`)
		wantBody(t, b.get(connList+"?notice=conn.disconnected"), e.tr("conn.disconnected"), `class="alert ok"`)
		// A key that is not a notice of the page is never shown as text.
		if r := b.get(connList + "?notice=conn.own_refused"); strings.Contains(r.Body.String(), e.tr("conn.own_refused")) {
			t.Error("a text that is not a notice is shown as one")
		}
	})
}

func TestConnectionsNoticesCatalog(t *testing.T) {
	e, _ := connEnv(t)
	want := map[string]bool{"conn.disconnected": false, "conn.already_gone": false, "conn.gone": true, "conn.still_listed": true, "conn.unverified": true}
	if len(connNotices) != len(want) {
		t.Errorf("%d notices, want %d", len(connNotices), len(want))
	}
	for k, warn := range want {
		if got, ok := connNotices[k]; !ok || got != warn {
			t.Errorf("notice %s: %v %v, want %v", k, got, ok, warn)
		}
		for _, lang := range []string{"en", "it"} {
			if txt := e.trLang(lang, k); txt == "" || txt == k {
				t.Errorf("%s: no text in %s", k, lang)
			}
		}
	}
}

func TestConnectionHelpers(t *testing.T) {
	for ver, want := range map[uint32]string{502: "5.02", 444: "4.44", 410: "4.10", 5: "0.05"} {
		if got := versionText(ver); got != want {
			t.Errorf("versionText(%d) = %q, want %q", ver, got, want)
		}
	}
	if got, want := connectionURL("CID-1 &x"), "/server/connections/info?name=CID-1+%26x"; got != want {
		t.Errorf("connectionURL = %q, want %q", got, want)
	}
	for typ, want := range map[rpcapi.ConnectionType]string{0: "conn.type_0", 9: "conn.type_9", 10: "", connTypeOther: "conn.type_other"} {
		if got := connTypeKey(typ); got != want {
			t.Errorf("connTypeKey(%d) = %q, want %q", typ, got, want)
		}
	}
}

func TestConnectionInfo(t *testing.T) {
	const info = connList + "/info?name="
	t.Run("the details", func(t *testing.T) {
		e, b := connEnv(t)
		r := b.get(info + "CID-12")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `<h1><bdi>CID-12</bdi></h1>`, `<a href="/server/connections">`+e.tr("nav.connections")+`</a>`,
			e.tr("conn.type_0"), `<bdi>pc-alice</bdi>`, `<span class="mono">203.0.113.5</span>`, `<dd>50123</dd>`, "2026-12-31 09:32:00 UTC",
			`<bdi>SoftEther VPN Server</bdi>`, `<dd>5.02</dd>`, `<dd>5189</dd>`,
			`id="conn-client"`, `<bdi>SoftEther VPN Client</bdi>`, `<dd>4.44</dd>`, `<dd>9807</dd>`,
			connFormAction, `name="name" value="CID-12"`, `name="from" value="info"`, `btn danger`,
			`id="connections-refresh" href="/server/connections/info?name=CID-12"`)
		if strings.Contains(r.Body.String(), e.tr("conn.own")) {
			t.Error("labelled as a request of the panel")
		}
	})
	t.Run("no details of the client while the server has none", func(t *testing.T) {
		e, b := connEnv(t)
		r := b.get(info + "CID-9")
		wantBody(t, r, e.tr("conn.type_1"), `<dd>5.02</dd>`)
		if strings.Contains(r.Body.String(), `id="conn-client"`) {
			t.Errorf("the card of the client is shown\n%s", r.Body.String())
		}
		// No address, no version of the server: a dash, never 0.0.0.0 or 0.00.
		r = b.get(info + "CID-11")
		wantBody(t, r, `<bdi>2001:db8::9</bdi>`, e.tr("conn.type_other"))
		if body := r.Body.String(); strings.Contains(body, "0.0.0.0") || strings.Contains(body, "0.00") {
			t.Errorf("an address or a version the server does not have\n%s", body)
		}
	})
	t.Run("a connection that is gone", func(t *testing.T) {
		e, b := connEnv(t)
		wantRedirect(t, b.get(info+"CID-404"), connList+"?notice=conn.gone")
		wantBody(t, b.get(connList+"?notice=conn.gone"), e.tr("conn.gone"))
	})
	t.Run("not a name", func(t *testing.T) {
		e, b := connEnv(t)
		for _, q := range []string{"", "?name=", "?name=" + strings.Repeat("x", 256), "?name=CID-12&name=CID-9"} {
			r := b.get(connList + "/info" + q)
			if r.Code != http.StatusBadRequest {
				t.Errorf("%q: code %d", q, r.Code)
			}
			wantBody(t, r, `href="/server/connections"`)
		}
		if e.fake.MethodCount("GetConnectionInfo") != 0 {
			t.Error("GetConnectionInfo was called")
		}
	})
	t.Run("the details cannot be read", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.RefuseOnce("GetConnectionInfo", 52)
		if r := b.get(info + "CID-12"); r.Code != http.StatusBadGateway {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
	})
	t.Run("a request of the panel has no button", func(t *testing.T) {
		e, b := connEnv(t)
		name, end := heldCall(t, e)
		defer end()
		r := b.get(info + name)
		wantBody(t, r, "Management RPC", e.tr("conn.own"), e.tr("conn.own_note"))
		if strings.Contains(r.Body.String(), connFormAction) {
			t.Errorf("a Disconnect form for a request of the panel\n%s", r.Body.String())
		}
	})
}

func TestConnectionDisconnect(t *testing.T) {
	done := connList + "?notice=conn.disconnected"
	gone := connList + "?notice=conn.already_gone"
	calls := func(e *env) int { return e.fake.MethodCount("DisconnectConnection") }

	t.Run("confirmation first, then DisconnectConnection", func(t *testing.T) {
		e, b := connEnv(t)
		r := tcpDisconnect(b, "CID-12", "", "")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("conn.disconnect_head", isolate("CID-12")), e.tr("conn.confirm_origin", isolate("203.0.113.5 (pc-alice)"), 50123),
			e.tr("conn.confirm_type", e.tr("conn.type_0")), e.tr("conn.note_reconnect"), connFormAction,
			`name="name" value="CID-12"`, `name="from" value=""`, `name="confirm" value="yes"`, `href="/server/connections"`, "btn danger",
			e.tr("nav.connections"))
		if calls(e) != 0 {
			t.Fatal("DisconnectConnection without the confirmation")
		}
		wantRedirect(t, tcpDisconnect(b, "CID-12", "yes", ""), done)
		if n := calls(e); n != 1 {
			t.Errorf("DisconnectConnection called %d times", n)
		}
		if got := connNames(e); slices.Contains(got, "CID-12") || len(got) != 5 {
			t.Errorf("connections: %q", got)
		}
		// One read for the confirmation; then one to find the connection and
		// one to see that it is gone.
		if n := e.fake.MethodCount("EnumConnection"); n != 3 {
			t.Errorf("EnumConnection called %d times", n)
		}
		wantBody(t, b.get(done), e.tr("conn.disconnected"))
	})
	t.Run("the audit has the name and never the address, and nothing is flushed", func(t *testing.T) {
		e, b := connEnv(t)
		wantRedirect(t, tcpDisconnect(b, "CID-12", "yes", ""), done)
		wantAudit(t, e, `"action":"connection_disconnected"`, `"role":"server_admin"`, `"object":"CID-12"`, `"method":"DisconnectConnection"`, `"result":"ok"`)
		for _, s := range []string{"203.0.113.5", "pc-alice", "50123"} {
			if e.auditHas(s) {
				t.Errorf("the audit has %s\n%s", s, e.audit.String())
			}
		}
		// The disconnection changes nothing of the configuration.
		if n := e.fake.MethodCount("Flush"); n != 0 || e.auditHas("config_flush") {
			t.Errorf("Flush called %d times\n%s", n, e.audit.String())
		}
	})
	t.Run("the note of the confirmation says what the type loses", func(t *testing.T) {
		e, b := connEnv(t)
		for name, key := range map[string]string{"CID-14": "conn.note_admin_rpc", "CID-10": "conn.note_farm_rpc", "CID-9": "conn.note_reconnect", "CID-13": "conn.note_reconnect"} {
			r := tcpDisconnect(b, name, "", "")
			wantBody(t, r, e.tr(key))
			for _, other := range []string{"conn.note_admin_rpc", "conn.note_farm_rpc", "conn.note_reconnect"} {
				if other != key && strings.Contains(html.UnescapeString(r.Body.String()), e.tr(other)) {
					t.Errorf("%s: the note %s too", name, other)
				}
			}
		}
		// An IPv6 peer: the host name is the origin.
		wantBody(t, tcpDisconnect(b, "CID-11", "", ""), e.tr("conn.confirm_origin", isolate("2001:db8::9"), 51820), e.tr("conn.confirm_type", e.tr("conn.type_other")))
		wantBody(t, tcpDisconnect(b, "CID-13", "", ""), e.tr("conn.confirm_type", e.tr("conn.type_unknown", 42)))
	})
	t.Run("from the page of the connection, Cancel leads back there", func(t *testing.T) {
		e, b := connEnv(t)
		r := tcpDisconnect(b, "CID-12", "", "info")
		wantBody(t, r, `name="from" value="info"`)
		if !slices.Contains(hrefs(r.Body.String()), connectionURL("CID-12")) {
			t.Errorf("Cancel does not lead back to the page of the connection: %q", hrefs(r.Body.String()))
		}
		// Once disconnected the page is no more: the list says how it went.
		wantRedirect(t, tcpDisconnect(b, "CID-12", "yes", "info"), done)
		if slices.Contains(connNames(e), "CID-12") {
			t.Error("not disconnected")
		}
	})
	t.Run("already closed", func(t *testing.T) {
		e, b := connEnv(t)
		// Before the confirmation page, and before the write.
		wantRedirect(t, tcpDisconnect(b, "CID-404", "", ""), gone)
		wantRedirect(t, tcpDisconnect(b, "CID-404", "yes", "info"), gone)
		// The name is the one of the list, to the letter.
		wantRedirect(t, tcpDisconnect(b, "cid-12", "yes", ""), gone)
		if calls(e) != 0 || e.auditHas("connection_disconnected") {
			t.Error("DisconnectConnection for a connection that is not there")
		}
		// Between the read and the write.
		e.fake.RefuseOnce("DisconnectConnection", 29)
		wantRedirect(t, tcpDisconnect(b, "CID-12", "yes", ""), gone)
		wantBody(t, b.get(gone), e.tr("conn.already_gone"))
		wantAudit(t, e, `"action":"connection_disconnected"`, `"result":"refused"`)
	})
	t.Run("gone at the third read", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.KeepDisconnected(2)
		start := time.Now()
		wantRedirect(t, tcpDisconnect(b, "CID-12", "yes", ""), done)
		if n := e.fake.MethodCount("EnumConnection"); n != 4 {
			t.Errorf("EnumConnection called %d times, want 1 and 3 to check", n)
		}
		if d := time.Since(start); d < 2*connVerifyWait {
			t.Errorf("three reads in %v: they are not %v apart", d, connVerifyWait)
		}
	})
	t.Run("OK but still in the list", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.KeepDisconnected(100)
		wantRedirect(t, tcpDisconnect(b, "CID-12", "yes", ""), connList+"?notice=conn.still_listed")
		if n := e.fake.MethodCount("EnumConnection"); n != 1+connVerifyReads {
			t.Errorf("EnumConnection called %d times, want 1 and %d to check", n, connVerifyReads)
		}
		if n := calls(e); n != 1 {
			t.Errorf("DisconnectConnection called %d times", n)
		}
		wantBody(t, b.get(connList+"?notice=conn.still_listed"), e.tr("conn.still_listed"))
		wantAudit(t, e, `"action":"connection_disconnected"`, `"result":"ok"`)
	})
	t.Run("OK, but the check fails", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.RefuseAfter("EnumConnection", 1, 52)
		wantRedirect(t, tcpDisconnect(b, "CID-12", "yes", ""), connList+"?notice=conn.unverified")
		wantBody(t, b.get(connList+"?notice=conn.unverified"), e.tr("conn.unverified"))
		if n := calls(e); n != 1 {
			t.Errorf("DisconnectConnection called %d times", n)
		}
		wantAudit(t, e, `"action":"connection_disconnected"`, `"result":"ok"`)
	})
	t.Run("the list cannot be read", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.RefuseOnce("EnumConnection", 52)
		if r := tcpDisconnect(b, "CID-12", "yes", ""); r.Code != http.StatusBadGateway {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
		if calls(e) != 0 || e.auditHas("connection_disconnected") {
			t.Error("DisconnectConnection was called or audited")
		}
	})
	t.Run("a connection of the panel is refused", func(t *testing.T) {
		e, b := connEnv(t)
		name, end := heldCall(t, e)
		defer end()
		for _, confirm := range []string{"", "yes"} {
			r := tcpDisconnect(b, name, confirm, "")
			if r.Code != http.StatusConflict {
				t.Errorf("confirm %q: code %d\n%s", confirm, r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("conn.own_refused"), `href="/server/connections"`)
		}
		if calls(e) != 0 || e.auditHas("connection_disconnected") {
			t.Error("DisconnectConnection was called or audited")
		}
	})
	t.Run("the server refuses", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.RefuseOnce("DisconnectConnection", 52)
		r := tcpDisconnect(b, "CID-12", "yes", "")
		if r.Code != http.StatusBadGateway {
			t.Errorf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("error.api", 52), softetherErrorText("en", 52))
		wantAudit(t, e, `"action":"connection_disconnected"`, `"result":"refused"`)
		if !slices.Contains(connNames(e), "CID-12") {
			t.Error("disconnected")
		}
	})
	t.Run("uncertain", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.DropAfter("DisconnectConnection")
		r := tcpDisconnect(b, "CID-12", "yes", "")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("conn.current_absent", "CID-12"))
		if n := calls(e); n != 1 {
			t.Errorf("DisconnectConnection called %d times", n)
		}
		wantAudit(t, e, `"action":"connection_disconnected"`, `"result":"uncertain"`, `"action":"write_uncertain"`)
		if e.fake.MethodCount("Flush") != 0 {
			t.Error("Flush after an uncertain disconnection")
		}
	})
	t.Run("uncertain, the connection is still there", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.DropBefore("DisconnectConnection")
		wantBody(t, tcpDisconnect(b, "CID-12", "yes", ""), e.tr("write.uncertain"), e.tr("conn.current_present", "CID-12"))
		if n := calls(e); n != 1 {
			t.Errorf("DisconnectConnection called %d times", n)
		}
	})
	t.Run("uncertain, and the list cannot be read", func(t *testing.T) {
		e, b := connEnv(t)
		e.fake.DropAfter("DisconnectConnection")
		e.fake.RefuseAfter("EnumConnection", 1, 52)
		wantBody(t, tcpDisconnect(b, "CID-12", "yes", ""), e.tr("write.uncertain"), e.tr("write.uncertain_unreadable"))
	})
	t.Run("a form that is not the panel's", func(t *testing.T) {
		e, b := connEnv(t)
		csrf := b.sessionCSRF()
		for what, form := range map[string]url.Values{
			"no name":           {"csrf": {csrf}},
			"an empty name":     {"csrf": {csrf}, "name": {""}},
			"a long name":       {"csrf": {csrf}, "name": {strings.Repeat("x", 256)}},
			"two names":         {"csrf": {csrf}, "name": {"CID-12", "CID-9"}},
			"another confirm":   {"csrf": {csrf}, "name": {"CID-12"}, "confirm": {"1"}},
			"two confirms":      {"csrf": {csrf}, "name": {"CID-12"}, "confirm": {"yes", "yes"}},
			"another from":      {"csrf": {csrf}, "name": {"CID-12"}, "from": {"session"}},
			"two from":          {"csrf": {csrf}, "name": {"CID-12"}, "from": {"info", "info"}},
			"the name in query": {"csrf": {csrf}, "confirm": {"yes"}},
		} {
			target := connDisconnect
			if what == "the name in query" {
				target += "?name=CID-12"
			}
			r := b.post(target, form)
			if r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", what, r.Code)
			}
			wantBody(t, r, e.tr("error.bad_request"), `href="/server/connections"`)
		}
		if e.fake.MethodCount("EnumConnection") != 0 || calls(e) != 0 {
			t.Error("a call was made for a form that is not one")
		}
		// The longest name is a name.
		wantRedirect(t, tcpDisconnect(b, strings.Repeat("x", 255), "yes", ""), gone)
		// No token, no disconnection.
		if r := b.post(connDisconnect, url.Values{"name": {"CID-12"}, "confirm": {"yes"}}); r.Code != http.StatusForbidden {
			t.Errorf("without the CSRF token: code %d", r.Code)
		}
		if calls(e) != 0 {
			t.Error("DisconnectConnection was called")
		}
	})
}

func TestConnectionsServerAdminOnly(t *testing.T) {
	e, _, hub := propsEnv(t)
	e.fake.SetConnections(rpcapi.ConnectionInfo{Name: "CID-12", Type: rpcapi.ConnectionTypeClient, Ip: "203.0.113.5", Port: 50123})
	for _, r := range []*httptest.ResponseRecorder{
		hub.get(connList),
		hub.get(connList + "/info?name=CID-12"),
		tcpDisconnect(hub, "CID-12", "", ""),
		tcpDisconnect(hub, "CID-12", "yes", ""),
	} {
		if r.Code != http.StatusForbidden {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
	}
	for _, m := range []string{"EnumConnection", "GetConnectionInfo", "DisconnectConnection"} {
		if n := e.fake.MethodCount(m); n != 0 {
			t.Errorf("%s called %d times for a Virtual Hub Administrator", m, n)
		}
	}
	if len(e.fake.Connections()) != 1 {
		t.Error("disconnected")
	}
	// The menu of a Virtual Hub Administrator has no such item.
	if body := hub.get("/hub/status?hub=HQ").Body.String(); strings.Contains(body, `href="/server/connections"`) {
		t.Error("the menu of a Virtual Hub Administrator has the connections")
	}
}
