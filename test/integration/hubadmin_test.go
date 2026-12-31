// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// The Virtual Hub Administrator test keeps the Hub passwords out of its
// failure messages, and the text of the Hub message out of the audit.

// logBuffer collects the audit and operational log of the panel, for the
// checks that the Virtual Hub Administrator's writes send no Flush. It is
// written by the panel's handlers and read by the test.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// mark is where the log ends now: since(mark) are the lines written after.
func (l *logBuffer) mark() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Len()
}

// since returns the JSON lines written from offset off on, as text fields.
func (l *logBuffer) since(t *testing.T, off int) []map[string]string {
	t.Helper()
	l.mu.Lock()
	data := string(l.b.Bytes()[off:])
	l.mu.Unlock()
	var lines []map[string]string
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		if line == "" {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatalf("log line is not JSON: %v", err)
		}
		m := map[string]string{}
		for k, v := range raw {
			m[k] = fmt.Sprint(v)
		}
		lines = append(lines, m)
	}
	return lines
}

// countingProxy forwards the panel's TCP connections to the vpnserver and
// counts the bytes the panel sends through it: a count that does not move
// over a request proves that the request sent the server nothing. The panel
// has no background calls in these tests (no probe loop).
//
// The count is read with settled, never while a connection is open: a call
// that has returned has not sent its last bytes yet. The client makes one
// connection for each call and closes it once the reply is read, in a
// goroutine of the transport, and closing sends the close_notify of TLS (24
// bytes with TLS 1.3), which the proxy then counts in a goroutine of its own.
// Read at once, the count of the calls made before a measure may still grow
// during it.
type countingProxy struct {
	sent atomic.Int64
	open atomic.Int64 // the connections the panel has not closed yet
}

// settled waits until the panel has closed every connection it opened, so
// that all it sent is counted, and returns the count.
func (p *countingProxy) settled(t *testing.T) int64 {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for p.open.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the panel still has %d connections to the server open after 30 s", p.open.Load())
		}
		time.Sleep(time.Millisecond)
	}
	return p.sent.Load()
}

type countingWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// startCountingProxy listens on a local port that forwards to the server of
// apiURL and returns the API URL through it. Everything is closed by
// t.Cleanup.
func startCountingProxy(t *testing.T, apiURL string) (string, *countingProxy) {
	t.Helper()
	u, err := url.Parse(apiURL)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &countingProxy{}
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		conns  []net.Conn
		closed bool
	)
	track := func(cs ...net.Conn) bool {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return false
		}
		conns = append(conns, cs...)
		return true
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", u.Host)
			if err != nil {
				c.Close()
				continue
			}
			if !track(c, up) {
				c.Close()
				up.Close()
				return
			}
			wg.Add(2)
			p.open.Add(1)
			go func() {
				defer wg.Done()
				io.Copy(countingWriter{up, &p.sent}, c)
				// The panel closed its side, or the connection broke: all
				// it sent on it is counted.
				p.open.Add(-1)
				c.Close()
				up.Close()
			}()
			go func() {
				defer wg.Done()
				io.Copy(c, up)
				c.Close()
				up.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		closed = true
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return "https://" + ln.Addr().String() + u.Path, p
}

// fresh is a second browser on the same panel: its own cookie jar.
func (d *daemon) fresh() *daemon {
	c := *d
	c.cookies = map[string]string{}
	return &c
}

// loginHub signs in from the login form with the Virtual Hub field.
func (d *daemon) loginHub(hub, password string) *httptest.ResponseRecorder {
	d.t.Helper()
	return d.do("POST", "/login", url.Values{"csrf": {d.csrf("/login")}, "hub": {hub}, "password": {password}})
}

const (
	hqName = "HQ"
	// otherHub is a Hub the Virtual Hub Administrator of HQ may not touch.
	otherHub = "OTHER"
)

// hubAdminState is what the subtests of TestRealHubAdmin pass on: the current
// password of HQ.
type hubAdminState struct{ hubPassword string }

// hubAdminT is what the subtests of TestRealHubAdmin use: the panel seen by
// the server administrator (admin) and by the Virtual Hub Administrator of HQ
// (hubAdmin), two cookie jars on the same daemon; the generated API with the
// server administrator's credential; the panel's log and the byte counter of
// the connection to the server.
type hubAdminT struct {
	t               *testing.T
	admin, hubAdmin *daemon
	api             rpcapi.API
	cred            rpc.Credential
	log             *logBuffer
	proxy           *countingProxy
	st              *hubAdminState
}

func (h hubAdminT) at(t *testing.T) hubAdminT {
	h.t, h.admin, h.hubAdmin = t, h.admin.with(t), h.hubAdmin.with(t)
	return h
}

func (h hubAdminT) ctx() context.Context {
	h.t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	h.t.Cleanup(cancel)
	return c
}

// hubCred is the credential of the Virtual Hub Administrator of HQ.
func (h hubAdminT) hubCred() rpc.Credential {
	return rpc.Credential{Username: hqName, Password: h.st.hubPassword}
}

func (h hubAdminT) get(d *daemon, path string) string {
	h.t.Helper()
	rec := d.do("GET", path, nil)
	if rec.Code != http.StatusOK {
		h.t.Fatalf("GET %s: %s", path, brief(rec))
	}
	return rec.Body.String()
}

// submit posts the form of page whose action is action, as the page shows it
// with edit applied.
func (h hubAdminT) submit(d *daemon, page, action string, edit func(url.Values)) *httptest.ResponseRecorder {
	h.t.Helper()
	f := formFromPage(h.t, h.get(d, page), action)
	edit(f)
	return d.do("POST", action, f)
}

func (h hubAdminT) wantLocation(rec *httptest.ResponseRecorder, what, want string) {
	h.t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		h.t.Fatalf("%s: %s; want 303 %s", what, brief(rec), want)
	}
}

// needHubAdmin skips the subtest when the Virtual Hub Administrator is not
// signed in: the login subtest failed.
func (h hubAdminT) needHubAdmin() {
	h.t.Helper()
	if _, ok := h.hubAdmin.cookies[web.SessionCookie]; !ok {
		h.t.Skip("the Virtual Hub Administrator is not signed in: the login subtest failed")
	}
}

func (h hubAdminT) getHub() rpcapi.CreateHub {
	h.t.Helper()
	got, err := h.api.GetHub(h.ctx(), h.cred, rpcapi.CreateHub{HubName: hqName})
	if err != nil {
		h.t.Fatalf("GetHub: %v", err)
	}
	return got
}

func optMap(list []rpcapi.AdminOption) map[string]uint32 {
	m := make(map[string]uint32, len(list))
	for _, o := range list {
		m[o.Name] = o.Value
	}
	return m
}

func (h hubAdminT) adminOpts() map[string]uint32 {
	h.t.Helper()
	got, err := h.api.GetHubAdminOptions(h.ctx(), h.cred, rpcapi.RpcAdminOption{HubName: hqName})
	if err != nil {
		h.t.Fatalf("GetHubAdminOptions: %v", err)
	}
	return optMap(got.AdminOptionList)
}

// setAdminOpts sends, as the server administrator and straight to the API,
// the whole list of the Admin Options of HQ with changes applied (a name the
// list does not have is added).
func (h hubAdminT) setAdminOpts(changes map[string]uint32) {
	h.t.Helper()
	got, err := h.api.GetHubAdminOptions(h.ctx(), h.cred, rpcapi.RpcAdminOption{HubName: hqName})
	if err != nil {
		h.t.Fatalf("GetHubAdminOptions: %v", err)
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
	for name, v := range changes {
		if !seen[name] {
			list = append(list, rpcapi.AdminOption{Name: name, Value: v})
		}
	}
	if _, err := h.api.SetHubAdminOptions(h.ctx(), h.cred, rpcapi.RpcAdminOption{HubName: hqName, AdminOptionList: list}); err != nil {
		h.t.Fatalf("SetHubAdminOptions: %v", err)
	}
}

func (h hubAdminT) extOpts() map[string]uint32 {
	h.t.Helper()
	got, err := h.api.GetHubExtOptions(h.ctx(), h.cred, rpcapi.RpcAdminOption{HubName: hqName})
	if err != nil {
		h.t.Fatalf("GetHubExtOptions: %v", err)
	}
	return optMap(got.AdminOptionList)
}

func (h hubAdminT) hubMsg() []byte {
	h.t.Helper()
	got, err := h.api.GetHubMsg(h.ctx(), h.cred, rpcapi.Msg{HubName: hqName})
	if err != nil {
		h.t.Fatalf("GetHubMsg: %v", err)
	}
	return got.Msg
}

// wantDiff checks that after differs from before in want alone.
func (h hubAdminT) wantDiff(what string, before, after, want map[string]uint32) {
	h.t.Helper()
	for name, v := range after {
		w, changed := want[name]
		if !changed {
			w = before[name]
		}
		if v != w {
			h.t.Errorf("%s: %s = %d, want %d", what, name, v, w)
		}
	}
	for name := range before {
		if _, ok := after[name]; !ok {
			h.t.Errorf("%s: %s is gone", what, name)
		}
	}
}

// apiCode is the code of the server's refusal err, 0 when it is not one.
func apiCode(err error) int {
	var api *rpc.APIError
	if errors.As(err, &api) {
		return api.Code
	}
	return 0
}

// wantAudit checks that the log has, since off, the audit event action with
// role, Hub and result.
func (h hubAdminT) wantAudit(off int, action, role, hub, result string) {
	h.t.Helper()
	for _, l := range h.log.since(h.t, off) {
		if l["msg"] == "audit" && l["action"] == action && l["role"] == role && l["hub"] == hub && l["result"] == result {
			return
		}
	}
	h.t.Errorf("no audit event %s with role %s, Hub %s, result %s", action, role, hub, result)
}

// flushes lists, since off, the Flushes the panel sent: the debug line of a
// successful one ("configuration saved") and the audit event of a failed one
// (config_flush), by method.
func (h hubAdminT) flushes(off int) []string {
	h.t.Helper()
	var out []string
	for _, l := range h.log.since(h.t, off) {
		switch {
		case l["msg"] == "configuration saved":
			out = append(out, "saved after "+l["method"])
		case l["action"] == "config_flush":
			out = append(out, l["result"]+" after "+l["method"])
		}
	}
	return out
}

func (h hubAdminT) noFlush(off int, what string) {
	h.t.Helper()
	if f := h.flushes(off); len(f) > 0 {
		h.t.Errorf("%s: the panel sent Flush: %v", what, f)
	}
}

// TestRealHubAdmin drives the Virtual Hub section against the real server,
// as the server administrator and as the Virtual Hub Administrator of HQ:
// sign-in, properties, Admin Options and Extended Options, message, own
// password, refusals, and that the changes are on the disk after a crash.
// It also checks on the real server what the panel assumes from the source
// of SoftEther (spec 3; rulings R1, R18, R19).
//
//	CONTAINER_ENGINE=podman go test -tags integration -race -count=1 ./test/integration/ -run TestRealHubAdmin
func TestRealHubAdmin(t *testing.T) {
	srv, _ := StartVPNServerNamed(t)
	proxyURL, proxy := startCountingProxy(t, srv.APIURL)
	log := &logBuffer{}
	d := newDaemonLog(t, proxyURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	// With an empty server password the server takes any credential as the
	// server administrator's: nothing below means anything without one.
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")

	const (
		firstPassword  = "HubSegreta9!"
		secondPassword = "Nuova:Segreta 8"
		thirdPassword  = "Terza+Segreta 7"
	)
	root := hubAdminT{
		t: t, admin: d, hubAdmin: d.fresh(), api: d.prober.API, cred: rpc.Credential{Password: adminPassword},
		log: log, proxy: proxy, st: &hubAdminState{hubPassword: firstPassword},
	}
	// The server administrator makes HQ from the panel, online, with a
	// password; OTHER straight through the API.
	rec := root.submit(d, "/hubs/new", "/hubs/new", func(f url.Values) {
		f.Set("name", hqName)
		f.Set("password", firstPassword)
		f.Set("online", "1")
	})
	root.wantLocation(rec, "create HQ", "/hubs?notice=hubs.created")
	if _, err := root.api.CreateHub(root.ctx(), root.cred, rpcapi.CreateHub{HubName: otherHub, AdminPasswordPlainText: "AltraSegreta6", Online: true}); err != nil {
		t.Fatalf("CreateHub %s: %v", otherHub, err)
	}

	t.Run("login", func(t *testing.T) {
		h := root.at(t)
		off := h.log.mark()
		// The Hub name in another case is the same Hub.
		other := h.hubAdmin.fresh()
		h.wantLocation(other.loginHub("hQ", firstPassword), "sign in as hQ", "/hub/status?hub=HQ")
		h.wantLocation(other.do("POST", "/logout", url.Values{"csrf": {other.csrf("/hub/status?hub=HQ")}}), "logout", "/login")

		h.wantLocation(h.hubAdmin.loginHub("hq", firstPassword), "sign in as hq", "/hub/status?hub=HQ")
		page := h.get(h.hubAdmin, "/hub/status?hub=HQ")
		if !strings.Contains(page, "<h1><bdi>HQ</bdi></h1>") {
			t.Error("the Status page does not name HQ as the server spells it")
		}
		noSecret(t, "the Status page", page, firstPassword)
		// The home of the Virtual Hub Administrator is the Status of HQ.
		h.wantLocation(h.hubAdmin.do("GET", "/dashboard", nil), "dashboard", "/hub/status?hub=HQ")
		h.wantAudit(off, "login_succeeded", "hub_admin", hqName, "ok")
	})

	t.Run("properties", func(t *testing.T) {
		h := root.at(t)
		h.needHubAdmin()
		off := h.log.mark()

		// Session limit and NoEnum.
		rec := h.submit(h.hubAdmin, "/hub/properties?hub=HQ", "/hub/settings", func(f url.Values) {
			f.Set("max_sessions", "42")
			f.Set("no_enum", "1")
		})
		h.wantLocation(rec, "settings", "/hub/properties?hub=HQ&notice=hub.settings_saved")
		if got := h.getHub(); got.MaxSession != 42 || !got.NoEnum || !got.Online {
			t.Errorf("GetHub: MaxSession %d, NoEnum %v, Online %v; want 42, true, true", got.MaxSession, got.NoEnum, got.Online)
		}

		// An Extended Option: the server merges, the rest stays.
		before := h.extOpts()
		if _, ok := before["FilterIPv6"]; !ok {
			t.Fatal("GetHubExtOptions has no FilterIPv6")
		}
		rec = h.submit(h.hubAdmin, "/hub/properties/ext?hub=HQ", "/hub/properties/ext", func(f url.Values) {
			f.Set("opt_FilterIPv6", "1")
		})
		h.wantLocation(rec, "Extended Options", "/hub/properties/ext?hub=HQ&notice=hubext.saved")
		h.wantDiff("GetHubExtOptions after the panel's save", before, h.extOpts(), map[string]uint32{"FilterIPv6": 1})

		// The message, with CRLF line ends and non-ASCII text: byte for byte
		// (R19, second half).
		msg := "Benvenuti in HQ.\r\nSeconda riga: è €.\r\n"
		rec = h.submit(h.hubAdmin, "/hub/properties/message?hub=HQ", "/hub/properties/message", func(f url.Values) {
			f.Set("message", msg)
		})
		h.wantLocation(rec, "message", "/hub/properties/message?hub=HQ&notice=hubmsg.saved")
		if got := h.hubMsg(); string(got) != msg {
			t.Errorf("GetHubMsg = % x, want % x", got, msg)
		}

		// R18: an emoji is refused by the panel before any call.
		rec = h.submit(h.hubAdmin, "/hub/properties/message?hub=HQ", "/hub/properties/message", func(f url.Values) {
			f.Set("message", "a😀b")
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "hubmsg.nonbmp"))) {
			t.Errorf("message with an emoji: %s; want 400 with hubmsg.nonbmp", brief(rec))
		}
		if got := h.hubMsg(); string(got) != msg {
			t.Errorf("GetHubMsg after the refused emoji = % x, want the message unchanged", got)
		}

		h.noFlush(off, "the Virtual Hub Administrator's writes")
		for _, action := range []string{"hub_settings_saved", "hub_ext_options_saved", "hub_message_saved"} {
			h.wantAudit(off, action, "hub_admin", hqName, "ok")
		}
		if strings.Contains(h.log.String(), "Seconda riga") {
			t.Error("the log has the text of the message")
		}
	})

	// R1: the leftover DefaultGateway and DefaultSubnet stay as the server
	// had them through a save of the settings, by either role (the password
	// saves are checked in the password subtests).
	const (
		leftoverGateway = 0x0101A8C0 // 192.168.1.1
		leftoverSubnet  = 0x00FFFFFF // 255.255.255.0
	)
	t.Run("leftovers", func(t *testing.T) {
		h := root.at(t)
		h.needHubAdmin()
		req := h.getHub()
		req.DefaultGateway, req.DefaultSubnet = leftoverGateway, leftoverSubnet
		req.AdminPasswordPlainText = ""
		if _, err := h.api.SetHub(h.ctx(), h.cred, req); err != nil {
			t.Fatalf("SetHub with the leftovers: %v", err)
		}
		if got := h.getHub(); got.DefaultGateway != leftoverGateway || got.DefaultSubnet != leftoverSubnet {
			t.Fatalf("the server did not take the leftovers: GetHub DefaultGateway %#x, DefaultSubnet %#x", got.DefaultGateway, got.DefaultSubnet)
		}
		for _, c := range []struct {
			who string
			d   *daemon
			max string
		}{{"Virtual Hub Administrator", h.hubAdmin, "43"}, {"server administrator", h.admin, "44"}} {
			rec := h.submit(c.d, "/hub/properties?hub=HQ", "/hub/settings", func(f url.Values) { f.Set("max_sessions", c.max) })
			h.wantLocation(rec, "settings of the "+c.who, "/hub/properties?hub=HQ&notice=hub.settings_saved")
			got := h.getHub()
			if fmt.Sprint(got.MaxSession) != c.max || got.DefaultGateway != leftoverGateway || got.DefaultSubnet != leftoverSubnet {
				t.Errorf("GetHub after the %s's save: MaxSession %d, DefaultGateway %#x, DefaultSubnet %#x; want %s and the leftovers", c.who, got.MaxSession, got.DefaultGateway, got.DefaultSubnet, c.max)
			}
		}
	})

	// R18 and R19 straight through the API: what the real server makes of
	// what the panel refuses or sends as a clear.
	t.Run("message_server", func(t *testing.T) {
		h := root.at(t)
		set := func(msg string) []byte {
			t.Helper()
			if _, err := h.api.SetHubMsg(h.ctx(), h.cred, rpcapi.Msg{HubName: hqName, Msg: []byte(msg)}); err != nil {
				t.Fatalf("SetHubMsg %q: %v", msg, err)
			}
			got := h.hubMsg()
			t.Logf("SetHubMsg %q (% x) -> GetHubMsg %q (% x)", msg, msg, got, got)
			return got
		}
		// An emoji: the server decodes UTF-8 with 1-, 2- and 3-byte forms
		// only (Utf8ToUni). F0 9F 98 becomes U+07D8 (DF 98); the last byte 80
		// takes the next one along as a 2-byte form: with "b" that is U+0022
		// ("), with "@" it is U+0000, which ends the message.
		if got := set("a😀b"); string(got) != "a\xdf\x98\"" {
			t.Errorf("GetHubMsg after a😀b = % x, want 61 df 98 22", got)
		}
		if got := set("😀@x"); string(got) != "\xdf\x98" {
			t.Errorf("GetHubMsg after 😀@x = % x, want df 98", got)
		}
		// Spaces and tabs alone: no message.
		if got := set(" \t  \t "); len(got) != 0 {
			t.Errorf("GetHubMsg after spaces and tabs = % x, want empty", got)
		}
		// CRLF, and spaces around text, byte for byte.
		if msg := " \tuno\r\ndue\r\n\r\n"; string(set(msg)) != msg {
			t.Errorf("the server changed %q", msg)
		}
		// The panel clears a blank message (and audits a clear).
		if _, ok := h.hubAdmin.cookies[web.SessionCookie]; ok {
			off := h.log.mark()
			rec := h.submit(h.hubAdmin, "/hub/properties/message?hub=HQ", "/hub/properties/message", func(f url.Values) {
				f.Set("message", "  \t ")
			})
			h.wantLocation(rec, "blank message", "/hub/properties/message?hub=HQ&notice=hubmsg.cleared")
			if got := h.hubMsg(); len(got) != 0 {
				t.Errorf("GetHubMsg after the blank message = % x, want empty", got)
			}
			h.wantAudit(off, "hub_message_cleared", "hub_admin", hqName, "ok")
			h.noFlush(off, "the Virtual Hub Administrator's clear")
		}
	})

	t.Run("admin_options", func(t *testing.T) {
		h := root.at(t)
		h.needHubAdmin()
		// Options a later version of the server could list: the server keeps
		// any name it is sent.
		h.setAdminOpts(map[string]uint32{"future_limit": 7, "no_future_switch": 1})
		before := h.adminOpts()
		if before["future_limit"] != 7 || before["no_future_switch"] != 1 {
			t.Fatalf("the server did not keep the unknown options: future_limit %d, no_future_switch %d", before["future_limit"], before["no_future_switch"])
		}
		if before["no_offline"] != 0 || before[adminOptionsRightName] != 0 {
			t.Fatalf("Admin Options before: no_offline %d, %s %d; want 0", before["no_offline"], adminOptionsRightName, before[adminOptionsRightName])
		}

		// The server administrator turns no_offline on from the page: the
		// whole list goes back, the unknown options with it.
		off := h.log.mark()
		page := h.get(h.admin, "/hub/properties/admin?hub=HQ")
		for _, name := range []string{"future_limit", "no_future_switch"} {
			if !strings.Contains(page, "<code><bdi>"+name+"</bdi></code>") {
				t.Errorf("the Admin Options page does not list %s", name)
			}
		}
		rec := h.submit(h.admin, "/hub/properties/admin?hub=HQ", "/hub/properties/admin", func(f url.Values) {
			f.Set("opt_no_offline", "1")
		})
		h.wantLocation(rec, "Admin Options of the server administrator", "/hub/properties/admin?hub=HQ&notice=hubopt.saved")
		h.wantDiff("GetHubAdminOptions after the server administrator's save", before, h.adminOpts(), map[string]uint32{"no_offline": 1})
		// Control: the server administrator's write is followed by a Flush,
		// so the absence of one below means something.
		if f := h.flushes(off); len(f) != 1 || f[0] != "saved after SetHubAdminOptions" {
			t.Errorf("Flushes after the server administrator's save: %v, want one after SetHubAdminOptions", f)
		}

		// The Virtual Hub Administrator sees "Take offline" disabled, with
		// the reason; the server would refuse it anyway.
		off = h.log.mark()
		page = h.get(h.hubAdmin, "/hub/properties?hub=HQ")
		if !strings.Contains(page, `disabled aria-describedby="online-block">`+template.HTMLEscapeString(catalogText(t, "hubs.go_offline"))) {
			t.Error("the offline button is not disabled for the Virtual Hub Administrator")
		}
		if !strings.Contains(page, template.HTMLEscapeString(catalogText(t, "hub.blocked_by", "no_offline"))) {
			t.Error("the General tab does not name no_offline")
		}
		if _, err := h.api.SetHubOnline(h.ctx(), h.hubCred(), rpcapi.SetHubOnline{HubName: hqName, Online: false}); apiCode(err) != 52 {
			t.Errorf("SetHubOnline offline by the Virtual Hub Administrator with no_offline: err = %v, want 52", err)
		}
		if !h.getHub().Online {
			t.Error("HQ went offline")
		}

		// allow_hub_admin_change_option = 0: read only, and the server
		// refuses the write.
		page = h.get(h.hubAdmin, "/hub/properties/admin?hub=HQ")
		if strings.Contains(page, `action="/hub/properties/admin"`) || !strings.Contains(page, template.HTMLEscapeString(catalogText(t, "hubopt.readonly"))) {
			t.Error("the Admin Options are not read only for the Virtual Hub Administrator")
		}
		csrf := h.hubAdmin.csrf("/hub/properties?hub=HQ")
		if rec := h.hubAdmin.do("POST", "/hub/properties/admin", url.Values{"csrf": {csrf}, "hub": {hqName}, "opt_max_users": {"5"}}); rec.Code != http.StatusForbidden {
			t.Errorf("POST Admin Options by the Virtual Hub Administrator: %s; want 403", brief(rec))
		}
		list, err := h.api.GetHubAdminOptions(h.ctx(), h.hubCred(), rpcapi.RpcAdminOption{HubName: hqName})
		if err != nil {
			t.Fatalf("GetHubAdminOptions by the Virtual Hub Administrator: %v", err)
		}
		if _, err := h.api.SetHubAdminOptions(h.ctx(), h.hubCred(), rpcapi.RpcAdminOption{HubName: hqName, AdminOptionList: list.AdminOptionList}); apiCode(err) != 52 {
			t.Errorf("SetHubAdminOptions by the Virtual Hub Administrator without %s: err = %v, want 52", adminOptionsRightName, err)
		}

		// allow_hub_admin_change_option = 1: the Virtual Hub Administrator
		// saves the whole list, the unknown options included.
		h.setAdminOpts(map[string]uint32{adminOptionsRightName: 1})
		before = h.adminOpts()
		rec = h.submit(h.hubAdmin, "/hub/properties/admin?hub=HQ", "/hub/properties/admin", func(f url.Values) {
			f.Set("opt_max_users", "10")
		})
		h.wantLocation(rec, "Admin Options of the Virtual Hub Administrator", "/hub/properties/admin?hub=HQ&notice=hubopt.saved")
		after := h.adminOpts()
		h.wantDiff("GetHubAdminOptions after the Virtual Hub Administrator's save", before, after, map[string]uint32{"max_users": 10})
		if after["future_limit"] != 7 || after["no_future_switch"] != 1 || after["no_offline"] != 1 {
			t.Errorf("after the Virtual Hub Administrator's save: future_limit %d, no_future_switch %d, no_offline %d; want 7, 1, 1", after["future_limit"], after["no_future_switch"], after["no_offline"])
		}
		h.wantAudit(off, "hub_admin_options_saved", "hub_admin", hqName, "ok")
		h.noFlush(off, "the Virtual Hub Administrator's Admin Options")

		// Extended Options: a Set with one option leaves the others alone.
		beforeExt := h.extOpts()
		if beforeExt["NoMacAddressLog"] != 1 {
			t.Fatalf("NoMacAddressLog = %d, want the default 1", beforeExt["NoMacAddressLog"])
		}
		if _, err := h.api.SetHubExtOptions(h.ctx(), h.cred, rpcapi.RpcAdminOption{HubName: hqName, AdminOptionList: []rpcapi.AdminOption{{Name: "NoMacAddressLog", Value: 0}}}); err != nil {
			t.Fatalf("SetHubExtOptions: %v", err)
		}
		h.wantDiff("GetHubExtOptions after a Set with one option", beforeExt, h.extOpts(), map[string]uint32{"NoMacAddressLog": 0})

		// deny_hub_admin_change_ext_option = 1: read only, and the server
		// refuses the write.
		h.setAdminOpts(map[string]uint32{"deny_hub_admin_change_ext_option": 1})
		page = h.get(h.hubAdmin, "/hub/properties/ext?hub=HQ")
		if strings.Contains(page, `action="/hub/properties/ext"`) || !strings.Contains(page, template.HTMLEscapeString(catalogText(t, "hubext.readonly"))) {
			t.Error("the Extended Options are not read only for the Virtual Hub Administrator")
		}
		if _, err := h.api.SetHubExtOptions(h.ctx(), h.hubCred(), rpcapi.RpcAdminOption{HubName: hqName, AdminOptionList: []rpcapi.AdminOption{{Name: "FilterIPv4", Value: 1}}}); apiCode(err) != 52 {
			t.Errorf("SetHubExtOptions by the Virtual Hub Administrator with deny_hub_admin_change_ext_option: err = %v, want 52", err)
		}
		if got := h.extOpts()["FilterIPv4"]; got != 0 {
			t.Errorf("FilterIPv4 = %d after the refused write", got)
		}
		h.setAdminOpts(map[string]uint32{"deny_hub_admin_change_ext_option": 0})

		// no_cascade = 1: every write of a Cascade Connection gets 52. A
		// cascade made while it is 0 shows that the refusal is the option's.
		link := rpcapi.CreateLink{HubName_Ex: hqName, AccountName: "probe", Hostname: "127.0.0.1", Port: 443, HubName: "DEFAULT", AuthType: rpcapi.ClientAuthTypeAnonymous}
		if _, err := h.api.CreateLink(h.ctx(), h.hubCred(), link); err != nil {
			t.Fatalf("CreateLink by the Virtual Hub Administrator without no_cascade: %v", err)
		}
		h.setAdminOpts(map[string]uint32{"no_cascade": 1})
		link.AccountName = "probe2"
		if _, err := h.api.CreateLink(h.ctx(), h.hubCred(), link); apiCode(err) != 52 {
			t.Errorf("CreateLink by the Virtual Hub Administrator with no_cascade: err = %v, want 52", err)
		}
		if _, err := h.api.DeleteLink(h.ctx(), h.hubCred(), rpcapi.Link{HubName: hqName, AccountName: "probe"}); apiCode(err) != 52 {
			t.Errorf("DeleteLink by the Virtual Hub Administrator with no_cascade: err = %v, want 52", err)
		}
		h.setAdminOpts(map[string]uint32{"no_cascade": 0})
		if _, err := h.api.DeleteLink(h.ctx(), h.cred, rpcapi.Link{HubName: hqName, AccountName: "probe"}); err != nil {
			t.Errorf("DeleteLink: %v", err)
		}
	})

	t.Run("password", func(t *testing.T) {
		h := root.at(t)
		h.needHubAdmin()
		off := h.log.mark()
		page := h.get(h.hubAdmin, "/hub/properties?hub=HQ")
		if strings.Contains(page, `name="confirm"`) {
			t.Error("the Virtual Hub Administrator is asked the server administrator's confirmation")
		}
		rec := h.submit(h.hubAdmin, "/hub/properties?hub=HQ", "/hub/password", func(f url.Values) {
			f.Set("password", secondPassword)
			f.Set("password2", secondPassword)
		})
		h.wantLocation(rec, "own password", "/hub/properties?hub=HQ&notice=hub.password_changed")
		h.st.hubPassword = secondPassword
		// The session goes on with the new password.
		h.get(h.hubAdmin, "/hub/properties?hub=HQ&notice=hub.password_changed")
		h.get(h.hubAdmin, "/hub/status?hub=HQ")

		if _, err := h.api.Test(h.ctx(), rpc.Credential{Username: hqName, Password: firstPassword}, rpcapi.Test{}); !errors.Is(err, rpc.ErrUnauthorized) {
			t.Errorf("the old password with the API: err = %v, want ErrUnauthorized", err)
		}
		old := h.hubAdmin.fresh()
		rec = old.loginHub(hqName, firstPassword)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), template.HTMLEscapeString(catalogText(t, "login.failed"))) {
			t.Errorf("sign in with the old password: %s; want the login page with login.failed", brief(rec))
		}
		h.wantLocation(h.hubAdmin.fresh().loginHub(hqName, secondPassword), "sign in with the new password", "/hub/status?hub=HQ")

		// R1, the password save of the Virtual Hub Administrator.
		if got := h.getHub(); got.DefaultGateway != leftoverGateway || got.DefaultSubnet != leftoverSubnet {
			t.Errorf("GetHub after the password save: DefaultGateway %#x, DefaultSubnet %#x; want the leftovers", got.DefaultGateway, got.DefaultSubnet)
		}
		h.wantAudit(off, "hub_password_changed", "hub_admin", hqName, "ok")
		h.noFlush(off, "the Virtual Hub Administrator's password")
	})

	t.Run("forbidden", func(t *testing.T) {
		h := root.at(t)
		h.needHubAdmin()
		// HQ in another case is not another Hub.
		h.get(h.hubAdmin, "/hub/properties?hub=hq")
		csrf := h.hubAdmin.csrf("/hub/properties?hub=HQ")
		sent := h.proxy.settled(t)
		for _, c := range []struct {
			method, path string
			form         url.Values
		}{
			{"GET", "/hub/status?hub=" + otherHub, nil},
			{"GET", "/hub/properties?hub=other", nil},
			{"GET", "/hub/properties/admin?hub=" + otherHub, nil},
			{"POST", "/hub/settings", url.Values{"csrf": {csrf}, "hub": {otherHub}, "max_sessions": {"1"}}},
			{"POST", "/hub/properties/message", url.Values{"csrf": {csrf}, "hub": {otherHub}, "message": {"x"}, "action": {""}}},
			{"GET", "/cascades?hub=" + otherHub, nil},
			{"GET", "/server/listeners", nil},
			{"GET", "/hubs", nil},
		} {
			if rec := h.hubAdmin.do(c.method, c.path, c.form); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s: %s; want 403", c.method, c.path, brief(rec))
			}
		}
		if now := h.proxy.settled(t); now != sent {
			t.Errorf("the refused requests sent %d bytes to the server, want none", now-sent)
		}
		// Control: a page the Virtual Hub Administrator may see moves the
		// count.
		h.get(h.hubAdmin, "/hub/status?hub=HQ")
		if h.proxy.settled(t) == sent {
			t.Error("the byte count did not move for an allowed page: it proves nothing")
		}
		got, err := h.api.GetHub(h.ctx(), h.cred, rpcapi.CreateHub{HubName: otherHub})
		if err != nil {
			t.Fatalf("GetHub %s: %v", otherHub, err)
		}
		if got.MaxSession != 0 {
			t.Errorf("%s has MaxSession %d", otherHub, got.MaxSession)
		}
		if msg, err := h.api.GetHubMsg(h.ctx(), h.cred, rpcapi.Msg{HubName: otherHub}); err != nil || len(msg.Msg) != 0 {
			t.Errorf("GetHubMsg %s: %d bytes, %v; want none", otherHub, len(msg.Msg), err)
		}
	})

	t.Run("server_password", func(t *testing.T) {
		h := root.at(t)
		h.needHubAdmin()
		off := h.log.mark()
		// R1, the password save of the server administrator.
		rec := h.submit(h.admin, "/hub/properties?hub=HQ", "/hub/password", func(f url.Values) {
			f.Set("password", thirdPassword)
			f.Set("password2", thirdPassword)
			f.Set("confirm", "yes")
		})
		h.wantLocation(rec, "password by the server administrator", "/hub/properties?hub=HQ&notice=hub.password_changed")
		if got := h.getHub(); got.DefaultGateway != leftoverGateway || got.DefaultSubnet != leftoverSubnet {
			t.Errorf("GetHub after the server administrator's password save: DefaultGateway %#x, DefaultSubnet %#x; want the leftovers", got.DefaultGateway, got.DefaultSubnet)
		}
		// The Virtual Hub Administrator's next request ends their session.
		rec = h.hubAdmin.do("GET", "/hub/status?hub=HQ", nil)
		if rec.Code == http.StatusOK {
			t.Errorf("the Virtual Hub Administrator's page after the password change: %s; want the session ended", brief(rec))
		}
		if _, ok := h.hubAdmin.cookies[web.SessionCookie]; ok {
			t.Error("the Virtual Hub Administrator's session cookie is still there")
		}
		h.wantAudit(off, "session_expired_unauthorized", "hub_admin", hqName, "unauthorized")
		h.st.hubPassword = thirdPassword
		h.wantLocation(h.hubAdmin.loginHub(hqName, thirdPassword), "sign in with the server administrator's password", "/hub/status?hub=HQ")
	})

	t.Run("persistence", func(t *testing.T) {
		h := root.at(t)
		msg := "Messaggio dell'amministratore del server"
		rec := h.submit(h.admin, "/hub/properties/message?hub=HQ", "/hub/properties/message", func(f url.Values) {
			f.Set("message", msg)
		})
		h.wantLocation(rec, "message by the server administrator", "/hub/properties/message?hub=HQ&notice=hubmsg.saved")
		CrashVPNServer(t, srv)
		if got := h.hubMsg(); string(got) != msg {
			t.Errorf("GetHubMsg after the crash = % x, want the message", got)
		}
	})

	for _, secret := range []string{firstPassword, secondPassword, thirdPassword} {
		noSecret(t, "the panel's log", log.String(), secret)
	}
}

// adminOptionsRightName is the Admin Option that lets the Virtual Hub
// Administrator change the Admin Options.
const adminOptionsRightName = "allow_hub_admin_change_option"
