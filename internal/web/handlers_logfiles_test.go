// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

var (
	day14 = time.Date(2026, 12, 14, 23, 59, 0, 0, time.UTC)
	day15 = time.Date(2026, 12, 15, 13, 58, 30, 0, time.UTC)
)

func TestLogFileHelpers(t *testing.T) {
	for path, want := range map[string]bool{
		"security_log/HQ/a.log":     true,
		"packet_log/hq/a.log":       true,
		"security_log/HQ2/a.log":    false,
		"server_log/a.log":          false,
		"security_log/HQ/sub/a.log": false,
		"security_log/HQ":           false,
		"other_log/HQ/a.log":        false,
	} {
		if got := hubLogFile(path, "HQ"); got != want {
			t.Errorf("hubLogFile(%q, HQ) = %v, want %v", path, got, want)
		}
	}
	item := func(path string, size uint32, at time.Time) rpcapi.EnumLogFileItem {
		return rpcapi.EnumLogFileItem{FilePath: path, FileSize: size, UpdatedTime: rpcapi.Time{Time: at}}
	}
	items := []rpcapi.EnumLogFileItem{
		item("packet_log/HQ/tcp_20261214.log", 1900000, day14),
		item("server_log/vpn_20261215.log", 11574, day15),
		item("security_log/HQ/sec_20261215.log", 76, day15),
		item("security_log/HQ2/x.log", 1, day15),
	}
	if got := filterLogFiles(items, ""); len(got) != 4 {
		t.Errorf("no hub: %d items", len(got))
	}
	if got := filterLogFiles(items, "hq"); len(got) != 2 {
		t.Errorf("hq: %v", got)
	}
	href := func(p string) string { return "/d?file=" + p }
	rows := logFileRows(items[:3], "", href)
	var order []string
	for _, r := range rows {
		order = append(order, r.Path)
	}
	want := []string{"security_log/HQ/sec_20261215.log", "server_log/vpn_20261215.log", "packet_log/HQ/tcp_20261214.log"}
	if !slices.Equal(order, want) {
		t.Errorf("order %v, want %v", order, want)
	}
	if rows[1].SizeText() != "11.3 KiB" || rows[1].Href != "/d?file=server_log/vpn_20261215.log" {
		t.Errorf("row %+v %s", rows[1], rows[1].SizeText())
	}
	rows = logFileRows(items, " SEC_ ", href)
	if len(rows) != 1 || rows[0].Path != "security_log/HQ/sec_20261215.log" {
		t.Errorf("search: %+v", rows)
	}
	if !(logFileRow{Size: logFileTooBig}).TooBig() || (logFileRow{Size: logFileTooBig - 1}).TooBig() {
		t.Error("TooBig")
	}
	if got := serverLogDownloadURL("server_log/a b&c.log"); got != "/server/log/download?file=server_log%2Fa+b%26c.log" {
		t.Errorf("serverLogDownloadURL %q", got)
	}
	if got := hubLogDownloadURL("Sala è&1", "security_log/Sala è&1/a.log"); !strings.HasPrefix(got, "/hub/logfiles/download?hub=Sala+%C3%A8%261&file=") {
		t.Errorf("hubLogDownloadURL %q", got)
	}
}

// fileLogs are the log files of the tests.
func fileLogs() []rpctest.FakeLogFile {
	return []rpctest.FakeLogFile{
		{Path: "server_log/vpn_20261215.log", Data: make([]byte, 11574), Updated: day15},
		{Path: "security_log/HQ/sec_20261215.log", Data: make([]byte, 76), Updated: day15},
		{Path: "packet_log/HQ/tcp_20261214.log", Data: make([]byte, 1900), Updated: day14},
		{Path: "security_log/hq/b.log", Data: []byte("b"), Updated: day14},
		{Path: "security_log/HQ2/other.log", Data: []byte("o"), Updated: day14},
		{Path: "security_log/HQ/sub/deep.log", Data: []byte("d"), Updated: day14},
	}
}

// logRows are the paths shown in the table of body, in order.
func logRows(body string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`<td><bdi class="mono">([^<]*)</bdi></td>`).FindAllStringSubmatch(body, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

func TestServerLogPage(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetLogFiles(fileLogs()...)
	r := server.get("/server/log")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("logfiles.intro"), e.tr("logfiles.col_name"), e.tr("logfiles.col_size"), e.tr("logfiles.col_updated"),
		"11.3 KiB", "2026-12-15 13:58:30 UTC", e.tr("logfiles.count_all", 6))
	nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
	if strings.Count(nav, "<a ") != 2 || !strings.Contains(nav, `href="/server/log" aria-current="page">`+e.tr("serverlog.tab_files")) ||
		!strings.Contains(nav, `href="/server/log/syslog">`+e.tr("serverlog.tab_syslog")) {
		t.Errorf("tabs:\n%s", nav)
	}
	if !strings.Contains(body, `aria-current="page">`+`<svg`) || !strings.Contains(body, `href="/server/log"`) {
		t.Error("menu item not current")
	}
	rows := logRows(body)
	want := []string{"security_log/HQ/sec_20261215.log", "server_log/vpn_20261215.log", "packet_log/HQ/tcp_20261214.log",
		"security_log/HQ/sub/deep.log", "security_log/HQ2/other.log", "security_log/hq/b.log"}
	if !slices.Equal(rows, want) {
		t.Errorf("rows %v, want %v", rows, want)
	}
	if !strings.Contains(body, `href="`+serverLogDownloadURL("server_log/vpn_20261215.log")+`"`) {
		t.Error("no download link")
	}
	if strings.Contains(body, e.tr("logfiles.too_big")) {
		t.Error("too big text without a big file")
	}
	// The search narrows the list and says how many of how many.
	r = server.get("/server/log?q=+SEC_+")
	body = r.Body.String()
	if got := logRows(body); len(got) != 1 {
		t.Errorf("search rows %v", got)
	}
	wantBody(t, r, e.tr("logfiles.count", 1, 6))
	if !strings.Contains(body, `maxlength="255"`) || !strings.Contains(body, `name="q"`) || strings.Contains(body, `name="hub"`) {
		t.Errorf("search form:\n%s", body)
	}
	if r := server.get("/server/log?q=" + strings.Repeat("a", 256)); r.Code != http.StatusBadRequest {
		t.Errorf("long query: code %d", r.Code)
	}
	r = server.get("/server/log?q=nothing")
	wantBody(t, r, e.tr("logfiles.no_match"))
	// Nothing in the list.
	e.fake.SetLogFiles()
	r = server.get("/server/log")
	wantBody(t, r, e.tr("logfiles.empty"))
	if strings.Contains(r.Body.String(), "<table") {
		t.Error("a table with no files")
	}
	// A file of 4 GiB or more has no download link.
	e.fake.SetLogFiles(rpctest.FakeLogFile{Path: "server_log/big.log", Size: 4294967295, Updated: day15})
	r = server.get("/server/log")
	wantBody(t, r, "server_log/big.log", e.tr("logfiles.too_big"), `<td class="num nowrap">`+e.tr("logfiles.size_too_big")+`</td>`)
	if strings.Contains(r.Body.String(), "4.0 GiB") {
		t.Error("the size of a file of 4 GiB or more is written as a number")
	}
	if strings.Contains(r.Body.String(), "/server/log/download") {
		t.Error("download link of a file too big")
	}
	// The Virtual Hub Administrator has no such page.
	if r := hub.get("/server/log"); r.Code != http.StatusForbidden {
		t.Errorf("hub admin: code %d", r.Code)
	}
}

func TestServerLogController(t *testing.T) {
	e, server, _ := propsEnv(t)
	e.fake.SetLogFiles(fileLogs()...)
	e.fake.SetServerType(rpcapi.ServerTypeFarmController)
	r := server.get("/server/log")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("logfiles.controller"))
	if strings.Contains(r.Body.String(), "<table") {
		t.Error("a table on a controller")
	}
}

func TestHubLogFilesPage(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetLogFiles(fileLogs()...)
	r := server.get("/hub/logfiles?hub=HQ")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	want := []string{"security_log/HQ/sec_20261215.log", "packet_log/HQ/tcp_20261214.log", "security_log/hq/b.log"}
	if rows := logRows(body); !slices.Equal(rows, want) {
		t.Errorf("rows %v, want %v", rows, want)
	}
	wantBody(t, r, e.tr("logfiles.intro_hub"), e.tr("logfiles.count_all", 3))
	if strings.Contains(body, `<nav class="tabs"`) {
		t.Error("tabs on the page of a Hub")
	}
	if !strings.Contains(body, `href="/hub/logfiles?hub=HQ" aria-current="page"`) {
		t.Error("menu item not current")
	}
	for _, p := range want {
		if !strings.Contains(body, `href="`+html.EscapeString(hubLogDownloadURL("HQ", p))+`"`) {
			t.Errorf("no download link of %s", p)
		}
	}
	if !strings.Contains(body, `name="hub" value="HQ"`) {
		t.Error("search form without the Hub")
	}
	wantBody(t, server.get("/hub/logfiles?hub=HQ&q=B.LOG"), e.tr("logfiles.count", 1, 3))
	// The Virtual Hub Administrator sees the same.
	r = hub.get("/hub/logfiles?hub=HQ")
	if r.Code != http.StatusOK {
		t.Fatalf("hub admin: code %d", r.Code)
	}
	// The server lists only the exact spelling of the Hub to its administrator.
	if rows := logRows(r.Body.String()); !slices.Equal(rows, want[:2]) {
		t.Errorf("hub admin rows %v, want %v", rows, want[:2])
	}
	wantBody(t, r, e.tr("logfiles.intro_hub"))
	// A Hub that is not there.
	if r := server.get("/hub/logfiles?hub=GHOST"); r.Code != http.StatusNotFound {
		t.Errorf("GHOST: code %d", r.Code)
	}
	if r := hub.get("/hub/logfiles?hub=Branch"); r.Code != http.StatusForbidden {
		t.Errorf("another Hub: code %d", r.Code)
	}
}

func TestHubLogFilesDenied(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetLogFiles(fileLogs()...)
	e.fake.SetHubAdminOption("HQ", "no_read_log_file", 1)
	before := e.fake.MethodCount("EnumLogFile")
	r := hub.get("/hub/logfiles?hub=HQ")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("logfiles.denied", optNoReadLogFile))
	if strings.Contains(r.Body.String(), "<table") {
		t.Error("a table for a denied Hub Administrator")
	}
	if n := e.fake.MethodCount("EnumLogFile"); n != before {
		t.Errorf("%d EnumLogFile calls", n-before)
	}
	// The Server Administrator is not bound by the option.
	r = server.get("/hub/logfiles?hub=HQ")
	if rows := logRows(r.Body.String()); len(rows) != 3 {
		t.Errorf("server admin rows %v", rows)
	}
	// The option set after the Admin Options were read: the server answers 52.
	e.fake.SetHubAdminOption("HQ", "no_read_log_file", 0)
	e.fake.RefuseOnce("EnumLogFile", 52)
	r = hub.get("/hub/logfiles?hub=HQ")
	if r.Code != http.StatusOK {
		t.Fatalf("52: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("logfiles.denied", optNoReadLogFile))
}

func TestHubLogFilesLinkEncoding(t *testing.T) {
	e := hubAdminEnv(t)
	const name = "Sala è&1"
	e.fake.SetHubs("HQ", name)
	path := "security_log/" + name + "/a b&c.log"
	e.fake.SetLogFiles(rpctest.FakeLogFile{Path: path, Data: []byte("x"), Updated: day15})
	b := e.browser()
	b.mustLogin(adminPassword)
	r := b.get(hubURL("/hub/logfiles", name))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	m := regexp.MustCompile(`href="(/hub/logfiles/download\?[^"]*)"`).FindStringSubmatch(r.Body.String())
	if m == nil {
		t.Fatalf("no download link\n%s", r.Body.String())
	}
	u, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/hub/logfiles/download" || u.Query().Get("hub") != name || u.Query().Get("file") != path {
		t.Errorf("link %q: hub %q file %q", m[1], u.Query().Get("hub"), u.Query().Get("file"))
	}
}

func TestLogContentDisposition(t *testing.T) {
	for path, want := range map[string]string{
		"security_log/HQ/sec_20261215.log": `attachment; filename="security_log_HQ_sec_20261215.log"`,
		"security_log/Sala è&1/sec_1.log":  `attachment; filename="security_log_Sala___1_sec_1.log"; filename*=UTF-8''security_log_Sala%20%C3%A8%261_sec_1.log`,
	} {
		if got := logContentDisposition(path); got != want {
			t.Errorf("logContentDisposition(%q) = %q, want %q", path, got, want)
		}
	}
}

// logData is n bytes of log text, so that a piece out of place shows.
func logData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a' + byte(i%23)
		if i%80 == 79 {
			b[i] = '\n'
		}
	}
	return b
}

// logDownloads are the logfile_downloaded lines of the audit.
func logDownloads(e *env) []string {
	var out []string
	for _, l := range strings.Split(e.audit.String(), "\n") {
		if strings.Contains(l, `"action":"logfile_downloaded"`) {
			out = append(out, l)
		}
	}
	return out
}

// request is a GET of target with the browser's cookies.
func (b *browser) request(target string) *http.Request {
	req := httptest.NewRequest("GET", target, nil)
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	return req
}

// serveAborted serves req into w and reports whether the handler aborted the
// response with http.ErrAbortHandler, as net/http lets it.
func serveAborted(e *env, w http.ResponseWriter, req *http.Request) (aborted bool) {
	defer func() {
		if v := recover(); v != nil {
			if v != http.ErrAbortHandler {
				panic(v)
			}
			aborted = true
		}
	}()
	e.srv.ServeHTTP(w, req)
	return false
}

const bigLogSize = 2026316 // four pieces: 3 × 655360 + 60236

func TestLogDownload(t *testing.T) {
	e, server, hub := propsEnv(t)
	data := logData(bigLogSize)
	const path = "server_log/vpn_20261215.log"
	files := append(fileLogs()[1:], rpctest.FakeLogFile{Path: path, Data: data, Updated: day15})
	e.fake.SetLogFiles(files...)
	reads := func() int { return e.fake.MethodCount("ReadLogFile") }

	t.Run("whole", func(t *testing.T) {
		before := reads()
		r := server.get(serverLogDownloadURL(path))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		if !bytes.Equal(r.Body.Bytes(), data) {
			t.Errorf("body of %d bytes differs", r.Body.Len())
		}
		for k, v := range map[string]string{
			"Content-Type":           "text/plain; charset=utf-8",
			"Content-Length":         "2026316",
			"Cache-Control":          "no-store",
			"X-Content-Type-Options": "nosniff",
			"Content-Disposition":    `attachment; filename="server_log_vpn_20261215.log"`,
		} {
			if got := r.Header().Get(k); got != v {
				t.Errorf("%s: %q, want %q", k, got, v)
			}
		}
		if n := reads() - before; n != 4 {
			t.Errorf("%d ReadLogFile calls", n)
		}
		if !auditLine(e, `"action":"logfile_downloaded"`, `"role":"`+roleServerAdmin+`"`, `"object":"`+path+`"`, `"method":"ReadLogFile"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		for _, l := range logDownloads(e) {
			if strings.Contains(l, `"hub"`) || strings.Contains(l, `"detail"`) {
				t.Errorf("audit line %s", l)
			}
		}
	})

	t.Run("grows", func(t *testing.T) { // Review Focus 1
		const p = "server_log/grow.log"
		old := logData(1000000)
		e.fake.SetLogFiles(rpctest.FakeLogFile{Path: p, Data: old, Updated: day15})
		grown := append(slices.Clone(old), bytes.Repeat([]byte("Z"), 900000)...)
		e.fake.ChangeLogFileAfter(p, 1, grown)
		r := server.get(serverLogDownloadURL(p))
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		if !bytes.Equal(r.Body.Bytes(), grown[:1000000]) || r.Header().Get("Content-Length") != "1000000" {
			t.Errorf("body %d bytes, Content-Length %s", r.Body.Len(), r.Header().Get("Content-Length"))
		}
	})

	t.Run("deleted after the first piece", func(t *testing.T) {
		for _, c := range []struct {
			name, path, target string
			b                  *browser
		}{
			{"server admin", "server_log/gone.log", serverLogDownloadURL("server_log/gone.log"), server},
			{"hub admin", "security_log/HQ/gone.log", hubLogDownloadURL("HQ", "security_log/HQ/gone.log"), hub},
		} {
			t.Run(c.name, func(t *testing.T) {
				e.fake.SetLogFiles(rpctest.FakeLogFile{Path: c.path, Data: logData(1000000), Updated: day15})
				e.fake.ChangeLogFileAfter(c.path, 1, nil)
				n := len(logDownloads(e))
				rec := httptest.NewRecorder()
				if !serveAborted(e, rec, c.b.request(c.target)) {
					t.Fatalf("not aborted: code %d, %d bytes", rec.Code, rec.Body.Len())
				}
				if got := logDownloads(e)[n:]; len(got) != 1 || !strings.Contains(got[0], `"result":"failed"`) || !strings.Contains(got[0], `"object":"`+c.path+`"`) {
					t.Errorf("audit %q", got)
				}
			})
		}
	})

	t.Run("deleted before the first piece", func(t *testing.T) {
		e.fake.SetLogFiles(files...)
		for name, prime := range map[string]func(){
			"29":        func() { e.fake.RefuseOnce("ReadLogFile", 29) },
			"no buffer": func() { e.fake.ReplyOnce("ReadLogFile", rpcapi.ReadLogFile{}) },
		} {
			prime()
			n := len(logDownloads(e))
			r := server.get(serverLogDownloadURL(path))
			if r.Code != http.StatusNotFound {
				t.Errorf("%s: code %d", name, r.Code)
			}
			wantBody(t, r, e.tr("logfiles.gone"), `href="/server/log"`)
			if got := logDownloads(e)[n:]; len(got) != 1 || !strings.Contains(got[0], `"result":"refused"`) {
				t.Errorf("%s: audit %q", name, got)
			}
		}
	})

	t.Run("not in the list", func(t *testing.T) {
		e.fake.SetLogFiles(files...)
		before := reads()
		for _, p := range []string{"../vpn_server.config", "server_log/x.log", "SERVER_LOG/vpn_20261215.log"} {
			r := server.get(serverLogDownloadURL(p))
			if r.Code != http.StatusNotFound {
				t.Errorf("%s: code %d", p, r.Code)
			}
			wantBody(t, r, e.tr("logfiles.gone"), `href="/server/log"`)
		}
		for _, target := range []string{"/server/log/download", "/server/log/download?file=", "/server/log/download?file=" + url.QueryEscape(path) + "&file=" + url.QueryEscape(path)} {
			if r := server.get(target); r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d", target, r.Code)
			}
		}
		if n := reads() - before; n != 0 {
			t.Errorf("%d ReadLogFile calls", n)
		}
	})

	t.Run("too big", func(t *testing.T) {
		e.fake.SetLogFiles(rpctest.FakeLogFile{Path: "server_log/big.log", Size: 4294967295, Updated: day15})
		before := reads()
		r := server.get(serverLogDownloadURL("server_log/big.log"))
		if r.Code != http.StatusConflict {
			t.Errorf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("logfiles.too_big"))
		if n := reads() - before; n != 0 {
			t.Errorf("%d ReadLogFile calls", n)
		}
	})

	t.Run("page of a Hub", func(t *testing.T) { // Review Focus 2
		e.fake.SetLogFiles(fileLogs()...)
		r := server.get(hubLogDownloadURL("HQ", "security_log/HQ2/other.log"))
		if r.Code != http.StatusNotFound {
			t.Errorf("HQ2: code %d", r.Code)
		}
		wantBody(t, r, e.tr("logfiles.gone"), `href="/hub/logfiles?hub=HQ"`)
		if r := server.get(hubLogDownloadURL("HQ", "security_log/HQ/sub/deep.log")); r.Code != http.StatusNotFound {
			t.Errorf("HQ/sub: code %d", r.Code)
		}
		if r := server.get(hubLogDownloadURL("HQ", "server_log/vpn_20261215.log")); r.Code != http.StatusNotFound {
			t.Errorf("server_log: code %d", r.Code)
		}
		r = server.get(hubLogDownloadURL("HQ", "security_log/hq/b.log"))
		if r.Code != http.StatusOK || r.Body.String() != "b" {
			t.Errorf("hq: code %d body %q", r.Code, r.Body.String())
		}
		if !auditLine(e, `"action":"logfile_downloaded"`, `"role":"`+roleServerAdmin+`"`, `"hub":"HQ"`, `"object":"security_log/hq/b.log"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		if r := server.get("/hub/logfiles/download?hub=GHOST&file=x"); r.Code != http.StatusNotFound {
			t.Errorf("GHOST: code %d", r.Code)
		}
		if r := server.get("/hub/logfiles/download?hub=HQ"); r.Code != http.StatusBadRequest {
			t.Errorf("no file: code %d", r.Code)
		}
	})

	t.Run("hub admin", func(t *testing.T) {
		e.fake.SetLogFiles(fileLogs()...)
		const own = "security_log/HQ/sec_20261215.log"
		r := hub.get(hubLogDownloadURL("HQ", own))
		if r.Code != http.StatusOK || r.Body.Len() != 76 {
			t.Errorf("own file: code %d, %d bytes", r.Code, r.Body.Len())
		}
		if !auditLine(e, `"action":"logfile_downloaded"`, `"role":"`+roleHubAdmin+`"`, `"hub":"HQ"`, `"object":"`+own+`"`, `"method":"ReadLogFile"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
		if r := hub.get(hubLogDownloadURL("HQ", "server_log/vpn_20261215.log")); r.Code != http.StatusNotFound {
			t.Errorf("server_log: code %d", r.Code)
		}
		if r := hub.get(hubLogDownloadURL("Branch", "security_log/Branch/a.log")); r.Code != http.StatusForbidden {
			t.Errorf("another Hub: code %d", r.Code)
		}
		// no_read_log_file: denied without asking the server.
		e.fake.SetHubAdminOption("HQ", "no_read_log_file", 1)
		before := e.fake.MethodCount("EnumLogFile")
		r = hub.get(hubLogDownloadURL("HQ", own))
		if r.Code != http.StatusForbidden {
			t.Errorf("no_read_log_file: code %d", r.Code)
		}
		wantBody(t, r, e.tr("logfiles.denied", optNoReadLogFile))
		if n := e.fake.MethodCount("EnumLogFile") - before; n != 0 {
			t.Errorf("%d EnumLogFile calls", n)
		}
		// The server says 52, to the list or to the first piece.
		e.fake.SetHubAdminOption("HQ", "no_read_log_file", 0)
		for _, method := range []string{"EnumLogFile", "ReadLogFile"} {
			e.fake.RefuseOnce(method, 52)
			n := len(logDownloads(e))
			r = hub.get(hubLogDownloadURL("HQ", own))
			if r.Code != http.StatusForbidden {
				t.Errorf("52 to %s: code %d", method, r.Code)
			}
			wantBody(t, r, e.tr("logfiles.denied", optNoReadLogFile))
			if got := logDownloads(e)[n:]; len(got) != 1 || !strings.Contains(got[0], `"result":"refused"`) || !strings.Contains(got[0], `"hub":"HQ"`) {
				t.Errorf("52 to %s: audit %q", method, got)
			}
		}
		// The Server Administrator is not bound by the option.
		e.fake.SetHubAdminOption("HQ", "no_read_log_file", 1)
		if r := server.get(hubLogDownloadURL("HQ", own)); r.Code != http.StatusOK {
			t.Errorf("server admin with no_read_log_file: code %d", r.Code)
		}
		e.fake.SetHubAdminOption("HQ", "no_read_log_file", 0)
	})

	t.Run("controller", func(t *testing.T) {
		e.fake.SetLogFiles(files...)
		e.fake.SetServerType(rpcapi.ServerTypeFarmController)
		defer e.fake.SetServerType(rpcapi.ServerTypeStandalone)
		r := server.get(serverLogDownloadURL(path))
		if r.Code != http.StatusConflict {
			t.Errorf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("logfiles.controller"))
	})

	t.Run("write deadline", func(t *testing.T) {
		e.fake.SetLogFiles(files...)
		w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		start := time.Now()
		if serveAborted(e, w, server.request(serverLogDownloadURL(path))) {
			t.Fatal("aborted")
		}
		end := time.Now()
		if w.Code != http.StatusOK || w.Body.Len() != bigLogSize {
			t.Fatalf("code %d, %d bytes", w.Code, w.Body.Len())
		}
		if len(w.deadlines) < 4 {
			t.Errorf("%d deadlines", len(w.deadlines))
		}
		for _, d := range w.deadlines {
			if d.Before(start.Add(logChunkWriteTimeout)) || d.After(end.Add(logChunkWriteTimeout)) {
				t.Errorf("deadline %v, not between %v and %v", d, start.Add(logChunkWriteTimeout), end.Add(logChunkWriteTimeout))
			}
		}
	})

	t.Run("gate free between pieces", func(t *testing.T) {
		e.fake.SetLogFiles(files...)
		w := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), blocked: make(chan struct{}), release: make(chan struct{})}
		served := make(chan bool)
		go func() { served <- serveAborted(e, w, server.request(serverLogDownloadURL(path))) }()
		select {
		case <-w.blocked:
		case <-time.After(10 * time.Second):
			t.Fatal("the download never wrote")
		}
		exclusive := make(chan error, 1)
		go func() {
			exclusive <- e.srv.exclusiveRPC(context.Background(), func(context.Context) error { return nil })
		}()
		select {
		case err := <-exclusive:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("exclusiveRPC waited for the download")
		}
		close(w.release)
		select {
		case aborted := <-served:
			if aborted {
				t.Fatal("aborted")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the download did not end")
		}
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), data) {
			t.Errorf("code %d, %d bytes", w.Code, w.Body.Len())
		}
	})

	t.Run("head", func(t *testing.T) {
		e.fake.SetLogFiles(files...)
		hubFile := "security_log/HQ/sec_20261215.log"
		for _, c := range []struct {
			name, target, disposition string
			length                    int
		}{
			{"server", serverLogDownloadURL(path), `attachment; filename="server_log_vpn_20261215.log"`, bigLogSize},
			{"hub", hubLogDownloadURL("HQ", hubFile), `attachment; filename="security_log_HQ_sec_20261215.log"`, 76},
		} {
			before, n := reads(), len(logDownloads(e))
			r := server.do("HEAD", c.target, nil, nil)
			if r.Code != http.StatusOK || r.Body.Len() != 0 {
				t.Errorf("%s: code %d, %d bytes", c.name, r.Code, r.Body.Len())
			}
			for k, v := range map[string]string{
				"Content-Type":           "text/plain; charset=utf-8",
				"Content-Length":         strconv.Itoa(c.length),
				"Cache-Control":          "no-store",
				"X-Content-Type-Options": "nosniff",
				"Content-Disposition":    c.disposition,
			} {
				if got := r.Header().Get(k); got != v {
					t.Errorf("%s: %s: %q, want %q", c.name, k, got, v)
				}
			}
			if got := reads() - before; got != 0 {
				t.Errorf("%s: %d ReadLogFile calls", c.name, got)
			}
			if got := logDownloads(e)[n:]; len(got) != 0 {
				t.Errorf("%s: audit %q", c.name, got)
			}
		}
		// A HEAD of a file that is not in the list is refused as a GET is.
		if r := server.do("HEAD", serverLogDownloadURL("server_log/x.log"), nil, nil); r.Code != http.StatusNotFound {
			t.Errorf("not in the list: code %d", r.Code)
		}
		// So is the file of 4 GiB or more.
		e.fake.SetLogFiles(rpctest.FakeLogFile{Path: "server_log/big.log", Size: 4294967295, Updated: day15})
		if r := server.do("HEAD", serverLogDownloadURL("server_log/big.log"), nil, nil); r.Code != http.StatusConflict {
			t.Errorf("too big: code %d", r.Code)
		}
	})

	t.Run("audit object bounded", func(t *testing.T) {
		e.fake.SetLogFiles(files...)
		long := strings.Repeat("è", 100*1024) // 200 KB of two-byte characters
		for _, target := range []string{
			"/server/log/download?file=" + url.QueryEscape(long),
			"/hub/logfiles/download?hub=HQ&file=" + url.QueryEscape(long),
		} {
			n := len(logDownloads(e))
			r := server.get(target)
			if r.Code != http.StatusNotFound {
				t.Fatalf("code %d", r.Code)
			}
			got := logDownloads(e)[n:]
			if len(got) != 1 || !strings.Contains(got[0], `"result":"refused"`) {
				t.Fatalf("audit %q", got)
			}
			var ev struct{ Object string }
			if err := json.Unmarshal([]byte(got[0]), &ev); err != nil {
				t.Fatal(err)
			}
			if len(ev.Object) > 255 || len(ev.Object) < 254 || !utf8.ValidString(ev.Object) || !strings.HasPrefix(long, ev.Object) {
				t.Errorf("object of %d bytes, valid %v", len(ev.Object), utf8.ValidString(ev.Object))
			}
		}
	})

	t.Run("server gone after the first piece", func(t *testing.T) { // the abort publishes the state
		e.fake.SetLogFiles(files...)
		defer func() {
			e.fake.Start()
			e.srv.ProbeOnce(context.Background())
		}()
		w := &hookWriter{ResponseRecorder: httptest.NewRecorder(), after: e.fake.StopAfter}
		if !serveAborted(e, w, server.request(serverLogDownloadURL(path))) {
			t.Fatal("not aborted")
		}
		if st, probed, _ := e.srv.snapshot(); !probed || st != softether.StateUnreachable {
			t.Errorf("state %v probed %v, want unreachable", st, probed)
		}
		if !auditLine(e, `"level":"ERROR"`, `"msg":"log file download interrupted"`, `"path":"`+path+`"`, `"sent":655360`, `"reason":"rpc error"`) {
			t.Errorf("ops log:\n%s", e.audit.String())
		}
	})

	t.Run("browser closes", func(t *testing.T) { // Review Focus 5
		e.fake.SetLogFiles(files...)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w := &cancelWriter{ResponseRecorder: httptest.NewRecorder(), cancel: cancel}
		before := reads()
		n := len(logDownloads(e))
		if !serveAborted(e, w, server.request(serverLogDownloadURL(path)).WithContext(ctx)) {
			t.Error("not aborted")
		}
		if got := reads() - before; got != 1 && got != 2 {
			t.Errorf("%d ReadLogFile calls", got)
		}
		if got := logDownloads(e)[n:]; len(got) != 1 || !strings.Contains(got[0], `"result":"failed"`) {
			t.Errorf("audit %q", got)
		}
	})
}

// TestLogDownloadEncoding downloads the file of a Hub whose name has
// characters to encode, from the link of the list. Review Focus 3.
func TestLogDownloadEncoding(t *testing.T) {
	e := hubAdminEnv(t)
	const name = "Sala è&1"
	e.fake.SetHubs("HQ", name)
	path := "security_log/" + name + "/sec_1.log"
	e.fake.SetLogFiles(rpctest.FakeLogFile{Path: path, Data: []byte("x\n"), Updated: day15})
	b := e.browser()
	b.mustLogin(adminPassword)
	r := b.get(hubURL("/hub/logfiles", name))
	m := regexp.MustCompile(`href="(/hub/logfiles/download\?[^"]*)"`).FindStringSubmatch(r.Body.String())
	if m == nil {
		t.Fatalf("no download link\n%s", r.Body.String())
	}
	r = b.get(html.UnescapeString(m[1]))
	if r.Code != http.StatusOK || r.Body.String() != "x\n" {
		t.Fatalf("code %d body %q", r.Code, r.Body.String())
	}
	if got := r.Header().Get("Content-Disposition"); got != logContentDisposition(path) {
		t.Errorf("Content-Disposition %q", got)
	}
	_, params, err := mime.ParseMediaType(r.Header().Get("Content-Disposition"))
	if err != nil || params["filename"] != "security_log_Sala è&1_sec_1.log" {
		t.Errorf("parsed %v %v", params, err)
	}
}

// deadlineRecorder records the write deadlines the handler sets.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *deadlineRecorder) SetWriteDeadline(d time.Time) error {
	w.deadlines = append(w.deadlines, d)
	return nil
}

// blockingWriter blocks the first Write until release is closed, saying so
// on blocked.
type blockingWriter struct {
	*httptest.ResponseRecorder
	blocked, release chan struct{}
	once             sync.Once
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		close(w.blocked)
		<-w.release
	})
	return w.ResponseRecorder.Write(p)
}

// hookWriter calls after("ReadLogFile") at its first Write: the fake server
// that stops after the piece just sent.
type hookWriter struct {
	*httptest.ResponseRecorder
	after func(method string)
	once  sync.Once
}

func (w *hookWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { w.after("ReadLogFile") })
	return w.ResponseRecorder.Write(p)
}

// cancelWriter cancels the request at its first Write: the browser that
// closes while the first piece is sent.
type cancelWriter struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (w *cancelWriter) Write(p []byte) (int, error) {
	w.cancel()
	return w.ResponseRecorder.Write(p)
}
