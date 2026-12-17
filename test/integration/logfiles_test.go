// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"os/exec"
	"path"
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
)

// oldLogName is the file the test writes into the server log directory of the
// container, and oldLogSize its size: over 1.9 MiB, so that the download takes
// four pieces of ReadLogFile (655360 bytes each).
const (
	oldLogName = "vpn_20200101.log"
	oldLogSize = 2026316
)

var logHrefRe = regexp.MustCompile(`href="([^"]*)"`)

// execStdin runs "eng exec -i name args..." with stdin as the standard input.
func execStdin(ctx context.Context, eng, name string, stdin []byte, args ...string) error {
	_, err := runStdin(ctx, eng, stdin, append([]string{"exec", "-i", name}, args...)...)
	return err
}

// downloadLink is the href of the "Download" link of the file p on page, as
// the browser would follow it.
func downloadLink(t *testing.T, page, p string) string {
	t.Helper()
	for _, m := range logHrefRe.FindAllStringSubmatch(page, -1) {
		href := html.UnescapeString(m[1])
		u, err := url.Parse(href)
		if err == nil && strings.HasSuffix(u.Path, "/download") && u.Query().Get("file") == p {
			return href
		}
	}
	t.Fatalf("no download link for %q on the page", p)
	return ""
}

// hasFile tells whether the table of page has the file p.
func hasFile(page, p string) bool {
	return strings.Contains(page, "<bdi class=\"mono\">"+html.EscapeString(p)+"</bdi>")
}

// TestRealLogFiles drives the Log page of the server and the Log Files page
// of a Virtual Hub against the real server, on the Developer Edition and the
// Stable Edition: the list for the server administrator and for the Virtual
// Hub Administrator, the download of a file of 2026316 bytes, byte for byte,
// the list and the download refused to the Virtual Hub Administrator by
// no_read_log_file, the syslog setting, and the audit of both.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealLogFiles
func TestRealLogFiles(t *testing.T) {
	for _, edition := range []struct {
		name  string
		start func(*testing.T) (VPNServer, func())
	}{
		{"developer", func(t *testing.T) (VPNServer, func()) { return StartVPNServerNamed(t) }},
		{"stable", func(t *testing.T) (VPNServer, func()) { return StartStableVPNServerNamed(t) }},
	} {
		t.Run(edition.name, func(t *testing.T) {
			testRealLogFiles(t, edition.start)
		})
	}
}

func testRealLogFiles(t *testing.T, start func(*testing.T) (VPNServer, func())) {
	srv, _ := start(t)
	eng := engine(t)
	log := &logBuffer{}
	d := newDaemonLog(t, srv.APIURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	// With an empty password any credential is the server administrator's:
	// the password goes first, so that the Hub administrator is one.
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	root := usersT{t: t, admin: d, hubAdmin: d.fresh(), api: d.prober.API, cred: rpc.Credential{Password: adminPassword}, log: log}
	if _, err := root.api.CreateHub(root.ctx(), root.cred, rpcapi.CreateHub{HubName: usersHub, AdminPasswordPlainText: usersHubPwd, Online: true}); err != nil {
		t.Fatalf("CreateHub: %v", err)
	}
	start0 := log.mark()

	// Where the container keeps the logs: the directory of vpn_<day>.log.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	found, err := run(ctx, eng, "exec", srv.Name, "sh", "-c", "find / -path /proc -prune -o -path /sys -prune -o -name 'vpn_*.log' -print 2>/dev/null; true")
	if err != nil {
		t.Fatalf("find the server log: %v", err)
	}
	logs := strings.Fields(found)
	if len(logs) == 0 {
		t.Fatalf("no vpn_*.log in the container")
	}
	serverLogDir := path.Dir(logs[0])
	if path.Base(serverLogDir) != "server_log" {
		t.Fatalf("the server log %q is not in a server_log directory", logs[0])
	}
	t.Logf("server log directory: %s", serverLogDir)
	day, err := run(ctx, eng, "exec", srv.Name, "date", "+%Y%m%d")
	if err != nil {
		t.Fatalf("date in the container: %v", err)
	}
	today := "server_log/vpn_" + day + ".log"
	hubToday := "security_log/" + usersHub + "/sec_" + day + ".log"
	// What the server itself lists: the panel must show these.
	enumPaths := func(u usersT) []string {
		got, err := u.api.EnumLogFile(u.ctx(), u.cred)
		if err != nil {
			u.t.Fatalf("EnumLogFile: %v", err)
		}
		var ps []string
		for _, f := range got.LogFiles {
			ps = append(ps, f.FilePath)
		}
		return ps
	}

	t.Run("list", func(t *testing.T) {
		u := root.at(t)
		all := enumPaths(u)
		for _, want := range []string{today, hubToday} {
			if !slices.Contains(all, want) {
				t.Fatalf("EnumLogFile = %q, lacks %q", all, want)
			}
		}
		page := u.get(u.admin, "/server/log")
		for _, p := range all {
			if !hasFile(page, p) {
				t.Errorf("the page of the server administrator lacks %q", p)
			}
		}
		downloadLink(t, page, today)
		downloadLink(t, page, hubToday)

		u.wantLoc(u.hubAdmin, u.hubAdmin.loginHub(usersHub, usersHubPwd), "sign in", "/hub/status?hub="+usersHub)
		hubPage := u.get(u.hubAdmin, hubPath("/hub/logfiles", usersHub))
		if !hasFile(hubPage, hubToday) {
			t.Errorf("the page of the Virtual Hub Administrator lacks %q", hubToday)
		}
		if hasFile(hubPage, today) || strings.Contains(hubPage, "server_log/") {
			t.Errorf("the page of the Virtual Hub Administrator shows a file of the server")
		}
		downloadLink(t, hubPage, hubToday)
		// The server administrator has the page of the Hub too.
		if p := u.get(u.admin, hubPath("/hub/logfiles", usersHub)); !hasFile(p, hubToday) || hasFile(p, today) {
			t.Errorf("the Log Files page of the Hub for the server administrator is not the Hub's files alone")
		}
	})

	t.Run("download", func(t *testing.T) {
		u := root.at(t)
		// The text of the file, written in the container.
		var want bytes.Buffer
		for i := 0; want.Len() < oldLogSize; i++ {
			fmt.Fprintf(&want, "2020/01/01 00:%02d:%02d.%03d line %07d of the file to download, with è and tab\t%s\n", i/60%60, i%60, i%1000, i, strings.Repeat("x", i%97))
		}
		want.Truncate(oldLogSize)
		dest := serverLogDir + "/" + oldLogName
		if err := execStdin(u.ctx(), eng, srv.Name, want.Bytes(), "sh", "-c", "cat > "+dest); err != nil {
			t.Fatalf("write %s in the container: %v", dest, err)
		}
		file := "server_log/" + oldLogName
		var size uint32
		got, err := u.api.EnumLogFile(u.ctx(), u.cred)
		if err != nil {
			t.Fatalf("EnumLogFile: %v", err)
		}
		for _, f := range got.LogFiles {
			if f.FilePath == file {
				size = f.FileSize
			}
		}
		if size != oldLogSize {
			t.Fatalf("the server lists %s with %d bytes, want %d", file, size, oldLogSize)
		}

		link := downloadLink(t, u.get(u.admin, "/server/log"), file)
		rec := u.admin.do("GET", link, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %s", link, brief(rec))
		}
		if !bytes.Equal(rec.Body.Bytes(), want.Bytes()) {
			t.Errorf("the download has %d bytes, differs from the %d written", rec.Body.Len(), want.Len())
		}
		h := rec.Header()
		for k, v := range map[string]string{
			"Content-Type":           "text/plain; charset=utf-8",
			"Content-Length":         strconv.Itoa(oldLogSize),
			"Cache-Control":          "no-store",
			"X-Content-Type-Options": "nosniff",
			"Content-Disposition":    `attachment; filename="server_log_` + oldLogName + `"`,
		} {
			if h.Get(k) != v {
				t.Errorf("%s = %q, want %q", k, h.Get(k), v)
			}
		}

		// The Virtual Hub Administrator downloads a file of its Hub: the
		// text of the file as the server has it.
		hubLink := downloadLink(t, u.get(u.hubAdmin, hubPath("/hub/logfiles", usersHub)), hubToday)
		hrec := u.hubAdmin.do("GET", hubLink, nil)
		if hrec.Code != http.StatusOK {
			t.Fatalf("GET %s: %s", hubLink, brief(hrec))
		}
		onDisk, err := run(u.ctx(), eng, "exec", srv.Name, "cat", serverLogDir[:len(serverLogDir)-len("server_log")]+hubToday)
		if err != nil {
			t.Fatalf("read the security log in the container: %v", err)
		}
		// The whole download is the beginning of the file on disk (the server may
		// have written more since, and run trims the outer spaces of what it reads).
		hubBody := strings.TrimSpace(hrec.Body.String())
		if hubBody == "" || len(hubBody) > len(onDisk) || !strings.HasPrefix(onDisk, hubBody) {
			t.Errorf("the Hub download (%d bytes) is not the beginning of the file on disk (%d bytes)", hrec.Body.Len(), len(onDisk))
		}
		if hrec.Header().Get("Content-Length") != strconv.Itoa(hrec.Body.Len()) {
			t.Errorf("Content-Length = %q for %d bytes", hrec.Header().Get("Content-Length"), hrec.Body.Len())
		}
		// A file of the server is not for the page of a Hub.
		if rec := u.hubAdmin.do("GET", hubPath("/hub/logfiles/download", usersHub)+"&file="+url.QueryEscape("server_log/"+oldLogName), nil); rec.Code != http.StatusNotFound {
			t.Errorf("a server file from the page of the Hub: %s; want 404", brief(rec))
		}
	})

	t.Run("hub_denied", func(t *testing.T) {
		u := root.at(t)
		mark := u.log.mark()
		u.setAdminOpts(map[string]uint32{"no_read_log_file": 1})
		page := u.get(u.hubAdmin, hubPath("/hub/logfiles", usersHub))
		if !strings.Contains(page, "forbidden to enumerate or download the log files") || !strings.Contains(page, "no_read_log_file") || hasFile(page, hubToday) {
			t.Errorf("the page does not say it is denied by no_read_log_file, or still lists files")
		}
		rec := u.hubAdmin.do("GET", hubPath("/hub/logfiles/download", usersHub)+"&file="+url.QueryEscape(hubToday), nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "no_read_log_file") {
			t.Errorf("download under no_read_log_file: %s; want 403 naming the option", brief(rec))
		}
		if !auditedLog(u, mark, "logfile_downloaded", "hub_admin", usersHub, hubToday, "refused") {
			t.Errorf("no logfile_downloaded event refused for %s", hubToday)
		}
		// The server really refuses it too (code 52).
		_, err := u.api.EnumLogFile(u.ctx(), rpc.Credential{Username: usersHub, Password: usersHubPwd})
		if apiCode(err) != 52 {
			t.Errorf("EnumLogFile by the Virtual Hub Administrator under no_read_log_file: err = %v, want 52", err)
		}
		// The server administrator is not bound by the Admin Options.
		if p := u.get(u.admin, "/server/log"); !hasFile(p, today) {
			t.Errorf("the server administrator lost the list")
		}
	})

	t.Run("syslog", func(t *testing.T) {
		u := root.at(t)
		page := u.get(u.admin, "/server/log/syslog")
		f := formFromPage(t, page, "/server/log/syslog")
		f.Set("type", "3")
		f.Set("host", "192.0.2.10")
		f.Set("port", "1514")
		u.wantLoc(u.admin, u.admin.do("POST", "/server/log/syslog", f), "save syslog", "/server/log/syslog?notice=syslog.saved")
		got, err := u.api.GetSysLog(u.ctx(), u.cred, rpcapi.SyslogSetting{})
		if err != nil {
			t.Fatalf("GetSysLog: %v", err)
		}
		if got.SaveType != rpcapi.SyslogSaveTypeServerAndHubAllLog || got.Hostname != "192.0.2.10" || got.Port != 1514 {
			t.Errorf("GetSysLog = %+v, want type 3 host 192.0.2.10 port 1514", got)
		}
		if p := u.get(u.admin, "/server/log/syslog"); !strings.Contains(p, `value="192.0.2.10"`) || !strings.Contains(p, `value="1514"`) {
			t.Errorf("the tab does not show what was saved")
		}
		f = formFromPage(t, u.get(u.admin, "/server/log/syslog"), "/server/log/syslog")
		f.Set("type", "0")
		u.wantLoc(u.admin, u.admin.do("POST", "/server/log/syslog", f), "turn syslog off", "/server/log/syslog?notice=syslog.saved")
		got, err = u.api.GetSysLog(u.ctx(), u.cred, rpcapi.SyslogSetting{})
		if err != nil {
			t.Fatalf("GetSysLog: %v", err)
		}
		if got.SaveType != rpcapi.SyslogSaveTypeNone {
			t.Errorf("GetSysLog after type 0: SaveType = %d, want 0", got.SaveType)
		}
	})

	t.Run("audit", func(t *testing.T) {
		u := root.at(t)
		if !auditedLog(u, start0, "logfile_downloaded", "server_admin", "", "server_log/"+oldLogName, "ok") {
			t.Errorf("no logfile_downloaded ok event for the server file")
		}
		if !auditedLog(u, start0, "logfile_downloaded", "hub_admin", usersHub, hubToday, "ok") {
			t.Errorf("no logfile_downloaded ok event for the Hub file")
		}
		found := false
		for _, l := range u.log.since(u.t, start0) {
			if l["msg"] == "audit" && l["action"] == "syslog_set" && l["method"] == "SetSysLog" && l["result"] == "ok" &&
				l["object"] == "type=3 host=192.0.2.10 port=1514" {
				found = true
			}
		}
		if !found {
			t.Errorf("no syslog_set ok event for type=3 host=192.0.2.10 port=1514")
		}
		for _, l := range u.log.since(u.t, start0) {
			if l["action"] == "logfile_downloaded" && l["detail"] != "" {
				t.Errorf("a logfile_downloaded event has a detail: %q", l["detail"])
			}
		}
	})
}

// auditedLog tells whether the log has, from mark on, an audit event action
// with the role, Hub, object and result (an empty hub is the server's page).
func auditedLog(u usersT, mark int, action, role, hub, object, result string) bool {
	u.t.Helper()
	for _, l := range u.log.since(u.t, mark) {
		if l["msg"] == "audit" && l["action"] == action && l["role"] == role && l["hub"] == hub &&
			l["object"] == object && l["method"] == "ReadLogFile" && l["result"] == result {
			return true
		}
	}
	return false
}

// runStdin is run with stdin as the standard input of the command.
func runStdin(ctx context.Context, eng string, stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, eng, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", eng, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}
