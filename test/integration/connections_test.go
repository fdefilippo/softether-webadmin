// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// TestRealConnections drives the list of the TCP/IP connections of the server
// against the real server, on the Developer Edition 5.2.5189 and the Stable
// Edition 4.42: a TLS connection the test opens and leaves idle is listed as
// Initializing, has its page, is disconnected from the panel after the
// confirmation and is gone from the list; the socket of the test is closed by
// the server.
//
// The server is reached through the port forward of the container, so it sees
// the connections of the panel under another address and port than their
// local ones: the panel does not tell its own requests apart here, and the
// test does not look at them.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealConnections
func TestRealConnections(t *testing.T) {
	for _, edition := range []struct {
		name  string
		start func(*testing.T) (string, func())
	}{
		{"developer", StartVPNServer},
		{"stable", StartStableVPNServer},
	} {
		t.Run(edition.name, func(t *testing.T) { testRealConnections(t, edition.start) })
	}
}

func testRealConnections(t *testing.T, start func(*testing.T) (string, func())) {
	const list = "/server/connections"
	apiURL, _ := start(t)
	log := &logBuffer{}
	d := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	tr := func(key string, args ...any) string { return cat.T("en", key, args...) }

	// A TLS connection that says nothing after the handshake.
	u, err := url.Parse(apiURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", u.Host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("the idle connection: %v", err)
	}
	defer conn.Close()

	// initializing are the names of the connections the list shows as
	// Initializing.
	nameRe := regexp.MustCompile(`<bdi>(CID-[0-9]+)</bdi>`)
	initializing := func(body string) []string {
		var out []string
		for _, row := range strings.Split(body, "<tr>") {
			if m := nameRe.FindStringSubmatch(row); m != nil && strings.Contains(row, ">"+tr("conn.type_1")+"</td>") {
				out = append(out, m[1])
			}
		}
		return out
	}
	var name string
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		rec := d.do("GET", list, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d\n%s", list, rec.Code, rec.Body.String())
		}
		if got := initializing(rec.Body.String()); len(got) == 1 {
			name = got[0]
			// The requests of the panel are Management RPC connections.
			if !strings.Contains(rec.Body.String(), tr("conn.type_5")) {
				t.Errorf("no Management RPC connection in the list\n%s", rec.Body.String())
			}
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the idle connection is not the one Initializing connection of the list: %q\n%s", got, rec.Body.String())
		}
	}

	// Its page.
	info := list + "/info?" + url.Values{"name": {name}}.Encode()
	rec := d.do("GET", info, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tr("conn.type_1")) || !strings.Contains(rec.Body.String(), "<h1><bdi>"+name+"</bdi></h1>") {
		t.Fatalf("%s = %d\n%s", info, rec.Code, rec.Body.String())
	}
	csrf := csrfRe.FindStringSubmatch(rec.Body.String())
	if csrf == nil {
		t.Fatalf("no Disconnect form in the page of the connection\n%s", rec.Body.String())
	}

	// The confirmation, which disconnects nothing.
	rec = d.do("POST", list+"/disconnect", url.Values{"csrf": {csrf[1]}, "name": {name}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm" value="yes"`) || !strings.Contains(rec.Body.String(), name) {
		t.Fatalf("the confirmation = %d\n%s", rec.Code, rec.Body.String())
	}
	if got := initializing(d.do("GET", list, nil).Body.String()); len(got) != 1 || got[0] != name {
		t.Fatalf("after the confirmation page the list has %q, want %s", got, name)
	}

	// The disconnection: the panel reads the list until the connection is gone.
	mark := log.mark()
	d.wantRedirect(d.do("POST", list+"/disconnect", url.Values{"csrf": {csrf[1]}, "name": {name}, "confirm": {"yes"}}), list+"?notice=conn.disconnected")
	rec = d.do("GET", list+"?notice=conn.disconnected", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tr("conn.disconnected")) {
		t.Fatalf("the list after the disconnection = %d\n%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<bdi>"+name+"</bdi>") {
		t.Errorf("%s is still in the list\n%s", name, rec.Body.String())
	}

	// The server closed the socket: a read ends, and not because of the
	// deadline.
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the socket of the disconnected connection is still open: read %d bytes, %v", n, err)
	}

	// The audit has the name; no Flush followed.
	audited := false
	for _, line := range log.since(t, mark) {
		if line["action"] == "connection_disconnected" {
			audited = true
			if line["object"] != name || line["method"] != "DisconnectConnection" || line["result"] != "ok" || line["role"] != "server_admin" {
				t.Errorf("audit: %v", line)
			}
		}
		if line["msg"] == "configuration saved" || line["action"] == "config_flush" || (line["msg"] == "rpc call" && line["method"] == "Flush") {
			t.Errorf("a Flush followed the disconnection: %v", line)
		}
	}
	if !audited {
		t.Errorf("no connection_disconnected in the audit\n%s", log.String())
	}

	// Its page is no more, and a second disconnection finds nothing.
	d.wantRedirect(d.do("GET", info, nil), list+"?notice=conn.gone")
	d.wantRedirect(d.do("POST", list+"/disconnect", url.Values{"csrf": {csrf[1]}, "name": {name}, "confirm": {"yes"}}), list+"?notice=conn.already_gone")
}
