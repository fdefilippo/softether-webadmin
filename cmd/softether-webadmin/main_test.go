// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/config"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/securefs"
	"github.com/fdefilippo/softether-webadmin/internal/tlsself"
)

func TestRunVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got := out.String(); got != "softether-webadmin dev\n" {
		t.Errorf("stdout = %q", got)
	}
}

func TestRunUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"bogus"}, &out, &errb); code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
}

func TestRunUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"version", "extra"},
		{"setup-token", "--fingerprint", "ab"}, // flag of another subcommand
		{"serve", "--nope"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("run(%v) exit = %d, want 2", args, code)
		}
	}
}

func TestRunMissingConfig(t *testing.T) {
	for _, cmd := range []string{"serve", "setup-token", "trust-server-cert"} {
		var out, errb bytes.Buffer
		code := run([]string{cmd, "--config", filepath.Join(t.TempDir(), "nope.toml")}, &out, &errb)
		if code != 1 {
			t.Errorf("%s: exit = %d, want 1", cmd, code)
		}
		if errb.Len() == 0 || out.Len() != 0 {
			t.Errorf("%s: stdout=%q stderr=%q", cmd, out.String(), errb.String())
		}
	}
}

// writeConfig writes a config file with the given TOML body and returns its path.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSetupTokenCommand(t *testing.T) {
	runtime := t.TempDir()
	cfg := writeConfig(t, fmt.Sprintf("runtime_dir = %q\n", runtime))

	var out, errb bytes.Buffer
	if code := run([]string{"setup-token", "--config", cfg}, &out, &errb); code != 1 {
		t.Fatalf("without token: exit = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Errorf("without token: stdout = %q, want empty", out.String())
	}
	if want := "no active setup token (server already configured or daemon not running)"; !strings.Contains(errb.String(), want) {
		t.Errorf("without token: stderr = %q", errb.String())
	}

	if err := os.WriteFile(filepath.Join(runtime, "setup-token"), []byte("tok-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"setup-token", "--config", cfg}, &out, &errb); code != 0 {
		t.Fatalf("with token: exit = %d, stderr = %q", code, errb.String())
	}
	if out.String() != "tok-123\n" {
		t.Errorf("stdout = %q, want only the token and a newline", out.String())
	}
	if errb.Len() != 0 {
		t.Errorf("stderr = %q, want empty", errb.String())
	}

	// An empty token file is the same as no token.
	if err := os.WriteFile(filepath.Join(runtime, "setup-token"), []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"setup-token", "--config", cfg}, &out, &errb); code != 1 || out.Len() != 0 {
		t.Errorf("empty token file: exit = %d, stdout = %q", code, out.String())
	}
}

func TestTrustServerCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	want := rpc.Fingerprint(srv.Certificate().Raw)

	state := filepath.Join(t.TempDir(), "state")
	cfg := writeConfig(t, fmt.Sprintf("state_dir = %q\nsoftether_url = %q\n", state, srv.URL+"/api/"))
	pin := filepath.Join(state, "server-cert.sha256")

	// Wrong fingerprint: exit 1, nothing saved.
	wrong := strings.Repeat("00", 32)
	var out, errb bytes.Buffer
	if code := run([]string{"trust-server-cert", "--config", cfg, "--fingerprint", wrong}, &out, &errb); code != 1 {
		t.Fatalf("wrong fingerprint: exit = %d", code)
	}
	if _, err := os.Stat(pin); !os.IsNotExist(err) {
		t.Errorf("pin written despite a wrong fingerprint (stat err = %v)", err)
	}
	if out.Len() != 0 || !strings.Contains(errb.String(), want) {
		t.Errorf("wrong fingerprint: stdout = %q stderr = %q (stderr should show the presented fingerprint)", out.String(), errb.String())
	}

	// No --fingerprint: trusts what the server presents.
	out.Reset()
	errb.Reset()
	if code := run([]string{"trust-server-cert", "--config", cfg}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errb.String())
	}
	got, ok, err := (rpc.PinStore{Path: pin}).Load()
	if err != nil || !ok || got != want {
		t.Fatalf("pin = %q ok=%v err=%v, want %q", got, ok, err, want)
	}
	if !strings.Contains(out.String(), want) {
		t.Errorf("stdout = %q, want the fingerprint", out.String())
	}
}

func TestTrustServerCertFingerprintFormats(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	want := rpc.Fingerprint(srv.Certificate().Raw)

	var colon []string
	for i := 0; i < len(want); i += 2 {
		colon = append(colon, strings.ToUpper(want[i:i+2]))
	}
	forms := map[string]string{
		"plain":      want,
		"upper":      strings.ToUpper(want),
		"colon":      strings.Join(colon, ":"),
		"openssl":    " " + strings.Join(colon, ":") + "\n",
		"with-space": strings.Join(colon[:16], ":") + " " + strings.Join(colon[16:], ":"),
	}
	for name, fp := range forms {
		t.Run(name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			cfg := writeConfig(t, fmt.Sprintf("state_dir = %q\nsoftether_url = %q\n", state, srv.URL+"/api/"))
			var out, errb bytes.Buffer
			if code := run([]string{"trust-server-cert", "--config", cfg, "--fingerprint", fp}, &out, &errb); code != 0 {
				t.Fatalf("exit = %d, stderr = %q", code, errb.String())
			}
			got, _, _ := (rpc.PinStore{Path: filepath.Join(state, "server-cert.sha256")}).Load()
			if got != want {
				t.Errorf("pin = %q, want %q", got, want)
			}
		})
	}
}

func TestTrustServerCertRejectsBadInput(t *testing.T) {
	state := t.TempDir()
	pin := filepath.Join(state, "server-cert.sha256")
	for name, tc := range map[string]struct{ url, fp string }{
		"not hex":       {"https://127.0.0.1:1/api/", strings.Repeat("zz", 32)},
		"too short":     {"https://127.0.0.1:1/api/", "abcd"},
		"http url":      {"http://127.0.0.1:5555/api/", ""},
		"no host":       {"https:///api/", ""},
		"not a url":     {"127.0.0.1:5555", ""},
		"empty url":     {"", ""},
		"bad colon hex": {"https://127.0.0.1:1/api/", "ab:cd:ef:gh"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := writeConfig(t, fmt.Sprintf("state_dir = %q\nsoftether_url = %q\n", state, tc.url))
			args := []string{"trust-server-cert", "--config", cfg}
			if tc.fp != "" {
				args = append(args, "--fingerprint", tc.fp)
			}
			var out, errb bytes.Buffer
			if code := run(args, &out, &errb); code != 1 {
				t.Errorf("exit = %d, want 1 (stderr %q)", code, errb.String())
			}
			if errb.Len() == 0 || out.Len() != 0 {
				t.Errorf("stdout = %q stderr = %q", out.String(), errb.String())
			}
			if _, err := os.Stat(pin); !os.IsNotExist(err) {
				t.Errorf("pin written (stat err = %v)", err)
			}
		})
	}
}

func TestTrustServerCertUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	cfg := writeConfig(t, fmt.Sprintf("state_dir = %q\nsoftether_url = \"https://%s/api/\"\n", t.TempDir(), addr))
	var out, errb bytes.Buffer
	if code := run([]string{"trust-server-cert", "--config", cfg}, &out, &errb); code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
}

// lockedBuffer is a bytes.Buffer safe for the concurrent writers of serve.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// waitForPin waits until the first probe has pinned the fake server's
// certificate, so that no background write is left when the test ends.
func waitForPin(t *testing.T, stateDir string) {
	t.Helper()
	pin := filepath.Join(stateDir, pinFileName)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(pin); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("server certificate was not pinned")
}

func TestServe(t *testing.T) {
	fake := rpctest.New(t) // empty administrator password
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.SoftEtherURL = fake.URL()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RuntimeDir = filepath.Join(dir, "run")
	cfg.AdminIPPath = filepath.Join(dir, "adminip.txt")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &lockedBuffer{}
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, logs, func(a net.Addr) { ready <- a }) }()

	var addr net.Addr
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("serve returned early: %v\nlogs: %s", err, logs.String())
	case <-time.After(10 * time.Second):
		t.Fatal("serve not ready")
	}

	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
	resp, err := client.Get("https://" + addr.String() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/setup" {
		t.Errorf("GET / = %d, Location %q; want a redirect to /setup", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Errorf("TLS state = %+v", resp.TLS)
	}

	// The self-signed certificate was created, with private permissions, and
	// its fingerprint logged.
	certPath := filepath.Join(cfg.StateDir, "tls", "cert.pem")
	keyPath := filepath.Join(cfg.StateDir, "tls", "key.pem")
	// On Windows modes mean nothing: securefs tests the DACL there.
	unix := runtime.GOOS != "windows"
	if st, err := os.Stat(keyPath); err != nil || unix && st.Mode().Perm() != 0o600 {
		t.Errorf("key: %v, %v", st, err)
	}
	if _, err := os.Stat(certPath); err != nil {
		t.Error(err)
	}
	if st, err := os.Stat(cfg.StateDir); err != nil || unix && st.Mode().Perm() != 0o700 {
		t.Errorf("state dir: %v, %v", st, err)
	}
	fp := rpc.Fingerprint(resp.TLS.PeerCertificates[0].Raw)
	if !strings.Contains(logs.String(), fp) {
		t.Errorf("logs lack the HTTPS certificate fingerprint %s:\n%s", fp, logs.String())
	}
	for _, want := range []string{addr.String(), fake.URL()} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs lack %q:\n%s", want, logs.String())
		}
	}
	// The first connection to the fake server pinned its certificate.
	if got, ok, _ := (rpc.PinStore{Path: filepath.Join(cfg.StateDir, "server-cert.sha256")}).Load(); !ok || got != rpc.Fingerprint(fake.Cert().Raw) {
		t.Errorf("server pin = %q ok=%v", got, ok)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve returned %v after cancel, want nil", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop after cancel")
	}
	if _, err := client.Get("https://" + addr.String() + "/"); err == nil {
		t.Error("listener still accepting after shutdown")
	}
}

func TestServeConfiguredCertificate(t *testing.T) {
	// A configured certificate is served as is.
	fake := rpctest.New(t)
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "certs", "my-cert.pem"), filepath.Join(dir, "certs", "my-key.pem")
	if _, err := tlsself.EnsureSelfSigned(certPath, keyPath, []string{"example.test"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.SoftEtherURL = fake.URL()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RuntimeDir = filepath.Join(dir, "run")
	cfg.AdminIPPath = filepath.Join(dir, "adminip.txt")
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &lockedBuffer{}
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, logs, func(a net.Addr) { ready <- a }) }()
	var addr net.Addr
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("serve: %v", err)
	}

	waitForPin(t, cfg.StateDir)
	conn, err := tls.Dial("tcp", addr.String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	got := rpc.Fingerprint(conn.ConnectionState().PeerCertificates[0].Raw)
	conn.Close()
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if want := rpc.Fingerprint(pair.Certificate[0]); got != want || !strings.Contains(logs.String(), want) {
		t.Errorf("served %s, configured %s; logs:\n%s", got, want, logs.String())
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
}

func TestServeRejectsHalfConfiguredTLS(t *testing.T) {
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.StateDir = filepath.Join(t.TempDir(), "state")
	cfg.RuntimeDir = filepath.Join(t.TempDir(), "run")
	cfg.TLSCert = "/some/cert.pem"
	if err := serve(context.Background(), cfg, &lockedBuffer{}, nil); err == nil {
		t.Error("serve accepted tls_cert without tls_key")
	}
}

// serveBriefly starts serve with cfg, waits until it listens, stops it and
// returns its logs.
func serveBriefly(t *testing.T, cfg config.Config) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &lockedBuffer{}
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, logs, func(a net.Addr) { ready <- a }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("serve returned early: %v\nlogs: %s", err, logs.String())
	case <-time.After(10 * time.Second):
		t.Fatal("serve not ready")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	return logs.String()
}

// adminIPRecords returns the log records about adminip.txt.
func adminIPRecords(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad log line %q: %v", line, err)
		}
		if msg, _ := m["msg"].(string); strings.Contains(msg, "adminip.txt") {
			out = append(out, m)
		}
	}
	return out
}

// I2 (design 5.1): adminip.txt is classified at startup and the result is
// written to the journal: WARN when the administration is not limited to
// loopback (or the file cannot be read), INFO when it is.
func TestServeLogsAdminIPIsolation(t *testing.T) {
	cases := []struct {
		name    string
		content *string // nil: missing; "<dir>": a directory (read error)
		level   string
		want    []string // substrings of the record
	}{
		{"isolated", ptr("127.0.0.1/32\n::1/128\n"), "INFO", nil},
		{"missing", nil, "WARN", []string{`"missing":true`}},
		{"not isolated", ptr("10.1.2.3/24\nbogus!\n127.0.0.1\n"), "WARN", []string{`"offending":["10.1.2.3/24"]`, `"ignored":["bogus!"]`}},
		{"unreadable", ptr("<dir>"), "WARN", []string{`"err":`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := rpctest.New(t)
			dir := t.TempDir()
			cfg := config.Default()
			cfg.Listen = "127.0.0.1:0"
			cfg.SoftEtherURL = fake.URL()
			cfg.StateDir = filepath.Join(dir, "state")
			cfg.RuntimeDir = filepath.Join(dir, "run")
			cfg.AdminIPPath = filepath.Join(dir, "adminip.txt")
			switch {
			case c.content == nil:
			case *c.content == "<dir>":
				if err := os.Mkdir(cfg.AdminIPPath, 0o700); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.WriteFile(cfg.AdminIPPath, []byte(*c.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			logs := serveBriefly(t, cfg)
			recs := adminIPRecords(t, logs)
			if len(recs) != 1 {
				t.Fatalf("%d adminip.txt records, want 1:\n%s", len(recs), logs)
			}
			if recs[0]["level"] != c.level || recs[0]["path"] != cfg.AdminIPPath {
				t.Fatalf("record = %v, want level %s and path %s", recs[0], c.level, cfg.AdminIPPath)
			}
			raw, _ := json.Marshal(recs[0])
			for _, w := range c.want {
				if !strings.Contains(string(raw), w) {
					t.Errorf("record %s lacks %s", raw, w)
				}
			}
		})
	}
}

func ptr(s string) *string { return &s }

// Once serve has returned nothing writes to the state directory any more. The
// VPN server here answers the first connection, the one of the probe, only
// after the daemon has stopped: the handshake the shutdown cancelled goes on
// in the transport, and with trust on first use it used to save the pin when
// it completed, behind the back of whoever was removing or backing up the
// directory.
func TestServeLeavesStateDirAloneOnceReturned(t *testing.T) {
	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	cert := certSrv.TLS.Certificates[0]
	certSrv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{})
	release := make(chan struct{})
	stop := make(chan struct{})
	handshake := make(chan error, 1)
	t.Cleanup(func() { close(stop); ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			handshake <- err
			return
		}
		defer conn.Close()
		close(accepted)
		select {
		case <-release:
		case <-stop:
			handshake <- errors.New("never released")
			return
		}
		// The server has its side of the result only once the client has
		// judged the certificate, that is after the pin was saved or refused.
		handshake <- tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
	}()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.SoftEtherURL = "https://" + ln.Addr().String() + "/api/"
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RuntimeDir = filepath.Join(dir, "run")
	cfg.AdminIPPath = filepath.Join(dir, "adminip.txt")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &lockedBuffer{}
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, logs, nil) }()
	select {
	case <-accepted: // the probe is waiting for the server's certificate
	case err := <-done:
		t.Fatalf("serve returned early: %v\nlogs: %s", err, logs.String())
	case <-time.After(10 * time.Second):
		t.Fatal("the probe did not connect to the VPN server")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	before := stateDirFiles(t, cfg.StateDir)

	close(release)
	if err := <-handshake; err == nil {
		t.Error("a handshake completed after serve returned")
	}
	if after := stateDirFiles(t, cfg.StateDir); after != before {
		t.Errorf("state directory changed after serve returned:\nbefore: %s\nafter:  %s", before, after)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, pinFileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the pin was saved after serve returned (stat: %v)", err)
	}
}

// stateDirFiles lists the files and directories under dir, sorted.
func stateDirFiles(t *testing.T, dir string) string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		names = append(names, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(names, " ")
}

// T8: credentials never go in softether_url (they would be sent and logged
// with every request): a URL with userinfo is refused, by serve and by
// trust-server-cert, without echoing the secret.
func TestSoftEtherURLWithUserinfoIsRefused(t *testing.T) {
	const secret = "s3cr3t-pw"
	for _, raw := range []string{
		"https://admin:" + secret + "@127.0.0.1:5555/api/",
		"https://" + secret + "@127.0.0.1:5555/api/",
		"https://admin:" + secret + "@[::1/api/", // unparseable too
	} {
		err := validateSoftEtherURL(raw)
		if err == nil {
			t.Errorf("validateSoftEtherURL(%q) = nil", raw)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error echoes the secret: %v", err)
		}
	}

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.SoftEtherURL = "https://admin:" + secret + "@127.0.0.1:5555/api/"
	cfg.StateDir = filepath.Join(t.TempDir(), "state")
	cfg.RuntimeDir = filepath.Join(t.TempDir(), "run")
	logs := &lockedBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// If serve wrongly starts, stop it at once so that the test fails, not hangs.
	err := serve(ctx, cfg, logs, func(net.Addr) { cancel() })
	if err == nil {
		t.Fatal("serve accepted a softether_url with userinfo")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(logs.String(), secret) {
		t.Fatalf("secret leaked: err %v, logs %s", err, logs.String())
	}

	var out, errb bytes.Buffer
	path := writeConfig(t, fmt.Sprintf("state_dir = %q\nsoftether_url = %q\n", t.TempDir(), cfg.SoftEtherURL))
	if code := run([]string{"trust-server-cert", "--config", path}, &out, &errb); code != 1 || strings.Contains(errb.String(), secret) {
		t.Fatalf("trust-server-cert: exit %d, stderr %q", code, errb.String())
	}
}

// log_level filters operational messages only: at error the setup token, the
// adminip.txt warning, the listening line and audit events still reach the
// journal, and no debug trace does; at debug each JSON-RPC call is traced.
func TestServeLogLevel(t *testing.T) {
	for _, level := range []string{"error", "debug"} {
		t.Run(level, func(t *testing.T) {
			fake := rpctest.New(t) // empty password: a setup token is generated
			dir := t.TempDir()
			cfg := config.Default()
			cfg.Listen = "127.0.0.1:0"
			cfg.SoftEtherURL = fake.URL()
			cfg.StateDir = filepath.Join(dir, "state")
			cfg.RuntimeDir = filepath.Join(dir, "run")
			cfg.AdminIPPath = filepath.Join(dir, "adminip.txt") // missing: warning
			cfg.LogLevel = level

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			logs := &lockedBuffer{}
			ready := make(chan net.Addr, 1)
			done := make(chan error, 1)
			go func() { done <- serve(ctx, cfg, logs, func(a net.Addr) { ready <- a }) }()
			select {
			case <-ready:
			case err := <-done:
				t.Fatalf("serve returned early: %v\n%s", err, logs.String())
			case <-time.After(10 * time.Second):
				t.Fatal("serve not ready")
			}
			deadline := time.Now().Add(10 * time.Second)
			for !strings.Contains(logs.String(), "setup token generated") && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			out := logs.String()
			// JSON-quoted, so that Windows backslashes match the escaped form.
			pathJSON, _ := json.Marshal(cfg.AdminIPPath)
			for _, want := range []string{"setup token generated", `"path":` + string(pathJSON), `"msg":"listening"`} {
				if !strings.Contains(out, want) {
					t.Errorf("log_level=%s: logs lack %s:\n%s", level, want, out)
				}
			}
			traced := strings.Contains(out, `"msg":"rpc call"`)
			if traced != (level == "debug") {
				t.Errorf("log_level=%s: rpc trace present = %v:\n%s", level, traced, out)
			}
			// An informational line is filtered at error.
			if info := strings.Contains(out, `"msg":"shutting down"`); info != (level == "debug") {
				t.Errorf("log_level=%s: info line present = %v:\n%s", level, info, out)
			}
		})
	}
}

// A handler panic recovered by http.Server is written even at log_level=error;
// other server messages follow the level.
func TestServerErrorLog(t *testing.T) {
	var buf lockedBuffer
	aud := audit.NewWithLevel(&buf, slog.LevelError)
	l := log.New(serverErrorLog{always: aud.Always(), ops: aud.Slog()}, "", 0)
	l.Printf("http: TLS handshake error from 192.0.2.1:1234: EOF")
	l.Printf("http: panic serving 192.0.2.1:1234: boom\ngoroutine 1 [running]:")
	out := buf.String()
	if strings.Contains(out, "TLS handshake") {
		t.Errorf("handshake noise written at error:\n%s", out)
	}
	if !strings.Contains(out, "http: panic serving") || !strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("panic not written at error:\n%s", out)
	}
}

// serveConfig returns a configuration of serve that listens on a free port,
// with every directory inside a fresh temporary one and no log_file (the
// Windows default is the real one under %ProgramData%).
func serveConfig(t *testing.T) config.Config {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.SoftEtherURL = rpctest.New(t).URL()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RuntimeDir = filepath.Join(dir, "run")
	cfg.AdminIPPath = filepath.Join(dir, "adminip.txt")
	cfg.LogFile = ""
	return cfg
}

func TestServeWritesLogFile(t *testing.T) {
	cfg := serveConfig(t)
	cfg.LogFile = filepath.Join(t.TempDir(), "log", "x.log")

	primary := &lockedBuffer{}
	out, closeFn, restricted, err := openLogOutput(cfg, primary)
	if err != nil {
		t.Fatalf("openLogOutput: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serveWithRestricted(ctx, cfg, out, restricted, func(a net.Addr) { ready <- a }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("serve returned early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve not ready")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	closeFn()

	if st, err := os.Stat(filepath.Dir(cfg.LogFile)); err != nil || !st.IsDir() {
		t.Fatalf("log directory not created: %v", err)
	}
	b, err := os.ReadFile(cfg.LogFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"msg":"listening"`) {
		t.Errorf("log file lacks the listening record:\n%s", b)
	}
	if !strings.Contains(primary.String(), `"msg":"listening"`) {
		t.Errorf("primary stream lacks the listening record:\n%s", primary.String())
	}
}

func TestOpenLogOutputWithoutLogFile(t *testing.T) {
	cfg := serveConfig(t)
	primary := &lockedBuffer{}
	out, closeFn, restricted, err := openLogOutput(cfg, primary)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if out != io.Writer(primary) || len(restricted) != 0 {
		t.Errorf("out = %v, restricted = %v: want the primary writer untouched", out, restricted)
	}
}

func TestServeRemovesStaleTokenFile(t *testing.T) {
	cfg := serveConfig(t)
	cfg.SoftEtherURL = "https://127.0.0.1:1/api/" // unreachable: no new token is written
	// Closed, as serve makes it (an open one would be refused on Windows).
	if _, err := securefs.MkdirAll(cfg.RuntimeDir); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(cfg.RuntimeDir, "setup-token")
	if err := os.WriteFile(stale, []byte("OLDTOKEN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	serveBriefly(t, cfg)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale setup token still there after start: %v", err)
	}
}

// A second instance started by mistake fails to bind and must leave the
// token file of the running one in place.
func TestServeBindFailureKeepsTokenFile(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg := serveConfig(t)
	cfg.Listen = busy.Addr().String()
	cfg.SoftEtherURL = "https://127.0.0.1:1/api/"
	// Closed, as the running instance made it.
	if _, err := securefs.MkdirAll(cfg.RuntimeDir); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(cfg.RuntimeDir, "setup-token")
	if err := os.WriteFile(live, []byte("LIVETOKEN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = serve(ctx, cfg, io.Discard, func(net.Addr) { t.Error("serve listening on a busy address") })
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("serve = %v, want the listen error", err)
	}
	b, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("token file of the running instance removed: %v", err)
	}
	if string(b) != "LIVETOKEN\n" {
		t.Errorf("token file = %q, want it unchanged", b)
	}
}

func TestWarnRestrictedDirs(t *testing.T) {
	var buf bytes.Buffer
	aud := audit.NewWithLevel(&buf, slog.LevelError)
	warnRestrictedDirs(aud, []string{`C:\a`, `C:\b`})
	out := buf.String()
	for _, want := range []string{"directory permissions restricted to SYSTEM and Administrators", `C:\\a`, `C:\\b`, `"level":"WARN"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestSetupTokenPermissionHint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no chmod 000 on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	dir := t.TempDir()
	cfg := writeConfig(t, fmt.Sprintf("runtime_dir = %q\n", dir))
	tok := filepath.Join(dir, "setup-token")
	if err := os.WriteFile(tok, []byte("tok\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"setup-token", "--config", cfg}, &out, &errb); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if want := "run as root or from an elevated prompt"; !strings.Contains(errb.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", errb.String(), want)
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q, want empty", out.String())
	}
}

// fakeEventLog stands for the Event Log in the tests of serveAsService.
type fakeEventLog struct {
	lockedBuffer
	closed bool
}

func (f *fakeEventLog) Close() error { f.closed = true; return nil }

// runOnceStopped stands for svc.Run: it runs the service with a context
// already cancelled, as after an immediate Stop, and keeps run's error.
func runOnceStopped(runErr *error) func(func(context.Context) error) error {
	return func(run func(context.Context) error) error {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		*runErr = run(ctx)
		return nil
	}
}

func TestServeAsServiceEventLogUnavailable(t *testing.T) {
	cfg := serveConfig(t)
	cfg.LogFile = filepath.Join(t.TempDir(), "log", "x.log")
	var runErr error
	openEL := func() (io.WriteCloser, error) { return nil, fmt.Errorf("source not registered") }
	if code := serveAsService(cfg, io.Discard, openEL, runOnceStopped(&runErr), noFailedRun(t)); code != exitOK || runErr != nil {
		t.Fatalf("serveAsService = %d, run error %v; want exitOK and nil", code, runErr)
	}
	b, err := os.ReadFile(cfg.LogFile)
	if err != nil {
		t.Fatal(err)
	}
	logs := string(b)
	if !strings.Contains(logs, `"level":"WARN","msg":"Event Log not available, logging to the log file only"`) ||
		!strings.Contains(logs, "source not registered") {
		t.Errorf("log file lacks the Event Log warning:\n%s", logs)
	}
	if !strings.Contains(logs, `"msg":"listening"`) {
		t.Errorf("log file lacks the listening record:\n%s", logs)
	}
}

func TestServeAsServiceWritesEventLogAndFile(t *testing.T) {
	cfg := serveConfig(t)
	cfg.LogFile = filepath.Join(t.TempDir(), "log", "x.log")
	el := &fakeEventLog{}
	var runErr error
	openEL := func() (io.WriteCloser, error) { return el, nil }
	if code := serveAsService(cfg, io.Discard, openEL, runOnceStopped(&runErr), noFailedRun(t)); code != exitOK || runErr != nil {
		t.Fatalf("serveAsService = %d, run error %v; want exitOK and nil", code, runErr)
	}
	if !strings.Contains(el.String(), `"msg":"listening"`) {
		t.Errorf("Event Log lacks the listening record:\n%s", el.String())
	}
	if strings.Contains(el.String(), "Event Log not available") {
		t.Errorf("Event Log warning written although the Event Log opened:\n%s", el.String())
	}
	if !el.closed {
		t.Error("Event Log not closed")
	}
	b, err := os.ReadFile(cfg.LogFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"msg":"listening"`) {
		t.Errorf("log file lacks the listening record:\n%s", b)
	}
}

func TestServeAsServiceRunFails(t *testing.T) {
	cfg := serveConfig(t)
	cfg.TLSCert = "/some/cert.pem" // without tls_key: serve refuses to start
	el := &fakeEventLog{}
	var runErr error
	openEL := func() (io.WriteCloser, error) { return el, nil }
	if code := serveAsService(cfg, io.Discard, openEL, runOnceStopped(&runErr), noFailedRun(t)); code != exitFail || runErr == nil {
		t.Fatalf("serveAsService = %d, run error %v; want exitFail and an error", code, runErr)
	}
	if !strings.Contains(el.String(), `"level":"ERROR","msg":"softether-webadmin serve failed"`) ||
		!strings.Contains(el.String(), "tls_cert and tls_key must be set together") {
		t.Errorf("Event Log lacks the failure:\n%s", el.String())
	}
}

// noFailedRun stands for runServiceFailed in the tests where the service
// must not report a failed start.
func noFailedRun(t *testing.T) func() error {
	return func() error {
		t.Error("runServiceFailed called")
		return nil
	}
}

// countRuns stands for runServiceFailed and counts the calls.
func countRuns(n *int) func() error {
	return func() error { *n++; return nil }
}

func TestServeAsServiceLogFileUnavailable(t *testing.T) {
	cfg := serveConfig(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.LogFile = filepath.Join(blocker, "log", "x.log") // parent is a file
	el := &fakeEventLog{}
	ran, failedRuns := false, 0
	var stderr bytes.Buffer
	openEL := func() (io.WriteCloser, error) { return el, nil }
	runSvc := func(func(context.Context) error) error { ran = true; return nil }
	if code := serveAsService(cfg, &stderr, openEL, runSvc, countRuns(&failedRuns)); code != exitFail || ran {
		t.Fatalf("serveAsService = %d, service ran %v; want exitFail without running", code, ran)
	}
	if failedRuns != 1 {
		t.Errorf("runServiceFailed called %d times, want 1: the service manager must record the failure", failedRuns)
	}
	if !strings.Contains(el.String(), `"level":"ERROR"`) || !strings.Contains(el.String(), "create log directory") {
		t.Errorf("Event Log lacks the failure:\n%s", el.String())
	}
	if !strings.Contains(stderr.String(), "create log directory") {
		t.Errorf("stderr lacks the failure: %q", stderr.String())
	}
	if !el.closed {
		t.Error("Event Log not closed")
	}
}

// Without the Event Log, a log_file that cannot be opened leaves the error on
// stderr only, as before, and the service manager is not contacted.
func TestServeAsServiceLogFileAndEventLogUnavailable(t *testing.T) {
	cfg := serveConfig(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.LogFile = filepath.Join(blocker, "log", "x.log")
	var stderr bytes.Buffer
	openEL := func() (io.WriteCloser, error) { return nil, fmt.Errorf("source not registered") }
	runSvc := func(func(context.Context) error) error { t.Error("service ran"); return nil }
	if code := serveAsService(cfg, &stderr, openEL, runSvc, noFailedRun(t)); code != exitFail {
		t.Fatalf("serveAsService = %d, want exitFail", code)
	}
	if !strings.Contains(stderr.String(), "create log directory") {
		t.Errorf("stderr lacks the failure: %q", stderr.String())
	}
}

// A configuration the service cannot read is written to the Event Log and to
// stderr, and reported to the service manager as a failed start; the hint
// for Windows paths in double quotes reaches the Event Log.
func TestServiceStartFailed(t *testing.T) {
	_, err := config.Load(writeConfig(t, "adminip_path = \"C:\\Program Files\\x\"\n"))
	if err == nil {
		t.Fatal("double-quoted Windows path: want an error")
	}
	el := &fakeEventLog{}
	failedRuns := 0
	var stderr bytes.Buffer
	openEL := func() (io.WriteCloser, error) { return el, nil }
	if code := serviceStartFailed(err, &stderr, openEL, countRuns(&failedRuns)); code != exitFail {
		t.Fatalf("serviceStartFailed = %d, want exitFail", code)
	}
	if failedRuns != 1 {
		t.Errorf("runServiceFailed called %d times, want 1", failedRuns)
	}
	for name, out := range map[string]string{"Event Log": el.String(), "stderr": stderr.String()} {
		if !strings.Contains(out, "use single quotes") {
			t.Errorf("%s lacks the configuration error and its hint: %q", name, out)
		}
	}
	if !strings.Contains(el.String(), `"level":"ERROR","msg":"softether-webadmin serve failed"`) {
		t.Errorf("Event Log lacks the failure record:\n%s", el.String())
	}
	if !el.closed {
		t.Error("Event Log not closed")
	}

	// Without the Event Log: stderr only, and no word to the service manager.
	stderr.Reset()
	openEL = func() (io.WriteCloser, error) { return nil, fmt.Errorf("source not registered") }
	if code := serviceStartFailed(err, &stderr, openEL, noFailedRun(t)); code != exitFail {
		t.Fatalf("serviceStartFailed without Event Log = %d, want exitFail", code)
	}
	if !strings.Contains(stderr.String(), "use single quotes") {
		t.Errorf("stderr lacks the configuration error: %q", stderr.String())
	}
}

// A configuration file that cannot be read for lack of rights names the file
// and says how to get them.
func TestConfigPermissionHint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no chmod 000 on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	cfg := writeConfig(t, "")
	if err := os.Chmod(cfg, 0o000); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"setup-token", "trust-server-cert", "serve"} {
		var out, errb bytes.Buffer
		if code := run([]string{cmd, "--config", cfg}, &out, &errb); code != 1 {
			t.Fatalf("%s: exit = %d, want 1", cmd, code)
		}
		for _, want := range []string{cfg, "run as root or from an elevated prompt"} {
			if !strings.Contains(errb.String(), want) {
				t.Errorf("%s: stderr = %q, want it to contain %q", cmd, errb.String(), want)
			}
		}
	}
}

func TestPermissionHint(t *testing.T) {
	denied := &fs.PathError{Op: "open", Path: "/x/config.toml", Err: fs.ErrPermission}
	got := permissionHint(fmt.Errorf("config /x/config.toml: %w", denied), false)
	if want := "config /x/config.toml: open /x/config.toml: permission denied (run as root or from an elevated prompt)"; got.Error() != want {
		t.Errorf("permissionHint = %q, want %q", got, want)
	}
	if !errors.Is(got, fs.ErrPermission) {
		t.Error("permissionHint lost the wrapped error")
	}
	other := errors.New("config /x/config.toml: unknown key(s): foo")
	if got := permissionHint(other, false); got != other {
		t.Errorf("permissionHint changed an error that is not about rights: %v", got)
	}
	if permissionHint(nil, false) != nil || permissionHint(nil, true) != nil {
		t.Error("permissionHint(nil) != nil")
	}
}

// Only a permission error on a path gets a hint: a network EACCES (a port
// below 1024, a firewall) or a bare permission error does not.
func TestPermissionHintOnlyPaths(t *testing.T) {
	netErr := fmt.Errorf("listen: %w", &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", fs.ErrPermission)})
	if !errors.Is(netErr, fs.ErrPermission) {
		t.Fatal("setup: the network error is not a permission error")
	}
	bare := fmt.Errorf("something: %w", fs.ErrPermission)
	for _, err := range []error{netErr, bare} {
		for _, service := range []bool{false, true} {
			if got := permissionHint(err, service); got != err {
				t.Errorf("permissionHint(%v, service %v) = %v, want it unchanged", err, service, got)
			}
		}
	}
	// A path error that is not about rights gets no hint either, nor one
	// that only names a permission error in its text, as securefs does for
	// an entry that vanished or is pending deletion (its status maps to
	// ERROR_ACCESS_DENIED, formatted with %v, not wrapped).
	missing := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrNotExist}
	vanished := &fs.PathError{Op: "open", Path: "/x", Err: fmt.Errorf("%w (%v)", errors.New("the entry vanished or is being deleted"), fs.ErrPermission)}
	for _, err := range []*fs.PathError{missing, vanished} {
		for _, service := range []bool{false, true} {
			if got := permissionHint(err, service); got != error(err) {
				t.Errorf("permissionHint(%v, service %v) = %v, want it unchanged", err, service, got)
			}
		}
	}

	for name, err := range map[string]error{
		"fs.PathError":       fmt.Errorf("rpc: write pin: %w", &fs.PathError{Op: "open", Path: "/s/pin", Err: fs.ErrPermission}),
		"os.LinkError":       fmt.Errorf("rpc: write pin: %w", &os.LinkError{Op: "rename", Old: "/s/.pin-1", New: "/s/pin", Err: fs.ErrPermission}),
		"securefs.PathError": fmt.Errorf("create directory /s: %w", &securefs.PathError{Op: "restrict access to", Path: "/s/pin", Err: fs.ErrPermission}),
	} {
		got := permissionHint(err, false).Error()
		if !strings.HasSuffix(got, " (run as root or from an elevated prompt)") {
			t.Errorf("%s, console: %q, want the elevation hint", name, got)
		}
		got = permissionHint(err, true).Error()
		if want := err.Error() + " (check that SYSTEM can access /s/pin)"; got != want {
			t.Errorf("%s, service: %q, want %q", name, got, want)
		}
		if strings.Contains(got, "elevated") {
			t.Errorf("%s, service: %q has the elevation hint", name, got)
		}
	}
}

// From a console, a restriction is told on stderr with the path.
func TestWarnRestrictedConsole(t *testing.T) {
	var errb bytes.Buffer
	warnRestrictedConsole(&errb, "trust-server-cert")(`C:\ProgramData\softether-webadmin\state`)
	want := "softether-webadmin trust-server-cert: directory permissions restricted to SYSTEM and Administrators: C:\\ProgramData\\softether-webadmin\\state\n"
	if errb.String() != want {
		t.Errorf("stderr = %q, want %q", errb.String(), want)
	}
}

// fakeRestrict replaces secureMkdirAll for the test: it creates the
// directory as usual and reports the ones in restricted as restricted.
func fakeRestrict(t *testing.T, restricted ...string) {
	t.Helper()
	orig := secureMkdirAll
	t.Cleanup(func() { secureMkdirAll = orig })
	secureMkdirAll = func(path string) (bool, error) {
		_, err := orig(path)
		for _, r := range restricted {
			if r == path {
				return true, err
			}
		}
		return false, err
	}
}

// The restricted directories passed in by the caller (the log directory)
// are reported first, then the ones serve restricts itself, each once and
// in order; the caller's slice is left as it was.
func TestServeMergesRestrictedDirs(t *testing.T) {
	cfg := serveConfig(t)
	cfg.LogFile = filepath.Join(t.TempDir(), "log", "x.log")
	logDir := filepath.Dir(cfg.LogFile)
	tlsDir := filepath.Join(cfg.StateDir, "tls")
	fakeRestrict(t, logDir, tlsDir, cfg.RuntimeDir)

	primary := &lockedBuffer{}
	out, closeFn, restricted, err := openLogOutput(cfg, primary)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if len(restricted) != 1 || restricted[0] != logDir {
		t.Fatalf("openLogOutput restricted = %v, want [%s]", restricted, logDir)
	}
	passed := make([]string, 1, 4) // spare capacity: an append in place would show
	copy(passed, restricted)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serveWithRestricted(ctx, cfg, out, passed, func(a net.Addr) { ready <- a }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("serve returned early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve not ready")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if extended := passed[:cap(passed)]; extended[1] != "" {
		t.Errorf("serve appended to the caller's slice: %v", extended)
	}

	var paths []string
	for _, line := range strings.Split(primary.String(), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil || rec["msg"] != restrictedWarning {
			continue
		}
		if rec["level"] != "WARN" {
			t.Errorf("record %v, want level WARN", rec)
		}
		p, _ := rec["path"].(string)
		paths = append(paths, p)
	}
	want := []string{logDir, tlsDir, cfg.RuntimeDir}
	if strings.Join(paths, "|") != strings.Join(want, "|") {
		t.Errorf("restricted directories reported = %v, want %v", paths, want)
	}
}
