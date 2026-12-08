// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/fdefilippo/softether-webadmin/internal/securefs"
)

// openInClosed returns name inside a new closed folder (the folder of the
// installer), made open with the standard library, with the extra levels
// below it: securefs takes it over on first use.
func openInClosed(t *testing.T, name string, below ...string) string {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("run the Windows tests from an elevated (Administrator) shell")
	}
	parent := filepath.Join(t.TempDir(), "softether-webadmin")
	if _, err := securefs.MkdirAll(parent); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, name)
	if err := os.MkdirAll(filepath.Join(append([]string{dir}, below...)...), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// trust-server-cert, a console command, does not restrict StateDir
// silently: it says so on stderr, once.
func TestTrustServerCertReportsRestrictedStateDir(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	state := openInClosed(t, "state")
	cfg := writeConfig(t, fmt.Sprintf("state_dir = %q\nsoftether_url = %q\n", state, srv.URL+"/api/"))
	want := "softether-webadmin trust-server-cert: directory permissions restricted to SYSTEM and Administrators: " + state + "\n"

	var out, errb bytes.Buffer
	if code := run([]string{"trust-server-cert", "--config", cfg}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errb.String())
	}
	if errb.String() != want {
		t.Errorf("stderr = %q, want %q", errb.String(), want)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"trust-server-cert", "--config", cfg}, &out, &errb); code != 0 {
		t.Fatalf("second run: exit = %d, stderr = %q", code, errb.String())
	}
	if errb.Len() != 0 {
		t.Errorf("second run: stderr = %q, want nothing (already closed)", errb.String())
	}
}

// An open StateDir with an open tls folder below it is restricted once, with
// one warning: the take-over closes tls too, so serve does not restrict it a
// second time.
func TestServeRestrictsStateDirOnce(t *testing.T) {
	cfg := serveConfig(t)
	cfg.StateDir = openInClosed(t, "state", "tls")
	logs := serveBriefly(t, cfg)
	var paths []string
	for _, line := range strings.Split(logs, "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["msg"] == restrictedWarning {
			p, _ := rec["path"].(string)
			paths = append(paths, p)
		}
	}
	if len(paths) != 1 || paths[0] != cfg.StateDir {
		t.Errorf("restricted directories reported = %v, want only %s", paths, cfg.StateDir)
	}
}
