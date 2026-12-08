// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDefault(t *testing.T) {
	// Default follows the OS the test runs on.
	if _, want := defaultsFor(runtime.GOOS, os.Getenv("ProgramData"), os.Getenv("ProgramFiles")); Default() != want {
		t.Errorf("Default() = %+v, want %+v", Default(), want)
	}
	// The values themselves are checked on the Unix defaults, whatever the
	// OS; TestDefaultsForWindows covers the Windows ones.
	_, c := defaultsFor("linux", "", "")
	if c.Listen != "127.0.0.1:9443" {
		t.Errorf("Listen = %q", c.Listen)
	}
	if c.SoftEtherURL != "https://127.0.0.1:5555/api/" {
		t.Errorf("SoftEtherURL = %q", c.SoftEtherURL)
	}
	if c.ProbeInterval != 60*time.Second {
		t.Errorf("ProbeInterval = %v", c.ProbeInterval)
	}
	if c.SessionIdle != 30*time.Minute || c.SessionMax != 8*time.Hour {
		t.Errorf("session timeouts = %v / %v", c.SessionIdle, c.SessionMax)
	}
	if c.LoginMaxFailures != 5 || c.LoginWindow != 15*time.Minute {
		t.Errorf("login limits = %d / %v", c.LoginMaxFailures, c.LoginWindow)
	}
	if c.StateDir != "/var/lib/softether-webadmin" || c.RuntimeDir != "/run/softether-webadmin" {
		t.Errorf("dirs = %q / %q", c.StateDir, c.RuntimeDir)
	}
}

func TestLoadOverridesAndKeepsDefaults(t *testing.T) {
	path := writeConfig(t, "listen = \"10.0.0.5:9443\"\nsession_idle = \"10m\"\n")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "10.0.0.5:9443" {
		t.Errorf("Listen = %q", c.Listen)
	}
	if c.SessionIdle != 10*time.Minute {
		t.Errorf("SessionIdle = %v", c.SessionIdle)
	}
	if c.AdminIPPath != Default().AdminIPPath {
		t.Errorf("AdminIPPath = %q", c.AdminIPPath)
	}
	if c.SessionMax != 8*time.Hour {
		t.Errorf("SessionMax = %v", c.SessionMax)
	}
}

func TestLoadAllKeys(t *testing.T) {
	path := writeConfig(t, `
listen = "0.0.0.0:1"
tls_cert = "/c.pem"
tls_key = "/k.pem"
softether_url = "https://h:5555/api/"
adminip_path = "/a.txt"
state_dir = "/s"
runtime_dir = "/r"
session_idle = "1m"
session_max = "2h"
probe_interval = "5s"
login_max_failures = 3
login_window = "1h"
log_level = "debug"
log_file = "/l.log"
`)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Listen: "0.0.0.0:1", TLSCert: "/c.pem", TLSKey: "/k.pem",
		SoftEtherURL: "https://h:5555/api/", AdminIPPath: "/a.txt",
		StateDir: "/s", RuntimeDir: "/r",
		SessionIdle: time.Minute, SessionMax: 2 * time.Hour, ProbeInterval: 5 * time.Second,
		LoginMaxFailures: 3, LoginWindow: time.Hour, LogLevel: "debug",
		LogFile: "/l.log",
	}
	if c != want {
		t.Errorf("got %+v, want %+v", c, want)
	}
}

func TestLoadUnknownKey(t *testing.T) {
	path := writeConfig(t, "foo = 1\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "foo") {
		t.Fatalf("err = %v, want error mentioning foo", err)
	}
}

func TestLoadBadDuration(t *testing.T) {
	path := writeConfig(t, "session_idle = \"soon\"\n")
	if _, err := Load(path); err == nil {
		t.Fatal("want error for invalid duration")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.toml")); err == nil {
		t.Fatal("want error for missing file")
	}
}

// T1: values that would disable a protection (sessions that never expire, a
// probe loop that spins, a limiter that blocks or allows everything) are
// refused when the file is loaded.
func TestLoadRejectsNonsenseValues(t *testing.T) {
	for name, content := range map[string]string{
		"zero session_idle":          `session_idle = "0s"`,
		"negative session_max":       `session_max = "-1h"`,
		"zero probe_interval":        `probe_interval = "0s"`,
		"negative login_window":      `login_window = "-15m"`,
		"zero login_max_failures":    `login_max_failures = 0`,
		"negative login_max_failure": `login_max_failures = -3`,
		"session_max < session_idle": "session_idle = \"2h\"\nsession_max = \"1h\"",
		"unknown log_level":          `log_level = "verbose"`,
		"audit is not a level":       `log_level = "audit"`,
		"uppercase log_level":        `log_level = "INFO"`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, content+"\n")); err == nil {
				t.Errorf("Load accepted %q", content)
			}
		})
	}
	// Equal idle and absolute timeouts are fine.
	if _, err := Load(writeConfig(t, "session_idle = \"1h\"\nsession_max = \"1h\"\n")); err != nil {
		t.Errorf("session_idle == session_max refused: %v", err)
	}
}

func TestLogLevel(t *testing.T) {
	if Default().LogLevel != "info" {
		t.Fatalf("default log_level = %q, want info", Default().LogLevel)
	}
	for name, want := range map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError} {
		c, err := Load(writeConfig(t, "log_level = \""+name+"\"\n"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.Level() != want {
			t.Errorf("%s: Level() = %v, want %v", name, c.Level(), want)
		}
	}
}

func TestDefaultsForWindows(t *testing.T) {
	path, c := defaultsFor("windows", `D:\Data`, `E:\Programs`)
	if want := `D:\Data\softether-webadmin\config.toml`; path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
	for _, f := range []struct{ name, got, want string }{
		{"StateDir", c.StateDir, `D:\Data\softether-webadmin\state`},
		{"RuntimeDir", c.RuntimeDir, `D:\Data\softether-webadmin\run`},
		{"LogFile", c.LogFile, `D:\Data\softether-webadmin\log\softether-webadmin.log`},
		{"AdminIPPath", c.AdminIPPath, `E:\Programs\SoftEther VPN Server\adminip.txt`},
	} {
		if f.got != f.want {
			t.Errorf("%s = %q, want %q", f.name, f.got, f.want)
		}
	}

	// Unset ProgramData and ProgramFiles fall back to the standard locations.
	path, c = defaultsFor("windows", "", "")
	if want := `C:\ProgramData\softether-webadmin\config.toml`; path != want {
		t.Errorf("path with empty ProgramData = %q, want %q", path, want)
	}
	if want := `C:\ProgramData\softether-webadmin\state`; c.StateDir != want {
		t.Errorf("StateDir with empty ProgramData = %q, want %q", c.StateDir, want)
	}
	if want := `C:\Program Files\SoftEther VPN Server\adminip.txt`; c.AdminIPPath != want {
		t.Errorf("AdminIPPath with empty ProgramFiles = %q, want %q", c.AdminIPPath, want)
	}

	// Everything that is not a path is the same as on Unix.
	_, unix := defaultsFor("linux", "", "")
	c.StateDir, c.RuntimeDir, c.LogFile, c.AdminIPPath = unix.StateDir, unix.RuntimeDir, unix.LogFile, unix.AdminIPPath
	if c != unix {
		t.Errorf("non-path defaults differ: windows %+v, unix %+v", c, unix)
	}
}

func TestDefaultsForLinux(t *testing.T) {
	path, c := defaultsFor("linux", "x", "y")
	if path != "/etc/softether-webadmin/config.toml" {
		t.Errorf("path = %q", path)
	}
	want := Config{
		Listen:           "127.0.0.1:9443",
		SoftEtherURL:     "https://127.0.0.1:5555/api/",
		AdminIPPath:      "/var/lib/softether/adminip.txt",
		StateDir:         "/var/lib/softether-webadmin",
		RuntimeDir:       "/run/softether-webadmin",
		SessionIdle:      30 * time.Minute,
		SessionMax:       8 * time.Hour,
		ProbeInterval:    60 * time.Second,
		LoginMaxFailures: 5,
		LoginWindow:      15 * time.Minute,
		LogLevel:         "info",
	}
	if c != want {
		t.Errorf("linux defaults = %+v, want %+v", c, want)
	}
	if c.LogFile != "" {
		t.Errorf("LogFile = %q, want empty", c.LogFile)
	}
}

func TestLoadWindowsPaths(t *testing.T) {
	c, err := Load(writeConfig(t, "adminip_path = 'C:\\Program Files\\SoftEther VPN Server\\adminip.txt'\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := `C:\Program Files\SoftEther VPN Server\adminip.txt`; c.AdminIPPath != want {
		t.Errorf("AdminIPPath = %q, want %q", c.AdminIPPath, want)
	}

	_, err = Load(writeConfig(t, "adminip_path = \"C:\\Program Files\\SoftEther VPN Server\\adminip.txt\"\n"))
	if err == nil {
		t.Fatal("double-quoted Windows path: want an error")
	}
	if !strings.Contains(err.Error(), "use single quotes") {
		t.Errorf("error = %v, want the single-quote hint", err)
	}
}

func TestLoadLogFile(t *testing.T) {
	c, err := Load(writeConfig(t, "log_file = '/var/log/w.log'\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogFile != "/var/log/w.log" {
		t.Errorf("LogFile = %q", c.LogFile)
	}
}
