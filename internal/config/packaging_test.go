// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

const shippedConfig = "../../packaging/config.toml"

// The config file shipped in the packages must load cleanly and change nothing.
func TestShippedConfigEqualsDefault(t *testing.T) {
	c, err := Load(shippedConfig)
	if err != nil {
		t.Fatal(err)
	}
	// Load starts from Default(), which on Windows has other paths: the
	// shipped file must leave it as it is. TestDefault pins Default() to the
	// Unix defaults on Unix.
	if want := Default(); c != want {
		t.Errorf("shipped config = %+v, want defaults %+v", c, want)
	}
}

// Every commented-out example in the shipped file must be valid and must show
// the real default, so the documentation cannot drift from Default().
func TestShippedConfigExamplesMatchDefault(t *testing.T) {
	raw, err := os.ReadFile(shippedConfig)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^#([a-z_]+ = .*)$`)
	uncommented := re.ReplaceAll(raw, []byte("$1"))
	if string(uncommented) == string(raw) {
		t.Fatal("no commented examples found")
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, uncommented, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, want := defaultsFor("linux", "", ""); c != want {
		t.Errorf("uncommented config = %+v, want defaults %+v", c, want)
	}
}

const shippedWindowsConfig = "../../packaging/windows/config.toml"

// The Windows config shipped by the installer must load cleanly and change
// nothing, and its commented examples must show the real Windows defaults.
func TestWindowsConfigExamplesMatchDefault(t *testing.T) {
	_, want := defaultsFor("windows", "", "")

	c, err := Load(shippedWindowsConfig)
	if err != nil {
		t.Fatal(err)
	}
	// Load starts from Default(), which follows the OS the test runs on, so
	// only the keys that are not paths are comparable as shipped.
	if c.Listen != want.Listen || c.SessionIdle != want.SessionIdle || c.LogLevel != want.LogLevel {
		t.Errorf("shipped windows config = %+v, want defaults %+v", c, want)
	}

	raw, err := os.ReadFile(shippedWindowsConfig)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^#([a-z_]+ = .*)$`)
	uncommented := re.ReplaceAll(raw, []byte("$1"))
	if string(uncommented) == string(raw) {
		t.Fatal("no commented examples found")
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, uncommented, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c != want {
		t.Errorf("uncommented windows config = %+v, want defaults %+v", c, want)
	}
}
