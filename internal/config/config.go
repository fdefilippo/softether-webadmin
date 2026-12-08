// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package config loads the softether-webadmin daemon configuration.
package config

import (
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// DefaultPath is where the daemon looks for its configuration file: under
// /etc on Unix, under %ProgramData% on Windows.
var DefaultPath, _ = defaultsFor(runtime.GOOS, os.Getenv("ProgramData"), os.Getenv("ProgramFiles"))

// Config holds the daemon settings. Durations are written in the TOML file as
// Go duration strings such as "30m".
type Config struct {
	Listen        string        `toml:"listen"`
	TLSCert       string        `toml:"tls_cert"`
	TLSKey        string        `toml:"tls_key"`
	SoftEtherURL  string        `toml:"softether_url"`
	AdminIPPath   string        `toml:"adminip_path"`
	StateDir      string        `toml:"state_dir"`
	RuntimeDir    string        `toml:"runtime_dir"`
	SessionIdle   time.Duration `toml:"session_idle"`
	SessionMax    time.Duration `toml:"session_max"`
	ProbeInterval time.Duration `toml:"probe_interval"`

	LoginMaxFailures int           `toml:"login_max_failures"`
	LoginWindow      time.Duration `toml:"login_window"`

	// LogLevel is the lowest level of the operational messages written to
	// the journal: debug, info, warn or error. Audit events are always
	// written, whatever the level.
	LogLevel string `toml:"log_level"`

	// LogFile, when set, is a file the daemon writes its log to in addition
	// to the journal or stderr (the Event Log for the Windows service),
	// rotated at 10 MiB with 5 files kept. It is empty on Unix and set on
	// Windows, where the service has no console.
	LogFile string `toml:"log_file"`

	// Path is the file the configuration was read from, for messages that
	// tell the operator what to edit. Not a TOML key: the caller of Load
	// sets it.
	Path string `toml:"-"`
}

// logLevels maps the accepted log_level values to slog levels.
var logLevels = map[string]slog.Level{
	"debug": slog.LevelDebug,
	"info":  slog.LevelInfo,
	"warn":  slog.LevelWarn,
	"error": slog.LevelError,
}

// Level is LogLevel as a slog level (info for a value validate would refuse).
func (c Config) Level() slog.Level {
	if l, ok := logLevels[c.LogLevel]; ok {
		return l
	}
	return slog.LevelInfo
}

// Default returns the configuration used when no file overrides a key, for
// the operating system the daemon runs on. TLSCert and TLSKey are empty: the
// daemon then uses a self-signed certificate kept under StateDir.
func Default() Config {
	_, c := defaultsFor(runtime.GOOS, os.Getenv("ProgramData"), os.Getenv("ProgramFiles"))
	return c
}

// Load reads the TOML file at path on top of Default. Missing keys keep their
// default; a missing file or an unknown key is an error.
func Load(path string) (Config, error) {
	c := Default()
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		hint := ""
		if strings.Contains(err.Error(), "invalid escape") {
			hint = ` (use single quotes for Windows paths: 'C:\...')`
		}
		return Config{}, fmt.Errorf("config %s: %w%s", path, err, hint)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		sort.Strings(keys)
		return Config{}, fmt.Errorf("config %s: unknown key(s): %s", path, strings.Join(keys, ", "))
	}
	if err := c.validate(); err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return c, nil
}

// validate rejects values that would disable a protection: sessions that
// never expire, a probe loop that spins, a login limiter that is off.
func (c Config) validate() error {
	for _, d := range []struct {
		key string
		v   time.Duration
	}{
		{"session_idle", c.SessionIdle},
		{"session_max", c.SessionMax},
		{"probe_interval", c.ProbeInterval},
		{"login_window", c.LoginWindow},
	} {
		if d.v <= 0 {
			return fmt.Errorf("%s must be positive, got %v", d.key, d.v)
		}
	}
	if c.LoginMaxFailures <= 0 {
		return fmt.Errorf("login_max_failures must be positive, got %d", c.LoginMaxFailures)
	}
	if _, ok := logLevels[c.LogLevel]; !ok {
		return fmt.Errorf("log_level must be one of debug, info, warn, error, got %q", c.LogLevel)
	}
	if c.SessionMax < c.SessionIdle {
		return fmt.Errorf("session_max (%v) must not be shorter than session_idle (%v)", c.SessionMax, c.SessionIdle)
	}
	return nil
}
