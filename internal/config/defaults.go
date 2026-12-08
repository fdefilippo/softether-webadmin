// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import "time"

// defaultsFor returns the configuration file path and the built-in defaults
// for an operating system. programData and programFiles are the
// %ProgramData% and %ProgramFiles% directories and are only used for
// "windows"; empty means C:\ProgramData and C:\Program Files. Windows paths
// are composed with backslashes by hand, so the result does not depend on
// the OS the code runs on.
func defaultsFor(goos, programData, programFiles string) (path string, c Config) {
	c = Config{
		Listen:           "127.0.0.1:9443",
		SoftEtherURL:     "https://127.0.0.1:5555/api/",
		SessionIdle:      30 * time.Minute,
		SessionMax:       8 * time.Hour,
		ProbeInterval:    60 * time.Second,
		LoginMaxFailures: 5,
		LoginWindow:      15 * time.Minute,
		LogLevel:         "info",
	}
	if goos == "windows" {
		if programData == "" {
			programData = `C:\ProgramData`
		}
		if programFiles == "" {
			programFiles = `C:\Program Files`
		}
		base := programData + `\softether-webadmin`
		c.AdminIPPath = programFiles + `\SoftEther VPN Server\adminip.txt`
		c.StateDir = base + `\state`
		c.RuntimeDir = base + `\run`
		c.LogFile = base + `\log\softether-webadmin.log`
		return base + `\config.toml`, c
	}
	c.AdminIPPath = "/var/lib/softether/adminip.txt"
	c.StateDir = "/var/lib/softether-webadmin"
	c.RuntimeDir = "/run/softether-webadmin"
	return "/etc/softether-webadmin/config.toml", c
}
