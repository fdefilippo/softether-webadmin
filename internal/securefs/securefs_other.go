// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package securefs

import "os"

// MkdirAll creates path and any missing parents with mode 0700. An existing
// directory is left as it is, and restricted is always false.
func MkdirAll(path string) (restricted bool, err error) {
	return false, os.MkdirAll(path, 0o700)
}
