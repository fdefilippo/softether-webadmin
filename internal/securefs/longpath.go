// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package securefs

import "strings"

// maxShortPath is the longest path given to the Win32 calls as it is: a
// directory path must leave room for an 8.3 file name (12 characters) within
// MAX_PATH (260, terminating NUL included), hence 247. The length is counted
// in bytes, never fewer than the UTF-16 units Windows counts, so a path
// that needs the long form always gets it.
const maxShortPath = 247

// longPath returns path in the \\?\ form (\\?\UNC\server\share\... for a
// UNC path) when it is longer than maxShortPath, so that CreateDirectory,
// CreateFile and GetFileAttributes accept it past MAX_PATH. That form turns
// off the normalization Win32 applies to a path, so only a path that
// normalization would leave as it is gets it: absolute (drive or UNC), with
// backslashes only, no empty, "." or ".." element and no element ending in a
// dot or a space (Win32 would drop those). Any other path, a short one, or
// one already in the \\?\ or \\.\ form is returned unchanged. It works on
// the Windows syntax whatever the OS it runs on, so that its tests run
// everywhere.
func longPath(path string) string {
	if len(path) <= maxShortPath || strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return path
	}
	var rest string
	var unc bool
	switch {
	case strings.HasPrefix(path, `\\`):
		unc, rest = true, path[2:]
	case len(path) >= 3 && isDriveLetter(path[0]) && path[1] == ':' && path[2] == '\\':
		rest = path[3:]
	default:
		return path // relative, or rooted without a drive
	}
	elems := strings.Split(rest, `\`)
	if unc && len(elems) < 2 {
		return path // \\server alone, without a share
	}
	for _, e := range elems {
		if e == "" || e == "." || e == ".." || strings.ContainsRune(e, '/') ||
			strings.HasSuffix(e, ".") || strings.HasSuffix(e, " ") {
			return path
		}
	}
	if unc {
		return `\\?\UNC\` + rest
	}
	return `\\?\` + path
}

func isDriveLetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }
