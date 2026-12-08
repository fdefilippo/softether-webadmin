// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package securefs

import (
	"strings"
	"testing"
)

func TestLongPath(t *testing.T) {
	// a is one element long enough to take any path past maxShortPath.
	a := strings.Repeat("a", 250)
	for _, tc := range []struct{ name, in, want string }{
		{"short drive path", `C:\ProgramData\softether-webadmin\state`, `C:\ProgramData\softether-webadmin\state`},
		{"short UNC path", `\\server\share\x`, `\\server\share\x`},
		{"drive path at the limit", `C:\` + strings.Repeat("b", maxShortPath-3), `C:\` + strings.Repeat("b", maxShortPath-3)},
		{"drive path past the limit", `C:\` + strings.Repeat("b", maxShortPath-2), `\\?\C:\` + strings.Repeat("b", maxShortPath-2)},
		{"long drive path", `C:\ProgramData\` + a + `\state`, `\\?\C:\ProgramData\` + a + `\state`},
		{"lower-case drive", `d:\` + a, `\\?\d:\` + a},
		{"long UNC path", `\\server\share\` + a, `\\?\UNC\server\share\` + a},
		{"already long form", `\\?\C:\` + a, `\\?\C:\` + a},
		{"already long UNC form", `\\?\UNC\server\share\` + a, `\\?\UNC\server\share\` + a},
		{"device path", `\\.\C:\` + a, `\\.\C:\` + a},
		{"relative", `state\` + a, `state\` + a},
		{"drive-relative", `C:` + a, `C:` + a},
		{"rooted without drive", `\` + a, `\` + a},
		{"forward slashes", `C:/ProgramData/` + a, `C:/ProgramData/` + a},
		{"mixed slashes", `C:\ProgramData/` + a, `C:\ProgramData/` + a},
		{"dot element", `C:\x\.\` + a, `C:\x\.\` + a},
		{"dot-dot element", `C:\x\..\` + a, `C:\x\..\` + a},
		{"empty element", `C:\x\\` + a, `C:\x\\` + a},
		{"trailing separator", `C:\` + a + `\`, `C:\` + a + `\`},
		{"element ending in a dot", `C:\` + a + `.\x`, `C:\` + a + `.\x`},
		{"element ending in a space", `C:\` + a + ` \x`, `C:\` + a + ` \x`},
		{"UNC without share", `\\` + a, `\\` + a},
	} {
		if got := longPath(tc.in); got != tc.want {
			t.Errorf("%s: longPath(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

// A path of characters outside ASCII is counted in bytes: never shorter
// than the UTF-16 units Windows counts, so it gets the long form whenever
// Windows needs it.
func TestLongPathCountsBytes(t *testing.T) {
	in := `C:\` + strings.Repeat("è", 130) // 133 UTF-16 units, 263 bytes
	if got, want := longPath(in), `\\?\`+in; got != want {
		t.Errorf("longPath = %q, want %q", got, want)
	}
}
