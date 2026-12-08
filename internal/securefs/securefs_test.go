// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package securefs

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMkdirAllCreatesNested(t *testing.T) {
	requireElevated(t)
	dir := filepath.Join(t.TempDir(), "a", "b", "c")
	restricted, err := MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restricted {
		t.Error("restricted = true for a directory that did not exist")
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.IsDir() {
		t.Fatalf("%s is not a directory", dir)
	}
	if runtime.GOOS != "windows" {
		if m := st.Mode().Perm(); m != 0o700 {
			t.Errorf("mode = %v, want 0700", m)
		}
	}

	// A second call on the directory as it is now changes nothing.
	restricted, err = MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restricted {
		t.Error("second call: restricted = true")
	}
}
