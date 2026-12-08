// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package spdx holds only a test: every source file of the project carries the
// copyright and licence header.
package spdx

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	copyrightLine = "Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>"
	licenseLine   = "SPDX-License-Identifier: GPL-3.0-or-later"
)

// isSource says whether a file under the module root is project source that
// must carry the header: Go files, shell scripts, the Makefile, the stylesheet,
// the page templates, and the Windows installer script (.iss, ";" comments) and
// PowerShell scripts (.ps1, "#" comments). Third-party code, documentation and
// hidden directories are out.
func isSource(rel string) bool {
	switch {
	case strings.HasPrefix(rel, "third_party/"), strings.HasPrefix(rel, "docs/"):
		return false
	case strings.HasSuffix(rel, ".go"), strings.HasSuffix(rel, ".sh"), rel == "Makefile":
		return true
	case strings.HasSuffix(rel, ".iss"), strings.HasSuffix(rel, ".ps1"):
		return true
	case rel == "internal/web/assets/static/app.css":
		return true
	case strings.HasPrefix(rel, "internal/web/assets/templates/") && strings.HasSuffix(rel, ".html"):
		return true
	}
	return false
}

func TestSourceHeaders(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found at %s: %v", root, err)
	}
	checked := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || rel == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if !isSource(rel) {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.SplitN(string(b), "\n", 5)
		head := strings.Join(lines[:min(len(lines), 4)], "\n")
		if !strings.Contains(head, copyrightLine) || !strings.Contains(head, licenseLine) {
			t.Errorf("%s: missing the copyright and SPDX header in its first lines", rel)
		}
		checked++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 100 {
		t.Fatalf("only %d source files checked; the walk is not seeing the project", checked)
	}
}
