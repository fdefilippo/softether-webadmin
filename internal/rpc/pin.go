// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/securefs"
)

// Fingerprint returns the SHA-256 of a DER certificate as lowercase hex.
func Fingerprint(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return hex.EncodeToString(sum[:])
}

// PinStore persists the fingerprint of the trusted server certificate in a
// single file.
type PinStore struct {
	Path string
	// Restricted, if not nil, is called by Save with the directory of Path
	// when creating it restricted the permissions of an existing open
	// directory to SYSTEM and Administrators (securefs.MkdirAll, Windows
	// only), so that a console command can tell the operator. serve leaves
	// it nil: it creates StateDir itself first, and reports it.
	Restricted func(dir string)
}

// secureMkdirAll is securefs.MkdirAll, replaced in the tests to report a
// restriction on any OS.
var secureMkdirAll = securefs.MkdirAll

// normalizeFingerprint trims and lowercases fp and checks it is a SHA-256 hex
// digest.
func normalizeFingerprint(fp string) (string, error) {
	fp = strings.ToLower(strings.TrimSpace(fp))
	if len(fp) != sha256.Size*2 {
		return "", fmt.Errorf("rpc: invalid fingerprint: want %d hex characters", sha256.Size*2)
	}
	if _, err := hex.DecodeString(fp); err != nil {
		return "", fmt.Errorf("rpc: invalid fingerprint: %w", err)
	}
	return fp, nil
}

// Load returns the pinned fingerprint (lowercase hex). The boolean is false
// when no pin file exists.
func (p PinStore) Load() (string, bool, error) {
	data, err := os.ReadFile(p.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("rpc: read pin: %w", err)
	}
	fp, err := normalizeFingerprint(string(data))
	if err != nil {
		return "", false, fmt.Errorf("rpc: pin file %s: %w", p.Path, err)
	}
	return fp, true, nil
}

// Save atomically writes fp (temp file + rename, mode 0600), creating the
// parent directory with securefs (0700, or closed to SYSTEM and Administrators
// on Windows) if needed.
func (p PinStore) Save(fp string) error {
	fp, err := normalizeFingerprint(fp)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p.Path)
	restricted, err := secureMkdirAll(dir)
	if err != nil {
		return fmt.Errorf("rpc: create pin directory: %w", err)
	}
	if restricted && p.Restricted != nil {
		p.Restricted(dir)
	}
	tmp, err := os.CreateTemp(dir, ".pin-*")
	if err != nil {
		return fmt.Errorf("rpc: write pin: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { tmp.Close(); os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("rpc: write pin: %w", err)
	}
	if _, err := tmp.WriteString(fp + "\n"); err != nil {
		cleanup()
		return fmt.Errorf("rpc: write pin: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("rpc: write pin: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rpc: write pin: %w", err)
	}
	if err := os.Rename(tmpName, p.Path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rpc: write pin: %w", err)
	}
	return nil
}
