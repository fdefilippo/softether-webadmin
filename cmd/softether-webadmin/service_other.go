// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package main

import (
	"context"
	"errors"
	"io"
)

var errNoService = errors.New("Windows services are available only on Windows")

// inService is always false outside Windows: serve runs from the console or
// under systemd, stopped by SIGINT or SIGTERM.
func inService() bool { return false }

// openEventLog is never called outside Windows.
func openEventLog() (io.WriteCloser, error) { return nil, errNoService }

// runService is never called outside Windows.
func runService(func(ctx context.Context) error) error { return errNoService }

// runServiceFailed is never called outside Windows.
func runServiceFailed() error { return errNoService }

// isInvalidOwner is false outside Windows: there, a permission error is
// enough to tell missing rights.
func isInvalidOwner(error) bool { return false }
