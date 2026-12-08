// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package securefs

import "testing"

// requireElevated needs nothing on Unix: the 0700 directory belongs to the
// user running the tests.
func requireElevated(t *testing.T) { t.Helper() }
