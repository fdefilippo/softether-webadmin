// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package securefs creates the directories that hold the daemon's secrets
// (setup token, TLS key, pinned fingerprint) so that only privileged accounts
// can read them.
//
// On Unix a 0700 directory owned by the service account is enough. On
// Windows file modes protect nothing and a new folder under %ProgramData%
// inherits read access for Users, so the folder gets an explicit DACL,
// protected from inheritance, that grants full control to SYSTEM and
// Administrators only, and BUILTIN\Administrators as owner; files and
// subfolders created inside inherit the DACL. A folder MkdirAll creates has
// that security descriptor from the start, so no other user ever gets in. An
// existing open folder is taken over only inside a closed one (the folder of
// the installer), with everything below it: its subfolders get the same
// closed security descriptor, its files only the inherited entries.
// Elsewhere an open folder is refused, and so is a path through a link or
// junction.
package securefs

// PathError is an error of MkdirAll about the access rights of a path: Op
// says what failed (such as "restrict access to"), Detail, if not empty,
// follows the path in the message, and Err is the system error, such as
// ERROR_ACCESS_DENIED or ERROR_INVALID_OWNER. The other errors about a path
// are *fs.PathError.
type PathError struct {
	Op     string
	Path   string
	Detail string
	Err    error
}

func (e *PathError) Error() string {
	return e.Op + " " + e.Path + e.Detail + ": " + e.Err.Error()
}

func (e *PathError) Unwrap() error { return e.Err }

// SDDL is the DACL that MkdirAll gives a directory on Windows: protected
// from inheritance, full control for LocalSystem and BUILTIN\Administrators,
// inherited by files and subfolders. It is exported for the tests and for
// the installation check script.
const SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
