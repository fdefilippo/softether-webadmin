// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package securefs

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sidSystem = "S-1-5-18"     // SY, LocalSystem
	sidAdmins = "S-1-5-32-544" // BA, BUILTIN\Administrators
	sidUsers  = "S-1-5-32-545" // BU, BUILTIN\Users
	sidAuth   = "S-1-5-11"     // AU, Authenticated Users
	sidWorld  = "S-1-1-0"      // WD, Everyone
)

// testACE is one entry of a DACL, read without the code under test.
type testACE struct {
	typ   uint8
	flags uint8
	mask  windows.ACCESS_MASK
	sid   string
}

// readDACL returns whether the DACL of path is protected from inheritance
// and its entries.
func readDACL(t *testing.T, path string) (protected bool, aces []testACE) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	if sd == nil {
		t.Fatalf("%s has no security descriptor", path)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL of %s: %v", path, err)
	}
	if dacl == nil {
		t.Fatalf("%s has a NULL DACL (full access to everyone)", path)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce %d: %v", i, err)
		}
		a := testACE{typ: ace.Header.AceType, flags: ace.Header.AceFlags, mask: ace.Mask}
		if a.typ == windows.ACCESS_ALLOWED_ACE_TYPE || a.typ == windows.ACCESS_DENIED_ACE_TYPE {
			a.sid = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		aces = append(aces, a)
	}
	runtime.KeepAlive(sd)
	return control&windows.SE_DACL_PROTECTED != 0, aces
}

// assertClosed fails unless the DACL of dir is exactly SDDL: protected, and
// full control for SYSTEM and Administrators, inherited by files and folders.
func assertClosed(t *testing.T, dir string) {
	t.Helper()
	protected, aces := readDACL(t, dir)
	if !protected {
		t.Errorf("%s: DACL not protected from inheritance", dir)
	}
	if len(aces) != 2 {
		t.Fatalf("%s: %d ACEs, want 2: %+v", dir, len(aces), aces)
	}
	seen := map[string]bool{}
	for _, a := range aces {
		if a.typ != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("%s: ACE type %d, want allow: %+v", dir, a.typ, a)
		}
		if a.flags != windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE {
			t.Errorf("%s: ACE flags %#x, want OI|CI: %+v", dir, a.flags, a)
		}
		if a.mask != 0x001F01FF {
			t.Errorf("%s: ACE mask %#x, want FILE_ALL_ACCESS: %+v", dir, a.mask, a)
		}
		seen[a.sid] = true
	}
	if !seen[sidSystem] || !seen[sidAdmins] {
		t.Errorf("%s: ACEs %+v, want one for %s and one for %s", dir, aces, sidSystem, sidAdmins)
	}
}

// assertNoACEFor fails if the DACL of path has an entry for any of sids.
func assertNoACEFor(t *testing.T, path string, sids ...string) {
	t.Helper()
	_, aces := readDACL(t, path)
	for _, a := range aces {
		for _, s := range sids {
			if a.sid == s {
				t.Errorf("%s: ACE for %s: %+v", path, s, a)
			}
		}
	}
}

// requireElevated stops the test unless the process is elevated: the closed
// DACL leaves out the current user, who can then work inside the folder (and
// remove it at cleanup) only as a member of BUILTIN\Administrators.
func requireElevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("run the Windows tests from an elevated (Administrator) shell: the closed DACL leaves out the current user")
	}
}

// readOwner returns the owner SID of path.
func readOwner(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	if sd == nil {
		t.Fatalf("%s has no security descriptor", path)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		t.Fatalf("owner of %s: %v, %v", path, owner, err)
	}
	s := owner.String()
	runtime.KeepAlive(sd)
	return s
}

// assertOwnerAdmins fails unless path is owned by BUILTIN\Administrators.
func assertOwnerAdmins(t *testing.T, path string) {
	t.Helper()
	if o := readOwner(t, path); o != sidAdmins {
		t.Errorf("%s: owner %s, want %s", path, o, sidAdmins)
	}
}

func TestMkdirAllWindowsDACL(t *testing.T) {
	requireElevated(t)
	// Both levels are missing: MkdirAll creates both, already closed.
	parent := filepath.Join(t.TempDir(), "softether-webadmin")
	dir := filepath.Join(parent, "state")
	restricted, err := MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restricted {
		t.Error("restricted = true for a new directory")
	}
	// MkdirAll creates them with owner Administrators, not merely an owner
	// isClosed would accept.
	for _, d := range []string{parent, dir} {
		assertClosed(t, d)
		assertOwnerAdmins(t, d)
	}

	// Files are written as a temporary file renamed into place (token, key,
	// pin): the result must inherit only the closed DACL.
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("secret"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(dir, "token")
	if err := os.Rename(f.Name(), final); err != nil {
		t.Fatal(err)
	}
	assertInheritedDACL(t, final, false)

	// So must a subfolder created later with the plain standard library.
	sub := filepath.Join(dir, "tls")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	assertInheritedDACL(t, sub, true)
}

// closedParent returns a new directory created by MkdirAll, hence closed:
// the folder the installer makes, for the tests of what MkdirAll does inside
// it.
func closedParent(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "softether-webadmin")
	if _, err := MkdirAll(p); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, p)
	return p
}

// setTestSecurity gives path the owner and DACL of the SDDL string sd; with
// unprotected set, the DACL keeps the entries inherited from the parent.
func setTestSecurity(t *testing.T, path, sd string, owner *windows.SID, unprotected bool) {
	t.Helper()
	parsed, err := windows.SecurityDescriptorFromString(sd)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := parsed.DACL()
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if unprotected {
		info = windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if owner != nil {
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%s, %s): %v", path, sd, err)
	}
	runtime.KeepAlive(parsed)
}

// currentUser returns the SID of the account running the tests.
func currentUser(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := user.User.Sid.Copy()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// assertInheritedDACL fails unless the DACL of path, not protected, is
// exactly the set of entries a closed directory passes on: one allow entry
// with full control for SYSTEM and one for Administrators, both inherited
// (INHERITED_ACE), and nothing else. A file gets them with no inheritance
// flag of its own; a folder (dir) with OI|CI, to pass them on in turn.
func assertInheritedDACL(t *testing.T, path string, dir bool) {
	t.Helper()
	protected, aces := readDACL(t, path)
	if protected {
		t.Errorf("%s: DACL protected, want inheritance enabled", path)
	}
	wantFlags := uint8(windows.INHERITED_ACE)
	if dir {
		wantFlags |= windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	}
	want := map[testACE]bool{
		{typ: windows.ACCESS_ALLOWED_ACE_TYPE, flags: wantFlags, mask: 0x001F01FF, sid: sidSystem}: true,
		{typ: windows.ACCESS_ALLOWED_ACE_TYPE, flags: wantFlags, mask: 0x001F01FF, sid: sidAdmins}: true,
	}
	got := map[testACE]bool{}
	for _, a := range aces {
		got[a] = true
	}
	if len(aces) != len(want) || len(got) != len(want) {
		t.Errorf("%s: ACEs %+v, want exactly %+v", path, aces, want)
		return
	}
	for a := range want {
		if !got[a] {
			t.Errorf("%s: ACEs %+v, want exactly %+v", path, aces, want)
			return
		}
	}
}

// assertOnlyInherited fails unless the file path is owned by
// BUILTIN\Administrators and its DACL is exactly the inherited closed set
// (assertInheritedDACL).
func assertOnlyInherited(t *testing.T, path string) {
	t.Helper()
	assertOwnerAdmins(t, path)
	assertInheritedDACL(t, path, false)
}

// An open directory inside the closed folder (left by an older version, or
// made by hand) is restricted, and so is everything below it: a file planted
// there with an explicit entry for Everyone loses it and the owner, and a
// folder below it gets the closed security descriptor.
func TestMkdirAllRestrictsExisting(t *testing.T) {
	requireElevated(t)
	dir := filepath.Join(closedParent(t), "log")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// An explicit read entry for BUILTIN\Users, with the inherited ones.
	setTestSecurity(t, dir, "D:(A;OICI;FR;;;BU)", nil, true)
	_, before := readDACL(t, dir)
	hasUsers := false
	for _, a := range before {
		hasUsers = hasUsers || a.sid == sidUsers
	}
	if !hasUsers {
		t.Fatalf("setup: no ACE for BU in %+v", before)
	}

	user := currentUser(t)
	write := func(p string) {
		if err := os.WriteFile(p, []byte("planted"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	planted := filepath.Join(dir, "softether-webadmin.log")
	write(planted)
	setTestSecurity(t, planted, "D:(A;;FR;;;WD)", user, true)
	// A DACL that leaves Administrators out: only privileges get past it.
	locked := filepath.Join(dir, "locked")
	write(locked)
	setTestSecurity(t, locked, "D:P(A;;FR;;;WD)", user, false)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	setTestSecurity(t, sub, "D:(A;OICI;FA;;;WD)", user, true)
	deep := filepath.Join(sub, "deep")
	write(deep)
	setTestSecurity(t, deep, "D:(A;;FA;;;BU)", user, true)
	if u := user.String(); u != sidAdmins {
		if o := readOwner(t, planted); o != u {
			t.Fatalf("setup: owner of %s is %s, want %s", planted, o, u)
		}
	}

	restricted, err := MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !restricted {
		t.Error("restricted = false for an existing open directory")
	}
	assertClosed(t, dir)
	assertNoACEFor(t, dir, sidUsers)
	assertOwnerAdmins(t, dir)
	for _, p := range []string{planted, locked, deep} {
		assertOnlyInherited(t, p)
	}
	assertClosed(t, sub)
	assertOwnerAdmins(t, sub)

	restricted, err = MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restricted {
		t.Error("second call: restricted = true")
	}
	assertClosed(t, dir)
}

// A directory with the right DACL but another owner is not closed: the owner
// can always rewrite the DACL.
func TestMkdirAllRestrictsForeignOwner(t *testing.T) {
	requireElevated(t)
	dir := filepath.Join(closedParent(t), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	user := currentUser(t)
	if u := user.String(); u == sidSystem || u == sidAdmins {
		t.Skipf("the test account %s is itself an accepted owner", u)
	}
	setTestSecurity(t, dir, SDDL, user, false)
	assertClosed(t, dir)
	if o, want := readOwner(t, dir), user.String(); o != want {
		t.Fatalf("setup: owner %s, want %s", o, want)
	}

	restricted, err := MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !restricted {
		t.Error("restricted = false for a directory owned by another account")
	}
	assertClosed(t, dir)
	assertOwnerAdmins(t, dir)

	restricted, err = MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restricted {
		t.Error("second call: restricted = true")
	}
}

// An open directory whose parent is not closed (D:\, C:\ProgramData, a
// shared folder) is refused and left as it is.
func TestMkdirAllRefusesOpenUnderOpenParent(t *testing.T) {
	requireElevated(t)
	// The temporary folder of the user is not closed.
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ownerBefore := readOwner(t, dir)
	for _, p := range []string{dir, filepath.Dir(dir)} {
		restricted, err := MkdirAll(p)
		if err == nil || !strings.Contains(err.Error(), "exists and is accessible to other accounts") {
			t.Errorf("MkdirAll(%s) = %v, want the error for an open directory", p, err)
		}
		if restricted {
			t.Errorf("MkdirAll(%s): restricted = true", p)
		}
		if protected, _ := readDACL(t, p); protected {
			t.Errorf("%s: DACL changed to protected", p)
		}
	}
	if o := readOwner(t, dir); o != ownerBefore {
		t.Errorf("%s: owner changed from %s to %s", dir, ownerBefore, o)
	}
}

// A directory already closed is used as it is, wherever its parent is.
func TestMkdirAllAlreadyClosed(t *testing.T) {
	requireElevated(t)
	dir := filepath.Join(t.TempDir(), "state")
	if restricted, err := MkdirAll(dir); err != nil || restricted {
		t.Fatalf("first call = %v, %v; want false, nil", restricted, err)
	}
	for i := 0; i < 2; i++ {
		restricted, err := MkdirAll(dir)
		if err != nil {
			t.Fatal(err)
		}
		if restricted {
			t.Errorf("call %d on a closed directory: restricted = true", i+2)
		}
		assertClosed(t, dir)
	}
}

// makeLink makes link point to the directory target, as a junction or as a
// directory symbolic link.
func makeLink(t *testing.T, kind, target, link string) {
	t.Helper()
	switch kind {
	case "junction":
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v: %s", err, out)
		}
	case "symlink":
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
}

// A link or junction anywhere in the path is refused, as the last component
// as well as before it, and nothing is created or changed at its target.
func TestMkdirAllRefusesLinks(t *testing.T) {
	requireElevated(t)
	for _, kind := range []string{"junction", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "target")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			ownerBefore := readOwner(t, target)
			link := filepath.Join(closedParent(t), "log")
			makeLink(t, kind, target, link)

			for _, p := range []string{link, filepath.Join(link, "sub")} {
				restricted, err := MkdirAll(p)
				if err == nil || !strings.Contains(err.Error(), link+" is a link or junction") {
					t.Errorf("MkdirAll(%s) = %v, want the error naming %s", p, err, link)
				}
				if restricted {
					t.Errorf("MkdirAll(%s): restricted = true", p)
				}
			}
			if _, err := os.Lstat(filepath.Join(target, "sub")); !os.IsNotExist(err) {
				t.Errorf("sub created at the target of the %s: %v", kind, err)
			}
			if protected, _ := readDACL(t, target); protected {
				t.Errorf("target of the %s: DACL changed to protected", kind)
			}
			if o := readOwner(t, target); o != ownerBefore {
				t.Errorf("target of the %s: owner changed from %s to %s", kind, ownerBefore, o)
			}
		})
	}
}

// A link planted below a directory being restricted stops the restriction,
// and the directory is not accepted as closed afterwards: once the link is
// gone, the next call restricts it.
func TestMkdirAllRestrictRefusesPlantedLinkAndRetries(t *testing.T) {
	requireElevated(t)
	dir := filepath.Join(closedParent(t), "log")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "planted")
	makeLink(t, "junction", target, link)

	restricted, err := MkdirAll(dir)
	if err == nil || !strings.Contains(err.Error(), link+" is a link or junction") {
		t.Fatalf("MkdirAll = %v, want the error naming %s", err, link)
	}
	if restricted {
		t.Error("restricted = true after a failure")
	}
	if protected, _ := readDACL(t, target); protected {
		t.Error("target of the junction: DACL changed to protected")
	}
	if protected, _ := readDACL(t, dir); protected {
		t.Errorf("%s accepted as closed after a failed restriction", dir)
	}

	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	restricted, err = MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !restricted {
		t.Error("retry: restricted = false")
	}
	assertClosed(t, dir)
}

// A file with other hard links is not rewritten: its security would change
// at the other names too.
func TestMkdirAllRestrictRefusesHardLinks(t *testing.T) {
	requireElevated(t)
	dir := filepath.Join(closedParent(t), "log")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	_, err := MkdirAll(dir)
	if err == nil || !strings.Contains(err.Error(), "has other hard links") {
		t.Fatalf("MkdirAll = %v, want the hard link error", err)
	}
	// The other name keeps the entries it inherits in the user's temporary
	// folder, among them one for the user.
	user := currentUser(t).String()
	_, aces := readDACL(t, other)
	hasUser := false
	for _, a := range aces {
		hasUser = hasUser || a.sid == user
	}
	if !hasUser {
		t.Errorf("%s: ACEs %+v, want the user's entry kept", other, aces)
	}
	if protected, _ := readDACL(t, dir); protected {
		t.Errorf("%s accepted as closed after a failed restriction", dir)
	}
}

// After a take-over, the folders below the restricted directory are closed
// too: a later MkdirAll of one of them (serve creates state, then state\tls)
// uses it as it is, instead of restricting it a second time with a second
// warning.
func TestMkdirAllTakeOverClosesSubdirs(t *testing.T) {
	requireElevated(t)
	state := filepath.Join(closedParent(t), "state")
	tls := filepath.Join(state, "tls")
	deeper := filepath.Join(tls, "old")
	// Made with the standard library: open (inherited entries only, not
	// protected), as an older version or an administrator left them.
	if err := os.MkdirAll(deeper, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(tls, "key.pem")
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if protected, _ := readDACL(t, tls); protected {
		t.Fatalf("setup: %s already protected", tls)
	}

	restricted, err := MkdirAll(state)
	if err != nil {
		t.Fatal(err)
	}
	if !restricted {
		t.Fatal("restricted = false for an existing open directory")
	}
	for _, d := range []string{state, tls, deeper} {
		assertClosed(t, d)
		assertOwnerAdmins(t, d)
	}
	assertOnlyInherited(t, key)

	for _, d := range []string{tls, deeper} {
		restricted, err := MkdirAll(d)
		if err != nil {
			t.Fatal(err)
		}
		if restricted {
			t.Errorf("MkdirAll(%s) after the take-over of %s: restricted = true", d, state)
		}
	}
}

// markDeletePending opens path and marks it for deletion with the legacy
// disposition (not the POSIX one DeleteFile uses on recent Windows): the
// name stays listed, and every open fails with STATUS_DELETE_PENDING, until
// the returned handle is closed.
func markDeletePending(t *testing.T, path string) windows.Handle {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	deleteFile := byte(1) // FILE_DISPOSITION_INFO{DeleteFile: TRUE}
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &deleteFile, 1); err != nil {
		windows.CloseHandle(h)
		t.Fatalf("mark %s for deletion: %v", path, err)
	}
	return h
}

// An entry pending deletion, still listed but impossible to open, is
// skipped like one already gone, instead of stopping the take-over with an
// access denied error.
func TestMkdirAllRestrictSkipsDeletePending(t *testing.T) {
	requireElevated(t)
	dir := filepath.Join(closedParent(t), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(dir, "setup-token")
	if err := os.WriteFile(pending, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(dir, "other")
	if err := os.WriteFile(kept, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := markDeletePending(t, pending)
	defer windows.CloseHandle(h)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, e := range ents {
		listed = listed || e.Name() == "setup-token"
	}
	if !listed {
		t.Fatalf("setup: %s not listed while pending deletion", pending)
	}

	restricted, err := MkdirAll(dir)
	if err != nil {
		t.Fatalf("MkdirAll with an entry pending deletion: %v", err)
	}
	if !restricted {
		t.Error("restricted = false for an existing open directory")
	}
	assertClosed(t, dir)
	assertOnlyInherited(t, kept)
}

func TestVanishedStatus(t *testing.T) {
	for st, want := range map[windows.NTStatus]bool{
		windows.STATUS_OBJECT_NAME_NOT_FOUND: true,
		windows.STATUS_OBJECT_PATH_NOT_FOUND: true,
		windows.STATUS_DELETE_PENDING:        true,
		windows.STATUS_ACCESS_DENIED:         false,
		windows.STATUS_SHARING_VIOLATION:     false,
	} {
		if got := vanishedStatus(st); got != want {
			t.Errorf("vanishedStatus(%#x) = %v, want %v", uint32(st), got, want)
		}
	}
	// STATUS_DELETE_PENDING maps to ERROR_ACCESS_DENIED: the reason the
	// status is looked at before it is mapped.
	if e := windows.STATUS_DELETE_PENDING.Errno(); e != windows.ERROR_ACCESS_DENIED {
		t.Errorf("STATUS_DELETE_PENDING maps to %v, want ERROR_ACCESS_DENIED", e)
	}
}

// The error for a vanished entry wraps errVanished only: the
// ERROR_ACCESS_DENIED that STATUS_DELETE_PENDING maps to is in the text, not
// in the chain, so the command adds no rights hint.
func TestVanishedErrorNotPermission(t *testing.T) {
	for _, st := range []windows.NTStatus{windows.STATUS_DELETE_PENDING, windows.STATUS_OBJECT_NAME_NOT_FOUND, windows.STATUS_OBJECT_PATH_NOT_FOUND} {
		err := vanishedError(`C:\x\state`, st)
		if !errors.Is(err, errVanished) {
			t.Errorf("%#x: %v does not wrap errVanished", uint32(st), err)
		}
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Errorf("%#x: %v is a permission error", uint32(st), err)
		}
		var pe *fs.PathError
		if !errors.As(err, &pe) || pe.Path != `C:\x\state` {
			t.Errorf("%#x: %v is not a path error naming the path", uint32(st), err)
		}
		if !strings.Contains(err.Error(), st.Errno().Error()) {
			t.Errorf("%#x: %q lacks the system error text", uint32(st), err)
		}
	}
}

// A directory path longer than MAX_PATH is created closed, found again and
// written into; the checks read it in the \\?\ form, as MkdirAll does.
func TestMkdirAllLongPath(t *testing.T) {
	requireElevated(t)
	base := t.TempDir()
	dir := filepath.Join(base, strings.Repeat("a", 100), strings.Repeat("b", 100), strings.Repeat("c", 100))
	if len(dir) <= 260 {
		t.Fatalf("setup: %s is only %d characters", dir, len(dir))
	}
	restricted, err := MkdirAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restricted {
		t.Error("restricted = true for a new directory")
	}
	long := longPath(dir)
	if !strings.HasPrefix(long, `\\?\`) {
		t.Fatalf("longPath(%s) = %s, want the %s form", dir, long, `\\?\`)
	}
	assertClosed(t, long)
	assertOwnerAdmins(t, long)

	// A second call finds it, through GetFileAttributes and CreateFile.
	restricted, err = MkdirAll(dir)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if restricted {
		t.Error("second call: restricted = true")
	}
	// The standard library takes long paths too: a file written there
	// inherits the closed entries.
	f := filepath.Join(dir, "token")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertInheritedDACL(t, longPath(f), false)

	// An open directory with a long path, inside a closed one, is taken over.
	open := filepath.Join(dir, strings.Repeat("d", 50))
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	restricted, err = MkdirAll(open)
	if err != nil {
		t.Fatalf("take-over of a long path: %v", err)
	}
	if !restricted {
		t.Error("take-over of a long path: restricted = false")
	}
	assertClosed(t, longPath(open))
}
