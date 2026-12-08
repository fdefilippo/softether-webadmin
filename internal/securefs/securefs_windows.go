// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package securefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileAllAccess is FILE_ALL_ACCESS, the "FA" of SDDL; x/sys/windows does not
// define it.
const fileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF

// closedSD is the whole security descriptor of a closed directory: owner
// BUILTIN\Administrators and the DACL of SDDL.
const closedSD = "O:BA" + SDDL

// pendingSD is what a directory being restricted, and each folder below
// it, holds while the entries below it are fixed: full control for SYSTEM
// and Administrators only, as in closedSD, but not protected, so that
// isClosed does not accept it yet. If the work stops half way, the next
// MkdirAll finds the directory (or the folder below it) still open and
// starts again, instead of trusting entries it never fixed.
const pendingSD = "O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// inheritedFileSD is the security descriptor of the files below a directory
// that MkdirAll restricts: owner BUILTIN\Administrators and no explicit
// entry, only those a new file inherits from a closed directory, with
// inheritance enabled (AI, not protected). The folders below it get
// closedSD, as the folders MkdirAll creates: a later MkdirAll of one of them
// (state\tls after state) then finds it closed, instead of restricting it a
// second time.
const inheritedFileSD = "O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)"

// errVanished is the error, wrapped in an *os.PathError, for an entry that
// disappeared, or is being deleted, between the listing of its directory
// and its opening: restrictTree skips it.
var errVanished = errors.New("the entry vanished or is being deleted")

// privileges are enabled, on one thread only, while a directory is
// restricted: with them and backup semantics an administrator opens, takes
// over and rewrites entries whose DACL leaves Administrators out.
var privileges = []string{"SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"}

// MkdirAll creates path and any missing parents, and makes sure path ends up
// owned by BUILTIN\Administrators with exactly the DACL of SDDL.
//
// No existing component of path may be a symbolic link, a junction or a
// mount point (any reparse point; the volume root is exempt): the security
// set here would protect the target, wherever it is, and a link in a folder
// that others can write can be re-pointed. Such a path is refused.
//
// Every directory MkdirAll creates, the missing parents as well as path, is
// created in one step with that owner and DACL: a directory created open,
// even for a moment, would let a local user who watches the parent create a
// child inside, or the next level of the path, and keep owning it. Parents
// that already exist are left as they are.
//
// An existing path that is already closed (owner SYSTEM or Administrators
// and the DACL of SDDL) is used as it is. An existing path that is open is
// restricted only if its parent is closed: that is the daemon's own tree,
// inside the folder the installer closed (a folder left open by an older
// version, or made by hand). Its owner and DACL are replaced, then every
// folder below it gets the same closed owner and DACL, and every file below
// it owner Administrators and only the inherited closed entries: an entry a
// local user planted there, with an explicit entry for others, loses it. An
// entry deleted meanwhile, or pending deletion, is skipped. restricted is
// then true, so the caller can
// tell the operator that the directory was open to others until now. An open
// path under a parent that is not closed (such as D:\, C:\ProgramData or a
// shared folder) is refused rather than taken over.
//
// The security is always set through a handle opened without following
// reparse points, after checking through that handle that it is not one.
// Paths longer than MAX_PATH are given to Windows in the \\?\ form
// (longPath).
// Setting the owner needs an elevated administrator or SYSTEM: if it fails,
// MkdirAll fails.
func MkdirAll(path string) (restricted bool, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	// The components of abs, from the volume root down.
	var comps []string
	for p := abs; ; {
		comps = append([]string{p}, comps...)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	i := 1 // the volume root is exempt
	for ; i < len(comps); i++ {
		exists, err := existingDir(comps[i])
		if err != nil {
			return false, err
		}
		if !exists {
			break
		}
	}
	if i == len(comps) {
		return secureExisting(abs)
	}
	for ; i < len(comps); i++ {
		created, err := mkdirClosed(comps[i])
		if err != nil {
			return false, err
		}
		if !created {
			// Someone else created it in the meantime.
			if _, err := existingDir(comps[i]); err != nil {
				return false, err
			}
			if i == len(comps)-1 {
				return secureExisting(abs)
			}
		}
	}
	// Belt and braces: check what the system actually stored.
	return false, checkCreated(abs)
}

// existingDir reports whether path exists, without following it: an error
// if it is a reparse point or not a directory.
func existingDir(path string) (bool, error) {
	p, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return false, &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	attrs, err := windows.GetFileAttributes(p)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return false, nil
	case err != nil:
		return false, &os.PathError{Op: "stat", Path: path, Err: err}
	case attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return false, linkError(path)
	case attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		return false, &os.PathError{Op: "mkdir", Path: path, Err: syscall.ENOTDIR}
	}
	return true, nil
}

// linkError is the error for a reparse point found where a real directory
// or file must be.
func linkError(path string) error {
	return fmt.Errorf("%s is a link or junction; refusing to use it", path)
}

// openError is the error for an existing open directory that MkdirAll may
// not take over.
func openError(path string) error {
	return fmt.Errorf("%s exists and is accessible to other accounts; use a dedicated folder or remove it", path)
}

// mkdirClosed creates the directory path, whose parent exists, with the
// closed security descriptor. created is false if path appeared before
// CreateDirectory could make it.
func mkdirClosed(path string) (created bool, err error) {
	sd, err := windows.SecurityDescriptorFromString(closedSD)
	if err != nil {
		return false, fmt.Errorf("parse %s: %w", closedSD, err)
	}
	p, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return false, &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	err = windows.CreateDirectory(p, &sa)
	runtime.KeepAlive(sd)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return false, nil
	}
	if err != nil {
		return false, &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return true, nil
}

// checkCreated checks the directory path that mkdirClosed just created, and
// gives it the closed security descriptor if the system stored another one.
// Nothing can be inside it yet: it was closed from the start.
func checkCreated(path string) error {
	h, err := openPath(path, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if _, err := checkHandle(h, path, true); err != nil {
		return err
	}
	closed, err := isClosedHandle(h, path)
	if err != nil || closed {
		return err
	}
	return setSecurity(h, path, closedSD)
}

// secureExisting checks the existing directory path, and restricts it if it
// is open and its parent is closed (see MkdirAll).
func secureExisting(path string) (restricted bool, err error) {
	h, err := openPath(path, windows.READ_CONTROL)
	if err != nil {
		return false, err
	}
	_, err = checkHandle(h, path, true)
	var closed bool
	if err == nil {
		closed, err = isClosedHandle(h, path)
	}
	windows.CloseHandle(h)
	if err != nil || closed {
		return false, err
	}
	parent := filepath.Dir(path)
	if parent == path {
		return false, openError(path)
	}
	if err := withPrivileges(func() error { return restrict(parent, filepath.Base(path), path) }); err != nil {
		return false, err
	}
	return true, nil
}

// restrict restricts the directory name inside parent, path being the two
// joined, if parent is closed: path first gets pendingSD, then every entry
// below it the inherited closed security, then path gets closedSD. path is
// opened through the handle of parent, so it is a child of the directory
// that was checked.
func restrict(parent, name, path string) error {
	ph, err := openPath(parent, windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ph)
	if filepath.Dir(parent) != parent { // the volume root is exempt
		if _, err := checkHandle(ph, parent, true); err != nil {
			return err
		}
	}
	closed, err := isClosedHandle(ph, parent)
	if err != nil {
		return err
	}
	if !closed {
		return openError(path)
	}
	h, err := openRelative(ph, parent, name, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_LIST_DIRECTORY)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if _, err := checkHandle(h, path, true); err != nil {
		return err
	}
	if err := setSecurity(h, path, pendingSD); err != nil {
		return err
	}
	if err := restrictTree(h, path); err != nil {
		return err
	}
	if err := setSecurity(h, path, closedSD); err != nil {
		return err
	}
	closed, err = isClosedHandle(h, path)
	if err != nil {
		return err
	}
	if !closed {
		return fmt.Errorf("restrict access to %s: the system did not store the DACL %s", path, SDDL)
	}
	return nil
}

// restrictTree gives every folder below the directory h, at path, closedSD,
// and every file owner BUILTIN\Administrators and only the inherited closed
// entries. Each entry is opened through the handle of its directory, without
// following reparse points; a reparse point, or a file with other hard links
// (its security would change elsewhere too), is an error. An entry that
// vanished since it was listed, or is pending deletion, is skipped.
func restrictTree(h windows.Handle, path string) error {
	entries, err := readDir(h, path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		access := uint32(windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER)
		if e.dir {
			access |= windows.FILE_LIST_DIRECTORY
		}
		ch, err := openRelative(h, path, e.name, access)
		if errors.Is(err, errVanished) {
			continue // gone, or going, since it was listed: nothing left to restrict
		}
		if err != nil {
			return err
		}
		err = restrictEntry(ch, filepath.Join(path, e.name), e.dir)
		windows.CloseHandle(ch)
		if err != nil {
			return err
		}
	}
	return nil
}

// restrictEntry restricts the entry h, at path, listed as a directory if
// dir, and what is below it. A folder holds pendingSD while the entries
// below it are fixed, then closedSD (see pendingSD).
func restrictEntry(h windows.Handle, path string, dir bool) error {
	fi, err := checkHandle(h, path, false)
	if err != nil {
		return err
	}
	isDir := fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if isDir != dir {
		return fmt.Errorf("%s changed while its access was being restricted", path)
	}
	if !isDir {
		if fi.NumberOfLinks > 1 {
			return fmt.Errorf("%s has other hard links; refusing to change its access rights", path)
		}
		return setSecurity(h, path, inheritedFileSD)
	}
	if err := setSecurity(h, path, pendingSD); err != nil {
		return err
	}
	if err := restrictTree(h, path); err != nil {
		return err
	}
	return setSecurity(h, path, closedSD)
}

// openPath opens path without following it if it is a reparse point; a
// directory needs backup semantics to be opened at all. A long path goes in
// the \\?\ form.
func openPath(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return h, nil
}

// openRelative opens the entry name of the directory dir, at dirPath,
// through dir's handle, for synchronous I/O and without following it if it
// is a reparse point. name is one element, relative to the handle: the NT
// call has no MAX_PATH limit, so it never needs the \\?\ form. If the entry
// is gone or pending deletion the error wraps errVanished (see
// vanishedStatus).
func openRelative(dir windows.Handle, dirPath, name string, access uint32) (windows.Handle, error) {
	path := filepath.Join(dirPath, name)
	un, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: un, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var iosb windows.IO_STATUS_BLOCK
	var h windows.Handle
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE|windows.FILE_READ_ATTRIBUTES, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	runtime.KeepAlive(un)
	if err != nil {
		var st windows.NTStatus
		if errors.As(err, &st) {
			if vanishedStatus(st) {
				return 0, vanishedError(path, st)
			}
			err = st.Errno()
		}
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return h, nil
}

// vanishedStatus reports whether st, from NtCreateFile, says that the entry
// is no longer there: deleted (STATUS_OBJECT_NAME_NOT_FOUND), its directory
// gone (STATUS_OBJECT_PATH_NOT_FOUND), or marked for deletion and waiting
// for its last handle to close (STATUS_DELETE_PENDING). The status is looked
// at before it is mapped to a Win32 error: STATUS_DELETE_PENDING becomes
// ERROR_ACCESS_DENIED, which would stop the start with a misleading hint
// about rights.
func vanishedStatus(st windows.NTStatus) bool {
	switch st {
	case windows.STATUS_OBJECT_NAME_NOT_FOUND, windows.STATUS_OBJECT_PATH_NOT_FOUND, windows.STATUS_DELETE_PENDING:
		return true
	}
	return false
}

// vanishedError is the error of openRelative for the entry path whose open
// failed with st, a vanishedStatus. Only errVanished is wrapped: the Win32
// error st maps to is formatted, not wrapped, because STATUS_DELETE_PENDING
// maps to ERROR_ACCESS_DENIED, and a caller looking for a permission error
// (the rights hint of the command) must not find one.
func vanishedError(path string, st windows.NTStatus) error {
	return &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("%w (%v)", errVanished, st.Errno())}
}

// checkHandle returns the information of the open file h, at path: an error
// if it is a reparse point, or not a directory when wantDir.
func checkHandle(h windows.Handle, path string, wantDir bool) (windows.ByHandleFileInformation, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return fi, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fi, linkError(path)
	}
	if wantDir && fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fi, &os.PathError{Op: "mkdir", Path: path, Err: syscall.ENOTDIR}
	}
	return fi, nil
}

// setSecurity gives the open file h, at path, the owner and the DACL of the
// security descriptor sddl exactly as written: SetKernelObjectSecurity
// stores them as they are, with their protected and auto-inherited flags,
// and does not walk the children by name (restrictTree does, through
// handles).
func setSecurity(h windows.Handle, path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse %s: %w", sddl, err)
	}
	err = windows.SetKernelObjectSecurity(h, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, sd)
	runtime.KeepAlive(sd)
	if err != nil {
		return &PathError{Op: "restrict access to", Path: path, Detail: " (owner BUILTIN\\Administrators, access for SYSTEM and Administrators only)", Err: err}
	}
	return nil
}

// dirEntry is a name listed by readDir.
type dirEntry struct {
	name string
	dir  bool
}

// fileFullDirInfo is FILE_FULL_DIR_INFO, which x/sys/windows does not
// define.
type fileFullDirInfo struct {
	NextEntryOffset uint32
	FileIndex       uint32
	CreationTime    int64
	LastAccessTime  int64
	LastWriteTime   int64
	ChangeTime      int64
	EndOfFile       int64
	AllocationSize  int64
	FileAttributes  uint32
	FileNameLength  uint32
	EaSize          uint32
	FileName        [1]uint16
}

// readDir lists the directory h, at path, through its handle, without "."
// and "..".
func readDir(h windows.Handle, path string) ([]dirEntry, error) {
	words := make([]uint64, 8192) // 64 KiB, aligned for the 64-bit fields
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), len(words)*8)
	var entries []dirEntry
	for {
		err := windows.GetFileInformationByHandleEx(h, windows.FileFullDirectoryInfo, &buf[0], uint32(len(buf)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return entries, nil
		}
		if err != nil {
			return nil, &os.PathError{Op: "readdir", Path: path, Err: err}
		}
		for off := 0; off < len(buf); {
			info := (*fileFullDirInfo)(unsafe.Pointer(&buf[off]))
			name := windows.UTF16ToString(unsafe.Slice(&info.FileName[0], info.FileNameLength/2))
			if name != "." && name != ".." {
				entries = append(entries, dirEntry{name: name, dir: info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0})
			}
			if info.NextEntryOffset == 0 {
				break
			}
			off += int(info.NextEntryOffset)
		}
	}
}

// withPrivileges runs fn on a thread of its own that impersonates the
// process with privileges enabled, so that the rest of the process never
// holds them enabled. If they cannot be enabled (the process is not
// elevated), fn runs without them and meets the usual access checks.
func withPrivileges(fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
			runtime.UnlockOSThread()
			done <- fn()
			return
		}
		enablePrivileges()
		err := fn()
		// A thread that cannot stop impersonating stays locked: the runtime
		// then ends it with this goroutine.
		if windows.RevertToSelf() == nil {
			runtime.UnlockOSThread()
		}
		done <- err
	}()
	return <-done
}

// enablePrivileges enables privileges, as far as the token holds them, on
// the impersonation token of the current thread.
func enablePrivileges() {
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, false, &tok); err != nil {
		return
	}
	defer tok.Close()
	for _, name := range privileges {
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
			continue
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	}
}

// isClosedHandle reports whether the open file h, at path, is closed (see
// isClosed).
func isClosedHandle(h windows.Handle, path string) (bool, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, &PathError{Op: "read access rights of", Path: path, Err: err}
	}
	return isClosed(sd, path)
}

// isClosed reports whether sd, the security descriptor of path, has owner
// LocalSystem or BUILTIN\Administrators and the DACL SDDL describes. The
// entries are compared one by one, not as a string, because their order is
// not significant: the DACL must be protected and hold exactly two allow
// entries with FILE_ALL_ACCESS, inherited by files and folders, one for
// LocalSystem and one for BUILTIN\Administrators.
func isClosed(sd *windows.SECURITY_DESCRIPTOR, path string) (bool, error) {
	if sd == nil {
		return false, nil
	}
	defer runtime.KeepAlive(sd)
	owner, _, err := sd.Owner()
	if err != nil {
		return false, fmt.Errorf("read owner of %s: %w", path, err)
	}
	if owner == nil || !owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return false, nil
	}
	control, _, err := sd.Control()
	if err != nil {
		return false, fmt.Errorf("read access rights of %s: %w", path, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return false, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		// No DACL or a NULL DACL: everyone has full access.
		return false, nil
	}
	if dacl.AceCount != 2 {
		return false, nil
	}
	var system, admins bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, fmt.Errorf("read access rights of %s: %w", path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Header.AceFlags != windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE ||
			ace.Mask != fileAllAccess {
			return false, nil
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid) && !system:
			system = true
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !admins:
			admins = true
		default:
			return false, nil
		}
	}
	return system && admins, nil
}
