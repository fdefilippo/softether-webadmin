// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The log files and the syslog setting, as vpnserver 5.2.5189 behaves
// (Cedar/Admin.c: StEnumLogFile, StReadLogFile, StGetSysLog, StSetSysLog;
// Cedar/Server.c: EnumLogFile, CheckLogFileNameFromEnumList, SiSetSysLogSetting).

// FakeServerName is the ServerName of the replies of EnumLogFile and
// ReadLogFile.
const FakeServerName = "fakehost"

// logChunk is FTP_BLOCK_SIZE: the most ReadLogFile returns for one call.
const logChunk = 655360

// errLogNotFound is ERR_OBJECT_NOT_FOUND.
var errLogNotFound = &hubErr{29, "object not found"}

// FakeLogFile is a log file of the fake server. Path is relative to the log
// directory and uses "/" (server_log/<name>, security_log/<Hub>/<name> or
// packet_log/<Hub>/<name>). Size, when not 0, is the FileSize the list shows in
// place of len(Data): the case of a file of 4 GiB or more, whose bytes the fake
// does not hold.
type FakeLogFile struct {
	Path    string
	Data    []byte
	Updated time.Time
	Size    uint32

	// gone marks a file ChangeLogFileAfter has deleted: no more in the list,
	// but still accepted by the check of ReadLogFile, as when a file is deleted
	// between that check and the opening of the file.
	gone bool
}

// logChange is a pending ChangeLogFileAfter.
type logChange struct {
	path  string
	reads int
	data  []byte
}

// SetLogFiles replaces all the log files of the server.
func (f *FakeServer) SetLogFiles(files ...FakeLogFile) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logFiles = make([]FakeLogFile, len(files))
	for i, lf := range files {
		lf.Data = slices.Clone(lf.Data)
		lf.gone = false
		f.logFiles[i] = lf
	}
	f.logChanges = nil
}

// ChangeLogFileAfter makes the file at path hold data once reads answers of
// ReadLogFile on that exact path have been given: the file that grows (or is
// rotated away) while it is downloaded. nil data deletes the file: the list no
// longer has it, and a ReadLogFile that was already past the check of the
// list reads zero bytes.
func (f *FakeServer) ChangeLogFileAfter(path string, reads int, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logChanges = append(f.logChanges, logChange{path: path, reads: reads, data: slices.Clone(data)})
}

// Syslog returns the syslog setting the fake holds.
func (f *FakeServer) Syslog() rpcapi.SyslogSetting {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syslog
}

// SetSyslogState sets the syslog setting as it is, out of range values
// included, without the normalization SetSysLog applies.
func (f *FakeServer) SetSyslogState(s rpcapi.SyslogSetting) {
	f.mu.Lock()
	f.syslog = s
	f.mu.Unlock()
}

func (lf FakeLogFile) size() uint32 {
	if lf.Size != 0 {
		return lf.Size
	}
	return uint32(len(lf.Data))
}

// listed reports whether the caller sees the file in its list: every .log file
// that is not empty for the server administrator; for a Virtual Hub
// Administrator the files of the directories named as its Hub is spelled by
// the server, security_log/<Hub>/<name> and packet_log/<Hub>/<name>.
func (lf FakeLogFile) listed(adminHub string) bool {
	if lf.gone || lf.size() == 0 || !strings.HasSuffix(strings.ToLower(lf.Path), ".log") {
		return false
	}
	if adminHub == "" {
		return true
	}
	parts := strings.Split(lf.Path, "/")
	return len(parts) == 3 && (parts[0] == "security_log" || parts[0] == "packet_log") && parts[1] == adminHub
}

// logGate is what both methods check first: the cluster controller refuses
// the server administrator, and no_read_log_file the Virtual Hub
// Administrator. f.mu is held.
func (f *FakeServer) logGate(req request) *hubErr {
	if req.adminHub == "" {
		if f.serverType == rpcapi.ServerTypeFarmController {
			return errHubNotSupported
		}
		return nil
	}
	if i := f.hubIndex(req.adminHub); i >= 0 && f.hubAdminOption(i, "no_read_log_file") != 0 {
		return errRight
	}
	return nil
}

// logFileCall answers EnumLogFile and ReadLogFile. f.mu is held.
func (f *FakeServer) logFileCall(req request) (any, *hubErr) {
	switch req.Method {
	case "EnumLogFile":
		if e := f.logGate(req); e != nil {
			return nil, e
		}
		out := rpcapi.EnumLogFile{LogFiles: []rpcapi.EnumLogFileItem{}}
		files := slices.Clone(f.logFiles)
		slices.SortStableFunc(files, func(a, b FakeLogFile) int { return strings.Compare(a.Path, b.Path) })
		for _, lf := range files {
			if lf.listed(req.adminHub) {
				out.LogFiles = append(out.LogFiles, rpcapi.EnumLogFileItem{
					ServerName: FakeServerName, FilePath: lf.Path, FileSize: lf.size(), UpdatedTime: rpcapi.Time{Time: lf.Updated},
				})
			}
		}
		return out, nil

	case "ReadLogFile":
		var p rpcapi.ReadLogFile
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if p.FilePath == "" {
			return nil, errHubInvalid
		}
		if e := f.logGate(req); e != nil {
			return nil, e
		}
		// The list is calculated again for every call, and the path is looked
		// for in it without regard to case (CheckLogFileNameFromEnumList).
		found := false
		for _, lf := range f.logFiles {
			if (lf.listed(req.adminHub) || lf.gone && req.adminHub == "") && strings.EqualFold(lf.Path, p.FilePath) {
				found = true
				break
			}
		}
		if !found {
			return nil, errLogNotFound
		}
		out := rpcapi.ReadLogFile{ServerName: FakeServerName, FilePath: p.FilePath, Offset: p.Offset}
		// The file is then read by the path as it is: another case is another
		// file for the file system, and reads zero bytes.
		if i := slices.IndexFunc(f.logFiles, func(lf FakeLogFile) bool { return lf.Path == p.FilePath }); i >= 0 {
			if data := f.logFiles[i].Data; int64(p.Offset) < int64(len(data)) {
				out.Buffer = slices.Clone(data[p.Offset:min(len(data), int(p.Offset)+logChunk)])
			}
			f.applyLogChanges(p.FilePath)
		}
		return out, nil
	}
	return nil, errHubParams // unreachable: the dispatcher sends this function its own methods
}

// applyLogChanges counts an answer of ReadLogFile on path and applies the
// ChangeLogFileAfter whose turn has come. f.mu is held.
func (f *FakeServer) applyLogChanges(path string) {
	for i := 0; i < len(f.logChanges); i++ {
		c := &f.logChanges[i]
		if c.path != path {
			continue
		}
		if c.reads--; c.reads > 0 {
			continue
		}
		if j := slices.IndexFunc(f.logFiles, func(lf FakeLogFile) bool { return lf.Path == path }); j >= 0 {
			f.logFiles[j].Data, f.logFiles[j].Size = c.data, 0
			f.logFiles[j].gone = c.data == nil
		}
		f.logChanges = slices.Delete(f.logChanges, i, i+1)
		i--
	}
}

// syslogCall answers GetSysLog and SetSysLog. f.mu is held.
func (f *FakeServer) syslogCall(req request) (any, *hubErr) {
	switch req.Method {
	case "GetSysLog":
		out := f.syslog
		if req.adminHub != "" { // the setting is the server's: a Hub Administrator is told nothing of it
			out.Hostname, out.Port = "", 0
			if out.SaveType != 0 {
				out.Hostname = "Secret"
			}
		}
		return out, nil

	case "SetSysLog":
		var p rpcapi.SyslogSetting
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if v, _ := f.capValue("b_support_syslog"); v == 0 {
			return nil, errHubNotSupported
		}
		// SiSetSysLogSetting keeps no range, but a setting with no host or no
		// port is a setting that sends nothing, and the server says so to nobody.
		if p.Hostname == "" || p.Port == 0 {
			p.SaveType = rpcapi.SyslogSaveTypeNone
		}
		f.syslog = p
		return p, nil
	}
	return nil, errHubParams // unreachable: the dispatcher sends this function its own methods
}
