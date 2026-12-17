// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The log files of the server and of a Virtual Hub (spec 6a, 5.1 and 5.2):
// the list EnumLogFile gives, for the Server Administrator all of it, for the
// page of a Hub only the files of that Hub. It emulates the "Log File List"
// window of Server Manager (SmLogFile). The download (5.3) sends the file a
// piece of ReadLogFile at a time.

const (
	// logFileTooBig is the FileSize that means "4 GiB or more": the server
	// cannot say more, and the panel does not download such a file.
	logFileTooBig = math.MaxUint32
	// optNoReadLogFile is the Admin Option that keeps the Virtual Hub
	// Administrator from listing and downloading the log files of its Hub.
	optNoReadLogFile = "no_read_log_file"
	// maxLogQuery is the longest search text, in characters.
	maxLogQuery = 255
)

// hubLogFile tells whether path is a file of the Hub hub: security_log/<hub>/<name>
// or packet_log/<hub>/<name>, three elements exactly, the Hub compared without
// regard to case as the server does.
func hubLogFile(path, hub string) bool {
	parts := strings.Split(path, "/")
	return len(parts) == 3 && (parts[0] == "security_log" || parts[0] == "packet_log") && strings.EqualFold(parts[1], hub)
}

// filterLogFiles keeps the files of the Hub hub; an empty hub keeps them all.
func filterLogFiles(items []rpcapi.EnumLogFileItem, hub string) []rpcapi.EnumLogFileItem {
	if hub == "" {
		return items
	}
	out := make([]rpcapi.EnumLogFileItem, 0, len(items))
	for _, it := range items {
		if hubLogFile(it.FilePath, hub) {
			out = append(out, it)
		}
	}
	return out
}

// logFileRow is a file of the list as the table shows it; Href is the link to
// download it.
type logFileRow struct {
	Path    string
	Size    uint32
	Updated time.Time
	Href    string
}

// TooBig tells whether the file is of 4 GiB or more, which is not downloaded.
func (r logFileRow) TooBig() bool { return r.Size == logFileTooBig }

// SizeText is the size as the other pages write it.
func (r logFileRow) SizeText() string { return byteSize(uint64(r.Size)) }

// logFileRows are the files of items whose path holds q (a part of it, without
// regard to case, the outer spaces of q not counting), the most recently
// updated first, then by path. href gives the download link of a path.
func logFileRows(items []rpcapi.EnumLogFileItem, q string, href func(path string) string) []logFileRow {
	q = strings.ToLower(strings.TrimSpace(q))
	rows := make([]logFileRow, 0, len(items))
	for _, it := range items {
		if q != "" && !strings.Contains(strings.ToLower(it.FilePath), q) {
			continue
		}
		rows = append(rows, logFileRow{Path: it.FilePath, Size: it.FileSize, Updated: it.UpdatedTime.Time, Href: href(it.FilePath)})
	}
	slices.SortStableFunc(rows, func(a, b logFileRow) int {
		if c := b.Updated.Compare(a.Updated); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	})
	return rows
}

// logList is the model of the table of the log files. Total is how many files
// there are before the search. Denied is the Virtual Hub Administrator whom
// no_read_log_file keeps from the list; Controller the server that, as the
// controller of a cluster, lists no files. Neither has a table.
type logList struct {
	Files      []logFileRow
	Total      int
	Query      string
	Denied     bool
	Controller bool
}

// Option is the Admin Option that denies the list, for the text that names it.
func (logList) Option() string { return optNoReadLogFile }

// serverLogTabs are the tabs of the Log page of the server.
func serverLogTabs() []Tab {
	return []Tab{
		{Path: "/server/log", Key: "serverlog.tab_files"},
		{Path: "/server/log/syslog", Key: "serverlog.tab_syslog"},
	}
}

// serverLogDownloadURL is the download of the file path from the server's page.
func serverLogDownloadURL(path string) string {
	return "/server/log/download?file=" + url.QueryEscape(path)
}

// hubLogDownloadURL is the download of the file path from the page of the Hub hub.
func hubLogDownloadURL(hub, path string) string {
	return hubURL("/hub/logfiles/download", hub) + "&file=" + url.QueryEscape(path)
}

// readLogFiles reads the list of the log files: all of them for the Server
// Administrator, those of its Hub for a Virtual Hub Administrator.
func (s *Server) readLogFiles(ctx context.Context, sess *Session) ([]rpcapi.EnumLogFileItem, error) {
	got, err := s.d.API.EnumLogFile(ctx, sess.Cred)
	if err != nil {
		return nil, err
	}
	return got.LogFiles, nil
}

// isAPICode reports whether err is the server's answer with the code.
func isAPICode(err error, code int) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == code
}

// logQuery is the search text of the request, trimmed; ok is false when it is
// longer than the form allows.
func logQuery(r *http.Request) (q string, ok bool) {
	q = strings.TrimSpace(r.URL.Query().Get("q"))
	return q, utf8.RuneCountInString(q) <= maxLogQuery
}

// serverLogData is the model of the Log page of the server, the tab of the
// files. Hub is empty: the search form has no Hub.
type serverLogData struct {
	logList
	Tabs []Tab
	Hub  string
}

// Action is where the search form goes.
func (serverLogData) Action() string { return "/server/log" }

// ClearURL is the list with no search.
func (serverLogData) ClearURL() string { return "/server/log" }

// serverLog is the list of all the log files of the server.
func (s *Server) serverLog(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	q, ok := logQuery(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	d := serverLogData{Tabs: serverLogTabs()}
	d.Query = q
	var items []rpcapi.EnumLogFileItem
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		items, err = s.readLogFiles(ctx, sess)
		return err
	})
	switch {
	case rpc.IsNotSupported(err):
		d.Controller = true
	case err != nil:
		s.readFailed(w, r, sess, "EnumLogFile", gen, err)
		return
	default:
		d.Total = len(items)
		d.Files = logFileRows(items, q, serverLogDownloadURL)
	}
	s.rnd.Page(w, r, "server_log", d)
}

// hubLogFilesData is the model of the Log Files page of a Hub.
type hubLogFilesData struct {
	hubPage
	logList
}

// Action is where the search form goes.
func (hubLogFilesData) Action() string { return "/hub/logfiles" }

// ClearURL is the list of the Hub with no search.
func (d hubLogFilesData) ClearURL() string { return hubURL("/hub/logfiles", d.Hub) }

// hubLogFiles is the list of the log files of a Hub, for both roles.
func (s *Server) hubLogFiles(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	q, ok := logQuery(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	var d hubLogFilesData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Query = q
	if d.Opts.blocks(sess, optNoReadLogFile) {
		d.Denied = true
		s.rnd.Page(w, r, "hub_logfiles", d)
		return
	}
	var items []rpcapi.EnumLogFileItem
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		items, err = s.readLogFiles(ctx, sess)
		return err
	})
	switch {
	case err == nil:
		items = filterLogFiles(items, d.Hub)
		d.Total = len(items)
		d.Files = logFileRows(items, q, func(p string) string { return hubLogDownloadURL(d.Hub, p) })
	case sess.Cred.Username != "" && isAPICode(err, errNotEnoughRight):
		d.Denied = true
	case rpc.IsNotSupported(err):
		d.Controller = true
	default:
		s.hubReadErr(w, r, sess, "EnumLogFile", gen, err)
		return
	}
	s.rnd.Page(w, r, "hub_logfiles", d)
}

// logChunkWriteTimeout is how long the browser has to take a piece of a
// download: the write deadline moves forward by as much before every piece,
// since the WriteTimeout of the HTTP server would cut any download longer than
// that.
const logChunkWriteTimeout = 60 * time.Second

// logNameChar tells whether c stays as it is in the name of a downloaded file.
func logNameChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-'
}

// logContentDisposition is the Content-Disposition of the download of the file
// at path: the path with "/" made "_", so that the files of two Hubs do not
// get the same name. In the plain filename every other character, out of
// [A-Za-z0-9._-], is "_"; when that changed the name, filename* (RFC 6266,
// RFC 5987) has the name itself in UTF-8, each byte out of that set
// percent-encoded (RFC 5987 lets any byte be, "&" included).
func logContentDisposition(path string) string {
	name := strings.ReplaceAll(path, "/", "_")
	plain := strings.Map(func(c rune) rune {
		if c < utf8.RuneSelf && logNameChar(byte(c)) {
			return c
		}
		return '_'
	}, name)
	v := `attachment; filename="` + plain + `"`
	if plain == name {
		return v
	}
	var enc strings.Builder
	for i := 0; i < len(name); i++ {
		if c := name[i]; logNameChar(c) {
			enc.WriteByte(c)
		} else {
			fmt.Fprintf(&enc, "%%%02X", c)
		}
	}
	return v + "; filename*=UTF-8''" + enc.String()
}

// logFileParam is the file of a download request: exactly one, not empty.
func logFileParam(r *http.Request) (string, bool) {
	v := r.URL.Query()["file"]
	if len(v) != 1 || v[0] == "" {
		return "", false
	}
	return v[0], true
}

// logListURL is the list of the files the page of the Hub hub shows, the
// server's with no Hub.
func logListURL(hub string) string {
	if hub == "" {
		return "/server/log"
	}
	return hubURL("/hub/logfiles", hub)
}

// maxAuditObject is the longest Object of an audit event, in bytes.
const maxAuditObject = 255

// auditObject is s cut to maxAuditObject bytes on a character boundary: the
// file of a request refused before it matched the list is the browser's text,
// of any length.
func auditObject(s string) string {
	if len(s) <= maxAuditObject {
		return s
	}
	n := maxAuditObject
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.ToValidUTF8(s[:n], "")
}

// auditLogDownload records the outcome of the download of the file at path.
func (s *Server) auditLogDownload(r *http.Request, sess *Session, hub, path, result string) {
	s.audit(r, audit.Event{Action: "logfile_downloaded", Role: roleOf(sess), Hub: hub, Object: auditObject(path), Method: "ReadLogFile", Result: result})
}

// sendLogFile answers the download of the file path among items, the list of
// the page of the Hub hub (already filtered) or of the server: a path that is
// not exactly in the list never reaches ReadLogFile.
func (s *Server) sendLogFile(w http.ResponseWriter, r *http.Request, sess *Session, items []rpcapi.EnumLogFileItem, path, hub string) {
	i := slices.IndexFunc(items, func(it rpcapi.EnumLogFileItem) bool { return it.FilePath == path })
	if i < 0 {
		s.auditLogDownload(r, sess, hub, path, "refused")
		s.errorText(w, r, http.StatusNotFound, "logfiles.gone", logListURL(hub))
		return
	}
	s.streamLogFile(w, r, sess, items[i], hub)
}

// serverLogDownload is the download of a log file from the server's page.
func (s *Server) serverLogDownload(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	path, ok := logFileParam(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", logListURL(""))
		return
	}
	var items []rpcapi.EnumLogFileItem
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		items, err = s.readLogFiles(ctx, sess)
		return err
	})
	switch {
	case rpc.IsNotSupported(err):
		s.auditLogDownload(r, sess, "", path, "refused")
		s.errorText(w, r, http.StatusConflict, "logfiles.controller", logListURL(""))
		return
	case err != nil:
		s.auditLogDownload(r, sess, "", path, "failed")
		s.readFailed(w, r, sess, "EnumLogFile", gen, err)
		return
	}
	s.sendLogFile(w, r, sess, items, path, "")
}

// hubLogDownload is the download of a log file from the page of a Hub, for
// both roles: only a file of that Hub.
func (s *Server) hubLogDownload(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	path, ok := logFileParam(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	var d hubPage
	if !s.openHubPage(w, r, sess, &d) {
		return
	}
	if d.Opts.blocks(sess, optNoReadLogFile) {
		s.auditLogDownload(r, sess, d.Hub, path, "refused")
		s.errorText(w, r, http.StatusForbidden, "logfiles.denied", logListURL(d.Hub), optNoReadLogFile)
		return
	}
	var items []rpcapi.EnumLogFileItem
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		items, err = s.readLogFiles(ctx, sess)
		return err
	})
	switch {
	case err == nil:
	case sess.Cred.Username != "" && isAPICode(err, errNotEnoughRight):
		s.auditLogDownload(r, sess, d.Hub, path, "refused")
		s.errorText(w, r, http.StatusForbidden, "logfiles.denied", logListURL(d.Hub), optNoReadLogFile)
		return
	case rpc.IsNotSupported(err):
		s.auditLogDownload(r, sess, d.Hub, path, "refused")
		s.errorText(w, r, http.StatusConflict, "logfiles.controller", logListURL(d.Hub))
		return
	default:
		s.auditLogDownload(r, sess, d.Hub, path, "failed")
		s.hubReadErr(w, r, sess, "EnumLogFile", gen, err)
		return
	}
	s.sendLogFile(w, r, sess, filterLogFiles(items, d.Hub), path, d.Hub)
}

// streamLogFile sends the file item of the list, exactly its FileSize bytes,
// one ReadLogFile at a time, each in a withRPC of its own: a download of
// minutes never holds the gate exclusiveRPC waits for. hub is the Hub of the
// page, empty for the server's. Until the first piece is read the request is
// answered with an error page; after it, a failure can only abort the
// response, so that the browser, told the Content-Length, does not keep a
// truncated file as complete.
func (s *Server) streamLogFile(w http.ResponseWriter, r *http.Request, sess *Session, item rpcapi.EnumLogFileItem, hub string) {
	path, size := item.FilePath, item.FileSize
	if size == logFileTooBig {
		s.auditLogDownload(r, sess, hub, path, "refused")
		s.errorText(w, r, http.StatusConflict, "logfiles.too_big", logListURL(hub))
		return
	}
	// sent is how many bytes of the file the browser has been given.
	var sent uint32
	// abort ends the response of a download that has begun. The operational
	// log has what the audit event does not (its Detail never carries values):
	// the path, the bytes sent and why it stopped.
	abort := func(reason string, err error) {
		log := s.d.Audit.Slog()
		attrs := []any{"method", "ReadLogFile", "path", path, "sent", sent, "size", size}
		if hub != "" {
			attrs = append(attrs, "hub", hub)
		}
		if r.Context().Err() != nil {
			log.Info("log file download interrupted: client gone", attrs...)
		} else {
			attrs = append(attrs, "reason", reason)
			if err != nil {
				attrs = append(attrs, "err", err.Error())
			}
			log.Error("log file download interrupted", attrs...)
		}
		s.auditLogDownload(r, sess, hub, path, "failed")
		panic(http.ErrAbortHandler)
	}
	rc := http.NewResponseController(w)
	started := false
	start := func() {
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Length", strconv.FormatUint(uint64(size), 10))
		h.Set("Content-Disposition", logContentDisposition(path))
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		started = true
	}
	if r.Method == http.MethodHead {
		// The headers of the GET, and no body: nothing is read from the
		// server and nothing downloaded, so there is nothing to audit.
		start()
		return
	}
	for off := uint32(0); off < size; {
		if err := rc.SetWriteDeadline(time.Now().Add(logChunkWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			abort("deadline", err)
		}
		if err := r.Context().Err(); err != nil {
			if !started {
				s.auditLogDownload(r, sess, hub, path, "failed")
				return // nobody to answer
			}
			abort("client gone", err)
		}
		var piece []byte
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			got, err := s.d.API.ReadLogFile(ctx, sess.Cred, rpcapi.ReadLogFile{FilePath: path, Offset: off})
			piece = got.Buffer
			return err
		})
		if started {
			if err != nil {
				if r.Context().Err() == nil {
					// An unreachable server or a changed certificate is
					// published at once, as failRPC does.
					s.observe(gen, err)
				}
				abort("rpc error", err)
			}
			if len(piece) == 0 {
				// An empty piece before the end: the file was deleted
				// (rotation, disk space) while it was sent.
				abort("short read", nil)
			}
		} else {
			switch {
			case err == nil && len(piece) == 0, isAPICode(err, errNotFound):
				s.auditLogDownload(r, sess, hub, path, "refused")
				s.errorText(w, r, http.StatusNotFound, "logfiles.gone", logListURL(hub))
				return
			case sess.Cred.Username != "" && isAPICode(err, errNotEnoughRight):
				s.auditLogDownload(r, sess, hub, path, "refused")
				s.errorText(w, r, http.StatusForbidden, "logfiles.denied", logListURL(hub), optNoReadLogFile)
				return
			case rpc.IsNotSupported(err):
				s.auditLogDownload(r, sess, hub, path, "refused")
				s.errorText(w, r, http.StatusConflict, "logfiles.controller", logListURL(hub))
				return
			case err != nil:
				s.auditLogDownload(r, sess, hub, path, "failed")
				if hub != "" {
					s.hubReadErr(w, r, sess, "ReadLogFile", gen, err)
				} else {
					s.readFailed(w, r, sess, "ReadLogFile", gen, err)
				}
				return
			}
			start()
		}
		// The file may have grown since the list: no more than the list said.
		n := min(uint32(len(piece)), size-off)
		if _, err := w.Write(piece[:n]); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				abort("deadline", err)
			}
			abort("write error", err)
		}
		off += n
		sent = off
	}
	if !started {
		start() // an empty file, which the server does not list
	}
	s.auditLogDownload(r, sess, hub, path, "ok")
}
