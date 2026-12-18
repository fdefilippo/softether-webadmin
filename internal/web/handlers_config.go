// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

// The Backup page of the server (spec 6b, 5.1 and 5.2): the download of the
// current configuration, sealed with the fingerprint that tells later whether
// the file was altered, and the form that uploads a configuration to restore
// (handlers_config_restore.go).

// configPath is the Backup page; the pages and forms of the restore are under it.
const configPath = "/server/config"

// configNameLen is how many characters of the fingerprint the audit event and
// the name of the downloaded file carry.
const configNameLen = 12

// configHostChar tells whether c stays in the host name of a downloaded file's
// name.
func configHostChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-'
}

// configFileName is the name of the file to download:
// vpn_server_<host>_<YYYYMMDD-hhmmss>Z_<12 hex of sum>.config, with the time in
// UTC and the host name as the server reports it, cut down to the letters,
// digits, "-" and "." of its bytes ("server" if none is left).
func configFileName(host string, at time.Time, sum string) string {
	var b strings.Builder
	for i := 0; i < len(host); i++ {
		if configHostChar(host[i]) {
			b.WriteByte(host[i])
		}
	}
	name := b.String()
	if name == "" {
		name = "server"
	}
	return "vpn_server_" + name + "_" + at.UTC().Format("20060102-150405") + "Z_" + sum[:min(len(sum), configNameLen)] + ".config"
}

// configPage is the Backup page: the download, the session's restore
// awaiting confirmation if there is one, and the form to restore.
func (s *Server) configPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	s.rnd.Page(w, r, "server_config", s.configPageData(sess))
}

// auditConfigDownload records the outcome of a download; object is the
// fingerprint's start, empty when the configuration was not read.
func (s *Server) auditConfigDownload(r *http.Request, sess *Session, object, result string) {
	s.audit(r, audit.Event{Action: "config_downloaded", Role: roleOf(sess), Object: object, Method: "GetConfig", Result: result})
}

// configDownload sends the current configuration of the server as a file:
// GetConfig, sealed by softcfg.Seal. Nothing of the file reaches the log. A
// file served in full is the copy a restore awaiting confirmation of the
// session needs, if the restore was uploaded before the download started
// (pendingStore.MarkBackup), and the copy a change of the Internet services
// needs (backupMarks).
func (s *Server) configDownload(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	started := s.d.Now()
	if r.Method != http.MethodGet {
		// A HEAD would read the whole configuration for nothing.
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var data []byte
	var host string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetConfig(ctx, sess.Cred)
		if err != nil {
			return err
		}
		data = got.FileData
		// The host name only names the file: a server that does not tell it
		// gets the name "server".
		if info, err := s.d.API.GetServerInfo(ctx, sess.Cred); err == nil {
			host = info.ServerHostName
		}
		return nil
	})
	if err != nil {
		s.auditConfigDownload(r, sess, "", "failed")
		s.readFailed(w, r, sess, "GetConfig", gen, err)
		return
	}
	file, sum := softcfg.Seal(data)
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+configFileName(host, s.d.Now(), sum)+`"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Length", strconv.Itoa(len(file)))
	_, werr := w.Write(file)
	s.auditConfigDownload(r, sess, sum[:configNameLen], "ok")
	if werr != nil {
		return
	}
	if cur, ok := configSummary(data); ok {
		// Writing the file may have taken long. If an exclusive operation ran
		// since the read (a restore, a change of the Internet services: its
		// restart cleared every mark, and the server keeps the ConfigRevision)
		// the copy is of a configuration that is no longer there: no mark.
		s.publishCurrent(gen, func() {
			s.pending.MarkBackup(sess.ID, started, cur.Revision)
			s.backups.Mark(sess.ID, cur.Revision)
		})
	}
}
