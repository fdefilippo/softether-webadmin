// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"runtime"
	"strings"
	"syscall"
	"unicode"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/config"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

type dashboardData struct {
	Info   rpcapi.ServerInfo
	Status rpcapi.ServerStatus
	// Notice is the localized result message of a POST, or "".
	Notice string
	// NoticeWarn shows Notice as a warning.
	NoticeWarn bool
	// AdminMsg is the message of the server for the administrator, on the
	// first dashboard of the session; empty when there is none.
	AdminMsg adminMsgView
	// EasySetup offers Easy Setup: the server is new (easySetupOffer).
	EasySetup bool
}

// adminMsgFold is how many lines of the message of the server the dashboard
// shows before it folds the rest.
const adminMsgFold = 10

// adminMsgView is the message of the server for the administrator as the
// dashboard shows it: Head is the first adminMsgFold lines, Rest the others
// (folded), More how many lines Rest has. It is the text of the server, never
// HTML.
type adminMsgView struct {
	Head, Rest string
	More       int
}

// newAdminMsgView is the view of the message msg as the server sent it: the
// line ends are made "\n", bytes that are not UTF-8 are replaced, and the
// blank lines and spaces around the text are dropped. A message of spaces
// alone is no message.
func newAdminMsgView(msg string) adminMsgView {
	msg = strings.ToValidUTF8(msg, "\uFFFD")
	msg = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(msg)
	msg = strings.TrimRightFunc(msg, unicode.IsSpace)
	// The indentation of the first line that has text is the message's.
	for {
		i := strings.IndexByte(msg, '\n')
		if i < 0 || strings.TrimSpace(msg[:i]) != "" {
			break
		}
		msg = msg[i+1:]
	}
	if strings.TrimSpace(msg) == "" {
		return adminMsgView{}
	}
	lines := strings.Split(msg, "\n")
	if len(lines) <= adminMsgFold {
		return adminMsgView{Head: msg}
	}
	return adminMsgView{
		Head: strings.Join(lines[:adminMsgFold], "\n"),
		Rest: strings.Join(lines[adminMsgFold:], "\n"),
		More: len(lines) - adminMsgFold,
	}
}

// readAdminMsg reads the message of the server for the administrator
// (GetAdminMsg, which Server Manager shows when it connects). A server that
// does not answer it has no message to show: the failure is logged and the
// dashboard goes on.
func (s *Server) readAdminMsg(r *http.Request, sess *Session) adminMsgView {
	var got rpcapi.Msg
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetAdminMsg(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.observe(gen, err)
		s.d.Audit.Slog().Debug("message for the administrator not read", "method", "GetAdminMsg", "err", err.Error())
		return adminMsgView{}
	}
	return newAdminMsgView(string(got.Msg))
}

// hubAdminHome sends a Virtual Hub Administrator, who has no dashboard, to the
// Status page of their Hub (homePath); the server administrator goes on.
func (s *Server) hubAdminHome(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sess, ok := SessionFrom(r.Context()); ok && sess.Cred.Username != "" {
			s.redirect(w, r, homePath(sess))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	// The first access leads here with what became of its "TLS 1.3 only" box.
	notice, warn := s.queryNotice(r, setupNotices)
	s.renderDashboard(w, r, sess, notice, warn)
}

// renderDashboard shows the dashboard with notice, as a warning if warn.
func (s *Server) renderDashboard(w http.ResponseWriter, r *http.Request, sess *Session, notice string, warn bool) {
	var info rpcapi.ServerInfo
	var status rpcapi.ServerStatus
	method := "GetServerInfo"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		info, err = s.d.API.GetServerInfo(ctx, sess.Cred)
		if err != nil {
			return err
		}
		method = "GetServerStatus"
		status, err = s.d.API.GetServerStatus(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.failRPC(w, r, sess, method, callError(gen, err))
		return
	}
	// The page a server administrator lands on tells the role of the server
	// in a cluster to the login form (serverRole).
	s.role.set(status.ServerType)
	d := dashboardData{Info: info, Status: status, Notice: notice, NoticeWarn: warn}
	// The message of the server is asked for once in a session, now that the
	// dashboard is going to be shown: a dashboard that failed above has not
	// used the session's one time.
	if s.d.Sessions.TakeAdminMsg(sess.ID) {
		d.AdminMsg = s.readAdminMsg(r, sess)
	}
	d.EasySetup = s.easySetupOffer(r, sess, status.ServerType)
	// The adminip.txt warning comes from the layout (View.AdminIP).
	s.rnd.Page(w, r, "dashboard", d)
}

// restrictAdminIP rewrites adminip.txt so that only loopback may administer
// the server, after an explicit confirmation (confirm=yes), and shows the
// backup path.
func (s *Server) restrictAdminIP(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil || r.PostFormValue("confirm") != "yes" {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/dashboard")
		return
	}
	backup, err := softether.RestrictToLoopback(s.d.Cfg.AdminIPPath, s.d.Now())
	if err != nil {
		s.audit(r, audit.Event{Action: "adminip_restricted", Role: roleServerAdmin, Result: "error"})
		s.d.Audit.Slog().Error("restrict adminip.txt failed", "err", err.Error())
		msg := s.text(r, "error.internal")
		if errors.Is(err, syscall.EROFS) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			// Typically the VPN server's state directory was created after
			// the daemon started, so it is outside the unit's writable paths
			// (ReadWritePaths=-/var/lib/softether), or adminip_path is wrong
			// (on Windows, a VPN server installed after softether-webadmin).
			msg = s.adminIPWriteFailed(r)
		}
		s.errorPage(w, r, http.StatusInternalServerError, ErrorData{Message: msg, Back: "/dashboard"})
		return
	}
	s.audit(r, audit.Event{Action: "adminip_restricted", Role: roleServerAdmin, Result: "ok"})
	if backup == "" {
		s.renderDashboard(w, r, sess, s.text(r, "adminip.done_nobackup"), false)
		return
	}
	s.renderDashboard(w, r, sess, s.text(r, "adminip.done", backup), false)
}

// adminIPWriteFailed is the message of a failed write of adminip.txt: what
// to check in the configuration file the daemon read, and how to restart it
// on its operating system.
func (s *Server) adminIPWriteFailed(r *http.Request) string {
	path := s.d.Cfg.Path
	if path == "" {
		path = config.DefaultPath
	}
	goos := s.d.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	key := "adminip.write_failed"
	if goos == "windows" {
		key = "adminip.write_failed_windows"
	}
	return s.text(r, key, s.d.Cfg.AdminIPPath, path)
}

// --- pages without a session requirement ----------------------------------

type statusData struct{ State string }

// status is the htmx fragment polled by the "uncertain" page. It re-probes
// when the last probe is older than statusMaxAge. The "unreachable" page
// polls it with from=unreachable: once the server answers again the browser
// is sent to "/", which the gate routes.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	st := s.probeIfStale(r.Context(), statusMaxAge)
	if r.URL.Query().Get("from") == "unreachable" && st != softether.StateUnreachable {
		s.redirect(w, r, "/")
		return
	}
	s.rnd.Fragment(w, r, "status", statusData{State: st.String()})
}

func (s *Server) unreachable(w http.ResponseWriter, r *http.Request) {
	s.rnd.Page(w, r, "unreachable", nil)
}

type certMismatchData struct {
	Pinned, Presented string
	Command           string
}

func (s *Server) certMismatch(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	mm := s.mismatch
	s.mu.RUnlock()
	s.rnd.Page(w, r, "certmismatch", certMismatchData{
		Pinned: mm.Pinned, Presented: mm.Presented,
		Command: "softether-webadmin trust-server-cert --fingerprint " + mm.Presented,
	})
}
