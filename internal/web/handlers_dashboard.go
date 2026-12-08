// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"runtime"
	"syscall"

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
	s.renderDashboard(w, r, sess, "")
}

func (s *Server) renderDashboard(w http.ResponseWriter, r *http.Request, sess *Session, notice string) {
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
	// The adminip.txt warning comes from the layout (View.AdminIP).
	s.rnd.Page(w, r, "dashboard", dashboardData{Info: info, Status: status, Notice: notice})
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
		s.renderDashboard(w, r, sess, s.text(r, "adminip.done_nobackup"))
		return
	}
	s.renderDashboard(w, r, sess, s.text(r, "adminip.done", backup))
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
