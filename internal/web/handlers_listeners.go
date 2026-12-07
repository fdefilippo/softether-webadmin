// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// listenerPort deliberately accepts decimal digits only, before bounded parsing.
func listenerPort(raw string) (uint32, bool) {
	if raw == "" {
		return 0, false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	return uint32(n), err == nil && n != 0
}
func protectedListenerPort(raw string) uint32 {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return 0
	}
	p := u.Port()
	if p == "" {
		if strings.HasSuffix(u.Host, ":") {
			return 0
		}
		p = "443"
	}
	n, ok := listenerPort(p)
	if !ok {
		return 0
	}
	return n
}

type listenerRow struct {
	Port                      uint32
	Enabled, Error, Protected bool
}
type listenersData struct {
	Rows   []listenerRow
	Notice string
	Error  string // validation error of a row action
	// PortError is the validation error of the add form; Port is what was
	// typed there, shown again.
	PortError, Port string
}

var listenerNotices = map[string]bool{"listeners.created": true, "listeners.enabled": true, "listeners.disabled": true, "listeners.deleted": true}

func (s *Server) listeners(w http.ResponseWriter, r *http.Request) {
	if s.protectedPort == 0 {
		s.errorText(w, r, http.StatusServiceUnavailable, "listeners.bad_config", "/dashboard")
		return
	}
	d := listenersData{}
	if key := r.URL.Query().Get("notice"); listenerNotices[key] {
		d.Notice = s.text(r, key)
	}
	s.renderListeners(w, r, http.StatusOK, d)
}

// renderListeners reads the listener list and shows the page with status;
// d carries the notice or the validation error to show with it.
func (s *Server) renderListeners(w http.ResponseWriter, r *http.Request, status int, d listenersData) {
	sess, _ := SessionFrom(r.Context())
	var list rpcapi.ListenerList
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		list, err = s.d.API.EnumListener(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.failRPC(w, r, sess, "EnumListener", callError(gen, err))
		return
	}
	for _, l := range list.ListenerList {
		d.Rows = append(d.Rows, listenerRow{l.Ports, l.Enables, l.Errors, l.Ports == s.protectedPort})
	}
	s.rnd.PageStatus(w, r, status, "listeners", d)
}

// listenerInputError shows the listeners page again with key as the error:
// under the port field for the add form (keeping what was typed), as an alert
// for the per-row buttons.
func (s *Server) listenerInputError(w http.ResponseWriter, r *http.Request, status int, action, key string) {
	d := listenersData{}
	if action == "create" {
		d.PortError = s.text(r, key)
		if v := r.PostFormValue("port"); len(v) <= 16 {
			d.Port = v
		}
	} else {
		d.Error = s.text(r, key)
	}
	s.renderListeners(w, r, status, d)
}
func (s *Server) listenerAction(w http.ResponseWriter, r *http.Request) {
	if s.protectedPort == 0 {
		s.errorText(w, r, http.StatusServiceUnavailable, "listeners.bad_config", "/dashboard")
		return
	}
	sess, _ := SessionFrom(r.Context())
	action := strings.TrimPrefix(r.URL.Path, "/server/listeners/")
	if err := r.ParseForm(); err != nil {
		s.listenerInputError(w, r, http.StatusBadRequest, action, "listeners.bad_port")
		return
	}
	port, ok := listenerPort(r.PostFormValue("port"))
	if !ok {
		s.listenerInputError(w, r, http.StatusBadRequest, action, "listeners.bad_port")
		return
	}
	if (action == "disable" || action == "delete") && port == s.protectedPort {
		s.listenerInputError(w, r, http.StatusConflict, action, "listeners.protected_refused")
		return
	}
	canonical := strconv.FormatUint(uint64(port), 10)
	if action == "delete" && r.PostFormValue("confirm") != "yes" {
		s.confirm(w, r, ConfirmData{TitleKey: "listeners.confirm_delete", Args: []any{port}, Action: "/server/listeners/delete", Fields: map[string]string{"port": canonical}, Back: "/server/listeners", Danger: true})
		return
	}
	unlock := s.objects.Lock("listener:" + canonical)
	defer unlock()
	method, event, notice := "EnableListener", "listener_enabled", "listeners.enabled"
	switch action {
	case "create":
		method, event, notice = "CreateListener", "listener_created", "listeners.created"
	case "disable":
		event, notice = "listener_disabled", "listeners.disabled"
	case "delete":
		method, event, notice = "DeleteListener", "listener_deleted", "listeners.deleted"
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: method}, func(ctx context.Context) error {
		in := rpcapi.Listener{Port: port, Enable: action == "create" || action == "enable"}
		var err error
		switch action {
		case "create":
			_, err = s.d.API.CreateListener(ctx, sess.Cred, in)
		case "delete":
			_, err = s.d.API.DeleteListener(ctx, sess.Cred, in)
		default:
			_, err = s.d.API.EnableListener(ctx, sess.Cred, in)
		}
		return err
	})
	result := "ok"
	if outcome == WriteRefused {
		result = "refused"
	}
	if outcome == WriteUncertain {
		result = "uncertain"
	}
	s.audit(r, audit.Event{Action: event, Role: roleServerAdmin, Method: method, Result: result})
	if outcome == WriteOK {
		s.redirect(w, r, "/server/listeners?notice="+notice)
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		var list rpcapi.ListenerList
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			var err error
			list, err = s.d.API.EnumListener(ctx, sess.Cred)
			return err
		}) {
			key := "listeners.current_absent"
			for _, l := range list.ListenerList {
				if l.Ports == port {
					key = "listeners.current_disabled"
					if l.Enables {
						key = "listeners.current_enabled"
					}
					break
				}
			}
			display = &WriteDisplay{Text: s.text(r, key, port)}
		}
	}
	s.renderWriteResult(w, r, sess, method, outcome, err, display)
}
