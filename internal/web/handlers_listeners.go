// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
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
	UDP             udpCard
}

// udpCard is the model of the UDP card of the Listeners page: the UDP port
// list, its form and the protocols that listen on it now.
type udpCard struct {
	Ports string // the canonical list just read
	// Unsupported: the server has no UDP port list (GetPortsUDP), as the
	// Stable Edition; the card says how to set the OpenVPN ports there.
	Unsupported        bool
	OpenVPN, WireGuard bool // on, as just read
	// Value is shown in the field: what was typed after a field error, the
	// list just read otherwise. Orig is the hidden orig_ports: the submitted
	// one after a field error (a corrected resubmission still detects a
	// concurrent change), the list just read otherwise.
	Value, Orig     string
	Error, Conflict string
	// ReadFailed is the method whose read failed: the card says so and has
	// no form, the TCP card still works.
	ReadFailed string
}

// UsedBy is the catalog key of the line that says which protocols listen on
// the UDP ports now.
func (c udpCard) UsedBy() string {
	switch {
	case c.Ports == "":
		return "listeners.udp_empty"
	case c.OpenVPN && c.WireGuard:
		return "listeners.udp_used_both"
	case c.OpenVPN:
		return "listeners.udp_used_openvpn"
	case c.WireGuard:
		return "listeners.udp_used_wireguard"
	}
	return "listeners.udp_used_none"
}

// Shared reports whether OpenVPN and WireGuard are both on with some UDP
// port: SoftEther 5.2 asks OpenVPN first which protocol a new UDP client
// speaks, and OpenVPN takes about 9 WireGuard clients in 256
// (test/integration/wireguard_openvpn_test.go), so the card warns.
func (c udpCard) Shared() bool {
	return c.Ports != "" && c.OpenVPN && c.WireGuard
}

var listenerNotices = map[string]bool{"listeners.created": true, "listeners.enabled": true, "listeners.disabled": true, "listeners.deleted": true, "listeners.udp_saved": true, "listeners.udp_unchanged": true}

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

// readListeners reads into d what the Listeners page shows, under one RPC
// gate hold: the TCP listeners, the UDP port list and whether OpenVPN and
// WireGuard are on. On failure it also returns the method that failed.
//
// Unless udpNeeded, a failed read of the UDP card that the server answered
// (a refusal, or a reply that does not decode) is kept in d.UDP.ReadFailed
// and the page is shown: the Listeners page is how a broken server is mended,
// and its TCP card needs only EnumListener. An unauthorized answer or a
// failed connection still fails the page, as on any other.
func (s *Server) readListeners(r *http.Request, sess *Session, d *listenersData, udpNeeded bool) (string, uint64, error) {
	method := "EnumListener"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		list, err := s.d.API.EnumListener(ctx, sess.Cred)
		if err != nil {
			return err
		}
		d.Rows = nil
		for _, l := range list.ListenerList {
			d.Rows = append(d.Rows, listenerRow{l.Ports, l.Enables, l.Errors, l.Ports == s.protectedPort})
		}
		var p protocolsData
		if method, err = s.loadUDPUsers(ctx, sess.Cred, &p); err != nil {
			if udpNeeded || !udpCardFailure(err) {
				return err
			}
			s.d.Audit.Slog().Warn("udp card unreadable", "method", method, "err", err.Error())
			d.UDP = udpCard{ReadFailed: method}
			return nil
		}
		d.UDP.Ports, d.UDP.Unsupported, d.UDP.OpenVPN, d.UDP.WireGuard = p.Ports, p.PortsUnsupported, p.OpenVPN, p.WireGuard
		d.UDP.Value, d.UDP.Orig = p.Ports, p.Ports
		return nil
	})
	return method, gen, err
}

// udpCardFailure reports whether err, from a read of the UDP card, is one the
// card shows by itself: the server answered, with a refusal or a reply that
// does not decode, and not with "unauthorized".
func udpCardFailure(err error) bool {
	if errors.Is(err, rpc.ErrUnauthorized) {
		return false
	}
	var api *rpc.APIError
	return errors.As(err, &api) || errors.Is(err, rpc.ErrMalformed) || errors.Is(err, softether.ErrMalformed)
}

// renderListeners reads the page and shows it with status; d carries the
// notice or the validation error to show with it.
func (s *Server) renderListeners(w http.ResponseWriter, r *http.Request, status int, d listenersData) {
	sess, _ := SessionFrom(r.Context())
	if method, gen, err := s.readListeners(r, sess, &d, false); err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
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

// listenersUDP saves the UDP port list of the UDP card (SetPortsUDP). The
// list is compared against the one the form was shown with (orig_ports),
// read again under the lock.
func (s *Server) listenersUDP(w http.ResponseWriter, r *http.Request) {
	if s.protectedPort == 0 {
		s.errorText(w, r, http.StatusServiceUnavailable, "listeners.bad_config", "/dashboard")
		return
	}
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil || len(r.PostForm["ports"]) != 1 || len(r.PostForm["orig_ports"]) != 1 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/listeners")
		return
	}
	raw, orig := r.PostForm.Get("ports"), r.PostForm.Get("orig_ports")
	if !wellFormedOrigPorts(orig) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/listeners")
		return
	}
	unlock := s.objects.Lock("ports-udp")
	defer unlock()
	d := listenersData{}
	// The write needs the list just read (orig_ports): no UDP card without it.
	if method, gen, err := s.readListeners(r, sess, &d, true); err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	// The field is changed when its canonical form is not the original.
	ports, key := parseUDPPorts(raw)
	if key != "" {
		d.UDP.Error, d.UDP.Orig = s.text(r, key), orig
		if len(raw) <= maxPortsInput {
			d.UDP.Value = raw
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "listeners", d)
		return
	}
	if canonicalPorts(ports) == orig {
		s.redirect(w, r, "/server/listeners?notice=listeners.udp_unchanged")
		return
	}
	if d.UDP.Ports != orig {
		d.UDP.Conflict = s.text(r, "protocols.ports_conflict", s.portsText(r, d.UDP.Ports))
		s.rnd.PageStatus(w, r, http.StatusConflict, "listeners", d)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetPortsUDP"}, func(ctx context.Context) error {
		_, err := s.d.API.SetPortsUDP(ctx, sess.Cred, rpcapi.UDPPorts{Ports: ports})
		return err
	})
	s.audit(r, audit.Event{Action: "udp_ports_changed", Role: roleServerAdmin, Method: "SetPortsUDP", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, "/server/listeners?notice=listeners.udp_saved")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		var current rpcapi.UDPPorts
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			var err error
			current, err = s.d.API.GetPortsUDP(ctx, sess.Cred)
			return err
		}) {
			display = &WriteDisplay{Text: s.text(r, "protocols.ports_current", s.portsText(r, canonicalPorts(current.Ports)))}
		}
	}
	s.renderWriteResult(w, r, sess, "SetPortsUDP", outcome, err, display)
}
