// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// etherIPRow is a row of the EtherIP IDs table. It has no password field: it
// is the only data of an ID that reaches the template.
type etherIPRow struct{ ID, Hub, User string }

// etherIPData is the model of the EtherIP IDs page. Input holds only what the
// add form shows again: id, hub and user, never the password.
type etherIPData struct {
	Rows          []etherIPRow
	Hubs          []string
	Notice, Error string
	Errors, Input map[string]string // by field name
}

var etherIPNotices = map[string]bool{"etherip.added": true, "etherip.deleted": true, "etherip.already_deleted": true}

// Limits of an EtherIP ID, in bytes (spec §5.4).
const (
	maxEtherIPID   = 511
	maxEtherIPName = 255
	// errNotFound is SoftEther's "object not found" (ERR_OBJECT_NOT_FOUND).
	errNotFound = 29
)

// validEtherIPID reports whether id is acceptable: 1 to 511 bytes, no control
// character. "*" (the wildcard) and any other printable text are allowed.
func validEtherIPID(id string) bool {
	return len(id) >= 1 && len(id) <= maxEtherIPID && !hasControl(id)
}

// readEtherIP reads the IDs and the Hubs the page shows. On failure it
// returns the method that failed. The passwords the server returns are
// dropped here.
func (s *Server) readEtherIP(r *http.Request, sess *Session) (etherIPData, string, uint64, error) {
	var d etherIPData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadEtherIP(ctx, sess.Cred, &d)
		return err
	})
	return d, method, gen, err
}

// loadEtherIP fills d; the caller holds an RPC gate mode.
func (s *Server) loadEtherIP(ctx context.Context, cred rpc.Credential, d *etherIPData) (string, error) {
	*d = etherIPData{}
	method := "EnumEtherIpId"
	var err error
	if d.Rows, err = s.loadEtherIPRows(ctx, cred); err != nil {
		return method, err
	}
	method = "EnumHub"
	d.Hubs, err = s.loadHubNames(ctx, cred)
	return method, err
}

// loadEtherIPRows reads the IDs, dropping the passwords the server returns.
// The caller holds an RPC gate mode.
func (s *Server) loadEtherIPRows(ctx context.Context, cred rpc.Credential) ([]etherIPRow, error) {
	list, err := s.d.API.EnumEtherIpId(ctx, cred)
	if err != nil {
		return nil, err
	}
	var rows []etherIPRow
	for _, e := range list.Settings {
		rows = append(rows, etherIPRow{ID: e.Id, Hub: e.HubName, User: e.UserName})
	}
	return rows, nil
}

func (d etherIPData) has(id string) bool {
	return slices.ContainsFunc(d.Rows, func(r etherIPRow) bool { return r.ID == id })
}

func (d etherIPData) hubOf(id string) string {
	for _, r := range d.Rows {
		if r.ID == id {
			return r.Hub
		}
	}
	return ""
}

func (s *Server) etherIP(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readEtherIP(r, sess)
	if err != nil {
		s.failRPC(w, r, sess, method, callError(gen, err))
		return
	}
	if key := r.URL.Query().Get("notice"); etherIPNotices[key] {
		d.Notice = s.text(r, key)
	}
	s.rnd.Page(w, r, "etherip", d)
}

// etherIPCurrent is the reconciliation text of an uncertain write: whether
// the ID is now on the server. It says nothing of the password.
func (s *Server) etherIPCurrent(r *http.Request, sess *Session, id string) *WriteDisplay {
	var current etherIPData
	if !s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		current.Rows, err = s.loadEtherIPRows(ctx, sess.Cred)
		return err
	}) {
		return nil
	}
	key := "etherip.current_absent"
	if current.has(id) {
		key = "etherip.current_present"
	}
	return &WriteDisplay{Text: s.text(r, key, id)}
}

func (s *Server) etherIPAdd(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/protocols/etherip") }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	var v [4]string
	for i, name := range []string{"id", "hub", "user", "password"} {
		vals := r.PostForm[name]
		if len(vals) != 1 {
			bad()
			return
		}
		v[i] = vals[0]
	}
	id, hub, user, password := v[0], v[1], v[2], v[3]
	if validEtherIPID(id) {
		unlock := s.objects.Lock("etherip:" + id)
		defer unlock()
	}
	d, method, gen, err := s.readEtherIP(r, sess)
	if err != nil {
		s.failRPC(w, r, sess, method, callError(gen, err))
		return
	}
	errs := map[string]string{}
	if !validEtherIPID(id) {
		errs["id"] = s.text(r, "etherip.id_bad")
	}
	if !slices.Contains(d.Hubs, hub) {
		errs["hub"] = s.text(r, "protocols.hub_unknown")
	}
	if user == "" || len(user) > maxEtherIPName || hasControl(user) {
		errs["user"] = s.text(r, "etherip.user_bad")
	}
	if len(password) > maxEtherIPName || hasControl(password) {
		errs["password"] = s.text(r, "etherip.password_bad")
	}
	status := http.StatusBadRequest
	if len(errs) == 0 && d.has(id) {
		// AddEtherIpId would overwrite the ID in silence.
		errs["id"] = s.text(r, "etherip.exists")
		status = http.StatusConflict
	}
	if len(errs) > 0 {
		d.Errors = errs
		// The form is shown again with what was typed, except the password.
		d.Input = map[string]string{}
		for name, val := range map[string]string{"id": id, "hub": hub, "user": user} {
			if len(val) <= maxEtherIPID {
				d.Input[name] = val
			}
		}
		s.rnd.PageStatus(w, r, status, "etherip", d)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "AddEtherIpId"}, func(ctx context.Context) error {
		_, err := s.d.API.AddEtherIpId(ctx, sess.Cred, rpcapi.EtherIpId{Id: id, HubName: hub, UserName: user, Password: password})
		return err
	})
	s.audit(r, audit.Event{Action: "etherip_added", Role: roleServerAdmin, Hub: hub, Method: "AddEtherIpId", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, "/server/protocols/etherip?notice=etherip.added")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		display = s.etherIPCurrent(r, sess, id)
	}
	s.renderWriteResult(w, r, sess, "AddEtherIpId", outcome, err, display)
}

func (s *Server) etherIPDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil || len(r.PostForm["id"]) != 1 || !validEtherIPID(r.PostForm.Get("id")) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/protocols/etherip")
		return
	}
	id := r.PostForm.Get("id")
	if r.PostForm.Get("confirm") != "yes" {
		s.confirm(w, r, ConfirmData{TitleKey: "etherip.confirm_delete", Args: []any{id}, Action: "/server/protocols/etherip/delete", Fields: map[string]string{"id": id}, Back: "/server/protocols/etherip", Danger: true})
		return
	}
	unlock := s.objects.Lock("etherip:" + id)
	defer unlock()
	// The Hub of the ID, for the audit, is the one on the server now. Only
	// the IDs are read: the Hubs are not needed to delete one.
	var d etherIPData
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		d.Rows, err = s.loadEtherIPRows(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.failRPC(w, r, sess, "EnumEtherIpId", callError(gen, err))
		return
	}
	hub := d.hubOf(id)
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteEtherIpId"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteEtherIpId(ctx, sess.Cred, rpcapi.EtherIpId{Id: id})
		return err
	})
	s.audit(r, audit.Event{Action: "etherip_deleted", Role: roleServerAdmin, Hub: hub, Method: "DeleteEtherIpId", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, "/server/protocols/etherip?notice=etherip.deleted")
		return
	}
	var api *rpc.APIError
	if outcome == WriteRefused && errors.As(err, &api) && api.Code == errNotFound {
		s.redirect(w, r, "/server/protocols/etherip?notice=etherip.already_deleted")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		display = s.etherIPCurrent(r, sess, id)
	}
	s.renderWriteResult(w, r, sess, "DeleteEtherIpId", outcome, err, display)
}
