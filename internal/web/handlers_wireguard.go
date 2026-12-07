// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// wireGuardData is the model of the WireGuard page. It holds no secret: the
// server's private key and pre-shared key are reduced to the public key and a
// flag, and the keys of the table are the clients' public keys. Input holds
// what the add form shows again: key, hub and user, never the pre-shared key.
type wireGuardData struct {
	Public        string // base64 public key of the server, when PublicOK
	PublicOK      bool
	PSKSet        bool
	Keys          []softether.WireGuardKey
	Hubs          []string
	Notice, Error string
	Errors, Input map[string]string // by field name
}

var wireGuardNotices = map[string]bool{
	"wireguard.added": true, "wireguard.deleted": true, "wireguard.already_deleted": true,
	"wireguard.psk_saved": true, "wireguard.psk_removed": true, "wireguard.psk_unchanged": true,
}

const (
	wireGuardPath    = "/server/protocols/wireguard"
	maxWireGuardUser = 255 // bytes (spec §5.4)
)

// readWireGuard reads what the page shows. On failure it returns the method
// that failed; a reply that does not decode wraps softether.ErrMalformed.
func (s *Server) readWireGuard(r *http.Request, sess *Session) (wireGuardData, string, uint64, error) {
	var d wireGuardData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadWireGuard(ctx, sess.Cred, &d)
		return err
	})
	return d, method, gen, err
}

// loadWireGuard fills d; the caller holds an RPC gate mode.
func (s *Server) loadWireGuard(ctx context.Context, cred rpc.Credential, d *wireGuardData) (string, error) {
	*d = wireGuardData{}
	method := "GetProtoOptions"
	if err := s.loadWireGuardServer(ctx, cred, d); err != nil {
		return method, err
	}
	method = "EnumWgk"
	var err error
	if d.Keys, err = s.loadWgk(ctx, cred); err != nil {
		return method, err
	}
	method = "EnumHub"
	d.Hubs, err = s.loadHubNames(ctx, cred)
	return method, err
}

// loadWireGuardServer fills the server part of d (public key, whether a
// pre-shared key is set) from the WireGuard options alone. A reply that does
// not decode wraps softether.ErrMalformed. The caller holds an RPC gate mode.
func (s *Server) loadWireGuardServer(ctx context.Context, cred rpc.Credential, d *wireGuardData) error {
	raw, err := s.d.API.GetProtoOptions(ctx, cred, rpcapi.ProtoOptions{Protocol: "WireGuard"})
	if err != nil {
		return err
	}
	var p protocolsData
	if err := p.readWireGuard(raw); err != nil {
		return err
	}
	d.Public, d.PublicOK, d.PSKSet = p.WGPublic, p.WGPublicOK, p.WGPSKSet
	return nil
}

// loadWgk reads the client keys.
func (s *Server) loadWgk(ctx context.Context, cred rpc.Credential) ([]softether.WireGuardKey, error) {
	list, err := s.d.API.EnumWgk(ctx, cred)
	if err != nil {
		return nil, err
	}
	return softether.DecodeWgk(list)
}

func (d wireGuardData) find(key string) (softether.WireGuardKey, bool) {
	i := slices.IndexFunc(d.Keys, func(k softether.WireGuardKey) bool { return k.Key == key })
	if i < 0 {
		return softether.WireGuardKey{}, false
	}
	return d.Keys[i], true
}

func (s *Server) wireGuard(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readWireGuard(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if key := r.URL.Query().Get("notice"); wireGuardNotices[key] {
		d.Notice = s.text(r, key)
	}
	s.rnd.Page(w, r, "wireguard", d)
}

// wireGuardPSK replaces or removes the pre-shared key. The key is write-only:
// it is never shown again, logged or audited. Only PresharedKey is sent, so
// the private key stays as it is.
func (s *Server) wireGuardPSK(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", wireGuardPath) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	psks, removes := r.PostForm["psk"], r.PostForm["psk_remove"]
	if len(psks) != 1 || len(removes) > 1 || (len(removes) == 1 && removes[0] != "1") {
		bad()
		return
	}
	psk, remove := strings.TrimSpace(psks[0]), len(removes) == 1
	if psk == "" && !remove {
		s.redirect(w, r, wireGuardPath+"?notice=wireguard.psk_unchanged")
		return
	}
	// The form is checked on its own; the whole page is read only to show
	// it again with the error.
	errKey := ""
	switch {
	case remove && psk != "":
		errKey = "wireguard.psk_both"
	case psk != "" && !softether.ValidWireGuardKey(psk):
		errKey = "wireguard.key_bad"
	}
	if errKey != "" {
		d, method, gen, err := s.readWireGuard(r, sess)
		if err != nil {
			s.readFailed(w, r, sess, method, gen, err)
			return
		}
		d.Errors = map[string]string{"psk": s.text(r, errKey)}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "wireguard", d)
		return
	}
	unlock := s.objects.Lock("protocols")
	defer unlock()
	// Only the WireGuard options are reread: a failing client key or Hub list
	// does not stop the write.
	var current wireGuardData
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		return s.loadWireGuardServer(ctx, sess.Cred, &current)
	})
	if err != nil {
		s.readFailed(w, r, sess, "GetProtoOptions", gen, err)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetProtoOptions"}, func(ctx context.Context) error {
		_, err := s.d.API.SetProtoOptions(ctx, sess.Cred, softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewStringOption("PresharedKey", psk)}))
		return err
	})
	s.audit(r, audit.Event{Action: "wireguard_psk_changed", Role: roleServerAdmin, Method: "SetProtoOptions", Result: outcome.Result()})
	if outcome == WriteOK {
		notice := "wireguard.psk_saved"
		if remove {
			notice = "wireguard.psk_removed"
		}
		s.redirect(w, r, wireGuardPath+"?notice="+notice)
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		// Only whether a key is set is shown, never the key.
		current = wireGuardData{}
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			return s.loadWireGuardServer(ctx, sess.Cred, &current)
		}) {
			key := "wireguard.psk_current_unset"
			if current.PSKSet {
				key = "wireguard.psk_current_set"
			}
			display = &WriteDisplay{Text: s.text(r, key)}
		}
	}
	s.renderWriteResult(w, r, sess, "SetProtoOptions", outcome, err, display)
}

// wireGuardCurrent is the reconciliation text of an uncertain add or delete:
// whether the key is now on the server.
func (s *Server) wireGuardCurrent(r *http.Request, sess *Session, key string) *WriteDisplay {
	var keys []softether.WireGuardKey
	if !s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		keys, err = s.loadWgk(ctx, sess.Cred)
		return err
	}) {
		return nil
	}
	text := "wireguard.current_absent"
	if slices.ContainsFunc(keys, func(k softether.WireGuardKey) bool { return k.Key == key }) {
		text = "wireguard.current_present"
	}
	return &WriteDisplay{Text: s.text(r, text, key)}
}

func (s *Server) wireGuardAdd(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", wireGuardPath) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	var v [3]string
	for i, name := range []string{"key", "hub", "user"} {
		vals := r.PostForm[name]
		if len(vals) != 1 {
			bad()
			return
		}
		v[i] = vals[0]
	}
	key, hub, user := strings.TrimSpace(v[0]), v[1], v[2]
	keyOK := softether.ValidWireGuardKey(key)
	if keyOK {
		unlock := s.objects.Lock("wgk:" + key)
		defer unlock()
	}
	d, method, gen, err := s.readWireGuard(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	errs := map[string]string{}
	if !keyOK {
		errs["key"] = s.text(r, "wireguard.key_bad")
	}
	if !slices.Contains(d.Hubs, hub) {
		errs["hub"] = s.text(r, "protocols.hub_unknown")
	}
	if user == "" || len(user) > maxWireGuardUser || hasControl(user) {
		errs["user"] = s.text(r, "wireguard.user_bad")
	}
	status := http.StatusBadRequest
	if _, found := d.find(key); keyOK && found {
		// AddWgk answers an existing key with an error of its own, but the
		// field error is clearer.
		errs["key"] = s.text(r, "wireguard.exists")
		status = http.StatusConflict
	}
	if len(errs) > 0 {
		d.Errors = errs
		d.Input = map[string]string{}
		for name, val := range map[string]string{"key": key, "hub": hub, "user": user} {
			if len(val) <= maxWireGuardUser {
				d.Input[name] = val
			}
		}
		s.rnd.PageStatus(w, r, status, "wireguard", d)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "AddWgk"}, func(ctx context.Context) error {
		_, err := s.d.API.AddWgk(ctx, sess.Cred, softether.EncodeWgk(softether.WireGuardKey{Key: key, Hub: hub, User: user}))
		return err
	})
	s.audit(r, audit.Event{Action: "wireguard_key_added", Role: roleServerAdmin, Hub: hub, Method: "AddWgk", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, wireGuardPath+"?notice=wireguard.added")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		display = s.wireGuardCurrent(r, sess, key)
	}
	s.renderWriteResult(w, r, sess, "AddWgk", outcome, err, display)
}

func (s *Server) wireGuardDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil || len(r.PostForm["key"]) != 1 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", wireGuardPath)
		return
	}
	key := strings.TrimSpace(r.PostForm.Get("key"))
	if !softether.ValidWireGuardKey(key) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", wireGuardPath)
		return
	}
	if r.PostForm.Get("confirm") != "yes" {
		s.confirm(w, r, ConfirmData{TitleKey: "wireguard.confirm_delete", Args: []any{key}, Action: wireGuardPath + "/delete", Fields: map[string]string{"key": key}, Back: wireGuardPath, Danger: true})
		return
	}
	unlock := s.objects.Lock("wgk:" + key)
	defer unlock()
	// The Hub and user of the key, for the request and the audit, are the
	// ones on the server now. Only the client keys are read.
	var d wireGuardData
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		d.Keys, err = s.loadWgk(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, "EnumWgk", gen, err)
		return
	}
	entry, _ := d.find(key)
	entry.Key = key
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteWgk"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteWgk(ctx, sess.Cred, softether.EncodeWgk(entry))
		return err
	})
	s.audit(r, audit.Event{Action: "wireguard_key_deleted", Role: roleServerAdmin, Hub: entry.Hub, Method: "DeleteWgk", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, wireGuardPath+"?notice=wireguard.deleted")
		return
	}
	var api *rpc.APIError
	if outcome == WriteRefused && errors.As(err, &api) && api.Code == errNotFound {
		s.redirect(w, r, wireGuardPath+"?notice=wireguard.already_deleted")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		display = s.wireGuardCurrent(r, sess, key)
	}
	s.renderWriteResult(w, r, sess, "DeleteWgk", outcome, err, display)
}
