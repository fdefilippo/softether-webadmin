// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

type cipherData struct {
	Current          string
	Options          []string
	Notice, Conflict string
	Error            string // validation error of the cipher field
}

func cipherOptions(raw string) []string {
	var options []string
	for _, v := range strings.Split(raw, ";") {
		if v != "" {
			options = append(options, v)
		}
	}
	return options
}
func (s *Server) readCipher(r *http.Request, sess *Session) (cipherData, string, uint64, error) {
	d := cipherData{}
	method := "GetServerCipher"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		current, err := s.d.API.GetServerCipher(ctx, sess.Cred)
		if err != nil {
			return err
		}
		d.Current = current.String
		method = "GetServerCipherList"
		list, err := s.d.API.GetServerCipherList(ctx, sess.Cred)
		if err != nil {
			return err
		}
		d.Options = cipherOptions(list.String)
		return nil
	})
	return d, method, gen, err
}
func (s *Server) cipher(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readCipher(r, sess)
	if err != nil {
		s.failRPC(w, r, sess, method, callError(gen, err))
		return
	}
	if key := r.URL.Query().Get("notice"); key == "cipher.saved" || key == "cipher.unchanged" {
		d.Notice = s.text(r, key)
	}
	s.rnd.Page(w, r, "cipher", d)
}
func (s *Server) cipherSubmit(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/cipher")
		return
	}
	// Reject ambiguous duplicate fields rather than selecting a browser-dependent value.
	if len(r.PostForm["cipher"]) != 1 || len(r.PostForm["orig"]) > 1 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/cipher")
		return
	}
	unlock := s.objects.Lock("cipher")
	defer unlock()
	d, method, gen, err := s.readCipher(r, sess)
	if err != nil {
		s.failRPC(w, r, sess, method, callError(gen, err))
		return
	}
	if len(r.PostForm["orig"]) != 1 || r.PostFormValue("orig") != d.Current {
		d.Conflict = s.text(r, "cipher.conflict", d.Current)
		s.rnd.PageStatus(w, r, http.StatusConflict, "cipher", d)
		return
	}
	chosen := r.PostFormValue("cipher")
	valid := false
	for _, option := range d.Options {
		if chosen == option {
			valid = true
			break
		}
	}
	if !valid {
		d.Error = s.text(r, "cipher.unknown")
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "cipher", d)
		return
	}
	if chosen == d.Current {
		s.redirect(w, r, "/server/cipher?notice=cipher.unchanged")
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetServerCipher"}, func(ctx context.Context) error {
		_, err := s.d.API.SetServerCipher(ctx, sess.Cred, rpcapi.Str{String: chosen})
		return err
	})
	result := "ok"
	if outcome == WriteRefused {
		result = "refused"
	}
	if outcome == WriteUncertain {
		result = "uncertain"
	}
	s.audit(r, audit.Event{Action: "cipher_changed", Role: roleServerAdmin, Method: "SetServerCipher", Result: result})
	if outcome == WriteOK {
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			var err error
			_, err = s.d.API.GetServerCipher(ctx, sess.Cred)
			return err
		})
		if err != nil {
			s.failRPC(w, r, sess, "GetServerCipher", callError(gen, err))
			return
		}
		s.redirect(w, r, "/server/cipher?notice=cipher.saved")
		return
	}
	var display *WriteDisplay
	var current rpcapi.Str
	if s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		current, err = s.d.API.GetServerCipher(ctx, sess.Cred)
		return err
	}) {
		display = &WriteDisplay{Text: s.text(r, "cipher.current", current.String)}
	}
	s.renderWriteResult(w, r, sess, "SetServerCipher", outcome, err, display)
}
