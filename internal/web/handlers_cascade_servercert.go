// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Server certificate tab of a cascade: whether the certificate the remote
// server presents is checked, and the certificate that is pinned for that check.
// Every save goes through saveCascade and changes CheckServerCert and
// ServerCert only.

// serverCertInput is what the form of the tab shows of the cascade as it is.
func serverCertInput(v cascadeView) map[string]string {
	return map[string]string{"check": boolText(v.CheckServerCert)}
}

// cascadeServerCertPage is the Server certificate tab. It reads the session too:
// a connected cascade offers the certificate its server presents now.
func (s *Server) cascadeServerCertPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.cascadeLoad(w, r, true)
	if !ok {
		return
	}
	d.Input = cascadeInput("servercert", d.View)
	s.rnd.Page(w, r, "cascade", d)
}

// cascadeServerCertCheck turns the check of the certificate of the server on or
// off.
func (s *Server) cascadeServerCertCheck(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	hub, name, ok := s.cascadePostParams(r)
	var check bool
	if ok {
		check, ok = checkboxField(r.PostForm, "check")
	}
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	s.saveCascade(w, r, sess, hub, name, "servercert", func(l *rpcapi.CreateLink) map[string]string {
		l.CheckServerCert = check
		return nil
	})
}

// cascadePostParams reads the Hub and the cascade of a POST form, which must
// each be there once and valid.
func (s *Server) cascadePostParams(r *http.Request) (hub, name string, ok bool) {
	if err := r.ParseForm(); err != nil {
		return "", "", false
	}
	return cascadeParams(r, r.PostForm)
}

// cascadeServerCertMultipart reads the form that uploads the certificate: see
// pemMultipart. The size limit is the one of the Certificate page.
func (s *Server) cascadeServerCertMultipart() func(http.Handler) http.Handler {
	return s.pemMultipart(
		map[string]int{"cert": certificateFileLimit},
		[]string{"csrf", "hub", "name"},
		func(w http.ResponseWriter, r *http.Request, key string, status int) {
			s.errorText(w, r, status, key, "/cascades")
		})
}

// cascadeServerCertUpload pins the first certificate of the file sent, PEM or
// DER, stored as DER (the server records DER only and drops anything else
// without a word, spec 3.20). It does not touch the check.
func (s *Server) cascadeServerCertUpload(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	files, ok := pemFilesFrom(r)
	hub, name, ok2 := cascadeParams(r, r.PostForm)
	if !ok || !ok2 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	der, err := certutil.FirstCertificate(files["cert"])
	if err != nil {
		key := "cert.invalid_pem"
		if errors.Is(err, certutil.ErrNoCert) {
			key = "cert.no_cert"
		}
		s.cascadeRefuse(w, r, sess, hub, name, "servercert", true, http.StatusBadRequest, map[string]string{"cert": s.text(r, key)}, nil)
		return
	}
	s.saveCascade(w, r, sess, hub, name, "servercert", func(l *rpcapi.CreateLink) map[string]string {
		l.ServerCert = der
		return nil
	})
}

// cascadeServerCertPresented pins the certificate the remote server presents on
// the connection that is up, and turns the check on. The server is asked under
// the lock of the cascade, so what is pinned is what it presents when the
// configuration is read; a cascade that is not connected, or whose server
// presents nothing, has nothing to pin.
func (s *Server) cascadeServerCertPresented(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	hub, name, ok := s.cascadePostParams(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	var der []byte
	prepare := func(c *cascadeCall) bool {
		none := func() bool {
			s.redirect(w, r, cascadeURL("/cascades/servercert", c.hub, c.name)+"&notice=cascades.no_presented_cert")
			return false
		}
		if !c.online {
			return none()
		}
		var presented []byte
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			// The reply holds the session key: only the certificate leaves this function.
			ls, err := s.d.API.GetLinkStatus(ctx, sess.Cred, rpcapi.LinkStatus{HubName_Ex: c.hub, AccountName: c.name})
			if err == nil && ls.Connected {
				presented = ls.ServerX
			}
			return err
		})
		var api *rpc.APIError
		switch {
		case errors.As(err, &api) && api.Code == errLinkOffline:
			return none()
		case err != nil && cascadeGone(err):
			s.redirect(w, r, "/cascades?notice=cascades.not_found")
			return false
		case err != nil:
			s.readFailed(w, r, sess, "GetLinkStatus", gen, err)
			return false
		}
		if _, err := x509.ParseCertificate(presented); err != nil {
			return none()
		}
		der = presented
		return true
	}
	s.saveCascadeAfter(w, r, sess, hub, name, "servercert", prepare, func(l *rpcapi.CreateLink) map[string]string {
		l.ServerCert, l.CheckServerCert = der, true
		return nil
	})
}

// cascadeServerCertRemove takes the pinned certificate away. The check stays as
// it is: with it on, the page warns that the connection will fail.
func (s *Server) cascadeServerCertRemove(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	hub, name, ok := s.cascadePostParams(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	s.saveCascade(w, r, sess, hub, name, "servercert", func(l *rpcapi.CreateLink) map[string]string {
		l.ServerCert = nil
		return nil
	})
}
