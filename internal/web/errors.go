// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"errors"
	"net/http"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
)

// ErrorData is the data of the "error" page: an operation that failed with
// no form to show again.
type ErrorData struct {
	Message string // translated sentence: what happened
	Detail  string // optional second sentence, e.g. SoftEther's text for its code
	Back    string // where the "back" link leads; empty hides the link
}

// errorPage renders the "error" page inside the layout (the full frame with a
// session, the bare one without) with the given HTTP status.
func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, status int, d ErrorData) {
	s.rnd.PageStatus(w, r, status, "error", d)
}

// errorText renders the error page for a single catalog message.
func (s *Server) errorText(w http.ResponseWriter, r *http.Request, status int, key string, back string, args ...any) {
	s.errorPage(w, r, status, ErrorData{Message: s.text(r, key, args...), Back: back})
}

// apiErrorPage shows a write the VPN server refused: the code with
// SoftEther's own message for it, translated when the catalog has it. The
// server's raw message text is never shown.
func (s *Server) apiErrorPage(w http.ResponseWriter, r *http.Request, err error) bool {
	var api *rpc.APIError
	if !errors.As(err, &api) {
		return false
	}
	s.errorPage(w, r, http.StatusBadGateway, ErrorData{
		Message: s.text(r, "error.api", api.Code),
		Detail:  softetherErrorText(Negotiate(r), api.Code),
		Back:    backURL(r),
	})
	return true
}
