// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"encoding/pem"
	"net/http"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The Authentication tab of the page of a user (spec 5.6): the type, its
// data, the certificate of a user that signs in with one, and the download of
// that certificate. The write is saveHubUser with parseUserAuth.

// AuthIs reports whether the type of authentication is the one the form
// selects: what was sent when the form is shown again, the user's own
// otherwise.
func (d hubUserData) AuthIs(form string) bool {
	if v, ok := d.Input["auth"]; ok {
		return v == form
	}
	return userAuthTypes[form] == d.User.AuthType
}

// AuthForms are the types of authentication the form offers, by the value of
// the auth field.
func (d hubUserData) AuthForms() []string { return userAuthForms }

// IsStar reports whether the user is *, the default user of RADIUS and NT
// Domain.
func (d hubUserData) IsStar() bool { return d.User.Name == "*" }

// DenyEmptyPassword reports whether the Virtual Hub refuses a user with an
// empty password (the Admin Option deny_empty_password).
func (d hubUserData) DenyEmptyPassword() bool { return d.Opts["deny_empty_password"] != 0 }

// EmptyPassword reports whether the empty password box is ticked: as sent when
// the form is shown again (an unticked box sends nothing, and stays unticked),
// otherwise whether the user's password is the empty one.
func (d hubUserData) EmptyPassword() bool {
	if d.Input != nil {
		return d.Input["empty_password"] == "1"
	}
	if d.User.AuthType != rpcapi.UserAuthTypePassword || len(d.User.HashedKey) == 0 {
		return false
	}
	hashed, _ := softether.EmptyPasswordHashes(d.User.Name)
	return bytes.Equal(d.User.HashedKey, hashed)
}

// HasPassword reports whether the user signs in with a password now: only then
// an empty password field keeps the one they have.
func (d hubUserData) HasPassword() bool { return d.User.AuthType == rpcapi.UserAuthTypePassword }

// Cert is the summary of the certificate of the user, nil when it has none or
// it cannot be read.
func (d hubUserData) Cert() *certutil.Summary { return summaryOf(d.User.UserX) }

// HasCert reports whether the user has a certificate to download.
func (d hubUserData) HasCert() bool { return len(d.User.UserX) > 0 }

// CertURL is the URL of the download of the certificate of the user.
func (d hubUserData) CertURL() string { return userURL("/hub/user/cert", d.Hub, d.User.Name) }

// hubUserAuth is the Authentication tab.
func (s *Server) hubUserAuth(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubUserData
	if !s.loadHubUser(w, r, sess, &d) {
		return
	}
	s.userNotice(r, &d)
	// A certificate created for this user waits for the download of its key.
	d.CertBundle = s.certBundleURL(sess, d.Hub, func(b certBundle) bool { return b.Use == certUseUser && b.User == d.User.Name })
	s.rnd.Page(w, r, "hub_user_auth", d)
}

// hubUserAuthSave saves the Authentication tab: the type and its data, the
// rest of the user as read.
func (s *Server) hubUserAuthSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	s.saveHubUser(w, r, sess, "auth", func(u *rpcapi.SetUser) map[string]string {
		return s.parseUserAuth(r, u.Name, u, false)
	})
}

// hubUserCert downloads the certificate of a user that signs in with one, as
// PEM. The file name is fixed: never the name of the user, which can hold
// anything. A user with no certificate is a 404.
func (s *Server) hubUserCert(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubUserData
	if !s.loadHubUser(w, r, sess, &d) {
		return
	}
	if !d.HasCert() {
		s.errorText(w, r, http.StatusNotFound, "hubuser.no_cert", userURL("/hub/user/auth", d.Hub, d.User.Name))
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="user.pem"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.User.UserX}))
}
