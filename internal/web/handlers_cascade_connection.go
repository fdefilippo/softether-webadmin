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

// cascadeConnectionPage is the Connection tab of a cascade.
func (s *Server) cascadeConnectionPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.cascadeLoad(w, r, false)
	if !ok {
		return
	}
	d.Input = cascadeInput("connection", d.View)
	s.rnd.Page(w, r, "cascade", d)
}

// cascadeConnectionMultipart reads the form of the Connection tab, which uploads
// a client certificate and key: see pemMultipart.
func (s *Server) cascadeConnectionMultipart() func(http.Handler) http.Handler {
	return s.pemMultipart(
		map[string]int{"cert": certificateFileLimit, "key": certificateFileLimit},
		[]string{"csrf", "hub", "name", "host", "port", "remote_hub", "auth", "username", "password"},
		func(w http.ResponseWriter, r *http.Request, key string, status int) {
			s.errorText(w, r, status, key, "/cascades")
		})
}

// cascadeConnectionSave saves the destination and the authentication of a
// cascade. A secret left empty is unchanged; the one of another type is dropped.
func (s *Server) cascadeConnectionSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	files, ok := pemFilesFrom(r)
	hub, name, ok2 := cascadeParams(r, r.PostForm)
	if !ok || !ok2 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	f := cascadeForm{
		host: r.PostForm.Get("host"), port: r.PostForm.Get("port"), remoteHub: r.PostForm.Get("remote_hub"),
		auth: r.PostForm.Get("auth"), username: r.PostForm.Get("username"), password: r.PostForm.Get("password"),
	}
	s.saveCascade(w, r, sess, hub, name, "connection", s.connectionEdit(r, f, files))
}

// connectionEdit is the edit of the Connection tab: it checks the form with the
// rules of the create form and applies it to the configuration l. The password
// hash depends on the user name (spec 3.4), so a user changed without the
// password typed again would leave the hash of the old one: it is refused.
func (s *Server) connectionEdit(r *http.Request, f cascadeForm, files pemFiles) func(l *rpcapi.CreateLink) map[string]string {
	return func(l *rpcapi.CreateLink) map[string]string {
		errs := map[string]string{}
		fail := s.cascadeFail(r, errs)
		var in softether.CascadeInput
		s.cascadeEndpoint(fail, f, &in)
		typed := f.password != ""
		if typed {
			if key := cascadePasswordKey(f.password); key != "" {
				fail("password", key)
			}
		}
		// The secrets the cascade keeps: those of its type, until the type changes.
		hash, plain, certDER, keyDER := l.HashedPassword, l.PlainPassword, l.ClientX, l.ClientK
		changed := in.Auth != l.AuthType
		if changed {
			hash, plain, certDER, keyDER = nil, "", nil, nil
		}
		switch f.auth {
		case "anonymous":
			hash, plain, certDER, keyDER = nil, "", nil, nil
		case "password":
			plain, certDER, keyDER = "", nil, nil
			switch {
			case typed:
				hash = softether.HashCascadePassword(in.Username, f.password)
			case changed:
				fail("password", "cascades.secret_needed")
			case in.Username != l.Username:
				fail("password", "cascades.password_needed")
			}
		case "radius":
			hash, certDER, keyDER = nil, nil, nil
			switch {
			case typed:
				plain = f.password
			case changed:
				fail("password", "cascades.secret_needed")
			}
		case "cert":
			hash, plain = nil, ""
			// Both files or none: none keeps the pair of a cascade that has one.
			uploaded := len(strings.TrimSpace(string(files["cert"]))) > 0 || len(strings.TrimSpace(string(files["key"]))) > 0
			if uploaded || changed {
				certDER, keyDER = s.cascadeCertificate(fail, files["cert"], files["key"])
			}
		}
		if len(errs) > 0 {
			return errs
		}
		l.Hostname, l.Port, l.HubName, l.Username = in.Host, in.Port, in.RemoteHub, in.Username
		l.AuthType = in.Auth
		l.HashedPassword, l.PlainPassword, l.ClientX, l.ClientK = hash, plain, certDER, keyDER
		return nil
	}
}

// lockCascades takes the locks of two cascade names of one Hub in the order of
// their keys, so that two renames in opposite directions cannot wait for each
// other, and once if the keys are the same. The result releases them.
func (s *Server) lockCascades(hub, a, b string) (unlock func()) {
	keys := []string{cascadeLock(hub, a), cascadeLock(hub, b)}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	var unlocks []func()
	for _, k := range keys {
		unlocks = append(unlocks, s.objects.Lock(k))
	}
	return func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
}

// cascadeRename renames a cascade. The server does nothing, and says ok, when
// the new name differs from the old one in the case of ASCII letters only (spec
// 3.22): that is refused here, before anything is sent, instead of reporting a
// rename that did not happen. A name already taken is the server's 59.
func (s *Server) cascadeRename(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
	}
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	hub, name, ok := cascadeParams(r, r.PostForm)
	newName, ok2 := formValue(r.PostForm, "new_name")
	if !ok || !ok2 {
		bad()
		return
	}
	// refuse shows the Connection tab again with the problem under the field.
	refuse := func(status int, text string) {
		var extra map[string]string
		if len(newName) <= maxCascadeInput {
			extra = map[string]string{"new_name": newName}
		}
		s.cascadeRefuse(w, r, sess, hub, name, "connection", false, status, map[string]string{"new_name": text}, extra)
	}
	if err := softether.CheckCascadeName(newName); err != nil {
		refuse(http.StatusBadRequest, s.text(r, cascadeNameKeys[err]))
		return
	}
	if sameCascade(newName, name) {
		refuse(http.StatusBadRequest, s.text(r, "cascades.rename_same"))
		return
	}
	unlock := s.lockCascades(hub, name, newName)
	defer unlock()
	c := &cascadeCall{sess: sess, hub: hub, name: name}
	if !s.cascadeResolve(w, r, c, "cascades.not_found") {
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "RenameLink"}, func(ctx context.Context) error {
		_, err := s.d.API.RenameLink(ctx, sess.Cred, rpcapi.RenameLink{HubName: hub, OldAccountName: c.name, NewAccountName: newName})
		return err
	})
	s.audit(r, audit.Event{Action: "cascade_renamed", Role: roleOf(sess), Hub: hub, Object: newName, Method: "RenameLink", Result: outcome.Result()})
	renamed := func(name string) {
		s.redirect(w, r, cascadeURL("/cascades/connection", hub, name)+"&notice=cascades.renamed")
	}
	switch outcome {
	case WriteOK:
		renamed(newName)
		return
	case WriteRefused:
		var api *rpc.APIError
		switch {
		case errors.As(err, &api) && api.Code == errLinkExists:
			refuse(http.StatusConflict, s.text(r, "cascades.exists"))
		case cascadeGone(err):
			s.redirect(w, r, "/cascades?notice=cascades.not_found")
		default:
			s.cascadeWriteResult(w, r, sess, "RenameLink", outcome, err, nil)
		}
		return
	}
	// Uncertain: never repeated. Where is the cascade now?
	taken, takenExists, ok1 := s.cascadeState(r, sess, hub, newName)
	old, oldExists, ok2 := s.cascadeState(r, sess, hub, c.name)
	switch {
	case !ok1 || !ok2:
		s.cascadeWriteResult(w, r, sess, "RenameLink", outcome, err, nil)
	case oldExists:
		s.cascadeWriteResult(w, r, sess, "RenameLink", outcome, err, &WriteDisplay{Text: s.text(r, "cascades.rename_not_applied", isolate(old.AccountName))})
	case takenExists:
		renamed(taken.AccountName)
	default:
		s.redirect(w, r, "/cascades?notice=cascades.not_found")
	}
}
