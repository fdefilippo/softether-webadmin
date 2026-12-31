// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"strconv"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// cascadeTabSpec is what the pages share about a tab of a cascade that has a
// form: the fields of the form a refused save shows again, and what the form
// shows of the cascade as it is. A secret is never in either: a tab lists its
// non-secret fields only.
type cascadeTabSpec struct {
	// fields are the form fields echoed back, under the same names as input.
	fields []string
	// input is the form of the tab for the cascade as it is.
	input func(v cascadeView) map[string]string
}

// cascadeTabSpecs are the tabs with a form, by the name the save of the tab is
// audited under.
var cascadeTabSpecs = map[string]cascadeTabSpec{
	"connection": {
		fields: []string{"host", "port", "remote_hub", "auth", "username"},
		input: func(v cascadeView) map[string]string {
			return map[string]string{
				"host": v.Host, "port": strconv.FormatUint(uint64(v.Port), 10), "remote_hub": v.RemoteHub,
				"auth": cascadeAuthKeys[v.Auth], "username": v.Username,
			}
		},
	},
	"servercert": {input: serverCertInput},
	"proxy":      {fields: []string{"proxy_type", "proxy_host", "proxy_port", "proxy_user"}, input: proxyInput},
	"advanced":   {fields: advancedFields, input: advancedInput},
	"policy":     {fields: policyFields, input: policyInput},
}

// cascadeAuthKeys is cascadeAuths the other way round: the form value of an
// authentication type.
var cascadeAuthKeys = map[rpcapi.ClientAuthType]string{
	rpcapi.ClientAuthTypeAnonymous:            "anonymous",
	rpcapi.ClientAuthTypeSHA0_Hashed_Password: "password",
	rpcapi.ClientAuthTypePlainPassword:        "radius",
	rpcapi.ClientAuthTypeCert:                 "cert",
}

// cascadeInput is what the form of a tab shows of the cascade as it is.
func cascadeInput(tab string, v cascadeView) map[string]string {
	if spec, ok := cascadeTabSpecs[tab]; ok {
		return spec.input(v)
	}
	return map[string]string{}
}

// cascadeTabPage renders the tab of the cascade as the page of its own URL, even
// when a POST to another path is answering (a refused rename shows the
// Connection tab): the tab is the current one and the language switch comes
// back to a page that exists.
func (s *Server) cascadeTabPage(w http.ResponseWriter, r *http.Request, status int, tab string, d cascadeData) {
	u := *r.URL
	u.Path, u.RawQuery = "/cascades/"+tab, url.Values{"hub": {d.View.Hub}, "name": {d.View.Name}}.Encode()
	page := r.Clone(r.Context())
	page.URL = &u
	page = withBack(page, u.RequestURI())
	s.rnd.PageStatus(w, page, status, "cascade", d)
}

// cascadeRefuse answers a form of the tab of a cascade that is refused before
// the server is asked to write anything: the tab is shown again with status and
// the problems errs, under their fields, and with extra added to what the form
// shows of the cascade. It reads the cascade for that (the Status tab's session
// too if withStatus), and when it cannot it has answered otherwise.
func (s *Server) cascadeRefuse(w http.ResponseWriter, r *http.Request, sess *Session, hub, name, tab string, withStatus bool, status int, errs, extra map[string]string) {
	d, ok := s.cascadeRead(w, r, sess, hub, name, withStatus)
	if !ok {
		return
	}
	d.Input = cascadeInput(tab, d.View)
	maps.Copy(d.Input, extra)
	d.Errors = errs
	s.cascadeTabPage(w, r, status, tab, d)
}

// cascadeSaved leaves a save for the tab it came from, with the notice that
// says whether the connection is up (and so keeps the old settings until it
// connects again, spec 3.7).
func (s *Server) cascadeSaved(w http.ResponseWriter, r *http.Request, c *cascadeCall, tab string) {
	notice := "cascades.saved"
	if c.online {
		notice = "cascades.saved_online"
	}
	s.redirect(w, r, cascadeURL("/cascades/"+tab, c.hub, c.name)+"&notice="+notice)
}

// saveCascade is the skeleton of every save of a tab of a cascade: under the
// lock of the cascade it reads the whole configuration (SetLink replaces all of
// it, spec 3.6), lets edit change the fields of the tab, and writes it back
// once. edit returns the problems of the form by field name, and then changes
// nothing: the tab is shown again (400) with what was typed except the secrets.
// What edit is given holds every secret of the cascade. None of it reaches a
// page, a log, the audit or a WriteDisplay; an uncertain write is reconciled by
// reading the configuration again and comparing what a page shows of it.
func (s *Server) saveCascade(w http.ResponseWriter, r *http.Request, sess *Session, hub, name, tab string, edit func(l *rpcapi.CreateLink) map[string]string) {
	s.saveCascadeAfter(w, r, sess, hub, name, tab, nil, edit)
}

// saveCascadeAfter is saveCascade with a step that needs what the server says
// now: prepare runs under the lock, once the cascade is found (c.online says
// whether it is online) and before its configuration is read, and when it
// returns false it has answered the request, which then goes no further. It may
// keep what it read for edit.
func (s *Server) saveCascadeAfter(w http.ResponseWriter, r *http.Request, sess *Session, hub, name, tab string, prepare func(c *cascadeCall) bool, edit func(l *rpcapi.CreateLink) map[string]string) {
	c := &cascadeCall{sess: sess, hub: hub, name: name}
	unlock, ok := s.cascadeLocked(w, r, c, "cascades.not_found")
	if !ok {
		return
	}
	defer unlock()
	if prepare != nil && !prepare(c) {
		return
	}
	read := func(ctx context.Context) (rpcapi.CreateLink, error) {
		l, err := s.d.API.GetLink(ctx, sess.Cred, rpcapi.CreateLink{HubName_Ex: hub, AccountName: c.name})
		l.AccountName = c.name // as the server spells it
		return l, err
	}
	var l rpcapi.CreateLink
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		l, err = read(ctx)
		return err
	})
	if err != nil {
		if cascadeGone(err) {
			s.redirect(w, r, "/cascades?notice=cascades.not_found")
			return
		}
		s.readFailed(w, r, sess, "GetLink", gen, err)
		return
	}
	before := viewOf(hub, l, false)
	edited := l
	if errs := edit(&edited); len(errs) > 0 {
		d := cascadeData{View: viewOf(hub, l, c.online), Tabs: cascadeTabs(hub, c.name), Errors: errs, Input: cascadeInput(tab, before)}
		d.Reconnect = c.online
		for _, k := range cascadeTabSpecs[tab].fields {
			if v := r.PostForm.Get(k); len(v) <= maxCascadeInput {
				d.Input[k] = v
			}
		}
		s.cascadeTabPage(w, r, http.StatusBadRequest, tab, d)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetLink"}, func(ctx context.Context) error {
		// The reply carries the secrets sent: it is not kept.
		_, err := s.d.API.SetLink(ctx, sess.Cred, edited)
		return err
	})
	s.audit(r, audit.Event{Action: "cascade_saved", Role: roleOf(sess), Hub: hub, Object: c.name, Detail: tab, Method: "SetLink", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.cascadeSaved(w, r, c, tab)
		return
	case WriteRefused:
		if cascadeGone(err) {
			s.redirect(w, r, "/cascades?notice=cascades.not_found")
			return
		}
		s.cascadeWriteResult(w, r, sess, "SetLink", outcome, err, nil)
		return
	}
	// Uncertain: never repeated. Read the configuration and compare what a page
	// shows of it (no secret) with what it was and with what was sent.
	var now rpcapi.CreateLink
	gone := false
	ok = s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		now, err = read(ctx)
		gone = cascadeGone(err)
		return err
	})
	switch {
	case gone:
		s.redirect(w, r, "/cascades?notice=cascades.not_found")
	case !ok:
		s.cascadeWriteResult(w, r, sess, "SetLink", outcome, err, nil)
	default:
		sent, current := viewOf(hub, edited, false), viewOf(hub, now, false)
		changes := !reflect.DeepEqual(sent, before)
		switch {
		case changes && reflect.DeepEqual(current, sent):
			s.cascadeSaved(w, r, c, tab)
		case changes && reflect.DeepEqual(current, before):
			s.cascadeWriteResult(w, r, sess, "SetLink", outcome, err, &WriteDisplay{Text: s.text(r, "cascades.save_not_applied", isolate(c.name))})
		default:
			// A change that no page shows (a password, a key), or another one made
			// meanwhile: the settings that can be read do not say.
			s.cascadeWriteResult(w, r, sess, "SetLink", outcome, err, &WriteDisplay{Text: s.text(r, "cascades.save_unsure", isolate(c.name))})
		}
	}
}
