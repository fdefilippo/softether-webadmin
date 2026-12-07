// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// l3NameKeys are the catalog keys of the reasons CheckHubName gives for the
// name of a new switch.
var l3NameKeys = map[error]string{
	softether.ErrHubNameEmpty: "l3.name_empty",
	softether.ErrHubNameChars: "l3.name_chars",
	softether.ErrHubNameEdge:  "l3.name_edge",
	softether.ErrHubNameLong:  "l3.name_long",
}

// maxL3Input caps what the creation form shows again of a name.
const maxL3Input = 1024

// errL3BadParam is ERR_INVALID_PARAMETER: the server does not accept the name.
const errL3BadParam = 38

// isL3Code reports whether err is the server answering with the code.
func isL3Code(err error, code int) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == code
}

// l3BackPages are the pages a Start or a Stop leads back to: the ones that
// show a switch or the list.
var l3BackPages = []string{"/l3switches", "/l3switches/status", "/l3switches/interfaces", "/l3switches/routes"}

// l3Back is the page the Start or Stop form came from: back when it is a
// local page of the switches (saveNowBack keeps only a path that safeNext
// leaves as it is), otherwise the list. Never a raw form value.
func l3Back(back string) string {
	b := saveNowBack(back)
	u, err := url.Parse(b)
	if err != nil || !slices.Contains(l3BackPages, u.Path) {
		return "/l3switches"
	}
	return b
}

// l3BackNotice is the validated back page with the notice, in place of the
// one-shot parameters it may carry. The escaped path is kept as it is.
func l3BackNotice(back, notice string) string {
	u, err := url.Parse(l3Back(back))
	if err != nil { // l3Back yields a path that parses
		return "/l3switches"
	}
	v := *u
	q := v.Query()
	dropOneShot(q)
	q.Set("notice", notice)
	v.RawQuery = q.Encode()
	return v.RequestURI()
}

// l3Lookup reads the switch name as the server lists it, found whichever way
// it is spelled. The caller reads the error with readFailed("EnumL3Switch").
func (s *Server) l3Lookup(r *http.Request, sess *Session, name string) (it rpcapi.EnumL3SwItem, found bool, gen uint64, err error) {
	gen, err = s.withRPC(r.Context(), func(ctx context.Context) error {
		list, err := s.d.API.EnumL3Switch(ctx, sess.Cred)
		if err != nil {
			return err
		}
		if i := slices.IndexFunc(list.L3SWList, func(it rpcapi.EnumL3SwItem) bool { return softether.SameBridgeName(it.Name, name) }); i >= 0 {
			it, found = list.L3SWList[i], true
		}
		return nil
	})
	return it, found, gen, err
}

// l3Current is the reconciliation text of an uncertain write: whether the
// switch is on the server now and in which state. Nil when it could not be
// read.
func (s *Server) l3Current(r *http.Request, sess *Session, name string) *WriteDisplay {
	var it rpcapi.EnumL3SwItem
	found := false
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		list, err := s.d.API.EnumL3Switch(ctx, sess.Cred)
		if i := slices.IndexFunc(list.L3SWList, func(it rpcapi.EnumL3SwItem) bool { return softether.SameBridgeName(it.Name, name) }); i >= 0 {
			it, found = list.L3SWList[i], true
		}
		return err
	})
	if !ok {
		return nil
	}
	key := "l3.current_absent"
	switch {
	case found && it.Active:
		key = "l3.current_started"
	case found:
		key = "l3.current_stopped"
	}
	if found {
		name = it.Name
	}
	return &WriteDisplay{Text: s.text(r, key, isolate(name))}
}

// l3New is the Nuovo switch tab.
func (s *Server) l3New(w http.ResponseWriter, r *http.Request) {
	s.rnd.Page(w, r, "l3switches", l3Data{Tabs: l3ListTabs()})
}

// l3Again shows the creation form again with what was typed and the error of
// the name.
func (s *Server) l3Again(w http.ResponseWriter, r *http.Request, name, errText string, status int) {
	d := l3Data{Tabs: l3ListTabs(), Errors: map[string]string{"name": errText}, Input: map[string]string{}}
	if len(name) <= maxL3Input {
		d.Input["name"] = name
	}
	s.rnd.PageStatus(w, r, status, "l3switches", d)
}

// l3Create creates a Virtual Layer 3 Switch. The name follows the rules of a
// Hub name, so that the server neither truncates nor refuses it; the check
// that it is free ignores case, as the server does, and is made under the
// lock on a fresh read.
func (s *Server) l3Create(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/l3switches/new") }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	name, ok := formValue(r.PostForm, "name")
	if !ok {
		bad()
		return
	}
	if err := softether.CheckHubName(name); err != nil {
		s.l3Again(w, r, name, s.text(r, l3NameKeys[err]), http.StatusBadRequest)
		return
	}
	unlock := s.objects.Lock(l3Lock)
	defer unlock()
	_, found, gen, err := s.l3Lookup(r, sess, name)
	if err != nil {
		s.readFailed(w, r, sess, "EnumL3Switch", gen, err)
		return
	}
	if found {
		s.l3Again(w, r, name, s.text(r, "l3.name_taken"), http.StatusConflict)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "AddL3Switch"}, func(ctx context.Context) error {
		_, err := s.d.API.AddL3Switch(ctx, sess.Cred, rpcapi.L3Sw{Name: name})
		return err
	})
	s.audit(r, audit.Event{Action: "l3_switch_created", Role: roleServerAdmin, Object: name, Method: "AddL3Switch", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, l3URL("/l3switches/interfaces", name)+"&notice=l3.created")
		return
	case WriteRefused:
		switch {
		case isL3Code(err, errL3Exists): // created meanwhile, or a spelling the server folds
			s.l3Again(w, r, name, s.text(r, "l3.name_taken"), http.StatusConflict)
			return
		case isL3Code(err, errL3BadParam):
			s.l3Again(w, r, name, s.text(r, "l3.name_refused"), http.StatusBadRequest)
			return
		}
		s.renderWriteResult(w, r, sess, "AddL3Switch", outcome, err, nil)
	default:
		// Never repeated: read what the server has now.
		s.renderWriteResult(w, r, sess, "AddL3Switch", outcome, err, s.l3Current(r, sess, name))
	}
}

// l3Form is what the Start, Stop and Delete forms sent.
type l3Form struct {
	name, confirm, back string
}

// l3ReadForm reads the form of an action on an existing switch. It checks
// only that a name was sent: a switch made outside the panel can have any
// name, and whether it exists is for the server's list to say. When it
// cannot go on it has answered the request.
func (s *Server) l3ReadForm(w http.ResponseWriter, r *http.Request) (l3Form, bool) {
	bad := func() (l3Form, bool) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/l3switches")
		return l3Form{}, false
	}
	if err := r.ParseForm(); err != nil {
		return bad()
	}
	var f l3Form
	for name, p := range map[string]*string{"name": &f.name, "confirm": &f.confirm, "back": &f.back} {
		v, ok := formValue(r.PostForm, name)
		if !ok {
			return bad()
		}
		*p = v
	}
	if f.name == "" || (f.confirm != "" && f.confirm != "yes") {
		return bad()
	}
	return f, true
}

// l3Start starts a switch; l3Stop stops it, after a confirmation. Both lead
// back to the page they were asked from.
func (s *Server) l3Start(w http.ResponseWriter, r *http.Request) { s.l3StartStop(w, r, true) }
func (s *Server) l3Stop(w http.ResponseWriter, r *http.Request)  { s.l3StartStop(w, r, false) }

func (s *Server) l3StartStop(w http.ResponseWriter, r *http.Request, start bool) {
	sess, _ := SessionFrom(r.Context())
	f, ok := s.l3ReadForm(w, r)
	if !ok {
		return
	}
	gone := "/l3switches?notice=l3.already_deleted"
	method, action, done := "StopL3Switch", "l3_switch_stopped", "l3.stopped"
	if start {
		method, action, done = "StartL3Switch", "l3_switch_started", "l3.started"
	}
	if !start && f.confirm != "yes" {
		it, found, gen, err := s.l3Lookup(r, sess, f.name)
		switch {
		case err != nil:
			s.readFailed(w, r, sess, "EnumL3Switch", gen, err)
		case !found:
			s.redirect(w, r, gone)
		default:
			s.confirm(w, r, ConfirmData{
				TitleKey: "l3.stop_head", BodyKey: "l3.confirm_stop", Args: []any{isolate(it.Name)},
				Action: "/l3switches/stop", Fields: map[string]string{"name": it.Name, "back": l3Back(f.back)},
				Back: l3Back(f.back), Danger: true,
			})
		}
		return
	}
	unlock := s.objects.Lock(l3Lock)
	defer unlock()
	it, found, gen, err := s.l3Lookup(r, sess, f.name)
	switch {
	case err != nil:
		s.readFailed(w, r, sess, "EnumL3Switch", gen, err)
		return
	case !found:
		s.redirect(w, r, gone)
		return
	case start && it.NumInterfaces == 0: // the server would answer 102
		s.redirect(w, r, l3BackNotice(f.back, "l3.no_interfaces"))
		return
	}
	// The switch as the server spells it.
	in := rpcapi.L3Sw{Name: it.Name}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: method}, func(ctx context.Context) error {
		var err error
		if start {
			_, err = s.d.API.StartL3Switch(ctx, sess.Cred, in)
		} else {
			_, err = s.d.API.StopL3Switch(ctx, sess.Cred, in)
		}
		return err
	})
	s.audit(r, audit.Event{Action: action, Role: roleServerAdmin, Object: it.Name, Method: method, Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, l3BackNotice(f.back, done))
	case WriteRefused:
		switch {
		case isL3Code(err, errL3NotFound):
			s.redirect(w, r, gone)
		case start && isL3Code(err, errL3CantStart):
			s.redirect(w, r, l3BackNotice(f.back, "l3.no_interfaces"))
		default:
			s.renderWriteResult(w, r, sess, method, outcome, err, nil)
		}
	default:
		s.renderWriteResult(w, r, sess, method, outcome, err, s.l3Current(r, sess, it.Name))
	}
}

// l3Delete deletes a switch, started or not, after a confirmation that says
// what stops with it.
func (s *Server) l3Delete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	f, ok := s.l3ReadForm(w, r)
	if !ok {
		return
	}
	gone := "/l3switches?notice=l3.already_deleted"
	if f.confirm != "yes" {
		it, found, gen, err := s.l3Lookup(r, sess, f.name)
		switch {
		case err != nil:
			s.readFailed(w, r, sess, "EnumL3Switch", gen, err)
		case !found:
			s.redirect(w, r, gone)
		default:
			c := ConfirmData{
				TitleKey: "l3.delete_head", BodyKey: "l3.confirm_delete", Args: []any{isolate(it.Name)},
				Action: "/l3switches/delete", Fields: map[string]string{"name": it.Name},
				Back: "/l3switches", Danger: true,
			}
			if it.Active {
				c.Notes = []ConfirmNote{{Text: s.text(r, "l3.delete_running_note")}}
			}
			s.confirm(w, r, c)
		}
		return
	}
	unlock := s.objects.Lock(l3Lock)
	defer unlock()
	it, found, gen, err := s.l3Lookup(r, sess, f.name)
	switch {
	case err != nil:
		s.readFailed(w, r, sess, "EnumL3Switch", gen, err)
		return
	case !found:
		s.redirect(w, r, gone)
		return
	}
	in := rpcapi.L3Sw{Name: it.Name}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DelL3Switch"}, func(ctx context.Context) error {
		_, err := s.d.API.DelL3Switch(ctx, sess.Cred, in)
		return err
	})
	s.audit(r, audit.Event{Action: "l3_switch_deleted", Role: roleServerAdmin, Object: it.Name, Method: "DelL3Switch", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, "/l3switches?notice=l3.deleted")
	case WriteRefused:
		if isL3Code(err, errL3NotFound) {
			s.redirect(w, r, gone)
			return
		}
		s.renderWriteResult(w, r, sess, "DelL3Switch", outcome, err, nil)
	default:
		s.renderWriteResult(w, r, sess, "DelL3Switch", outcome, err, s.l3Current(r, sess, it.Name))
	}
}
