// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// l3RunningCodes are the codes the server gives a change to a started switch
// (ERR_LAYER3_IF_ADD_FAILED, _IF_DEL_FAILED, _TABLE_ADD_FAILED,
// _TABLE_DEL_FAILED): the same codes as other failures (spec 3.3), so the
// page says that the switch may have been started meanwhile.
var l3RunningCodes = []int{95, 96, 98, 99}

// l3Outcome is how a change to the interfaces or the routing table of a switch
// went (spec 5.7): whether the change was applied, or its outcome is not known
// (Uncertain); whether the switch was started before (WasActive), whether the
// panel stopped it, or may have (Stopped: its Stop was not refused) and
// whether it was left stopped. Reason says why the change was not applied,
// StartReason why the switch was left stopped; both are already translated.
type l3Outcome struct {
	Applied, Uncertain, WasActive, Stopped, LeftStopped bool
	Reason, StartReason                                 string
}

// clean reports whether the change was applied and the switch is in the state
// it was in before: the page needs to say no more than the notice.
func (o l3Outcome) clean() bool { return o.Applied && !o.Uncertain && !o.LeftStopped }

// l3Reason is the translated reason of a refused call: the code with
// SoftEther's own message for it and, for the codes a started switch gives,
// that the server refuses changes to a started switch.
func (s *Server) l3Reason(r *http.Request, err error) string {
	var api *rpc.APIError
	if !errors.As(err, &api) {
		return s.text(r, "error.upstream")
	}
	parts := []string{s.text(r, "error.api", api.Code)}
	if t := softetherErrorText(Negotiate(r), api.Code); t != "" {
		parts = append(parts, t)
	}
	if slices.Contains(l3RunningCodes, api.Code) {
		parts = append(parts, s.text(r, "l3.rejected_running"))
	}
	return strings.Join(parts, " ")
}

// l3Reread reads the switch name after an uncertain call; ok is false when it
// could not be read.
func (s *Server) l3Reread(ctx context.Context, sess *Session, name string) (it rpcapi.EnumL3SwItem, found, ok bool) {
	ok = s.reconcile(ctx, func(ctx context.Context) error {
		list, err := s.d.API.EnumL3Switch(ctx, sess.Cred)
		if i := slices.IndexFunc(list.L3SWList, func(it rpcapi.EnumL3SwItem) bool { return softether.SameBridgeName(it.Name, name) }); i >= 0 {
			it, found = list.L3SWList[i], true
		}
		return err
	})
	return it, found, ok
}

// l3Apply makes a change to the switch name, as the server spells it (spec
// 5.7): a started switch (wasActive) is stopped first, then write is sent as
// method, then the switch is started again whatever the outcome of the change,
// provided it has an interface (ifsAfter, as the caller expects it after a
// change that is applied; after an uncertain change, as the server says, or
// started all the same when that cannot be read). A refused Stop writes
// nothing; an uncertain one goes on only if the switch reads as stopped.
// Every call is audited, ev for the change (Method and Result filled in
// here), Stop and Start with Detail "restart". Nothing is repeated. The
// caller holds the locks and has made its checks on fresh reads. The calls do
// not follow the browser giving up: a switch stopped by the panel is always
// started again.
func (s *Server) l3Apply(r *http.Request, sess *Session, name string, wasActive, ifsAfter bool, method string, write func(ctx context.Context) error, ev audit.Event) l3Outcome {
	o := l3Outcome{WasActive: wasActive}
	ctx := context.WithoutCancel(r.Context())
	if wasActive {
		stopped, outcome, err := s.l3StopFor(ctx, r, sess, name)
		o.Stopped = outcome != WriteRefused
		if !stopped {
			if outcome == WriteRefused {
				o.Reason = s.text(r, "l3.stop_failed") + " " + s.l3Reason(r, err)
			} else {
				o.Uncertain, o.Reason = true, s.text(r, "l3.stop_uncertain")
			}
			return o
		}
	}
	outcome, err := s.execWrite(ctx, writeReq{R: r, Cred: sess.Cred, Method: method}, write)
	ev.Method, ev.Result = method, outcome.Result()
	s.audit(r, ev)
	switch outcome {
	case WriteOK:
		o.Applied = true
	case WriteRefused:
		o.Reason = s.l3Reason(r, err)
	default:
		o.Uncertain = true
	}
	if !wasActive {
		return o
	}
	// What the switch has now: as before when the change was refused; when it
	// is not known, as the server says.
	start := ifsAfter
	if outcome == WriteRefused {
		start = true // it was started, so it has an interface
	} else if outcome == WriteUncertain {
		if it, found, ok := s.l3Reread(ctx, sess, name); !ok {
			start = true // not known: at worst the server refuses it
		} else if found {
			start = it.NumInterfaces > 0
		}
	}
	if !start {
		o.LeftStopped, o.StartReason = true, s.text(r, "l3.left_no_interfaces")
		return o
	}
	outcome, err = s.l3Restart(ctx, r, sess, name, true)
	switch outcome {
	case WriteRefused:
		o.LeftStopped, o.StartReason = true, s.l3Reason(r, err)
	case WriteUncertain:
		o.StartReason = s.text(r, "l3.start_uncertain")
	}
	// Whether it is started now, as the server says.
	it, found, _, err := s.l3Lookup(r.WithContext(ctx), sess, name)
	if err == nil && found {
		o.LeftStopped = !it.Active
	} else if outcome == WriteUncertain {
		o.LeftStopped = true // not known: the page offers Start
	}
	if !o.LeftStopped {
		o.StartReason = ""
	}
	return o
}

// l3Restart sends StartL3Switch (start) or StopL3Switch for the switch name,
// as the server spells it, as the panel does around a change or a cleanup:
// audited with Detail "restart". Nothing is repeated.
func (s *Server) l3Restart(ctx context.Context, r *http.Request, sess *Session, name string, start bool) (WriteOutcome, error) {
	method, action := "StopL3Switch", "l3_switch_stopped"
	if start {
		method, action = "StartL3Switch", "l3_switch_started"
	}
	sw := rpcapi.L3Sw{Name: name}
	outcome, err := s.execWrite(ctx, writeReq{R: r, Cred: sess.Cred, Method: method}, func(ctx context.Context) error {
		var err error
		if start {
			_, err = s.d.API.StartL3Switch(ctx, sess.Cred, sw)
		} else {
			_, err = s.d.API.StopL3Switch(ctx, sess.Cred, sw)
		}
		return err
	})
	s.audit(r, audit.Event{Action: action, Role: roleServerAdmin, Object: name, Detail: "restart", Method: method, Result: outcome.Result()})
	return outcome, err
}

// l3StopFor stops the started switch name before a change (spec 5.7).
// stopped is whether the change can go on: the Stop went through or, when its
// outcome is not known, the switch reads as stopped. A refused Stop gives its
// error.
func (s *Server) l3StopFor(ctx context.Context, r *http.Request, sess *Session, name string) (stopped bool, outcome WriteOutcome, err error) {
	outcome, err = s.l3Restart(ctx, r, sess, name, false)
	switch outcome {
	case WriteOK:
		return true, outcome, nil
	case WriteUncertain:
		it, found, ok := s.l3Reread(ctx, sess, name)
		return ok && found && !it.Active, outcome, err
	}
	return false, outcome, err
}

// l3Fresh reads the switch name, and what more reads into d, for a form of
// one of its tabs. found is false for a switch that is not there. When it
// cannot go on (a read failed) it has answered the request.
func (s *Server) l3Fresh(w http.ResponseWriter, r *http.Request, sess *Session, name string, more func(ctx context.Context, d *l3Data) (method string, err error)) (d l3Data, found, ok bool) {
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		found, method, err = s.loadL3Switch(ctx, sess.Cred, name, &d)
		if err != nil || !found || more == nil {
			return err
		}
		method, err = more(ctx, &d)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return d, false, false
	}
	return d, found, true
}

// l3TabPage renders the tab at path of the switch as the page of its own URL,
// even when a POST to another path is answering: the tab is the current one
// and the language switch comes back to a page that exists.
func (s *Server) l3TabPage(w http.ResponseWriter, r *http.Request, status int, path string, d l3Data) {
	u := *r.URL
	u.Path, u.RawPath, u.RawQuery = path, "", url.Values{"name": {d.Name}}.Encode()
	page := r.Clone(r.Context())
	page.URL = &u
	page = withBack(page, u.RequestURI())
	s.rnd.PageStatus(w, page, status, "l3switches", d)
}

// l3Done answers a change made with l3Apply to the switch name: a clean one
// leads to the tab at path with the notice; otherwise the tab, read again,
// says how it went, and offers Start whenever the switch reads as stopped
// after the panel stopped it. A change that was not applied is a 502, as a
// refused write is elsewhere. When the tab cannot be read after the panel
// stopped the switch, the page says so (spec 2) instead of leaving it to the
// state pages, which take over from the next request.
func (s *Server) l3Done(w http.ResponseWriter, r *http.Request, sess *Session, name, path, notice string, o l3Outcome) {
	if o.clean() {
		s.redirect(w, r, l3URL(path, name)+"&notice="+notice)
		return
	}
	var d l3Data
	var found bool
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		found, method, err = s.loadL3Switch(ctx, sess.Cred, name, &d)
		return err
	})
	if err != nil {
		if o.Stopped && r.Context().Err() == nil {
			s.l3Unread(w, r, sess, name, path, method, gen, err, o)
			return
		}
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if !found {
		s.errorText(w, r, http.StatusNotFound, "l3.not_found", "/l3switches")
		return
	}
	o.LeftStopped = o.WasActive && !d.Row.Active
	d.Outcome = &o
	status := http.StatusOK
	if !o.Applied && !o.Uncertain {
		status = http.StatusBadGateway
	}
	s.l3TabPage(w, r, status, path, d)
}

// l3Unread answers a change to the switch name when the switch, stopped by
// the panel, could not be read afterwards (err): the server's state is
// recorded for the next request, an unauthorized session is ended, and the
// page says how the change went and to start the switch when the server
// answers.
func (s *Server) l3Unread(w http.ResponseWriter, r *http.Request, sess *Session, name, path, method string, gen uint64, err error, o l3Outcome) {
	s.observe(gen, err)
	s.expireSession(w, r, sess, method, callError(gen, err))
	s.d.Audit.Slog().Error("rpc call failed", "method", method, "err", err.Error())
	detail := s.text(r, "l3.outcome_not_applied")
	switch {
	case o.Applied:
		detail = s.text(r, "l3.outcome_applied")
	case o.Uncertain && o.Reason == "":
		detail = s.text(r, "l3.outcome_uncertain_short")
	}
	if o.Reason != "" {
		detail += " " + o.Reason
	}
	s.errorPage(w, r, http.StatusBadGateway, ErrorData{
		Message: s.text(r, "l3.outcome_unread", isolate(name)),
		Detail:  detail,
		Back:    l3URL(path, name),
	})
}
