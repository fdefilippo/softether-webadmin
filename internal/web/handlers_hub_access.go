// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/acl"
	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Access List tab of a Virtual Hub (spec 5.1-5.6): the list of the rules,
// and the write every action of the tab shares (writeAccess), with enable,
// disable and delete here. The server has no call that changes one rule:
// every action reads the list under the lock of the Hub, checks that it is
// the list the page showed (ver), and writes it whole with one SetAccessList.

// Admin Options of the Access List (spec 3.6).
const (
	noChangeAccessList = "no_change_access_list"
	maxAccessLists     = "max_accesslists"
	noSimulation       = "no_delay_jitter_packet_loss"
	noIncludeFile      = "no_access_list_include_file"
)

// hubAccessNotices are the notices the Access List tab shows, by catalog key;
// the value tells whether the notice warns.
var hubAccessNotices = map[string]bool{
	"hubacl.saved":         false,
	"hubacl.not_applied":   true,
	"hubacl.uncertain":     true,
	"hubacl.conflict":      true,
	"hubacl.limit_reached": true,
}

// hubAccessTabs are the tabs of the Access List of the Virtual Hub hub.
func hubAccessTabs(hub string) []Tab {
	tabs := []Tab{
		{Path: "/hub/access", Key: "hubacl.tab"},
		{Path: "/hub/access/ip", Key: "hubac.tab"},
	}
	for i := range tabs {
		tabs[i].Href = hubURL(tabs[i].Path, hub)
	}
	return tabs
}

// accessLimits are what the Admin Options and the capabilities allow.
type accessLimits struct {
	ReadOnly string // the blocking Admin Option ("no_change_access_list"), "" if writable
	Max      uint32 // 0 = no limit
	Cluster  bool   // i_max_access_lists present and 0
	Strip    acl.Strip
	Caps     acl.Caps
}

// fits reports whether a list of n rules is within Max.
func (l accessLimits) fits(n int) bool { return l.Max == 0 || n <= int(l.Max) }

// limitWhy says why a write that takes the list from rules to after rules
// is refused by the limit (spec 5.6), "" if it fits. A list already over the
// limit (the Admin Option lowered under the rules there are) says so, and
// whether deleting one rule is still possible: the server refuses any list
// over the limit, so enabling, disabling and editing are refused too.
func (s *Server) limitWhy(r *http.Request, l accessLimits, rules, after int) string {
	if l.fits(after) {
		return ""
	}
	if l.fits(rules) {
		return s.text(r, "hubacl.limit_reached")
	}
	next := "hubacl.over_locked"
	if l.fits(rules - 1) {
		next = "hubacl.over_delete"
	}
	return s.text(r, "hubacl.over_limit", rules, l.Max) + " " + s.text(r, next)
}

// capsUint is the value of the capability name of GetCaps, and whether the
// server lists it.
func capsUint(c rpcapi.Capslist, name string) (uint32, bool) {
	for _, v := range c.CapsList {
		if v.CapsName == name {
			return v.CapsValue, true
		}
	}
	return 0, false
}

// readAccessLimits reads the capabilities (GetCaps) and, with the Admin
// Options opts of the Hub, says what sess may do with its Access List (spec
// 3.7, 5.6). It is one call, for withRPC.
func (s *Server) readAccessLimits(ctx context.Context, sess *Session, opts hubOpts) (accessLimits, error) {
	caps, err := s.d.API.GetCaps(ctx, sess.Cred)
	if err != nil {
		return accessLimits{}, err
	}
	var l accessLimits
	if opts.blocks(sess, noChangeAccessList) {
		l.ReadOnly = noChangeAccessList
	}
	if v, ok := capsUint(caps, "i_max_access_lists"); ok {
		l.Max, l.Cluster = v, v == 0
	}
	if m := opts[maxAccessLists]; opts.blocks(sess, maxAccessLists) && (l.Max == 0 || m < l.Max) {
		l.Max = m
	}
	l.Strip = acl.Strip{NoSimulation: opts[noSimulation] != 0, NoIncludeFile: opts[noIncludeFile] != 0}
	l.Caps = acl.Caps{
		MAC:        capsBool(caps, "b_support_check_mac"),
		TCPState:   capsBool(caps, "b_support_check_tcp_state"),
		Simulation: capsBool(caps, "b_support_ex_acl"),
		Redirect:   capsBool(caps, "b_support_redirect_url_acl"),
	}
	return l, nil
}

// readAccess reads the limits and, unless the server is a Cluster Member,
// the Access List of the Hub d.Hub. When it returns false it has answered
// the request: the failed read, or the Hub that is gone.
func (s *Server) readAccess(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPage) (accessLimits, []rpcapi.Access, bool) {
	var limits accessLimits
	var list []rpcapi.Access
	method := "GetCaps"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		if limits, err = s.readAccessLimits(ctx, sess, d.Opts); err != nil || limits.Cluster {
			return err
		}
		method = "EnumAccess"
		got, err := s.d.API.EnumAccess(ctx, sess.Cred, rpcapi.EnumAccessList{HubName: d.Hub})
		list = got.AccessList
		return err
	})
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return accessLimits{}, nil, false
	}
	return limits, list, true
}

// accessRow is one rule of the list as the page shows it.
type accessRow struct {
	ID                    uint32
	Discard, Active, IPv6 bool
	Priority              uint32
	Note                  string
	Summary               []acl.Part
}

// hubAccessData is the model of the Access List tab. ReadOnlyWhy is the
// reason of ReadOnly in words. The limit (spec 5.6) turns buttons off, with
// LimitWhy as the reason: Full, the rules reached Max, so New and Clone are
// off; Over, they are more than Max (the Admin Option lowered later), so
// Enable, Disable and Save are off too; NoDelete, they are more than Max+1,
// so even Delete would leave too many. Refresh is the URL of the Refresh
// button.
type hubAccessData struct {
	hubPage
	Rows                 []accessRow
	Ver                  string
	ReadOnly             bool
	ReadOnlyWhy          string
	Cluster              bool
	Full, Over, NoDelete bool
	LimitWhy             string
	Refresh              string
}

// ruleURL is the page of a rule (/hub/access/rule) with the query q and the
// Hub.
func ruleURL(hub string, q url.Values) string {
	q.Set("hub", hub)
	return "/hub/access/rule?" + q.Encode()
}

// EditURL is the page of the rule id, as the list ver showed it.
func (d hubAccessData) EditURL(id uint32) string {
	return ruleURL(d.Hub, url.Values{"id": {strconv.FormatUint(uint64(id), 10)}, "ver": {d.Ver}})
}

// CloneURL is the form of a new rule copied from the rule id.
func (d hubAccessData) CloneURL(id uint32) string {
	return ruleURL(d.Hub, url.Values{"clone": {strconv.FormatUint(uint64(id), 10)}, "ver": {d.Ver}})
}

// NewURL is the form of a new rule of the kind "4" (IPv4) or "6" (IPv6).
func (d hubAccessData) NewURL(kind string) string {
	return ruleURL(d.Hub, url.Values{"new": {kind}})
}

// AccessSummary is the summary of a rule (acl.Summary) in words, its parts
// joined by " · ", each argument (addresses, user names, URL) isolated in
// <bdi>. Text and arguments are escaped; the markup is the <bdi> elements.
func (v View) AccessSummary(parts []acl.Part) template.HTML {
	const mark = "\x00"
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteString(" · ")
		}
		marks := make([]any, len(p.Args))
		for j := range marks {
			marks[j] = mark
		}
		pieces := strings.Split(v.T(p.Key, marks...), mark)
		if len(pieces) != len(p.Args)+1 { // a translation that reorders or drops an argument
			b.WriteString(template.HTMLEscapeString(v.T(p.Key, p.Args...)))
			continue
		}
		for j, piece := range pieces {
			b.WriteString(template.HTMLEscapeString(piece))
			if j < len(p.Args) {
				b.WriteString("<bdi>" + template.HTMLEscapeString(argString(p.Args[j])) + "</bdi>")
			}
		}
	}
	return template.HTML(b.String()) // every piece but the <bdi> tags is escaped above
}

// argString is an argument of a summary part as text (acl.Summary gives
// strings only).
func argString(a any) string { return fmt.Sprint(a) }

// summaryText is the summary of a rule in plain text, each argument isolated
// with the Unicode isolates: for the notes of a confirmation page, which are
// escaped on output.
func (s *Server) summaryText(r *http.Request, a rpcapi.Access) string {
	var out []string
	for _, p := range acl.Summary(a) {
		args := make([]any, len(p.Args))
		for i, x := range p.Args {
			args[i] = isolate(argString(x))
		}
		out = append(out, s.text(r, p.Key, args...))
	}
	return strings.Join(out, " · ")
}

// hubAccessList is the Access List tab.
func (s *Server) hubAccessList(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubAccessData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Tabs = hubAccessTabs(d.Hub)
	d.Refresh = refreshURL(r)
	limits, list, ok := s.readAccess(w, r, sess, &d.hubPage)
	if !ok {
		return
	}
	d.Cluster = limits.Cluster
	if limits.ReadOnly != "" {
		d.ReadOnly, d.ReadOnlyWhy = true, s.hubError52(r, limits.ReadOnly)
	}
	d.Ver = acl.Ver(list)
	n := len(list)
	d.Full, d.Over, d.NoDelete = !limits.fits(n+1), !limits.fits(n), !limits.fits(n-1)
	d.LimitWhy = s.limitWhy(r, limits, n, n+1)
	for _, a := range list {
		d.Rows = append(d.Rows, accessRow{ID: a.Id, Discard: a.Discard, Active: a.Active, IPv6: a.IsIPv6, Priority: a.Priority, Note: a.Note, Summary: acl.Summary(a)})
	}
	s.noticeIn(r, &d.hubPage, hubAccessNotices)
	s.rnd.Page(w, r, "hub_access", d)
}

// accessChange builds the new list from the one read, with the limits read
// with it (the capabilities a form is parsed with); it returns the list, the
// audit Detail and the ID for Object ("" for additions), or a field error
// that stops the write.
type accessChange func(list []rpcapi.Access, limits accessLimits) (next []rpcapi.Access, detail, object string, err error)

// accessHooks let a caller answer three of the stops of writeAccess itself:
// OnInvalid gets the field errors that change returned, OnConflict the list
// as it is now when ver does not match, OnLimit a new list over the limit;
// all get the limits read under the lock, to show a form again. A nil hook
// is the default answer (400 for invalid fields, a redirect with
// hubacl.conflict or hubacl.limit_reached).
type accessHooks struct {
	OnInvalid  func(fe acl.FieldErrors, limits accessLimits)
	OnConflict func(current []rpcapi.Access, limits accessLimits)
	OnLimit    func(limits accessLimits)
}

// accessStopped logs, at info level and without any value of the rule, a
// write of the Access List that the panel stopped before the call (spec
// 5.8): these are not writes, so they are not audited.
func (s *Server) accessStopped(hub, reason string) {
	s.d.Audit.Slog().Info("access list not written", "hub", hub, "reason", reason)
}

// accessListURL is the Access List tab of the Hub with the notice key.
func accessListURL(hub, notice string) string {
	u := hubURL("/hub/access", hub)
	if notice == "" {
		return u
	}
	return withNotice(u, notice)
}

// lockedAccess runs, under the lock of the Hub, the start every action of
// the Access List shares (spec 5.3): the Hub (into d), the Admin Option that
// blocks the Virtual Hub Administrator, a fresh read of the limits and the
// list, the Cluster Member, the ver check. Then it calls body, still under
// the lock, with what it read. onConflict answers a ver that does not match,
// with the list as it is now; nil is a redirect with hubacl.conflict. Every
// stop but a failed read is logged with accessStopped.
func (s *Server) lockedAccess(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPage, ver string, onConflict func([]rpcapi.Access, accessLimits), body func(accessLimits, []rpcapi.Access)) {
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	if !s.openHubPage(w, r, sess, d) {
		return
	}
	if d.Opts.blocks(sess, noChangeAccessList) {
		s.accessStopped(d.Hub, "denied")
		s.hubDenied(w, r, noChangeAccessList)
		return
	}
	limits, list, ok := s.readAccess(w, r, sess, d)
	if !ok {
		return
	}
	if limits.Cluster {
		s.accessStopped(d.Hub, "cluster")
		s.redirect(w, r, accessListURL(d.Hub, ""))
		return
	}
	if acl.Ver(list) != ver {
		s.accessStopped(d.Hub, "conflict")
		if onConflict != nil {
			onConflict(list, limits)
			return
		}
		s.redirect(w, r, accessListURL(d.Hub, "hubacl.conflict"))
		return
	}
	body(limits, list)
}

// stripMark is the fingerprint of the Admin Options that remove fields, the
// value of the strips field of the confirmation of spec 5.6: confirm=yes
// counts only for the options it was asked for.
func stripMark(st acl.Strip) string {
	b := []byte("00")
	if st.NoSimulation {
		b[0] = '1'
	}
	if st.NoIncludeFile {
		b[1] = '1'
	}
	return string(b)
}

// confirmed reports whether the form confirms the losses of spec 5.6 for the
// Admin Options st: confirm is "yes" and the strips field is stripMark(st).
// An option turned on after the confirmation page was shown asks again.
func confirmed(r *http.Request, confirm string, st acl.Strip) bool {
	mark, ok := formValue(r.PostForm, "strips")
	return ok && confirm == "yes" && mark == stripMark(st)
}

// writeAccess runs spec 5.3: lockedAccess, the new list (change), the limit,
// the confirmation of spec 5.6 (when acl.Losses is not empty and the form
// does not confirm it, it shows the confirmation page re-posting fields to
// action, with the Hub as the server spells it and the strips mark; fields
// never holds csrf or confirm), one SetAccessList, the outcome by compare.
// It writes the response.
//
// d is filled with the Hub (openHubPage), for the hooks. The list sent is
// the one change returns passed through acl.Normalize with the Admin Option
// strips, the IDs as read: the server numbers the rules again.
func (s *Server) writeAccess(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPage, ver, confirm, action string, fields map[string]string, change accessChange, hooks accessHooks) {
	s.lockedAccess(w, r, sess, d, ver, hooks.OnConflict, func(limits accessLimits, old []rpcapi.Access) {
		next, detail, object, err := change(old, limits)
		if err != nil {
			var fe acl.FieldErrors
			if !errors.As(err, &fe) {
				s.accessStopped(d.Hub, "no_rule")
				s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
				return
			}
			s.accessStopped(d.Hub, "invalid")
			if hooks.OnInvalid != nil {
				hooks.OnInvalid(fe, limits)
				return
			}
			s.accessInvalid(w, r, fe)
			return
		}
		if !limits.fits(len(next)) {
			s.accessStopped(d.Hub, "limit")
			if hooks.OnLimit != nil {
				hooks.OnLimit(limits)
				return
			}
			s.redirect(w, r, accessListURL(d.Hub, "hubacl.limit_reached"))
			return
		}
		if losses := acl.Losses(next, limits.Strip); len(losses) > 0 && !confirmed(r, confirm, limits.Strip) {
			s.accessStopped(d.Hub, "confirm")
			repost := maps.Clone(fields)
			repost["hub"] = d.Hub // as the server spells it
			repost["strips"] = stripMark(limits.Strip)
			s.confirm(w, r, ConfirmData{
				TitleKey: "hubacl.loses_head", BodyKey: "hubacl.loses_body",
				Action: action, Fields: repost, Back: accessListURL(d.Hub, ""), Danger: true,
				Notes: s.lossNotes(r, losses),
			})
			return
		}
		wanted := make([]rpcapi.Access, len(next))
		for i, a := range next {
			wanted[i] = acl.Normalize(a, limits.Strip)
		}
		outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetAccessList"}, func(ctx context.Context) error {
			_, err := s.d.API.SetAccessList(ctx, sess.Cred, rpcapi.EnumAccessList{HubName: d.Hub, AccessList: wanted})
			return err
		})
		s.audit(r, audit.Event{Action: "hub_access_saved", Role: roleOf(sess), Hub: d.Hub, Object: object, Detail: detail, Method: "SetAccessList", Result: outcome.Result()})
		s.listWritten(w, r, sess, listOutcome{
			Method: "SetAccessList", Option: noChangeAccessList, Prefix: "hubacl",
			URL: func(notice string) string { return accessListURL(d.Hub, notice) },
			Compare: func(ctx context.Context) (bool, bool, error) {
				got, err := s.d.API.EnumAccess(ctx, sess.Cred, rpcapi.EnumAccessList{HubName: d.Hub})
				return acl.Same(wanted, got.AccessList), acl.Same(old, got.AccessList), err
			},
		}, outcome, err)
	})
}

// listOutcome is what the answer to the one write of a whole list of a Hub
// (spec 5.3) needs to know of the list: the method of the write, the Admin
// Option that a refusal 52 of the Virtual Hub Administrator names, the
// catalog prefix of the notices (Prefix+".saved", ".not_applied",
// ".uncertain"), the tab of the list with a notice, and Compare, which reads
// the list the server holds now and tells whether it is the one sent or the
// one read before the write.
type listOutcome struct {
	Method, Option, Prefix string
	URL                    func(notice string) string
	Compare                func(ctx context.Context) (wanted, old bool, err error)
}

// listWritten answers the outcome of the write of a whole list (spec 5.3):
// done is a redirect with the notice saved; a refusal is the error page (the
// Hub that is gone, a 52 with the Admin Option, SoftEther's text); a lost
// reply is never sent again: the list the server holds now says what
// happened (saved, not applied, or uncertain), or, when it cannot be read,
// the page of a write whose outcome is unknown.
func (s *Server) listWritten(w http.ResponseWriter, r *http.Request, sess *Session, o listOutcome, outcome WriteOutcome, err error) {
	switch outcome {
	case WriteOK:
		s.redirect(w, r, o.URL(o.Prefix+".saved"))
	case WriteUncertain:
		var wanted, old bool
		if !s.reconcile(r.Context(), func(ctx context.Context) error {
			var err error
			wanted, old, err = o.Compare(ctx)
			return err
		}) {
			s.renderWriteResult(w, r, sess, o.Method, outcome, err, nil)
			return
		}
		notice := o.Prefix + ".uncertain"
		switch {
		case wanted:
			notice = o.Prefix + ".saved"
		case old:
			notice = o.Prefix + ".not_applied"
		}
		s.redirect(w, r, o.URL(notice))
	default:
		if s.hubGone(w, r, sess, err) {
			return
		}
		s.hubWriteFailed(w, r, sess, o.Method, outcome, err, nil, o.Option)
	}
}

// accessInvalid is the default answer to field errors: 400 with their texts.
func (s *Server) accessInvalid(w http.ResponseWriter, r *http.Request, fe acl.FieldErrors) {
	names := make([]string, 0, len(fe))
	for name := range fe {
		names = append(names, name)
	}
	slices.Sort(names)
	texts := make([]string, len(names))
	for i, name := range names {
		texts[i] = name + ": " + s.text(r, fe[name])
	}
	s.errorPage(w, r, http.StatusBadRequest, ErrorData{Message: s.text(r, "hubacl.invalid"), Detail: strings.Join(texts, "; "), Back: backURL(r)})
}

// ruleLabel names a rule of a list to write: its ID, or a new rule (ID 0).
func (s *Server) ruleLabel(r *http.Request, id uint32) string {
	if id == 0 {
		return s.text(r, "hubacl.rule_new")
	}
	return s.text(r, "hubacl.rule_n", id)
}

// lossNotes are the lines of the confirmation of spec 5.6: one per rule,
// field and Admin Option.
func (s *Server) lossNotes(r *http.Request, losses []acl.Loss) []ConfirmNote {
	var out []ConfirmNote
	for _, l := range losses {
		for _, f := range l.Fields {
			out = append(out, ConfirmNote{Text: s.text(r, "hubacl.loses_"+f, s.ruleLabel(r, l.ID), l.Option)})
		}
	}
	return out
}

// accessForm is the rule a toggle or delete form names: the ver of the list
// the page showed and the ID of the rule in it, and confirm ("" or "yes").
// ok is false for a form that is not one: a field missing or repeated, an
// ID that is not a uint32, another confirm.
func accessForm(form url.Values) (ver string, id uint32, confirm string, ok bool) {
	var v [3]string
	for i, name := range []string{"ver", "id", "confirm"} {
		if v[i], ok = formValue(form, name); !ok {
			return "", 0, "", false
		}
	}
	n, err := strconv.ParseUint(v[1], 10, 32)
	if err != nil || v[0] == "" || (v[2] != "" && v[2] != "yes") {
		return "", 0, "", false
	}
	return v[0], uint32(n), v[2], true
}

// errNoRule is a form that names a rule the list does not hold: with ver
// matching, the page did not show it.
var errNoRule = errors.New("web: no such rule in the Access List")

// ruleIndex is the position of the rule id in list, -1 if none.
func ruleIndex(list []rpcapi.Access, id uint32) int {
	return slices.IndexFunc(list, func(a rpcapi.Access) bool { return a.Id == id })
}

// hubAccessToggle enables or disables one rule, without confirmation, as the
// Server Manager does (spec 5.5). The rule is the ID in the list read under
// the lock, which ver guarantees is the list the page showed.
func (s *Server) hubAccessToggle(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	ver, id, confirm, ok := accessForm(r.PostForm)
	active, ok2 := formValue(r.PostForm, "active")
	if !ok || !ok2 || (active != "on" && active != "off") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	idText := strconv.FormatUint(uint64(id), 10)
	fields := map[string]string{"hub": hubFrom(r.Context()).Name, "ver": ver, "id": idText, "active": active}
	var d hubPage
	s.writeAccess(w, r, sess, &d, ver, confirm, "/hub/access/toggle", fields, func(list []rpcapi.Access, _ accessLimits) ([]rpcapi.Access, string, string, error) {
		i := ruleIndex(list, id)
		if i < 0 {
			return nil, "", "", errNoRule
		}
		next := slices.Clone(list)
		next[i].Active = active == "on"
		detail := "disabled"
		if next[i].Active {
			detail = "enabled"
		}
		return next, detail, idText, nil
	}, accessHooks{})
}

// hubAccessDelete deletes one rule, always after a confirmation that shows
// it (spec 5.5), and that also lists what the Admin Options would remove
// from the other rules (spec 5.6): the write that follows confirm=yes asks
// nothing more.
func (s *Server) hubAccessDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	ver, id, confirm, ok := accessForm(r.PostForm)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	idText := strconv.FormatUint(uint64(id), 10)
	remove := func(list []rpcapi.Access, _ accessLimits) ([]rpcapi.Access, string, string, error) {
		i := ruleIndex(list, id)
		if i < 0 {
			return nil, "", "", errNoRule
		}
		return slices.Delete(slices.Clone(list), i, i+1), "deleted", idText, nil
	}
	if confirm == "yes" {
		var d hubPage
		fields := map[string]string{"hub": hubFrom(r.Context()).Name, "ver": ver, "id": idText}
		s.writeAccess(w, r, sess, &d, ver, confirm, "/hub/access/delete", fields, remove, accessHooks{})
		return
	}
	var d hubPage
	s.lockedAccess(w, r, sess, &d, ver, nil, func(limits accessLimits, list []rpcapi.Access) {
		i := ruleIndex(list, id)
		if i < 0 {
			s.accessStopped(d.Hub, "no_rule")
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
		next, _, _, _ := remove(list, limits)
		if !limits.fits(len(next)) {
			s.accessStopped(d.Hub, "limit")
			s.redirect(w, r, accessListURL(d.Hub, "hubacl.limit_reached"))
			return
		}
		notes := []ConfirmNote{{Text: s.text(r, "hubacl.confirm_rule", s.summaryText(r, list[i]))}}
		if list[i].Note != "" {
			notes = append(notes, ConfirmNote{Text: s.text(r, "hubacl.confirm_note", isolate(list[i].Note))})
		}
		if losses := acl.Losses(next, limits.Strip); len(losses) > 0 {
			notes = append(notes, ConfirmNote{Text: s.text(r, "hubacl.loses_head")})
			notes = append(notes, s.lossNotes(r, losses)...)
		}
		s.confirm(w, r, ConfirmData{
			TitleKey: "hubacl.delete_head", BodyKey: "hubacl.confirm_delete", Args: []any{id},
			Action: "/hub/access/delete", Fields: map[string]string{"hub": d.Hub, "ver": ver, "id": idText, "strips": stripMark(limits.Strip)},
			Back: accessListURL(d.Hub, ""), Danger: true, Notes: notes,
		})
	})
}
