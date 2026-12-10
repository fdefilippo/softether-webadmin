// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/fdefilippo/softether-webadmin/internal/acl"
	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Source IP Address Limit List tab of a Virtual Hub (spec 5.7): the list
// of the entries, the form of one entry, and delete. Like the Access List,
// the list is read and written only whole (GetAcList, SetAcList): every
// action reads it under the lock of the Hub, checks that it is the list the
// page showed (ver), and writes it with one SetAcList (writeAC). There is no
// confirmation for the Admin Options: none of them changes an entry.

// noChangeACList is the Admin Option that keeps the Virtual Hub
// Administrator from changing the list (spec 3.6).
const noChangeACList = "no_change_access_control_list"

// errACRegion is the refusal of SetAcList in the regions JP and CN, for a
// list with at least one entry (GSF_DISABLE_AC, spec 3.9).
const errACRegion = 147

// hubACNotices are the notices the tab shows, by catalog key; the value
// tells whether the notice warns.
var hubACNotices = map[string]bool{
	"hubac.saved":       false,
	"hubac.not_applied": true,
	"hubac.uncertain":   true,
	"hubac.conflict":    true,
}

// acListURL is the tab of the Hub with the notice key.
func acListURL(hub, notice string) string {
	u := hubURL("/hub/access/ip", hub)
	if notice == "" {
		return u
	}
	return withNotice(u, notice)
}

// acEntryURL is the page of an entry (/hub/access/ip/rule) with the query q
// and the Hub.
func acEntryURL(hub string, q url.Values) string {
	q.Set("hub", hub)
	return "/hub/access/ip/rule?" + q.Encode()
}

// readAC reads the Source IP Address Limit List of the Hub d.Hub. When it
// returns false it has answered the request: the failed read (33 on a
// Cluster Member, as the other pages of the Hub), or the Hub that is gone.
func (s *Server) readAC(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPage) ([]rpcapi.Ac, bool) {
	var list []rpcapi.Ac
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetAcList(ctx, sess.Cred, rpcapi.AcList{HubName: d.Hub})
		list = got.ACList
		return err
	})
	if s.hubReadErr(w, r, sess, "GetAcList", gen, err) {
		return nil, false
	}
	return list, true
}

// acContent is the Contents column of the Server Manager (GenerateAcStr):
// the address, or the network as address/prefix, address/mask when the mask
// is not a prefix.
func acContent(a rpcapi.Ac) string {
	v := acl.ACValues(a)
	if v["scope"] == "net" {
		return v["ip"] + "/" + v["mask"]
	}
	return v["ip"]
}

// acActionKey is the catalog key of the action of an entry.
func acActionKey(deny bool) string {
	if deny {
		return "hubac.deny"
	}
	return "hubac.allow"
}

// acIndex is the position of the entry id in list, -1 if none.
func acIndex(list []rpcapi.Ac, id uint32) int {
	return slices.IndexFunc(list, func(a rpcapi.Ac) bool { return a.Id == id })
}

// errNoEntry is a form that names an entry the list does not hold: with ver
// matching, the page did not show it.
var errNoEntry = errors.New("web: no such entry in the Source IP Address Limit List")

// acRow is one entry of the list as the page shows it.
type acRow struct {
	ID, Priority uint32
	Deny         bool
	Content      string
}

// hubACData is the model of the tab. ReadOnlyWhy is the reason of ReadOnly
// in words; Refresh is the URL of the Refresh button.
type hubACData struct {
	hubPage
	Rows        []acRow
	Ver         string
	ReadOnly    bool
	ReadOnlyWhy string
	Refresh     string
}

// EditURL is the page of the entry id, as the list ver showed it.
func (d hubACData) EditURL(id uint32) string {
	return acEntryURL(d.Hub, url.Values{"id": {strconv.FormatUint(uint64(id), 10)}, "ver": {d.Ver}})
}

// NewURL is the form of a new entry.
func (d hubACData) NewURL() string { return acEntryURL(d.Hub, url.Values{"new": {"1"}}) }

// hubAccessIP is the Source IP Address Limit List tab.
func (s *Server) hubAccessIP(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubACData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Tabs = hubAccessTabs(d.Hub)
	d.Refresh = refreshURL(r)
	list, ok := s.readAC(w, r, sess, &d.hubPage)
	if !ok {
		return
	}
	if d.Opts.blocks(sess, noChangeACList) {
		d.ReadOnly, d.ReadOnlyWhy = true, s.hubError52(r, noChangeACList)
	}
	d.Ver = acl.Ver(list)
	for _, a := range list {
		d.Rows = append(d.Rows, acRow{ID: a.Id, Priority: a.Priority, Deny: a.Deny, Content: acContent(a)})
	}
	s.noticeIn(r, &d.hubPage, hubACNotices)
	s.rnd.Page(w, r, "hub_access_ip", d)
}

// acChange builds the new list from the one read; it returns the list, the
// audit Detail and the ID for Object ("" for additions), or an error that
// stops the write: field errors, or a form that does not fit the list.
type acChange func(list []rpcapi.Ac) (next []rpcapi.Ac, detail, object string, err error)

// acHooks let a caller answer two of the stops of writeAC itself, to show a
// form again: OnInvalid gets the field errors that change returned,
// OnConflict the list as it is now when ver does not match. A nil hook is
// the default answer (400 for invalid fields, a redirect with
// hubac.conflict).
type acHooks struct {
	OnInvalid  func(fe acl.FieldErrors)
	OnConflict func(current []rpcapi.Ac)
}

// acStopped logs, at info level and without any value of the entry, a write
// of the list that the panel stopped before the call (spec 5.8): these are
// not writes, so they are not audited.
func (s *Server) acStopped(hub, reason string) {
	s.d.Audit.Slog().Info("source ip address limit list not written", "hub", hub, "reason", reason)
}

// lockedAC is lockedAccess for the Source IP Address Limit List: under the
// lock of the Hub, the Hub (into d), the Admin Option that blocks the
// Virtual Hub Administrator, a fresh read, the ver check, then body with the
// list read, still under the lock. onConflict answers a ver that does not
// match, with the list as it is now; nil is a redirect with hubac.conflict.
// Every stop but a failed read is logged with acStopped.
func (s *Server) lockedAC(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPage, ver string, onConflict func([]rpcapi.Ac), body func([]rpcapi.Ac)) {
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	if !s.openHubPage(w, r, sess, d) {
		return
	}
	if d.Opts.blocks(sess, noChangeACList) {
		s.acStopped(d.Hub, "denied")
		s.hubDenied(w, r, noChangeACList)
		return
	}
	list, ok := s.readAC(w, r, sess, d)
	if !ok {
		return
	}
	if acl.Ver(list) != ver {
		s.acStopped(d.Hub, "conflict")
		if onConflict != nil {
			onConflict(list)
			return
		}
		s.redirect(w, r, acListURL(d.Hub, "hubac.conflict"))
		return
	}
	body(list)
}

// writeAC is writeAccess for the Source IP Address Limit List (spec 5.3,
// 5.7): lockedAC, one SetAcList with the list change returns, the IDs as
// read (the server numbers the entries again), and the outcome of
// listWritten. A 147 is the page that explains the regions JP and CN. It
// writes the response; d is filled with the Hub, for the hooks.
func (s *Server) writeAC(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPage, ver string, change acChange, hooks acHooks) {
	s.lockedAC(w, r, sess, d, ver, hooks.OnConflict, func(old []rpcapi.Ac) {
		wanted, detail, object, err := change(old)
		if err != nil {
			var fe acl.FieldErrors
			if !errors.As(err, &fe) {
				s.acStopped(d.Hub, "no_entry")
			} else {
				s.acStopped(d.Hub, "invalid")
				if hooks.OnInvalid != nil {
					hooks.OnInvalid(fe)
					return
				}
			}
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
		outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetAcList"}, func(ctx context.Context) error {
			_, err := s.d.API.SetAcList(ctx, sess.Cred, rpcapi.AcList{HubName: d.Hub, ACList: wanted})
			return err
		})
		s.audit(r, audit.Event{Action: "hub_ac_saved", Role: roleOf(sess), Hub: d.Hub, Object: object, Detail: detail, Method: "SetAcList", Result: outcome.Result()})
		var api *rpc.APIError
		if outcome == WriteRefused && errors.As(err, &api) && api.Code == errACRegion {
			s.errorPage(w, r, http.StatusBadGateway, ErrorData{
				Message: s.text(r, "error.api", api.Code),
				Detail:  s.text(r, "hubac.region"),
				Back:    acListURL(d.Hub, ""),
			})
			return
		}
		s.listWritten(w, r, sess, listOutcome{
			Method: "SetAcList", Option: noChangeACList, Prefix: "hubac",
			URL: func(notice string) string { return acListURL(d.Hub, notice) },
			Compare: func(ctx context.Context) (bool, bool, error) {
				got, err := s.d.API.GetAcList(ctx, sess.Cred, rpcapi.AcList{HubName: d.Hub})
				return acl.SameAC(wanted, got.ACList), acl.SameAC(old, got.ACList), err
			},
		}, outcome, err)
	})
}

// acTexts are the label and hint keys of the fields of the entry form ("" for
// none).
var acTexts = map[string][2]string{
	"priority": {"hubac.priority", "hubac.priority_hint"},
	"action":   {"hubac.action", ""},
	"ip":       {"hubac.ip", "hubac.ip_hint"},
	"scope":    {"hubac.scope", ""},
	"mask":     {"hubac.mask", "hubac.mask_hint"},
}

// hubACEntryData is the model of the entry page. F are the fields by name
// (acl.ACFields). Stale is a form of an entry whose list changed: sent again
// it would fail the same way, so Save is off.
type hubACEntryData struct {
	hubPage
	Title       string
	Ver, ID     string
	F           map[string]ruleField
	ReadOnly    bool
	ReadOnlyWhy string
	Conflict    bool
	Stale       bool
	ListURL     string
}

// fillACForm builds the fields of d from the form values and the field
// errors fe; the first field with an error gets the focus.
func (s *Server) fillACForm(r *http.Request, sess *Session, d *hubACEntryData, values map[string]string, fe acl.FieldErrors) {
	d.ListURL = acListURL(d.Hub, "")
	d.Tabs = hubAccessTabs(d.Hub)
	if d.Opts.blocks(sess, noChangeACList) {
		d.ReadOnly, d.ReadOnlyWhy = true, s.hubError52(r, noChangeACList)
	}
	if d.ID != "" {
		d.Title = s.text(r, "hubac.entry_title", d.ID)
	} else {
		d.Title = s.text(r, "hubac.new_title")
	}
	d.F = make(map[string]ruleField, len(acl.ACFields))
	focus := false
	for _, n := range acl.ACFields {
		t := acTexts[n]
		f := ruleField{Name: n, Label: s.text(r, t[0]), Value: values[n], Numeric: n == "priority"}
		if t[1] != "" {
			f.Hint = s.text(r, t[1])
		}
		if key := fe[n]; key != "" {
			f.Err, f.Focus = s.text(r, key), !focus
			focus = true
		}
		d.F[n] = f
	}
}

// newACValues are the values of the form of a new entry: Allow, one
// address, with the priority the Server Manager proposes (SmHubEditAcDlgInit:
// 100 over the highest of the list).
func newACValues(list []rpcapi.Ac) map[string]string {
	v := acl.ACValues(rpcapi.Ac{})
	var top uint32
	for _, a := range list {
		top = max(top, a.Priority)
	}
	if top <= math.MaxUint32-100 {
		top += 100
	}
	v["priority"] = strconv.FormatUint(uint64(top), 10)
	return v
}

// hubAccessIPRule is the entry page: id+ver for an entry of the list, new=1
// for a new entry.
func (s *Server) hubAccessIPRule(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	listURL := acListURL(hubFrom(r.Context()).Name, "")
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", listURL) }
	q := r.URL.Query()
	var v [3]string
	for i, name := range []string{"id", "new", "ver"} {
		var ok bool
		if v[i], ok = formValue(q, name); !ok {
			bad()
			return
		}
	}
	idText, newText, ver := v[0], v[1], v[2]
	id, okID := ruleID(idText)
	switch {
	case idText == "" && newText == "":
		s.redirect(w, r, listURL)
		return
	case idText != "" && newText != "" || !okID || newText != "" && newText != "1" || idText != "" && ver == "":
		bad()
		return
	}
	var d hubACEntryData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	list, ok := s.readAC(w, r, sess, &d.hubPage)
	if !ok {
		return
	}
	cur := acl.Ver(list)
	var values map[string]string
	if idText == "" {
		values = newACValues(list)
	} else {
		if ver != cur {
			// The IDs are positions: the entry may be another one now.
			s.redirect(w, r, acListURL(d.Hub, "hubac.conflict"))
			return
		}
		i := acIndex(list, id)
		if i < 0 {
			bad()
			return
		}
		values = acl.ACValues(list[i])
	}
	d.Ver, d.ID = cur, idText
	s.fillACForm(r, sess, &d, values, nil)
	s.rnd.Page(w, r, "hub_access_ip_rule", d)
}

// hubAccessIPSave saves the entry form with writeAC: the entry with the ID
// replaces the one of the list (edited), a new entry goes at the end (added;
// the server sorts the list). A form with field errors is shown again,
// filled, with no write.
func (s *Server) hubAccessIPSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", acListURL(hubFrom(r.Context()).Name, ""))
	}
	form := make(map[string]string, len(acl.ACFields))
	for _, n := range acl.ACFields {
		v, ok := formValue(r.PostForm, n)
		if !ok {
			bad()
			return
		}
		form[n] = v
	}
	var m [2]string
	for i, name := range []string{"ver", "id"} {
		var ok bool
		if m[i], ok = formValue(r.PostForm, name); !ok {
			bad()
			return
		}
	}
	ver, idText := m[0], m[1]
	id, okID := ruleID(idText)
	if ver == "" || !okID {
		bad()
		return
	}
	var d hubACEntryData
	show := func(status int, formVer string, fe acl.FieldErrors) {
		d.Ver, d.ID = formVer, idText
		s.fillACForm(r, sess, &d, form, fe)
		s.rnd.PageStatus(w, r, status, "hub_access_ip_rule", d)
	}
	change := func(list []rpcapi.Ac) ([]rpcapi.Ac, string, string, error) {
		i := -1
		if idText != "" {
			if i = acIndex(list, id); i < 0 {
				return nil, "", "", errNoEntry
			}
		}
		entry, fe := acl.ParseAC(form)
		if fe != nil {
			return nil, "", "", fe
		}
		next := slices.Clone(list)
		if i >= 0 {
			entry.Id = id
			next[i] = entry
			return next, "edited", idText, nil
		}
		return append(next, entry), "added", "", nil
	}
	s.writeAC(w, r, sess, &d.hubPage, ver, change, acHooks{
		OnInvalid: func(fe acl.FieldErrors) { show(http.StatusOK, ver, fe) },
		OnConflict: func(current []rpcapi.Ac) {
			d.Conflict, d.Notice, d.NoticeWarn = true, s.text(r, "hubac.conflict"), true
			// A new entry goes into whatever list there is: it can be sent
			// again on the list as it is now. An entry of the list cannot:
			// its ID may be another entry now.
			d.Stale = idText != ""
			formVer := acl.Ver(current)
			if d.Stale {
				formVer = ver
			}
			show(http.StatusConflict, formVer, nil)
		},
	})
}

// hubAccessIPDelete deletes one entry, always after a confirmation that
// shows it. The entry is the ID in the list read under the lock, which ver
// guarantees is the list the page showed.
func (s *Server) hubAccessIPDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	ver, id, confirm, ok := accessForm(r.PostForm)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	idText := strconv.FormatUint(uint64(id), 10)
	if confirm == "yes" {
		var d hubPage
		s.writeAC(w, r, sess, &d, ver, func(list []rpcapi.Ac) ([]rpcapi.Ac, string, string, error) {
			i := acIndex(list, id)
			if i < 0 {
				return nil, "", "", errNoEntry
			}
			return slices.Delete(slices.Clone(list), i, i+1), "deleted", idText, nil
		}, acHooks{})
		return
	}
	var d hubPage
	s.lockedAC(w, r, sess, &d, ver, nil, func(list []rpcapi.Ac) {
		i := acIndex(list, id)
		if i < 0 {
			s.acStopped(d.Hub, "no_entry")
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
		a := list[i]
		s.confirm(w, r, ConfirmData{
			TitleKey: "hubac.delete_head", BodyKey: "hubac.confirm_delete", Args: []any{id},
			Action: "/hub/access/ip/delete", Fields: map[string]string{"hub": d.Hub, "ver": ver, "id": idText},
			Back: acListURL(d.Hub, ""), Danger: true,
			Notes: []ConfirmNote{{Text: s.text(r, "hubac.confirm_entry", s.text(r, acActionKey(a.Deny)), isolate(acContent(a)), a.Priority)}},
		})
	})
}
