// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The groups of a Virtual Hub (spec 5.9): the list, the New group form, the
// deletion and the page of a group with its General, Members and Security
// Policy tabs. The members are users, so their tab writes users (writeHubUser)
// and depends on no_change_users; the other two tabs depend on
// no_change_groups.

// SoftEther error codes of the group calls that are not the users' too (spec
// 3.10): 29 is the group that is not there, 64 too many groups, 67 a group of
// that name.
const (
	errGroupLimit  = 64 // ERR_TOO_MANY_GROUP
	errGroupExists = 67 // ERR_GROUP_ALREADY_EXISTS
)

// noChangeGroups is the Admin Option that keeps a Virtual Hub Administrator
// from creating, changing and deleting groups.
const noChangeGroups = "no_change_groups"

// hubGroupsNotices are the notices the list of the groups shows, by catalog
// key; the value tells whether the notice warns.
var hubGroupsNotices = map[string]bool{
	"hubgroups.deleted":         false,
	"hubgroups.already_deleted": false,
}

// hubGroupNotices are the notices the page of a group shows.
var hubGroupNotices = map[string]bool{
	"hubgroup.created":        false,
	"hubgroup.saved":          false,
	"hubgroup.not_applied":    true,
	"hubgroup.member_added":   false,
	"hubgroup.member_removed": false,
}

// groupParam is the group the request is about: the group parameter, of the
// query for a GET and of the body for a POST (never merged with the other),
// trimmed, once and valid for CheckGroupName. ok is false for anything else:
// the page answers 400 before any call to the server.
func (s *Server) groupParam(r *http.Request) (string, bool) {
	form := r.URL.Query()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		form = r.PostForm
	}
	vals := form["group"]
	if len(vals) != 1 {
		return "", false
	}
	name := strings.TrimSpace(vals[0])
	if softether.CheckGroupName(name) != nil {
		return "", false
	}
	return name, true
}

// groupNameKeys are the catalog keys of the reasons CheckGroupName gives.
var groupNameKeys = map[error]string{
	softether.ErrGroupNameEmpty: "hubgroups.name_empty",
	softether.ErrGroupNameLong:  "hubgroups.name_long",
	softether.ErrGroupNameChars: "hubgroups.name_chars",
}

// isGroupGone reports whether err is the server saying that the group is not
// there (29; 65 is the same for a group asked for by name).
func isGroupGone(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && (api.Code == errUserNotFound || api.Code == errUserGroupGone)
}

// hubGroupNotFound answers a group that is not there (deleted after the page
// was read): the page that says so, with the way back to the list.
func (s *Server) hubGroupNotFound(w http.ResponseWriter, r *http.Request, hub string) {
	s.errorText(w, r, http.StatusNotFound, "hubgroup.not_found", hubURL("/hub/groups", hub))
}

// hubGroupsFull reports whether the Hub has as many groups as its Admin
// Option max_groups allows, which holds for both roles (spec 3.9); groups is
// how many it has. 0 is no limit.
func (s *Server) hubGroupsFull(d *hubPage, groups int) bool {
	max := d.Opts["max_groups"]
	return max != 0 && groups >= 0 && uint64(groups) >= uint64(max)
}

// readGroups reads the groups of the Hub. When it returns false it has
// answered the request.
func (s *Server) readGroups(w http.ResponseWriter, r *http.Request, sess *Session, hub string) ([]rpcapi.EnumGroupItem, bool) {
	var groups []rpcapi.EnumGroupItem
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		g, err := s.d.API.EnumGroup(ctx, sess.Cred, rpcapi.EnumGroup{HubName: hub})
		groups = g.GroupList
		return err
	})
	if s.hubReadErr(w, r, sess, "EnumGroup", gen, err) {
		return nil, false
	}
	return groups, true
}

// hubGroupsData is the model of the list of the groups. Block is the Admin
// Option that keeps the Virtual Hub Administrator from changing groups, ""
// when nothing does.
type hubGroupsData struct {
	hubPage
	Rows      []rpcapi.EnumGroupItem
	MaxGroups uint32
	Full      bool
	Block     string
}

// GroupURL is the URL of the page of the group.
func (d hubGroupsData) GroupURL(name string) string { return groupURL("/hub/group", d.Hub, name) }

// NewURL is the URL of the New group form.
func (d hubGroupsData) NewURL() string { return hubURL("/hub/groups/new", d.Hub) }

// hubGroups is the list of the groups of the Hub.
func (s *Server) hubGroups(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubGroupsData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	rows, ok := s.readGroups(w, r, sess, d.Hub)
	if !ok {
		return
	}
	d.Rows = rows
	d.MaxGroups, d.Full = d.Opts["max_groups"], s.hubGroupsFull(&d.hubPage, len(rows))
	if d.Opts.blocks(sess, noChangeGroups) {
		d.Block = noChangeGroups
	}
	s.noticeIn(r, &d.hubPage, hubGroupsNotices)
	s.rnd.Page(w, r, "hub_groups", d)
}

// hubGroupNewData is the model of the New group form. ReadOnly is the form of
// a Hub that takes no more groups or of a Virtual Hub Administrator whom an
// Admin Option keeps from changing them; Error is a message for the head of
// the form.
type hubGroupNewData struct {
	hubPage
	MaxGroups uint32
	Full      bool
	Block     string
	Error     string
}

// ReadOnly reports whether the form cannot be used.
func (d hubGroupNewData) ReadOnly() bool { return d.Full || d.Block != "" }

// ListURL is the URL of the list of the groups.
func (d hubGroupNewData) ListURL() string { return hubURL("/hub/groups", d.Hub) }

// newGroupPage reads what the New group form needs into d. When it returns
// false it has answered the request.
func (s *Server) newGroupPage(w http.ResponseWriter, r *http.Request, sess *Session, d *hubGroupNewData) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	groups, ok := s.readGroups(w, r, sess, d.Hub)
	if !ok {
		return false
	}
	d.MaxGroups, d.Full = d.Opts["max_groups"], s.hubGroupsFull(&d.hubPage, len(groups))
	if d.Opts.blocks(sess, noChangeGroups) {
		d.Block = noChangeGroups
	}
	return true
}

// hubGroupNew is the New group form.
func (s *Server) hubGroupNew(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubGroupNewData
	if !s.newGroupPage(w, r, sess, &d) {
		return
	}
	s.rnd.Page(w, r, "hub_group_new", d)
}

// hubGroupCreate creates a group (spec 5.9): CreateGroup with the name, the
// full name and the note, then the page of the group. The Security Policy is
// set afterwards, from its tab.
func (s *Server) hubGroupCreate(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	for _, f := range []string{"name", "realname", "note"} {
		if len(r.PostForm[f]) > 1 {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
	}
	name, realname, note := strings.TrimSpace(r.PostForm.Get("name")), r.PostForm.Get("realname"), r.PostForm.Get("note")
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubGroupNewData
	if !s.newGroupPage(w, r, sess, &d) {
		return
	}
	if d.Block != "" {
		s.hubDenied(w, r, d.Block)
		return
	}
	errs := map[string]string{}
	fail := s.cascadeFail(r, errs)
	if err := softether.CheckGroupName(name); err != nil {
		fail("name", groupNameKeys[err])
	}
	for field, v := range map[string]string{"realname": realname, "note": note} {
		if key := userTextKey(v); key != "" {
			fail(field, key)
		}
	}
	// again shows the form with what was typed.
	again := func(status int) {
		d.Input = map[string]string{}
		for _, f := range []string{"name", "realname", "note"} {
			if v := r.PostForm.Get(f); utf8.RuneCountInString(v) <= 2*maxUserText {
				d.Input[f] = v
			}
		}
		s.rnd.PageStatus(w, r, status, "hub_group_new", d)
	}
	if len(errs) > 0 {
		d.Errors = errs
		again(http.StatusBadRequest)
		return
	}
	group := rpcapi.SetGroup{HubName: d.Hub, Name: name, Realname: realname, Note: note}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "CreateGroup"}, func(ctx context.Context) error {
		_, err := s.d.API.CreateGroup(ctx, sess.Cred, group)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_group_created", Role: roleOf(sess), Hub: d.Hub, Object: name, Method: "CreateGroup", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, withNotice(groupURL("/hub/group", d.Hub, name), "hubgroup.created"))
	case WriteUncertain:
		// Never repeated: say what the server has now.
		s.renderWriteResult(w, r, sess, "CreateGroup", outcome, err, s.groupCurrent(r, sess, d.Hub, name))
	default:
		var api *rpc.APIError
		if errors.As(err, &api) {
			switch api.Code {
			case errGroupLimit:
				d.Error = s.text(r, "hubgroups.too_many")
				again(http.StatusConflict)
				return
			case errGroupExists:
				d.Errors = map[string]string{"name": s.text(r, "hubgroups.exists")}
				again(http.StatusConflict)
				return
			case errUserBadName:
				d.Errors = map[string]string{"name": s.text(r, "hubgroups.name_chars")}
				again(http.StatusBadRequest)
				return
			}
		}
		if s.hubGone(w, r, sess, err) { // deleted since the read
			return
		}
		s.hubWriteFailed(w, r, sess, "CreateGroup", outcome, err, nil, noChangeGroups)
	}
}

// groupCurrent is the reconciliation text of a write of the group name whose
// outcome is not known: whether the group is there now. Nil when it could not
// be read.
func (s *Server) groupCurrent(r *http.Request, sess *Session, hub, name string) *WriteDisplay {
	exists := false
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetGroup(ctx, sess.Cred, rpcapi.SetGroup{HubName: hub, Name: name})
		if isGroupGone(err) {
			return nil
		}
		exists = err == nil && got.Name != ""
		return err
	})
	switch {
	case !ok:
		return nil
	case exists:
		return &WriteDisplay{Text: s.text(r, "hubgroups.current_present", isolate(name))}
	}
	return &WriteDisplay{Text: s.text(r, "hubgroups.current_absent", isolate(name))}
}

// hubGroupDelete deletes a group, always after a confirmation that says how
// many members are left with no group (spec 5.9, 3.7).
func (s *Server) hubGroupDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	name, ok := s.groupParam(r)
	confirmed, ok2 := formValue(r.PostForm, "confirm")
	if !ok || !ok2 || (confirmed != "" && confirmed != "yes") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubPage
	if !s.openHubPage(w, r, sess, &d) {
		return
	}
	if d.Opts.blocks(sess, noChangeGroups) {
		s.hubDenied(w, r, noChangeGroups)
		return
	}
	list := hubURL("/hub/groups", d.Hub)
	groups, ok := s.readGroups(w, r, sess, d.Hub)
	if !ok {
		return
	}
	i := slices.IndexFunc(groups, func(g rpcapi.EnumGroupItem) bool { return asciiEqualFold(g.Name, name) })
	if i < 0 {
		s.redirect(w, r, withNotice(list, "hubgroups.already_deleted"))
		return
	}
	name = groups[i].Name // as the server spells it
	if confirmed != "yes" {
		data := ConfirmData{
			TitleKey: "hubgroups.delete_head", BodyKey: "hubgroups.confirm_delete", Args: []any{isolate(name), isolate(d.Hub)},
			Action: "/hub/groups/delete", Fields: map[string]string{"hub": d.Hub, "group": name}, Back: list, Danger: true,
		}
		switch n := groups[i].NumUsers; {
		case n == 1:
			data.Notes = []ConfirmNote{{Text: s.text(r, "hubgroups.delete_member_one")}}
		case n > 1:
			data.Notes = []ConfirmNote{{Text: s.text(r, "hubgroups.delete_members", n)}}
		}
		s.confirm(w, r, data)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteGroup"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteGroup(ctx, sess.Cred, rpcapi.DeleteUser{HubName: d.Hub, Name: name})
		return err
	})
	s.audit(r, audit.Event{Action: "hub_group_deleted", Role: roleOf(sess), Hub: d.Hub, Object: name, Method: "DeleteGroup", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, withNotice(list, "hubgroups.deleted"))
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "DeleteGroup", outcome, err, s.groupCurrent(r, sess, d.Hub, name))
	default:
		if isGroupGone(err) { // deleted meanwhile
			s.redirect(w, r, withNotice(list, "hubgroups.already_deleted"))
			return
		}
		if s.hubGone(w, r, sess, err) {
			return
		}
		s.hubWriteFailed(w, r, sess, "DeleteGroup", outcome, err, nil, noChangeGroups)
	}
}

// hubGroupTabs are the tabs of the page of the group: each link carries the
// group, as the server spells it.
func hubGroupTabs(hub, group string) []Tab {
	tabs := []Tab{
		{Path: "/hub/group", Key: "hubgroup.tab_general"},
		{Path: "/hub/group/members", Key: "hubgroup.tab_members"},
		{Path: "/hub/group/policy", Key: "hubgroup.tab_policy"},
	}
	for i := range tabs {
		tabs[i].Href = groupURL(tabs[i].Path, hub, group)
	}
	return tabs
}

// groupTab is a tab of the page of a group that saveHubGroup writes: its path
// and its template.
type groupTab struct{ Path, Page string }

// groupTabsByName are the tabs by the name saveHubGroup gets (the one the
// audit says): where a good save leads, and the page shown again when the
// form has errors.
var groupTabsByName = map[string]groupTab{
	"general": {"/hub/group", "hub_group"},
	"policy":  {"/hub/group/policy", "hub_group_policy"},
}

// groupTabOf is the tab of the name. An unknown name is a bug of the caller,
// not of the request: it panics.
func groupTabOf(name string) groupTab {
	t, ok := groupTabsByName[name]
	if !ok {
		panic("web: unknown group tab " + name)
	}
	return t
}

// hubGroupData is the model of the pages of a group. Group is as the server
// has it, with the name as the server spells it; Members are the users whose
// group it is (the comparison does not regard case), Others the rest. ReadOnly
// is the page of a Virtual Hub Administrator whom no_change_groups keeps from
// changing it (Block); MembersReadOnly the Members tab for no_change_users
// (MembersBlock). Error is a message for the head of the Members tab; Policy
// is the form of the Security Policy tab.
type hubGroupData struct {
	hubPage
	Group           rpcapi.SetGroup
	Members, Others []hubUserRow
	ReadOnly        bool
	MembersReadOnly bool
	Block           string
	MembersBlock    string
	Error           string
	Policy          policyForm
}

// ListURL is the URL of the list of the groups.
func (d hubGroupData) ListURL() string { return hubURL("/hub/groups", d.Hub) }

// UserURL is the URL of the page of a user.
func (d hubGroupData) UserURL(name string) string { return userURL("/hub/user", d.Hub, name) }

// MembersURL is the URL of the Members tab.
func (d hubGroupData) MembersURL() string { return groupURL("/hub/group/members", d.Hub, d.Group.Name) }

// Value is what the field of the form shows: what was sent when the form is
// shown again, what the server has otherwise.
func (d hubGroupData) Value(field string) string {
	if v, ok := d.Input[field]; ok {
		return v
	}
	switch field {
	case "realname":
		return d.Group.Realname
	case "note":
		return d.Group.Note
	}
	return ""
}

// PolicyForm is the form of the Security Policy tab.
func (d hubGroupData) PolicyForm() policyForm { return d.Policy }

// UsePolicy reports whether the box of the policy of the group is ticked.
func (d hubGroupData) UsePolicy() bool { return d.Policy.Input["use_policy"] == "1" }

// setPolicy fills the form of the Security Policy tab: the values (by form
// field), the problems under the fields and the notes of the Admin Options.
func (d *hubGroupData) setPolicy(input, errs, overrides map[string]string) {
	d.Policy = policyForm{Groups: userPolicyGroups, Input: input, Errors: errs, Disabled: d.ReadOnly, Overrides: overrides}
}

// loadHubGroup reads the Hub of the request, the group it names (the group
// parameter, in the spelling of the server) and the users into d: the group's
// members and the others. A name that cannot be a group is a 400 before any
// call; a group that is not there is the page that says so (29). When it
// returns false it has answered the request.
func (s *Server) loadHubGroup(w http.ResponseWriter, r *http.Request, sess *Session, d *hubGroupData) bool {
	name, ok := s.groupParam(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return false
	}
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	var users []rpcapi.EnumUserItem
	found, method := false, "GetGroup"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetGroup(ctx, sess.Cred, rpcapi.SetGroup{HubName: d.Hub, Name: name})
		if isGroupGone(err) {
			return nil
		} else if err != nil {
			return err
		}
		// The name as the server spells it replaces the one asked for in
		// every later call: it must be the same group.
		if got.Name == "" || !asciiEqualFold(got.Name, name) {
			return fmt.Errorf("GetGroup answered group %q: %w", got.Name, rpc.ErrMalformed)
		}
		method = "EnumUser"
		list, err := s.d.API.EnumUser(ctx, sess.Cred, rpcapi.EnumUser{HubName: d.Hub})
		if err != nil {
			return err
		}
		d.Group, users, found = got, list.UserList, true
		return nil
	})
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return false
	}
	if !found {
		s.hubGroupNotFound(w, r, d.Hub)
		return false
	}
	for _, row := range userRows(users, nil) {
		if asciiEqualFold(row.GroupName, d.Group.Name) {
			d.Members = append(d.Members, row)
		} else {
			d.Others = append(d.Others, row)
		}
	}
	d.Tabs = hubGroupTabs(d.Hub, d.Group.Name)
	if d.Opts.blocks(sess, noChangeGroups) {
		d.ReadOnly, d.Block = true, noChangeGroups
	}
	if d.Opts.blocks(sess, noChangeUsers) {
		d.MembersReadOnly, d.MembersBlock = true, noChangeUsers
	}
	return true
}

// groupAgain shows the tab again with the errors of its form and what was
// typed.
func (s *Server) groupAgain(w http.ResponseWriter, r *http.Request, d *hubGroupData, tab string, errs map[string]string, status int) {
	d.Errors, d.Input = errs, userInput(r)
	if tab == "policy" {
		d.setPolicy(d.Input, d.Errors, s.policyOverrides(r, d.Opts))
	}
	s.rnd.PageStatus(w, r, status, groupTabOf(tab).Page, *d)
}

// groupSaved reports whether what was read back is what was written, in the
// things the server does not change: the texts and the policy of the group
// (whether there is one, and its values).
func groupSaved(want, got rpcapi.SetGroup) bool {
	w, wok := softether.GroupPolicy(want)
	g, gok := softether.GroupPolicy(got)
	return wok == gok && maps.Equal(w, g) && want.Realname == got.Realname && want.Note == got.Note
}

// saveHubGroup is the write of the General and Security Policy tabs of the
// group: it takes the lock of the Hub, reads the group afresh, lets edit
// change the copy it read (tab is what the audit says: general or policy) and
// sends the whole group with SetGroup, which replaces all of it (spec 3.2):
// what edit leaves alone goes back as it was read (Review Focus 1). edit
// returns the errors by form field, in the language of the request: with any,
// the tab is shown again (400) with the input and nothing is written. After
// the write the group is read again: the redirect carries the notice, the page
// of an uncertain write says what the server has, never a repeat.
func (s *Server) saveHubGroup(w http.ResponseWriter, r *http.Request, sess *Session, tab string, edit func(g *rpcapi.SetGroup) map[string]string) {
	groupTabOf(tab) // a name that is no tab panics before the lock and any call
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubGroupData
	if !s.loadHubGroup(w, r, sess, &d) {
		return
	}
	if d.ReadOnly {
		s.hubDenied(w, r, d.Block)
		return
	}
	g := d.Group
	if errs := edit(&g); len(errs) > 0 {
		s.groupAgain(w, r, &d, tab, errs, http.StatusBadRequest)
		return
	}
	g.HubName, g.Name = d.Hub, d.Group.Name
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetGroup"}, func(ctx context.Context) error {
		_, err := s.d.API.SetGroup(ctx, sess.Cred, g)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_group_saved", Role: roleOf(sess), Hub: d.Hub, Object: d.Group.Name, Detail: tab, Method: "SetGroup", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.groupSavedRedirect(w, r, sess, d.Hub, tab, g)
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetGroup", outcome, err, s.groupCurrent(r, sess, d.Hub, d.Group.Name))
	default:
		if isGroupGone(err) {
			s.hubGroupNotFound(w, r, d.Hub)
			return
		}
		if s.hubGone(w, r, sess, err) {
			return
		}
		s.hubWriteFailed(w, r, sess, "SetGroup", outcome, err, nil, noChangeGroups)
	}
}

// groupSavedRedirect reads the group again after a good SetGroup and sends the
// browser to the tab with the notice: that it was saved, or that the server
// says otherwise.
func (s *Server) groupSavedRedirect(w http.ResponseWriter, r *http.Request, sess *Session, hub, tab string, want rpcapi.SetGroup) {
	var got rpcapi.SetGroup
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetGroup(ctx, sess.Cred, rpcapi.SetGroup{HubName: hub, Name: want.Name})
		return err
	})
	if isGroupGone(err) { // deleted right after
		s.hubGroupNotFound(w, r, hub)
		return
	}
	if s.hubReadErr(w, r, sess, "GetGroup", gen, err) {
		return
	}
	notice := "hubgroup.saved"
	if !groupSaved(want, got) {
		notice = "hubgroup.not_applied"
	}
	s.redirect(w, r, withNotice(groupURL(groupTabOf(tab).Path, hub, want.Name), notice))
}

// hubGroup is the General tab of the page of a group.
func (s *Server) hubGroup(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubGroupData
	if !s.loadHubGroup(w, r, sess, &d) {
		return
	}
	s.noticeIn(r, &d.hubPage, hubGroupNotices)
	s.rnd.Page(w, r, "hub_group", d)
}

// hubGroupSave saves the General tab (spec 5.9): the full name and the note;
// everything else of the group, the Security Policy included, goes back as
// read.
func (s *Server) hubGroupSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	form := map[string]string{}
	for _, f := range []string{"group", "realname", "note"} {
		v, ok := formValue(r.PostForm, f)
		if !ok {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
		form[f] = v
	}
	s.saveHubGroup(w, r, sess, "general", func(g *rpcapi.SetGroup) map[string]string {
		errs := map[string]string{}
		fail := s.cascadeFail(r, errs)
		for _, f := range []string{"realname", "note"} {
			if key := userTextKey(form[f]); key != "" {
				fail(f, key)
			}
		}
		if len(errs) > 0 {
			return errs
		}
		g.Realname, g.Note = form["realname"], form["note"]
		return nil
	})
}

// hubGroupPolicy is the Security Policy tab: the policy of the group, or the
// default one with the box off.
func (s *Server) hubGroupPolicy(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubGroupData
	if !s.loadHubGroup(w, r, sess, &d) {
		return
	}
	s.noticeIn(r, &d.hubPage, hubGroupNotices)
	p, own := softether.GroupPolicy(d.Group)
	errs := map[string]string{}
	if own {
		errs = s.policyRangeErrors(r, p)
	} else {
		p = softether.DefaultPolicy()
	}
	input := policyInputOf(p)
	input["use_policy"] = boolText(own)
	d.setPolicy(input, errs, s.policyOverrides(r, d.Opts))
	s.rnd.Page(w, r, "hub_group_policy", d)
}

// hubGroupPolicySave saves the Security Policy tab: with the box ticked the
// policy of the form (every item checked before any call), without it no
// policy; the rest of the group goes back as read.
func (s *Server) hubGroupPolicySave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	use, ok := checkboxField(r.PostForm, "use_policy")
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	s.saveHubGroup(w, r, sess, "policy", func(g *rpcapi.SetGroup) map[string]string {
		if !use {
			softether.SetGroupPolicy(g, nil)
			return nil
		}
		p, errs := s.parsePolicy(r)
		if len(errs) > 0 {
			return errs
		}
		softether.SetGroupPolicy(g, maps.Clone(p))
		return nil
	})
}

// hubGroupMembers is the Members tab.
func (s *Server) hubGroupMembers(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubGroupData
	if !s.loadHubGroup(w, r, sess, &d) {
		return
	}
	s.noticeIn(r, &d.hubPage, hubGroupNotices)
	s.rnd.Page(w, r, "hub_group_members", d)
}

// membersAgain shows the Members tab again, fresh from the server, with a
// message at its head (the catalog key and its arguments): the page of a group
// that is not there is what loadHubGroup answers instead.
func (s *Server) membersAgain(w http.ResponseWriter, r *http.Request, sess *Session, status int, key string, args ...any) {
	var d hubGroupData
	if !s.loadHubGroup(w, r, sess, &d) {
		return
	}
	d.Error = s.text(r, key, args...)
	s.rnd.PageStatus(w, r, status, "hub_group_members", d)
}

// hubGroupMembersSave adds a user to the group or takes it out (spec 5.9):
// the user is written as the server has it with only the group changed
// (writeHubUser, the audit says Detail group), then the browser goes back to
// the Members tab. A user who is in another group is moved only with
// confirm=yes, after a page that names the group they leave (and carries it as
// from: a confirmation for a group the user is no longer in is asked again).
// These are writes
// of users: they depend on no_change_users.
func (s *Server) hubGroupMembersSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	group, ok := s.groupParam(r)
	member, ok2 := formValue(r.PostForm, "member")
	action, ok3 := formValue(r.PostForm, "action")
	confirmed, ok4 := formValue(r.PostForm, "confirm")
	shown, ok5 := formValue(r.PostForm, "from")
	// The member is the name exactly as sent (see userParam).
	if !ok || !ok2 || !ok3 || !ok4 || !ok5 || softether.CheckUserSelector(member) != nil || (action != "add" && action != "remove") || (confirmed != "" && confirmed != "yes") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	add := action == "add"
	back := func(hub, notice string) string {
		return withNotice(groupURL("/hub/group/members", hub, group), notice)
	}
	memberGone := func(string) { s.membersAgain(w, r, sess, http.StatusConflict, "hubgroup.member_gone") }
	s.writeHubUser(w, r, sess, userWrite{
		Name: member, Detail: "group",
		Edit: func(u *rpcapi.SetUser) map[string]string {
			if add {
				u.GroupName = group
			} else {
				u.GroupName = ""
			}
			return nil
		},
		// The group must still be there, and the user must be in the state the
		// page showed: only then it is written. The group is as the server
		// spells it from here on.
		Stop: func(d *hubUserData, u *rpcapi.SetUser) bool {
			i := slices.IndexFunc(d.Groups, func(g string) bool { return asciiEqualFold(g, group) })
			if i < 0 {
				s.hubGroupNotFound(w, r, d.Hub)
				return true
			}
			group = d.Groups[i]
			from := d.User.GroupName
			switch {
			case !add && !asciiEqualFold(from, group):
				s.membersAgain(w, r, sess, http.StatusConflict, "hubgroup.not_member", isolate(d.User.Name), isolate(group))
				return true
			case add && asciiEqualFold(from, group):
				s.redirect(w, r, back(d.Hub, "hubgroup.member_added")) // there already: nothing to write
				return true
			case add && from != "" && (confirmed != "yes" || !asciiEqualFold(from, shown)):
				s.confirm(w, r, ConfirmData{
					TitleKey: "hubuser.move_head", BodyKey: "hubuser.move_body", Args: []any{isolate(d.User.Name), isolate(from), isolate(group)},
					Action: "/hub/group/members", Back: groupURL("/hub/group/members", d.Hub, group),
					Fields: map[string]string{"hub": d.Hub, "group": group, "member": d.User.Name, "action": "add", "from": from},
				})
				return true
			}
			u.GroupName = ""
			if add {
				u.GroupName = group
			}
			return false
		},
		NotFound: memberGone,
		Again: func(d *hubUserData, errs map[string]string, status int) {
			s.membersAgain(w, r, sess, status, "error.bad_request") // the edit has no errors to give
		},
		Saved: func(hub string, want rpcapi.SetUser) {
			saved, ok := s.userReadBack(w, r, sess, hub, want, memberGone)
			if !ok {
				return
			}
			notice := "hubgroup.member_removed"
			if add {
				notice = "hubgroup.member_added"
			}
			if !saved {
				notice = "hubgroup.not_applied"
			}
			s.redirect(w, r, back(hub, notice))
		},
		Refused: func(d *hubUserData, outcome WriteOutcome, err error) {
			var api *rpc.APIError
			if errors.As(err, &api) {
				switch api.Code {
				case errUserNotFound:
					memberGone(d.Hub)
					return
				case errUserGroupGone:
					s.membersAgain(w, r, sess, http.StatusConflict, "hubgroup.group_gone")
					return
				}
			}
			if s.hubGone(w, r, sess, err) {
				return
			}
			s.hubWriteFailed(w, r, sess, "SetUser", outcome, err, nil, noChangeUsers)
		},
	})
}
