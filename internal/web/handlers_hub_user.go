// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The page of one user of a Virtual Hub (spec 5.5, 5.8): the tabs General and
// Statistics here, Authentication and Security Policy in their own files. Every
// write of the user goes through saveHubUser.

// hubUserNotices are the notices the page of a user shows, by catalog key; the
// value tells whether the notice warns.
var hubUserNotices = map[string]bool{
	"hubuser.created":     false,
	"hubuser.saved":       false,
	"hubuser.not_applied": true,
}

// userTab is a tab of the page of a user: its path and its template.
type userTab struct{ Path, Page string }

// userTabsByName are the tabs by the name saveHubUser gets (the one the audit
// says): where a good save leads, and the page shown again when the form has
// errors. Tasks that add a tab's form need its template (hub_user_auth,
// hub_user_policy) and add its notices to hubUserNotices.
var userTabsByName = map[string]userTab{
	"general": {"/hub/user", "hub_user"},
	"auth":    {"/hub/user/auth", "hub_user_auth"},
	"policy":  {"/hub/user/policy", "hub_user_policy"},
}

// userTabOf is the tab of the name. An unknown name is a bug of the caller, not
// of the request: it panics, and saveHubUser looks it up before any call.
func userTabOf(name string) userTab {
	t, ok := userTabsByName[name]
	if !ok {
		panic("web: unknown user tab " + name)
	}
	return t
}

// userNotice puts into d the notice the query names, when it is one of
// hubUserNotices: every tab of the user calls it before its page.
func (s *Server) userNotice(r *http.Request, d *hubUserData) {
	s.noticeIn(r, &d.hubPage, hubUserNotices)
}

// hubUserTabs are the tabs of the page of the user: each link carries the
// user, as the server spells it.
func hubUserTabs(hub, user string) []Tab {
	tabs := []Tab{
		{Path: "/hub/user", Key: "hubuser.tab_general"},
		{Path: "/hub/user/auth", Key: "hubuser.tab_auth"},
		{Path: "/hub/user/policy", Key: "hubuser.tab_policy"},
		{Path: "/hub/user/stats", Key: "hubuser.tab_stats"},
	}
	for i := range tabs {
		tabs[i].Href = userURL(tabs[i].Path, hub, user)
	}
	return tabs
}

// hubUserData is the model of the pages of a user. User is as the server has
// it, with the name as the server spells it; Row is the user's line of
// EnumUser (the last login, which GetUser does not have); Groups are the names
// of the groups the Hub has. ReadOnly is the page of a Virtual Hub
// Administrator whom the Admin Option Block keeps from changing users.
type hubUserData struct {
	hubPage
	User     rpcapi.SetUser
	Row      hubUserRow
	Groups   []string
	ReadOnly bool
	Block    string
	// Overrides are the notes of the Security Policy tab about the policies an
	// Admin Option overrides at login, by policy name; PolicyGroup is the group
	// whose policy applies to a user with none of its own ("" for none).
	Overrides   map[string]string
	PolicyGroup string
}

// ListURL is the URL of the list of the users.
func (d hubUserData) ListURL() string { return hubURL("/hub/users", d.Hub) }

// Value is what the field of the form shows: what was sent when the form is
// shown again, what the server has otherwise.
func (d hubUserData) Value(field string) string {
	if v, ok := d.Input[field]; ok {
		return v
	}
	switch field {
	case "realname":
		return d.User.Realname
	case "note":
		return d.User.Note
	case "usergroup":
		return d.User.GroupName
	case "expire_at":
		if t := d.User.ExpireTime.Time; !softether.IsNever(t) {
			return t.UTC().Format(expireLayout)
		}
	case "cn":
		return d.User.CommonName
	case "serial":
		return softether.SerialText(d.User.Serial)
	case "radius_user":
		return d.User.RadiusUsername
	case "nt_user":
		return d.User.NtUsername
	}
	return ""
}

// ExpireAt reports whether the expiry is a date: as sent when the form is
// shown again, the user's own otherwise.
func (d hubUserData) ExpireAt() bool {
	if v, ok := d.Input["expire"]; ok {
		return v == "at"
	}
	return !softether.IsNever(d.User.ExpireTime.Time)
}

// GroupIs reports whether the group is the one the form selects.
func (d hubUserData) GroupIs(name string) bool {
	v := d.Value("usergroup")
	return v != "" && asciiEqualFold(v, name)
}

// Created, Updated and LastLogin are the dates of the Statistics tab, zero
// when the server has none.
func (d hubUserData) Created() time.Time   { return realTime(d.User.CreatedTime) }
func (d hubUserData) Updated() time.Time   { return realTime(d.User.UpdatedTime) }
func (d hubUserData) LastLogin() time.Time { return d.Row.LastLogin }

// Traffic is the traffic of the user, one line for each kind.
func (d hubUserData) Traffic() []hubTraffic {
	u := d.User
	return []hubTraffic{
		{"hub.st_send_unicast", u.SendUnicastBytes, u.SendUnicastCount},
		{"hub.st_send_broadcast", u.SendBroadcastBytes, u.SendBroadcastCount},
		{"hub.st_recv_unicast", u.RecvUnicastBytes, u.RecvUnicastCount},
		{"hub.st_recv_broadcast", u.RecvBroadcastBytes, u.RecvBroadcastCount},
	}
}

// expireLayout is the layout of the field of the expiry (see expiryOf).
const expireLayout = "2006-01-02T15:04"

// hubUserNotFound answers a user that is not there (deleted after the page was
// read): the page that says so, with the way back to the list.
func (s *Server) hubUserNotFound(w http.ResponseWriter, r *http.Request, hub string) {
	s.errorText(w, r, http.StatusNotFound, "hubuser.not_found", hubURL("/hub/users", hub))
}

// isUserNotFound reports whether err is the server saying that the user is
// not there.
func isUserNotFound(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == errUserNotFound
}

// readUser reads the user, with its line of EnumUser and the groups, under
// one RPC gate hold. found is false when the user is not there; method is the
// call that failed, for the error page.
func (s *Server) readUser(ctx context.Context, sess *Session, d *hubUserData, name string) (found bool, method string, gen uint64, err error) {
	method = "GetUser"
	gen, err = s.withRPC(ctx, func(ctx context.Context) error {
		got, err := s.d.API.GetUser(ctx, sess.Cred, rpcapi.SetUser{HubName: d.Hub, Name: name})
		if isUserNotFound(err) {
			return nil
		} else if err != nil {
			return err
		}
		// It must be the same user (the name may differ in case).
		if got.Name == "" || !asciiEqualFold(got.Name, name) {
			return fmt.Errorf("GetUser answered user %q: %w", got.Name, rpc.ErrMalformed)
		}
		method = "EnumUser"
		list, err := s.d.API.EnumUser(ctx, sess.Cred, rpcapi.EnumUser{HubName: d.Hub})
		if err != nil {
			return err
		}
		method = "EnumGroup"
		groups, err := s.d.API.EnumGroup(ctx, sess.Cred, rpcapi.EnumGroup{HubName: d.Hub})
		if err != nil {
			return err
		}
		// GetUser answers with the name as it was asked for (StGetUser copies
		// it back): the name the server stores is the one of EnumUser, and
		// every page, link, write and audit line uses that. A user the list
		// lacks (deleted since GetUser) keeps the name asked for: the write
		// then says 29.
		d.User, d.Groups = got, groupNames(groups.GroupList)
		found = true
		for _, row := range userRows(list.UserList, nil) {
			if asciiEqualFold(row.Name, got.Name) {
				d.Row, d.User.Name = row, row.Name
				break
			}
		}
		return nil
	})
	return found, method, gen, err
}

// loadHubUser reads the Hub of the request, the user it names (the user
// parameter, in the spelling of the server), its line of EnumUser and the
// groups into d. A name that cannot be a user is a 400 before any call; a user
// that is not there is the page that says so (29). When it returns false it
// has answered the request.
func (s *Server) loadHubUser(w http.ResponseWriter, r *http.Request, sess *Session, d *hubUserData) bool {
	name, ok := s.userParam(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return false
	}
	return s.loadUserNamed(w, r, sess, d, name, func(hub string) { s.hubUserNotFound(w, r, hub) })
}

// loadUserNamed is loadHubUser for the user name, which the caller has
// checked: a user that is not there is for notFound to answer, with the Hub as
// the server spells it. When it returns false the request is answered.
func (s *Server) loadUserNamed(w http.ResponseWriter, r *http.Request, sess *Session, d *hubUserData, name string, notFound func(hub string)) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	found, method, gen, err := s.readUser(r.Context(), sess, d, name)
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return false
	}
	if !found {
		notFound(d.Hub)
		return false
	}
	d.Tabs = hubUserTabs(d.Hub, d.User.Name)
	if d.Opts.blocks(sess, noChangeUsers) {
		d.ReadOnly, d.Block = true, noChangeUsers
	}
	return true
}

// userInput is what a form of a user sent, for the page that shows it again:
// the single values of the text fields, never a password (nor the token).
func userInput(r *http.Request) map[string]string {
	in := map[string]string{}
	for k, vals := range r.PostForm {
		switch k {
		case "csrf", "password", "password2", "confirm":
			continue
		}
		if len(vals) == 1 && utf8.RuneCountInString(vals[0]) <= 2*maxUserText {
			in[k] = vals[0]
		}
	}
	return in
}

// userAgain shows the tab again with the errors of its form and what was
// typed.
func (s *Server) userAgain(w http.ResponseWriter, r *http.Request, d *hubUserData, tab string, errs map[string]string, status int) {
	d.Errors, d.Input = errs, userInput(r)
	if tab == "policy" {
		d.Overrides = s.policyOverrides(r, d.Opts)
		d.PolicyGroup = s.policyGroupNote(r, d)
	}
	s.rnd.PageStatus(w, r, status, userTabOf(tab).Page, *d)
}

// userSaved reports whether what was read back is what was written, in the
// things the server does not change: the texts, the group (in the server's
// spelling), the expiry, the type of authentication and the texts the server
// shows of it, and the policy of its own: whether there is one, and its values.
func userSaved(want, got rpcapi.SetUser) bool {
	return userPolicySaved(want, got) && want.Realname == got.Realname && want.Note == got.Note && asciiEqualFold(want.GroupName, got.GroupName) &&
		want.AuthType == got.AuthType && userAuthSaved(want, got) &&
		softether.IsNever(want.ExpireTime.Time) == softether.IsNever(got.ExpireTime.Time) &&
		(softether.IsNever(want.ExpireTime.Time) || want.ExpireTime.Time.Unix() == got.ExpireTime.Time.Unix())
}

// userAuthSaved compares what GetUser shows of the authentication of the
// type both users have: the RADIUS or NT user name, or the Common Name and
// the serial of a signed certificate, the serial as the server keeps it
// (without its leading zero bytes, SameSerial). The texts of another type are
// not kept by the server, so they are not compared; nor are the password
// hashes and the certificate of a user, which GetUser does not show or
// normalises.
func userAuthSaved(want, got rpcapi.SetUser) bool {
	switch want.AuthType {
	case rpcapi.UserAuthTypeRadius:
		return want.RadiusUsername == got.RadiusUsername
	case rpcapi.UserAuthTypeNTDomain:
		return want.NtUsername == got.NtUsername
	case rpcapi.UserAuthTypeRootCert:
		return want.CommonName == got.CommonName && softether.SameSerial(want.Serial, got.Serial)
	}
	return true
}

// saveHubUser is the write of every tab of the user: it takes the lock of the
// Hub, reads the user afresh, lets edit change the copy it read (tab is what
// the audit says: general, auth or policy) and sends the whole user with
// SetUser, which replaces all of it (spec 3.2): the hashes, the certificate,
// the policy, the group and the expiry that edit leaves alone go back as they
// were read (Review Focus 1). No Auth_Password_str goes unless edit sets one.
// edit returns the errors by form field, in the language of the request: with
// any, the tab is shown again (400) with the input and nothing is written.
// After the write the user is read again: the redirect carries the notice, the
// page of an uncertain write says what the server has, never a repeat.
func (s *Server) saveHubUser(w http.ResponseWriter, r *http.Request, sess *Session, tab string, edit func(u *rpcapi.SetUser) map[string]string) {
	s.saveHubUserStop(w, r, sess, tab, edit, nil)
}

// saveHubUserStop is saveHubUser with a last word before the write: stop sees
// the user as read and as edited, and returns true when it has answered the
// request instead (the page that asks for a confirmation).
func (s *Server) saveHubUserStop(w http.ResponseWriter, r *http.Request, sess *Session, tab string, edit func(u *rpcapi.SetUser) map[string]string, stop func(d *hubUserData, u *rpcapi.SetUser) bool) {
	userTabOf(tab) // a name that is no tab panics before the lock and any call
	name, ok := s.userParam(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	s.writeHubUser(w, r, sess, userWrite{
		Name: name, Detail: tab, Edit: edit, Stop: stop,
		NotFound: func(hub string) { s.hubUserNotFound(w, r, hub) },
		Again: func(d *hubUserData, errs map[string]string, status int) {
			s.userAgain(w, r, d, tab, errs, status)
		},
		Saved: func(hub string, want rpcapi.SetUser) {
			s.userSavedRedirect(w, r, sess, hub, tab, want)
		},
		Refused: func(d *hubUserData, outcome WriteOutcome, err error) {
			s.userWriteRefused(w, r, sess, d, tab, outcome, err)
		},
	})
}

// userWrite is one write of a user, for writeHubUser: which user, what the
// audit says, what changes, and how the caller answers: a user that is not
// there (NotFound, with the Hub as the server spells it), a form with errors
// (Again), a write the server took (Saved) and one it refused (Refused). The
// user pages and the Members tab of a group each have their own answers.
// Uncertain, optional, is called for a write whose outcome is not known, with
// the text the page is about to show (nil when the user could not be read),
// and returns the one to show.
type userWrite struct {
	Name, Detail string
	Edit         func(u *rpcapi.SetUser) map[string]string
	Stop         func(d *hubUserData, u *rpcapi.SetUser) bool
	NotFound     func(hub string)
	Again        func(d *hubUserData, errs map[string]string, status int)
	Saved        func(hub string, want rpcapi.SetUser)
	Refused      func(d *hubUserData, outcome WriteOutcome, err error)
	Uncertain    func(display *WriteDisplay) *WriteDisplay
}

// writeHubUser is the core of every write of a user (see saveHubUser): the
// lock of the Hub, the fresh read of the user named uw.Name, uw.Edit on the
// copy, uw.Stop, SetUser with the whole user, the audit (Detail is uw.Detail)
// and the answer. The password is not read back, so an uncertain write that
// touches it says the server's password is not known.
func (s *Server) writeHubUser(w http.ResponseWriter, r *http.Request, sess *Session, uw userWrite) {
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubUserData
	if !s.loadUserNamed(w, r, sess, &d, uw.Name, uw.NotFound) {
		return
	}
	if d.ReadOnly {
		s.hubDenied(w, r, d.Block)
		return
	}
	u := d.User
	u.HashedKey, u.NtLmSecureHash = slices.Clone(u.HashedKey), slices.Clone(u.NtLmSecureHash)
	u.UserX, u.Serial = slices.Clone(u.UserX), slices.Clone(u.Serial)
	if errs := uw.Edit(&u); len(errs) > 0 {
		uw.Again(&d, errs, http.StatusBadRequest)
		return
	}
	if uw.Stop != nil && uw.Stop(&d, &u) {
		return
	}
	u.HubName, u.Name = d.Hub, d.User.Name
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetUser"}, func(ctx context.Context) error {
		// The reply carries the secrets sent: it is not kept.
		_, err := s.d.API.SetUser(ctx, sess.Cred, u)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_user_saved", Role: roleOf(sess), Hub: d.Hub, Object: d.User.Name, Detail: uw.Detail, Method: "SetUser", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		uw.Saved(d.Hub, u)
	case WriteUncertain:
		display := s.userCurrent(r, sess, d.Hub, d.User.Name, "hubusers.current_present", "hubusers.current_absent")
		if passwordTouched(d.User, u) {
			// The hashes the server keeps are not read back, so the page
			// cannot say which password it has: it says it does not know.
			display = s.passwordUnknown(r, display)
		}
		if uw.Uncertain != nil {
			display = uw.Uncertain(display)
		}
		s.renderWriteResult(w, r, sess, "SetUser", outcome, err, display)
	default:
		uw.Refused(&d, outcome, err)
	}
}

// passwordTouched reports whether the write of u (the user as read, then as
// edited) sets a password: one typed, other hashes, or the password type taken
// from another.
func passwordTouched(read, u rpcapi.SetUser) bool {
	return u.Auth_Password != "" || !bytes.Equal(read.HashedKey, u.HashedKey) || !bytes.Equal(read.NtLmSecureHash, u.NtLmSecureHash) ||
		(u.AuthType == rpcapi.UserAuthTypePassword && read.AuthType != rpcapi.UserAuthTypePassword)
}

// passwordUnknown adds to the reconciliation text of an uncertain write the
// warning that the password it carried may or may not be the one the server
// has. A nil display (the user could not be read) becomes the text that the
// state could not be read, then the warning: the page must not lose the first.
func (s *Server) passwordUnknown(r *http.Request, display *WriteDisplay) *WriteDisplay {
	warn := s.text(r, "hubuser.password_unknown")
	if display == nil {
		return &WriteDisplay{Text: s.text(r, "write.uncertain_unreadable") + "\n" + warn}
	}
	return &WriteDisplay{Text: display.Text + "\n" + warn}
}

// userReadBack reads the user again after a good SetUser and says whether it
// is as written (userSaved). ok is false when it has answered the request
// instead: the user deleted right after (notFound), or the failed read.
func (s *Server) userReadBack(w http.ResponseWriter, r *http.Request, sess *Session, hub string, want rpcapi.SetUser, notFound func(hub string)) (saved, ok bool) {
	var got rpcapi.SetUser
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetUser(ctx, sess.Cred, rpcapi.SetUser{HubName: hub, Name: want.Name})
		return err
	})
	if isUserNotFound(err) { // deleted right after
		notFound(hub)
		return false, false
	}
	if s.hubReadErr(w, r, sess, "GetUser", gen, err) {
		return false, false
	}
	return userSaved(want, got), true
}

// userSavedRedirect reads the user again after a good SetUser and sends the
// browser to the page with the notice: that it was saved, or that the server
// says otherwise.
func (s *Server) userSavedRedirect(w http.ResponseWriter, r *http.Request, sess *Session, hub, tab string, want rpcapi.SetUser) {
	saved, ok := s.userReadBack(w, r, sess, hub, want, func(hub string) { s.hubUserNotFound(w, r, hub) })
	if !ok {
		return
	}
	notice := "hubuser.saved"
	if !saved {
		notice = "hubuser.not_applied"
	}
	s.redirect(w, r, withNotice(userURL(userTabOf(tab).Path, hub, want.Name), notice))
}

// userWriteRefused answers a SetUser the server did not take: a user that is
// gone (29), a group that is gone (65, under the field of the group), a
// certificate it cannot use (77, under the field of the file), the Virtual Hub
// that is gone, or what hubWriteFailed says.
func (s *Server) userWriteRefused(w http.ResponseWriter, r *http.Request, sess *Session, d *hubUserData, tab string, outcome WriteOutcome, err error) {
	var api *rpc.APIError
	if errors.As(err, &api) {
		field, key := "", ""
		switch api.Code {
		case errUserNotFound:
			s.hubUserNotFound(w, r, d.Hub)
			return
		case errUserGroupGone:
			field, key = "usergroup", "hubusers.group_gone"
		case errUserCertNotRSA:
			field, key = "cert", "hubuser.cert_not_rsa"
		}
		if field != "" {
			// What the page offers is read again: the group may be gone.
			var fresh hubUserData
			if !s.loadHubUser(w, r, sess, &fresh) {
				return
			}
			s.userAgain(w, r, &fresh, tab, map[string]string{field: s.text(r, key)}, http.StatusConflict)
			return
		}
	}
	if s.hubGone(w, r, sess, err) {
		return
	}
	s.hubWriteFailed(w, r, sess, "SetUser", outcome, err, nil, noChangeUsers)
}

// hubUser is the General tab of the page of a user.
func (s *Server) hubUser(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubUserData
	if !s.loadHubUser(w, r, sess, &d) {
		return
	}
	s.userNotice(r, &d)
	s.rnd.Page(w, r, "hub_user", d)
}

// hubUserStats is the Statistics tab: what the server counts of the user,
// read only.
func (s *Server) hubUserStats(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubUserData
	if !s.loadHubUser(w, r, sess, &d) {
		return
	}
	s.rnd.Page(w, r, "hub_user_stats", d)
}

// userGeneralFields are the fields of the General tab, besides the token, the
// Hub and the user.
var userGeneralFields = []string{"realname", "note", "usergroup", "expire", "expire_at"}

// hubUserGeneralSave saves the General tab (spec 5.5): the full name, the
// note, the group and the expiry; everything else of the user goes back as
// read. A move from a group to another (or to none) asks for confirm=yes first,
// with a page that names the group the user leaves and carries it as from: a
// confirmation for a group the user is no longer in is asked again.
func (s *Server) hubUserGeneralSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	form := map[string]string{}
	for _, f := range append([]string{"user", "confirm", "from"}, userGeneralFields...) {
		v, ok := formValue(r.PostForm, f)
		if !ok {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
		form[f] = v
	}
	if c := form["confirm"]; c != "" && c != "yes" {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	edit := func(u *rpcapi.SetUser) map[string]string {
		errs := map[string]string{}
		fail := s.cascadeFail(r, errs)
		for _, f := range []string{"realname", "note"} {
			if key := userTextKey(form[f]); key != "" {
				fail(f, key)
			}
		}
		group := strings.TrimSpace(form["usergroup"])
		if group != "" && softether.CheckGroupName(group) != nil {
			fail("usergroup", "hubusers.group_bad")
		}
		at, key := expiryOf(r.PostForm)
		if key != "" {
			fail("expire_at", key)
		}
		if len(errs) > 0 {
			return errs
		}
		u.Realname, u.Note, u.GroupName = form["realname"], form["note"], group
		// The field shows minutes: a date the form leaves as it is keeps its seconds.
		if cur := u.ExpireTime.Time; !softether.IsNever(at) && at.Equal(cur.UTC().Truncate(time.Minute)) {
			at = cur
		}
		u.ExpireTime = rpcapi.Time{Time: at}
		return nil
	}
	stop := func(d *hubUserData, u *rpcapi.SetUser) bool {
		from := d.User.GroupName
		if from == "" || asciiEqualFold(from, u.GroupName) || (form["confirm"] == "yes" && asciiEqualFold(from, form["from"])) {
			return false
		}
		fields := map[string]string{"hub": d.Hub, "user": d.User.Name, "from": from}
		for _, f := range userGeneralFields {
			fields[f] = r.PostForm.Get(f)
		}
		data := ConfirmData{
			TitleKey: "hubuser.move_head", BodyKey: "hubuser.move_body", Args: []any{isolate(d.User.Name), isolate(from), isolate(u.GroupName)},
			Action: "/hub/user", Fields: fields, Back: userURL("/hub/user", d.Hub, d.User.Name),
		}
		if u.GroupName == "" {
			data.TitleKey, data.Args = "hubuser.leave_head", []any{isolate(d.User.Name), isolate(from)}
		}
		s.confirm(w, r, data)
		return true
	}
	s.saveHubUserStop(w, r, sess, "general", edit, stop)
}

// userPolicySaved reports whether the policy read back is the one written: both
// have none, or both have one with the same 38 values.
func userPolicySaved(want, got rpcapi.SetUser) bool {
	w, wok := softether.UserPolicy(want)
	g, gok := softether.UserPolicy(got)
	return wok == gok && maps.Equal(w, g)
}
