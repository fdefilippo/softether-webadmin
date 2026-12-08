// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The users of a Virtual Hub (spec 5.3 and 5.4): the list, the New user form
// and the deletion. The page of one user is the next tasks'.

// SoftEther error codes of the user calls (spec 3.10).
const (
	errUserNotFound   = 29 // ERR_OBJECT_NOT_FOUND
	errUserBadName    = 38 // ERR_INVALID_PARAMETER
	errUserLimit      = 63 // ERR_TOO_MANY_USER
	errUserGroupGone  = 65 // ERR_GROUP_NOT_FOUND
	errUserExists     = 66 // ERR_USER_ALREADY_EXISTS
	errUserCertNotRSA = 77 // ERR_NOT_RSA_1024
)

// maxUserText caps the text fields of a user (full name, note, the names of
// the filters) in characters, and what a form shows again of one.
const maxUserText = 255

// noChangeUsers is the Admin Option that keeps a Virtual Hub Administrator
// from creating, changing and deleting users.
const noChangeUsers = "no_change_users"

// hubUsersNotices are the notices the pages of the users show, by catalog
// key; the value tells whether the notice warns.
var hubUsersNotices = map[string]bool{
	"hubusers.deleted":         false,
	"hubusers.already_deleted": false,
}

// userURL is the URL of the page at path of the user of the Virtual Hub hub:
// both are query parameters, since names hold characters a path cannot.
func userURL(path, hub, user string) string {
	return path + "?" + url.Values{"hub": {hub}, "user": {user}}.Encode()
}

// groupURL is userURL for a group.
func groupURL(path, hub, group string) string {
	return path + "?" + url.Values{"hub": {hub}, "group": {group}}.Encode()
}

// userParam is the user the request is about: the user parameter, of the
// query for a GET and of the body for a POST (never merged with the other),
// once and valid for CheckUserSelector. It is the name exactly as sent, never
// trimmed: the server stores " spaced " and "spaced" as two users, and a
// trimmed name would open, change or delete the other one. ok is false for
// anything else: the page answers 400 before any call to the server.
func (s *Server) userParam(r *http.Request) (string, bool) {
	form := r.URL.Query()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		form = r.PostForm
	}
	vals := form["user"]
	if len(vals) != 1 {
		return "", false
	}
	if softether.CheckUserSelector(vals[0]) != nil {
		return "", false
	}
	return vals[0], true
}

// userFields are the text fields the user forms send (see userMultipart).
var userFields = []string{"csrf", "hub", "user", "name", "realname", "note", "usergroup", "expire", "expire_at",
	"auth", "password", "password2", "empty_password", "cn", "serial", "radius_user", "nt_user"}

// userMultipart reads a form of a user, which may upload a certificate (the
// file "cert"): see pemMultipart.
func (s *Server) userMultipart() func(http.Handler) http.Handler {
	return s.pemMultipart(map[string]int{"cert": certificateFileLimit}, userFields, s.userInputError)
}

// userInputError shows a request the user forms cannot have sent as such
// (malformed, too large). It runs before the CSRF check, so it must not call
// the VPN server.
func (s *Server) userInputError(w http.ResponseWriter, r *http.Request, key string, status int) {
	back := "/hubs"
	if sess, ok := SessionFrom(r.Context()); ok && sess.Cred.Username != "" {
		back = "/hub/users"
	}
	s.errorText(w, r, status, key, back)
}

// userAuthForms are the values of the auth field, in the order the forms
// offer them, with the type each one is.
var userAuthForms = []string{"anonymous", "password", "usercert", "rootcert", "radius", "nt"}

var userAuthTypes = map[string]rpcapi.UserAuthType{
	"anonymous": rpcapi.UserAuthTypeAnonymous,
	"password":  rpcapi.UserAuthTypePassword,
	"usercert":  rpcapi.UserAuthTypeUserCert,
	"rootcert":  rpcapi.UserAuthTypeRootCert,
	"radius":    rpcapi.UserAuthTypeRadius,
	"nt":        rpcapi.UserAuthTypeNTDomain,
}

// userAuthKey is the catalog key of the name of an authentication type.
func userAuthKey(t rpcapi.UserAuthType) string {
	for form, typ := range userAuthTypes {
		if typ == t {
			return "hubuser.auth_" + form
		}
	}
	return "hubuser.auth_unknown"
}

// AuthText is the name of an authentication type, for the templates.
func (v View) AuthText(t rpcapi.UserAuthType) string { return v.T(userAuthKey(t)) }

// userNameKeys are the catalog keys of the reasons CheckUserName gives.
var userNameKeys = map[error]string{
	softether.ErrUserNameEmpty:    "hubusers.name_empty",
	softether.ErrUserNameLong:     "hubusers.name_long",
	softether.ErrUserNameChars:    "hubusers.name_chars",
	softether.ErrUserNameReserved: "hubusers.name_reserved",
}

// userTextKey is the catalog key of what is wrong with a text field of a user
// or a group (full name, note, Common Name, RADIUS and NT user names), or ""
// when it is acceptable: too long, not UTF-8, with a control character, or
// with a character above U+FFFF (an emoji). The server carries these texts as
// Unicode strings it decodes from UTF-8 with sequences of three bytes at most
// (Utf8ToUni, as for the message of a Hub): a 4-byte character comes out as
// garbage that takes the next byte along, so the user would be saved with
// another RADIUS or NT identity than the one typed.
func userTextKey(v string) string {
	switch {
	case !utf8.ValidString(v) || hasControl(v):
		return "hubuser.text_bad"
	case strings.ContainsFunc(v, func(r rune) bool { return r > 0xFFFF }):
		return "hubuser.text_nonbmp"
	case utf8.RuneCountInString(v) > maxUserText:
		return "hubuser.text_long"
	}
	return ""
}

// expiryOf reads the expiry of a user from a form: expire=never is the
// SoftEther zero (NoExpiry), expire=at is expire_at, a date and time in UTC
// ("2006-01-02T15:04", as the browser's date and time field writes it). The
// second value is the catalog key of the error of the field, "" when the value
// is good. A date the server would read as "never" is not a date.
func expiryOf(form url.Values) (time.Time, string) {
	const bad = "hubuser.expire_bad"
	kind := form["expire"]
	if len(kind) != 1 {
		return time.Time{}, bad
	}
	switch kind[0] {
	case "never":
		return softether.NoExpiry, ""
	case "at":
		at := form["expire_at"]
		if len(at) != 1 {
			return time.Time{}, bad
		}
		t, err := time.ParseInLocation("2006-01-02T15:04", strings.TrimSpace(at[0]), time.UTC)
		if err != nil || softether.IsNever(t) {
			return time.Time{}, bad
		}
		return t, ""
	}
	return time.Time{}, bad
}

// parseUserAuth reads the authentication of a user from the form of the
// request (the field auth and those of its type) into cur, and returns the
// errors by field name, in the language of the request; nothing is written to
// the server. name is the user as the server spells it. creating is a new
// user; otherwise cur is the user as the server has it, and what the form
// leaves out of the same type stays: the password hashes (an empty password
// field is "no change") and the certificate (no file is "no change").
//
// The password goes as Auth_Password_str only when it is typed; an empty one
// (empty_password=1) goes as the hashes of the empty string, which the typed
// request can express, and a user with no password stays with the hashes read,
// all zero (Review Focus 3). Only the data of the chosen type is set: what
// the user has of the other types stays as it was (the server ignores it), so
// a form sets nothing the user did not choose. On errors cur is not to be
// used.
func (s *Server) parseUserAuth(r *http.Request, name string, cur *rpcapi.SetUser, creating bool) map[string]string {
	errs := map[string]string{}
	fail := s.cascadeFail(r, errs)
	form := r.PostForm
	files, _ := pemFilesFrom(r)
	kind := form["auth"]
	var typ rpcapi.UserAuthType
	ok := false
	if len(kind) == 1 {
		typ, ok = userAuthTypes[kind[0]]
	}
	if !ok {
		fail("auth", "hubuser.auth_bad")
		return errs
	}
	if softether.CheckUserAuth(name, typ) != nil {
		fail("auth", "hubuser.star_auth")
	}
	prev := *cur
	cur.AuthType = typ
	text := func(field string) string {
		v := strings.TrimSpace(form.Get(field))
		if key := userTextKey(v); key != "" {
			fail(field, key)
		}
		return v
	}
	// Only the data of the chosen type is set: what the user has of the other
	// types stays as read, which the server ignores (and a new user has none).
	switch typ {
	case rpcapi.UserAuthTypePassword:
		cur.Auth_Password, cur.HashedKey, cur.NtLmSecureHash = "", nil, nil
		password, repeat := form.Get("password"), form.Get("password2")
		empty := form.Get("empty_password") == "1"
		switch {
		case password != "" || repeat != "":
			switch {
			case empty:
				fail("password", "hubuser.password_and_empty")
			case password != repeat:
				fail("password2", "hubuser.password_mismatch")
			default:
				if key := cascadePasswordKey(password); key != "" {
					fail("password", key)
				}
			}
			cur.Auth_Password = password
		case empty:
			cur.HashedKey, cur.NtLmSecureHash = softether.EmptyPasswordHashes(name)
		case !creating && prev.AuthType == rpcapi.UserAuthTypePassword:
			cur.HashedKey, cur.NtLmSecureHash = prev.HashedKey, prev.NtLmSecureHash
		default:
			fail("password", "hubuser.err_password_required")
		}
	case rpcapi.UserAuthTypeUserCert:
		cur.UserX = nil
		cert := files["cert"]
		switch {
		case len(bytes.TrimSpace(cert)) > 0:
			der, err := softether.UserCert(cert)
			switch {
			case errors.Is(err, softether.ErrCertNotRSA):
				fail("cert", "hubuser.cert_not_rsa")
			case err != nil:
				fail("cert", "hubuser.err_cert_invalid")
			default:
				cur.UserX = der
			}
		case !creating && prev.AuthType == rpcapi.UserAuthTypeUserCert && len(prev.UserX) > 0:
			cur.UserX = prev.UserX
		default:
			fail("cert", "hubuser.err_cert_required")
		}
	case rpcapi.UserAuthTypeRootCert:
		cur.CommonName, cur.Serial = text("cn"), nil
		serial, err := softether.ParseSerial(form.Get("serial"))
		if err != nil {
			fail("serial", "hubuser.serial_bad")
		}
		cur.Serial = serial
	case rpcapi.UserAuthTypeRadius:
		cur.RadiusUsername = text("radius_user")
	case rpcapi.UserAuthTypeNTDomain:
		cur.NtUsername = text("nt_user")
	}
	return errs
}

// hubUserRow is a row of the table of the users.
type hubUserRow struct {
	Name, GroupName, Realname, Note string
	Auth                            rpcapi.UserAuthType
	// LastLogin and Expires are zero when the server has none.
	LastLogin, Expires time.Time
	NumLogin           uint32
	// Denied is the access the user's own policy denies (EnumUser says no
	// more). DeniedByGroup is that the group denies access; the user's own
	// policy, if any, wins and EnumUser cannot tell (spec 5.3), so the page
	// says "the group denies", not that the user is denied.
	Denied, DeniedByGroup bool
}

// userRows makes the rows of the users, with the access their groups deny.
func userRows(users []rpcapi.EnumUserItem, groups []rpcapi.EnumGroupItem) []hubUserRow {
	deny := map[string]bool{}
	for _, g := range groups {
		deny[asciiLower(g.Name)] = g.DenyAccess
	}
	rows := make([]hubUserRow, 0, len(users))
	for _, u := range users {
		row := hubUserRow{
			Name: u.Name, GroupName: u.GroupName, Realname: u.Realname, Note: u.Note, Auth: u.AuthType,
			LastLogin: realTime(u.LastLoginTime), NumLogin: u.NumLogin,
			Denied: u.DenyAccess, DeniedByGroup: !u.DenyAccess && u.GroupName != "" && deny[asciiLower(u.GroupName)],
		}
		if u.IsExpiresFilled {
			row.Expires = realTime(u.Expires)
		}
		rows = append(rows, row)
	}
	return rows
}

// filterUsers keeps the rows that hold q (without regard to case) in the name,
// the full name or the note, and are in the group: "" is any, "-" none.
func filterUsers(rows []hubUserRow, q, group string) []hubUserRow {
	q = strings.ToLower(q)
	out := rows[:0:0]
	for _, row := range rows {
		switch {
		case q != "" && !strings.Contains(strings.ToLower(row.Name), q) && !strings.Contains(strings.ToLower(row.Realname), q) &&
			!strings.Contains(strings.ToLower(row.Note), q):
			continue
		case group == "-" && row.GroupName != "":
			continue
		case group != "" && group != "-" && !asciiEqualFold(row.GroupName, group):
			continue
		}
		out = append(out, row)
	}
	return out
}

// hubUsersFull reports whether the Hub has as many users as its Admin Option
// max_users allows, which holds for both roles (spec 3.9); users is how many
// it has. 0 is no limit.
func (s *Server) hubUsersFull(_ *http.Request, d *hubPage, users int) bool {
	max := d.Opts["max_users"]
	return max != 0 && users >= 0 && uint64(users) >= uint64(max)
}

// hubUsersData is the model of the list of the users.
type hubUsersData struct {
	hubPage
	Rows         []hubUserRow
	Total        int // the users the Hub has, before the filter
	Groups       []string
	Query, Group string // the filter
	// MaxUsers is the limit of the Hub, Full whether it is reached; Block is
	// the Admin Option that keeps the Virtual Hub Administrator from changing
	// users, "" when nothing does.
	MaxUsers uint32
	Full     bool
	Block    string
}

// UserURL is the URL of the page of the user.
func (d hubUsersData) UserURL(name string) string { return userURL("/hub/user", d.Hub, name) }

// NewURL is the URL of the New user form.
func (d hubUsersData) NewURL() string { return hubURL("/hub/users/new", d.Hub) }

// AnyDeniedByGroup reports whether a row of the list is marked as denied by
// its group, which the page explains once under the table.
func (d hubUsersData) AnyDeniedByGroup() bool {
	for _, row := range d.Rows {
		if row.DeniedByGroup {
			return true
		}
	}
	return false
}

// ListURL is the URL of the list with no filter.
func (d hubUsersData) ListURL() string { return hubURL("/hub/users", d.Hub) }

// Filtered reports whether a filter is set.
func (d hubUsersData) Filtered() bool { return d.Query != "" || d.Group != "" }

// readUsers reads the users and the groups of the Hub under one RPC gate hold.
// When it returns false it has answered the request.
func (s *Server) readUsers(w http.ResponseWriter, r *http.Request, sess *Session, hub string) (users []rpcapi.EnumUserItem, groups []rpcapi.EnumGroupItem, ok bool) {
	method := "EnumUser"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		u, err := s.d.API.EnumUser(ctx, sess.Cred, rpcapi.EnumUser{HubName: hub})
		if err != nil {
			return err
		}
		users, method = u.UserList, "EnumGroup"
		g, err := s.d.API.EnumGroup(ctx, sess.Cred, rpcapi.EnumGroup{HubName: hub})
		groups = g.GroupList
		return err
	})
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return nil, nil, false
	}
	return users, groups, true
}

// groupNames are the names of the groups.
func groupNames(groups []rpcapi.EnumGroupItem) []string {
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		names = append(names, g.Name)
	}
	return names
}

// noticeIn puts into d the notice the query names, when it is one of notices:
// the key is never taken as text from outside the list.
func (s *Server) noticeIn(r *http.Request, d *hubPage, notices map[string]bool) {
	if key := r.URL.Query().Get("notice"); key != "" {
		if warn, ok := notices[key]; ok {
			d.Notice, d.NoticeWarn = s.text(r, key), warn
		}
	}
}

// hubUsers is the list of the users of the Hub, with its filters.
func (s *Server) hubUsers(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubUsersData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	users, groups, ok := s.readUsers(w, r, sess, d.Hub)
	if !ok {
		return
	}
	d.Groups = groupNames(groups)
	rows := userRows(users, groups)
	d.Total = len(rows)
	d.Query, d.Group = strings.TrimSpace(r.URL.Query().Get("q")), strings.TrimSpace(r.URL.Query().Get("filter_group"))
	if utf8.RuneCountInString(d.Query) > maxUserText || utf8.RuneCountInString(d.Group) > maxUserText {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	d.Rows = filterUsers(rows, d.Query, d.Group)
	d.MaxUsers, d.Full = d.Opts["max_users"], s.hubUsersFull(r, &d.hubPage, len(rows))
	if d.Opts.blocks(sess, noChangeUsers) {
		d.Block = noChangeUsers
	}
	s.noticeIn(r, &d.hubPage, hubUsersNotices)
	s.rnd.Page(w, r, "hub_users", d)
}

// hubUserNewData is the model of the New user form. ReadOnly is the form of a
// Hub that takes no more users or of a Virtual Hub Administrator whom an Admin
// Option keeps from changing them; Error is a message for the head of the
// form.
type hubUserNewData struct {
	hubPage
	Groups   []string
	MaxUsers uint32
	Full     bool
	Block    string
	Error    string
}

// ReadOnly reports whether the form cannot be used.
func (d hubUserNewData) ReadOnly() bool { return d.Full || d.Block != "" }

// AuthIs reports whether the auth type form is the one selected: what was
// sent, anonymous at first.
func (d hubUserNewData) AuthIs(form string) bool {
	if v, ok := d.Input["auth"]; ok {
		return v == form
	}
	return form == "anonymous"
}

// AuthForms are the authentication types the form offers, by the value of
// the auth field.
func (d hubUserNewData) AuthForms() []string { return userAuthForms }

// DenyEmptyPassword reports whether the Virtual Hub refuses a user with an
// empty password (the Admin Option deny_empty_password).
func (d hubUserNewData) DenyEmptyPassword() bool { return d.Opts["deny_empty_password"] != 0 }

// ListURL is the URL of the list of the users.
func (d hubUserNewData) ListURL() string { return hubURL("/hub/users", d.Hub) }

// ExpireAt reports whether the expiry is a date, as sent.
func (d hubUserNewData) ExpireAt() bool { return d.Input["expire"] == "at" }

// GroupIs reports whether the group is the one selected.
func (d hubUserNewData) GroupIs(name string) bool {
	return d.Input["usergroup"] != "" && asciiEqualFold(d.Input["usergroup"], name)
}

// newUserPage reads what the New user form needs into d (the groups, the
// users to count, the Admin Options). When it returns false it has answered
// the request.
func (s *Server) newUserPage(w http.ResponseWriter, r *http.Request, sess *Session, d *hubUserNewData) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	users, groups, ok := s.readUsers(w, r, sess, d.Hub)
	if !ok {
		return false
	}
	d.Groups = groupNames(groups)
	d.MaxUsers, d.Full = d.Opts["max_users"], s.hubUsersFull(r, &d.hubPage, len(users))
	if d.Opts.blocks(sess, noChangeUsers) {
		d.Block = noChangeUsers
	}
	return true
}

// hubUserNew is the New user form.
func (s *Server) hubUserNew(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubUserNewData
	if !s.newUserPage(w, r, sess, &d) {
		return
	}
	s.rnd.Page(w, r, "hub_user_new", d)
}

// userCreateForm is what the New user form sent, the single values.
type userCreateForm struct {
	name, realname, note, group string
}

// hubUserCreate creates a user (spec 5.4): CreateUser with the form's fields,
// then the page of the user. The password, if any, is in the request only: not
// in the page, the log, the audit. The Security Policy is set afterwards.
func (s *Server) hubUserCreate(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	for _, f := range userFields[2:] { // the CSRF token and the Hub are the guards' business
		if len(r.PostForm[f]) > 1 {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
	}
	form := userCreateForm{
		name: strings.TrimSpace(r.PostForm.Get("name")), realname: r.PostForm.Get("realname"), note: r.PostForm.Get("note"),
		group: strings.TrimSpace(r.PostForm.Get("usergroup")),
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubUserNewData
	if !s.newUserPage(w, r, sess, &d) {
		return
	}
	if d.Block != "" {
		s.hubDenied(w, r, d.Block)
		return
	}
	user := rpcapi.SetUser{
		HubName: d.Hub, Name: form.name, GroupName: form.group, Realname: form.realname, Note: form.note,
		// The server sets the dates of a new user; this is its way to write none.
		CreatedTime: rpcapi.Time{Time: softether.NoExpiry}, UpdatedTime: rpcapi.Time{Time: softether.NoExpiry},
	}
	errs := map[string]string{}
	fail := s.cascadeFail(r, errs)
	if err := softether.CheckUserName(form.name); err != nil {
		fail("name", userNameKeys[err])
	}
	for field, v := range map[string]string{"realname": form.realname, "note": form.note} {
		if key := userTextKey(v); key != "" {
			fail(field, key)
		}
	}
	if form.group != "" && softether.CheckGroupName(form.group) != nil {
		fail("usergroup", "hubusers.group_bad")
	}
	expires, key := expiryOf(r.PostForm)
	if key != "" {
		fail("expire_at", key)
	}
	user.ExpireTime = rpcapi.Time{Time: expires}
	for field, msg := range s.parseUserAuth(r, form.name, &user, true) {
		if _, dup := errs[field]; !dup {
			errs[field] = msg
		}
	}
	// again shows the form with what was typed, except the password and the
	// file.
	again := func(status int) {
		d.Input = map[string]string{}
		for _, f := range []string{"name", "realname", "note", "usergroup", "expire", "expire_at", "auth", "cn", "serial", "radius_user", "nt_user"} {
			if v := r.PostForm.Get(f); utf8.RuneCountInString(v) <= 2*maxUserText {
				d.Input[f] = v
			}
		}
		if r.PostForm.Get("empty_password") == "1" {
			d.Input["empty_password"] = "1"
		}
		s.rnd.PageStatus(w, r, status, "hub_user_new", d)
	}
	if len(errs) > 0 {
		d.Errors = errs
		again(http.StatusBadRequest)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "CreateUser"}, func(ctx context.Context) error {
		// The reply carries the secrets sent: it is not kept.
		_, err := s.d.API.CreateUser(ctx, sess.Cred, user)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_user_created", Role: roleOf(sess), Hub: d.Hub, Object: form.name, Method: "CreateUser", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, withNotice(userURL("/hub/user", d.Hub, form.name), "hubuser.created"))
	case WriteUncertain:
		// Never repeated: say what the server has now.
		s.renderWriteResult(w, r, sess, "CreateUser", outcome, err, s.userCurrent(r, sess, d.Hub, form.name, "hubusers.current_present", "hubusers.current_absent"))
	default:
		var api *rpc.APIError
		if errors.As(err, &api) {
			field := map[int]string{errUserBadName: "name", errUserExists: "name", errUserGroupGone: "usergroup", errUserCertNotRSA: "cert"}[api.Code]
			switch {
			case api.Code == errUserLimit:
				d.Error = s.text(r, "hubusers.too_many")
				again(http.StatusConflict)
				return
			case field != "":
				key, status := "hubusers.name_chars", http.StatusBadRequest
				switch api.Code {
				case errUserExists:
					key, status = "hubusers.exists", http.StatusConflict
				case errUserGroupGone:
					key, status = "hubusers.group_gone", http.StatusConflict
				case errUserCertNotRSA:
					key = "hubuser.cert_not_rsa"
				}
				d.Errors = map[string]string{field: s.text(r, key)}
				again(status)
				return
			}
		}
		if s.hubGone(w, r, sess, err) { // deleted since the read
			return
		}
		s.hubWriteFailed(w, r, sess, "CreateUser", outcome, err, nil, noChangeUsers)
	}
}

// userCurrent is the reconciliation text of a write of the user name whose
// outcome is not known: whether the user is there now, with the catalog key
// for each answer (one argument, the name). Nil when it could not be read.
func (s *Server) userCurrent(r *http.Request, sess *Session, hub, name, present, absent string) *WriteDisplay {
	exists := false
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetUser(ctx, sess.Cred, rpcapi.SetUser{HubName: hub, Name: name})
		var api *rpc.APIError
		if errors.As(err, &api) && api.Code == errUserNotFound {
			return nil
		}
		exists = err == nil && got.Name != ""
		return err
	})
	switch {
	case !ok:
		return nil
	case exists:
		return &WriteDisplay{Text: s.text(r, present, isolate(name))}
	}
	return &WriteDisplay{Text: s.text(r, absent, isolate(name))}
}

// hubUserDelete deletes a user, always after a confirmation (spec 5.3).
func (s *Server) hubUserDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	name, ok := s.userParam(r)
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
	if d.Opts.blocks(sess, noChangeUsers) {
		s.hubDenied(w, r, noChangeUsers)
		return
	}
	list := hubURL("/hub/users", d.Hub)
	// The user as the server spells it, if it is there: GetUser answers with
	// the name asked for, the stored spelling is the one of EnumUser (a user
	// the list lacks, deleted since, keeps the name asked for).
	var got rpcapi.SetUser
	method := "GetUser"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetUser(ctx, sess.Cred, rpcapi.SetUser{HubName: d.Hub, Name: name})
		if err != nil {
			return err
		}
		method = "EnumUser"
		list, err := s.d.API.EnumUser(ctx, sess.Cred, rpcapi.EnumUser{HubName: d.Hub})
		if err != nil {
			return err
		}
		for _, it := range list.UserList {
			if asciiEqualFold(it.Name, got.Name) {
				got.Name = it.Name
				break
			}
		}
		return nil
	})
	var api *rpc.APIError
	if errors.As(err, &api) && api.Code == errUserNotFound {
		s.redirect(w, r, withNotice(list, "hubusers.already_deleted"))
		return
	}
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return
	}
	if got.Name == "" || !asciiEqualFold(got.Name, name) {
		s.errorText(w, r, http.StatusBadGateway, "error.upstream", list)
		return
	}
	name = got.Name
	if confirmed != "yes" {
		s.confirm(w, r, ConfirmData{
			TitleKey: "hubusers.delete_head", BodyKey: "hubusers.confirm_delete", Args: []any{isolate(name), isolate(d.Hub)},
			Action: "/hub/users/delete", Fields: map[string]string{"hub": d.Hub, "user": name}, Back: list, Danger: true,
		})
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteUser"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteUser(ctx, sess.Cred, rpcapi.DeleteUser{HubName: d.Hub, Name: name})
		return err
	})
	s.audit(r, audit.Event{Action: "hub_user_deleted", Role: roleOf(sess), Hub: d.Hub, Object: name, Method: "DeleteUser", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, withNotice(list, "hubusers.deleted"))
	case WriteUncertain:
		display := s.userCurrent(r, sess, d.Hub, name, "hubusers.current_present", "hubusers.current_absent")
		s.renderWriteResult(w, r, sess, "DeleteUser", outcome, err, display)
	default:
		if errors.As(err, &api) && api.Code == errUserNotFound { // deleted meanwhile
			s.redirect(w, r, withNotice(list, "hubusers.already_deleted"))
			return
		}
		if s.hubGone(w, r, sess, err) {
			return
		}
		s.hubWriteFailed(w, r, sess, "DeleteUser", outcome, err, nil, noChangeUsers)
	}
}
