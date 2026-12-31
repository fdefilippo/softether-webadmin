// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Properties of a Virtual Hub, General tab (spec 5.4): online/offline,
// the settings (MaxSession, NoEnum) and the password of the Hub, three forms
// with a write each.

// errNotEnoughRight is ERR_NOT_ENOUGH_RIGHT, the server's answer to a Virtual
// Hub Administrator whom an Admin Option, or the lack of a right, keeps from
// a call.
const errNotEnoughRight = 52

const (
	// maxNumberInput caps what the settings form shows again of a number.
	maxNumberInput = 64
	// passwordTestTimeout bounds the Test of a Hub password after an
	// uncertain change.
	passwordTestTimeout = 30 * time.Second
	// passwordChangeWait is how long a request refused with the password of
	// its session waits for the session's own password change to end
	// (expireSession) before the session is judged.
	passwordChangeWait = 30 * time.Second
)

// hubPropsNotices are the notices the General tab shows, by catalog key; the
// value tells whether the notice warns.
var hubPropsNotices = map[string]bool{
	"hubs.online_done": false, "hubs.offline_done": false, "hubs.unchanged": false,
	"hub.settings_saved": false, "hub.settings_not_applied": true,
	"hub.password_changed": false, "hub.password_uncertain": true,
	"hubopt.saved": false, "hubopt.not_applied": true,
	"hubext.saved": false, "hubext.not_applied": true, "hubext.nothing_changed": false,
	"hubmsg.saved": false, "hubmsg.cleared": false, "hubmsg.not_applied": true,
}

// hubPropsTabs are the tabs of the Properties of the Hub hub.
func hubPropsTabs(hub string) []Tab {
	tabs := []Tab{
		{Path: "/hub/properties", Key: "hubprops.tab_general"},
		{Path: "/hub/properties/admin", Key: "hubprops.tab_admin"},
		{Path: "/hub/properties/ext", Key: "hubprops.tab_ext"},
		{Path: "/hub/properties/message", Key: "hubprops.tab_message"},
		{Path: "/hub/properties/radius", Key: "hubprops.tab_radius"},
		{Path: "/hub/properties/log", Key: "hubprops.tab_log"},
	}
	for i := range tabs {
		tabs[i].Href = hubURL(tabs[i].Path, hub)
	}
	return tabs
}

// onlineOption is the Admin Option that keeps a Virtual Hub Administrator
// from putting the Hub online (online) or taking it offline.
func onlineOption(online bool) string {
	if online {
		return "no_online"
	}
	return "no_offline"
}

// hubError52 is the text of a refusal 52 of a Virtual Hub Administrator's
// write of the Hub's section: "not allowed", with the Admin Option opt that
// guards the action when the page knows it (spec 5.10). The server
// administrator's 52 is any other refusal (renderWriteResult).
func (s *Server) hubError52(r *http.Request, opt string) string {
	if opt == "" {
		return s.text(r, "hub.denied")
	}
	return s.text(r, "hub.denied_option", opt)
}

// hubDenied answers a write of the Virtual Hub Administrator that the Admin
// Option opt forbids, or that the server refused with 52.
func (s *Server) hubDenied(w http.ResponseWriter, r *http.Request, opt string) {
	s.errorPage(w, r, http.StatusForbidden, ErrorData{Message: s.hubError52(r, opt), Back: backURL(r)})
}

// hubWriteFailed answers a write of the Hub's section that did not succeed:
// a 52 of the Virtual Hub Administrator names the Admin Option opt that
// guards the action, anything else is renderWriteResult's.
func (s *Server) hubWriteFailed(w http.ResponseWriter, r *http.Request, sess *Session, method string, outcome WriteOutcome, err error, display *WriteDisplay, opt string) {
	var api *rpc.APIError
	if outcome == WriteRefused && sess.Cred.Username != "" && errors.As(err, &api) && api.Code == errNotEnoughRight {
		s.hubDenied(w, r, opt)
		return
	}
	s.renderWriteResult(w, r, sess, method, outcome, err, display)
}

// hubPropsData is the model of the General tab. OnlineBlock and
// PasswordBlock are the Admin Options that keep the Virtual Hub Administrator
// from the online/offline switch and from the password form, "" when nothing
// does.
type hubPropsData struct {
	hubPage
	Online, NoEnum             bool
	MaxSession                 uint32
	OnlineBlock, PasswordBlock string
}

// MaxSessionValue is what the field of the session limit shows: what was
// typed when the form is shown again, the server's value otherwise.
func (d hubPropsData) MaxSessionValue() string {
	if v, ok := d.Input["max_sessions"]; ok {
		return v
	}
	return strconv.FormatUint(uint64(d.MaxSession), 10)
}

// Clustered tells that the Hub is one of a cluster, Static or Dynamic: the
// tab then shows its type, which SoftEther fixes when the Hub is created
// (SetHub answers 33 to another type, on 5.2.5189 and on 4.42).
func (d hubPropsData) Clustered() bool {
	return d.read.HubType == rpcapi.HubTypeFarmStatic || d.read.HubType == rpcapi.HubTypeFarmDynamic
}

// Dynamic tells a Dynamic Virtual Hub from a Static one.
func (d hubPropsData) Dynamic() bool { return d.read.HubType == rpcapi.HubTypeFarmDynamic }

// NoEnumChecked is the state of the NoEnum switch: as submitted when the form
// is shown again, the server's otherwise.
func (d hubPropsData) NoEnumChecked() bool {
	if v, ok := d.Input["no_enum"]; ok {
		return v == "1"
	}
	return d.NoEnum
}

// loadHubProps reads the Hub of the request and its Admin Options into d.
// When it returns false it has answered the request.
func (s *Server) loadHubProps(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPropsData) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	d.Tabs = hubPropsTabs(d.Hub)
	d.Online, d.MaxSession, d.NoEnum = d.read.Online, d.read.MaxSession, d.read.NoEnum
	if opt := onlineOption(!d.Online); d.Opts.blocks(sess, opt) {
		d.OnlineBlock = opt
	}
	if d.Opts.blocks(sess, "no_change_admin_password") {
		d.PasswordBlock = "no_change_admin_password"
	}
	return true
}

// propsURL is the General tab of the Hub hub with the notice key.
func propsURL(hub, notice string) string {
	return withNotice(hubURL("/hub/properties", hub), notice)
}

// hubNotice puts into d the notice the query names, when it is one of
// hubPropsNotices: the key is never taken as text from outside the list.
func (s *Server) hubNotice(r *http.Request, d *hubPage) {
	s.hubNoticeIn(r, d, hubPropsNotices)
}

// hubNoticeIn is hubNotice for a tab that has notices of its own.
func (s *Server) hubNoticeIn(r *http.Request, d *hubPage, notices map[string]bool) {
	if key := r.URL.Query().Get("notice"); key != "" {
		if warn, ok := notices[key]; ok {
			d.Notice, d.NoticeWarn = s.text(r, key), warn
		}
	}
}

// hubProperties is the General tab of the Properties of a Hub.
func (s *Server) hubProperties(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubPropsData
	if !s.loadHubProps(w, r, sess, &d) {
		return
	}
	s.hubNotice(r, &d.hubPage)
	s.rnd.Page(w, r, "hub_properties", d)
}

// hubOnline puts the Hub online or takes it offline (spec 5.4.1), with the
// confirmation and the notes of the list of the Hubs (hubOnlineApply).
func (s *Server) hubOnline(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	online, ok1 := formValue(r.PostForm, "online")
	_, ok2 := formValue(r.PostForm, "confirm")
	if !ok1 || !ok2 || (online != "1" && online != "0") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubPropsData
	if !s.loadHubProps(w, r, sess, &d) {
		return
	}
	if d.Online == (online == "1") {
		s.redirect(w, r, propsURL(d.Hub, "hubs.unchanged"))
		return
	}
	// An Admin Option that forbids the action, read now: no confirmation
	// and no write for a certain refusal.
	if d.OnlineBlock != "" {
		s.hubDenied(w, r, d.OnlineBlock)
		return
	}
	s.hubOnlineApply(w, r, sess, d.Hub, online == "1", hubURL("/hub/properties", d.Hub))
}

// hubSettings saves the session limit and NoEnum (spec 5.4.2): SetHub with
// the rest as GetHub has just read it (the state, the type and the
// DefaultGateway and DefaultSubnet, which the WireGuard network page sets and
// which StSetHub copies from the request) and no password, then a read back.
// A Virtual Hub Administrator's SetHub whose state the Admin Options forbid
// to change is left alone by the server in silence: the state sent is the one
// read, so it changes nothing.
func (s *Server) hubSettings(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	raw, ok1 := formValue(r.PostForm, "max_sessions")
	noEnum, ok2 := checkboxField(r.PostForm, "no_enum")
	if !ok1 || !ok2 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	maxSession, valid := digitsUint32(raw)
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubPropsData
	if !s.loadHubProps(w, r, sess, &d) {
		return
	}
	if !valid {
		d.Errors = map[string]string{"max_sessions": s.text(r, "hub.max_sessions_invalid")}
		d.Input = map[string]string{"no_enum": ""}
		if noEnum {
			d.Input["no_enum"] = "1"
		}
		if len(raw) <= maxNumberInput {
			d.Input["max_sessions"] = raw
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "hub_properties", d)
		return
	}
	req := rpcapi.CreateHub{HubName: d.Hub, Online: d.read.Online, HubType: d.read.HubType, MaxSession: maxSession, NoEnum: noEnum,
		DefaultGateway: d.read.DefaultGateway, DefaultSubnet: d.read.DefaultSubnet}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHub"}, func(ctx context.Context) error {
		_, err := s.d.API.SetHub(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_settings_saved", Role: roleOf(sess), Hub: d.Hub, Method: "SetHub", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetHub", outcome, err, s.hubSettingsCurrent(r, sess, d.Hub))
		return
	default:
		if s.hubGone(w, r, sess, err) { // deleted since the read
			return
		}
		s.hubWriteFailed(w, r, sess, "SetHub", outcome, err, nil, "")
		return
	}
	var got rpcapi.CreateHub
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetHub(ctx, sess.Cred, rpcapi.CreateHub{HubName: d.Hub})
		return err
	})
	if s.hubReadErr(w, r, sess, "GetHub", gen, err) {
		return
	}
	notice := "hub.settings_saved"
	if got.MaxSession != maxSession || got.NoEnum != noEnum {
		notice = "hub.settings_not_applied"
	}
	s.redirect(w, r, propsURL(d.Hub, notice))
}

// hubSettingsCurrent is the reconciliation text of an uncertain save of the
// settings: the values the server has now. Nil when they could not be read.
func (s *Server) hubSettingsCurrent(r *http.Request, sess *Session, hub string) *WriteDisplay {
	var got rpcapi.CreateHub
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetHub(ctx, sess.Cred, rpcapi.CreateHub{HubName: hub})
		return err
	})
	if !ok {
		return nil
	}
	noEnum := "hub.no_enum_off"
	if got.NoEnum {
		noEnum = "hub.no_enum_on"
	}
	return &WriteDisplay{Text: s.text(r, "hub.current_settings", hub, got.MaxSession, s.text(r, noEnum))}
}

// hubPassword sets the password of the Hub (spec 5.4.3): SetHub with the rest
// as GetHub has just read it. An empty password is refused before any write
// (the server would keep the old one and answer OK); the server administrator
// first confirms that the Virtual Hub Administrators signed in to the Hub
// will have to sign in again (a box of the form, so that the password never
// goes back to the browser). A Virtual Hub Administrator goes on with the
// new password: after an OK the session takes it; after an uncertain outcome
// only if Test accepts it.
func (s *Server) hubPassword(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	password, ok1 := formValue(r.PostForm, "password")
	password2, ok2 := formValue(r.PostForm, "password2")
	confirmed, ok3 := formValue(r.PostForm, "confirm")
	if !ok1 || !ok2 || !ok3 || (confirmed != "" && confirmed != "yes") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubPropsData
	if !s.loadHubProps(w, r, sess, &d) {
		return
	}
	if d.PasswordBlock != "" {
		s.hubDenied(w, r, d.PasswordBlock)
		return
	}
	errs := map[string]string{}
	switch {
	case password == "":
		errs["password"] = s.text(r, "hub.password_empty")
	case len(password) > maxHubPassword:
		errs["password"] = s.text(r, "hubs.password_long")
	case hasControl(password):
		errs["password"] = s.text(r, "hubs.password_bad")
	case password != password2:
		errs["password2"] = s.text(r, "hub.password_mismatch")
	}
	if sess.Cred.Username == "" && confirmed != "yes" {
		errs["confirm"] = s.text(r, "hub.password_confirm_missing")
	}
	if len(errs) > 0 {
		d.Errors = errs
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "hub_properties", d)
		return
	}
	req := rpcapi.CreateHub{HubName: d.Hub, AdminPasswordPlainText: password, Online: d.read.Online, HubType: d.read.HubType,
		MaxSession: d.read.MaxSession, NoEnum: d.read.NoEnum, DefaultGateway: d.read.DefaultGateway, DefaultSubnet: d.read.DefaultSubnet}
	// requireHubAccess lets a Virtual Hub Administrator reach their own Hub
	// only: the password is the one of their session. From here until the
	// session has the new one (keepPassword) or the change has failed, the
	// server may refuse the old one to another request of the session: the
	// mark makes that request wait for the end instead of closing the session.
	own := sess.Cred.Username != ""
	if own {
		end := s.d.Sessions.BeginPasswordChange(sess.ID)
		defer end()
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHub"}, func(ctx context.Context) error {
		_, err := s.d.API.SetHub(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_password_changed", Role: roleOf(sess), Hub: d.Hub, Method: "SetHub", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		if own {
			s.keepPassword(sess, password)
		}
		s.redirect(w, r, propsURL(d.Hub, "hub.password_changed"))
	case WriteUncertain:
		notice := "hub.password_uncertain"
		if own && s.passwordAccepted(r, sess.Cred, password) {
			s.keepPassword(sess, password)
			notice = "hub.password_changed"
		}
		s.redirect(w, r, propsURL(d.Hub, notice))
	default:
		if s.hubGone(w, r, sess, err) { // deleted since the read
			return
		}
		s.hubWriteFailed(w, r, sess, "SetHub", outcome, err, nil, "no_change_admin_password")
	}
}

// passwordAccepted reports whether the server accepts cred with password in
// place of its own (Test). A refusal is an answer, not a failure of the
// session: it is not reported to failRPC. The check is detached from the
// browser's request, which an uncertain write has often outlived, and bounded
// by passwordTestTimeout.
func (s *Server) passwordAccepted(r *http.Request, cred rpc.Credential, password string) bool {
	cred.Password = password
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), passwordTestTimeout)
	defer cancel()
	_, err := s.withRPC(ctx, func(ctx context.Context) error {
		_, err := s.d.API.Test(ctx, cred, rpcapi.Test{})
		return err
	})
	return err == nil
}

// keepPassword gives the session sess the new password of its Hub. A session
// that is gone meanwhile (logged out, expired) has nothing to keep: it is
// logged, never the password.
func (s *Server) keepPassword(sess *Session, password string) {
	if !s.d.Sessions.SetPassword(sess.ID, password) {
		s.d.Audit.Slog().Info("Hub password changed, but the session is gone", "hub", sess.Hub)
	}
}
