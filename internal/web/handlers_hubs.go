// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// hubsNotices are the notices the Hubs page shows, by catalog key.
var hubsNotices = map[string]bool{
	"hubs.created": true, "hubs.online_done": true, "hubs.offline_done": true,
	"hubs.unchanged": true, "hubs.not_found": true,
	"hubs.deleted": true, "hubs.already_deleted": true,
}

const (
	// noticeBridgesLeft and noticeBridgesUnknown are the notices of a Hub
	// deleted whose Local Bridges are not all gone, or not known to be. They
	// warn, and link to the Local Bridge page. The first carries the number
	// of bridges left, in the query as n.
	noticeBridgesLeft    = "hubs.deleted_bridges_left"
	noticeBridgesUnknown = "hubs.deleted_bridges_unknown"
	// maxBridgesLeft caps the number the query may carry, of bridges or of
	// Virtual Layer 3 Switch interfaces or switches.
	maxBridgesLeft = 1 << 16
)

// hubsL3Notices are the notices of the Virtual Layer 3 Switch cleanup after a
// Hub is deleted, in the query as l3 next to the notice of the deletion: the
// interfaces of the Hub not removed, the switches left stopped, the list not
// known. The value tells whether the notice carries a number, as l3n. When
// interfaces are left and switches are left stopped too, the second notice
// goes as l3s, with its number as l3sn: the page shows both.
var hubsL3Notices = map[string]bool{
	"hubs.deleted_l3_left":    true,
	noticeL3Stopped:           true,
	"hubs.deleted_l3_unknown": false,
}

const (
	// maxHubPassword is the longest Hub administrator password SoftEther
	// takes, in bytes (MAX_PASSWORD_LEN).
	maxHubPassword = 255
	// maxHubInput caps what the create form shows again of a name.
	maxHubInput = 1024
	// Codes of SoftEther's refusals that the create form answers itself:
	// ERR_HUB_ALREADY_EXISTS and ERR_INVALID_PARAMETER.
	errHubExists = 57
	errBadParam  = 38
)

// hubRow is a row of the Virtual Hubs table. LastLogin is the zero time for a
// Hub nobody has logged in to.
type hubRow struct {
	Name                    string
	Online                  bool
	Type                    rpcapi.HubType
	Sessions, Users, Groups uint32
	LastLogin, Created      time.Time
}

// StatusURL is the first page of the section of the Hub.
func (h hubRow) StatusURL() string { return hubStatusPath(h.Name) }

// TypeKey is the catalog key of the Hub's type.
func (h hubRow) TypeKey() string {
	switch h.Type {
	case rpcapi.HubTypeFarmStatic:
		return "hubs.type_static"
	case rpcapi.HubTypeFarmDynamic:
		return "hubs.type_dynamic"
	}
	return "hubs.type_standalone"
}

// hubsData is the model of the Virtual Hubs page, whichever tab it shows.
// Member and Controller come from the server type: a cluster member cannot
// create, switch or delete Hubs, and only a cluster controller chooses the
// type of a new one. Input holds what the create form shows again, never the
// password.
type hubsData struct {
	Rows               []hubRow
	Member, Controller bool
	Notice, Error      string
	NoticeWarn         bool              // the notice reports less than the success asked for
	NoticeHref         string            // the link of the notice, if it has one
	NoticeLinkKey      string            // the catalog key of its text
	L3Notices          []string          // what the cleanup of the Virtual Layer 3 Switches left, warnings
	Errors, Input      map[string]string // by field name
	Tabs               []Tab
}

// hubTabs are the tabs of the page: the list, and the creation form unless
// this server is a cluster member.
func hubTabs(member bool) []Tab {
	tabs := []Tab{{Path: "/hubs", Key: "hubs.tab_list"}}
	if !member {
		tabs = append(tabs, Tab{Path: "/hubs/new", Key: "hubs.tab_new"})
	}
	return tabs
}

// Checked is the state of a switch of the create form: the submitted one when
// the form is shown again, the default (online on, hidden off) otherwise.
func (d hubsData) Checked(name string) bool {
	if v, ok := d.Input[name]; ok {
		return v == "1"
	}
	return name == "online"
}

// loadHubs reads the Hubs and the server type into d, on failure returning
// the method that failed. The caller holds an RPC gate mode.
func (s *Server) loadHubs(ctx context.Context, cred rpc.Credential, d *hubsData) (string, error) {
	*d = hubsData{}
	list, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		return "EnumHub", err
	}
	farm, err := s.d.API.GetFarmSetting(ctx, cred)
	if err != nil {
		return "GetFarmSetting", err
	}
	for _, h := range list.HubList {
		d.Rows = append(d.Rows, hubRow{
			Name: h.HubName, Online: h.Online, Type: h.HubType,
			Sessions: h.NumSessions, Users: h.NumUsers, Groups: h.NumGroups,
			LastLogin: h.LastLoginTime.Time, Created: h.CreatedTime.Time,
		})
	}
	d.Member = farm.ServerType == rpcapi.ServerTypeFarmMember
	d.Controller = farm.ServerType == rpcapi.ServerTypeFarmController
	d.Tabs = hubTabs(d.Member)
	return "", nil
}

// readHubs reads everything the page shows under one RPC gate hold. On
// failure it returns the method that failed.
func (s *Server) readHubs(r *http.Request, sess *Session) (hubsData, string, uint64, error) {
	var d hubsData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadHubs(ctx, sess.Cred, &d)
		return err
	})
	return d, method, gen, err
}

// hubs is the list tab.
func (s *Server) hubs(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readHubs(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	s.hubsNoticeFrom(r, &d)
	s.rnd.Page(w, r, "hubs", d)
}

// hubsNoticeFrom sets the notice the query names, if it is one of the closed
// set. A count of bridges left that is not a number is no notice.
func (s *Server) hubsNoticeFrom(r *http.Request, d *hubsData) {
	q := r.URL.Query()
	switch key := q.Get("notice"); {
	case hubsNotices[key]:
		d.Notice = s.text(r, key)
	case key == noticeBridgesLeft:
		n, err := strconv.Atoi(q.Get("n"))
		if err != nil || n < 1 || n > maxBridgesLeft {
			return
		}
		d.Notice, d.NoticeWarn = s.text(r, key, n), true
		d.NoticeHref, d.NoticeLinkKey = "/bridges", "hubs.open_bridges"
	case key == noticeBridgesUnknown:
		d.Notice, d.NoticeWarn = s.text(r, key), true
		d.NoticeHref, d.NoticeLinkKey = "/bridges", "hubs.open_bridges"
	}
	key := q.Get("l3")
	counted, ok := hubsL3Notices[key]
	switch {
	case !ok:
	case !counted:
		d.L3Notices = append(d.L3Notices, s.text(r, key))
	default:
		if n, ok := queryCount(q.Get("l3n")); ok {
			d.L3Notices = append(d.L3Notices, s.text(r, key, n))
		}
	}
	if q.Get("l3s") == noticeL3Stopped {
		if n, ok := queryCount(q.Get("l3sn")); ok {
			d.L3Notices = append(d.L3Notices, s.text(r, noticeL3Stopped, n))
		}
	}
}

// noticeL3Stopped is the notice of the switches left stopped by the cleanup
// after a Hub deletion.
const noticeL3Stopped = "hubs.deleted_l3_stopped"

// queryCount is a count the query carries for a notice: a number from 1 to
// maxBridgesLeft.
func queryCount(v string) (int, bool) {
	n, err := strconv.Atoi(v)
	return n, err == nil && n >= 1 && n <= maxBridgesLeft
}

// hubsNew is the create tab. A cluster member has none: it goes to the list,
// which says why.
func (s *Server) hubsNew(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readHubs(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if d.Member {
		s.redirect(w, r, "/hubs")
		return
	}
	s.rnd.Page(w, r, "hubs", d)
}

// hubNameKeys are the catalog keys of the reasons CheckHubName gives.
var hubNameKeys = map[error]string{
	softether.ErrHubNameEmpty: "hubs.name_empty",
	softether.ErrHubNameChars: "hubs.name_chars",
	softether.ErrHubNameEdge:  "hubs.name_edge",
	softether.ErrHubNameLong:  "hubs.name_long",
}

// row is the Hub of the list that has the name, or nil; Hub names do not
// distinguish upper and lower case.
func (d hubsData) row(name string) *hubRow {
	for i := range d.Rows {
		if strings.EqualFold(d.Rows[i].Name, name) {
			return &d.Rows[i]
		}
	}
	return nil
}

// has reports whether the Hubs list names a Hub.
func (d hubsData) has(name string) bool { return d.row(name) != nil }

// hubState reads whether the server has the Hub now, and if so whether it is
// online. ok is false when the state could not be read.
func (s *Server) hubState(r *http.Request, sess *Session, name string) (exists, online, ok bool) {
	ok = s.reconcile(r.Context(), func(ctx context.Context) error {
		list, err := s.d.API.EnumHub(ctx, sess.Cred)
		for _, h := range list.HubList {
			// Hub names do not distinguish upper and lower case.
			if strings.EqualFold(h.HubName, name) {
				exists, online = true, h.Online
			}
		}
		return err
	})
	return exists, online, ok
}

// hubsCurrent is the reconciliation text of an uncertain creation: whether
// the Hub is now on the server.
func (s *Server) hubsCurrent(r *http.Request, sess *Session, name string) *WriteDisplay {
	exists, _, ok := s.hubState(r, sess, name)
	if !ok {
		return nil
	}
	key := "hubs.current_absent"
	if exists {
		key = "hubs.current_exists"
	}
	return &WriteDisplay{Text: s.text(r, key, name)}
}

// hubsOnlineCurrent is the reconciliation text of an uncertain online/offline
// switch: the state the Hub is in now.
func (s *Server) hubsOnlineCurrent(r *http.Request, sess *Session, name string) *WriteDisplay {
	exists, online, ok := s.hubState(r, sess, name)
	if !ok {
		return nil
	}
	key := "hubs.current_absent"
	switch {
	case exists && online:
		key = "hubs.current_online"
	case exists:
		key = "hubs.current_offline"
	}
	return &WriteDisplay{Text: s.text(r, key, name)}
}

// formValue is the single value of a form field, "" when absent; ok is false
// when it is repeated.
func formValue(form map[string][]string, name string) (v string, ok bool) {
	vals := form[name]
	if len(vals) > 1 {
		return "", false
	}
	if len(vals) == 1 {
		v = vals[0]
	}
	return v, true
}

// hubsCreate creates a Virtual Hub.
func (s *Server) hubsCreate(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/hubs/new") }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	var v [5]string
	for i, name := range []string{"name", "password", "online", "noenum", "type"} {
		var ok bool
		if v[i], ok = formValue(r.PostForm, name); !ok {
			bad()
			return
		}
	}
	name, password, online, noenum, typ := v[0], v[1], v[2], v[3], v[4]
	// A switch is on ("1") or absent: a browser sends nothing for an unchecked box.
	for _, sw := range []string{online, noenum} {
		if sw != "" && sw != "1" {
			bad()
			return
		}
	}
	nameErr := softether.CheckHubName(name)
	if nameErr == nil {
		unlock := s.objects.Lock(hubLock(name))
		defer unlock()
	}
	d, method, gen, err := s.readHubs(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if d.Member {
		s.errorText(w, r, http.StatusConflict, "hubs.member", "/hubs")
		return
	}
	errs := map[string]string{}
	if nameErr != nil {
		errs["name"] = s.text(r, hubNameKeys[nameErr])
	}
	switch {
	case len(password) > maxHubPassword:
		errs["password"] = s.text(r, "hubs.password_long")
	case hasControl(password):
		errs["password"] = s.text(r, "hubs.password_bad")
	}
	// Only a cluster controller has a choice of type; a stand-alone server's
	// Hubs are all of type 0, whatever the form says.
	hubType := rpcapi.HubTypeStandalone
	if d.Controller {
		switch typ {
		case "1":
			hubType = rpcapi.HubTypeFarmStatic
		case "2":
			hubType = rpcapi.HubTypeFarmDynamic
		default:
			errs["type"] = s.text(r, "hubs.type_bad")
		}
	}
	status := http.StatusBadRequest
	if len(errs) == 0 && d.has(name) {
		errs["name"] = s.text(r, "hubs.exists")
		status = http.StatusConflict
	}
	// again shows the create form with what was typed, except the password.
	again := func(status int) {
		d.Errors = errs
		d.Input = map[string]string{"online": "0", "noenum": "0"}
		if online == "1" {
			d.Input["online"] = "1"
		}
		if noenum == "1" {
			d.Input["noenum"] = "1"
		}
		if len(name) <= maxHubInput {
			d.Input["name"] = name
		}
		if typ == "1" || typ == "2" {
			d.Input["type"] = typ
		}
		s.rnd.PageStatus(w, r, status, "hubs", d)
	}
	if len(errs) > 0 {
		again(status)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "CreateHub"}, func(ctx context.Context) error {
		// The reply carries the password in clear text: it is not kept.
		_, err := s.d.API.CreateHub(ctx, sess.Cred, rpcapi.CreateHub{
			HubName: name, AdminPasswordPlainText: password,
			Online: online == "1", NoEnum: noenum == "1", HubType: hubType,
		})
		return err
	})
	s.audit(r, audit.Event{Action: "hub_created", Role: roleServerAdmin, Hub: name, Method: "CreateHub", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, "/hubs?notice=hubs.created")
		return
	}
	var api *rpc.APIError
	if outcome == WriteRefused && errors.As(err, &api) {
		switch api.Code {
		case errHubExists: // created meanwhile, or a spelling the server folds
			errs["name"] = s.text(r, "hubs.exists")
			again(http.StatusConflict)
			return
		case errBadParam:
			errs["name"] = s.text(r, "hubs.name_refused")
			again(http.StatusBadRequest)
			return
		}
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		display = s.hubsCurrent(r, sess, name)
	}
	s.renderWriteResult(w, r, sess, "CreateHub", outcome, err, display)
}

// hubsOnline puts a Hub online or takes it offline. Offline asks first: it
// disconnects every session of the Hub.
func (s *Server) hubsOnline(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/hubs") }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	name, ok1 := formValue(r.PostForm, "hub")
	online, ok2 := formValue(r.PostForm, "online")
	_, ok3 := formValue(r.PostForm, "confirm")
	if !ok1 || !ok2 || !ok3 || (online != "1" && online != "0") || softether.CheckHubName(name) != nil {
		bad()
		return
	}
	unlock := s.objects.Lock(hubLock(name))
	defer unlock()
	d, method, gen, err := s.readHubs(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if d.Member {
		s.errorText(w, r, http.StatusConflict, "hubs.member", "/hubs")
		return
	}
	row := d.row(name)
	switch {
	case row == nil:
		s.redirect(w, r, "/hubs?notice=hubs.not_found")
		return
	case row.Online == (online == "1"):
		s.redirect(w, r, "/hubs?notice=hubs.unchanged")
		return
	}
	// The Hub as the server spells it.
	s.hubOnlineApply(w, r, sess, row.Name, online == "1", "/hubs")
}

// hubOnlineApply puts the Hub hub (spelled as the server spells it, known to
// be there and in the other state) online or takes it offline, for the list
// of the Hubs and for the Properties of a Hub; back is the page the action
// comes from, where the outcome is shown as a notice. Offline asks first (a
// form field confirm=yes, which the caller has checked is not repeated): it
// disconnects every session of the Hub. The caller holds the lock of the
// Hub.
func (s *Server) hubOnlineApply(w http.ResponseWriter, r *http.Request, sess *Session, hub string, online bool, back string) {
	if !online && r.PostForm.Get("confirm") != "yes" {
		s.confirm(w, r, ConfirmData{TitleKey: "hubs.offline_head", BodyKey: "hubs.confirm_offline", Args: []any{hub}, Action: r.URL.Path, Fields: map[string]string{"hub": hub, "online": "0"}, Back: back, Danger: true,
			Notes: s.offlineL3Notes(r, sess, hub)})
		return
	}
	action, done := "hub_offline", "hubs.offline_done"
	if online {
		action, done = "hub_online", "hubs.online_done"
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHubOnline"}, func(ctx context.Context) error {
		_, err := s.d.API.SetHubOnline(ctx, sess.Cred, rpcapi.SetHubOnline{HubName: hub, Online: online})
		return err
	})
	s.audit(r, audit.Event{Action: action, Role: roleOf(sess), Hub: hub, Method: "SetHubOnline", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, withNotice(back, done))
		return
	}
	var api *rpc.APIError
	if outcome == WriteRefused && errors.As(err, &api) && api.Code == errHubNotFound {
		if hubFrom(r.Context()).Name != "" { // the section of a Hub that is gone
			setHubName(r.Context(), "")
			s.hubNotFound(w, r, sess)
			return
		}
		s.redirect(w, r, withNotice(back, "hubs.not_found"))
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		display = s.hubsOnlineCurrent(r, sess, hub)
	}
	s.hubWriteFailed(w, r, sess, "SetHubOnline", outcome, err, display, onlineOption(online))
}

// withNotice is the URL back with the notice key in its query.
func withNotice(back, key string) string {
	sep := "?"
	if strings.Contains(back, "?") {
		sep = "&"
	}
	return back + sep + "notice=" + url.QueryEscape(key)
}

// hubRefs counts what is bound to a Hub by name and is not deleted with it.
type hubRefs struct {
	EtherIP, WireGuard int
	IPsecDefault       bool
	// Bridges are the Local Bridges of the Hub, which the deletion deletes
	// with it: the server would leave them behind.
	Bridges []bridgeRef
	// L3 are the Virtual Layer 3 Switch interfaces on the Hub, which the
	// deletion deletes with it: the server would leave them behind.
	L3 []l3Ref
}

// l3Ref is a Virtual Layer 3 Switch interface on a Hub: the switch, the
// address with its prefix length (ip/n), whether the switch is started and
// whether, without its interfaces on the Hub, the switch has none left (Last:
// it is the only interface of the switch).
type l3Ref struct {
	Switch, Prefix string
	Active, Last   bool
}

// bridgeRef is a Local Bridge of a Hub: the adapter or TAP name, and the type.
type bridgeRef struct {
	Device string
	Tap    bool
}

// refsError is a failed read of the references: only the method that failed
// is kept, for the log.
type refsError struct {
	Method string
	Err    error
}

func (e *refsError) Error() string { return fmt.Sprintf("%s: %v", e.Method, e.Err) }
func (e *refsError) Unwrap() error { return e.Err }

// hubRefs reads the EtherIP IDs and WireGuard keys bound to the Hub, whether
// it is the IPsec default Hub and its Local Bridges (none on a server that
// cannot use them). Only counts, the flag and the bridge names leave the
// function: the rows, which carry the EtherIP passwords, are not kept. The
// caller holds an RPC gate mode.
func (s *Server) hubRefs(ctx context.Context, cred rpc.Credential, hub string) (hubRefs, error) {
	var refs hubRefs
	ids, err := s.d.API.EnumEtherIpId(ctx, cred)
	if err != nil {
		return hubRefs{}, &refsError{"EnumEtherIpId", err}
	}
	for _, id := range ids.Settings {
		if strings.EqualFold(id.HubName, hub) {
			refs.EtherIP++
		}
	}
	// The Stable Edition has no WireGuard (ERR_NOT_SUPPORTED): no keys.
	list, err := s.d.API.EnumWgk(ctx, cred)
	if err != nil && !rpc.IsNotSupported(err) {
		return hubRefs{}, &refsError{"EnumWgk", err}
	}
	if err == nil {
		keys, err := softether.DecodeWgk(list)
		if err != nil {
			return hubRefs{}, &refsError{"EnumWgk", err}
		}
		for _, k := range keys {
			if strings.EqualFold(k.Hub, hub) {
				refs.WireGuard++
			}
		}
	}
	ipsec, err := s.d.API.GetIPsecServices(ctx, cred)
	if err != nil {
		return hubRefs{}, &refsError{"GetIPsecServices", err}
	}
	refs.IPsecDefault = strings.EqualFold(ipsec.L2TP_DefaultHub, hub)
	bridges, err := s.d.API.EnumLocalBridge(ctx, cred)
	if err != nil && !isBridgesUnsupported(err) {
		return hubRefs{}, &refsError{"EnumLocalBridge", err}
	}
	for _, b := range bridges.LocalBridgeList {
		if softether.SameBridgeName(b.HubNameLB, hub) {
			refs.Bridges = append(refs.Bridges, bridgeRef{Device: b.DeviceName, Tap: b.TapMode})
		}
	}
	switches, err := s.hubL3(ctx, cred, hub)
	if err != nil {
		return hubRefs{}, err
	}
	for _, sw := range switches {
		for _, i := range sw.Ifs {
			refs.L3 = append(refs.L3, l3Ref{Switch: sw.Name, Prefix: l3RefPrefix(i), Active: sw.Active, Last: sw.Total == len(sw.Ifs)})
		}
	}
	return refs, nil
}

// hubL3Switch is a Virtual Layer 3 Switch as seen from a Hub: its name and
// state as EnumL3Switch lists them, how many interfaces it has, and those on
// the Hub as the server registered them (none for most switches).
type hubL3Switch struct {
	Name   string
	Active bool
	Total  int
	Ifs    []rpcapi.L3If
}

// hubL3 reads every Virtual Layer 3 Switch with its interfaces on the Hub,
// the names compared as the server does; a switch deleted between the two
// reads is left out. A failed read is a refsError. The caller holds an RPC
// gate mode.
func (s *Server) hubL3(ctx context.Context, cred rpc.Credential, hub string) ([]hubL3Switch, error) {
	list, err := s.d.API.EnumL3Switch(ctx, cred)
	if err != nil {
		return nil, &refsError{"EnumL3Switch", err}
	}
	var out []hubL3Switch
	for _, it := range list.L3SWList {
		ifs, err := s.d.API.EnumL3If(ctx, cred, rpcapi.EnumL3If{Name: it.Name})
		if isL3NotFound(err) {
			continue
		} else if err != nil {
			return nil, &refsError{"EnumL3If", err}
		}
		sw := hubL3Switch{Name: it.Name, Active: it.Active, Total: len(ifs.L3IFList)}
		for _, i := range ifs.L3IFList {
			if softether.SameBridgeName(i.HubName, hub) {
				i.Name = it.Name // the rows do not carry it
				sw.Ifs = append(sw.Ifs, i)
			}
		}
		out = append(out, sw)
	}
	return out, nil
}

// l3RefPrefix is the address of the interface with its prefix length, or as
// the server registered it when it does not parse.
func l3RefPrefix(i rpcapi.L3If) string {
	if p, ok := l3Prefix(i.IpAddress, i.SubnetMask); ok {
		return p.String()
	}
	return i.IpAddress + "/" + i.SubnetMask
}

// l3OrphansText is the note of the deletion confirmation about the Virtual
// Layer 3 Switch interfaces on the Hub: the interfaces by switch, then the
// started switches that are stopped and started again, and those left
// stopped because they have no other interface.
func (s *Server) l3OrphansText(r *http.Request, refs []l3Ref) string {
	items := make([]string, len(refs))
	var restart, stays []string
	for i, ref := range refs {
		items[i] = isolate(ref.Switch) + ": " + ref.Prefix
		if !ref.Active || (i > 0 && refs[i-1].Switch == ref.Switch) {
			continue // a switch with several interfaces on the Hub is named once
		}
		if ref.Last {
			stays = append(stays, isolate(ref.Switch))
		} else {
			restart = append(restart, isolate(ref.Switch))
		}
	}
	parts := []string{s.text(r, "hubs.orphans_l3", len(refs), strings.Join(items, ", "))}
	if len(restart) > 0 {
		parts = append(parts, s.text(r, "hubs.orphans_l3_restart", strings.Join(restart, ", ")))
	}
	if len(stays) > 0 {
		parts = append(parts, s.text(r, "hubs.orphans_l3_stays", strings.Join(stays, ", ")))
	}
	return strings.Join(parts, " ")
}

// offlineL3Notes are the notes of the confirmation of taking the Hub offline
// (spec 5.9): the started Virtual Layer 3 Switches with an interface on it,
// whose routing stops. The read is advisory: when it fails, the note says so.
// The server administrator gets a link to the switches; a Virtual Hub
// Administrator, who may not open that page, does not (tappa 5a, spec
// 5.4.1), and the note names only the switches with an interface on their
// Hub, as it does for the server administrator.
func (s *Server) offlineL3Notes(r *http.Request, sess *Session, hub string) []ConfirmNote {
	var switches []hubL3Switch
	// The generation is dropped on purpose, as in deleteNotes.
	_, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		switches, err = s.hubL3(ctx, sess.Cred, hub)
		return err
	})
	if err != nil {
		var re *refsError
		method := "unknown"
		if errors.As(err, &re) {
			method = re.Method
		}
		s.d.Audit.Slog().Warn("Virtual Layer 3 Switches unreadable", "method", method)
		return []ConfirmNote{{Text: s.text(r, "hubs.offline_l3_unknown")}}
	}
	var names []string
	for _, sw := range switches {
		if sw.Active && len(sw.Ifs) > 0 {
			names = append(names, isolate(sw.Name))
		}
	}
	if len(names) == 0 {
		return nil
	}
	note := ConfirmNote{Text: s.text(r, "hubs.offline_l3", strings.Join(names, ", "))}
	if sess.Cred.Username == "" {
		note.Href, note.LinkKey = "/l3switches", "hubs.open_l3"
	}
	return []ConfirmNote{note}
}

// deleteNotes are the notes of the deletion confirmation: what the deletion
// leaves behind. When the references cannot be read, the note says so.
// hasDefault is whether the Hub DEFAULT exists: the server moves the IPsec
// default Hub to DEFAULT when it can, and leaves the setting empty otherwise
// (observed live), so deleting DEFAULT itself empties it.
func (s *Server) deleteNotes(r *http.Request, sess *Session, hub string, hasDefault bool) []ConfirmNote {
	var refs hubRefs
	// The generation is dropped on purpose: the read is advisory, so a failure
	// does not feed the shared server state.
	_, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		refs, err = s.hubRefs(ctx, sess.Cred, hub)
		return err
	})
	if err != nil {
		// An advisory count: the failure is logged by method, never shown as
		// an error, and the deletion can still go ahead.
		var re *refsError
		method := "unknown"
		if errors.As(err, &re) {
			method = re.Method
		}
		s.d.Audit.Slog().Warn("hub references unreadable", "method", method)
		return []ConfirmNote{{Text: s.text(r, "hubs.refs_unknown")}}
	}
	var notes []ConfirmNote
	if refs.EtherIP > 0 {
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubs.orphans_etherip", refs.EtherIP), Href: "/server/protocols/etherip", LinkKey: "hubs.open_etherip"})
	}
	if refs.WireGuard > 0 {
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubs.orphans_wgk", refs.WireGuard), Href: "/server/protocols/wireguard", LinkKey: "hubs.open_wgk"})
	}
	if len(refs.Bridges) > 0 {
		names := make([]string, len(refs.Bridges))
		for i, b := range refs.Bridges {
			names[i] = isolate(b.Device)
			if b.Tap {
				names[i] += " (TAP)"
			}
		}
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubs.orphans_bridges", len(refs.Bridges), strings.Join(names, ", ")), Href: "/bridges", LinkKey: "hubs.open_bridges"})
	}
	if len(refs.L3) > 0 {
		notes = append(notes, ConfirmNote{Text: s.l3OrphansText(r, refs.L3), Href: "/l3switches", LinkKey: "hubs.open_l3"})
	}
	if refs.IPsecDefault {
		if hasDefault && !strings.EqualFold(hub, "DEFAULT") {
			notes = append(notes, ConfirmNote{Text: s.text(r, "hubs.ipsec_default")})
		} else {
			notes = append(notes, ConfirmNote{Text: s.text(r, "hubs.ipsec_gone"), Href: "/server/protocols", LinkKey: "hubs.open_ipsec"})
		}
	}
	return notes
}

// hubsDelete deletes a Virtual Hub, always after a confirmation that counts
// what the deletion leaves behind.
func (s *Server) hubsDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/hubs") }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	name, ok1 := formValue(r.PostForm, "hub")
	confirmed, ok2 := formValue(r.PostForm, "confirm")
	if !ok1 || !ok2 || softether.CheckHubName(name) != nil {
		bad()
		return
	}
	if confirmed != "yes" {
		s.hubsDeleteConfirm(w, r, sess, name)
		return
	}
	unlock := s.objects.Lock(hubLock(name))
	defer unlock()
	d, method, gen, err := s.readHubs(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if d.Member {
		s.errorText(w, r, http.StatusConflict, "hubs.member", "/hubs")
		return
	}
	row := d.row(name)
	if row == nil {
		s.redirect(w, r, "/hubs?notice=hubs.already_deleted")
		return
	}
	// The Hub as the server spells it.
	name = row.Name
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteHub"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteHub(ctx, sess.Cred, rpcapi.DeleteHub{HubName: name})
		return err
	})
	s.audit(r, audit.Event{Action: "hub_deleted", Role: roleServerAdmin, Hub: name, Method: "DeleteHub", Result: outcome.Result()})
	if outcome == WriteOK {
		// The server leaves the Local Bridges of the Hub behind: delete them,
		// still under the lock of the Hub.
		loc := "/hubs?notice=hubs.deleted"
		left, err := s.deleteHubBridges(r, sess, name)
		switch {
		case err != nil:
			loc = "/hubs?notice=" + noticeBridgesUnknown
		case left > 0:
			loc = fmt.Sprintf("/hubs?notice=%s&n=%d", noticeBridgesLeft, left)
		}
		// Then its Virtual Layer 3 Switch interfaces, which the server leaves
		// behind too: after the bridges, still under the lock of the Hub.
		ifsLeft, stopped, err := s.deleteHubL3(r, sess, name)
		switch {
		case err != nil:
			loc += "&l3=hubs.deleted_l3_unknown"
		case ifsLeft > 0 && stopped > 0: // both facts, both notices
			loc += fmt.Sprintf("&l3=hubs.deleted_l3_left&l3n=%d&l3s=%s&l3sn=%d", ifsLeft, noticeL3Stopped, stopped)
		case ifsLeft > 0:
			loc += fmt.Sprintf("&l3=hubs.deleted_l3_left&l3n=%d", ifsLeft)
		case stopped > 0:
			loc += fmt.Sprintf("&l3=%s&l3n=%d", noticeL3Stopped, stopped)
		}
		s.redirect(w, r, loc)
		return
	}
	var api *rpc.APIError
	if outcome == WriteRefused && errors.As(err, &api) && api.Code == errHubNotFound {
		s.redirect(w, r, "/hubs?notice=hubs.already_deleted")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		display = s.hubsCurrent(r, sess, name)
	}
	s.renderWriteResult(w, r, sess, "DeleteHub", outcome, err, display)
}

// deleteHubBridges deletes the Local Bridges of a Hub just deleted, which the
// server leaves behind: one DeleteLocalBridge for every entry of the Hub, with
// the Hub and the adapter as the server spells them, each in the audit. The
// list is then read again; left is how many entries of the Hub are still
// there, because a deletion was refused or its outcome is unknown. Nothing is
// repeated. The caller holds the lock of the Hub; this takes the lock of the
// bridges after it. A server that cannot use Local Bridges has none: 0.
func (s *Server) deleteHubBridges(r *http.Request, sess *Session, hub string) (left int, err error) {
	unlock := s.objects.Lock(bridgesLock)
	defer unlock()
	// The Hub is gone: the cleanup does not follow the browser giving up.
	ctx := context.WithoutCancel(r.Context())
	entries, err := s.hubBridges(ctx, sess, hub)
	if err != nil {
		return 0, err
	}
	for _, b := range entries {
		in := rpcapi.LocalBridge{HubNameLB: b.HubNameLB, DeviceName: b.DeviceName, TapMode: b.TapMode}
		outcome, _ := s.execWrite(ctx, writeReq{R: r, Cred: sess.Cred, Method: "DeleteLocalBridge"}, func(ctx context.Context) error {
			_, err := s.d.API.DeleteLocalBridge(ctx, sess.Cred, in)
			return err
		})
		s.audit(r, audit.Event{Action: "bridge_deleted", Role: roleServerAdmin, Hub: b.HubNameLB, Object: b.DeviceName, Detail: bridgeDetail(b.TapMode), Method: "DeleteLocalBridge", Result: outcome.Result()})
		if outcome == WriteUncertain {
			break // the server may not answer: the list says what is left
		}
	}
	if len(entries) == 0 {
		return 0, nil
	}
	rest, err := s.hubBridges(ctx, sess, hub)
	return len(rest), err
}

// deleteHubL3 removes the Virtual Layer 3 Switch interfaces of a Hub just
// deleted, which the server leaves behind (spec 5.8), switch by switch with
// deleteSwitchIfs. After an uncertain call no other switch is touched: the
// server may not answer. The switches are then read again: left is how many
// interfaces of the Hub are still there, stopped how many of the switches
// that were started before are now stopped. The caller holds the lock of the
// Hub and no longer the lock of the bridges; this takes the lock of the
// switches after them. The calls do not follow the browser giving up: a
// switch stopped by the panel is always started again.
func (s *Server) deleteHubL3(r *http.Request, sess *Session, hub string) (left, stopped int, err error) {
	unlock := s.objects.Lock(l3Lock)
	defer unlock()
	ctx := context.WithoutCancel(r.Context())
	switches, err := s.readHubL3(ctx, sess, hub)
	if err != nil {
		return 0, 0, err
	}
	var started []string
	touched := false
	for _, sw := range switches {
		if len(sw.Ifs) == 0 {
			continue
		}
		touched = true
		if sw.Active {
			started = append(started, sw.Name)
		}
		if !s.deleteSwitchIfs(ctx, r, sess, sw) {
			break
		}
	}
	if !touched {
		return 0, 0, nil
	}
	rest, err := s.readHubL3(ctx, sess, hub)
	if err != nil {
		return 0, 0, err
	}
	for _, sw := range rest {
		left += len(sw.Ifs)
		if !sw.Active && slices.Contains(started, sw.Name) {
			stopped++
		}
	}
	return left, stopped, nil
}

// deleteSwitchIfs removes the interfaces of the switch sw on a Hub just
// deleted, with the rules of a change to a switch (spec 5.7): a started
// switch is stopped first (a refused Stop deletes nothing; an uncertain one
// goes on only if the switch reads as stopped), then one DelL3If goes for each
// interface, with the switch and the Hub as the server spells them, then the
// switch is started again, whatever the outcome of the deletions, if it was
// started and still has an interface. Every call is audited; nothing is
// repeated. sure is false after a call whose outcome is not known.
func (s *Server) deleteSwitchIfs(ctx context.Context, r *http.Request, sess *Session, sw hubL3Switch) (sure bool) {
	if sw.Active {
		if ok, outcome, _ := s.l3StopFor(ctx, r, sess, sw.Name); !ok {
			return outcome != WriteUncertain
		}
	}
	sure, remain := true, sw.Total
	for _, i := range sw.Ifs {
		in := rpcapi.L3If{Name: sw.Name, HubName: i.HubName, IpAddress: i.IpAddress, SubnetMask: i.SubnetMask}
		outcome, _ := s.execWrite(ctx, writeReq{R: r, Cred: sess.Cred, Method: "DelL3If"}, func(ctx context.Context) error {
			_, err := s.d.API.DelL3If(ctx, sess.Cred, in)
			return err
		})
		var addr string // rebuilt from the addresses, empty when they do not parse
		if p, ok := l3Prefix(i.IpAddress, i.SubnetMask); ok {
			addr = p.String()
		}
		s.audit(r, audit.Event{Action: "l3_interface_deleted", Role: roleServerAdmin, Object: sw.Name, Hub: i.HubName, Address: addr, Method: "DelL3If", Result: outcome.Result()})
		if outcome != WriteRefused {
			remain-- // when not known, as if applied
		}
		if outcome == WriteUncertain {
			sure = false
			break
		}
	}
	if !sw.Active {
		return sure
	}
	if !sure { // how many interfaces it has, as the server says
		if it, found, ok := s.l3Reread(ctx, sess, sw.Name); ok && found {
			remain = int(it.NumInterfaces)
		}
	}
	if remain > 0 {
		if outcome, _ := s.l3Restart(ctx, r, sess, sw.Name, true); outcome == WriteUncertain {
			sure = false
		}
	}
	return sure
}

// readHubL3 reads the Virtual Layer 3 Switches and their interfaces on the
// Hub, under one RPC gate hold.
func (s *Server) readHubL3(ctx context.Context, sess *Session, hub string) ([]hubL3Switch, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second) // as a write has
	defer cancel()
	var out []hubL3Switch
	_, err := s.withRPC(ctx, func(ctx context.Context) error {
		var err error
		out, err = s.hubL3(ctx, sess.Cred, hub)
		return err
	})
	return out, err
}

// hubBridges reads the Local Bridges of the Hub, as the server spells them. A
// server that cannot use them has none.
func (s *Server) hubBridges(ctx context.Context, sess *Session, hub string) ([]rpcapi.LocalBridge, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second) // as a write has
	defer cancel()
	var out []rpcapi.LocalBridge
	_, err := s.withRPC(ctx, func(ctx context.Context) error {
		list, err := s.d.API.EnumLocalBridge(ctx, sess.Cred)
		if err != nil {
			if isBridgesUnsupported(err) {
				return nil
			}
			return err
		}
		for _, b := range list.LocalBridgeList {
			if softether.SameBridgeName(b.HubNameLB, hub) {
				out = append(out, b)
			}
		}
		return nil
	})
	return out, err
}

// hubsDeleteConfirm asks for the confirmation of a deletion. The references
// are read here, outside the lock: they are an advisory count.
func (s *Server) hubsDeleteConfirm(w http.ResponseWriter, r *http.Request, sess *Session, name string) {
	d, method, gen, err := s.readHubs(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if d.Member {
		s.errorText(w, r, http.StatusConflict, "hubs.member", "/hubs")
		return
	}
	row := d.row(name)
	if row == nil {
		s.redirect(w, r, "/hubs?notice=hubs.already_deleted")
		return
	}
	name = row.Name
	s.confirm(w, r, ConfirmData{
		TitleKey: "hubs.delete_head", BodyKey: "hubs.confirm_delete", Args: []any{name},
		Action: "/hubs/delete", Fields: map[string]string{"hub": name}, Back: "/hubs", Danger: true,
		Notes: s.deleteNotes(r, sess, name, d.has("DEFAULT")),
	})
}
