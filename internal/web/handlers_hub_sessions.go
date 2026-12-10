// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The tabs of the sessions of a Virtual Hub: Sessions (spec 5.2), the
// sessions EnumSession lists and, for each, Disconnect; the MAC and IP tables
// (spec 5.5), with the safe deletion of one entry; and the disconnection of a
// session (spec 5.3), which the list and the page of the session post to.

// Admin Options that guard the session calls of a Virtual Hub Administrator.
const (
	noEnumSession       = "no_enum_session"
	noQuerySession      = "no_query_session"
	noDisconnectSession = "no_disconnect_session"
	noDeleteMacTable    = "no_delete_mactable"
	noDeleteIPTable     = "no_delete_iptable"
)

// errEntryNotFound is the answer to the deletion of a key the table does not
// hold.
const errEntryNotFound = 29 // ERR_OBJECT_NOT_FOUND

// hubSessionsNotices are the notices the pages of the sessions and of the MAC
// and IP tables show, by catalog key; the value tells whether the notice
// warns.
var hubSessionsNotices = map[string]bool{
	"hubsess.disconnected":    false,
	"hubsess.already_gone":    false,
	"hubsess.still_connected": true,
	"hubsess.unverified":      true,
	"hubsess.unverified_read": true,
	"hubtable.deleted":        false,
	"hubtable.already_gone":   false,
	"hubtable.changed":        true,
	"hubtable.ambiguous":      true,
	"hubtable.not_deleted":    true,
	"hubtable.others_gone":    true,
	"hubtable.relearnt":       true,
	"hubtable.unverified":     true,
}

// hubSessionsTabs are the tabs of the sessions of the Virtual Hub hub.
func hubSessionsTabs(hub string) []Tab {
	tabs := []Tab{
		{Path: "/hub/sessions", Key: "hubsess.tab_sessions"},
		{Path: "/hub/sessions/mac", Key: "hubsess.tab_mac"},
		{Path: "/hub/sessions/ip", Key: "hubsess.tab_ip"},
	}
	for i := range tabs {
		tabs[i].Href = hubURL(tabs[i].Path, hub)
	}
	return tabs
}

// sessionURL is the URL of the page of the session name of the Virtual Hub
// hub: both are query parameters, since a session name holds characters a
// path cannot.
func sessionURL(hub, name string) string {
	return "/hub/session?" + url.Values{"hub": {hub}, "name": {name}}.Encode()
}

// refreshURL is the page of the request again, with its query but for the
// notice: the Refresh button of the pages.
func refreshURL(r *http.Request) string {
	q := r.URL.Query()
	q.Del("notice")
	if len(q) == 0 {
		return r.URL.Path
	}
	return r.URL.Path + "?" + q.Encode()
}

// hubSessionsData is the model of the Sessions tab. EnumBlock is the Admin
// Option that keeps the Virtual Hub Administrator from the list ("" when
// nothing does): EnumSession is not called then. CanQuery tells whether the
// name of a session is a link to its page, which needs GetSessionStatus.
// DisconnectBlock is the Admin Option that keeps it from Disconnect ("" when
// nothing does), and SystemKinds the kinds of the sessions the server refuses
// to disconnect: the reasons are said once each, outside the table, and the
// buttons point to them. Refresh is the URL of the Refresh button.
type hubSessionsData struct {
	hubPage
	Rows            []hubSessionRow
	EnumBlock       string
	DisconnectBlock string
	SystemKinds     []sessionKind
	ShowServer      bool
	CanQuery        bool
	Refresh         string
}

// SessionURL is the URL of the page of the session.
func (d hubSessionsData) SessionURL(name string) string { return sessionURL(d.Hub, name) }

// Cols is the number of columns of the table.
func (d hubSessionsData) Cols() int {
	if d.ShowServer {
		return 10
	}
	return 9
}

// hubSessions is the Sessions tab.
func (s *Server) hubSessions(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubSessionsData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Tabs = hubSessionsTabs(d.Hub)
	d.Refresh = refreshURL(r)
	d.CanQuery = !d.Opts.blocks(sess, noQuerySession)
	d.DisconnectBlock = disconnectBlock(sess, d.Opts, kindUser, false).Opt
	if d.Opts.blocks(sess, noEnumSession) {
		d.EnumBlock = noEnumSession
	} else {
		var list rpcapi.EnumSession
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			var err error
			list, err = s.d.API.EnumSession(ctx, sess.Cred, rpcapi.EnumSession{HubName: d.Hub})
			return err
		})
		if s.hubReadErr(w, r, sess, "EnumSession", gen, err) {
			return
		}
		d.Rows = sessionRows(list.SessionList, sess, d.Opts)
		d.ShowServer = anyRemote(d.Rows)
		d.SystemKinds = systemKindsOf(d.Rows)
	}
	s.noticeIn(r, &d.hubPage, hubSessionsNotices)
	s.rnd.Page(w, r, "hub_sessions", d)
}

// tableSpec is what the pages and the deletion of one table need.
type tableSpec struct {
	page, path   string // template, URL of the tab
	deleteMethod string
	option       string // the Admin Option that guards deleteMethod
	action       string // audit action of a deletion
	enumMethod   string
}

var tableSpecs = map[tableKind]tableSpec{
	tableMAC: {"hub_mac_table", "/hub/sessions/mac", "DeleteMacTable", noDeleteMacTable, "hub_mac_deleted", "EnumMacTable"},
	tableIP:  {"hub_ip_table", "/hub/sessions/ip", "DeleteIpTable", noDeleteIPTable, "hub_ip_deleted", "EnumIpTable"},
}

func (t tableKind) spec() tableSpec { return tableSpecs[t] }

// IsMAC reports whether the table is the MAC table.
func (t tableKind) IsMAC() bool { return t == tableMAC }

// deleteBlock is why sess cannot delete the entries of table t, "" when it
// can: the Admin Option of the Virtual Hub Administrator.
func deleteBlock(sess *Session, opts hubOpts, t tableKind) blockReason {
	if opt := t.spec().option; opts.blocks(sess, opt) {
		return blockReason{Key: "hub.blocked_by", Opt: opt}
	}
	return blockReason{}
}

// hubTableData is the model of the MAC and IP tabs. CanQuery tells whether
// the session of an entry is a link to its page. DeleteBlock is why Delete is
// off on every row. Refresh is the URL of the Refresh button.
type hubTableData struct {
	hubPage
	Table                          tableKind
	Rows                           []hubTableRow
	ShowServer, ShowVLAN, CanQuery bool
	DeleteBlock                    blockReason
	Refresh                        string
}

// TableRows is what the partial hub-table-rows shows of the page.
func (d hubTableData) TableRows() hubTableView {
	empty := "hubtable.empty_ip"
	if d.Table.IsMAC() {
		empty = "hubtable.empty_mac"
	}
	return hubTableView{Table: d.Table, Hub: d.Hub, Rows: d.Rows, CanQuery: d.CanQuery, ShowServer: d.ShowServer, ShowVLAN: d.ShowVLAN, DeleteBlock: d.DeleteBlock, EmptyKey: empty}
}

// hubTableView is the data of the partial hub-table-rows (_hub_table_rows.html),
// the table of MAC or IP entries the tabs and the page of a session share.
// BackSession, when not "", is the session whose page the Delete forms lead
// back to. EmptyKey is the catalog key of what the table says when it has no
// row: the page of a session speaks of the session, not of the Hub's table.
// The reason Delete is off is not in the cells: the Admin Option is said above
// the table by the page (DeleteBlock), and the key that repeats in a note
// under it, which the partial adds (AnyAmbiguous).
type hubTableView struct {
	Table                          tableKind
	Hub                            string
	Rows                           []hubTableRow
	CanQuery, ShowServer, ShowVLAN bool
	DeleteBlock                    blockReason
	BackSession                    string
	EmptyKey                       string
}

// SessionURL is the URL of the page of the session.
func (v hubTableView) SessionURL(name string) string { return sessionURL(v.Hub, name) }

// DeleteAction is where the Delete forms post.
func (v hubTableView) DeleteAction() string { return v.Table.spec().path + "/delete" }

// AnyAmbiguous tells that some entry cannot be deleted because of its key,
// and nothing else keeps Delete off: the note under the table explains it.
func (v hubTableView) AnyAmbiguous() bool {
	return v.DeleteBlock.Key == "" && slices.ContainsFunc(v.Rows, func(row hubTableRow) bool { return !row.Deletable })
}

// Cols is the number of columns of the table.
func (v hubTableView) Cols() int {
	n := 5 // the entry, the session, Created, Updated, Actions
	if v.ShowVLAN {
		n++
	}
	if !v.Table.IsMAC() { // Assigned by DHCP
		n++
	}
	if v.ShowServer {
		n++
	}
	return n
}

// TableView is a copy of v whose Data is t: the partial hub-table-rows gets
// the CSRF token and the catalog of the page with its own data.
func (v View) TableView(t hubTableView) View {
	v.Data = t
	return v
}

// readTable reads table t of the Virtual Hub hub into its rows. It is one
// call, for withRPC or reconcile.
func (s *Server) readTable(ctx context.Context, cred rpc.Credential, hub string, t tableKind) ([]hubTableRow, error) {
	if t == tableMAC {
		list, err := s.d.API.EnumMacTable(ctx, cred, rpcapi.EnumMacTable{HubName: hub})
		return macRows(list.MacTable), err
	}
	list, err := s.d.API.EnumIpTable(ctx, cred, rpcapi.EnumIpTable{HubName: hub})
	return ipRows(list.IpTable), err
}

// hubMacTable is the MAC table tab.
func (s *Server) hubMacTable(w http.ResponseWriter, r *http.Request) { s.hubTablePage(w, r, tableMAC) }

// hubIPTable is the IP table tab.
func (s *Server) hubIPTable(w http.ResponseWriter, r *http.Request) { s.hubTablePage(w, r, tableIP) }

// hubTablePage is the tab of table t. No Admin Option closes the listings.
func (s *Server) hubTablePage(w http.ResponseWriter, r *http.Request, t tableKind) {
	sess, _ := SessionFrom(r.Context())
	d := hubTableData{Table: t}
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Tabs = hubSessionsTabs(d.Hub)
	d.Refresh = refreshURL(r)
	d.CanQuery = !d.Opts.blocks(sess, noQuerySession)
	d.DeleteBlock = deleteBlock(sess, d.Opts, t)
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		d.Rows, err = s.readTable(ctx, sess.Cred, d.Hub, t)
		return err
	})
	if s.hubReadErr(w, r, sess, t.spec().enumMethod, gen, err) {
		return
	}
	for _, row := range d.Rows {
		d.ShowServer = d.ShowServer || row.Remote
		d.ShowVLAN = d.ShowVLAN || (t == tableMAC && row.VLAN != 0)
	}
	s.noticeIn(r, &d.hubPage, hubSessionsNotices)
	s.rnd.Page(w, r, t.spec().page, d)
}

// tableEntryForm is the entry a Delete form names: its key, address and
// session as the page showed them, and where to go back (back "" the tab,
// "session" the page of the session). ok is false for a form that is not one:
// a field missing or repeated, a key that is not a uint32, another back.
func tableEntryForm(form url.Values) (key uint32, addr, session string, toSession, ok bool) {
	var v [4]string
	for i, name := range []string{"key", "addr", "session", "back"} {
		if v[i], ok = formValue(form, name); !ok {
			return 0, "", "", false, false
		}
	}
	k, err := strconv.ParseUint(v[0], 10, 32)
	if err != nil || v[1] == "" || v[2] == "" || (v[3] != "" && v[3] != "session") {
		return 0, "", "", false, false
	}
	return uint32(k), v[1], v[2], v[3] == "session", true
}

// hubTableDelete deletes one entry of table t, and only that one (spec 5.5):
// under the lock of the Hub, a fresh read must find the entry the form names
// (key, address and session) and a deletion by its key must reach it alone;
// after the server's OK a second read checks that the entry is gone and that
// the others with its key are still there. No confirmation: the server learns
// the entries again from the traffic.
func (s *Server) hubTableDelete(t tableKind) http.HandlerFunc {
	spec := t.spec()
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := SessionFrom(r.Context())
		key, addr, session, toSession, ok := tableEntryForm(r.PostForm)
		if !ok {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
		unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
		defer unlock()
		var d hubPage
		if !s.openHubPage(w, r, sess, &d) {
			return
		}
		if d.Opts.blocks(sess, spec.option) {
			s.hubDenied(w, r, spec.option)
			return
		}
		back := hubURL(spec.path, d.Hub)
		if toSession {
			back = sessionURL(d.Hub, session)
		}
		var before []hubTableRow
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			var err error
			before, err = s.readTable(ctx, sess.Cred, d.Hub, t)
			return err
		})
		if s.hubReadErr(w, r, sess, spec.enumMethod, gen, err) {
			return
		}
		switch findTableTarget(before, key, addr, session) {
		case targetGone:
			s.redirect(w, r, withNotice(back, "hubtable.changed"))
			return
		case targetAmbiguous:
			s.d.Audit.Slog().Info("table entry not deleted: ambiguous key", "hub", d.Hub, "method", spec.deleteMethod, "key", key)
			s.redirect(w, r, withNotice(back, "hubtable.ambiguous"))
			return
		}
		outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: spec.deleteMethod}, func(ctx context.Context) error {
			in := rpcapi.DeleteTable{HubName: d.Hub, Key: key}
			var err error
			if t == tableMAC {
				_, err = s.d.API.DeleteMacTable(ctx, sess.Cred, in)
			} else {
				_, err = s.d.API.DeleteIpTable(ctx, sess.Cred, in)
			}
			return err
		})
		s.audit(r, audit.Event{Action: spec.action, Role: roleOf(sess), Hub: d.Hub, Object: addr, Method: spec.deleteMethod, Result: outcome.Result()})
		switch outcome {
		case WriteOK:
			// The server answers OK for an entry it did not delete (a
			// Cluster Controller), and an entry may have taken the first
			// place since the read: the outcome is what the table says.
			var after []hubTableRow
			gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
				var err error
				after, err = s.readTable(ctx, sess.Cred, d.Hub, t)
				return err
			})
			if err != nil {
				// The request went through, and the audit says so: a page of
				// errors would say the opposite. The tab shows the table.
				s.observe(gen, err)
				s.redirect(w, r, withNotice(back, "hubtable.unverified"))
				return
			}
			notice := "hubtable.deleted"
			switch tableDeleteResult(before, after, key, addr, session) {
			case deleteStays:
				notice = "hubtable.not_deleted"
			case deleteOthersGone:
				notice = "hubtable.others_gone"
			case deleteRelearnt:
				notice = "hubtable.relearnt"
			}
			s.redirect(w, r, withNotice(back, notice))
		case WriteUncertain:
			s.renderWriteResult(w, r, sess, spec.deleteMethod, outcome, err, s.tableCurrent(r, sess, d.Hub, t, key, addr, session))
		default:
			var api *rpc.APIError
			if errors.As(err, &api) && api.Code == errEntryNotFound { // deleted meanwhile
				s.redirect(w, r, withNotice(back, "hubtable.already_gone"))
				return
			}
			if s.hubGone(w, r, sess, err) {
				return
			}
			s.hubWriteFailed(w, r, sess, spec.deleteMethod, outcome, err, nil, spec.option)
		}
	}
}

// tableCurrent is what a read of table t says of the entry of key, addr and
// session after an uncertain deletion; nil when it could not be read.
func (s *Server) tableCurrent(r *http.Request, sess *Session, hub string, t tableKind, key uint32, addr, session string) *WriteDisplay {
	var rows []hubTableRow
	if !s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		rows, err = s.readTable(ctx, sess.Cred, hub, t)
		return err
	}) {
		return nil
	}
	if findTableTarget(rows, key, addr, session) != targetGone {
		return &WriteDisplay{Text: s.text(r, "hubtable.current_present", addr)}
	}
	return &WriteDisplay{Text: s.text(r, "hubtable.current_absent", addr)}
}

// sessionPresence is what a read says of a session.
type sessionPresence int

const (
	sessionPresent sessionPresence = iota
	sessionAbsent
	sessionUnknown // no read the Admin Options leave open
)

// sessionPresenceOf says whether the session name of the Virtual Hub hub is
// there: from EnumSession, or, when no_enum_session keeps sess from it, from
// GetSessionStatus (29 is a session that is gone), or, when no_query_session
// closes that too, not at all (sessionUnknown, no call). It is one call or
// none, for withRPC or reconcile.
func (s *Server) sessionPresenceOf(ctx context.Context, cred rpc.Credential, opts hubOpts, sess *Session, hub, name string) (sessionPresence, error) {
	switch {
	case !opts.blocks(sess, noEnumSession):
		list, err := s.d.API.EnumSession(ctx, cred, rpcapi.EnumSession{HubName: hub})
		if err != nil {
			return sessionUnknown, err
		}
		for _, it := range list.SessionList {
			if it.Name == name {
				return sessionPresent, nil
			}
		}
		return sessionAbsent, nil
	case !opts.blocks(sess, noQuerySession):
		_, err := s.d.API.GetSessionStatus(ctx, cred, rpcapi.SessionStatus{HubName: hub, Name: name})
		var api *rpc.APIError
		switch {
		case errors.As(err, &api) && api.Code == errEntryNotFound:
			return sessionAbsent, nil
		case err != nil:
			return sessionUnknown, err
		}
		return sessionPresent, nil
	}
	return sessionUnknown, nil
}

// sessionBrief is what the confirmation of a disconnection says of the
// session: user and origin, "" for what no read gave. Kind is the type, known
// only from EnumSession.
type sessionBrief struct {
	User, Origin string
	Kind         sessionKind
	KindKnown    bool
}

// originText is the address of the client and its host name, as one text.
func originText(ip, host string) string {
	switch {
	case ip == "":
		return host
	case host == "" || host == ip:
		return ip
	}
	return ip + " (" + host + ")"
}

// disconnectForm is the form of the disconnection: the name of the session,
// whether it is confirmed and whether it comes from the page of the session
// (Cancel leads back there). ok is false for a form that is not one.
func disconnectForm(form url.Values) (name string, confirmed, fromSession, ok bool) {
	name, ok1 := formValue(form, "name")
	confirm, ok2 := formValue(form, "confirm")
	from, ok3 := formValue(form, "from")
	name = strings.TrimSpace(name)
	if !ok1 || !ok2 || !ok3 || name == "" || len(name) > maxSessionName ||
		(confirm != "" && confirm != "yes") || (from != "" && from != "session") {
		return "", false, false, false
	}
	return name, confirm == "yes", from == "session", true
}

// hubSessionDisconnect disconnects a session (spec 5.3). Under the lock of
// the Hub a read finds the session (gone: nothing to do) and says what it is
// for the confirmation; a system session is refused here, with its reason.
// After the server's OK a read tells whether the session is gone: from the
// list, from its status, or not at all when the Admin Options close both.
func (s *Server) hubSessionDisconnect(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	name, confirmed, fromSession, ok := disconnectForm(r.PostForm)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubPage
	if !s.openHubPage(w, r, sess, &d) {
		return
	}
	if d.Opts.blocks(sess, noDisconnectSession) {
		s.hubDenied(w, r, noDisconnectSession)
		return
	}
	list := hubURL("/hub/sessions", d.Hub)
	back, from := list, ""
	if fromSession {
		back, from = sessionURL(d.Hub, name), "session"
	}
	var (
		brief  sessionBrief
		gone   bool
		method = "EnumSession"
	)
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		switch {
		case !d.Opts.blocks(sess, noEnumSession):
			sessions, err := s.d.API.EnumSession(ctx, sess.Cred, rpcapi.EnumSession{HubName: d.Hub})
			if err != nil {
				return err
			}
			i := slices.IndexFunc(sessions.SessionList, func(it rpcapi.EnumSessionItem) bool { return it.Name == name })
			if i < 0 {
				gone = true
				return nil
			}
			it := sessions.SessionList[i]
			brief = sessionBrief{User: it.Username, Origin: originText(sessionIP(it.ClientIP), it.Hostname), Kind: sessionKindOf(it), KindKnown: true}
		case !d.Opts.blocks(sess, noQuerySession):
			method = "GetSessionStatus"
			st, err := s.d.API.GetSessionStatus(ctx, sess.Cred, rpcapi.SessionStatus{HubName: d.Hub, Name: name})
			var api *rpc.APIError
			if errors.As(err, &api) && api.Code == errEntryNotFound {
				gone = true
				return nil
			} else if err != nil {
				return err
			}
			brief = sessionBrief{User: st.Username, Origin: originText(sessionIP(st.Client_Ip_Address), st.SessionStatus_ClientHostName)}
		}
		return nil
	})
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return
	}
	if gone {
		s.redirect(w, r, withNotice(list, "hubsess.already_gone"))
		return
	}
	if block := disconnectBlock(sess, d.Opts, brief.Kind, brief.KindKnown); block.Key != "" {
		s.errorText(w, r, http.StatusConflict, block.Key, list)
		return
	}
	if !confirmed {
		notes := make([]ConfirmNote, 0, 3)
		if brief.User != "" {
			notes = append(notes, ConfirmNote{Text: s.text(r, "hubsess.confirm_user", isolate(brief.User))})
		}
		if brief.Origin != "" {
			notes = append(notes, ConfirmNote{Text: s.text(r, "hubsess.confirm_origin", isolate(brief.Origin))})
		}
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubsess.reconnect_note")})
		s.confirm(w, r, ConfirmData{
			TitleKey: "hubsess.disconnect_head", BodyKey: "hubsess.confirm_disconnect", Args: []any{isolate(name)},
			Action: "/hub/sessions/disconnect", Fields: map[string]string{"hub": d.Hub, "name": name, "from": from},
			Back: back, Danger: true, Notes: notes,
		})
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteSession"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteSession(ctx, sess.Cred, rpcapi.DeleteSession{HubName: d.Hub, Name: name})
		return err
	})
	s.audit(r, audit.Event{Action: "hub_session_disconnected", Role: roleOf(sess), Hub: d.Hub, Object: name, Method: "DeleteSession", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		// The server accepted: what a read says is the outcome. A read that
		// fails is no reason for an error page, the request went through.
		seen := sessionUnknown
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			var err error
			seen, err = s.sessionPresenceOf(ctx, sess.Cred, d.Opts, sess, d.Hub, name)
			return err
		})
		// unverified is the Admin Options closing both reads, unverified_read
		// a read that failed.
		notice := "hubsess.unverified"
		switch {
		case err != nil:
			s.observe(gen, err)
			notice = "hubsess.unverified_read"
		case seen == sessionAbsent:
			notice = "hubsess.disconnected"
		case seen == sessionPresent:
			notice = "hubsess.still_connected"
		}
		s.redirect(w, r, withNotice(list, notice))
	case WriteUncertain:
		var display *WriteDisplay
		seen := sessionUnknown
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			var err error
			seen, err = s.sessionPresenceOf(ctx, sess.Cred, d.Opts, sess, d.Hub, name)
			return err
		}) {
			switch seen {
			case sessionPresent:
				display = &WriteDisplay{Text: s.text(r, "hubsess.current_present", name)}
			case sessionAbsent:
				display = &WriteDisplay{Text: s.text(r, "hubsess.current_absent", name)}
			}
		}
		s.renderWriteResult(w, r, sess, "DeleteSession", outcome, err, display)
	default:
		var api *rpc.APIError
		if errors.As(err, &api) && api.Code == errEntryNotFound { // disconnected meanwhile
			s.redirect(w, r, withNotice(list, "hubsess.already_gone"))
			return
		}
		if s.hubGone(w, r, sess, err) {
			return
		}
		s.hubWriteFailed(w, r, sess, "DeleteSession", outcome, err, nil, noDisconnectSession)
	}
}
