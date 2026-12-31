// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"cmp"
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
)

// The TCP/IP connections of the server (the "Show List of TCP/IP Connections"
// of the VPN Server Manager): the list, the details of one and its
// disconnection. They are the server administrator's alone, as the three
// calls are (EnumConnection, GetConnectionInfo, DisconnectConnection).
//
// Every JSON-RPC call of the panel is a connection of the list too. The ones
// the RPC client knows as its own (rpc.Client.OwnConn) are labelled and
// cannot be disconnected: cutting a call in progress would leave its outcome
// uncertain. Where the server sees the panel under another address (a port
// forward) they are not told apart from the Management RPC connections of
// others, and go away by themselves.

// connectionsPath is the page of the list.
const connectionsPath = "/server/connections"

// maxConnectionName is the longest name of a connection the pages take, in
// bytes.
const maxConnectionName = 255

// connectionsLock is the object lock of the disconnections.
const connectionsLock = "server-connections"

// After the server's OK the list is read again until the connection is gone,
// connVerifyReads times at most, connVerifyWait apart: the server answers
// before the connection has ended, and lists it for a moment more.
const (
	connVerifyReads = 5
	connVerifyWait  = 200 * time.Millisecond
)

// connTypeOther is the type of a connection of a protocol the server has no
// type of its own for.
const connTypeOther rpcapi.ConnectionType = 0xffffffff

// connNotices are the notices of the list, by catalog key; the value tells
// whether the notice warns.
var connNotices = map[string]bool{
	"conn.disconnected": false,
	"conn.already_gone": false,
	"conn.gone":         true,
	"conn.still_listed": true,
	"conn.unverified":   true,
}

// connTypeKey is the catalog key of the name of connection type t, "" for a
// type the panel does not know.
func connTypeKey(t rpcapi.ConnectionType) string {
	switch {
	case t <= rpcapi.ConnectionTypeOpenVPN:
		return "conn.type_" + strconv.FormatUint(uint64(t), 10)
	case t == connTypeOther:
		return "conn.type_other"
	}
	return ""
}

// connTypeText is the name of connection type t as tr translates it; a type
// the panel does not know is shown with its number.
func connTypeText(tr func(key string, args ...any) string, t rpcapi.ConnectionType) string {
	if key := connTypeKey(t); key != "" {
		return tr(key)
	}
	return tr("conn.type_unknown", uint32(t))
}

// ConnType is the name of connection type t.
func (v View) ConnType(t rpcapi.ConnectionType) string { return connTypeText(v.T, t) }

// versionText is a SoftEther version number as its programs show it: 502 is
// 5.02.
func versionText(ver uint32) string { return fmt.Sprintf("%d.%02d", ver/100, ver%100) }

// connectionURL is the URL of the page of the connection name.
func connectionURL(name string) string {
	return connectionsPath + "/info?" + url.Values{"name": {name}}.Encode()
}

// connRow is a connection of the list. IP is "" for the address the server
// gives to a peer it has no IPv4 address of (0.0.0.0, an IPv6 peer); Host is
// "" when it says nothing more than IP. Own tells that the connection is one
// of the panel's own.
type connRow struct {
	Name, IP, Host string
	Port           uint32
	Started        time.Time
	Type           rpcapi.ConnectionType
	Own            bool
}

// URL is the URL of the page of the connection.
func (c connRow) URL() string { return connectionURL(c.Name) }

// connRows makes the rows of the list: by start, then by name, the shorter
// name first (CID-9 before CID-10).
func (s *Server) connRows(items []rpcapi.EnumConnectionItem) []connRow {
	rows := make([]connRow, 0, len(items))
	for _, it := range items {
		row := connRow{Name: it.Name, IP: sessionIP(it.Ip), Host: it.Hostname, Port: it.Port,
			Started: realTime(it.ConnectedTime), Type: it.Type, Own: s.d.Client.OwnConn(it.Ip, it.Port)}
		if row.Host == row.IP {
			row.Host = ""
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b connRow) int {
		return cmp.Or(a.Started.Compare(b.Started), cmp.Compare(len(a.Name), len(b.Name)), strings.Compare(a.Name, b.Name))
	})
	return rows
}

// connectionsData is the model of the list. Refresh is the URL of the Refresh
// button.
type connectionsData struct {
	Rows       []connRow
	Notice     string
	NoticeWarn bool
	Refresh    string
}

// connections is the list of the connections.
func (s *Server) connections(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d := connectionsData{Refresh: refreshURL(r)}
	var list rpcapi.EnumConnection
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		list, err = s.d.API.EnumConnection(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, "EnumConnection", gen, err)
		return
	}
	d.Rows = s.connRows(list.ConnectionList)
	if key := r.URL.Query().Get("notice"); key != "" {
		if warn, ok := connNotices[key]; ok {
			d.Notice, d.NoticeWarn = s.text(r, key), warn
		}
	}
	s.rnd.Page(w, r, "connections", d)
}

// connectionData is the model of the page of a connection. Info is what
// GetConnectionInfo answered; IP and Started are its address and start as the
// page shows them. ShowClient tells that the server has the name or the
// version of the program at the other end: it has none while a connection is
// not yet one of a VPN protocol.
type connectionData struct {
	Info       rpcapi.ConnectionInfo
	IP         string
	Started    time.Time
	Own        bool
	ShowClient bool
	Refresh    string
}

// ServerVersion and ClientVersion are the versions of the two ends, "" when
// the server has none.
func (d connectionData) ServerVersion() string { return versionOrNone(d.Info.ServerVer) }
func (d connectionData) ClientVersion() string { return versionOrNone(d.Info.ClientVer) }

func versionOrNone(ver uint32) string {
	if ver == 0 {
		return ""
	}
	return versionText(ver)
}

// connectionInfo is the page of one connection.
func (s *Server) connectionInfo(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	name, ok := formValue(r.URL.Query(), "name")
	if !ok || name == "" || len(name) > maxConnectionName {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", connectionsPath)
		return
	}
	var (
		info rpcapi.ConnectionInfo
		gone bool
	)
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		info, err = s.d.API.GetConnectionInfo(ctx, sess.Cred, rpcapi.ConnectionInfo{Name: name})
		var api *rpc.APIError
		if errors.As(err, &api) && api.Code == errEntryNotFound {
			gone = true
			return nil
		}
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, "GetConnectionInfo", gen, err)
		return
	}
	if gone {
		s.redirect(w, r, withNotice(connectionsPath, "conn.gone"))
		return
	}
	// The name is the one asked for: the page and its form never show another.
	info.Name = name
	s.rnd.Page(w, r, "connection", connectionData{
		Info: info, IP: sessionIP(info.Ip), Started: realTime(info.ConnectedTime),
		Own:        s.d.Client.OwnConn(info.Ip, info.Port),
		ShowClient: info.ClientStr != "" || info.ClientVer != 0,
		Refresh:    refreshURL(r),
	})
}

// connDisconnectForm is the form of the disconnection: the name of the
// connection, whether it is confirmed and whether it comes from the page of
// the connection (Cancel leads back there). ok is false for a form that is
// not one of the panel's.
func connDisconnectForm(form url.Values) (name string, confirmed, fromInfo, ok bool) {
	name, ok1 := formValue(form, "name")
	confirm, ok2 := formValue(form, "confirm")
	from, ok3 := formValue(form, "from")
	if !ok1 || !ok2 || !ok3 || name == "" || len(name) > maxConnectionName ||
		(confirm != "" && confirm != "yes") || (from != "" && from != "info") {
		return "", false, false, false
	}
	return name, confirm == "yes", from == "info", true
}

// connPresent reads the list and says whether the connection name is in it.
// It is one call, for withRPC or reconcile.
func (s *Server) connPresent(ctx context.Context, cred rpc.Credential, name string) (bool, error) {
	list, err := s.d.API.EnumConnection(ctx, cred)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(list.ConnectionList, func(it rpcapi.EnumConnectionItem) bool { return it.Name == name }), nil
}

// connDisconnectNote is the catalog key of what the confirmation says the
// disconnection of a connection of type t does.
func connDisconnectNote(t rpcapi.ConnectionType) string {
	switch t {
	case rpcapi.ConnectionTypeAdminRpc:
		return "conn.note_admin_rpc"
	case rpcapi.ConnectionTypeFarmRpc:
		return "conn.note_farm_rpc"
	}
	return "conn.note_reconnect"
}

// connectionDisconnect disconnects a connection. Under the lock of the
// connections a read finds it (gone: nothing to do) and says what it is for
// the confirmation; one of the panel's own is refused. The write changes
// nothing of the configuration, so no Flush follows it. After the server's OK
// the list tells whether the connection is gone.
func (s *Server) connectionDisconnect(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", connectionsPath)
		return
	}
	name, confirmed, fromInfo, ok := connDisconnectForm(r.PostForm)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", connectionsPath)
		return
	}
	unlock := s.objects.Lock(connectionsLock)
	defer unlock()
	back, from := connectionsPath, ""
	if fromInfo {
		back, from = connectionURL(name), "info"
	}
	var list rpcapi.EnumConnection
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		list, err = s.d.API.EnumConnection(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, "EnumConnection", gen, err)
		return
	}
	i := slices.IndexFunc(list.ConnectionList, func(it rpcapi.EnumConnectionItem) bool { return it.Name == name })
	if i < 0 {
		s.redirect(w, r, withNotice(connectionsPath, "conn.already_gone"))
		return
	}
	it := list.ConnectionList[i]
	if s.d.Client.OwnConn(it.Ip, it.Port) {
		s.errorText(w, r, http.StatusConflict, "conn.own_refused", connectionsPath)
		return
	}
	if !confirmed {
		tr := func(key string, args ...any) string { return s.text(r, key, args...) }
		origin := originText(sessionIP(it.Ip), it.Hostname)
		if origin == "" {
			origin = it.Ip
		}
		s.confirm(w, r, ConfirmData{
			TitleKey: "conn.disconnect_head", Args: []any{isolate(name)},
			Action: connectionsPath + "/disconnect", Fields: map[string]string{"name": name, "from": from},
			Back: back, Danger: true,
			Notes: []ConfirmNote{
				{Text: s.text(r, "conn.confirm_origin", isolate(origin), it.Port)},
				{Text: s.text(r, "conn.confirm_type", connTypeText(tr, it.Type))},
				{Text: s.text(r, connDisconnectNote(it.Type))},
			},
		})
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DisconnectConnection", NoFlush: true}, func(ctx context.Context) error {
		_, err := s.d.API.DisconnectConnection(ctx, sess.Cred, rpcapi.DisconnectConnection{Name: name})
		return err
	})
	s.audit(r, audit.Event{Action: "connection_disconnected", Role: roleServerAdmin, Object: name, Method: "DisconnectConnection", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, withNotice(connectionsPath, s.connVerifyGone(r, sess, name)))
	case WriteUncertain:
		var display *WriteDisplay
		present := false
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			var err error
			present, err = s.connPresent(ctx, sess.Cred, name)
			return err
		}) {
			key := "conn.current_absent"
			if present {
				key = "conn.current_present"
			}
			display = &WriteDisplay{Text: s.text(r, key, name)}
		}
		s.renderWriteResult(w, r, sess, "DisconnectConnection", outcome, err, display)
	default:
		var api *rpc.APIError
		if errors.As(err, &api) && api.Code == errEntryNotFound { // ended meanwhile
			s.redirect(w, r, withNotice(connectionsPath, "conn.already_gone"))
			return
		}
		s.renderWriteResult(w, r, sess, "DisconnectConnection", outcome, err, nil)
	}
}

// connVerifyGone reads the list after the server accepted the disconnection
// of the connection name, until the connection is gone, and answers the
// notice that says how it went: disconnected, still in the list after the
// last read, or not checked, when a read fails (the request went through: a
// page of errors would say the opposite).
func (s *Server) connVerifyGone(r *http.Request, sess *Session, name string) string {
	for i := 0; ; i++ {
		present := false
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			var err error
			present, err = s.connPresent(ctx, sess.Cred, name)
			return err
		})
		switch {
		case err != nil:
			s.observe(gen, err)
			return "conn.unverified"
		case !present:
			return "conn.disconnected"
		case i == connVerifyReads-1:
			return "conn.still_listed"
		}
		select {
		case <-time.After(connVerifyWait):
		case <-r.Context().Done(): // the browser is gone: the next read would fail
			return "conn.unverified"
		}
	}
}
