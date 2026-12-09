// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The page of one session of a Virtual Hub (spec 5.4): its whole status, its
// own entries of the MAC and IP tables and Disconnect.

// maxSessionName is the longest name of a session the page takes, in bytes.
const maxSessionName = 255

// hubSessionData is the model of the page of a session. St is the status
// GetSessionStatus answered, with SessionKey zeroed (no page ever shows it).
// Kind is the type from EnumSession, KindKnown false when no_enum_session
// keeps the Virtual Hub Administrator from it. QueryBlock tells that
// no_query_session keeps it from the status: St is empty then. Macs and IPs
// are the entries of this session, Deletable as of the whole table; MacBlock
// and IPBlock are why Delete is off on all of them. Refresh is the URL of the
// Refresh button.
type hubSessionData struct {
	hubPage
	Name          string
	St            rpcapi.SessionStatus
	Kind          sessionKind
	KindKnown     bool
	Block         blockReason
	Macs, IPs     []hubTableRow
	ShowClientVer bool
	UniqueID      string
	MacBlock      blockReason
	IPBlock       blockReason
	QueryBlock    bool

	MacVLAN, MacServer bool
	IPServer           bool
	Refresh            string
}

// clientVersionOK reports whether the version and build a client sent are
// plausible: SoftEther fills them with garbage for the sessions that come in
// from a Cascade Connection of another server (spec 3.7).
func clientVersionOK(ver, build uint32) bool {
	return ver <= 9999 && build <= 99999 && (ver != 0 || build != 0)
}

// YesNo is the text of a flag.
func (v View) YesNo(b bool) string {
	if b {
		return v.T("hubsess.yes")
	}
	return v.T("hubsess.no")
}

// ClientIP is the address of the client as the page shows it: none for the
// sessions that have none.
func (d hubSessionData) ClientIP() string { return sessionIP(d.St.Client_Ip_Address) }

// ShowRealUser reports whether the user the session authenticated as differs
// from the one it runs as.
func (d hubSessionData) ShowRealUser() bool {
	return d.St.RealUsername != "" && d.St.RealUsername != d.St.Username
}

// SentText, RecvText, SentRealText and RecvRealText are the traffic in binary
// units, with and without compression.
func (d hubSessionData) SentText() string     { return byteSize(d.St.TotalSendSize) }
func (d hubSessionData) RecvText() string     { return byteSize(d.St.TotalRecvSize) }
func (d hubSessionData) SentRealText() string { return byteSize(d.St.TotalSendSizeReal) }
func (d hubSessionData) RecvRealText() string { return byteSize(d.St.TotalRecvSizeReal) }

// Started and Established are the times of the connection, zero when the
// server has none.
func (d hubSessionData) Started() time.Time { return realTime(d.St.StartTime) }
func (d hubSessionData) Established() time.Time {
	return realTime(d.St.CurrentConnectionEstablishTime)
}

// QueryOpt is the Admin Option that closes the status of the session.
func (d hubSessionData) QueryOpt() string { return noQuerySession }

// ListURL is the URL of the Sessions tab.
func (d hubSessionData) ListURL() string { return hubURL("/hub/sessions", d.Hub) }

// MacView and IPView are what the partial hub-table-rows shows of the entries
// of the session. The session of an entry is not a link: it is this page.
func (d hubSessionData) MacView() hubTableView {
	return hubTableView{Table: tableMAC, Hub: d.Hub, Rows: d.Macs, ShowServer: d.MacServer, ShowVLAN: d.MacVLAN, DeleteBlock: d.MacBlock, BackSession: d.Name, EmptyKey: "hubsess.no_mac"}
}

func (d hubSessionData) IPView() hubTableView {
	return hubTableView{Table: tableIP, Hub: d.Hub, Rows: d.IPs, ShowServer: d.IPServer, DeleteBlock: d.IPBlock, BackSession: d.Name, EmptyKey: "hubsess.no_ip"}
}

// ownRows are the rows of the entries of the session name, in the table's
// order, with whether any is of another member of the cluster and whether any
// has a VLAN.
func ownRows(rows []hubTableRow, name string) (own []hubTableRow, remote, vlan bool) {
	for _, row := range rows {
		if row.Session != name {
			continue
		}
		own = append(own, row)
		remote = remote || row.Remote
		vlan = vlan || row.VLAN != 0
	}
	return own, remote, vlan
}

// hubSession is the page of one session.
func (s *Server) hubSession(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	name, ok := formValue(r.URL.Query(), "name")
	name = strings.TrimSpace(name)
	if !ok || name == "" || len(name) > maxSessionName {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	d := hubSessionData{Name: name}
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Refresh = refreshURL(r)
	d.QueryBlock = d.Opts.blocks(sess, noQuerySession)
	d.MacBlock = deleteBlock(sess, d.Opts, tableMAC)
	d.IPBlock = deleteBlock(sess, d.Opts, tableIP)
	enumBlocked := d.Opts.blocks(sess, noEnumSession)

	var (
		method       = "GetSessionStatus"
		gone, listed bool
		macs, ips    []hubTableRow
	)
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		if !d.QueryBlock {
			st, err := s.d.API.GetSessionStatus(ctx, sess.Cred, rpcapi.SessionStatus{HubName: d.Hub, Name: name})
			var api *rpc.APIError
			if errors.As(err, &api) && api.Code == errEntryNotFound {
				gone = true
				return nil
			} else if err != nil {
				return err
			}
			d.St = st
			clear(d.St.SessionKey)
			d.St.SessionKey = nil
		}
		if !enumBlocked {
			method = "EnumSession"
			list, err := s.d.API.EnumSession(ctx, sess.Cred, rpcapi.EnumSession{HubName: d.Hub})
			if err != nil {
				return err
			}
			for _, it := range list.SessionList {
				if it.Name == name {
					d.Kind, d.KindKnown, listed = sessionKindOf(it), true, true
					break
				}
			}
		}
		var err error
		method = "EnumMacTable"
		if macs, err = s.readTable(ctx, sess.Cred, d.Hub, tableMAC); err != nil {
			return err
		}
		method = "EnumIpTable"
		ips, err = s.readTable(ctx, sess.Cred, d.Hub, tableIP)
		return err
	})
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return
	}
	// Without the status the list is the only witness that the session is
	// there.
	if gone || (d.QueryBlock && !enumBlocked && !listed) {
		s.errorText(w, r, http.StatusNotFound, "hubsess.not_found", d.ListURL())
		return
	}
	d.Block = disconnectBlock(sess, d.Opts, d.Kind, d.KindKnown)
	d.ShowClientVer = clientVersionOK(d.St.ClientProductVer, d.St.ClientProductBuild)
	if !isBlank(d.St.UniqueId) {
		d.UniqueID = strings.ToUpper(hex.EncodeToString(d.St.UniqueId))
	}
	d.Macs, d.MacServer, d.MacVLAN = ownRows(macs, name)
	d.IPs, d.IPServer, _ = ownRows(ips, name)
	s.noticeIn(r, &d.hubPage, hubSessionsNotices)
	s.rnd.Page(w, r, "hub_session", d)
}

// isBlank reports whether every byte of b is zero (or there is none).
func isBlank(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
