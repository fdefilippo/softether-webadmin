// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Clustering Status tab (design "Tappa 7b: cluster", 5.2): on a Cluster
// Controller the members of the cluster (EnumFarmMember) and the page of one
// (GetFarmInfo), on a Cluster Member Server the state of its connection to
// the controller (GetFarmConnectionStatus). It only reads.
//
// SoftEther numbers the members with a hash that, on the servers the design
// was checked against (5.2.5189 and 4.42), is the same for every member of a
// cluster: GetFarmInfo then answers with the first of them, the controller
// itself. The list links to the page of a member only where its Id tells it
// from the members before it, and says so for the others.

// clusterStatusNotices are the notices of the tab, by catalog key; the value
// tells whether the notice warns.
var clusterStatusNotices = map[string]bool{
	"cluster.outcome.done": false,
	"cluster.member_gone":  true,
}

// clusterMemberRow is a member of the cluster in the list of a controller.
// URL is the page of the member, "" when its Id is also the one of a member
// before it in the list: GetFarmInfo would answer with that one.
type clusterMemberRow struct {
	Controller                 bool
	Connected                  time.Time
	IP, Host, URL              string
	Point, Sessions, TCP, Hubs uint32
	ClientLicenses             uint32
	BridgeLicenses             uint32
}

// clusterMemberRows makes the rows of the list, in the server's order: the
// controller first.
func clusterMemberRows(items []rpcapi.EnumFarmItem) (rows []clusterMemberRow, unlinked bool) {
	seen := map[uint32]bool{}
	for _, it := range items {
		row := clusterMemberRow{Controller: it.Controller, Connected: realTime(it.ConnectedTime),
			IP: sessionIP(it.Ip), Host: it.Hostname, Point: it.Point, Sessions: it.NumSessions,
			TCP: it.NumTcpConnections, Hubs: it.NumHubs,
			ClientLicenses: it.AssignedClientLicense, BridgeLicenses: it.AssignedBridgeLicense}
		if seen[it.Id] {
			unlinked = true
		} else {
			seen[it.Id] = true
			row.URL = clusterMemberURL(it.Id)
		}
		rows = append(rows, row)
	}
	return rows, unlinked
}

// clusterConn is the connection of a Cluster Member Server to its controller.
// Host and HostPort are the controller the server is configured with; IP and
// Port the ones it is connected to, which the server has only while Online.
type clusterConn struct {
	Host                    string
	HostPort                uint32
	IP                      string
	Port                    uint32
	Online                  bool
	LastError               uint32
	ErrorText               string
	Started, First, Current time.Time
	Tries, Connected        uint32
	Failed                  uint32
}

// clusterStatusData is the model of the Clustering Status tab. Role is the
// role of the server: Members is the list of a controller, Unlinked tells
// that some of its rows have no page; Conn is the connection of a member.
type clusterStatusData struct {
	Tabs       []Tab
	Role       rpcapi.ServerType
	Members    []clusterMemberRow
	Unlinked   bool
	Conn       *clusterConn
	Notice     string
	NoticeWarn bool
	Refresh    string
}

// Controller, Member and Standalone tell the role of the server.
func (d clusterStatusData) Controller() bool { return d.Role == rpcapi.ServerTypeFarmController }
func (d clusterStatusData) Member() bool     { return d.Role == rpcapi.ServerTypeFarmMember }
func (d clusterStatusData) Standalone() bool { return d.Role == rpcapi.ServerTypeStandalone }

// clusterStatus is the Clustering Status tab.
func (s *Server) clusterStatus(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d := clusterStatusData{Tabs: clusterTabs(), Refresh: refreshURL(r)}
	method := "GetFarmSetting"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		farm, err := s.farmSetting(ctx, sess.Cred)
		if err != nil {
			return err
		}
		d.Role = farm.ServerType
		switch farm.ServerType {
		case rpcapi.ServerTypeFarmController:
			method = "EnumFarmMember"
			list, err := s.d.API.EnumFarmMember(ctx, sess.Cred)
			if err != nil {
				return err
			}
			d.Members, d.Unlinked = clusterMemberRows(list.FarmMemberList)
		case rpcapi.ServerTypeFarmMember:
			method = "GetFarmConnectionStatus"
			st, err := s.d.API.GetFarmConnectionStatus(ctx, sess.Cred)
			if err != nil {
				return err
			}
			d.Conn = &clusterConn{
				Host: farm.ControllerName, HostPort: farm.ControllerPort,
				IP: sessionIP(st.Ip), Port: st.Port, Online: st.Online, LastError: st.LastError,
				Started: realTime(st.StartedTime), First: realTime(st.FirstConnectedTime), Current: realTime(st.CurrentConnectedTime),
				Tries: st.NumTry, Connected: st.NumConnected, Failed: st.NumFailed,
			}
			if !st.Online && st.LastError != 0 {
				d.Conn.ErrorText = softetherErrorText(Negotiate(r), int(st.LastError))
			}
		}
		return nil
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	d.Notice, d.NoticeWarn = s.queryNotice(r, clusterStatusNotices)
	s.rnd.Page(w, r, "cluster_status", d)
}

// clusterMemberData is the model of the page of a member of the cluster. Info
// is what GetFarmInfo answered; IP, Connected and Ports are its address, its
// connection time and its public ports as the page shows them; Cert is its
// certificate, nil when the server sent none the panel can read, and CertURL
// its download.
type clusterMemberData struct {
	Info      rpcapi.FarmInfo
	IP, Ports string
	Connected time.Time
	Cert      *certutil.Summary
	CertURL   string
	Refresh   string
}

// clusterMemberID reads the id of the request. When ok is false it has
// answered the request.
func (s *Server) clusterMemberID(w http.ResponseWriter, r *http.Request) (id uint32, ok bool) {
	raw, single := formValue(r.URL.Query(), "id")
	id, valid := digitsUint32(raw)
	if !single || !valid || raw != strconv.FormatUint(uint64(id), 10) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clusterStatusPath)
		return 0, false
	}
	return id, true
}

// readClusterMember reads the member id of the cluster (GetFarmInfo). When ok
// is false it has answered the request: the failed read, or the way back to
// the list for a member that is not there any more (29) and for a server that
// is not a controller any more (46), which the list then says.
func (s *Server) readClusterMember(w http.ResponseWriter, r *http.Request, sess *Session, id uint32) (info rpcapi.FarmInfo, ok bool) {
	var gone, notController bool
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		info, err = s.d.API.GetFarmInfo(ctx, sess.Cred, rpcapi.FarmInfo{Id: id})
		var api *rpc.APIError
		switch {
		case errors.As(err, &api) && api.Code == errEntryNotFound:
			gone = true
			return nil
		case isNotFarmController(err):
			notController = true
			return nil
		}
		return err
	})
	switch {
	case err != nil:
		s.readFailed(w, r, sess, "GetFarmInfo", gen, err)
		return info, false
	case gone:
		s.redirect(w, r, withNotice(clusterStatusPath, "cluster.member_gone"))
		return info, false
	case notController:
		s.redirect(w, r, clusterStatusPath)
		return info, false
	}
	return info, true
}

// clusterMember is the page of one member of the cluster.
func (s *Server) clusterMember(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clusterStatusPath) // the list, not the configuration
	id, ok := s.clusterMemberID(w, r)
	if !ok {
		return
	}
	info, ok := s.readClusterMember(w, r, sess, id)
	if !ok {
		return
	}
	d := clusterMemberData{Info: info, IP: sessionIP(info.Ip), Ports: portList(info.Ports),
		Connected: realTime(info.ConnectedTime), Cert: summaryOf(info.ServerCert), Refresh: refreshURL(r)}
	if d.Cert != nil {
		d.CertURL = clusterMemberPath + "/cert?id=" + strconv.FormatUint(uint64(id), 10)
	}
	s.rnd.Page(w, r, "cluster_member", d)
}

// clusterMemberCert is the download of the certificate of a member, in PEM
// as the other certificates of the panel.
func (s *Server) clusterMemberCert(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clusterStatusPath) // the list, not the configuration
	id, ok := s.clusterMemberID(w, r)
	if !ok {
		return
	}
	info, ok := s.readClusterMember(w, r, sess, id)
	if !ok {
		return
	}
	if summaryOf(info.ServerCert) == nil {
		s.errorText(w, r, http.StatusNotFound, "cluster.member_no_cert", clusterMemberURL(id))
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="cluster-member.pem"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: info.ServerCert}))
}

// ControllerAddr is the controller the member is configured with, as
// "host:port".
func (c *clusterConn) ControllerAddr() string {
	return net.JoinHostPort(c.Host, strconv.FormatUint(uint64(c.HostPort), 10))
}
