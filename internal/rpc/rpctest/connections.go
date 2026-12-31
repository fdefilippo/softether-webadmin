// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The TCP/IP connections of the server, as vpnserver 5.2.5189 behaves
// (Cedar/Admin.c: StEnumConnection, StGetConnectionInfo,
// StDisconnectConnection, all three for the server administrator only).
//
// The list is the connections the test set (SetConnections) followed by the
// calls in progress: every JSON-RPC call is a connection of its own, of type
// Management RPC, listed from the remote address of its request until its
// reply. A connection the test set is taken out of the list by
// DisconnectConnection, at once or after some more readings of the list
// (KeepDisconnected): the real server answers before the connection has ended.
// The connection of a call in progress is found by the three calls too, but
// its disconnection, which the real server would carry out by cutting the
// call, changes nothing here.

var (
	errConnNotFound = &hubErr{29, "object not found"}
	errConnParam    = &hubErr{38, "invalid parameter"}
)

// firstCallConn is the number of the connection of the first call: far from
// the names a test gives to its own.
const firstCallConn = 100000

// connState is what the fake holds of the connections.
type connState struct {
	list     []fakeConn
	inFlight []rpcapi.ConnectionInfo // the calls in progress, in the order they came
	calls    int                     // calls listed so far, for their names
	keep     int                     // see KeepDisconnected
}

// fakeConn is a connection the test set. A disconnected one stays in the list
// for reads more readings.
type fakeConn struct {
	info         rpcapi.ConnectionInfo
	disconnected bool
	reads        int
}

// SetConnections replaces the connections of the server with list, in its
// order. The calls in progress are listed after them.
func (f *FakeServer) SetConnections(list ...rpcapi.ConnectionInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.conns.list = nil
	for _, c := range list {
		f.conns.list = append(f.conns.list, fakeConn{info: c})
	}
}

// Connections returns what EnumConnection lists now: the connections the test
// set, the disconnected ones that are still listed among them, and the calls
// in progress. It is not a reading of the list for KeepDisconnected.
func (f *FakeServer) Connections() []rpcapi.ConnectionInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns.all()
}

// KeepDisconnected makes a connection that DisconnectConnection disconnects
// from now on stay in the list for reads more EnumConnection, 0 (the default)
// for none: the real server answers OK before the connection has ended, and
// lists it for a moment more.
func (f *FakeServer) KeepDisconnected(reads int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.conns.keep = reads
}

// all is the list of the connections, the calls in progress last.
func (s *connState) all() []rpcapi.ConnectionInfo {
	out := make([]rpcapi.ConnectionInfo, 0, len(s.list)+len(s.inFlight))
	for _, c := range s.list {
		out = append(out, c.info)
	}
	return append(out, s.inFlight...)
}

// find is the connection called name, compared without regard to case like
// the real server.
func (s *connState) find(name string) (rpcapi.ConnectionInfo, bool) {
	all := s.all()
	i := slices.IndexFunc(all, func(c rpcapi.ConnectionInfo) bool { return asciiEq(c.Name, name) })
	if i < 0 {
		return rpcapi.ConnectionInfo{}, false
	}
	return all[i], true
}

// callStarted lists the call whose request comes from remote (host:port) as a
// connection, until the function it returns is called. The address is the one
// the server sees; an IPv6 one is listed as 0.0.0.0, as the real server does
// (IPToUINT). f.mu must not be held.
func (f *FakeServer) callStarted(remote string) (ended func()) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return func() {}
	}
	ip := "0.0.0.0"
	if a := ap.Addr().Unmap(); a.Is4() {
		ip = a.String()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.conns.calls++
	name := fmt.Sprintf("CID-%d", firstCallConn+f.conns.calls)
	f.conns.inFlight = append(f.conns.inFlight, rpcapi.ConnectionInfo{
		Name: name, Type: rpcapi.ConnectionTypeAdminRpc, Hostname: ap.Addr().Unmap().String(), Ip: ip, Port: uint32(ap.Port()),
		ConnectedTime: rpcapi.Time{Time: time.Now().UTC()},
		ServerStr:     "SoftEther VPN Server (Fake)", ServerVer: 502, ServerBuild: 5189,
	})
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.conns.inFlight = slices.DeleteFunc(f.conns.inFlight, func(c rpcapi.ConnectionInfo) bool { return c.Name == name })
	}
}

// connCall serves EnumConnection, GetConnectionInfo and DisconnectConnection.
// f.mu is held.
func (f *FakeServer) connCall(req request) (any, *hubErr) {
	s := &f.conns
	switch req.Method {
	case "EnumConnection":
		out := rpcapi.EnumConnection{ConnectionList: []rpcapi.EnumConnectionItem{}}
		for _, c := range s.all() {
			out.ConnectionList = append(out.ConnectionList, rpcapi.EnumConnectionItem{
				Name: c.Name, Hostname: c.Hostname, Ip: c.Ip, Port: c.Port, ConnectedTime: c.ConnectedTime, Type: c.Type,
			})
		}
		out.NumConnection = uint32(len(out.ConnectionList))
		// A reading is over: the disconnected connections have one less.
		for i := range s.list {
			if s.list[i].disconnected {
				s.list[i].reads--
			}
		}
		s.list = slices.DeleteFunc(s.list, func(c fakeConn) bool { return c.disconnected && c.reads <= 0 })
		return out, nil
	case "GetConnectionInfo":
		var p rpcapi.ConnectionInfo
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if p.Name == "" {
			return nil, errConnParam
		}
		c, ok := s.find(p.Name)
		if !ok {
			return nil, errConnNotFound
		}
		return c, nil
	case "DisconnectConnection":
		var p rpcapi.DisconnectConnection
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if _, ok := s.find(p.Name); !ok { // an empty name too: it is the name of none
			return nil, errConnNotFound
		}
		for i := range s.list {
			if !asciiEq(s.list[i].info.Name, p.Name) || s.list[i].disconnected {
				continue
			}
			s.list[i].disconnected, s.list[i].reads = true, s.keep
		}
		s.list = slices.DeleteFunc(s.list, func(c fakeConn) bool { return c.disconnected && c.reads <= 0 })
		return p, nil
	}
	return nil, errHubNotSupported
}
