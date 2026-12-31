// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"encoding/json"
	"slices"
	"sort"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The clustering of the fake server: GetFarmSetting and SetFarmSetting,
// EnumFarmMember, GetFarmInfo and GetFarmConnectionStatus, as SoftEther VPN
// 5.2.5189 and 4.42 answered them on two servers of one network (design
// "Tappa 7b: cluster", section 8).
//
// SetFarmSetting answers at once and then restarts the server, as SetConfig
// does (restart): the role changes with the restart, and the Virtual Hubs
// with it. A server that becomes a Cluster Member loses its Hubs for good; on
// a Cluster Controller they all become dynamic, back on a Standalone Server
// stand-alone.

const (
	// maxPublicPorts is MAX_PUBLIC_PORT_NUM.
	maxPublicPorts = 128
	// defaultWeight is FARM_DEFAULT_WEIGHT, the Performance Standard Ratio of
	// a server that was given none (0).
	defaultWeight = 100
	// farmID is the Id of every member of the list of a real controller:
	// HashPtrToUINT (Mayaqua/Encrypt.c) hashes the first bytes of the member
	// instead of its address, and those are the same for all of them.
	farmID = 1751925682
	// farmPoint is the Point of a member without sessions.
	farmPoint = 100000
	// fakeHostname is the host name of the fake, as GetServerInfo has it.
	fakeHostname = "fake-vpnserver"

	errNotFarmMember  = 55
	errObjectNotFound = 29
)

// clusterState is what the fake holds of the clustering besides serverType.
type clusterState struct {
	weight         uint32 // 0: never set, reported as defaultWeight
	controllerOnly bool
	ports          []uint32
	publicIP       string
	controllerName string
	controllerPort uint32
	// password is the plain text of the latest non-empty
	// MemberPasswordPlaintext_str: no reply ever carries it.
	password string
	// members are the other members a controller lists after itself.
	members []FakeFarmMember
	// distinctIDs gives every member an Id of its own, as a server without
	// the defect of HashPtrToUINT would.
	distinctIDs bool
	// conn is what GetFarmConnectionStatus answers on a member, nil for a
	// member that is online.
	conn *rpcapi.FarmConnectionStatus
}

// FakeFarmMember is a Cluster Member in the list of a controller.
type FakeFarmMember struct {
	Hostname, IP   string
	ConnectedTime  time.Time
	Point, Weight  uint32
	Ports          []uint32
	Cert           []byte // DER
	Hubs           []rpcapi.FarmHub
	Sessions       uint32
	TCPConnections uint32
	// ClientLicenses and BridgeLicenses are AssignedClientLicense and
	// AssignedBridgeLicense of EnumFarmMember.
	ClientLicenses, BridgeLicenses uint32
}

// SetFarmMembers replaces the members a Cluster Controller lists after
// itself.
func (f *FakeServer) SetFarmMembers(members ...FakeFarmMember) {
	f.mu.Lock()
	f.cluster.members = slices.Clone(members)
	f.mu.Unlock()
}

// SetFarmDistinctIDs gives every member of the list of the controller an Id
// of its own (the controller farmID, the others the ones that follow). By
// default they all have the same, as on the real servers, and GetFarmInfo
// answers the first of them: the controller.
func (f *FakeServer) SetFarmDistinctIDs(on bool) {
	f.mu.Lock()
	f.cluster.distinctIDs = on
	f.mu.Unlock()
}

// FarmMemberID is the Id EnumFarmMember gives to the member at index of the
// list: 0 is the controller itself.
func (f *FakeServer) FarmMemberID(index int) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.farmMemberID(index)
}

func (f *FakeServer) farmMemberID(index int) uint32 {
	if f.cluster.distinctIDs {
		return farmID + uint32(index)
	}
	return farmID
}

// SetFarmConnectionStatus sets what GetFarmConnectionStatus answers on a
// Cluster Member, in place of a connection that is online.
func (f *FakeServer) SetFarmConnectionStatus(st rpcapi.FarmConnectionStatus) {
	f.mu.Lock()
	f.cluster.conn = &st
	f.mu.Unlock()
}

// SetFarmSetting gives the fake the clustering configuration in, at once and
// without a restart: the role, and for a member its ports, addresses and
// password. The Hubs are left as they are (SetFarmSetting over the API
// changes them, as the real server does).
func (f *FakeServer) SetFarmSetting(in rpcapi.Farm) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.storeFarm(in)
	f.serverType = in.ServerType
}

// SetHubType gives the Virtual Hub name the type t, as a change of the role of
// the server does: SetHub never changes the type of a Hub.
func (f *FakeServer) SetHubType(name string, t rpcapi.HubType) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(name); i >= 0 {
		f.hubs[i].Type = t
	}
}

// FarmSetting returns the clustering configuration the fake holds, with the
// password of the controller in MemberPasswordPlaintext, which GetFarmSetting
// never returns.
func (f *FakeServer) FarmSetting() rpcapi.Farm {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.farmSetting()
	out.MemberPasswordPlaintext = f.cluster.password
	return out
}

// storeFarm keeps what SiSetServerType keeps of in. f.mu is held.
func (f *FakeServer) storeFarm(in rpcapi.Farm) {
	c := &f.cluster
	c.weight = in.Weight
	if c.weight == 0 {
		c.weight = defaultWeight
	}
	switch in.ServerType {
	case rpcapi.ServerTypeFarmMember:
		c.controllerName, c.controllerPort = in.ControllerName, in.ControllerPort
		// An empty password leaves the one the server has.
		if in.MemberPasswordPlaintext != "" {
			c.password = in.MemberPasswordPlaintext
		}
		c.publicIP = in.PublicIp
		c.ports = slices.Clone(in.Ports)
	case rpcapi.ServerTypeFarmController:
		c.controllerOnly = in.ControllerOnly
	}
}

// farmSetting is the reply of GetFarmSetting: the role, ControllerOnly and
// the weight; for a member also its ports and the controller. f.mu is held.
func (f *FakeServer) farmSetting() rpcapi.Farm {
	c := f.cluster
	out := rpcapi.Farm{ServerType: f.serverType, ControllerOnly: c.controllerOnly, Weight: c.weight, PublicIp: "0.0.0.0"}
	if out.Weight == 0 {
		out.Weight = defaultWeight
	}
	if f.serverType == rpcapi.ServerTypeFarmMember {
		out.Ports = slices.Clone(c.ports)
		out.NumPort = uint32(len(c.ports))
		if c.publicIP != "" {
			out.PublicIp = c.publicIP
		}
		out.ControllerName, out.ControllerPort = c.controllerName, c.controllerPort
	}
	return out
}

// applyServerType makes the fake the server of role t that the restart of
// SetFarmSetting leaves. f.mu is held.
func (f *FakeServer) applyServerType(t rpcapi.ServerType) {
	from := f.serverType
	f.serverType = t
	f.cfg.rev++
	switch {
	case from == t:
		// The same role with other values: the Hubs are as they were.
	case t == rpcapi.ServerTypeFarmMember:
		// A member keeps no Hub of its own, and neither loads nor saves the
		// WireGuard keys.
		f.hubs = nil
		f.hubStatus = nil
		f.wgk = rpcapi.WgkList{}
		f.dropOrphanLinks()
	case from == rpcapi.ServerTypeFarmMember:
		// It comes back with no Hub at all, not even DEFAULT.
	default:
		// The Hubs stay: all dynamic on a controller, whatever they were,
		// all stand-alone on a Standalone Server.
		typ := rpcapi.HubTypeStandalone
		if t == rpcapi.ServerTypeFarmController {
			typ = rpcapi.HubTypeFarmDynamic
		}
		for i := range f.hubs {
			f.hubs[i].Type = typ
		}
	}
}

// staticHubs are the Hubs a controller hosts whether or not they have
// sessions. f.mu is held.
func (f *FakeServer) staticHubs() []rpcapi.FarmHub {
	out := []rpcapi.FarmHub{}
	for _, h := range f.hubs {
		if h.Type == rpcapi.HubTypeFarmStatic {
			out = append(out, rpcapi.FarmHub{HubName: h.Name})
		}
	}
	return out
}

// farmInfos are the members of the list of the controller, itself first, as
// GetFarmInfo describes them. f.mu is held.
func (f *FakeServer) farmInfos() []rpcapi.FarmInfo {
	ports := make([]uint32, 0, len(f.listeners))
	for port, on := range f.listeners {
		if on {
			ports = append(ports, port)
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	weight := f.cluster.weight
	if weight == 0 {
		weight = defaultWeight
	}
	out := []rpcapi.FarmInfo{{
		Id: f.farmMemberID(0), Controller: true, ConnectedTime: rpcapi.Time{Time: f.startTime},
		Ip: "127.0.0.1", Hostname: fakeHostname, Point: farmPoint, Ports: ports,
		ServerCert: f.cert.Certificate[0], HubsList: f.staticHubs(), Weight: weight,
		NumTcpConnections: uint32(len(f.conns.inFlight) + len(f.conns.list)),
	}}
	for i, m := range f.cluster.members {
		hubs := m.Hubs
		if hubs == nil {
			hubs = []rpcapi.FarmHub{}
		}
		out = append(out, rpcapi.FarmInfo{
			Id: f.farmMemberID(i + 1), ConnectedTime: rpcapi.Time{Time: m.ConnectedTime},
			Ip: m.IP, Hostname: m.Hostname, Point: m.Point, Ports: slices.Clone(m.Ports),
			ServerCert: m.Cert, HubsList: hubs, NumSessions: m.Sessions, NumTcpConnections: m.TCPConnections, Weight: m.Weight,
		})
	}
	return out
}

// clusterCall answers the five clustering methods. f.mu is held.
func (f *FakeServer) clusterCall(req request) (any, *hubErr) {
	notController := f.serverType != rpcapi.ServerTypeFarmController
	switch req.Method {
	case "GetFarmSetting":
		return f.farmSetting(), nil
	case "SetFarmSetting":
		var p rpcapi.Farm
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if v, ok := f.capValue("b_support_cluster"); p.ServerType != rpcapi.ServerTypeStandalone && ok && v == 0 {
			return nil, errHubNotSupported
		}
		// SiSetServerType leaves without a word, and without a restart, a
		// member that has no public port, too many, or no controller port:
		// the call is answered as if it had been applied.
		if p.ServerType == rpcapi.ServerTypeFarmMember && (len(p.Ports) == 0 || len(p.Ports) > maxPublicPorts || p.ControllerPort == 0) {
			return p, nil
		}
		f.storeFarm(p)
		t := p.ServerType
		go f.restart(func() { f.applyServerType(t) })
		return p, nil // the real server echoes the request
	case "EnumFarmMember":
		if notController {
			return nil, errHubNotFarm
		}
		list := rpcapi.EnumFarm{FarmMemberList: []rpcapi.EnumFarmItem{}}
		for i, m := range f.farmInfos() {
			it := rpcapi.EnumFarmItem{
				Id: m.Id, Controller: m.Controller, ConnectedTime: m.ConnectedTime, Ip: m.Ip, Hostname: m.Hostname,
				Point: m.Point, NumSessions: m.NumSessions, NumTcpConnections: m.NumTcpConnections, NumHubs: uint32(len(m.HubsList)),
			}
			if i > 0 {
				it.AssignedClientLicense = f.cluster.members[i-1].ClientLicenses
				it.AssignedBridgeLicense = f.cluster.members[i-1].BridgeLicenses
			}
			list.FarmMemberList = append(list.FarmMemberList, it)
		}
		list.NumFarm = uint32(len(list.FarmMemberList))
		return list, nil
	case "GetFarmInfo":
		var p rpcapi.FarmInfo
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if notController {
			return nil, errHubNotFarm
		}
		// ListKeyToPointer: the first member whose key is the Id.
		for _, m := range f.farmInfos() {
			if m.Id == p.Id {
				return m, nil
			}
		}
		return nil, &hubErr{errObjectNotFound, "object not found"}
	default: // GetFarmConnectionStatus
		if f.serverType != rpcapi.ServerTypeFarmMember {
			return nil, &hubErr{errNotFarmMember, "not a farm member"}
		}
		if f.cluster.conn != nil {
			return *f.cluster.conn, nil
		}
		at := rpcapi.Time{Time: f.startTime}
		return rpcapi.FarmConnectionStatus{
			Ip: "192.0.2.10", Port: f.cluster.controllerPort, Online: true,
			StartedTime: at, FirstConnectedTime: at, CurrentConnectedTime: at, NumTry: 1, NumConnected: 1,
		}, nil
	}
}
