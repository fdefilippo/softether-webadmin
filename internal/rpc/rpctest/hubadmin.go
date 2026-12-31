// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Virtual Hub Administrator and the properties of a Virtual Hub, as
// vpnserver 5.2.5189 behaves (Cedar/Admin.c: CHECK_RIGHT, SERVER_ADMIN_ONLY,
// StSetHub, StGetHubStatus, St{Get,Set}Hub{Admin,Ext}Options, St{Get,Set}HubMsg, St{Get,Set}HubRadius, St{Get,Set}HubLog).

// FakeOpt is one Admin Option or Extended Option of a Hub.
type FakeOpt struct {
	Name  string
	Value uint32
}

const (
	maxHubMsgRunes = 20000 // HUB_MAXMSG_LEN
	maxHubOptions  = 4096  // MAX_HUB_ADMIN_OPTIONS
	descrRunes     = 511   // ADMIN_OPTION.Descrption is wchar_t[MAX_SIZE]
	optNotSet      = 0xFFFFFFFF
	radiusTimeout  = 15000 // RADIUS_RETRY_TIMEOUT, which the JSON-RPC cannot send
	packetLogTypes = 16    // NUM_PACKET_LOG, the size of the packet log contents array
)

// hubErr is the SoftEther error a Hub method answers with.
type hubErr struct {
	code int
	msg  string
}

var (
	errHubParams       = &hubErr{1, "invalid parameters"}
	errHubInvalid      = &hubErr{38, "invalid parameter"}
	errHubNotFound     = &hubErr{8, "hub not found"}
	errHubNotSupported = &hubErr{33, "not supported"}
	errHubNotFarm      = &hubErr{46, "not a farm controller"}
	errTooManyItems    = &hubErr{110, "too many items"}
	errNoMemory        = &hubErr{111, "out of memory"}
	errRight           = &hubErr{52, "right is insufficient"}
	errRadiusLimited   = &hubErr{147, "this function is not supported on the open source edition in this region"}
)

// newFakeHub is a Hub as the real server creates it: no session limit, no
// message, every Admin Option at 0 and every Extended Option at its default
// (SiSetDefaultHubOption). index is its place in the list of the Hubs, which
// gives its SecureNAT a MAC address of its own.
func newFakeHub(index int, name string, online bool, typ rpcapi.HubType, noEnum bool, password string) FakeHub {
	h := FakeHub{Name: name, Online: online, Type: typ, NoEnum: noEnum, Password: password, snatState: newSNATState(index)}
	for _, o := range hubAdminOptionSpecs {
		h.AdminOpts = append(h.AdminOpts, FakeOpt{o.name, o.def})
	}
	sortOpts(h.AdminOpts)
	for _, o := range hubExtOptionSpecs {
		h.ExtOpts = append(h.ExtOpts, FakeOpt{o.name, o.def})
	}
	// A new Hub (NewHub, Cedar/Hub.c): both logs on, one file a day, TCP
	// connections and DHCP saved as headers only, the other types not saved.
	h.log = rpcapi.HubLog{
		SaveSecurityLog: true, SecurityLogSwitchType: rpcapi.LogSwitchTypeDay,
		SavePacketLog: true, PacketLogSwitchType: rpcapi.LogSwitchTypeDay,
		PacketLogConfig: make([]rpcapi.PacketLogSetting, packetLogTypes),
	}
	h.log.PacketLogConfig[rpcapi.PacketLogSettingIndexTcpConnection] = rpcapi.PacketLogSettingHeader
	h.log.PacketLogConfig[rpcapi.PacketLogSettingIndexDhcp] = rpcapi.PacketLogSettingHeader
	return h
}

// sortOpts orders options like the server's list: by name, without regard to case.
func sortOpts(opts []FakeOpt) {
	slices.SortStableFunc(opts, func(a, b FakeOpt) int {
		return strings.Compare(asciiLower(a.Name), asciiLower(b.Name))
	})
}

// optIndex returns the index of the option called name, compared without
// regard to case, or -1.
func optIndex(opts []FakeOpt, name string) int {
	return slices.IndexFunc(opts, func(o FakeOpt) bool { return asciiEq(o.Name, name) })
}

// authenticate answers who a request is from. No server password: everybody is
// the server administrator, whatever the credential. Otherwise an empty user or
// "administrator" (in any case) with the server password is the server
// administrator (adminHub ""), and the name of a Hub, in any ASCII case, with the non-empty
// password of that Hub is its Virtual Hub Administrator (adminHub is the Hub as
// spelled by the server).
func (f *FakeServer) authenticate(r *http.Request) (adminHub string, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.password == "" {
		return "", true
	}
	user, pass, has := r.BasicAuth()
	if !has {
		return "", false
	}
	// JsonRpcAuthLogin: an empty user or "administrator" in any case is tried
	// with the server password; whoever does not get in that way is tried as a
	// Hub, so a Hub named "administrator" has its administrator too.
	if (user == "" || asciiEq(user, "administrator")) && subtle.ConstantTimeCompare([]byte(pass), []byte(f.password)) == 1 {
		return "", true
	}
	// A Cluster Member has no Virtual Hub Administrator: it refuses the
	// password of a Hub it had, and of one of the controller it hosts.
	if f.serverType == rpcapi.ServerTypeFarmMember {
		return "", false
	}
	for _, h := range f.hubs {
		if asciiEq(h.Name, user) {
			if h.Password != "" && subtle.ConstantTimeCompare([]byte(pass), []byte(h.Password)) == 1 {
				return h.Name, true
			}
			return "", false
		}
	}
	return "", false
}

// LastAuthHub returns the Hub of the latest authenticated request when it came
// from a Virtual Hub Administrator, and "" when it came from the server
// administrator.
func (f *FakeServer) LastAuthHub() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastAuthHub
}

// SetHubPassword sets the password of the Hub, whichever way its name is
// spelled. The empty password closes the Hub to its Virtual Hub Administrator.
func (f *FakeServer) SetHubPassword(hub, password string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].Password = password
	}
}

// SetHubDefaults sets the DefaultGateway and DefaultSubnet of the Hub (the
// gateway and mask of its sessions, which the WireGuard pages edit),
// whichever way its name is spelled.
func (f *FakeServer) SetHubDefaults(hub string, gateway, subnet uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].DefaultGateway, f.hubs[i].DefaultSubnet = gateway, subnet
	}
}

// SetHubAdminOption sets one Admin Option of the Hub, adding it when the Hub
// has no option of that name.
func (f *FakeServer) SetHubAdminOption(hub, name string, v uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return
	}
	h := &f.hubs[i]
	if j := optIndex(h.AdminOpts, name); j >= 0 {
		h.AdminOpts[j].Value = v
		return
	}
	h.AdminOpts = append(h.AdminOpts, FakeOpt{name, v})
	sortOpts(h.AdminOpts)
}

// AddHubAdminOptionRaw gives the Hub an Admin Option the real server does not
// know by that name, as a later version of vpnserver could; a Set that does not
// name it keeps it.
func (f *FakeServer) AddHubAdminOptionRaw(hub, name string, v uint32) {
	f.SetHubAdminOption(hub, name, v)
}

// HubAdminOptions returns a copy of the Admin Options of the Hub in the order
// the server lists them, or nil if there is no such Hub.
func (f *FakeServer) HubAdminOptions(hub string) []FakeOpt {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		return slices.Clone(f.hubs[i].AdminOpts)
	}
	return nil
}

// HubExtOptions returns a copy of the Extended Options of the Hub, or nil if
// there is no such Hub.
func (f *FakeServer) HubExtOptions(hub string) []FakeOpt {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		return slices.Clone(f.hubs[i].ExtOpts)
	}
	return nil
}

// SetHubStatus sets the counters GetHubStatus reports for the Hub (sessions,
// users, traffic, logins...). The name, the type, the online flag and the
// creation and last login times are always the Hub's own; so is SecureNATEnabled,
// which this call sets in the SecureNAT of the Hub as it is, false included.
func (f *FakeServer) SetHubStatus(hub string, st rpcapi.HubStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hubStatus == nil {
		f.hubStatus = map[string]rpcapi.HubStatus{}
	}
	f.hubStatus[asciiLower(hub)] = st
	// SecureNAT is the Hub's own: what the counters say about it is copied as it is.
	if i := f.hubIndex(hub); i >= 0 {
		f.hubs[i].snatOn = st.SecureNATEnabled
	}
}

// hubAdminOption returns the value of an Admin Option of the Hub at index i, 0
// if the Hub has none of that name (GetHubAdminOption). f.mu is held.
func (f *FakeServer) hubAdminOption(i int, name string) uint32 {
	if j := optIndex(f.hubs[i].AdminOpts, name); j >= 0 {
		return f.hubs[i].AdminOpts[j].Value
	}
	return 0
}

func onlineOption(online bool) string {
	if online {
		return "no_online"
	}
	return "no_offline"
}

// serverOnly are the methods the real server refuses to a Virtual Hub
// Administrator (SERVER_ADMIN_ONLY), among the ones the fake knows.
var serverOnly = map[string]bool{
	"CreateHub": true, "DeleteHub": true, "Flush": true, "GetConfig": true, "SetConfig": true, "RebootServer": true,
	"EnumConnection": true, "GetConnectionInfo": true, "DisconnectConnection": true,
	"EnumEthernet": true, "SetServerPassword": true, "SetSysLog": true,
	"CreateListener": true, "DeleteListener": true, "EnableListener": true,
	"SetServerCert": true, "SetServerCipher": true, "SetPortsUDP": true,
	"GetProtoOptions": true, "SetProtoOptions": true, "SetOpenVpnSstpConfig": true,
	"GetIPsecServices": true, "SetIPsecServices": true,
	"EnumEtherIpId": true, "AddEtherIpId": true, "DeleteEtherIpId": true,
	"EnumWgk": true, "AddWgk": true, "DeleteWgk": true, "MakeOpenVpnConfigFile": true,
	"AddLocalBridge": true, "DeleteLocalBridge": true,
	"AddL3Switch": true, "DelL3Switch": true, "StartL3Switch": true, "StopL3Switch": true,
	"AddL3If": true, "DelL3If": true, "AddL3Table": true, "DelL3Table": true,
	"GetDDnsClientStatus": true, "ChangeDDnsClientHostname": true,
	"GetDDnsInternetSetting": true, "SetDDnsInternetSetting": true,
	"GetDDnsInternetSettng": true, "SetDDnsInternetSettng": true,
	"GetAzureStatus": true, "SetAzureStatus": true, "GetKeep": true, "SetKeep": true,
	"GetSpecialListener": true, "SetSpecialListener": true,
	"SetFarmSetting": true,
}

// cascadeWrites are the methods no_cascade closes to a Virtual Hub Administrator.
var cascadeWrites = map[string]bool{
	"CreateLink": true, "SetLink": true, "SetLinkOnline": true, "SetLinkOffline": true,
	"DeleteLink": true, "RenameLink": true,
}

// hubAdminGate is what the real server checks before a method of a Virtual Hub
// Administrator (req.adminHub) runs: the server-only methods, a Hub that is not
// its own (CHECK_RIGHT, on whatever Hub name the call carries) and no_cascade.
// It answers nil when the call may go on. f.mu is held.
func (f *FakeServer) hubAdminGate(req request) *hubErr {
	if serverOnly[req.Method] {
		return errRight
	}
	// GetDefaultHubAdminOptions carries a Hub name the server never looks at
	// (StGetDefaultHubAdminOptions has no CHECK_RIGHT).
	if name, ok := requestHub(req.Params); ok && !asciiEq(name, req.adminHub) && req.Method != "GetDefaultHubAdminOptions" {
		return errRight
	}
	if cascadeWrites[req.Method] {
		if i := f.hubIndex(req.adminHub); i >= 0 && f.hubAdminOption(i, "no_cascade") != 0 {
			return errRight
		}
	}
	if userWrites[req.Method] || groupWrites[req.Method] {
		option := "no_change_users"
		if groupWrites[req.Method] {
			option = "no_change_groups"
		}
		if i := f.hubIndex(req.adminHub); i >= 0 && f.hubAdminOption(i, option) != 0 {
			return errRight
		}
	}
	if caWrites[req.Method] {
		if i := f.hubIndex(req.adminHub); i >= 0 && f.hubAdminOption(i, "no_change_cert_list") != 0 {
			return errRight
		}
	}
	if crlWrites[req.Method] {
		if i := f.hubIndex(req.adminHub); i >= 0 && f.hubAdminOption(i, "no_change_crl_list") != 0 {
			return errRight
		}
	}
	return nil
}

// requestHub returns the Hub a call is about, and whether it names one. The
// local Hub of a cascade is HubName_Ex_str: its HubName_str is the Hub it
// connects to.
func requestHub(params json.RawMessage) (string, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(params, &m) != nil {
		return "", false
	}
	for _, key := range []string{"HubName_Ex_str", "HubName_str", "RpcHubName_str"} {
		if raw, ok := m[key]; ok {
			var name string
			_ = json.Unmarshal(raw, &name) // not a string: no Hub, which is not the administrator's
			return name, true
		}
	}
	return "", false
}

// hubCall answers the methods of the properties of a Hub, in the order Admin.c
// checks things: the server type and the size of the request, the name of the
// Hub, the Hub, the rights. f.mu is held.
func (f *FakeServer) hubCall(req request) (any, *hubErr) {
	member := f.serverType == rpcapi.ServerTypeFarmMember
	admin := req.adminHub != ""
	switch req.Method {
	case "SetHub":
		var p rpcapi.CreateHub
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if member {
			return nil, errHubNotFarm
		}
		controller := f.serverType == rpcapi.ServerTypeFarmController
		if !validHubName(p.HubName) || (p.HubType != rpcapi.HubTypeStandalone) != controller || p.HubType > rpcapi.HubTypeFarmDynamic {
			return nil, errHubInvalid
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		h := &f.hubs[i]
		if h.Type != p.HubType {
			return nil, errHubNotSupported
		}
		if p.AdminPasswordPlainText != "" && admin && f.hubAdminOption(i, "no_change_admin_password") != 0 {
			return nil, errRight
		}
		// DefaultGateway and DefaultSubnet are copied from the request too
		// (Admin.c 9137-9138): a request without them zeroes them.
		h.DefaultGateway, h.DefaultSubnet = p.DefaultGateway, p.DefaultSubnet
		h.MaxSession, h.NoEnum = p.MaxSession, p.NoEnum
		if p.AdminPasswordPlainText != "" { // an empty password leaves the old one
			h.Password = p.AdminPasswordPlainText
		}
		// A Virtual Hub Administrator's wish to change the state is dropped in
		// silence when no_online or no_offline forbids it.
		if !admin || f.hubAdminOption(i, onlineOption(p.Online)) == 0 {
			h.Online = p.Online
		}
		return p, nil // the reply keeps the password in clear, like the real one

	case "GetHubStatus":
		var p rpcapi.HubStatus
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if p.HubName == "" {
			return nil, errHubInvalid
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		h := f.hubs[i]
		st := f.hubStatus[asciiLower(h.Name)]
		st.HubName, st.Online, st.HubType, st.SecureNATEnabled = h.Name, h.Online, h.Type, h.snatOn
		st.CreatedTime, st.LastLoginTime = rpcapi.Time{Time: h.Created}, rpcapi.Time{Time: h.LastLogin}
		return st, nil

	case "GetHubAdminOptions", "GetHubExtOptions":
		var p rpcapi.RpcAdminOption
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if p.HubName == "" {
			return nil, errHubInvalid
		}
		if member && req.Method == "GetHubAdminOptions" {
			return nil, errHubNotSupported
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		opts := f.hubs[i].AdminOpts
		if req.Method == "GetHubExtOptions" {
			opts = f.hubs[i].ExtOpts
		}
		out := rpcapi.RpcAdminOption{HubName: f.hubs[i].Name, AdminOptionList: make([]rpcapi.AdminOption, 0, len(opts))}
		for _, o := range opts {
			descr := optDescription(o.Name)
			if req.Method == "GetHubAdminOptions" {
				descr = f.adminOptionDescription(o.Name)
			}
			out.AdminOptionList = append(out.AdminOptionList, rpcapi.AdminOption{Name: o.Name, Value: o.Value, Descrption: descr})
		}
		return out, nil

	case "SetHubAdminOptions", "SetHubExtOptions":
		var p rpcapi.RpcAdminOption
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if len(p.AdminOptionList) > maxHubOptions {
			return nil, errTooManyItems
		}
		if member {
			return nil, errHubNotSupported
		}
		if p.HubName == "" {
			return nil, errHubInvalid
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		h := &f.hubs[i]
		if req.Method == "SetHubAdminOptions" {
			if admin && f.hubAdminOption(i, "allow_hub_admin_change_option") == 0 {
				return nil, errRight
			}
			// The list is replaced by the one sent, names the fake does not
			// know included; the options not sent come back at their default.
			next := make([]FakeOpt, 0, len(p.AdminOptionList))
			for _, o := range p.AdminOptionList {
				next = append(next, FakeOpt{o.Name, o.Value})
			}
			for _, o := range f.defaultAdminOptions() {
				if optIndex(next, o.Name) < 0 {
					next = append(next, FakeOpt{o.Name, o.Value})
				}
			}
			sortOpts(next)
			h.AdminOpts = next
			return p, nil
		}
		if admin && f.hubAdminOption(i, "deny_hub_admin_change_ext_option") != 0 {
			return nil, errRight
		}
		// The options are merged: those not sent stay, those unknown are dropped
		// and a value of 0xFFFFFFFF means "not set".
		for _, o := range p.AdminOptionList {
			j := optIndex(h.ExtOpts, o.Name)
			if j < 0 || o.Value == optNotSet {
				continue
			}
			v := o.Value
			if extIsFlag(h.ExtOpts[j].Name) && v != 0 {
				v = 1
			}
			h.ExtOpts[j].Value = v
		}
		return p, nil

	case "GetHubMsg":
		var p rpcapi.Msg
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if p.HubName == "" {
			return nil, errHubInvalid
		}
		if member {
			return nil, errHubNotSupported
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		// The real server zeroes the reply and fills the message only, no Hub name.
		return rpcapi.Msg{Msg: []byte(f.hubs[i].Msg)}, nil

	case "SetHubMsg":
		var p rpcapi.Msg
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if p.HubName == "" {
			return nil, errHubInvalid
		}
		if member {
			return nil, errHubNotSupported
		}
		msg := cutNUL(p.Msg)
		if utf8Len(msg) > maxHubMsgRunes { // characters as the server counts them, not bytes
			return nil, errNoMemory
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		if admin && f.hubAdminOption(i, "no_change_msg") != 0 {
			return nil, errRight
		}
		// SetHubMsg's text goes through UniIsEmptyStr, whose UniTrim removes
		// spaces and tabs only: a message of those alone is no message.
		if len(bytes.Trim(msg, " \t")) == 0 {
			msg = nil
		}
		f.hubs[i].Msg = string(msg)
		return p, nil

	case "GetHubRadius":
		var p rpcapi.Radius
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		// CHECK_RIGHT comes first here, then the server type.
		if p.HubName == "" {
			return nil, errHubInvalid
		}
		if member {
			return nil, errHubNotSupported
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		// The real server zeroes the reply: no Hub name, and no RADIUS server
		// is all zeroes. The secret is in clear.
		return f.hubs[i].radius, nil

	case "SetHubRadius":
		var p rpcapi.Radius
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if member {
			return nil, errHubNotSupported
		}
		if f.radiusLimit && p.RadiusServerName != "" {
			return nil, errRadiusLimited
		}
		if p.HubName == "" { // CHECK_RIGHT
			return nil, errHubInvalid
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		// SetRadiusServerEx2 with the timeout 0 of the request, so 15000: an
		// interval above it is cut to it, any other (0 too) is kept. An empty
		// name is not NULL, so the same applies to it, and what was sent stays.
		interval := min(p.RadiusRetryInterval, radiusTimeout)
		f.hubs[i].radius = rpcapi.Radius{
			RadiusServerName: p.RadiusServerName, RadiusPort: p.RadiusPort,
			RadiusSecret: p.RadiusSecret, RadiusRetryInterval: interval,
		}
		return p, nil

	case "GetHubLog":
		var p rpcapi.HubLog
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		// CHECK_RIGHT, then the Hub; no check on the server type.
		if p.HubName == "" {
			return nil, errHubInvalid
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		// StGetHubLog does not zero the reply (StGetHubMsg does): the Hub name
		// is echoed as the request sent it, whatever its case.
		out := f.hubs[i].log
		out.HubName = p.HubName
		out.PacketLogConfig = slices.Clone(out.PacketLogConfig)
		return out, nil

	case "SetHubLog":
		var p rpcapi.HubLog
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if p.HubName == "" { // CHECK_RIGHT
			return nil, errHubInvalid
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			return nil, errHubNotFound
		}
		if admin && f.hubAdminOption(i, "no_change_log_config") != 0 {
			return nil, errRight
		}
		// SetHubLogSettingEx copies the setting as it is, ranges unchecked, into
		// an array of 16 contents. For a Hub Administrator under
		// no_change_log_switch_type the two cycles stay those stored (the real
		// server still applies the new ones to the open log files, which the
		// fake does not model).
		next := rpcapi.HubLog{
			SaveSecurityLog: p.SaveSecurityLog, SecurityLogSwitchType: p.SecurityLogSwitchType,
			SavePacketLog: p.SavePacketLog, PacketLogSwitchType: p.PacketLogSwitchType,
			PacketLogConfig: make([]rpcapi.PacketLogSetting, packetLogTypes),
		}
		copy(next.PacketLogConfig, p.PacketLogConfig)
		if admin && f.hubAdminOption(i, "no_change_log_switch_type") != 0 {
			next.SecurityLogSwitchType = f.hubs[i].log.SecurityLogSwitchType
			next.PacketLogSwitchType = f.hubs[i].log.PacketLogSwitchType
		}
		f.hubs[i].log = next
		return p, nil
	}
	return nil, errHubParams // unreachable: the dispatcher sends this function its own methods
}

// cutNUL is what StrLen sees of the message: the bytes up to the first NUL.
func cutNUL(b []byte) []byte {
	if i := slices.Index(b, 0); i >= 0 {
		return b[:i]
	}
	return b
}

// utf8Len is Utf8Len of Mayaqua/Internat.c, which the server counts the
// characters of a message with. GetUtf8Type knows three forms only: a lead
// byte without bit 0x80 is 1 byte, without bit 0x20 is 2 bytes, any other (a
// 4-byte lead F0..F7 included) is 3 bytes, so an emoji counts as two
// characters, the second one made of its last byte. A sequence cut by the end
// of the string ends the count.
func utf8Len(u []byte) int {
	n := 0
	for i := 0; i < len(u); n++ {
		size := 3
		switch {
		case u[i]&0x80 == 0:
			size = 1
		case u[i]&0x20 == 0:
			size = 2
		}
		if i+size > len(u) {
			break
		}
		i += size
	}
	return n
}

// extIsFlag reports whether the server keeps the Extended Option as a flag.
func extIsFlag(name string) bool {
	for _, o := range hubExtOptionSpecs {
		if asciiEq(o.name, name) {
			return o.flag
		}
	}
	return false
}

// optDescription is the English text the server sends with an option, cut like
// the server's buffer.
func optDescription(name string) string {
	d := unknownOptionDescr
	for _, specs := range [][]optSpec{hubAdminOptionSpecs, hubExtOptionSpecs} {
		for _, o := range specs {
			if asciiEq(o.name, name) {
				d = o.descr
			}
		}
	}
	if r := []rune(d); len(r) > descrRunes {
		d = string(r[:descrRunes])
	}
	return d
}

// HubRadius returns the RADIUS server of the Hub as the fake holds it, the
// shared secret in clear and HubName empty, whichever way the name is spelled;
// all zeroes for an unknown Hub.
func (f *FakeServer) HubRadius(hub string) rpcapi.Radius {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		return f.hubs[i].radius
	}
	return rpcapi.Radius{}
}

// SetHubRadiusState sets the RADIUS server of the Hub as it is, without the
// normalization SetHubRadius applies; HubName is not kept.
func (f *FakeServer) SetHubRadiusState(hub string, r rpcapi.Radius) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		r.HubName = ""
		f.hubs[i].radius = r
	}
}

// SetRadiusRestricted makes the server behave as in the regions where
// GSF_DISABLE_RADIUS_AUTH is set: SetHubRadius with a name answers 147;
// turning RADIUS off stays allowed. The default is off.
func (f *FakeServer) SetRadiusRestricted(on bool) {
	f.mu.Lock()
	f.radiusLimit = on
	f.mu.Unlock()
}

// HubLog returns the log settings of the Hub as the fake holds them, HubName
// empty (the state has no Hub name), whichever way the name is spelled; all zeroes for an unknown Hub.
func (f *FakeServer) HubLog(hub string) rpcapi.HubLog {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		out := f.hubs[i].log
		out.PacketLogConfig = slices.Clone(out.PacketLogConfig)
		return out
	}
	return rpcapi.HubLog{}
}

// SetHubLogState sets the log settings of the Hub as they are, out of range
// values and any length of contents included; HubName is not kept.
func (f *FakeServer) SetHubLogState(hub string, l rpcapi.HubLog) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		l.HubName = ""
		l.PacketLogConfig = slices.Clone(l.PacketLogConfig)
		f.hubs[i].log = l
	}
}
