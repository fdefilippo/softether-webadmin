// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// FakeLink is a cascade connection of the fake server. Config is what GetLink
// returns (Online_bool excepted: Online is the state), secrets included, as the
// real server returns them.
type FakeLink struct {
	Hub    string // the local Virtual Hub, as the server spells it
	Config rpcapi.CreateLink
	// Online is what SetLinkOnline and SetLinkOffline set; a cascade is created
	// offline. Connected and LastError are the state of its session, which only
	// SetLinkState sets: the fake never connects anywhere. An offline cascade has
	// no session, so SetLinkOffline clears both.
	Online, Connected bool
	LastError         uint32
	// ServerX is the certificate the status reports while connected, set by
	// SetLinkServerCert.
	ServerX []byte
}

// LinkSessionKey is the session key GetLinkStatus of an online cascade always
// returns (20 bytes, like the real one), so that tests can look for it in what
// a page, a log or an audit record shows. The real server sends zeros while the
// cascade is not connected; the fake sends this one whenever the status call
// succeeds.
const LinkSessionKey = "FAKE-SESSION-KEY-001"

// linkConnectedAt is the time a connected cascade reports as its connection
// time: fixed, so that a test can compare it.
var linkConnectedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Links returns a copy of the cascade connections of every Hub, in creation
// order.
func (f *FakeServer) Links() []FakeLink {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]FakeLink, len(f.links))
	for i, l := range f.links {
		out[i] = cloneLink(l)
	}
	return out
}

// SetLinkState sets whether the cascade hub/name has an established session
// and the last error its session reports (EnumLink LastError_u32). The Hub name
// compares without regard to case, the cascade name like the server does (ASCII
// letters only). An unknown cascade is ignored.
func (f *FakeServer) SetLinkState(hub, name string, connected bool, lastError uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.linkIndex(hub, name); i >= 0 {
		f.links[i].Connected, f.links[i].LastError = connected, lastError
	}
}

// SetLinkServerCert sets the DER certificate GetLinkStatus reports as the
// server's while the cascade is connected. An unknown cascade is ignored.
func (f *FakeServer) SetLinkServerCert(hub, name string, der []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.linkIndex(hub, name); i >= 0 {
		f.links[i].ServerX = slices.Clone(der)
	}
}

// ChangeLink applies mod to the configuration of the cascade hub/name and
// stores the result the way SetLink would (a replacement that is not
// normalized, unlike CreateLink), without a request: the request counters and
// the last parameters of SetLink stay as they were. It is how a test gives a
// cascade what only SetLink can store, such as the four policies CreateLink
// forces to false (spec 3.17), and then goes on counting the writes of the page
// under test. An unknown cascade is ignored.
func (f *FakeServer) ChangeLink(hub, name string, mod func(*rpcapi.CreateLink)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.linkIndex(hub, name); i >= 0 {
		c := cloneLink(f.links[i]).Config
		mod(&c)
		f.links[i].Config = storeLink(c, &f.links[i].Config)
	}
}

// linkErr is the SoftEther error a cascade method answers with.
type linkErr struct {
	code int
	msg  string
}

var (
	errLinkParams       = &linkErr{1, "invalid parameters"}
	errLinkHubNotFound  = &linkErr{8, "hub not found"}
	errLinkInternal     = &linkErr{23, "internal error"}
	errLinkNotFound     = &linkErr{29, "object not found"}
	errLinkNotSupported = &linkErr{33, "not supported"}
	errLinkInvalid      = &linkErr{38, "invalid parameter"}
	errLinkExists       = &linkErr{59, "link exists"}
	errLinkOnFarm       = &linkErr{60, "cannot create a cascade on a cluster"}
	errLinkOffline      = &linkErr{61, "link is offline"}
)

// maxLinkName is MAX_ACCOUNT_NAME_LEN, in characters; the other strings of a
// cascade are cut at 255 bytes (spec 3.21, 3.23).
const (
	maxLinkName   = 255
	maxLinkString = 255
)

// linkCall answers one of the nine cascade methods, in the order Admin.c
// checks things: the name of the cascade (not for CreateLink, GetLink, SetLink
// and EnumLink), the server type, the Hub, the cascade. f.mu is held.
func (f *FakeServer) linkCall(req request) (any, *linkErr) {
	standalone := f.serverType == rpcapi.ServerTypeStandalone
	switch req.Method {
	case "CreateLink", "GetLink", "SetLink":
		var p rpcapi.CreateLink
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errLinkParams
		}
		p.AccountName = linkName(p.AccountName)
		if req.Method == "CreateLink" {
			return f.createLink(p, standalone)
		}
		if !standalone {
			return nil, errLinkNotSupported
		}
		hi, e := f.linkHub(p.HubName_Ex)
		if e != nil {
			return nil, e
		}
		li := f.linkIndex(f.hubs[hi].Name, p.AccountName)
		if li < 0 {
			return nil, errLinkNotFound
		}
		if req.Method == "GetLink" {
			return linkReply(f.links[li], p.HubName_Ex), nil
		}
		// SetLink: everything but the state is replaced, the name included.
		l := &f.links[li]
		l.Config = storeLink(p, &l.Config)
		return p, nil
	case "EnumLink":
		var p rpcapi.EnumLink
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errLinkParams
		}
		if !standalone {
			return nil, errLinkNotSupported
		}
		hi, e := f.linkHub(p.HubName)
		if e != nil {
			return nil, e
		}
		items := []rpcapi.EnumLinkItem{}
		for _, l := range f.links {
			if !strings.EqualFold(l.Hub, f.hubs[hi].Name) {
				continue
			}
			item := rpcapi.EnumLinkItem{AccountName: l.Config.AccountName, Online: l.Online, Hostname: l.Config.Hostname, TargetHubName: l.Config.HubName}
			if l.Online { // an offline cascade has no session
				item.Connected, item.LastError = l.Connected, l.LastError
				if l.Connected {
					item.ConnectedTime = rpcapi.Time{Time: linkConnectedAt}
				}
			}
			items = append(items, item)
		}
		return omitEmpty(map[string]any{"HubName_str": p.HubName, "NumLink_u32": len(items), "LinkList": items}), nil
	case "RenameLink":
		var p rpcapi.RenameLink
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errLinkParams
		}
		p.OldAccountName, p.NewAccountName = linkName(p.OldAccountName), linkName(p.NewAccountName)
		if blank(p.OldAccountName) || blank(p.NewAccountName) {
			return nil, errLinkInvalid
		}
		if !standalone {
			return nil, errLinkNotSupported
		}
		if blank(p.HubName) {
			return nil, errLinkInvalid
		}
		if linkNameEqual(p.OldAccountName, p.NewAccountName) {
			return p, nil // nothing to do, whether or not the cascade exists
		}
		hi, e := f.linkHub(p.HubName)
		if e != nil {
			return nil, e
		}
		li := f.linkIndex(f.hubs[hi].Name, p.OldAccountName)
		switch {
		case li < 0:
			return nil, errLinkNotFound
		case f.linkIndex(f.hubs[hi].Name, p.NewAccountName) >= 0:
			return nil, errLinkExists
		}
		f.links[li].Config.AccountName = p.NewAccountName
		return p, nil
	case "SetLinkOnline", "SetLinkOffline", "DeleteLink":
		var p rpcapi.Link
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errLinkParams
		}
		li, e := f.findLink(p.HubName, &p.AccountName, standalone)
		if e != nil {
			return nil, e
		}
		l := &f.links[li]
		switch req.Method {
		case "SetLinkOnline":
			l.Online = true
		case "SetLinkOffline":
			l.Online, l.Connected, l.LastError = false, false, 0
		default:
			f.links = slices.Delete(f.links, li, li+1)
		}
		return p, nil
	default: // GetLinkStatus
		var p rpcapi.LinkStatus
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errLinkParams
		}
		li, e := f.findLink(p.HubName_Ex, &p.AccountName, standalone)
		if e != nil {
			return nil, e
		}
		if !f.links[li].Online {
			return nil, errLinkOffline // not an empty status (spec 3.25)
		}
		return f.linkStatus(f.links[li], p.HubName_Ex, p.AccountName), nil
	}
}

// createLink is CreateLink. A request without a Hub is refused before the
// server type is looked at, as CHECK_RIGHT does in StCreateLink.
func (f *FakeServer) createLink(p rpcapi.CreateLink, standalone bool) (any, *linkErr) {
	if blank(p.HubName_Ex) {
		return nil, errLinkInvalid
	}
	if !standalone {
		return nil, errLinkOnFarm
	}
	hi, e := f.linkHub(p.HubName_Ex)
	if e != nil {
		return nil, e
	}
	hub := f.hubs[hi].Name
	if f.linkIndex(hub, p.AccountName) >= 0 {
		return nil, errLinkExists
	}
	// NewLink refuses a blank name and an authentication type a cascade cannot
	// use (secure device).
	if blank(p.AccountName) || p.AuthType > rpcapi.ClientAuthTypeCert {
		return nil, errLinkInternal
	}
	c := storeLink(p, nil)
	// NormalizeLinkPolicy.
	c.PolicyAccess, c.PolicyNoBridge, c.PolicyNoRouting, c.PolicyMonitorPort = true, false, false, false
	c.PolicyMaxConnection, c.PolicyTimeOut, c.PolicyFixPassword = 32, 20, false
	f.links = append(f.links, FakeLink{Hub: hub, Config: c}) // always offline: Online_bool is ignored
	return p, nil
}

// findLink is the lookup of SetLinkOnline, SetLinkOffline, DeleteLink and
// GetLinkStatus: blank cascade name, server type, Hub, cascade. It cuts the
// name to what the server keeps. f.mu is held.
func (f *FakeServer) findLink(hub string, name *string, standalone bool) (int, *linkErr) {
	*name = linkName(*name)
	if blank(*name) {
		return -1, errLinkInvalid
	}
	if !standalone {
		return -1, errLinkNotSupported
	}
	hi, e := f.linkHub(hub)
	if e != nil {
		return -1, e
	}
	li := f.linkIndex(f.hubs[hi].Name, *name)
	if li < 0 {
		return -1, errLinkNotFound
	}
	return li, nil
}

// linkHub finds the Hub a cascade call names: none is 38, unknown is 8. f.mu
// is held.
func (f *FakeServer) linkHub(name string) (int, *linkErr) {
	if blank(name) {
		return -1, errLinkInvalid
	}
	i := f.hubIndex(name)
	if i < 0 {
		return -1, errLinkHubNotFound
	}
	return i, nil
}

// linkIndex returns the index of the cascade called name in the Hub hub, or
// -1. The Hub name compares without regard to case, the cascade name for ASCII
// letters only (UniStrCmpi, spec 3.3, 3.21). f.mu is held.
func (f *FakeServer) linkIndex(hub, name string) int {
	name = linkName(name)
	return slices.IndexFunc(f.links, func(l FakeLink) bool {
		return strings.EqualFold(l.Hub, hub) && linkNameEqual(l.Config.AccountName, name)
	})
}

// dropOrphanLinks deletes the cascades whose Hub is gone. f.mu is held.
func (f *FakeServer) dropOrphanLinks() {
	f.links = slices.DeleteFunc(f.links, func(l FakeLink) bool { return f.hubIndex(l.Hub) < 0 })
}

// blank is UniIsEmptyStr: empty, or only spaces and tabs. Other white space,
// such as a no-break space or a new line, makes a name (spec 3.21).
func blank(s string) bool { return strings.Trim(s, " \t") == "" }

// linkName is the name as the server keeps it: a NUL cuts it, and more than 255
// characters are cut silently. The fake follows the server, not
// softether.CheckCascadeName, which holds the stricter rules of the web UI (and
// this package cannot import internal/softether, whose tests import it).
func linkName(s string) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	n := maxLinkName
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// linkNameEqual compares two names folding the case of ASCII letters only.
func linkNameEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	lower := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}
	for i := 0; i < len(a); i++ {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// rsaKeyPKCS1 returns the RSA private key in der (PKCS#1 or PKCS#8) as PKCS#1
// DER, or nil if der is neither.
func rsaKeyPKCS1(der []byte) []byte {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return x509.MarshalPKCS1PrivateKey(k)
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return x509.MarshalPKCS1PrivateKey(rk)
		}
	}
	return nil
}

func cutBytes(s string) string {
	if len(s) > maxLinkString {
		return s[:maxLinkString]
	}
	return s
}

// storeLink returns the configuration a cascade keeps of the request in: what
// InRpcCreateLink copies, and what NewLink (CreateLink) or StSetLink rewrites.
// old is the stored configuration for SetLink, nil for CreateLink.
func storeLink(in rpcapi.CreateLink, old *rpcapi.CreateLink) rpcapi.CreateLink {
	c := in
	c.Online = false  // the state is not part of the configuration
	c.NoTls1 = false  // the server neither reads nor writes it (spec 3.18)
	c.HubName_Ex = "" // the Hub is the one the cascade is listed under
	c.Hostname, c.Username, c.HubName = cutBytes(c.Hostname), cutBytes(c.Username), cutBytes(c.HubName)
	c.ProxyName, c.ProxyUsername, c.ProxyPassword = cutBytes(c.ProxyName), cutBytes(c.ProxyUsername), cutBytes(c.ProxyPassword)
	if net.ParseIP(c.BindLocalIP) == nil {
		c.BindLocalIP = "::"
	}
	c.HostUniqueKey = make([]byte, 20)
	copy(c.HostUniqueKey, in.HostUniqueKey)

	// Only the secret that fits the authentication type is kept (InRpcClientAuth).
	c.HashedPassword, c.PlainPassword, c.ClientX, c.ClientK = nil, "", nil, nil
	switch c.AuthType {
	case rpcapi.ClientAuthTypeSHA0_Hashed_Password:
		c.HashedPassword = make([]byte, 20) // a hash that is not 20 bytes is not copied
		if len(in.HashedPassword) == 20 {
			copy(c.HashedPassword, in.HashedPassword)
		}
	case rpcapi.ClientAuthTypePlainPassword:
		c.PlainPassword = cutBytes(in.PlainPassword)
	case rpcapi.ClientAuthTypeCert:
		// BufToX and BufToK read DER only: anything else (PEM, junk) is not
		// recorded, and a key is read back as PKCS#1 (spec 3.20).
		if _, err := x509.ParseCertificate(in.ClientX); err == nil {
			c.ClientX = in.ClientX
		}
		c.ClientK = rsaKeyPKCS1(in.ClientK)
	}
	// The server certificate is recorded in DER only (spec 3.20).
	c.ServerCert = nil
	if _, err := x509.ParseCertificate(in.ServerCert); err == nil {
		c.ServerCert = in.ServerCert
	}

	// Without Ver3 StSetLink does not copy the version 3 policies: those of the
	// stored cascade stay. CreateLink has no such rule (NewLink copies the whole
	// policy), so a new cascade keeps what it receives.
	if !in.PolicyVer3 && old != nil {
		c.PolicyRSandRAFilter, c.PolicyRAFilter = old.PolicyRSandRAFilter, old.PolicyRAFilter
		c.PolicyDHCPv6Filter, c.PolicyDHCPv6NoServer = old.PolicyDHCPv6Filter, old.PolicyDHCPv6NoServer
		c.PolicyNoRoutingV6, c.PolicyCheckIPv6, c.PolicyNoServerV6 = old.PolicyNoRoutingV6, old.PolicyCheckIPv6, old.PolicyNoServerV6
		c.PolicyMaxIPv6, c.PolicyNoSavePassword, c.PolicyAutoDisconnect = old.PolicyMaxIPv6, old.PolicyNoSavePassword, old.PolicyAutoDisconnect
		c.PolicyFilterIPv4, c.PolicyFilterIPv6, c.PolicyFilterNonIP = old.PolicyFilterIPv4, old.PolicyFilterIPv6, old.PolicyFilterNonIP
		c.PolicyNoIPv6DefaultRouterInRA, c.PolicyNoIPv6DefaultRouterInRAWhenIPv6 = old.PolicyNoIPv6DefaultRouterInRA, old.PolicyNoIPv6DefaultRouterInRAWhenIPv6
		c.PolicyVLanId = old.PolicyVLanId
	}
	c.PolicyVer3 = true // GetLink always reads true

	// The six keys NewLink and StSetLink rewrite (spec 3.16, 3.17).
	c.DeviceName, c.NumRetry, c.RetryInterval = "_SEHUBLINKCLI_", 4294967295, 10
	c.NoRoutingTracking, c.RequireBridgeRoutingMode, c.RequireMonitorMode = true, true, false
	return c
}

// linkReply is the GetLink reply: the configuration, secrets included, with
// the state and the Hub as the request spelled it. The keys of a binary value
// the cascade does not have are absent, not null.
func linkReply(l FakeLink, hub string) map[string]any {
	c := cloneLink(l).Config
	c.Online, c.HubName_Ex = l.Online, hub
	b, err := json.Marshal(c)
	if err != nil {
		panic(err) // a CreateLink always marshals
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		panic(err)
	}
	for k, v := range m {
		if v == nil {
			delete(m, k)
		}
	}
	return m
}

// linkStatus is GetLinkStatus of an online cascade: the session details only
// when it is connected (spec 3.25). f.mu is held.
func (f *FakeServer) linkStatus(l FakeLink, hub, name string) rpcapi.LinkStatus {
	st := rpcapi.LinkStatus{
		HubName_Ex: hub, AccountName: name, Active: true,
		SessionStatus: rpcapi.ClientSessionStatusRetry,
		SessionKey:    []byte(LinkSessionKey),
	}
	if !l.Connected {
		return st
	}
	cfg := l.Config
	conns := min(max(cfg.MaxConnection, 1), 32) // the limits apply when connecting (spec 3.19)
	if !cfg.DisableQoS {
		conns = max(conns, 2)
		if cfg.HalfConnection {
			conns = max(conns, 4)
		}
	}
	st.Connected, st.SessionStatus = true, rpcapi.ClientSessionStatusEstablished
	st.ServerName, st.ServerPort = cfg.Hostname, cfg.Port
	st.ServerProductName, st.ServerProductVer, st.ServerProductBuild = "SoftEther VPN Server (Fake)", 502, 5189
	st.ServerX, st.ClientX = slices.Clone(l.ServerX), slices.Clone(cfg.ClientX)
	st.StartTime = rpcapi.Time{Time: linkConnectedAt}
	st.FirstConnectionEstablisiedTime, st.CurrentConnectionEstablishTime = st.StartTime, st.StartTime
	st.NumConnectionsEatablished = 1
	st.HalfConnection, st.QoS = cfg.HalfConnection, !cfg.DisableQoS
	st.MaxTcpConnections, st.NumTcpConnections = conns, conns
	st.UseEncrypt, st.UseCompress = cfg.UseEncrypt, cfg.UseCompress
	if cfg.UseEncrypt {
		st.CipherName = f.cipher
	}
	st.IsBridgeMode = true
	return st
}

func cloneLink(l FakeLink) FakeLink {
	c := &l.Config
	c.HashedPassword, c.ClientX, c.ClientK = slices.Clone(c.HashedPassword), slices.Clone(c.ClientX), slices.Clone(c.ClientK)
	c.ServerCert, c.HostUniqueKey = slices.Clone(c.ServerCert), slices.Clone(c.HostUniqueKey)
	l.ServerX = slices.Clone(l.ServerX)
	return l
}
