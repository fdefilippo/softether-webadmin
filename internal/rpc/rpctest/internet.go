// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

// The Internet services, as vpnserver 5.2.5189 behaves (Cedar/Admin.c:
// StGetDDnsClientStatus, StChangeDDnsClientHostname, St{Get,Set}DDnsInternetSetting,
// St{Get,Set}AzureStatus, St{Get,Set}Keep, St{Get,Set}SpecialListener;
// Cedar/Server.c: the DDnsClient folder, DisableNatTraversal and EnableVpnAzure
// of the configuration file; Cedar/DDNS.c: DCChangeHostName).
//
// DDNS exists only if the file did not say Disabled when the server started:
// no method turns it on or off, the configuration file does. A DDNS that is
// off has lost its key and its proxy. VPN Azure needs the DDNS and a
// stand-alone server, and a missing EnableVpnAzure line means off. NAT
// traversal is only in the file.

// DDNS constants.
const (
	ddnsSuffix      = ".softether.net"
	ddnsIPv4        = "203.0.113.10"
	ddnsMaxHostname = 31 // DDNS_MAX_HOSTNAME: the field a name of up to 32 is copied into
	ddnsKeySize     = sha1.Size
	// fakeMachineName is the name the fake reports as the one of its machine
	// (GetServerInfo); a DDnsClient folder written for another one gets a new
	// key, as the real server does when the machine has been renamed.
	fakeMachineName = "fake-vpnserver"

	errCodeSpecialICMP = 140
	errCodeSpecialDNS  = 141
)

// stableSpelling maps the 4.x spelling of the DDNS proxy methods to the 5.x
// one. The 4.x names exist on the Stable Edition only.
var stableSpelling = map[string]string{
	"GetDDnsInternetSettng": "GetDDnsInternetSetting",
	"SetDDnsInternetSettng": "SetDDnsInternetSetting",
}

// DDNS errors (Cedar/Error.h).
var (
	errDDnsExists  = &hubErr{133, "the specified DDNS hostname already exists"}
	errDDnsChars   = &hubErr{134, "the hostname has characters that can not be used"}
	errDDnsLong    = &hubErr{135, "the hostname is too long"}
	errDDnsEmpty   = &hubErr{136, "the hostname is not specified"}
	errDDnsShort   = &hubErr{137, "the hostname is too short"}
	errDDnsOffline = &hubErr{139, "communication to the dynamic DNS server is disconnected"}
	errSpecialICMP = &hubErr{errCodeSpecialICMP, "the ICMP socket can not be opened"}
	errSpecialDNS  = &hubErr{errCodeSpecialDNS, "the socket of the DNS port can not be opened"}
)

// internetState is what the Internet services hold. New fills it with a new
// server's: see newInternetState.
type internetState struct {
	ddns     bool   // the DDNS client exists
	key      []byte // its key, which names the hostname at the DDNS service
	hostname string
	// known is the hostname of every key this fake has seen, by base64 key:
	// the DDNS service is what maps a key to its name.
	known map[string]string
	proxy rpcapi.InternetSetting

	azure  bool // EnableVpnAzure, meaningful while Azure is supported
	natOff bool // DisableNatTraversal
	keep   rpcapi.Keep
	spec   rpcapi.SpecialListener

	last        string        // the hostname of the client that went off, which a new one is not given
	reserved    []string      // names the DDNS service says exist already
	offline     bool          // the DDNS service can not be reached: error 139
	delay       time.Duration // how long ChangeDDnsClientHostname takes
	failSpecial int           // 140 or 141 make turning that listener on fail
}

// newInternetState is the state of a freshly installed server: DDNS on with
// the hostname vpn123456789, Azure off, NAT traversal on, keep-alive off.
func newInternetState() internetState {
	s := internetState{known: map[string]string{}, keep: defaultKeep()}
	s.newClient()
	s.hostname = "vpn123456789"
	s.known[string(s.key)] = s.hostname
	return s
}

// defaultKeep is the keep-alive setting of a new server: off.
func defaultKeep() rpcapi.Keep {
	return rpcapi.Keep{
		KeepConnectHost: "keepalive.softether.org", KeepConnectPort: 80,
		KeepConnectProtocol: rpcapi.KeepAliveProtocolUDP, KeepConnectInterval: 50,
	}
}

// reset gives the state a fresh configuration's: DDNS on with a new key, the
// rest as in a new server. It keeps what a test set up to steer the fake
// (reserved names, delay, failing listeners) and what the DDNS service knows.
func (s *internetState) reset() {
	n := internetState{known: s.known, keep: defaultKeep(),
		reserved: s.reserved, offline: s.offline, delay: s.delay, failSpecial: s.failSpecial, last: s.last}
	n.newClient()
	*s = n
}

// newClient creates a DDNS client with a new key, as the server does when the
// file has none, and no proxy.
func (s *internetState) newClient() {
	prev := s.last
	if s.ddns {
		prev = s.hostname
	}
	for {
		key := make([]byte, ddnsKeySize)
		if _, err := rand.Read(key); err != nil {
			panic(err) // no source of randomness: nothing to go on with
		}
		s.useKey(key)
		if s.hostname != prev {
			break
		}
	}
	s.proxy = rpcapi.InternetSetting{}
}

// useKey makes key the key of the client. Its hostname is the one the service
// knows for it, or a new one: vpn and nine digits taken from the key.
func (s *internetState) useKey(key []byte) {
	if s.known == nil {
		s.known = map[string]string{}
	}
	s.ddns, s.key = true, slices.Clone(key)
	if h, ok := s.known[string(key)]; ok {
		s.hostname = h
		return
	}
	sum := sha1.Sum(key)
	s.hostname = fmt.Sprintf("vpn%09d", binary.BigEndian.Uint64(sum[:8])%1_000_000_000)
	s.known[string(key)] = s.hostname
}

// off is the DDNS that is not created: its key and its proxy are gone, and
// VPN Azure with it.
func (s *internetState) off() {
	if s.ddns {
		s.last = s.hostname
	}
	s.ddns, s.key, s.hostname, s.proxy, s.azure = false, nil, "", rpcapi.InternetSetting{}, false
}

// azureOK reports whether VPN Azure is supported (SiIsAzureSupported): the
// DDNS exists and the server is stand-alone.
func (f *FakeServer) azureOK() bool {
	return f.inet.ddns && f.serverType == rpcapi.ServerTypeStandalone
}

// capOn is the value of a capability that depends on the state: it is on if
// the state allows and a test has not set it to 0 with SetCaps. f.mu is held.
func (f *FakeServer) capOn(name string, state bool) bool {
	if !state {
		return false
	}
	v, ok := f.capValue(name)
	return !ok || v != 0
}

// internetCaps are the capabilities of the Internet services with the value
// the state gives them. f.mu is held.
func (f *FakeServer) internetCaps() []capEntry {
	b := func(v bool) uint32 {
		if v {
			return 1
		}
		return 0
	}
	return []capEntry{
		{"b_support_ddns", b(f.capOn("b_support_ddns", f.inet.ddns))},
		// The cap follows the DDNS client only (Server.c), on Stable too: there
		// the answer 33 to the 5.x names comes from the names of the methods
		// (4.x spells them ...Settng, and serves those), see
		// developerOnlyMethods and stableSpelling, not from this cap.
		{"b_support_ddns_proxy", b(f.capOn("b_support_ddns_proxy", f.inet.ddns))},
		{"b_support_azure", b(f.capOn("b_support_azure", f.azureOK()))},
		{"b_support_special_listener", b(f.capOn("b_support_special_listener", true))},
	}
}

// DDnsEnabled reports whether the DDNS client exists.
func (f *FakeServer) DDnsEnabled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inet.ddns
}

// DDnsHostname returns the hostname of the DDNS client, "" if it is off.
func (f *FakeServer) DDnsHostname() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inet.hostname
}

// NatTraversal reports whether NAT traversal is on: DisableNatTraversal is
// false and the server is stand-alone.
func (f *FakeServer) NatTraversal() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.inet.natOff && f.serverType == rpcapi.ServerTypeStandalone
}

// Azure returns what GetAzureStatus shows, or the zero value if Azure is not
// supported. VPN Azure is connected as soon as it is enabled.
func (f *FakeServer) Azure() rpcapi.AzureStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.azureStatus()
}

func (f *FakeServer) azureStatus() rpcapi.AzureStatus {
	on := f.azureOK() && f.inet.azure
	return rpcapi.AzureStatus{IsEnabled: on, IsConnected: on}
}

// Keep returns the keep-alive setting.
func (f *FakeServer) Keep() rpcapi.Keep {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inet.keep
}

// SpecialListener returns the VPN over ICMP and VPN over DNS setting.
func (f *FakeServer) SpecialListener() rpcapi.SpecialListener {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inet.spec
}

// DDnsInternetSetting returns the proxy of the DDNS client.
func (f *FakeServer) DDnsInternetSetting() rpcapi.InternetSetting {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inet.proxy
}

// SetDDnsEnabled makes the DDNS client exist or not, as a restart with the
// file changed would. Turned on, it has a new key, a new hostname and no
// proxy; turned off, it takes VPN Azure with it. Nothing happens if it is
// already so.
func (f *FakeServer) SetDDnsEnabled(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case on && !f.inet.ddns:
		f.inet.newClient()
	case !on && f.inet.ddns:
		f.inet.off()
	}
}

// ReserveDDnsHostname makes the DDNS service answer that name exists already
// (error 133) to ChangeDDnsClientHostname, whichever way it is spelled.
func (f *FakeServer) ReserveDDnsHostname(name string) {
	f.mu.Lock()
	f.inet.reserved = append(f.inet.reserved, name)
	f.mu.Unlock()
}

// SetDDnsOffline makes the DDNS service unreachable: ChangeDDnsClientHostname
// answers 139 (ERR_DDNS_DISCONNECTED) for any name the server itself accepts
// (one of more than 32 characters is refused with 135 before the service is
// asked). A DDNS that is off still answers 33, as the call never gets there.
func (f *FakeServer) SetDDnsOffline(offline bool) {
	f.mu.Lock()
	f.inet.offline = offline
	f.mu.Unlock()
}

// SetDDnsDelay sets how long ChangeDDnsClientHostname takes to answer: the
// real server waits for the DDNS service, up to 15 s to connect and 60 s for
// the exchange. The default is none. The delay applies only to a call that
// reaches the service: not while the DDNS is off (the answer is 33 at once),
// nor for a name the server refuses itself (135).
func (f *FakeServer) SetDDnsDelay(d time.Duration) {
	f.mu.Lock()
	f.inet.delay = d
	f.mu.Unlock()
}

// FailSpecialListener makes SetSpecialListener refuse to turn a listener on
// that is off: 140 for VPN over ICMP, 141 for VPN over DNS (the socket or the
// port 53 can not be opened). Any other code, 0 included, clears it.
func (f *FakeServer) FailSpecialListener(code int) {
	f.mu.Lock()
	f.inet.failSpecial = code
	f.mu.Unlock()
}

// internetDelay is how long the reply of a call has to wait, 0 for most. f.mu
// is not held.
func (f *FakeServer) internetDelay(req request) time.Duration {
	if req.Method != "ChangeDDnsClientHostname" || req.adminHub != "" {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.capOn("b_support_ddns", f.inet.ddns) {
		return 0
	}
	var p rpcapi.Test
	if json.Unmarshal(req.Params, &p) == nil && len(p.StrValue) > 32 {
		return 0
	}
	return f.inet.delay
}

// waitInternet is the wait of internetDelay; it ends early if the client goes.
func (f *FakeServer) waitInternet(r *http.Request, req request) {
	if d := f.internetDelay(req); d > 0 {
		select {
		case <-time.After(d):
		case <-r.Context().Done():
		}
	}
}

// internetCall answers the ten methods of the Internet services. A Virtual
// Hub Administrator never gets here: they are all in serverOnly. f.mu is held.
func (f *FakeServer) internetCall(req request) (any, *hubErr) {
	s := &f.inet
	switch req.Method {
	case "GetDDnsClientStatus", "ChangeDDnsClientHostname", "GetDDnsInternetSetting", "SetDDnsInternetSetting",
		"GetDDnsInternetSettng", "SetDDnsInternetSettng":
		if _, stable := stableSpelling[req.Method]; stable && !f.unsupported[stableSpelling[req.Method]] {
			// Developer Edition 5.x has no method of this name.
			return nil, errHubNotSupported
		}
		if !f.capOn("b_support_ddns", s.ddns) {
			return nil, errHubNotSupported
		}
	case "GetAzureStatus", "SetAzureStatus":
		if !f.capOn("b_support_azure", f.azureOK()) {
			return nil, errHubNotSupported
		}
	case "GetSpecialListener", "SetSpecialListener":
		if !f.capOn("b_support_special_listener", true) {
			return nil, errHubNotSupported
		}
	}

	switch req.Method {
	case "GetDDnsClientStatus":
		return rpcapi.DDnsClientStatus{
			CurrentHostName: s.hostname, CurrentFqdn: s.hostname + ddnsSuffix,
			DnsSuffix: ddnsSuffix, CurrentIPv4: ddnsIPv4,
		}, nil

	case "ChangeDDnsClientHostname":
		var p rpcapi.Test
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		// IncrementServerConfigRevision runs whether or not the name is taken.
		f.cfg.rev++
		name, e := f.checkDDnsHostname(p.StrValue)
		if e != nil {
			return nil, e
		}
		s.hostname = name
		s.known[string(s.key)] = name
		p.StrValue = name
		return p, nil

	case "GetDDnsInternetSetting":
		return s.proxy, nil

	case "SetDDnsInternetSetting":
		var p rpcapi.InternetSetting
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		s.proxy = p // the whole structure is copied: a missing CustomHttpHeader clears it
		f.cfg.rev++
		return p, nil

	// Stable 4.x, same proxy: its INTERNET_SETTING has no CustomHttpHeader, so
	// the header is never read from the call and never answered.
	case "GetDDnsInternetSettng":
		out := s.proxy
		out.CustomHttpHeader = ""
		return out, nil

	case "SetDDnsInternetSettng":
		var p rpcapi.InternetSetting
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		p.CustomHttpHeader = ""
		s.proxy = p
		f.cfg.rev++
		return p, nil

	case "GetAzureStatus":
		return f.azureStatus(), nil

	case "SetAzureStatus":
		var p rpcapi.AzureStatus
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		s.azure = p.IsEnabled
		f.cfg.rev++
		return f.azureStatus(), nil

	case "GetKeep":
		return s.keep, nil

	case "SetKeep":
		var p rpcapi.Keep
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		if p.UseKeepConnect && (p.KeepConnectHost == "" || p.KeepConnectPort == 0 || p.KeepConnectPort >= 65536) {
			return nil, errHubInvalid
		}
		p.KeepConnectInterval = min(max(p.KeepConnectInterval, 5), 600)
		s.keep = p
		f.cfg.rev++
		return p, nil

	case "GetSpecialListener":
		return s.spec, nil

	case "SetSpecialListener":
		var p rpcapi.SpecialListener
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		// Only a listener that is turned on from off has its socket tried,
		// the DNS one first.
		if p.VpnOverDnsListener && !s.spec.VpnOverDnsListener && s.failSpecial == errCodeSpecialDNS {
			return nil, errSpecialDNS
		}
		if p.VpnOverIcmpListener && !s.spec.VpnOverIcmpListener && s.failSpecial == errCodeSpecialICMP {
			return nil, errSpecialICMP
		}
		s.spec = p
		f.cfg.rev++
		return p, nil
	}
	return nil, errHubParams // unreachable: the dispatcher sends this function its own methods
}

// checkDDnsHostname is what DCChangeHostName and the DDNS service make of a
// name: a name of more than 32 characters is refused by the server, one of 32
// is cut to 31 without a word, an unreachable service answers 139, and the
// service refuses an empty name, a short
// one, characters other than letters, digits and "-", and one that exists.
// It returns the name as the DDNS service keeps it.
func (f *FakeServer) checkDDnsHostname(name string) (string, *hubErr) {
	if len(name) > 32 {
		return "", errDDnsLong
	}
	if f.inet.offline {
		return "", errDDnsOffline
	}
	name = name[:min(len(name), ddnsMaxHostname)]
	switch {
	case name == "":
		return "", errDDnsEmpty
	case len(name) < 3:
		return "", errDDnsShort
	case strings.ContainsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
	}):
		return "", errDDnsChars
	}
	if slices.ContainsFunc(f.inet.reserved, func(r string) bool { return asciiEq(r, name) }) {
		return "", errDDnsExists
	}
	return name, nil
}

// writeDDnsFolder writes the DDnsClient folder, as SiWriteConfigurationToCfg
// does: a DDNS that is off has only Disabled. line writes one line at a depth.
func (f *FakeServer) writeDDnsFolder(line func(depth int, format string, a ...any)) {
	s := &f.inet
	line(1, "declare DDnsClient")
	line(1, "{")
	if !s.ddns {
		line(2, "bool Disabled true")
	} else {
		line(2, "bool Disabled false")
		line(2, "string CustomHttpHeader %s", softcfg.Escape(s.proxy.CustomHttpHeader))
		line(2, "byte Key %s", base64.StdEncoding.EncodeToString(s.key))
		line(2, "string LocalHostname %s", softcfg.Escape(fakeMachineName))
		line(2, "string ProxyHostName %s", softcfg.Escape(s.proxy.ProxyHostName))
		if s.proxy.ProxyPassword != "" {
			line(2, "byte ProxyPassword %s", base64.StdEncoding.EncodeToString(scramble([]byte(s.proxy.ProxyPassword))))
		}
		line(2, "uint ProxyPort %d", s.proxy.ProxyPort)
		line(2, "uint ProxyType %d", s.proxy.ProxyType)
		line(2, "string ProxyUsername %s", softcfg.Escape(s.proxy.ProxyUsername))
	}
	line(1, "}")
}

// scramble stands for EncryptPassword: the file does not hold the password as
// it is. It is its own inverse.
func scramble(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ 0x5a
	}
	return out
}

// applyInternetConfig loads the Internet services from a configuration file
// the way the restarted server does: d is the file as Read returns it. f.mu
// is held.
func (f *FakeServer) applyInternetConfig(d []byte) {
	s := &f.inet
	str := func(path []string, name string) (string, bool) {
		it, ok, err := softcfg.Lookup(d, path, name)
		return it.Value, ok && err == nil
	}
	// A bool reads as true if it says so or is a number that is not 0.
	flag := func(path []string, name string) bool {
		v, _ := str(path, name)
		n, _ := strconv.ParseUint(v, 10, 32)
		return strings.EqualFold(v, "true") || n != 0
	}
	number := func(path []string, name string) uint32 {
		v, _ := str(path, name)
		n, _ := strconv.ParseUint(v, 10, 32)
		return uint32(n)
	}
	ddns := []string{"DDnsClient"}

	// A file with no DDnsClient folder gets a client with a new key; one with
	// Disabled true gets none.
	_, _, err := softcfg.Lookup(d, ddns, "Disabled")
	switch {
	case err != nil:
		s.newClient()
	case flag(ddns, "Disabled"):
		s.off()
	default:
		proxy := rpcapi.InternetSetting{
			ProxyType: rpcapi.ProxyType(number(ddns, "ProxyType")),
			ProxyPort: number(ddns, "ProxyPort"),
		}
		proxy.ProxyHostName, _ = str(ddns, "ProxyHostName")
		proxy.ProxyUsername, _ = str(ddns, "ProxyUsername")
		if v, ok := str(ddns, "ProxyPassword"); ok {
			if b, err := base64.StdEncoding.DecodeString(v); err == nil {
				proxy.ProxyPassword = string(scramble(b))
			}
		}
		proxy.CustomHttpHeader, _ = str(ddns, "CustomHttpHeader")

		var key []byte
		if v, ok := str(ddns, "Key"); ok {
			key, _ = base64.StdEncoding.DecodeString(v)
		}
		if name, _ := str(ddns, "LocalHostname"); len(key) != ddnsKeySize || !asciiEq(name, fakeMachineName) {
			s.newClient()
		} else {
			s.useKey(key)
		}
		s.proxy = proxy
	}

	srv := []string{"ServerConfiguration"}
	standalone := f.serverType == rpcapi.ServerTypeStandalone
	s.natOff = standalone && flag(srv, "DisableNatTraversal")
	s.azure = s.ddns && standalone && flag(srv, "EnableVpnAzure")
}
