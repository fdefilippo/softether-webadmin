// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package rpctest provides a fake SoftEther VPN Server JSON-RPC endpoint for
// tests.
package rpctest

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// FakeServer imitates the /api/ endpoint of vpnserver: HTTP Basic
// authentication (HTTP 401 without body on failure), JSON-RPC errors in an
// HTTP 200 response. Stop and Start keep the same address and the same TLS
// certificate. It is safe for concurrent use.
type FakeServer struct {
	cert tls.Certificate
	leaf *x509.Certificate
	addr string // host:port, fixed at creation

	startTime time.Time // GetServerStatus.StartTime: creation, then each restart by SetConfig

	mu           sync.Mutex
	listeners    map[uint32]bool
	cipher       string
	cipherList   string
	holds        map[string]*hold
	password     string
	requests     int
	methods      map[string]int
	stopOn       string // method after which the server stops, "" for none
	dropOn       string // method after which the connection is dropped, "" for none
	malformedOn  string // method applied before a malformed response
	dropBeforeOn string // method whose connection is dropped without applying it
	refuseOn     string // method answered once with refuseCode, not applied
	refuseCode   int
	refuseSkip   int    // calls of refuseOn that go through before the refusal
	replyOn      string // method answered once with replyWith, not applied
	replyWith    any
	unsupported  map[string]bool // methods answered with ERR_NOT_SUPPORTED: see AsStableEdition
	stable       bool            // AsStableEdition was called
	openVPNPorts string          // OpenVPNPortList_str of the Stable Edition
	srv          *http.Server    // nil while stopped
	ignoreDel    bool            // see IgnoreDeletes
	delAllOfKey  bool            // see DeleteAllOfKey
	relearnDel   bool            // see RelearnDeletes
	caLimit      int             // see SetCALimit
	crlLimit     int             // see SetCRLLimit
	ignoreAccess bool            // see IgnoreAccessWrites
	acRestricted bool            // see SetACRestricted
	radiusLimit  bool            // see SetRadiusRestricted

	lastParams map[string]json.RawMessage // raw params of the latest call, by method
	udpPorts   []uint32
	proto      map[string][]protoOpt          // OpenVPN, SSTP and WireGuard options
	protoRaw   map[string]rpcapi.ProtoOptions // GetProtoOptions replies overridden by SetProtoOptionsRaw
	ipsec      rpcapi.IPsecServices
	etherIP    []rpcapi.EtherIpId
	wgk        rpcapi.WgkList
	hubs       []FakeHub
	links      []FakeLink
	br         bridgeState // Local Bridges, adapters and caps, see bridges.go
	l3         l3State     // Virtual Layer 3 Switches, see l3.go
	serverType rpcapi.ServerType
	cluster    clusterState // the clustering configuration and status, see cluster.go

	logFiles   []FakeLogFile // see logfiles.go
	logChanges []logChange
	syslog     rpcapi.SyslogSetting

	cfg configState // GetConfig and SetConfig, see config.go

	// maxTLS is the highest TLS version the fake negotiates, 0 for any.
	maxTLS uint16

	inet internetState // DDNS, VPN Azure, NAT traversal, keep-alive and the special listeners, see internet.go

	conns connState // the TCP/IP connections of the server, see connections.go

	adminMsg         string               // what GetAdminMsg answers, see adminmsg.go
	adminOptDefaults []rpcapi.AdminOption // the Admin Options the server knows, nil for the 41 of the real server

	lastAuthHub string                      // Hub of the latest authenticated request, "" for the server administrator
	hubStatus   map[string]rpcapi.HubStatus // counters GetHubStatus reports, by Hub name in ASCII lower case
}

// FakeHub is a Virtual Hub of the fake server.
type FakeHub struct {
	Name     string
	Online   bool
	Type     rpcapi.HubType
	NoEnum   bool
	Password string // the plain text sent at creation; the real server keeps a hash
	// MaxSession is the session limit, 0 for none; Msg the message of the Hub.
	MaxSession uint32
	Msg        string
	// DefaultGateway and DefaultSubnet are the RPC_HUB_OPTION fields that
	// GetHub reports and SetHub replaces with what it receives: the gateway
	// and mask the WireGuard pages give to the sessions of the Hub.
	DefaultGateway, DefaultSubnet uint32
	// AdminOpts and ExtOpts are the Admin Options (in the order the server
	// lists them) and the Extended Options of the Hub, see hubadmin.go.
	AdminOpts, ExtOpts []FakeOpt
	// Created and LastLogin are what EnumHub reports; the zero time means a
	// Hub nobody has logged in to.
	Created, LastLogin time.Time
	// Users and Groups are what GetUser and GetGroup return, with HubName
	// empty, in the order the server lists them; see users.go.
	Users  []rpcapi.SetUser
	Groups []rpcapi.SetGroup

	logins map[string]fakeLogin // last login of the users, by name in ASCII lower case

	// The sessions and the MAC and IP tables, in the order they are listed;
	// see sessions.go.
	sessions []FakeSession
	macs     []rpcapi.EnumMacTableItem
	ips      []rpcapi.EnumIpTableItem

	// The Access List, in the order of the server, the Source IP Address Limit
	// List, and the lists the next SetAccessList and SetAcList store in place
	// of their own, nil for none; see access.go.
	access     []rpcapi.Access
	acs        []rpcapi.Ac
	accessNext []rpcapi.Access
	acNext     []rpcapi.Ac

	// SecureNAT: whether it is on, its options and the tables and counters it
	// shows while it runs; see securenat.go.
	snatState

	// The trusted CAs, in the order they were added; see ca.go.
	cas []fakeCA

	// The revoked certificates, in the order they were added; see crl.go.
	crls []fakeCRL

	// The RADIUS server of the Hub as the server holds it: RadiusServerName,
	// RadiusPort, RadiusSecret and RadiusRetryInterval; HubName is not used.
	radius rpcapi.Radius

	// The log settings of the Hub as the server holds them: the two boxes, the
	// two rotation cycles and the 16 packet log contents; HubName is not used.
	log rpcapi.HubLog
}

// protoOpt is one protocol option as the real server stores it: a type and the
// raw bytes of the value (string plus NUL, one byte for a bool, four little
// endian bytes for a uint32). The values are encoded here, not with
// internal/softether, which imports this package in its tests.
type protoOpt struct {
	name  string
	typ   uint32
	value []byte
}

const (
	optString uint32 = 1
	optBool   uint32 = 2
	optUint32 uint32 = 3
)

func strOpt(name, v string) protoOpt { return protoOpt{name, optString, append([]byte(v), 0)} }
func boolOpt(name string, v bool) protoOpt {
	b := byte(0)
	if v {
		b = 1
	}
	return protoOpt{name, optBool, []byte{b}}
}
func u32Opt(name string, v uint32) protoOpt {
	return protoOpt{name, optUint32, binary.LittleEndian.AppendUint32(nil, v)}
}

// validValue reports whether value is well formed for type typ.
func validValue(typ uint32, value []byte) bool {
	switch typ {
	case optString:
		n := len(value)
		return n > 0 && value[n-1] == 0 && !slices.Contains(value[:n-1], 0)
	case optBool:
		return len(value) == 1 && value[0] <= 1
	case optUint32:
		return len(value) == 4
	}
	return false
}

func randomKey(t testing.TB) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rpctest: random key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// freshKey is randomKey for the keys of a server reset while a test runs: the
// goroutine of a restart has no test to fail.
func freshKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return base64.StdEncoding.EncodeToString(b)
}

// initialProto is the protocol state of a freshly installed vpnserver
// 5.2.5189, with the two WireGuard keys it generated.
func initialProto(psk, key string) map[string][]protoOpt {
	return map[string][]protoOpt{
		"OpenVPN": {
			strOpt("DefaultClientOption", "dev-type tun,link-mtu 1500,tun-mtu 1500,cipher AES-128-CBC,auth SHA1,keysize 128,key-method 2,tls-client"),
			boolOpt("Enabled", true),
			boolOpt("Obfuscation", false),
			strOpt("ObfuscationMask", ""),
			u32Opt("PingSendInterval", 3000),
			boolOpt("PushDummyIPv4AddressOnL2Mode", true),
			u32Opt("Timeout", 30000),
		},
		"SSTP": {boolOpt("Enabled", true)},
		"WireGuard": {
			boolOpt("Enabled", true),
			strOpt("PresharedKey", psk),
			strOpt("PrivateKey", key),
		},
	}
}

// New starts a TLS fake server on 127.0.0.1 with an empty administrator
// password. It is stopped automatically when the test ends.
func New(t testing.TB) *FakeServer {
	t.Helper()
	cert, leaf := newCert(t)
	f := &FakeServer{startTime: time.Now().UTC(), cfg: configState{rev: 1, delay: defaultRestartDelay}, cert: cert, leaf: leaf, listeners: map[uint32]bool{443: true, 992: true, 1194: true, 5555: true}, cipher: "AES128-SHA", cipherList: "AES128-SHA;AES256-SHA;ECDHE-RSA-AES256-GCM-SHA384", holds: make(map[string]*hold)}
	f.udpPorts = []uint32{443, 992, 1194, 5555}
	f.proto = initialProto(randomKey(t), randomKey(t))
	f.protoRaw = map[string]rpcapi.ProtoOptions{}
	f.ipsec = rpcapi.IPsecServices{IPsec_Secret: "vpn", L2TP_DefaultHub: "DEFAULT"}
	f.hubs = []FakeHub{newFakeHub(0, "DEFAULT", true, rpcapi.HubTypeStandalone, false, "")}
	f.br.initBridges()
	f.inet = newInternetState()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("rpctest: listen: %v", err)
	}
	f.addr = ln.Addr().String()
	f.serve(ln)
	t.Cleanup(f.Stop)
	return f
}

func newCert(t testing.TB) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	cert, leaf, err := genCert()
	if err != nil {
		t.Fatalf("rpctest: %v", err)
	}
	return cert, leaf
}

// genCert makes a self-signed certificate and its key.
func genCert() (tls.Certificate, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rpctest fake vpnserver"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf, nil
}

// serve starts an http.Server on ln. f.mu must not be held.
func (f *FakeServer) serve(ln net.Listener) {
	srv := &http.Server{
		Handler:           http.HandlerFunc(f.handle),
		ErrorLog:          log.New(io.Discard, "", 0), // silence TLS handshake noise
		ReadHeaderTimeout: 10 * time.Second,
	}
	base := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		cert := f.cert
		return &cert, nil
	}, MinVersion: tls.VersionTLS12}
	// SetMaxTLSVersion holds for the connections that come after it.
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		f.mu.Lock()
		max := f.maxTLS
		f.mu.Unlock()
		if max == 0 {
			return nil, nil
		}
		c := base.Clone()
		c.GetConfigForClient = nil
		c.MaxVersion = max
		return c, nil
	}
	tlsLn := tls.NewListener(ln, base)
	f.mu.Lock()
	if f.cfg.halted || f.srv != nil {
		// Stopped by the test, or already listening (Start and a restart
		// at once): the check and the start are one step under f.mu.
		f.mu.Unlock()
		ln.Close()
		return
	}
	f.srv = srv
	f.mu.Unlock()
	go srv.Serve(tlsLn)
}

// SetMaxTLSVersion makes the fake negotiate at most the TLS version v
// (tls.VersionTLS12: a server built without TLS 1.3) on the connections that
// come after the call; 0 removes the limit.
func (f *FakeServer) SetMaxTLSVersion(v uint16) {
	f.mu.Lock()
	f.maxTLS = v
	f.mu.Unlock()
}

// Stop closes the listener and all connections. Calling it twice is a no-op.
func (f *FakeServer) Stop() {
	f.mu.Lock()
	srv := f.srv
	f.srv = nil
	f.cfg.halted = true // a restart under way does not reopen it
	f.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
}

// Start restarts a stopped server on the same address with the same
// certificate. It is a no-op if the server is running. The password and the
// request counter are kept.
func (f *FakeServer) Start() {
	f.mu.Lock()
	running := f.srv != nil
	f.cfg.halted = false
	f.mu.Unlock()
	if running {
		return
	}
	if err := f.listen(); err != nil {
		panic("rpctest: " + err.Error())
	}
}

// listen opens the address of the fake and serves on it, unless the fake is
// stopped by the test or already listening, then or while it waits for the
// port. f.mu must not be held.
func (f *FakeServer) listen() error {
	var ln net.Listener
	var err error
	for i := 0; i < 50; i++ { // the port may linger briefly after Close
		f.mu.Lock()
		done := f.cfg.halted || f.srv != nil
		f.mu.Unlock()
		if done {
			return nil
		}
		if ln, err = net.Listen("tcp", f.addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("cannot re-listen on %s: %w", f.addr, err)
	}
	f.serve(ln)
	return nil
}

// SetPassword sets the server administrator password; "" means empty, in
// which case any credential is accepted.
func (f *FakeServer) SetPassword(p string) {
	f.mu.Lock()
	f.password = p
	f.cfg.adminHash = nil
	f.mu.Unlock()
}

// SetCipherList changes the server-advertised cipher choices for tests.
func (f *FakeServer) SetCipherList(list string) {
	f.mu.Lock()
	f.cipherList = list
	f.mu.Unlock()
}

// StopAfter arms a one-shot hook: when the server receives method it applies
// it, then stops (as by Stop) and aborts the connection without writing a
// response. This simulates "request possibly applied, response lost, server
// gone". Call Start to bring the server back.
func (f *FakeServer) StopAfter(method string) {
	f.mu.Lock()
	f.stopOn = method
	f.mu.Unlock()
}

// DropAfter arms a one-shot hook: when the server receives method it applies
// it and aborts the connection without writing a response, but keeps running.
func (f *FakeServer) DropAfter(method string) {
	f.mu.Lock()
	f.dropOn = method
	f.mu.Unlock()
}

// DropBefore arms a one-shot hook: when the (authenticated) server receives
// method it does NOT apply it and aborts the connection without a response;
// the server keeps running. A (forbidden) retry of the method would therefore
// reach the server and be applied.
func (f *FakeServer) DropBefore(method string) {
	f.mu.Lock()
	f.dropBeforeOn = method
	f.mu.Unlock()
}

// RefuseOnce arms a one-shot hook: the next call of method is not applied and
// gets the JSON-RPC error code (a SoftEther error number) with message
// "refused by fake".
func (f *FakeServer) RefuseOnce(method string, code int) {
	f.mu.Lock()
	f.refuseOn, f.refuseCode, f.refuseSkip = method, code, 0
	f.mu.Unlock()
}

// developerOnlyMethods are the JSON-RPC methods of SoftEther VPN Developer
// Edition 5.x that the Stable Edition 4.x does not have (Admin.c of both,
// 4.44 and 5.02); the Stable Edition answers them with ERR_NOT_SUPPORTED. Its
// own spelling of the DDNS proxy methods (Get/SetDDnsInternetSettng, with the
// typo) is served on the Stable Edition only, see stableSpelling.
var developerOnlyMethods = []string{
	"AddWgk", "DeleteWgk", "EnumWgk",
	"GetPortsUDP", "SetPortsUDP",
	"GetProtoOptions", "SetProtoOptions",
	"GetServerCipherList",
	"GetDDnsInternetSetting", "SetDDnsInternetSetting",
}

// Unsupported makes the server answer each of methods with ERR_NOT_SUPPORTED
// (33) from now on, whatever the edition: a server that lacks them.
func (f *FakeServer) Unsupported(methods ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unsupported == nil {
		f.unsupported = map[string]bool{}
	}
	for _, m := range methods {
		f.unsupported[m] = true
	}
}

// AsStableEdition makes the server answer the methods that only the
// Developer Edition has with ERR_NOT_SUPPORTED (33), as SoftEther VPN Stable
// Edition 4.x does, from now on. What Unsupported made unsupported before
// stays so, and what comes after is added: the two can be called in any order.
func (f *FakeServer) AsStableEdition() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unsupported == nil {
		f.unsupported = map[string]bool{}
	}
	for _, m := range developerOnlyMethods {
		f.unsupported[m] = true
	}
	f.stable, f.openVPNPorts = true, "1194"
}

// OpenVPNPortList is the OpenVPN UDP port list of a server made Stable
// Edition by AsStableEdition, which keeps it in OpenVpnSstpConfig.
func (f *FakeServer) OpenVPNPortList() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.openVPNPorts
}

// RefuseAfter is RefuseOnce for the call of method that comes after skip
// others, which are served as usual: it fails the second read of a request
// that reads twice.
func (f *FakeServer) RefuseAfter(method string, skip, code int) {
	f.mu.Lock()
	f.refuseOn, f.refuseCode, f.refuseSkip = method, code, skip
	f.mu.Unlock()
}

// ReplyOnce makes the next call of method answer result, without applying
// it: a reply the real server should never give, for the client's checks.
func (f *FakeServer) ReplyOnce(method string, result any) {
	f.mu.Lock()
	f.replyOn, f.replyWith = method, result
	f.mu.Unlock()
}

// MalformedAfter applies method once and then responds with invalid JSON.
func (f *FakeServer) MalformedAfter(method string) {
	f.mu.Lock()
	f.malformedOn = method
	f.mu.Unlock()
}

// MethodCount returns how many times a JSON-RPC method was received, counting
// every well-formed request, including those refused with HTTP 401.
func (f *FakeServer) MethodCount(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.methods[method]
}

// Requests returns the number of HTTP requests received, including refused
// ones.
func (f *FakeServer) Requests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

// URL returns the complete API URL (https://127.0.0.1:port/api/), ready to be
// passed to rpc.NewClient.
func (f *FakeServer) URL() string { return "https://" + f.addr + "/api/" }

// Cert returns the current server certificate.
func (f *FakeServer) Cert() *x509.Certificate { f.mu.Lock(); defer f.mu.Unlock(); return f.leaf }

// SetHubs replaces the Virtual Hubs with stand-alone, online ones without a
// password; the default is DEFAULT.
func (f *FakeServer) SetHubs(names ...string) {
	f.mu.Lock()
	f.hubs = nil
	for i, n := range names {
		f.hubs = append(f.hubs, newFakeHub(i, n, true, rpcapi.HubTypeStandalone, false, ""))
	}
	f.hubStatus = nil
	f.dropOrphanLinks()
	f.mu.Unlock()
}

// SetHubTimes sets the creation and last login times EnumHub reports for the
// Hub, whichever way its name is spelled.
func (f *FakeServer) SetHubTimes(name string, created, lastLogin time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(name); i >= 0 {
		f.hubs[i].Created, f.hubs[i].LastLogin = created, lastLogin
	}
}

// Hubs returns a copy of the Virtual Hubs, in creation order.
func (f *FakeServer) Hubs() []FakeHub {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.Clone(f.hubs)
	for i := range out {
		out[i].AdminOpts, out[i].ExtOpts = slices.Clone(out[i].AdminOpts), slices.Clone(out[i].ExtOpts)
		out[i].log.PacketLogConfig = slices.Clone(out[i].log.PacketLogConfig)
		cloneHubLists(&out[i])
	}
	return out
}

// SetServerType sets the server type GetFarmSetting reports and CreateHub,
// SetHubOnline and DeleteHub honour: stand-alone (the default), cluster
// controller or cluster member.
func (f *FakeServer) SetServerType(t rpcapi.ServerType) {
	f.mu.Lock()
	f.serverType = t
	f.mu.Unlock()
}

// LastParams returns the raw params of the latest call of method, recorded
// whether or not the call succeeded, or nil if it was never called.
func (f *FakeServer) LastParams(method string) json.RawMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.lastParams[method])
}

// SetProtoOptionsRaw makes GetProtoOptions(protocol) reply exactly p, however
// malformed, until it is cleared by passing the zero ProtoOptions{}. Set calls
// keep working against the normal state.
func (f *FakeServer) SetProtoOptionsRaw(protocol string, p rpcapi.ProtoOptions) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.Protocol == "" && p.Name == nil && p.Type == nil && p.Value == nil {
		delete(f.protoRaw, protocol)
		return
	}
	f.protoRaw[protocol] = p
}

// EtherIP returns the EtherIP / L2TPv3 ID settings.
func (f *FakeServer) EtherIP() []rpcapi.EtherIpId {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.etherIP)
}

// Wgk returns the WireGuard client keys.
func (f *FakeServer) Wgk() rpcapi.WgkList {
	f.mu.Lock()
	defer f.mu.Unlock()
	return rpcapi.WgkList{Key: slices.Clone(f.wgk.Key), Hub: slices.Clone(f.wgk.Hub), User: slices.Clone(f.wgk.User)}
}

// IPsec returns the IPsec services settings.
func (f *FakeServer) IPsec() rpcapi.IPsecServices {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ipsec
}

// PortsUDP returns the UDP ports list.
func (f *FakeServer) PortsUDP() []uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.udpPorts)
}

// ProtoOption returns the type and raw value of one protocol option.
func (f *FakeServer) ProtoOption(protocol, name string) (typ uint32, value []byte, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range f.proto[protocol] {
		if o.name == name {
			return o.typ, slices.Clone(o.value), true
		}
	}
	return 0, nil, false
}

type hold struct {
	arrived  chan struct{}
	released chan struct{}
	once     sync.Once
	arrival  sync.Once
}

// HoldMethod suspends matching authenticated requests until release or cancellation.
func (f *FakeServer) HoldMethod(method string) (<-chan struct{}, func()) {
	h := &hold{arrived: make(chan struct{}), released: make(chan struct{})}
	f.mu.Lock()
	previous := f.holds[method]
	f.holds[method] = h
	f.mu.Unlock()
	if previous != nil {
		previous.once.Do(func() { close(previous.released) })
	}
	return h.arrived, func() { h.once.Do(func() { close(h.released) }) }
}

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`

	// adminHub is the Virtual Hub the request is authenticated for, "" for
	// the server administrator. Set by handle, never decoded.
	adminHub string
}

func (f *FakeServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests++
	f.mu.Unlock()

	// Parse first so that every request is counted by method, including
	// those refused by the authentication check below.
	var req request
	decodeErr := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	if decodeErr == nil {
		f.mu.Lock()
		if f.methods == nil {
			f.methods = map[string]int{}
		}
		f.methods[req.Method]++
		f.mu.Unlock()
	}

	adminHub, ok := f.authenticate(r)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized) // no JSON body, like vpnserver
		return
	}
	req.adminHub = adminHub
	f.mu.Lock()
	f.lastAuthHub = adminHub
	f.mu.Unlock()
	// The call is a connection of the server until its reply.
	defer f.callStarted(r.RemoteAddr)()
	if decodeErr != nil {
		reply(w, nil, nil, 1, "parse error")
		return
	}
	f.mu.Lock()
	if f.lastParams == nil {
		f.lastParams = map[string]json.RawMessage{}
	}
	f.lastParams[req.Method] = slices.Clone(req.Params)
	stop, drop, dropBefore := f.stopOn == req.Method, f.dropOn == req.Method, f.dropBeforeOn == req.Method
	if stop {
		f.stopOn = ""
	}
	if drop {
		f.dropOn = ""
	}
	if dropBefore {
		f.dropBeforeOn = ""
	}
	malformed := f.malformedOn == req.Method
	if malformed {
		f.malformedOn = ""
	}
	refuse, refuseCode := f.refuseOn == req.Method, f.refuseCode
	if refuse && f.refuseSkip > 0 {
		f.refuseSkip--
		refuse = false
	}
	if refuse {
		f.refuseOn = ""
	}
	canned, cannedOut := f.replyOn == req.Method, f.replyWith
	if canned {
		f.replyOn, f.replyWith = "", nil
	}
	unsupported := f.unsupported[req.Method]
	h := f.holds[req.Method]
	f.mu.Unlock()
	if unsupported {
		reply(w, req.ID, nil, 33, "Error code 33: Unsupported.")
		return
	}
	if canned {
		reply(w, req.ID, cannedOut, 0, "")
		return
	}
	if refuse {
		reply(w, req.ID, nil, refuseCode, "refused by fake")
		return
	}
	if h != nil {
		h.arrival.Do(func() { close(h.arrived) })
		select {
		case <-h.released:
		case <-r.Context().Done():
			return
		}
	}
	if dropBefore {
		panic(http.ErrAbortHandler) // not applied, connection killed
	}
	if stop || drop {
		// Apply the method, discard the response, kill the connection.
		f.dispatch(httptest.NewRecorder(), req)
		if stop {
			f.Stop()
		}
		panic(http.ErrAbortHandler)
	}
	if malformed {
		f.dispatch(httptest.NewRecorder(), req)
		_, _ = w.Write([]byte("{invalid"))
		return
	}
	f.waitInternet(r, req)
	f.dispatch(w, req)
}

func (f *FakeServer) dispatch(w http.ResponseWriter, req request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out any
	invalid := func() { reply(w, req.ID, nil, 1, "invalid parameters") }
	if req.adminHub != "" {
		if e := f.hubAdminGate(req); e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
	}
	switch req.Method {
	case "Test":
		var p rpcapi.Test
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		p.StrValue = strconv.FormatUint(uint64(p.IntValue), 10)
		out = p
	case "Flush":
		// The real server writes the configuration file and answers the
		// number of bytes written; the fake has no file.
		var p rpcapi.Test
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		out = rpcapi.Test{}
	case "GetServerInfo":
		out = rpcapi.ServerInfo{ServerProductName: "SoftEther VPN Server (Fake)", ServerVersionString: "Version 5.02 Build 5189 (English)", ServerBuildInfoString: "Compiled 2024/08/01 by fake", ServerHostName: "fake-vpnserver", OsProductName: "Linux (fake)", OsType: f.osType(), ServerType: f.serverType}
	case "GetServerStatus":
		out = rpcapi.ServerStatus{ServerType: f.serverType, NumHubTotal: 1, StartTime: rpcapi.Time{Time: f.startTime}, CurrentTime: rpcapi.Time{Time: time.Now().UTC()}}
	case "SetServerPassword":
		var p rpcapi.SetPassword
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		f.password = p.PlainTextPassword
		f.cfg.adminHash = nil
		out = p
	case "EnumListener":
		list := rpcapi.ListenerList{ListenerList: []rpcapi.ListenerListItem{}}
		for port, enable := range f.listeners {
			list.ListenerList = append(list.ListenerList, rpcapi.ListenerListItem{Ports: port, Enables: enable})
		}
		sort.Slice(list.ListenerList, func(i, j int) bool { return list.ListenerList[i].Ports < list.ListenerList[j].Ports })
		out = list
	case "CreateListener", "DeleteListener", "EnableListener":
		var p rpcapi.Listener
		if json.Unmarshal(req.Params, &p) != nil || p.Port == 0 || p.Port > 65535 {
			invalid()
			return
		}
		_, exists := f.listeners[p.Port]
		if req.Method == "CreateListener" {
			if exists {
				reply(w, req.ID, nil, 54, "listener exists")
				return
			}
			f.listeners[p.Port] = true
		} else {
			if !exists {
				reply(w, req.ID, nil, 53, "listener not found")
				return
			}
			if req.Method == "DeleteListener" {
				delete(f.listeners, p.Port)
			} else {
				f.listeners[p.Port] = p.Enable
			}
		}
		out = p
	case "GetServerCert":
		key, err := x509.MarshalPKCS8PrivateKey(f.cert.PrivateKey)
		if err != nil {
			invalid()
			return
		}
		if req.adminHub != "" {
			key = nil // a Virtual Hub Administrator gets the certificate, not its private key
		}
		out = rpcapi.KeyPair{Cert: f.cert.Certificate[0], Key: key, Flag1: 1, Chain: f.cert.Certificate[1:]}
	case "SetServerCert":
		var p rpcapi.KeyPair
		if json.Unmarshal(req.Params, &p) != nil {
			reply(w, req.ID, nil, 4, "invalid key pair")
			return
		}
		certPEM := p.Cert
		if block, _ := pem.Decode(certPEM); block == nil {
			certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Cert})
		}
		keyPEM := p.Key
		if block, _ := pem.Decode(keyPEM); block == nil {
			keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p.Key})
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			reply(w, req.ID, nil, 4, "invalid key pair")
			return
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			reply(w, req.ID, nil, 4, "invalid key pair")
			return
		}
		pair.Leaf = leaf
		pair.Certificate = append(pair.Certificate, p.Chain...)
		f.cert = pair
		f.leaf = leaf
		p.Flag1 = 1
		out = p
	case "GetServerCipher":
		out = rpcapi.Str{String: f.cipher}
	case "GetServerCipherList":
		out = rpcapi.Str{String: f.cipherList}
	case "SetServerCipher":
		var p rpcapi.Str
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		f.cipher = p.String
		out = p
	case "GetPortsUDP":
		out = omitEmpty(map[string]any{"Ports_u32": f.udpPorts})
	case "SetPortsUDP":
		var p rpcapi.UDPPorts
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		f.udpPorts = slices.Clone(p.Ports)
		out = p
	case "GetProtoOptions":
		var p rpcapi.ProtoOptions
		if json.Unmarshal(req.Params, &p) != nil || f.proto[p.Protocol] == nil {
			reply(w, req.ID, nil, 38, "invalid parameter")
			return
		}
		if raw, ok := f.protoRaw[p.Protocol]; ok {
			out = raw
			break
		}
		var names []string
		var types []uint32
		var values [][]byte
		for _, o := range f.proto[p.Protocol] {
			names, types, values = append(names, o.name), append(types, o.typ), append(values, o.value)
		}
		out = map[string]any{"Name_str": names, "Type_u32": types, "Value_bin": values}
	case "SetProtoOptions":
		var p rpcapi.ProtoOptions
		if json.Unmarshal(req.Params, &p) != nil || f.proto[p.Protocol] == nil || len(p.Type) != len(p.Name) || len(p.Value) != len(p.Name) {
			reply(w, req.ID, nil, 38, "invalid parameter")
			return
		}
		cur := f.proto[p.Protocol]
		next := slices.Clone(cur)
		for i, name := range p.Name {
			j := slices.IndexFunc(next, func(o protoOpt) bool { return o.name == name })
			if j < 0 || next[j].typ != p.Type[i] || !validValue(p.Type[i], p.Value[i]) {
				reply(w, req.ID, nil, 38, "invalid parameter")
				return
			}
			next[j].value = slices.Clone(p.Value[i])
		}
		f.proto[p.Protocol] = next // nothing was applied before every option was checked
		out = p
	case "GetOpenVpnSstpConfig":
		// Exactly the two keys the real server sends, no port list; the
		// Stable Edition adds its OpenVPN UDP ports.
		m := map[string]any{"EnableOpenVPN_bool": f.enabled("OpenVPN"), "EnableSSTP_bool": f.enabled("SSTP")}
		if f.stable {
			m["OpenVPNPortList_str"] = f.openVPNPorts
		}
		out = m
	case "SetOpenVpnSstpConfig":
		var p rpcapi.OpenVpnSstpConfig
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		f.setEnabled("OpenVPN", p.EnableOpenVPN)
		f.setEnabled("SSTP", p.EnableSSTP)
		if f.stable {
			// The Stable Edition sets the list from the call, empty if absent.
			f.openVPNPorts = p.OpenVPNPortList
		}
		out = p
	case "GetIPsecServices":
		out = f.ipsec
	case "SetIPsecServices":
		var p rpcapi.IPsecServices
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		f.ipsec = p
		out = p
	case "EnumEtherIpId":
		out = map[string]any{"Settings": append([]rpcapi.EtherIpId{}, f.etherIP...), "NumItem_u32": len(f.etherIP)}
	case "AddEtherIpId", "DeleteEtherIpId":
		var p rpcapi.EtherIpId
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		i := slices.IndexFunc(f.etherIP, func(e rpcapi.EtherIpId) bool { return e.Id == p.Id })
		switch {
		case req.Method == "AddEtherIpId" && i >= 0:
			f.etherIP[i] = p // an existing ID is overwritten silently
		case req.Method == "AddEtherIpId":
			f.etherIP = append(f.etherIP, p)
		case i < 0:
			reply(w, req.ID, nil, 29, "not found")
			return
		default:
			f.etherIP = slices.Delete(f.etherIP, i, i+1)
		}
		out = p
	case "EnumWgk":
		out = omitEmpty(map[string]any{"Key_str": f.wgk.Key, "Hub_str": f.wgk.Hub, "User_str": f.wgk.User})
	case "AddWgk", "DeleteWgk":
		var p rpcapi.WgkList
		if json.Unmarshal(req.Params, &p) != nil || (req.Method == "AddWgk" && (len(p.Hub) != len(p.Key) || len(p.User) != len(p.Key))) {
			invalid()
			return
		}
		for _, key := range p.Key {
			exists := slices.Contains(f.wgk.Key, key)
			if req.Method == "AddWgk" && exists {
				reply(w, req.ID, nil, 112, "object exists")
				return
			}
			if req.Method == "DeleteWgk" && !exists {
				reply(w, req.ID, nil, 29, "not found")
				return
			}
		}
		for i, key := range p.Key {
			if req.Method == "AddWgk" {
				f.wgk.Key, f.wgk.Hub, f.wgk.User = append(f.wgk.Key, key), append(f.wgk.Hub, p.Hub[i]), append(f.wgk.User, p.User[i])
				continue
			}
			j := slices.Index(f.wgk.Key, key)
			f.wgk.Key, f.wgk.Hub, f.wgk.User = slices.Delete(f.wgk.Key, j, j+1), slices.Delete(f.wgk.Hub, j, j+1), slices.Delete(f.wgk.User, j, j+1)
		}
		out = p
	case "EnumHub":
		list := rpcapi.EnumHub{HubList: []rpcapi.EnumHubItem{}}
		for _, h := range f.hubs {
			if req.adminHub != "" && !asciiEq(h.Name, req.adminHub) {
				continue // a Virtual Hub Administrator sees its own Hub only
			}
			list.HubList = append(list.HubList, rpcapi.EnumHubItem{
				HubName: h.Name, Online: h.Online, HubType: h.Type,
				CreatedTime: rpcapi.Time{Time: h.Created}, LastLoginTime: rpcapi.Time{Time: h.LastLogin},
			})
		}
		list.NumHub = uint32(len(list.HubList))
		out = list
	case "GetFarmSetting", "SetFarmSetting", "EnumFarmMember", "GetFarmInfo", "GetFarmConnectionStatus":
		result, e := f.clusterCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "CreateHub":
		var p rpcapi.CreateHub
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		if f.serverType == rpcapi.ServerTypeFarmMember {
			reply(w, req.ID, nil, 46, "not a farm controller")
			return
		}
		// Like the real server: a longer name is truncated, then checked.
		name := p.HubName
		if len(name) > 255 {
			name = name[:255]
		}
		controller := f.serverType == rpcapi.ServerTypeFarmController
		if !validHubName(name) || (p.HubType != rpcapi.HubTypeStandalone) != controller ||
			p.HubType > rpcapi.HubTypeFarmDynamic {
			reply(w, req.ID, nil, 38, "invalid parameter")
			return
		}
		if f.hubIndex(name) >= 0 {
			reply(w, req.ID, nil, 57, "hub exists")
			return
		}
		f.hubs = append(f.hubs, newFakeHub(len(f.hubs), name, p.Online, p.HubType, p.NoEnum, p.AdminPasswordPlainText))
		out = p // the real server echoes the request, password and MaxSession included
	case "GetHub":
		var p rpcapi.CreateHub
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		// StGetHub: a Cluster Member answers 46 before it looks at the name.
		if f.serverType == rpcapi.ServerTypeFarmMember {
			reply(w, req.ID, nil, errHubNotFarm.code, errHubNotFarm.msg)
			return
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			reply(w, req.ID, nil, 8, "hub not found")
			return
		}
		h := f.hubs[i]
		// No password: the server zeroes the hashes. MaxSession is the
		// limit of the Hub, which is 0 at creation (SiSetDefaultHubOption).
		out = rpcapi.CreateHub{HubName: h.Name, Online: h.Online, MaxSession: h.MaxSession, NoEnum: h.NoEnum, HubType: h.Type,
			DefaultGateway: h.DefaultGateway, DefaultSubnet: h.DefaultSubnet}
	case "SetHubOnline":
		var p rpcapi.SetHubOnline
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		if f.serverType == rpcapi.ServerTypeFarmMember {
			reply(w, req.ID, nil, 46, "not a farm controller")
			return
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			reply(w, req.ID, nil, 8, "hub not found")
			return
		}
		if req.adminHub != "" && f.hubAdminOption(i, onlineOption(p.Online)) != 0 {
			reply(w, req.ID, nil, errRight.code, errRight.msg)
			return
		}
		f.hubs[i].Online = p.Online
		out = p
	case "DeleteHub":
		var p rpcapi.DeleteHub
		if json.Unmarshal(req.Params, &p) != nil {
			invalid()
			return
		}
		if f.serverType == rpcapi.ServerTypeFarmMember {
			reply(w, req.ID, nil, 46, "not a farm controller")
			return
		}
		i := f.hubIndex(p.HubName)
		if i < 0 {
			reply(w, req.ID, nil, 8, "hub not found")
			return
		}
		name := f.hubs[i].Name
		f.hubs = slices.Delete(f.hubs, i, i+1)
		delete(f.hubStatus, asciiLower(name))
		f.dropOrphanLinks() // the cascades of a Hub go with it
		// The IPsec default Hub falls back to DEFAULT while that Hub exists
		// (observed on vpnserver 5.2.5189), and to empty otherwise.
		if asciiEq(f.ipsec.L2TP_DefaultHub, name) {
			f.ipsec.L2TP_DefaultHub = ""
			if f.hubIndex("DEFAULT") >= 0 {
				f.ipsec.L2TP_DefaultHub = "DEFAULT"
			}
		}
		// EtherIP IDs and WireGuard keys that name the Hub stay, orphaned.
		out = p
	case "MakeOpenVpnConfigFile":
		if !f.enabled("OpenVPN") {
			reply(w, req.ID, nil, 142, "OpenVPN is not enabled")
			return
		}
		out = rpcapi.ReadLogFile{FilePath: "openvpn_sample.zip", Buffer: sampleOpenVpnZip()}
	case "SetHub", "GetHubStatus", "GetHubAdminOptions", "SetHubAdminOptions", "GetHubExtOptions", "SetHubExtOptions", "GetHubMsg", "SetHubMsg", "GetHubRadius", "SetHubRadius", "GetHubLog", "SetHubLog":
		result, e := f.hubCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "CreateUser", "SetUser", "GetUser", "DeleteUser", "EnumUser", "CreateGroup", "SetGroup", "GetGroup", "DeleteGroup", "EnumGroup":
		result, e := f.userCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "CreateLink", "GetLink", "SetLink", "EnumLink", "SetLinkOnline", "SetLinkOffline", "DeleteLink", "RenameLink", "GetLinkStatus":
		result, e := f.linkCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "GetBridgeSupport", "GetCaps", "EnumEthernet", "EnumLocalBridge", "AddLocalBridge", "DeleteLocalBridge", "EnumEthVLan", "SetEnableEthVLan":
		result, e := f.bridgeCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "EnumL3Switch", "AddL3Switch", "DelL3Switch", "StartL3Switch", "StopL3Switch", "AddL3If", "DelL3If", "EnumL3If", "AddL3Table", "DelL3Table", "EnumL3Table":
		result, e := f.l3Call(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "EnumSession", "GetSessionStatus", "DeleteSession", "EnumMacTable", "DeleteMacTable", "EnumIpTable", "DeleteIpTable":
		result, e := f.sessionCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "EnableSecureNAT", "DisableSecureNAT", "GetSecureNATOption", "SetSecureNATOption", "GetSecureNATStatus", "EnumNAT", "EnumDHCP":
		result, e := f.secureNATCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "EnumAccess", "SetAccessList", "GetAcList", "SetAcList":
		result, e := f.accessCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "EnumCa", "GetCa", "AddCa", "DeleteCa":
		result, e := f.caCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "EnumCrl", "GetCrl", "AddCrl", "SetCrl", "DelCrl":
		result, e := f.crlCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "RebootServer":
		result, e := f.rebootCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "GetConfig", "SetConfig":
		result, e := f.configCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "EnumLogFile", "ReadLogFile":
		result, e := f.logFileCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "GetDDnsClientStatus", "ChangeDDnsClientHostname", "GetDDnsInternetSetting", "SetDDnsInternetSetting",
		"GetDDnsInternetSettng", "SetDDnsInternetSettng",
		"GetAzureStatus", "SetAzureStatus", "GetKeep", "SetKeep", "GetSpecialListener", "SetSpecialListener":
		result, e := f.internetCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "GetSysLog", "SetSysLog":
		result, e := f.syslogCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "EnumConnection", "GetConnectionInfo", "DisconnectConnection":
		result, e := f.connCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	case "GetAdminMsg", "GetDefaultHubAdminOptions":
		result, e := f.adminInfoCall(req)
		if e != nil {
			reply(w, req.ID, nil, e.code, e.msg)
			return
		}
		out = result
	default:
		// A method the fake has not got: SoftEther 5.x answers ERR_NOT_SUPPORTED
		// (33) to any name its dispatcher does not know (AdminDispatch,
		// JsonRpcProcRequestObject), as it does to one the edition lacks.
		reply(w, req.ID, nil, errHubNotSupported.code, errHubNotSupported.msg)
		return
	}
	reply(w, req.ID, out, 0, "")
}

// hubIndex returns the index of the Hub called name, compared without regard
// to case like the real server (ASCII letters only, as StrCmpi), or -1. f.mu
// is held.
func (f *FakeServer) hubIndex(name string) int {
	return slices.IndexFunc(f.hubs, func(h FakeHub) bool { return asciiEq(h.Name, name) })
}

// validHubName mirrors softether.CheckHubName: this package cannot import
// internal/softether, whose tests import it. The name is non-empty, at most 255
// bytes, made of letters, digits, space and ( ) - _ # % & . only, with no space
// or dot at either end.
func validHubName(name string) bool {
	if name == "" || len(name) > 255 {
		return false
	}
	for _, c := range name {
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune(" ()-_#%&.", c)
		if !ok {
			return false
		}
	}
	return !strings.ContainsAny(name[:1], " .") && !strings.ContainsAny(name[len(name)-1:], " .")
}

// enabled reports the shared Enabled option of OpenVPN or SSTP. f.mu is held.
func (f *FakeServer) enabled(protocol string) bool {
	for _, o := range f.proto[protocol] {
		if o.name == "Enabled" {
			return o.value[0] == 1
		}
	}
	return false
}

// setEnabled changes the shared Enabled option. f.mu is held.
func (f *FakeServer) setEnabled(protocol string, v bool) {
	for i, o := range f.proto[protocol] {
		if o.name == "Enabled" {
			f.proto[protocol][i] = boolOpt("Enabled", v)
		}
	}
}

// omitEmpty drops the empty slices of m: the real server answers {} for an
// empty array.
func omitEmpty(m map[string]any) map[string]any {
	for k, v := range m {
		if rv := reflect.ValueOf(v); rv.Kind() == reflect.Slice && rv.Len() == 0 {
			delete(m, k)
		}
	}
	return m
}

// sampleOpenVpnZip builds the archive MakeOpenVpnConfigFile returns, with the
// two files the tests care about.
func sampleOpenVpnZip() []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range []struct{ name, body string }{
		{"readme.txt", "Fake OpenVPN sample configuration.\n"},
		{"fake_openvpn_remote_access_l3.ovpn", "client\ndev tun\nproto udp\nremote 127.0.0.1 1194\n"},
	} {
		w, err := zw.Create(e.name)
		if err != nil {
			panic(err) // writing to a bytes.Buffer cannot fail
		}
		_, _ = w.Write([]byte(e.body))
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// reply writes a JSON-RPC response; code != 0 makes it an error response.
// Both are HTTP 200, like vpnserver.
func reply(w http.ResponseWriter, id json.RawMessage, result any, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := map[string]any{"jsonrpc": "2.0", "id": id}
	if code != 0 {
		resp["error"] = map[string]any{"code": code, "message": msg}
	} else {
		resp["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
