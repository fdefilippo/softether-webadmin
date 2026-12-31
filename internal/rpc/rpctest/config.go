// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

// GetConfig and SetConfig, as vpnserver 5.2.5189 behaves (Cedar/Admin.c:
// StGetConfig, StSetConfig; Cedar/Server.c: SiLoadConfigurationCfg, SiWriteConfigurationToCfg).
//
// The text GetConfig returns is a small subset of the real file: the revision,
// the listeners, the part of ServerConfiguration the panel checks, the
// DDnsClient folder and what the Internet services keep in the file (see
// internet.go), and a folder per Virtual Hub. SetConfig answers at once, then restarts the server as the
// real one does: after a delay it stops listening, loads the file, runs the
// hook of OnRestart and listens again on the same address. RebootServer
// restarts it the same way, with the state it has or, asked to reset it, with
// the initial configuration (rebootCall).

// configFileName is the FileName of GetConfig on 5.2.
const configFileName = "$vpn_server.config"

// defaultRestartDelay is how long after its reply SetConfig keeps the fake up.
const defaultRestartDelay = 50 * time.Millisecond

// emptyPasswordHash is SHA-0 of "", what a server with no administrator
// password stores. The fake has no SHA-0: only equality matters.
var emptyPasswordHash = []byte{
	0xf9, 0x6c, 0xea, 0x19, 0x8a, 0xd1, 0xdd, 0x56, 0x17, 0xac,
	0x08, 0x4a, 0x3d, 0x92, 0xc6, 0x10, 0x77, 0x08, 0xc0, 0xef,
}

// configState is the state of the fake that GetConfig and SetConfig add. The
// zero values of rev and delay are replaced by New.
type configState struct {
	rev   uint32
	delay time.Duration
	// adminHash is the HashedPassword a restored file left, until the next
	// SetServerPassword or SetPassword; nil means the one of the password.
	adminHash []byte
	onRestart func()
	restarts  int
	resets    int // the restarts that were a "Restore to Factory Default"
	last      []byte
	// tlsOff are Tls_Disable1_0 to Tls_Disable1_3 of ServerConfiguration, which
	// a real server reads only when it starts and no RPC call changes.
	tlsOff [4]bool
	// halted is set by Stop and cleared by Start: a restart under way does not
	// reopen a server a test has stopped.
	halted    bool
	restartMu sync.Mutex // one restart at a time
}

// SetRestartDelay sets how long after the reply of SetConfig or RebootServer
// the fake keeps answering before it restarts; the default is 50 ms. A delay too short for
// the reply to be written can cut it.
func (f *FakeServer) SetRestartDelay(d time.Duration) {
	f.mu.Lock()
	f.cfg.delay = d
	f.mu.Unlock()
}

// OnRestart sets a function that runs on every restart caused by SetConfig,
// SetFarmSetting or RebootServer, once the file, the role or the reset is
// applied and while the server is stopped, before it listens again: a test
// uses it to do what the file's contents would do on a real server. It must
// not call SetConfig or RebootServer. nil removes it.
//
// The fake keeps the administrator password in plain text, and a file holds
// only its hash: a file whose HashedPassword is not the hash of the current
// password does not change the password the fake accepts (GetConfig shows
// the file's hash). A test that restores such a file and wants the server to
// ask for the other password sets it here, with SetPassword.
func (f *FakeServer) OnRestart(fn func()) {
	f.mu.Lock()
	f.cfg.onRestart = fn
	f.mu.Unlock()
}

// TLSDisabled returns Tls_Disable1_0 to Tls_Disable1_3 of the configuration,
// in that order: true for a version the server does not accept.
func (f *FakeServer) TLSDisabled() [4]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg.tlsOff
}

// SetTLSDisabled sets Tls_Disable1_0 to Tls_Disable1_3 of the configuration.
// Called from OnRestart, it makes the restarted server hold other values than
// those of the file it was sent.
func (f *FakeServer) SetTLSDisabled(off [4]bool) {
	f.mu.Lock()
	f.cfg.tlsOff = off
	f.mu.Unlock()
}

// BumpConfigRevision increments the ConfigRevision GetConfig shows, as a
// change of the configuration does on a real server.
func (f *FakeServer) BumpConfigRevision() {
	f.mu.Lock()
	f.cfg.rev++
	f.mu.Unlock()
}

// ConfigRevision returns the ConfigRevision GetConfig shows.
func (f *FakeServer) ConfigRevision() uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg.rev
}

// LastConfig returns the FileData of the latest SetConfig that reached the
// server as an administrator of the server, or nil.
func (f *FakeServer) LastConfig() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.cfg.last)
}

// Restarts returns how many restarts SetConfig, SetFarmSetting and
// RebootServer have caused, counted when the file, the role or the reset is
// applied.
func (f *FakeServer) Restarts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg.restarts
}

// Resets returns how many times RebootServer with IntValue 1 has put the
// server back to its initial configuration, counted when the state is reset.
func (f *FakeServer) Resets() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg.resets
}

// rebootCall serves RebootServer (Cedar/Admin.c: StRebootServer): the reply
// comes at once, then the server restarts as it does after SetConfig. With
// IntValue other than 0 it does not read its configuration file when it
// starts (Cedar/Server.c: SiLoadConfigurationFile, server_reset_setting) and
// comes back with the initial configuration: "Restore to Factory Default".
// f.mu is held.
func (f *FakeServer) rebootCall(req request) (any, *hubErr) {
	var p rpcapi.Test
	if json.Unmarshal(req.Params, &p) != nil {
		return nil, &hubErr{1, "invalid parameters"}
	}
	reset := p.IntValue != 0
	go f.restart(func() {
		if reset {
			f.factoryState()
			f.cfg.resets++
		}
	})
	return p, nil
}

// factoryState is the state of a server that starts without a configuration
// file (Cedar/Server.c: SiLoadInitialConfiguration): no administrator
// password, a new certificate, the four listeners, the Virtual Hub DEFAULT
// alone, no Local Bridge, Virtual Layer 3 Switch, Cascade Connection or
// WireGuard key, every TLS version accepted, a stand-alone server. What is
// not in the configuration file stays: the log files, the adapters of the
// machine, the edition. f.mu is held.
func (f *FakeServer) factoryState() {
	f.serverType = rpcapi.ServerTypeStandalone
	f.cluster = clusterState{distinctIDs: f.cluster.distinctIDs}
	f.freshConfig()
	f.links = nil
	f.br.list = nil
	f.l3.list = nil
	f.udpPorts = []uint32{443, 992, 1194, 5555}
	f.proto = initialProto(freshKey(), freshKey())
	f.ipsec = rpcapi.IPsecServices{IPsec_Secret: "vpn", L2TP_DefaultHub: "DEFAULT"}
	f.etherIP = nil
	f.wgk = rpcapi.WgkList{}
	f.syslog = rpcapi.SyslogSetting{}
	if f.stable {
		f.openVPNPorts = "1194"
	}
}

// freshConfig is what a server that could not use its configuration file
// starts with, of the state a file holds: see applyConfig. f.mu is held.
func (f *FakeServer) freshConfig() {
	f.inet.reset()
	f.cfg.rev = 1
	f.cfg.adminHash = nil
	f.cfg.tlsOff = [4]bool{}
	f.password = ""
	f.listeners = map[uint32]bool{443: true, 992: true, 1194: true, 5555: true}
	f.hubs = []FakeHub{newFakeHub(0, "DEFAULT", true, f.newHubType(), false, "")}
	f.hubStatus = nil
	f.dropOrphanLinks()
	f.newServerCert()
}

// configCall serves GetConfig and SetConfig. f.mu is held.
func (f *FakeServer) configCall(req request) (any, *hubErr) {
	if req.Method == "GetConfig" {
		data, err := f.configText()
		if err != nil {
			return nil, &hubErr{1, "invalid parameters"}
		}
		return rpcapi.Config{FileName: configFileName, FileData: data}, nil
	}
	var p rpcapi.Config
	if json.Unmarshal(req.Params, &p) != nil {
		return nil, &hubErr{1, "invalid parameters"}
	}
	data := slices.Clone(p.FileData)
	f.cfg.last = slices.Clone(data)
	go f.restart(func() { f.applyConfig(data) })
	return p, nil
}

// restart is the restart SetConfig, SetFarmSetting and RebootServer cause:
// after the delay the server stops listening, apply changes its state (with
// f.mu held), the hook of OnRestart runs and the server listens again. f.mu
// must not be held.
func (f *FakeServer) restart(apply func()) {
	f.cfg.restartMu.Lock()
	defer f.cfg.restartMu.Unlock()
	f.mu.Lock()
	delay := f.cfg.delay
	f.mu.Unlock()
	time.Sleep(delay)

	f.mu.Lock()
	srv := f.srv
	f.srv = nil
	f.mu.Unlock()
	if srv == nil {
		return // stopped by the test in the meantime
	}
	// Shutdown lets the reply in flight out; Close ends what lingers.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	if srv.Shutdown(ctx) != nil {
		srv.Close()
	}
	cancel()

	f.mu.Lock()
	apply()
	hook := f.cfg.onRestart
	f.mu.Unlock()
	if hook != nil {
		hook()
	}

	f.mu.Lock()
	// StartTime goes forward at every restart, by a millisecond at least:
	// the wire format has no finer resolution, and the panel tells the
	// restarted server from the old one by it.
	now, least := time.Now().UTC(), f.startTime.Add(time.Millisecond)
	if now.Before(least) {
		now = least
	}
	f.startTime = now
	f.cfg.restarts++
	f.mu.Unlock()
	// listen does nothing if the test stopped the fake meanwhile, and a port
	// that does not come free leaves it stopped: a goroutine of the fake
	// must not panic.
	_ = f.listen()
}

// applyConfig loads a configuration file as the restarted server does. A file
// softcfg cannot read, or that is not a server configuration, gives the
// default state: the server starts with a fresh configuration. f.mu is held.
func (f *FakeServer) applyConfig(data []byte) {
	d, _, _, s, refusals := softcfg.Read(data)
	if len(refusals) > 0 {
		f.freshConfig()
		return
	}
	f.cfg.rev = s.Revision
	f.applyInternetConfig(d)
	for i := range f.cfg.tlsOff {
		it, _, _ := softcfg.Lookup(d, []string{"ServerConfiguration"}, fmt.Sprintf("Tls_Disable1_%d", i))
		f.cfg.tlsOff[i] = strings.EqualFold(it.Value, "true")
	}

	// A Hub of the file that is already there, whichever way its name is
	// spelled, keeps what the fake holds of it (the file has no more than
	// its name); the others are new, the missing ones are gone.
	next := make([]FakeHub, 0, len(s.Hubs))
	for _, name := range s.Hubs {
		if i := f.hubIndex(name); i >= 0 {
			h := f.hubs[i]
			h.Name = name
			next = append(next, h)
		} else {
			next = append(next, newFakeHub(len(next), name, true, f.newHubType(), false, ""))
		}
	}
	f.hubs = next
	for k := range f.hubStatus {
		if !slices.ContainsFunc(f.hubs, func(h FakeHub) bool { return asciiLower(h.Name) == k }) {
			delete(f.hubStatus, k)
		}
	}
	f.dropOrphanLinks()

	// The password is plain text in the fake and a hash in the file: a hash
	// that is not the one of the current password is kept as it is, and what
	// a real server would then ask for is up to OnRestart.
	switch h := s.AdminHash; {
	case len(h) != sha1.Size || bytes.Equal(h, emptyPasswordHash):
		f.password, f.cfg.adminHash = "", nil
	case f.password != "" && bytes.Equal(h, passwordHash(f.password)):
		f.cfg.adminHash = nil
	default:
		f.cfg.adminHash = slices.Clone(h)
	}

	if pair, ok := certPair(s.CertDER, s.KeyDER); ok {
		f.cert, f.leaf = pair, pair.Leaf
	} else {
		f.newServerCert()
	}
}

// newHubType is the type of the Hubs a restart creates: a cluster controller
// has no stand-alone Hubs.
func (f *FakeServer) newHubType() rpcapi.HubType {
	if f.serverType == rpcapi.ServerTypeFarmController {
		return rpcapi.HubTypeFarmStatic
	}
	return rpcapi.HubTypeStandalone
}

// NewCert gives the server a new random certificate, which it presents from
// the next connection on: a test calls it from OnRestart for a server that
// does not come back with the certificate of the file.
func (f *FakeServer) NewCert() {
	f.mu.Lock()
	f.newServerCert()
	f.mu.Unlock()
}

// newServerCert gives the server a new random certificate, as SoftEther does
// when the file has none it can use. f.mu is held.
func (f *FakeServer) newServerCert() {
	if cert, leaf, err := genCert(); err == nil {
		f.cert, f.leaf = cert, leaf
	}
}

// certPair makes a TLS certificate of a DER certificate and its private key
// in any of the forms SoftEther reads.
func certPair(certDER, keyDER []byte) (tls.Certificate, bool) {
	if len(certDER) == 0 || len(keyDER) == 0 {
		return tls.Certificate{}, false
	}
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		return tls.Certificate{}, false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, false
	}
	pair.Leaf = leaf
	return pair, true
}

func passwordHash(p string) []byte {
	h := sha1.Sum([]byte(p))
	return h[:]
}

// configText writes the configuration file as vpnserver does: BOM, CRLF line
// ends, tab indentation. f.mu is held.
func (f *FakeServer) configText() ([]byte, error) {
	key, err := x509.MarshalPKCS8PrivateKey(f.cert.PrivateKey)
	if err != nil {
		return nil, err
	}
	hash := f.cfg.adminHash
	switch {
	case hash != nil:
	case f.password == "":
		hash = emptyPasswordHash
	default:
		hash = passwordHash(f.password)
	}

	var b strings.Builder
	line := func(depth int, format string, a ...any) {
		b.WriteString(strings.Repeat("\t", depth))
		fmt.Fprintf(&b, format, a...)
		b.WriteString("\r\n")
	}
	b64 := base64.StdEncoding.EncodeToString
	b.WriteString("\xef\xbb\xbf")
	line(0, "# Software Configuration File")
	line(0, "# ---------------------------")
	line(0, "# ")
	line(0, "declare root")
	line(0, "{")
	line(1, "uint ConfigRevision %d", f.cfg.rev)
	f.writeDDnsFolder(line)

	line(1, "declare ListenerList")
	line(1, "{")
	ports := make([]uint32, 0, len(f.listeners))
	for port := range f.listeners {
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	for i, port := range ports {
		line(2, "declare Listener%d", i)
		line(2, "{")
		line(3, "bool DisableDos false")
		line(3, "bool Enabled %t", f.listeners[port])
		line(3, "uint Port %d", port)
		line(2, "}")
	}
	line(1, "}")

	line(1, "declare ServerConfiguration")
	line(1, "{")
	line(2, "bool DisableJsonRpcWebApi false")
	if f.serverType == rpcapi.ServerTypeStandalone {
		line(2, "bool DisableNatTraversal %t", f.inet.natOff)
	}
	if f.azureOK() {
		line(2, "bool EnableVpnAzure %t", f.inet.azure)
	}
	line(2, "byte HashedPassword %s", b64(hash))
	line(2, "byte ServerCert %s", b64(f.cert.Certificate[0]))
	line(2, "byte ServerKey %s", b64(key))
	line(2, "uint ServerType %d", f.serverType)
	for i, off := range f.cfg.tlsOff {
		line(2, "bool Tls_Disable1_%d %t", i, off)
	}
	line(1, "}")

	// A Cluster Member writes no VirtualHUB folder (observed on 5.2.5189 and
	// 4.42): the Hubs it hosts are the controller's.
	if f.serverType != rpcapi.ServerTypeFarmMember {
		line(1, "declare VirtualHUB")
		line(1, "{")
		for _, h := range f.hubs {
			line(2, "declare %s", softcfg.Escape(h.Name))
			line(2, "{")
			line(3, "bool Online %t", h.Online)
			line(2, "}")
		}
		line(1, "}")
	}
	line(0, "}")
	return []byte(b.String()), nil
}
