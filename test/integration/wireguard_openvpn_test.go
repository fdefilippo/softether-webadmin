// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// OpenVPN and WireGuard on the same UDP ports (bead r3s). SoftEther 5.2.5189
// picks the protocol of a new UDP source (address and port) from its first
// packet: it asks each enabled protocol, in the order of their names, so
// OpenVPN before WireGuard (src/Cedar/Proto.c, ProtoDetect). OpenVPN takes
// any packet its parser reads (OvsIsPacketForMe, OvsParsePacket): the first
// byte of a WireGuard handshake initiation reads as opcode 0, and the packet
// parses when its 10th byte, the second byte of the ephemeral key, read as
// the number of ACKs, is at most 8. So about 9 new WireGuard clients in 256
// are taken for OpenVPN, and none when OpenVPN is off. A transport data
// packet from a new source (a client that keeps its keys and changes port)
// has there the second byte of its counter, 0 for its first 256 packets:
// OpenVPN takes it nearly always. A source taken for OpenVPN stays OpenVPN
// until that session gives up, 30 seconds after it began
// (OPENVPN_NEW_SESSION_DEADLINE_TIMEOUT); the next packet is asked again.
//
// The check that always runs is deterministic: crafted handshake initiations
// with that byte at 0, 8, 9 and 255 and a crafted transport data packet,
// OpenVPN on and off; the server log says which protocol took each source. With $SWA_WG_OPENVPN_EXPERIMENT set (to
// the number of links per side, 30 when it is not a number above 1) a real
// WireGuard client also links that many times from a new listen port with
// OpenVPN on and then off, and the test logs the counts. It fails only when
// OpenVPN takes a client while it is off.

const wgExperimentEnv = "SWA_WG_OPENVPN_EXPERIMENT"

// udpSessionRe is the line of the server log for a new UDP session: the
// protocol, the client address and port.
var udpSessionRe = regexp.MustCompile(`\[(OpenVPN|WireGuard)\] (\d+\.\d+\.\d+\.\d+):(\d+) -> [^ ]+ \(UDP\): Session created`)

// wgInitiation is a WireGuard handshake initiation (148 bytes, type 1) with
// ackByte as its 10th byte. Its MACs are wrong: WireGuard drops it after
// the session is made, which is all the check needs.
func wgInitiation(ackByte byte) []byte {
	p := make([]byte, 148)
	for i := range p {
		p[i] = 0x5a
	}
	p[0], p[1], p[2], p[3] = 1, 0, 0, 0
	p[9] = ackByte
	return p
}

// wgTransport is a WireGuard transport data packet (type 4) of 32 bytes, an
// empty payload with its tag, with counter 1.
func wgTransport() []byte {
	p := make([]byte, 32)
	for i := range p {
		p[i] = 0x5a
	}
	p[0], p[1], p[2], p[3] = 4, 0, 0, 0
	copy(p[8:16], []byte{1, 0, 0, 0, 0, 0, 0, 0})
	return p
}

func TestRealWireGuardOpenVPNDetection(t *testing.T) {
	eng := engine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()

	netName := createNetwork(t, eng)
	srvName := netName + "-srv"
	srv, _ := startImage(t, eng, defaultVPNServerImage, "--network", netName, "--name", srvName,
		"--cap-add", "NET_ADMIN", "--device", "/dev/net/tun")
	srvAddr := containerIPv4(t, eng, srvName, netName)
	serverLogOnFailure(t, eng, srvName)

	d := newDaemon(t, srv.APIURL)
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api, cred := d.prober.API, rpc.Credential{Password: adminPassword}

	get := func(path string) string {
		t.Helper()
		rec := d.do("GET", path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %s", path, brief(rec))
		}
		return rec.Body.String()
	}
	wantSeeOther := func(what string, rec *httptest.ResponseRecorder, notice string) {
		t.Helper()
		if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "notice="+notice) {
			t.Fatalf("%s: %s; want 303 with notice=%s", what, brief(rec), notice)
		}
	}

	// protocols turns WireGuard on and OpenVPN on or off, by the panel.
	const protocolsPath = "/server/protocols"
	protocols := func(openvpn bool) {
		t.Helper()
		f := formFromPage(t, get(protocolsPath), protocolsPath+"/compat")
		f.Set("wireguard", "1")
		if openvpn {
			f.Set("openvpn", "1")
		} else {
			f.Del("openvpn")
		}
		rec := d.do("POST", protocolsPath+"/compat", f)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("OpenVPN %v, WireGuard on: %s", openvpn, brief(rec))
		}
		cfg, err := api.GetOpenVpnSstpConfig(ctx, cred)
		if err != nil {
			t.Fatalf("GetOpenVpnSstpConfig: %v", err)
		}
		if cfg.EnableOpenVPN != openvpn {
			t.Fatalf("OpenVPN is %v after the save, want %v", cfg.EnableOpenVPN, openvpn)
		}
	}
	// wantShared checks the warning of the UDP card and of the WireGuard
	// Server tab: there when OpenVPN shares the ports with WireGuard.
	wantShared := func(want bool) {
		t.Helper()
		text := catalogText(t, "listeners.udp_shared")
		for _, path := range []string{"/server/listeners", "/server/protocols/wireguard"} {
			if got := strings.Contains(get(path), text); got != want {
				t.Errorf("GET %s: listeners.udp_shared shown %v, want %v", path, got, want)
			}
		}
	}
	protocols(true)
	ports, err := api.GetPortsUDP(ctx, cred)
	if err != nil {
		t.Fatalf("GetPortsUDP: %v", err)
	}
	if !slices.Contains(ports.Ports, wgPort) {
		var list []string
		for _, p := range append(slices.Clone(ports.Ports), wgPort) {
			list = append(list, strconv.FormatUint(uint64(p), 10))
		}
		f := formFromPage(t, get("/server/listeners"), "/server/listeners/udp")
		f.Set("ports", strings.Join(list, ", "))
		wantSeeOther("UDP port 51820", d.do("POST", "/server/listeners/udp", f), "listeners.udp_saved")
	}

	cli := netName + "-cli"
	image := startWGClient(t, ctx, eng, netName, cli)
	cliIP := containerIPv4(t, eng, cli, netName).Addr().String()
	t.Logf("vpnserver at %s, client at %s (%s)", srvAddr.Addr(), cliIP, image)

	// sessions reads the server log: the protocol of each new UDP session
	// of the client, by its port.
	sessions := func() map[int]string {
		t.Helper()
		out, err := cexec(ctx, eng, srvName, "", "sh", "-c", "cat /var/log/softether/server_log/*.log")
		if err != nil {
			t.Fatalf("read the server log: %v", err)
		}
		m := map[int]string{}
		for _, s := range udpSessionRe.FindAllStringSubmatch(out, -1) {
			if s[2] != cliIP {
				continue
			}
			port, _ := strconv.Atoi(s[3])
			if m[port] == "" {
				m[port] = s[1]
			}
		}
		return m
	}
	// sessionOf waits (the server writes its log a little later) for the
	// session of port and returns its protocol, or "" when none came.
	sessionOf := func(port int, wait time.Duration) string {
		t.Helper()
		for end := time.Now().Add(wait); ; time.Sleep(250 * time.Millisecond) {
			if p := sessions()[port]; p != "" || !time.Now().Before(end) {
				return p
			}
		}
	}

	// --- the deterministic check: crafted initiations -----------------------
	send := func(port int, pkt []byte) {
		t.Helper()
		// nc waits a second for an answer that never comes, then exits.
		_, _ = cexec(ctx, eng, cli, string(pkt),
			"nc", "-u", "-w", "1", "-p", strconv.Itoa(port), srvAddr.Addr().String(), strconv.Itoa(wgPort))
	}
	for _, c := range []struct {
		openvpn bool
		port    int
		what    string
		pkt     []byte
		want    string
	}{
		// First the one any order gives to WireGuard: the server sorts
		// its list of protocols the first time it looks a name up.
		{true, 40001, "initiation, byte 10 = 0xff", wgInitiation(0xff), "WireGuard"},
		{true, 40002, "initiation, byte 10 = 0x00", wgInitiation(0x00), "OpenVPN"},
		{true, 40003, "initiation, byte 10 = 0x08", wgInitiation(0x08), "OpenVPN"},
		{true, 40004, "initiation, byte 10 = 0x09", wgInitiation(0x09), "WireGuard"},
		{true, 40005, "transport data, counter 1", wgTransport(), "OpenVPN"},
		{false, 40006, "initiation, byte 10 = 0x00", wgInitiation(0x00), "WireGuard"},
		{false, 40007, "transport data, counter 1", wgTransport(), "WireGuard"},
	} {
		if c.port == 40001 {
			wantShared(true)
		}
		if !c.openvpn && c.port == 40006 {
			protocols(false)
			wantShared(false)
		}
		// A packet may be lost (seen once in CI on the first one, right
		// after the UDP port was set): no session at all says nothing of
		// the protocol, so the same packet goes again from the same port.
		send(c.port, c.pkt)
		got := sessionOf(c.port, 10*time.Second)
		for try := 2; got == "" && try <= 3; try++ {
			t.Logf("no session from port %d: sending again (try %d)", c.port, try)
			send(c.port, c.pkt)
			got = sessionOf(c.port, 10*time.Second)
		}
		t.Logf("OpenVPN %v, %s from port %d: %q session", c.openvpn, c.what, c.port, got)
		if got != c.want {
			t.Errorf("OpenVPN %v, %s: %q session, want %q", c.openvpn, c.what, got, c.want)
		}
	}

	n, err := strconv.Atoi(os.Getenv(wgExperimentEnv))
	if os.Getenv(wgExperimentEnv) == "" {
		return
	}
	if err != nil || n < 2 {
		n = 30
	}
	runWGOpenVPNExperiment(t, ctx, wgExpEnv{
		eng: eng, cli: cli, srvAddr: srvAddr.Addr(), d: d, api: api, cred: cred,
		get: get, wantSeeOther: wantSeeOther, protocols: protocols, sessionOf: sessionOf, sessions: sessions,
	}, n)
}

// wgExpEnv is what the experiment takes from the test.
type wgExpEnv struct {
	eng, cli     string
	srvAddr      netip.Addr
	d            *daemon
	api          rpcapi.API
	cred         rpc.Credential
	get          func(string) string
	wantSeeOther func(string, *httptest.ResponseRecorder, string)
	protocols    func(bool)
	sessionOf    func(int, time.Duration) string
	sessions     func() map[int]string
}

// runWGOpenVPNExperiment links a real WireGuard client n times from a new
// listen port with OpenVPN on and n times with OpenVPN off, and logs how
// many links the server took for OpenVPN and how many made no handshake.
// A link taken for OpenVPN keeps its port: the test waits for the client
// to get through, as a real client would.
func runWGOpenVPNExperiment(t *testing.T, ctx context.Context, e wgExpEnv, n int) {
	api, cred := e.api, e.cred
	// --- the Hub, the user, the client, by the panel -----------------------
	form := formFromPage(t, e.get("/hubs/new"), "/hubs/new")
	form.Set("name", wgHub)
	form.Set("password", randomPassword(t))
	form.Set("online", "1")
	e.wantSeeOther("create the Hub", e.d.do("POST", "/hubs/new", form), "hubs.created")
	if _, err := api.CreateUser(ctx, cred, rpcapi.SetUser{
		HubName: wgHub, Name: wgUser, AuthType: rpcapi.UserAuthTypePassword,
		ExpireTime: rpcapi.Time{Time: softether.NoExpiry}, CreatedTime: rpcapi.Time{Time: softether.NoExpiry}, UpdatedTime: rpcapi.Time{Time: softether.NoExpiry},
	}); err != nil {
		t.Fatalf("CreateUser %s: %v", wgUser, err)
	}
	if _, err := api.EnableSecureNAT(ctx, cred, rpcapi.Hub{HubName: wgHub}); err != nil {
		t.Fatalf("EnableSecureNAT: %v", err)
	}
	const wgPath = "/server/protocols/wireguard"
	f := formFromPage(t, e.get(wgPath), wgPath+"/endpoint")
	f.Set("endpoint_host", e.srvAddr.String())
	f.Set("endpoint_port", strconv.Itoa(wgPort))
	e.wantSeeOther("save the endpoint", e.d.do("POST", wgPath+"/endpoint", f), "wireguard.endpoint_saved")
	f = formFromPage(t, e.get(wgPath+"/network?"+url.Values{"hub": {wgHub}}.Encode()), wgPath+"/network")
	e.wantSeeOther("save the network", e.d.do("POST", wgPath+"/network", f), "wireguard.network_saved")
	f = pageForm(t, e.get(wgPath+"/new?"+url.Values{"hub": {wgHub}}.Encode()), wgPath+"/new")
	f.Set("user", wgUser)
	f.Set("name", "esperimento")
	f.Set("traffic", "split")
	f.Set("dns", "")
	rec := e.d.do("POST", wgPath+"/new", f)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST new client: %s; want 200 with the configuration", brief(rec))
	}
	m := preRe.FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatal("the answer to the new client has no <pre>")
	}
	conf, err := parseWGConf(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatalf("the configuration: %v", err)
	}

	// --- the client ---------------------------------------------------------
	sh := func(what string, cmd ...string) string {
		t.Helper()
		out, err := cexec(ctx, e.eng, e.cli, "", cmd...)
		if err != nil {
			t.Fatalf("%s: %v: %s", what, err, out)
		}
		return out
	}
	backend := addWG0(t, ctx, e.eng, e.cli)
	t.Logf("WireGuard backend of the client: %s", backend)
	sh("ip addr add", "ip", "addr", "add", conf.Address.String(), "dev", "wg0")
	// handshake is the time of the latest handshake of wg0, 0 for none.
	handshake := func() int64 {
		t.Helper()
		out := sh("wg show", "wg", "show", "wg0", "latest-handshakes")
		fields := strings.Fields(out)
		if len(fields) < 2 {
			return 0
		}
		v, _ := strconv.ParseInt(fields[1], 10, 64)
		return v
	}
	waitHandshake := func(wait time.Duration) bool {
		t.Helper()
		for end := time.Now().Add(wait); ; time.Sleep(200 * time.Millisecond) {
			if handshake() != 0 {
				return true
			}
			if !time.Now().Before(end) {
				return false
			}
		}
	}
	// link starts the client again from port, with new keys of the
	// session (the peer goes and comes back), and makes it send.
	link := func(port int) {
		t.Helper()
		sh("wg0 down", "ip", "link", "set", "wg0", "down")
		_, _ = cexec(ctx, e.eng, e.cli, "", "wg", "set", "wg0", "peer", conf.PeerKey, "remove")
		var b strings.Builder
		for _, line := range strings.Split(conf.SetConf, "\n") {
			b.WriteString(line + "\n")
			if strings.TrimSpace(line) == "[Interface]" {
				b.WriteString("ListenPort = " + strconv.Itoa(port) + "\n")
			}
		}
		if out, err := cexec(ctx, e.eng, e.cli, b.String(), "sh", "-c", "umask 077; cat > /root/wg0.conf && wg setconf wg0 /root/wg0.conf"); err != nil {
			t.Fatalf("wg setconf: %v: %s", err, out)
		}
		sh("wg0 up", "ip", "link", "set", "wg0", "up")
		sh("route to the Hub", "ip", "route", "replace", wgHubNet, "dev", "wg0")
		// The first packet starts the handshake, whatever its answer.
		_, _ = cexec(ctx, e.eng, e.cli, "", "ping", "-c", "1", "-W", "1", wgVirtual)
	}
	// clearSessions deletes the sessions of the user in the Hub, so they
	// do not pile up over the links.
	clearSessions := func() {
		t.Helper()
		l, err := api.EnumSession(ctx, cred, rpcapi.EnumSession{HubName: wgHub})
		if err != nil {
			t.Fatalf("EnumSession: %v", err)
		}
		for _, s := range l.SessionList {
			if strings.EqualFold(s.Username, wgUser) {
				_, _ = api.DeleteSession(ctx, cred, rpcapi.DeleteSession{HubName: wgHub, Name: s.Name})
			}
		}
	}

	type side struct {
		openvpn                         bool
		links, ok, openVPN, wireGuard   int
		failNoOpenVPN, recovered, stuck int
		recoveryTimes                   []string
	}
	runSide := func(openvpn bool, firstPort int) side {
		t.Helper()
		e.protocols(openvpn)
		s := side{openvpn: openvpn}
		for i := 0; i < n; i++ {
			port := firstPort + i
			link(port)
			s.links++
			if waitHandshake(6 * time.Second) {
				s.ok++
			} else {
				proto := e.sessionOf(port, 5*time.Second)
				t.Logf("OpenVPN %v, port %d: no handshake in 6s; the server made a %q session", openvpn, port, proto)
				if proto != "OpenVPN" {
					s.failNoOpenVPN++
				} else {
					// As a real client: same port, WireGuard sends a new
					// initiation every 5 seconds for 90 seconds.
					start := time.Now()
					if waitHandshake(80 * time.Second) {
						s.recovered++
						s.recoveryTimes = append(s.recoveryTimes, time.Since(start).Round(time.Second).String())
						t.Logf("OpenVPN %v, port %d: handshake after %s more on the same port", openvpn, port, time.Since(start).Round(time.Second))
					} else {
						s.stuck++
						t.Logf("OpenVPN %v, port %d: still no handshake after %s more on the same port", openvpn, port, time.Since(start).Round(time.Second))
					}
				}
			}
			clearSessions()
		}
		// The log of the last links comes a little later.
		e.sessionOf(firstPort+n-1, 10*time.Second)
		all := e.sessions()
		for i := 0; i < n; i++ {
			switch all[firstPort+i] {
			case "OpenVPN":
				s.openVPN++
			case "WireGuard":
				s.wireGuard++
			}
		}
		t.Logf("EXPERIMENT OpenVPN %v: %d links from new ports; %d handshakes within 6s; first session OpenVPN %d, WireGuard %d, none %d; no handshake without OpenVPN session %d; taken for OpenVPN and then through on the same port %d %v, never %d",
			openvpn, s.links, s.ok, s.openVPN, s.wireGuard, s.links-s.openVPN-s.wireGuard, s.failNoOpenVPN, s.recovered, s.recoveryTimes, s.stuck)
		return s
	}
	on := runSide(true, 52000)
	off := runSide(false, 53000)
	if off.openVPN > 0 {
		t.Errorf("with OpenVPN off, %d of %d WireGuard links were taken for OpenVPN", off.openVPN, off.links)
	}
	t.Logf("EXPERIMENT SUMMARY (backend %s): OpenVPN on %d/%d taken for OpenVPN, %d/%d without handshake in 6s; OpenVPN off %d/%d taken for OpenVPN, %d/%d without handshake in 6s",
		backend, on.openVPN, on.links, on.links-on.ok, on.links, off.openVPN, off.links, off.links-off.ok, off.links)
}
