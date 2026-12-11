// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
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

// A WireGuard client made by the panel, against a real vpnserver and a real
// WireGuard client in a container (spec 9): the client connects, has its
// session in the Hub, reaches the virtual host of SecureNAT and, with the
// test network in its AllowedIPs, a host outside the network of the Hub
// through SecureNAT. Then the two confirmations of the constraint of spec 2,
// which only log when they do not hold: with DefaultGateway zeroed the host
// outside is not reached, and a client with an address of a separate class
// gets no answer from the virtual host.
//
// The test never logs the configuration: it holds the private key of the
// client. The key goes to the client container on stdin, never in an
// argument (the errors of run print the arguments).

const (
	wgHub     = "WG"
	wgUser    = "wg1"
	wgPort    = 51820
	wgVirtual = "192.168.30.1" // the virtual host of SecureNAT
	wgHubNet  = "192.168.30.0/24"
	// wgOutside is the address of the client of the separate class.
	wgOutside = "10.99.0.2"
	// wgListen is the port the third container listens on.
	wgListen = "8080"
)

// The client image: the one of the brief, or the one already on the host
// when it cannot be pulled (offline).
const (
	wgClientImage         = "docker.io/library/alpine:3.21"
	wgClientImageFallback = "docker.io/library/alpine:latest"
)

// wgGoRepository is where the client takes wireguard-go when its own
// release of Alpine lacks it.
const wgGoRepository = "https://dl-cdn.alpinelinux.org/alpine/v3.22/community"

var preRe = regexp.MustCompile(`(?s)<pre[^>]*>(.*?)</pre>`)

func TestRealWireGuard(t *testing.T) {
	t.Run("5.2.5189", runRealWireGuard)
	t.Run("4.42", func(t *testing.T) {
		apiURL, _ := StartStableVPNServer(t)
		d := newDaemon(t, apiURL)
		if st := d.probe(); st != softether.StateEmptyPassword {
			t.Fatalf("initial probe = %v", st)
		}
		d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
		const wgPath = "/server/protocols/wireguard"
		want := d.do("GET", wgPath, nil).Code
		t.Logf("4.42: GET %s = %d", wgPath, want)
		for _, path := range []string{wgPath + "/clients", wgPath + "/clients?hub=DEFAULT"} {
			if got := d.do("GET", path, nil); got.Code != want {
				t.Errorf("4.42: GET %s = %s; want %d as %s", path, brief(got), want, wgPath)
			}
		}
	})
}

// cexec runs args in the container name and returns its combined output.
// stdin, when not empty, is its standard input.
func cexec(ctx context.Context, eng, name, stdin string, args ...string) (string, error) {
	pre := []string{"exec"}
	if stdin != "" {
		pre = append(pre, "-i")
	}
	cmd := exec.CommandContext(ctx, eng, append(append(pre, name), args...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// wgConf is what the test reads of the configuration the panel showed.
type wgConf struct {
	Address    netip.Prefix
	PeerKey    string
	Endpoint   string
	AllowedIPs string
	DNS        bool
	SetConf    string // the configuration without Address and DNS, for wg setconf
}

// parseWGConf reads the configuration; it never puts a value in an error.
func parseWGConf(text string) (wgConf, error) {
	var c wgConf
	var keep []string
	section := ""
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			section = trimmed
			keep = append(keep, line)
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case ok && section == "[Interface]" && key == "Address":
			p, err := netip.ParsePrefix(value)
			if err != nil {
				return c, fmt.Errorf("the Address line is not a prefix")
			}
			c.Address = p
			continue
		case ok && section == "[Interface]" && key == "DNS":
			c.DNS = true
			continue
		case ok && section == "[Peer]" && key == "PublicKey":
			c.PeerKey = value
		case ok && section == "[Peer]" && key == "Endpoint":
			c.Endpoint = value
		case ok && section == "[Peer]" && key == "AllowedIPs":
			c.AllowedIPs = value
		}
		keep = append(keep, line)
	}
	if !c.Address.IsValid() || c.PeerKey == "" || c.Endpoint == "" || c.AllowedIPs == "" {
		return c, fmt.Errorf("the configuration lacks Address, PublicKey, Endpoint or AllowedIPs")
	}
	c.SetConf = strings.Join(keep, "\n")
	return c, nil
}

func runRealWireGuard(t *testing.T) {
	eng := engine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	// --- the network, the server ------------------------------------------
	netName := createNetwork(t, eng)
	srvName := netName + "-srv"
	srv, _ := startImage(t, eng, defaultVPNServerImage, "--network", netName, "--name", srvName,
		"--cap-add", "NET_ADMIN", "--device", "/dev/net/tun")
	srvAddr := containerIPv4(t, eng, srvName, netName)
	serverLogOnFailure(t, eng, srvName)
	testNet := srvAddr.Masked()
	t.Logf("test network %s, vpnserver at %s", testNet, srvAddr.Addr())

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
	getHub := func() rpcapi.CreateHub {
		t.Helper()
		h, err := api.GetHub(ctx, cred, rpcapi.CreateHub{HubName: wgHub})
		if err != nil {
			t.Fatalf("GetHub: %v", err)
		}
		return h
	}
	setGateway := func(gw uint32) {
		t.Helper()
		h := getHub()
		req := rpcapi.CreateHub{HubName: wgHub, Online: h.Online, HubType: h.HubType, MaxSession: h.MaxSession, NoEnum: h.NoEnum,
			DefaultGateway: gw, DefaultSubnet: h.DefaultSubnet}
		if _, err := api.SetHub(ctx, cred, req); err != nil {
			t.Fatalf("SetHub DefaultGateway %#08x: %v", gw, err)
		}
		if got := getHub(); got.DefaultGateway != gw {
			t.Fatalf("GetHub after SetHub: DefaultGateway %#08x, want %#08x", got.DefaultGateway, gw)
		}
	}

	// --- the Hub, made by the panel: the byte order ------------------------
	form := formFromPage(t, get("/hubs/new"), "/hubs/new")
	form.Set("name", wgHub)
	form.Set("password", randomPassword(t))
	form.Set("online", "1")
	wantSeeOther("create the Hub", d.do("POST", "/hubs/new", form), "hubs.created")
	hub := getHub()
	t.Logf("GetHub of the new Hub: DefaultGateway %#08x, DefaultSubnet %#08x", hub.DefaultGateway, hub.DefaultSubnet)
	if hub.DefaultGateway != 0x011ea8c0 || hub.DefaultSubnet != 0x00ffffff {
		t.Fatalf("GetHub of a new Hub: DefaultGateway %#08x, DefaultSubnet %#08x; want 0x011ea8c0 (192.168.30.1), 0x00ffffff (255.255.255.0)", hub.DefaultGateway, hub.DefaultSubnet)
	}
	const wgPath = "/server/protocols/wireguard"
	netPath := wgPath + "/network?" + url.Values{"hub": {wgHub}}.Encode()
	wantNetwork := func(what string, f url.Values, pool bool) {
		t.Helper()
		got := []string{f.Get("gateway"), f.Get("mask"), f.Get("pool_start"), f.Get("pool_end")}
		want := []string{wgVirtual, "255.255.255.0", "", ""}
		if pool {
			want[2], want[3] = "192.168.30.201", "192.168.30.250"
		}
		t.Logf("%s: the Network page proposes %v", what, got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s: the Network page proposes %v, want %v", what, got, want)
		}
	}
	// SecureNAT off: the proposal is GetHub's gateway and mask.
	wantNetwork("SecureNAT off", formFromPage(t, get(netPath), wgPath+"/network"), false)

	// --- the user, SecureNAT ------------------------------------------------
	if _, err := api.CreateUser(ctx, cred, rpcapi.SetUser{
		HubName: wgHub, Name: wgUser, AuthType: rpcapi.UserAuthTypePassword,
		ExpireTime: rpcapi.Time{Time: softether.NoExpiry}, CreatedTime: rpcapi.Time{Time: softether.NoExpiry}, UpdatedTime: rpcapi.Time{Time: softether.NoExpiry},
	}); err != nil {
		t.Fatalf("CreateUser %s: %v", wgUser, err)
	}
	if _, err := api.EnableSecureNAT(ctx, cred, rpcapi.Hub{HubName: wgHub}); err != nil {
		t.Fatalf("EnableSecureNAT: %v", err)
	}
	opt, err := api.GetSecureNATOption(ctx, cred, rpcapi.VhOption{RpcHubName: wgHub})
	if err != nil {
		t.Fatalf("GetSecureNATOption: %v", err)
	}
	t.Logf("SecureNAT: host %s/%s, DHCP %v %s-%s", opt.Ip, opt.Mask, opt.UseDhcp, opt.DhcpLeaseIPStart, opt.DhcpLeaseIPEnd)
	if opt.Ip != wgVirtual || !opt.UseDhcp || opt.DhcpLeaseIPStart != "192.168.30.10" || opt.DhcpLeaseIPEnd != "192.168.30.200" {
		t.Fatalf("SecureNAT of a new Hub is not %s with DHCP .10-.200", wgVirtual)
	}

	// --- WireGuard on, UDP 51820, the endpoint ------------------------------
	raw, err := api.GetProtoOptions(ctx, cred, rpcapi.ProtoOptions{Protocol: "WireGuard"})
	if err != nil {
		t.Fatalf("GetProtoOptions(WireGuard): %v", err)
	}
	opts, err := softether.DecodeProtoOptions(raw)
	if err != nil {
		t.Fatalf("decode the WireGuard options: %v", err)
	}
	enabled := false
	for _, o := range opts {
		if o.Name == "Enabled" {
			if enabled, err = o.Bool(); err != nil {
				t.Fatalf("WireGuard Enabled: %v", err)
			}
		}
	}
	const protocolsPath = "/server/protocols"
	if !enabled {
		f := formFromPage(t, get(protocolsPath), protocolsPath+"/compat")
		f.Set("wireguard", "1")
		wantSeeOther("WireGuard on", d.do("POST", protocolsPath+"/compat", f), "protocols.saved")
	}
	ports, err := api.GetPortsUDP(ctx, cred)
	if err != nil {
		t.Fatalf("GetPortsUDP: %v", err)
	}
	t.Logf("WireGuard enabled at start: %v; UDP ports at start: %v", enabled, ports.Ports)
	if !slices.Contains(ports.Ports, wgPort) {
		var list []string
		for _, p := range append(slices.Clone(ports.Ports), wgPort) {
			list = append(list, strconv.FormatUint(uint64(p), 10))
		}
		f := formFromPage(t, get("/server/listeners"), "/server/listeners/udp")
		f.Set("ports", strings.Join(list, ", "))
		wantSeeOther("UDP port 51820", d.do("POST", "/server/listeners/udp", f), "listeners.udp_saved")
		if ports, err = api.GetPortsUDP(ctx, cred); err != nil || !slices.Contains(ports.Ports, wgPort) {
			t.Fatalf("GetPortsUDP after the save: %v, %v; want 51820 in it", ports.Ports, err)
		}
	}
	f := formFromPage(t, get(wgPath), wgPath+"/endpoint")
	f.Set("endpoint_host", srvAddr.Addr().String())
	f.Set("endpoint_port", strconv.Itoa(wgPort))
	wantSeeOther("save the endpoint", d.do("POST", wgPath+"/endpoint", f), "wireguard.endpoint_saved")

	// --- the network of the Hub, saved as proposed --------------------------
	f = formFromPage(t, get(netPath), wgPath+"/network")
	wantNetwork("SecureNAT on", f, true)
	wantSeeOther("save the network", d.do("POST", wgPath+"/network", f), "wireguard.network_saved")

	// --- a new client: split, no DNS ----------------------------------------
	newPath := wgPath + "/new?" + url.Values{"hub": {wgHub}}.Encode()
	f = pageForm(t, get(newPath), wgPath+"/new")
	f.Set("user", wgUser)
	f.Set("name", "integrazione")
	f.Set("traffic", "split")
	f.Set("dns", "")
	rec := d.do("POST", wgPath+"/new", f)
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
	clientIP := conf.Address.Addr()
	t.Logf("configuration: Address %s, Endpoint %s, AllowedIPs %s, DNS line %v", conf.Address, conf.Endpoint, conf.AllowedIPs, conf.DNS)
	if conf.Address.Bits() != 32 || clientIP != netip.MustParseAddr("192.168.30.201") {
		t.Errorf("Address = %s, want 192.168.30.201/32 (the first of the pool)", conf.Address)
	}
	if want := netip.AddrPortFrom(srvAddr.Addr(), wgPort).String(); conf.Endpoint != want {
		t.Errorf("Endpoint = %s, want %s", conf.Endpoint, want)
	}
	if conf.AllowedIPs != wgHubNet {
		t.Errorf("AllowedIPs = %s, want %s (split)", conf.AllowedIPs, wgHubNet)
	}
	if conf.DNS {
		t.Error("the configuration has a DNS line; the form had no DNS")
	}

	// --- the client container -----------------------------------------------
	cli := netName + "-cli"
	image := startWGClient(t, ctx, eng, netName, cli)
	sh := func(what string, cmd ...string) string {
		t.Helper()
		out, err := cexec(ctx, eng, cli, "", cmd...)
		if err != nil {
			t.Fatalf("%s: %v: %s", what, err, out)
		}
		return out
	}
	backend := addWG0(t, ctx, eng, cli)
	t.Logf("WireGuard backend of the client: %s", backend)
	// setconf gives wg0 the configuration with the listen port port and,
	// when allowed is not empty, those AllowedIPs. The configuration goes
	// to the container on stdin.
	port := 51900
	setconf := func(allowed string) {
		t.Helper()
		var b strings.Builder
		for _, line := range strings.Split(conf.SetConf, "\n") {
			if key, _, _ := strings.Cut(line, "="); allowed != "" && strings.TrimSpace(key) == "AllowedIPs" {
				line = "AllowedIPs = " + allowed
			}
			b.WriteString(line + "\n")
			if strings.TrimSpace(line) == "[Interface]" {
				b.WriteString("ListenPort = " + strconv.Itoa(port) + "\n")
			}
		}
		if out, err := cexec(ctx, eng, cli, b.String(), "sh", "-c", "umask 077; cat > /root/wg0.conf && wg setconf wg0 /root/wg0.conf"); err != nil {
			t.Fatalf("wg setconf: %v: %s", err, out)
		}
	}
	setconf("")
	sh("ip addr add", "ip", "addr", "add", conf.Address.String(), "dev", "wg0")

	// routes are the routes through wg0: the network of the Hub and, with
	// outside, the test network in two halves (more specific than the route
	// of eth0), with the vpnserver itself kept on eth0. A link that goes down
	// loses them, so the test puts them back after each reconnection.
	outside := false
	routes := func() {
		t.Helper()
		sh("route to the Hub", "ip", "route", "replace", wgHubNet, "dev", "wg0")
		if !outside {
			return
		}
		sh("route to the vpnserver", "ip", "route", "replace", netip.PrefixFrom(srvAddr.Addr(), 32).String(), "dev", "eth0")
		lo := netip.PrefixFrom(testNet.Addr(), testNet.Bits()+1)
		hiAddr := testNet.Addr().As4()
		hiAddr[(testNet.Bits())/8] |= 0x80 >> (testNet.Bits() % 8)
		hi := netip.PrefixFrom(netip.AddrFrom4(hiAddr), testNet.Bits()+1)
		for _, p := range []netip.Prefix{lo, hi} {
			sh("route to the test network", "ip", "route", "replace", p.String(), "dev", "wg0")
		}
	}
	sh("wg0 up", "ip", "link", "set", "wg0", "up")
	routes()

	// restart makes the client start again from a new listen port, with a
	// new handshake: the peer is removed (its keys with it) and comes back.
	// The address of wg0 stays.
	restart := func() {
		t.Helper()
		sh("wg0 down", "ip", "link", "set", "wg0", "down")
		sh("remove the peer", "wg", "set", "wg0", "peer", conf.PeerKey, "remove")
		port++
		if outside {
			setconf(wgHubNet + "," + testNet.String())
		} else {
			setconf("")
		}
		sh("wg0 up", "ip", "link", "set", "wg0", "up")
		routes()
	}

	// ping tries up to three times: the first packets wait for the handshake.
	ping := func(attempts int) (bool, string) {
		t.Helper()
		var out string
		for i := 0; i < attempts; i++ {
			var err error
			out, err = cexec(ctx, eng, cli, "", "ping", "-c", "3", "-W", "2", wgVirtual)
			if err == nil {
				return true, out
			}
		}
		return false, out
	}
	lastLine := func(s string) string {
		lines := strings.Split(strings.TrimSpace(s), "\n")
		return lines[len(lines)-1]
	}

	// --- the link: ping the virtual host of SecureNAT -----------------------
	// SoftEther picks the protocol of a UDP client from its first packet,
	// and with OpenVPN on (as on a fresh server) it takes about 9 new
	// WireGuard clients in 256 for OpenVPN (wireguard_openvpn_test.go): the
	// server log says "[OpenVPN] <client> -> ...: Session created" and no
	// handshake completes from that address for some 30 seconds. The client
	// then starts again from a new listen port.
	ok, out := ping(3)
	for try := 1; !ok && try < 3; try++ {
		t.Logf("no answer through the tunnel (try %d): new listen port for the client", try)
		restart()
		ok, out = ping(3)
	}
	if !ok {
		wg, _ := cexec(ctx, eng, cli, "", "wg", "show", "wg0", "latest-handshakes")
		t.Fatalf("ping %s through the tunnel failed: %s (latest handshake: %s)", wgVirtual, out, wg)
	}
	t.Logf("ping %s: %s", wgVirtual, lastLine(out))

	// --- the session and the IP table of the Hub ----------------------------
	wgSessions := func() []rpcapi.EnumSessionItem {
		t.Helper()
		l, err := api.EnumSession(ctx, cred, rpcapi.EnumSession{HubName: wgHub})
		if err != nil {
			t.Fatalf("EnumSession: %v", err)
		}
		var out []rpcapi.EnumSessionItem
		for _, s := range l.SessionList {
			if strings.EqualFold(s.Username, wgUser) {
				out = append(out, s)
			}
		}
		return out
	}
	var sessions []rpcapi.EnumSessionItem
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		if sessions = wgSessions(); len(sessions) > 0 || !time.Now().Before(end) {
			break
		}
	}
	if len(sessions) == 0 {
		t.Fatalf("EnumSession of %s has no session of %s", wgHub, wgUser)
	}
	for _, s := range sessions {
		t.Logf("session of %s: %s from %s", wgUser, s.Name, s.ClientIP)
	}
	inTable := false
	var table []string
	for end := time.Now().Add(10 * time.Second); !inTable; time.Sleep(250 * time.Millisecond) {
		l, err := api.EnumIpTable(ctx, cred, rpcapi.EnumIpTable{HubName: wgHub})
		if err != nil {
			t.Fatalf("EnumIpTable: %v", err)
		}
		table = table[:0]
		for _, e := range l.IpTable {
			table = append(table, e.IpAddress+" ("+e.SessionName+")")
			if a, err := netip.ParseAddr(e.IpAddress); err == nil && a == clientIP {
				inTable = true
			}
		}
		if !time.Now().Before(end) {
			break
		}
	}
	if !inTable {
		t.Fatalf("EnumIpTable of %s has no %s: %v", wgHub, clientIP, table)
	}
	t.Logf("EnumIpTable has %s: %v", clientIP, table)

	// --- the full tunnel to a host outside the network of the Hub -----------
	host := netName + "-host"
	startSideContainer(t, eng, image, host, []string{"--network", netName},
		"sh", "-c", "while true; do nc -l -p "+wgListen+" </dev/null; done")
	hostIP := containerIPv4(t, eng, host, netName).Addr().String()
	sh("allowed-ips with the test network", "wg", "set", "wg0", "peer", conf.PeerKey, "allowed-ips", wgHubNet+","+testNet.String())
	outside = true
	routes()
	if out := sh("route to the host", "ip", "route", "get", hostIP); !strings.Contains(out, "dev wg0") {
		t.Fatalf("the client does not route %s through wg0: %s", hostIP, out)
	}
	// reach tries nc -z up to attempts times.
	reach := func(port string, attempts int) (bool, string) {
		t.Helper()
		var out string
		for i := 0; i < attempts; i++ {
			var err error
			out, err = cexec(ctx, eng, cli, "", "nc", "-z", "-w", "3", hostIP, port)
			if err == nil {
				return true, out
			}
		}
		return false, out
	}
	if ok, out := reach(wgListen, 3); !ok {
		t.Fatalf("nc -z %s %s through SecureNAT failed: %s", hostIP, wgListen, out)
	}
	t.Logf("nc -z %s %s through SecureNAT: reached", hostIP, wgListen)
	// The control: a port nobody listens on is not reported open, or the
	// check above would prove nothing.
	if ok, _ := reach("8081", 1); ok {
		t.Errorf("nc -z %s 8081 succeeds with nothing listening: the check of the full tunnel proves nothing", hostIP)
	}

	// reconnect makes the client open a new session, with addr as its
	// address: the server reads the gateway and the mask when a session
	// opens. The server keeps a session by the UDP address of the client
	// (seen on 5.2.5189): ip link set wg0 down/up alone goes on in the same
	// session, and a client that keeps its keys and changes port is taken
	// for OpenVPN. So: the peer is removed (its keys with it), the sessions
	// of the user are deleted, and the peer comes back on a new listen port,
	// with a new handshake. It fails when no new session opens.
	reconnect := func(addr string) {
		t.Helper()
		old := sessionNames(wgSessions())
		sh("wg0 down", "ip", "link", "set", "wg0", "down")
		sh("remove the peer", "wg", "set", "wg0", "peer", conf.PeerKey, "remove")
		for _, name := range old {
			if _, err := api.DeleteSession(ctx, cred, rpcapi.DeleteSession{HubName: wgHub, Name: name}); err != nil {
				t.Fatalf("DeleteSession %s: %v", name, err)
			}
		}
		sh("flush the address", "ip", "addr", "flush", "dev", "wg0")
		sh("ip addr add "+addr, "ip", "addr", "add", addr+"/32", "dev", "wg0")
		var now []string
		for try := 1; ; try++ {
			restart()
			// The handshake starts with the first packet (PersistentKeepalive
			// sends one); a ping makes it start now, whatever its answer.
			_, _ = cexec(ctx, eng, cli, "", "ping", "-c", "1", "-W", "2", wgVirtual)
			fresh := false
			for end := time.Now().Add(15 * time.Second); ; time.Sleep(250 * time.Millisecond) {
				now = sessionNames(wgSessions())
				fresh = slices.ContainsFunc(now, func(n string) bool { return !slices.Contains(old, n) })
				if fresh || !time.Now().Before(end) {
					break
				}
			}
			if fresh {
				break
			}
			if try == 3 {
				// wg show hides the private key (never "wg show dump").
				wg, _ := cexec(ctx, eng, cli, "", "wg", "show", "wg0")
				t.Fatalf("reconnected at %s: no new session of %s in %d tries (before %v, now %v); wg show:\n%s", addr, wgUser, try, old, now, wg)
			}
			// Taken for OpenVPN by the server (see the first link above).
			t.Logf("reconnect at %s: no new session (try %d): new listen port for the client", addr, try)
		}
		t.Logf("reconnected at %s: sessions of %s %v, before %v (deleted)", addr, wgUser, now, old)
	}

	// --- spec 2, first confirmation: DefaultGateway zeroed ------------------
	setGateway(0)
	reconnect(clientIP.String())
	// The control: the network of the Hub is still reached.
	ok, out = ping(3)
	t.Logf("DefaultGateway 0, new session: ping %s %v (%s)", wgVirtual, ok, lastLine(out))
	if !ok {
		t.Logf("with DefaultGateway 0 the client does not reach %s either: confirmation 1 below proves less", wgVirtual)
	}
	if ok, _ := reach(wgListen, 2); ok {
		t.Logf("SPEC 2 CONFIRMATION 1 DID NOT HOLD: with DefaultGateway 0 the client still reaches %s:%s outside the network of the Hub", hostIP, wgListen)
	} else {
		t.Logf("spec 2 confirmation 1 held: with DefaultGateway 0 the client does not reach %s:%s", hostIP, wgListen)
	}
	// The control: the gateway back, a new session reaches the host again,
	// so what stopped it was the gateway.
	setGateway(hub.DefaultGateway)
	reconnect(clientIP.String())
	if ok, out := reach(wgListen, 3); !ok {
		t.Errorf("DefaultGateway back to %#08x, new session: nc -z %s %s failed: %s", hub.DefaultGateway, hostIP, wgListen, out)
	} else {
		t.Logf("DefaultGateway back to %#08x, new session: %s:%s reached again", hub.DefaultGateway, hostIP, wgListen)
	}

	// --- spec 2, second confirmation: an address of a separate class --------
	// The same key, another address: the panel is bypassed.
	outside = false
	reconnect(wgOutside)
	ok, out = ping(2)
	t.Logf("client at %s: ping %s %v (%s)", wgOutside, wgVirtual, ok, lastLine(out))
	if ok {
		t.Logf("SPEC 2 CONFIRMATION 2 DID NOT HOLD: a client at %s gets answers from %s", wgOutside, wgVirtual)
	} else {
		t.Logf("spec 2 confirmation 2 held: a client at %s gets no answer from %s", wgOutside, wgVirtual)
	}
}

// sessionNames are the names of the sessions.
func sessionNames(l []rpcapi.EnumSessionItem) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = s.Name
	}
	return out
}

// serverLogOnFailure logs, when t fails, the server log of the vpnserver
// container srvName without the API calls: what the server made of the
// WireGuard packets. Called after the container started, so it runs before
// its removal.
func serverLogOnFailure(t *testing.T, eng, srvName string) {
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		lctx, lcancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer lcancel()
		if out, err := cexec(lctx, eng, srvName, "", "sh", "-c",
			"grep -v -h -E 'JSON-API|TCP Listener|CID-[0-9]+|HTTPS API|connection with the client' /var/log/softether/server_log/*.log | tail -n 60"); err == nil {
			t.Logf("vpnserver server log (tail, no API lines):\n%s", out)
		}
	})
}

// startWGClient starts the client container cli on the network netName,
// with what WireGuard needs, and returns its image.
func startWGClient(t *testing.T, ctx context.Context, eng, netName, cli string) string {
	t.Helper()
	image := wgClientImage
	pctx, pcancel := context.WithTimeout(ctx, 3*time.Minute)
	if _, err := run(pctx, eng, "pull", image); err != nil {
		t.Logf("pull %s failed, using %s: %v", image, wgClientImageFallback, err)
		image = wgClientImageFallback
	}
	pcancel()
	startSideContainer(t, eng, image, cli, []string{"--network", netName,
		"--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--device", "/dev/net/tun"}, "sleep", "3600")
	return image
}

// addWG0 installs wireguard-tools in the client container cli and makes its
// wg0, with the kernel module or wireguard-go, and returns which. The test
// is skipped when neither works.
func addWG0(t *testing.T, ctx context.Context, eng, cli string) string {
	t.Helper()
	if out, err := cexec(ctx, eng, cli, "", "apk", "add", "--no-cache", "wireguard-tools"); err != nil {
		t.Fatalf("apk add wireguard-tools: %v: %s", err, out)
	}
	// $SWA_WIREGUARD_GO set skips the kernel module, to try the fallback on a
	// host that has the module.
	backend := "kernel"
	out, err := "SWA_WIREGUARD_GO is set", error(nil)
	if os.Getenv("SWA_WIREGUARD_GO") == "" {
		out, err = cexec(ctx, eng, cli, "", "ip", "link", "add", "wg0", "type", "wireguard")
	}
	if os.Getenv("SWA_WIREGUARD_GO") != "" || err != nil {
		t.Logf("no kernel wg0 (%v: %s): trying wireguard-go", err, out)
		backend = "wireguard-go"
		// Alpine has wireguard-go from 3.22: on 3.21 it comes from the
		// community repository of 3.22 (a Go program, same musl).
		if _, err := cexec(ctx, eng, cli, "", "apk", "add", "--no-cache", "wireguard-go"); err != nil {
			if out, err := cexec(ctx, eng, cli, "", "apk", "add", "--no-cache", "--repository", wgGoRepository, "wireguard-go"); err != nil {
				t.Skipf("no WireGuard on this host: the kernel module is not available and wireguard-go does not install (%v: %s)", err, out)
			}
		}
		if out, err := run(ctx, eng, "exec", "-d", "-e", "WG_I_PREFER_BUGGY_USERSPACE_TO_POLISHED_KMOD=1", cli, "wireguard-go", "-f", "wg0"); err != nil {
			t.Skipf("no WireGuard on this host: the kernel module is not available and wireguard-go does not start (%v: %s)", err, out)
		}
		up := false
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if _, err := cexec(ctx, eng, cli, "", "ip", "link", "show", "wg0"); err == nil {
				up = true
				break
			}
		}
		if !up {
			t.Skip("no WireGuard on this host: the kernel module is not available and wireguard-go makes no wg0 (is /dev/net/tun there?)")
		}
	}
	return backend
}
