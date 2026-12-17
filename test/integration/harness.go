// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

// Package integration holds tests that run the web admin against a real
// SoftEther VPN Server in a container. They are only built with the
// "integration" tag, so that a plain `go test ./...` never needs a container
// engine.
package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// defaultVPNServerImage is pinned to the exact release the project is built
// and documented against.
const defaultVPNServerImage = "docker.io/softethervpn/vpnserver:5.2.5189"

// stableVPNServerImage is SoftEther VPN Stable Edition, for the tests of
// what softether-webadmin does with a server that lacks the methods of the
// Developer Edition.
const stableVPNServerImage = "docker.io/softethervpn/vpnserver:v4.42-9798-rtm"

// readyTimeout bounds the wait for a fresh vpnserver to answer.
const readyTimeout = 60 * time.Second

// vpnserverImage is $VPNSERVER_IMAGE, to run the tests against another
// release (such as the Stable Edition, softethervpn/vpnserver:v4.42-9798-rtm),
// or defaultVPNServerImage.
var vpnserverImage = func() string {
	if img := os.Getenv("VPNSERVER_IMAGE"); img != "" {
		return img
	}
	return defaultVPNServerImage
}()

var hostPortRe = regexp.MustCompile(`127\.0\.0\.1:(\d+)`)

// engine returns the container engine command: $CONTAINER_ENGINE or docker.
// The test is skipped when it is not installed (CI always has docker).
func engine(t *testing.T) string {
	t.Helper()
	e := os.Getenv("CONTAINER_ENGINE")
	if e == "" {
		e = "docker"
	}
	if _, err := exec.LookPath(e); err != nil {
		t.Skipf("container engine %q not found (set CONTAINER_ENGINE=podman|docker): integration test skipped", e)
	}
	return e
}

// run executes the container engine and returns its trimmed stdout. The
// stderr text is part of the error, so a failure explains itself.
func run(ctx context.Context, eng string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, eng, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", eng, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// VPNServer is a vpnserver container the harness started: the JSON-RPC URL
// the test reaches it on, and its container name, which is the name another
// container of the same network reaches it by.
type VPNServer struct {
	APIURL string
	Name   string
}

// startContainer starts a vpnserver container with the extra arguments of
// "run" (the name, the network), waits until it answers the probe with
// StateEmptyPassword and returns it, with the function that removes it. The
// container is also removed by t.Cleanup.
func startContainer(t *testing.T, eng string, extra ...string) (VPNServer, func()) {
	t.Helper()
	return startImage(t, eng, vpnserverImage, extra...)
}

// startImage is startContainer for the given image.
func startImage(t *testing.T, eng, image string, extra ...string) (VPNServer, func()) {
	t.Helper()
	// Pulling the image on a cold runner can take a while.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	args := append([]string{"run", "-d", "--rm", "-p", "127.0.0.1::5555"}, extra...)
	id, err := run(ctx, eng, append(args, image)...)
	if err != nil {
		t.Fatalf("start vpnserver container: %v", err)
	}

	removed := false
	stop := func() {
		if removed {
			return
		}
		removed = true
		rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rcancel()
		if _, err := run(rctx, eng, "rm", "-f", id); err != nil {
			t.Logf("remove container %s: %v", id, err)
		}
	}
	t.Cleanup(func() {
		if t.Failed() {
			lctx, lcancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer lcancel()
			// Best effort: with --rm the logs are gone if the container died.
			if logs, err := run(lctx, eng, "logs", "--tail", "50", id); err == nil {
				t.Logf("vpnserver container log (tail):\n%s", logs)
			}
		}
		stop()
	})

	port, err := run(ctx, eng, "port", id, "5555")
	if err != nil {
		t.Fatalf("find mapped port: %v", err)
	}
	m := hostPortRe.FindStringSubmatch(port)
	if m == nil {
		t.Fatalf("cannot parse mapped port from %q", port)
	}
	srv := VPNServer{APIURL: "https://127.0.0.1:" + m[1] + "/api/"}
	waitEmptyPassword(t, srv.APIURL)
	return srv, stop
}

// StartVPNServer starts a fresh, empty-password vpnserver container, waits
// until it answers the probe with StateEmptyPassword and returns the JSON-RPC
// URL and a stop function. The container is also removed by t.Cleanup, so
// stop is optional (and idempotent).
//
// Every test gets its own container: the tests change the administrator
// password, and the server certificate is generated at first start, so
// nothing is shared between tests.
func StartVPNServer(t *testing.T) (apiURL string, stop func()) {
	t.Helper()
	srv, stop := startContainer(t, engine(t))
	return srv.APIURL, stop
}

// StartStableVPNServer is StartVPNServer with SoftEther VPN Stable Edition
// (stableVPNServerImage), whatever $VPNSERVER_IMAGE says.
func StartStableVPNServer(t *testing.T) (apiURL string, stop func()) {
	t.Helper()
	srv, stop := startImage(t, engine(t), stableVPNServerImage)
	return srv.APIURL, stop
}

// StartStableVPNServerNamed is StartVPNServerNamed with SoftEther VPN Stable
// Edition (stableVPNServerImage), whatever $VPNSERVER_IMAGE says.
func StartStableVPNServerNamed(t *testing.T, args ...string) (VPNServer, func()) {
	t.Helper()
	name := uniqueName(t)
	srv, stop := startImage(t, engine(t), stableVPNServerImage, append([]string{"--name", name}, args...)...)
	srv.Name = name
	return srv, stop
}

// StartVPNServerArgs is StartVPNServer with extra arguments of "run", for a
// test that needs permissions the default container lacks (the Local Bridge:
// --cap-add NET_RAW --cap-add NET_ADMIN --device /dev/net/tun; one capability per
// flag, because Docker does not take a list).
func StartVPNServerArgs(t *testing.T, args ...string) (apiURL string, stop func()) {
	t.Helper()
	srv, stop := startContainer(t, engine(t), args...)
	return srv.APIURL, stop
}

// StartVPNServerNamed starts a fresh vpnserver container with a name of its
// own (needed to exec into it) and extra arguments of "run". The container is
// removed by t.Cleanup.
func StartVPNServerNamed(t *testing.T, args ...string) (VPNServer, func()) {
	t.Helper()
	name := uniqueName(t)
	srv, stop := startContainer(t, engine(t), append([]string{"--name", name}, args...)...)
	srv.Name = name
	return srv, stop
}

// serverChildPID returns the PID, inside the container, of the process the
// parent "vpnserver execsvc" (PID 1) forked: the real server. It reads the
// children of PID 1, which needs a kernel with CONFIG_PROC_CHILDREN; after a
// restart the child is no longer PID 2, so there is no fallback.
func serverChildPID(ctx context.Context, eng string, srv VPNServer) (string, error) {
	out, err := run(ctx, eng, "exec", srv.Name, "cat", "/proc/1/task/1/children")
	if err != nil {
		return "", fmt.Errorf("cannot read /proc/1/task/1/children in the container (the kernel needs CONFIG_PROC_CHILDREN): %w", err)
	}
	pids := strings.Fields(out)
	if len(pids) != 1 {
		return "", fmt.Errorf("children of PID 1 = %q, want exactly one", out)
	}
	return pids[0], nil
}

// CrashVPNServer simulates a crash of the vpnserver in srv: it kills the
// server process with SIGKILL, so that nothing is saved at exit. The parent
// "vpnserver execsvc" (Mayaqua/Unix.c, UnixService, RESTART_PROCESS) restarts
// it when it ends abnormally, and the new process reads the configuration
// from the disk, in the same container. CrashVPNServer returns when the
// restarted server answers the API again (polled every 500 ms, 60 s at most).
func CrashVPNServer(t *testing.T, srv VPNServer) {
	t.Helper()
	eng := engine(t)
	if srv.Name == "" {
		t.Fatal("CrashVPNServer needs a named container (StartVPNServerNamed)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*readyTimeout)
	defer cancel()
	old, err := serverChildPID(ctx, eng, srv)
	if err != nil {
		t.Fatalf("find the vpnserver process: %v", err)
	}
	if _, err := run(ctx, eng, "exec", srv.Name, "kill", "-KILL", old); err != nil {
		t.Fatalf("kill vpnserver process %s: %v", old, err)
	}

	deadline := time.Now().Add(readyTimeout)
	// First the new process: the old one may still answer for a moment.
	for {
		pid, err := serverChildPID(ctx, eng, srv)
		if err == nil && pid != old {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("vpnserver was not restarted after %s: process %s, error %v", readyTimeout, pid, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Then the API, with a throwaway pin store: whatever certificate the
	// restarted server presents, only an answer matters here.
	pins := rpc.PinStore{Path: filepath.Join(t.TempDir(), "crash-pin")}
	prober := softether.Prober{API: rpcapi.New(rpc.NewClient(srv.APIURL, pins, true))}
	var lastErr error
	for {
		pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
		_, lastErr = prober.Probe(pctx)
		pcancel()
		if lastErr == nil {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("vpnserver at %s does not answer %s after the crash: %v", srv.APIURL, readyTimeout, lastErr)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// uniqueName is a name for a container or a network that no other run uses:
// the tests only ever touch what they made themselves.
func uniqueName(t *testing.T) string {
	t.Helper()
	var b [5]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("random name: %v", err)
	}
	return "swa-it-" + hex.EncodeToString(b[:])
}

// StartVPNServerPair starts two fresh vpnserver containers, a and b, on a
// container network made for the test, and returns them with bHost, the name
// of b that a reaches it by (port 443). The network and both containers are
// removed by t.Cleanup, in that order: containers first.
func StartVPNServerPair(t *testing.T) (a, b *VPNServer, bHost string) {
	t.Helper()
	eng := engine(t)
	net := createNetwork(t, eng)
	start := func(suffix string) *VPNServer {
		name := net + "-" + suffix
		srv, _ := startContainer(t, eng, "--network", net, "--name", name)
		srv.Name = name
		return &srv
	}
	a, b = start("a"), start("b")
	return a, b, b.Name
}

// createNetwork creates a container network for the test and returns its
// name. The network is removed by t.Cleanup, which runs after the cleanups of
// the containers started later on it: a network in use cannot be removed.
func createNetwork(t *testing.T, eng string) string {
	t.Helper()
	net := uniqueName(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := run(ctx, eng, "network", "create", net); err != nil {
		t.Fatalf("create network: %v", err)
	}
	t.Cleanup(func() {
		rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rcancel()
		if _, err := run(rctx, eng, "network", "rm", "-f", net); err != nil {
			t.Logf("remove network %s: %v", net, err)
		}
	})
	return net
}

// startSideContainer starts a container of image that is not a vpnserver
// (a client, a host to reach) with the name name, the extra arguments of
// "run" and the command cmd. It is removed by t.Cleanup, by name, registered
// before "run": a run that fails after creating the container leaves
// nothing behind either. "rm -f" without "-t", which docker lacks.
func startSideContainer(t *testing.T, eng, image, name string, extra []string, cmd ...string) {
	t.Helper()
	started := false
	t.Cleanup(func() {
		rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rcancel()
		// After a failed run there may be no container: no error to report.
		if _, err := run(rctx, eng, "rm", "-f", name); err != nil && started {
			t.Logf("remove container %s: %v", name, err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// SIGKILL to stop: a shell or sleep as PID 1 ignores SIGTERM, and
	// "rm -f" would wait for the timeout of the engine.
	args := append(append([]string{"run", "-d", "--rm", "--stop-signal", "KILL", "--name", name}, extra...), image)
	if _, err := run(ctx, eng, append(args, cmd...)...); err != nil {
		t.Fatalf("start container %s: %v", name, err)
	}
	started = true
}

// containerIPv4 is the IPv4 address of the container name on the network
// net, with the prefix of the network (docker and podman both answer this
// template).
func containerIPv4(t *testing.T, eng, name, net string) netip.Prefix {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tmpl := fmt.Sprintf(`{{with index .NetworkSettings.Networks %q}}{{.IPAddress}}/{{.IPPrefixLen}}{{end}}`, net)
	out, err := run(ctx, eng, "inspect", "-f", tmpl, name)
	if err != nil {
		t.Fatalf("inspect %s: %v", name, err)
	}
	p, err := netip.ParsePrefix(out)
	if err != nil || !p.Addr().Is4() {
		t.Fatalf("the address of %s on %s is %q: %v", name, net, out, err)
	}
	return p
}

// waitEmptyPassword polls until a probe reports StateEmptyPassword. It uses
// its own throwaway pin store, so the pin of the system under test is only
// ever created by the daemon's own trust on first use.
func waitEmptyPassword(t *testing.T, apiURL string) {
	t.Helper()
	pins := rpc.PinStore{Path: filepath.Join(t.TempDir(), "ready-pin")}
	prober := softether.Prober{API: rpcapi.New(rpc.NewClient(apiURL, pins, true))}

	deadline := time.Now().Add(readyTimeout)
	var last softether.State
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		last, lastErr = prober.Probe(ctx)
		cancel()
		if last == softether.StateEmptyPassword {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("vpnserver at %s not ready after %s: last state %v, error %v", apiURL, readyTimeout, last, lastErr)
}
