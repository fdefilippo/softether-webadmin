// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

func getConfig(t *testing.T, f *rpctest.FakeServer) rpcapi.Config {
	t.Helper()
	c, err := api(t, f).GetConfig(context.Background(), rpc.Credential{Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func hubNames(t *testing.T, f *rpctest.FakeServer) []string {
	t.Helper()
	l, err := api(t, f).EnumHub(context.Background(), rpc.Credential{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, h := range l.HubList {
		names = append(names, h.HubName)
	}
	return names
}

func startTime(t *testing.T, f *rpctest.FakeServer) time.Time {
	t.Helper()
	st, err := api(t, f).GetServerStatus(context.Background(), rpc.Credential{})
	if err != nil {
		t.Fatal(err)
	}
	return st.StartTime.Time
}

// configOf returns the configuration of a donor server with the given Hubs.
func configOf(t *testing.T, hubs ...string) []byte {
	t.Helper()
	donor := rpctest.New(t)
	donor.SetHubs(hubs...)
	return getConfig(t, donor).FileData
}

// waitRestarts waits until the fake has restarted n times and answers again.
func waitRestarts(t *testing.T, f *rpctest.FakeServer, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f.Restarts() == n {
			if _, err := api(t, f).GetServerStatus(context.Background(), rpc.Credential{}); err == nil {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no restart: Restarts() = %d, want %d", f.Restarts(), n)
}

func TestFakeConfig(t *testing.T) {
	ctx := context.Background()

	t.Run("get", func(t *testing.T) {
		f := rpctest.New(t)
		f.SetHubs("DEFAULT", "Sede Milano", "Città")
		f.SetPassword("secret") // an empty one is a refusal of Check
		c := getConfig(t, f)
		if c.FileName != "$vpn_server.config" {
			t.Errorf("FileName %q", c.FileName)
		}
		if !bytes.HasPrefix(c.FileData, []byte("\xef\xbb\xbf")) || bytes.HasSuffix(c.FileData, []byte{0}) {
			t.Errorf("BOM or NULs: % x ... % x", c.FileData[:4], c.FileData[len(c.FileData)-4:])
		}
		if bytes.Contains(bytes.ReplaceAll(c.FileData, []byte("\r\n"), nil), []byte("\n")) {
			t.Error("a bare LF")
		}
		d, integ, _, s, refusals := softcfg.Read(c.FileData)
		if len(refusals) != 0 || integ != softcfg.Unverifiable || len(d) == 0 {
			t.Fatalf("Read: %v %v", refusals, integ)
		}
		if r := softcfg.Check(s, s, 0); len(r) != 0 {
			t.Errorf("Check: %v", r)
		}
		if want := []string{"DEFAULT", "Sede Milano", "Città"}; !slices.Equal(s.Hubs, want) {
			t.Errorf("hubs %q, want %q", s.Hubs, want)
		}
		if !bytes.Equal(s.CertDER, f.Cert().Raw) || s.CertSHA256() != rpc.Fingerprint(f.Cert().Raw) {
			t.Error("certificate is not the fake's")
		}
		wantL := []softcfg.Listener{{Port: 443, Enabled: true}, {Port: 992, Enabled: true}, {Port: 1194, Enabled: true}, {Port: 5555, Enabled: true}}
		if !slices.Equal(s.Listeners, wantL) {
			t.Errorf("listeners %v", s.Listeners)
		}
		if s.Revision != f.ConfigRevision() || s.ServerType != 0 || s.JSONRPCOff || s.TLS12Off || s.TLS13Off {
			t.Errorf("summary %+v", s)
		}
	})

	t.Run("password hash", func(t *testing.T) {
		f := rpctest.New(t)
		_, _, _, s, _ := softcfg.Read(getConfig(t, f).FileData)
		// SHA-0 of "", which Check calls an empty password.
		if got := hex.EncodeToString(s.AdminHash); got != "f96cea198ad1dd5617ac084a3d92c6107708c0ef" {
			t.Fatalf("hash of the empty password %s", got)
		}
		if r := softcfg.Check(s, s, 0); !slices.Contains(r, softcfg.RefuseEmptyPassword) {
			t.Errorf("Check: %v", r)
		}
		f.SetPassword("secret")
		_, _, _, s, _ = softcfg.Read(getConfig(t, f).FileData)
		if len(s.AdminHash) != 20 || len(softcfg.Check(s, s, 0)) != 0 {
			t.Errorf("hash of a password: %x", s.AdminHash)
		}
	})

	t.Run("revision", func(t *testing.T) {
		f := rpctest.New(t)
		before := f.ConfigRevision()
		f.BumpConfigRevision()
		_, _, _, s, _ := softcfg.Read(getConfig(t, f).FileData)
		if s.Revision != before+1 || f.ConfigRevision() != before+1 {
			t.Errorf("revision %d, want %d", s.Revision, before+1)
		}
	})

	t.Run("set restarts", func(t *testing.T) {
		f := rpctest.New(t)
		started := startTime(t, f)
		file := configOf(t, "A", "B")
		out, err := api(t, f).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: file})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out.FileData, file) || !bytes.Equal(f.LastConfig(), file) {
			t.Error("the reply or LastConfig is not what was sent")
		}
		if f.Restarts() != 0 {
			t.Error("restarted before the reply")
		}
		waitRestarts(t, f, 1)
		if got := hubNames(t, f); !slices.Equal(got, []string{"A", "B"}) {
			t.Errorf("hubs %q", got)
		}
		if !startTime(t, f).After(started) {
			t.Error("StartTime did not move")
		}
	})

	t.Run("down while restarting", func(t *testing.T) {
		f := rpctest.New(t)
		f.SetRestartDelay(300 * time.Millisecond)
		hold, release := make(chan struct{}), make(chan struct{})
		f.OnRestart(func() { close(hold); <-release })
		if _, err := api(t, f).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: configOf(t, "A")}); err != nil {
			t.Fatal(err)
		}
		// Within the delay the old server still answers.
		if _, err := api(t, f).GetServerStatus(ctx, rpc.Credential{}); err != nil {
			t.Errorf("before the restart: %v", err)
		}
		select {
		case <-hold:
		case <-time.After(2 * time.Second):
			t.Fatal("no restart")
		}
		for i := 0; i < 3; i++ {
			if _, err := api(t, f).GetServerStatus(ctx, rpc.Credential{}); err == nil {
				t.Fatal("the server answers during the restart")
			}
		}
		close(release)
		waitRestarts(t, f, 1)
	})

	t.Run("restart hook sets the password", func(t *testing.T) {
		f := rpctest.New(t)
		f.OnRestart(func() { f.SetPassword("new") })
		if _, err := api(t, f).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: configOf(t, "A")}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for f.Restarts() != 1 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		// Restarts counts the restart when it begins: the listener may still be
		// down, so the first answer is waited for, not assumed.
		var err error
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if _, err = api(t, f).GetServerStatus(ctx, rpc.Credential{Password: "new"}); err == nil {
				break
			}
		}
		if err != nil {
			t.Errorf("new password: %v", err)
		}
		if _, err := api(t, f).GetServerStatus(ctx, rpc.Credential{Password: "old"}); err == nil {
			t.Error("a wrong password was accepted")
		}
	})

	t.Run("certificate", func(t *testing.T) {
		f := rpctest.New(t)
		old := rpc.Fingerprint(f.Cert().Raw)
		donor := rpctest.New(t)
		donor.SetHubs("A")
		file := getConfig(t, donor).FileData
		if _, err := api(t, f).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: file}); err != nil {
			t.Fatal(err)
		}
		waitRestarts(t, f, 1)
		got := rpc.Fingerprint(f.Cert().Raw)
		if got == old || got != rpc.Fingerprint(donor.Cert().Raw) {
			t.Error("the fake does not present the certificate of the file")
		}
		pair, err := api(t, f).GetServerCert(ctx, rpc.Credential{})
		if err != nil || !bytes.Equal(pair.Cert, donor.Cert().Raw) {
			t.Errorf("GetServerCert: %v", err)
		}
		_, _, _, s, _ := softcfg.Read(getConfig(t, f).FileData)
		if !bytes.Equal(s.CertDER, donor.Cert().Raw) {
			t.Error("GetConfig does not show the restored certificate")
		}
	})

	t.Run("bad pair gets a new certificate", func(t *testing.T) {
		f := rpctest.New(t)
		donor := rpctest.New(t)
		file := getConfig(t, donor).FileData
		re := regexp.MustCompile(`(byte ServerKey )[^\r]*`)
		file = re.ReplaceAll(file, []byte("${1}"+base64.StdEncoding.EncodeToString([]byte("not a key"))))
		if _, err := api(t, f).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: file}); err != nil {
			t.Fatal(err)
		}
		waitRestarts(t, f, 1)
		got := rpc.Fingerprint(f.Cert().Raw)
		if got == rpc.Fingerprint(donor.Cert().Raw) {
			t.Error("the certificate of a bad pair was kept")
		}
		// It is a valid pair, and the next GetConfig shows it.
		_, _, _, s, refusals := softcfg.Read(getConfig(t, f).FileData)
		if len(refusals) != 0 || slices.Contains(softcfg.Check(s, s, 0), softcfg.RefuseBadCert) || s.CertSHA256() != got {
			t.Errorf("new certificate: %v", refusals)
		}
	})

	t.Run("unreadable file gives the default state", func(t *testing.T) {
		f := rpctest.New(t)
		f.SetHubs("A", "B")
		f.SetPassword("secret")
		old := rpc.Fingerprint(f.Cert().Raw)
		if _, err := api(t, f).SetConfig(ctx, rpc.Credential{Password: "secret"}, rpcapi.Config{FileData: []byte("hello")}); err != nil {
			t.Fatal(err)
		}
		waitRestarts(t, f, 1)
		if got := hubNames(t, f); !slices.Equal(got, []string{"DEFAULT"}) {
			t.Errorf("hubs %q", got)
		}
		// The password is empty again: no credential is needed.
		if _, err := api(t, f).GetServerStatus(ctx, rpc.Credential{}); err != nil {
			t.Errorf("empty password: %v", err)
		}
		if rpc.Fingerprint(f.Cert().Raw) == old {
			t.Error("the certificate was kept")
		}
	})

	t.Run("hub names survive", func(t *testing.T) {
		f := rpctest.New(t)
		f.SetHubs("Sede Milano", "Città", "a$b")
		file := getConfig(t, f).FileData
		g := rpctest.New(t)
		if _, err := api(t, g).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: file}); err != nil {
			t.Fatal(err)
		}
		waitRestarts(t, g, 1)
		if got := hubNames(t, g); !slices.Equal(got, []string{"Sede Milano", "Città", "a$b"}) {
			t.Errorf("hubs %q", got)
		}
	})

	t.Run("hub administrator", func(t *testing.T) {
		f := rpctest.New(t)
		f.SetPassword("secret")
		f.SetHubPassword("DEFAULT", "hubpw")
		cred := rpc.Credential{Username: "DEFAULT", Password: "hubpw"}
		for name, call := range map[string]func() error{
			"GetConfig": func() error { _, err := api(t, f).GetConfig(ctx, cred); return err },
			"SetConfig": func() error {
				_, err := api(t, f).SetConfig(ctx, cred, rpcapi.Config{FileData: configOf(t, "A")})
				return err
			},
		} {
			var ae *rpc.APIError
			if err := call(); !errors.As(err, &ae) || ae.Code != 52 {
				t.Errorf("%s: %v, want code 52", name, err)
			}
		}
		time.Sleep(150 * time.Millisecond)
		if f.Restarts() != 0 || f.LastConfig() != nil {
			t.Error("a Hub administrator restarted the server")
		}
	})

	t.Run("hub comparisons fold ASCII only", func(t *testing.T) {
		// A Hub in the file whose name differs in ASCII case only is the same
		// Hub and keeps its state; one that differs in a non-ASCII letter is new.
		for spelling, kept := range map[string]bool{"CITTà": true, "CITTÀ": false} {
			f := rpctest.New(t)
			f.SetHubs("Città")
			f.SetHubPassword("Città", "hubpw")
			file := bytes.ReplaceAll(getConfig(t, f).FileData, []byte("Città"), []byte(spelling))
			if _, err := api(t, f).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: file}); err != nil {
				t.Fatal(err)
			}
			waitRestarts(t, f, 1)
			hubs := f.Hubs()
			if len(hubs) != 1 || hubs[0].Name != spelling || (hubs[0].Password == "hubpw") != kept {
				t.Errorf("%s: hubs %+v, kept %v", spelling, hubs, kept)
			}
		}
	})
}

// A test that stops the fake while a restart is under way finds it stopped
// for good: the restart does not open it again.
func TestFakeConfigStopDuringRestart(t *testing.T) {
	ctx := context.Background()
	f := rpctest.New(t)
	hold, release := make(chan struct{}), make(chan struct{})
	f.OnRestart(func() { close(hold); <-release })
	if _, err := api(t, f).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: configOf(t, "A")}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-hold:
	case <-time.After(2 * time.Second):
		t.Fatal("no restart")
	}
	f.Stop()
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for f.Restarts() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // time for a wrong listen
	if _, err := api(t, f).GetServerStatus(ctx, rpc.Credential{}); err == nil {
		t.Fatal("the stopped fake answers after the restart")
	}
	f.Start()
	if _, err := api(t, f).GetServerStatus(ctx, rpc.Credential{}); err != nil {
		t.Fatalf("after Start: %v", err)
	}
}

// StartTime, as GetServerStatus sends it (to the millisecond), changes at
// every restart, however quick.
func TestFakeConfigStartTimeMoves(t *testing.T) {
	ctx := context.Background()
	f := rpctest.New(t)
	f.SetRestartDelay(0)
	file := configOf(t, "A")
	prev := startTime(t, f)
	for i := 1; i <= 5; i++ {
		if _, err := api(t, f).SetConfig(ctx, rpc.Credential{}, rpcapi.Config{FileData: file}); err != nil {
			t.Fatal(err)
		}
		waitRestarts(t, f, i)
		got := startTime(t, f)
		if !got.After(prev) {
			t.Fatalf("restart %d: StartTime %v, before %v", i, got, prev)
		}
		prev = got
	}
}

// startTimeAs is startTime of a server that has a password.
func startTimeAs(t *testing.T, f *rpctest.FakeServer, cred rpc.Credential) time.Time {
	t.Helper()
	st, err := api(t, f).GetServerStatus(context.Background(), cred)
	if err != nil {
		t.Fatal(err)
	}
	return st.StartTime.Time
}

// waitRestarted waits until the fake has restarted n times and listens
// again, whatever password it has by then.
func waitRestarted(t *testing.T, f *rpctest.FakeServer, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f.Restarts() == n {
			if _, err := api(t, f).GetServerStatus(context.Background(), rpc.Credential{}); err == nil || errors.Is(err, rpc.ErrUnauthorized) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no restart: Restarts() = %d, want %d", f.Restarts(), n)
}

// RebootServer with IntValue 1 is "Restore to Factory Default": the reply
// comes from the server as it was, which then restarts with the initial
// configuration.
func TestFakeRebootServerReset(t *testing.T) {
	ctx := context.Background()
	f := rpctest.New(t)
	a := api(t, f)
	cred := rpc.Credential{Password: "secret"}
	f.SetPassword("secret")
	f.SetHubs("DEFAULT", "HQ")
	f.SetHubPassword("HQ", "hqpw")
	f.SetServerType(rpcapi.ServerTypeFarmController)
	f.SetTLSDisabled([4]bool{true, true, true, false})
	f.AddBridgeRaw(rpctest.FakeBridge{Hub: "HQ", Device: "eth0"})
	f.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core"})
	f.SetSyslogState(rpcapi.SyslogSetting{SaveType: 1, Hostname: "log.example", Port: 514})
	for _, err := range []error{
		func() error {
			_, err := a.CreateListener(ctx, cred, rpcapi.Listener{Port: 8443, Enable: true})
			return err
		}(),
		func() error {
			_, err := a.AddWgk(ctx, cred, rpcapi.WgkList{Key: []string{"k"}, Hub: []string{"HQ"}, User: []string{"u"}})
			return err
		}(),
		func() error { _, err := a.SetPortsUDP(ctx, cred, rpcapi.UDPPorts{Ports: []uint32{4500}}); return err }(),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	oldCert, oldStart := rpc.Fingerprint(f.Cert().Raw), startTimeAs(t, f, cred)
	_, psk, _ := f.ProtoOption("WireGuard", "PresharedKey")

	// A Virtual Hub Administrator may not restart the server.
	if _, err := a.RebootServer(ctx, rpc.Credential{Username: "HQ", Password: "hqpw"}, rpcapi.Test{IntValue: 1}); apiCode(err) != 52 {
		t.Fatalf("RebootServer of a Virtual Hub Administrator: %v, want code 52", err)
	}
	if _, err := a.RebootServer(ctx, rpc.Credential{Password: "wrong"}, rpcapi.Test{IntValue: 1}); !errors.Is(err, rpc.ErrUnauthorized) {
		t.Fatalf("RebootServer with a wrong password: %v", err)
	}

	f.SetRestartDelay(200 * time.Millisecond)
	if _, err := a.RebootServer(ctx, cred, rpcapi.Test{IntValue: 1}); err != nil {
		t.Fatalf("RebootServer: %v", err)
	}
	// For the delay the server is still the old one.
	if _, err := a.GetServerStatus(ctx, rpc.Credential{Password: "wrong"}); !errors.Is(err, rpc.ErrUnauthorized) {
		t.Errorf("before the restart a wrong password gets %v", err)
	}
	if rpc.Fingerprint(f.Cert().Raw) != oldCert || f.Resets() != 0 {
		t.Error("the state was reset before the restart")
	}
	waitRestarted(t, f, 1)

	if f.Resets() != 1 {
		t.Errorf("Resets() = %d", f.Resets())
	}
	if rpc.Fingerprint(f.Cert().Raw) == oldCert {
		t.Error("the certificate is the old one")
	}
	if !startTimeAs(t, f, rpc.Credential{}).After(oldStart) {
		t.Error("StartTime did not move")
	}
	// The client of before pinned the old certificate.
	if _, err := a.GetServerStatus(ctx, cred); err == nil {
		t.Error("the client that pinned the old certificate still gets an answer")
	}
	a = api(t, f)
	// No password: any credential is the administrator's.
	if _, err := a.GetServerStatus(ctx, rpc.Credential{Password: "anything"}); err != nil {
		t.Errorf("after the reset: %v", err)
	}
	if got := hubNames(t, f); !slices.Equal(got, []string{"DEFAULT"}) {
		t.Errorf("hubs %q", got)
	}
	if h := f.Hubs()[0]; h.Type != rpcapi.HubTypeStandalone || h.Password != "" {
		t.Errorf("DEFAULT is %+v", h)
	}
	ls, err := a.EnumListener(ctx, rpc.Credential{})
	if err != nil || len(ls.ListenerList) != 4 || slices.ContainsFunc(ls.ListenerList, func(l rpcapi.ListenerListItem) bool { return l.Ports == 8443 || !l.Enables }) {
		t.Errorf("listeners %+v, %v", ls.ListenerList, err)
	}
	farm, err := a.GetFarmSetting(ctx, rpc.Credential{})
	if err != nil || farm.ServerType != rpcapi.ServerTypeStandalone {
		t.Errorf("server type %v, %v", farm.ServerType, err)
	}
	if len(f.Bridges()) != 0 || len(f.L3Switches()) != 0 || len(f.Links()) != 0 || len(f.Wgk().Key) != 0 || len(f.EtherIP()) != 0 {
		t.Errorf("left: %d bridges, %d switches, %d links, %d keys", len(f.Bridges()), len(f.L3Switches()), len(f.Links()), len(f.Wgk().Key))
	}
	if f.TLSDisabled() != [4]bool{} {
		t.Errorf("TLS versions off: %v", f.TLSDisabled())
	}
	if f.Syslog() != (rpcapi.SyslogSetting{}) {
		t.Errorf("syslog %+v", f.Syslog())
	}
	if !slices.Equal(f.PortsUDP(), []uint32{443, 992, 1194, 5555}) {
		t.Errorf("UDP ports %v", f.PortsUDP())
	}
	if _, now, _ := f.ProtoOption("WireGuard", "PresharedKey"); bytes.Equal(now, psk) || len(now) == 0 {
		t.Error("the WireGuard preshared key is the old one")
	}
}

// RebootServer with IntValue 0 only restarts the server.
func TestFakeRebootServerPlain(t *testing.T) {
	ctx := context.Background()
	f := rpctest.New(t)
	a := api(t, f)
	cred := rpc.Credential{Password: "secret"}
	f.SetPassword("secret")
	f.SetHubs("DEFAULT", "HQ")
	oldCert, oldStart := rpc.Fingerprint(f.Cert().Raw), startTimeAs(t, f, cred)
	if _, err := a.RebootServer(ctx, cred, rpcapi.Test{}); err != nil {
		t.Fatalf("RebootServer: %v", err)
	}
	waitRestarted(t, f, 1)
	if f.Resets() != 0 || rpc.Fingerprint(f.Cert().Raw) != oldCert || !startTimeAs(t, f, cred).After(oldStart) {
		t.Errorf("resets %d, same certificate %v", f.Resets(), rpc.Fingerprint(f.Cert().Raw) == oldCert)
	}
	if _, err := a.GetServerStatus(ctx, rpc.Credential{Password: "wrong"}); !errors.Is(err, rpc.ErrUnauthorized) {
		t.Errorf("the password is gone: %v", err)
	}
	if hubs := f.Hubs(); len(hubs) != 2 || hubs[1].Name != "HQ" {
		t.Errorf("hubs %+v", hubs)
	}
}
