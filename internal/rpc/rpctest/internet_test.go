// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

func TestFakeInternet(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{}
	hubAdmin := rpc.Credential{Username: "HQ", Password: "hqpw"}
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetHubs("DEFAULT", "HQ")
		f.SetHubPassword("HQ", "hqpw")
		return f, rpcapi.New(rawClient(t, f))
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	getConfig := func(t *testing.T, f *rpctest.FakeServer) rpcapi.Config {
		t.Helper()
		c, err := rpcapi.New(rawClient(t, f)).GetConfig(ctx, server)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	item := func(t *testing.T, f *rpctest.FakeServer, path []string, name string) (softcfg.Item, bool) {
		t.Helper()
		it, ok, err := softcfg.Lookup(getConfig(t, f).FileData, path, name)
		if err != nil {
			t.Fatalf("Lookup %v %s: %v", path, name, err)
		}
		return it, ok
	}
	// restore sends the edited file of the server and waits for the restart.
	restore := func(t *testing.T, f *rpctest.FakeServer, a rpcapi.API, restarts int, edits ...softcfg.Edit) {
		t.Helper()
		file, err := softcfg.Apply(getConfig(t, f).FileData, edits)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.SetConfig(ctx, server, rpcapi.Config{FileData: file}); err != nil {
			t.Fatal(err)
		}
		waitRestarts(t, f, restarts)
	}
	caps := func(t *testing.T, a rpcapi.API) map[string]uint32 {
		t.Helper()
		return capsMap(t, a)
	}

	t.Run("a new server", func(t *testing.T) {
		f, a := newFake(t)
		st, err := a.GetDDnsClientStatus(ctx, server)
		if err != nil {
			t.Fatal(err)
		}
		if st.CurrentHostName != "vpn123456789" || st.DnsSuffix != ".softether.net" ||
			st.CurrentFqdn != "vpn123456789.softether.net" || st.CurrentIPv4 != "203.0.113.10" ||
			st.CurrentIPv6 != "" || st.Err_IPv4 != 0 || st.Err_IPv6 != 0 {
			t.Fatalf("status = %+v", st)
		}
		if !f.DDnsEnabled() || f.DDnsHostname() != "vpn123456789" || !f.NatTraversal() {
			t.Fatalf("helpers: ddns %v %q, nat %v", f.DDnsEnabled(), f.DDnsHostname(), f.NatTraversal())
		}
		if (f.DDnsInternetSetting() != rpcapi.InternetSetting{}) {
			t.Fatalf("proxy = %+v", f.DDnsInternetSetting())
		}
		az, err := a.GetAzureStatus(ctx, server)
		if err != nil || az.IsEnabled || az.IsConnected || f.Azure() != az {
			t.Fatalf("azure = %+v, %v", az, err)
		}
		k, err := a.GetKeep(ctx, server, rpcapi.Keep{})
		want := rpcapi.Keep{KeepConnectHost: "keepalive.softether.org", KeepConnectPort: 80, KeepConnectProtocol: rpcapi.KeepAliveProtocolUDP, KeepConnectInterval: 50}
		if err != nil || k != want || f.Keep() != want {
			t.Fatalf("keep = %+v, %v", k, err)
		}
		sp, err := a.GetSpecialListener(ctx, server)
		if err != nil || sp != (rpcapi.SpecialListener{}) || f.SpecialListener() != sp {
			t.Fatalf("special = %+v, %v", sp, err)
		}
		c := caps(t, a)
		for _, n := range []string{"b_support_ddns", "b_support_ddns_proxy", "b_support_azure", "b_support_special_listener"} {
			if v, ok := c[n]; !ok || v != 1 {
				t.Errorf("%s = %d (present %v), want 1", n, v, ok)
			}
		}
		if v, ok := item(t, f, []string{"DDnsClient"}, "Disabled"); !ok || v.Value != "false" {
			t.Errorf("Disabled = %+v (present %v)", v, ok)
		}
		if v, ok := item(t, f, []string{"ServerConfiguration"}, "DisableNatTraversal"); !ok || v.Value != "false" {
			t.Errorf("DisableNatTraversal = %+v (present %v)", v, ok)
		}
		if v, ok := item(t, f, []string{"ServerConfiguration"}, "EnableVpnAzure"); !ok || v.Value != "false" {
			t.Errorf("EnableVpnAzure = %+v (present %v)", v, ok)
		}
		if _, ok := item(t, f, []string{"DDnsClient"}, "Key"); !ok {
			t.Error("no Key in DDnsClient")
		}
	})

	t.Run("ChangeDDnsClientHostname", func(t *testing.T) {
		f, a := newFake(t)
		f.ReserveDDnsHostname("Taken")
		change := func(name string) error {
			_, err := a.ChangeDDnsClientHostname(ctx, server, rpcapi.Test{StrValue: name})
			return err
		}
		wantCode(t, "33 characters", change(strings.Repeat("a", 33)), 135)
		wantCode(t, "empty", change(""), 136)
		wantCode(t, "two characters", change("ab"), 137)
		wantCode(t, "reserved", change("taken"), 133)
		for _, bad := range []string{"my_host", "host.name", "caf\u00e9", "a b c", "abc-d!"} {
			wantCode(t, "invalid characters "+bad, change(bad), 134)
		}
		if f.DDnsHostname() != "vpn123456789" {
			t.Fatalf("a refused name changed the hostname to %q", f.DDnsHostname())
		}
		if err := change("branch-1"); err != nil {
			t.Fatal(err)
		}
		st, _ := a.GetDDnsClientStatus(ctx, server)
		if st.CurrentHostName != "branch-1" || st.CurrentFqdn != "branch-1.softether.net" || f.DDnsHostname() != "branch-1" {
			t.Fatalf("status after the change = %+v", st)
		}
		// 32 characters are copied into a field of 31: the last one is lost.
		if err := change(strings.Repeat("b", 32)); err != nil {
			t.Fatal(err)
		}
		if got := f.DDnsHostname(); got != strings.Repeat("b", 31) {
			t.Fatalf("hostname of 32 characters = %q", got)
		}
		// The hostname survives a restart of the server.
		restore(t, f, a, 1)
		if got := f.DDnsHostname(); got != strings.Repeat("b", 31) {
			t.Fatalf("hostname after a restart = %q", got)
		}
	})

	t.Run("the proxy of the DDNS", func(t *testing.T) {
		f, a := newFake(t)
		set := rpcapi.InternetSetting{ProxyType: rpcapi.ProxyTypeHTTP, ProxyHostName: "proxy.example.com", ProxyPort: 3128,
			ProxyUsername: "u", ProxyPassword: "p w", CustomHttpHeader: "X-A: b"}
		out, err := a.SetDDnsInternetSetting(ctx, server, set)
		if err != nil || out != set {
			t.Fatalf("Set: %+v, %v", out, err)
		}
		got, err := a.GetDDnsInternetSetting(ctx, server)
		if err != nil || got != set || f.DDnsInternetSetting() != set {
			t.Fatalf("Get: %+v, %v", got, err)
		}
		// A Set without CustomHttpHeader clears it.
		set.CustomHttpHeader = ""
		if _, err := a.SetDDnsInternetSetting(ctx, server, set); err != nil {
			t.Fatal(err)
		}
		if got := f.DDnsInternetSetting(); got != set {
			t.Fatalf("proxy = %+v, want %+v", got, set)
		}
		// The proxy is in the file and survives a restart.
		if v, ok := item(t, f, []string{"DDnsClient"}, "ProxyHostName"); !ok || v.Value != "proxy.example.com" {
			t.Fatalf("ProxyHostName = %+v (present %v)", v, ok)
		}
		restore(t, f, a, 1)
		if got := f.DDnsInternetSetting(); got != set {
			t.Fatalf("proxy after a restart = %+v", got)
		}
	})

	t.Run("VPN Azure", func(t *testing.T) {
		f, a := newFake(t)
		out, err := a.SetAzureStatus(ctx, server, rpcapi.AzureStatus{IsEnabled: true})
		if err != nil || !out.IsEnabled {
			t.Fatalf("Set: %+v, %v", out, err)
		}
		if got := f.Azure(); !got.IsEnabled || !got.IsConnected {
			t.Fatalf("Azure() = %+v", got)
		}
		if v, _ := item(t, f, []string{"ServerConfiguration"}, "EnableVpnAzure"); v.Value != "true" {
			t.Fatalf("EnableVpnAzure = %q", v.Value)
		}
		restore(t, f, a, 1)
		if got, err := a.GetAzureStatus(ctx, server); err != nil || !got.IsEnabled {
			t.Fatalf("after a restart: %+v, %v", got, err)
		}
		if _, err := a.SetAzureStatus(ctx, server, rpcapi.AzureStatus{}); err != nil {
			t.Fatal(err)
		}
		if f.Azure().IsEnabled {
			t.Fatal("still enabled")
		}
	})

	t.Run("VPN Azure needs a stand-alone server", func(t *testing.T) {
		f, a := newFake(t)
		f.SetServerType(rpcapi.ServerTypeFarmController)
		_, err := a.GetAzureStatus(ctx, server)
		wantCode(t, "GetAzureStatus", err, 33)
		_, err = a.SetAzureStatus(ctx, server, rpcapi.AzureStatus{IsEnabled: true})
		wantCode(t, "SetAzureStatus", err, 33)
		if caps(t, a)["b_support_azure"] != 0 {
			t.Error("b_support_azure is not 0")
		}
		// DDNS does not depend on the type, and the file shows no NAT
		// traversal line for a server that is not stand-alone.
		if _, err := a.GetDDnsClientStatus(ctx, server); err != nil {
			t.Fatal(err)
		}
		if _, ok := item(t, f, []string{"ServerConfiguration"}, "DisableNatTraversal"); ok {
			t.Error("DisableNatTraversal in the file of a cluster controller")
		}
		if _, ok := item(t, f, []string{"ServerConfiguration"}, "EnableVpnAzure"); ok {
			t.Error("EnableVpnAzure in the file of a cluster controller")
		}
		if f.NatTraversal() {
			t.Error("NAT traversal on a cluster controller")
		}
	})

	t.Run("keep-alive", func(t *testing.T) {
		f, a := newFake(t)
		set := func(k rpcapi.Keep) (rpcapi.Keep, error) { return a.SetKeep(ctx, server, k) }
		on := rpcapi.Keep{UseKeepConnect: true, KeepConnectHost: "k.example.com", KeepConnectPort: 443, KeepConnectProtocol: rpcapi.KeepAliveProtocolTCP, KeepConnectInterval: 30}
		if out, err := set(on); err != nil || out != on || f.Keep() != on {
			t.Fatalf("Set: %+v, %v", out, err)
		}
		for _, bad := range []rpcapi.Keep{
			{UseKeepConnect: true, KeepConnectPort: 80, KeepConnectInterval: 50},
			{UseKeepConnect: true, KeepConnectHost: "h", KeepConnectPort: 0, KeepConnectInterval: 50},
			{UseKeepConnect: true, KeepConnectHost: "h", KeepConnectPort: 65536, KeepConnectInterval: 50},
		} {
			_, err := set(bad)
			wantCode(t, "invalid keep", err, 38)
		}
		if f.Keep() != on {
			t.Fatalf("a refused Set changed the state: %+v", f.Keep())
		}
		for _, c := range []struct{ in, want uint32 }{{1, 5}, {5, 5}, {600, 600}, {9999, 600}, {0, 5}} {
			k := on
			k.KeepConnectInterval = c.in
			if out, err := set(k); err != nil || out.KeepConnectInterval != c.want || f.Keep().KeepConnectInterval != c.want {
				t.Errorf("interval %d: %+v, %v, want %d", c.in, out, err, c.want)
			}
		}
		// Off, a host and a port that would be refused are kept as given.
		off := rpcapi.Keep{KeepConnectPort: 0, KeepConnectInterval: 50}
		if _, err := set(off); err != nil || f.Keep() != off {
			t.Fatalf("off: %+v, %v", f.Keep(), err)
		}
	})

	t.Run("special listeners", func(t *testing.T) {
		f, a := newFake(t)
		both := rpcapi.SpecialListener{VpnOverIcmpListener: true, VpnOverDnsListener: true}
		if out, err := a.SetSpecialListener(ctx, server, both); err != nil || out != both || f.SpecialListener() != both {
			t.Fatalf("Set: %+v, %v", out, err)
		}
		if got, err := a.GetSpecialListener(ctx, server); err != nil || got != both {
			t.Fatalf("Get: %+v, %v", got, err)
		}
		// Turning off never fails, and a listener already on is not opened
		// again.
		f.FailSpecialListener(141)
		if _, err := a.SetSpecialListener(ctx, server, rpcapi.SpecialListener{VpnOverIcmpListener: true}); err != nil {
			t.Fatalf("turn DNS off: %v", err)
		}
		_, err := a.SetSpecialListener(ctx, server, both)
		wantCode(t, "DNS on", err, 141)
		if got := f.SpecialListener(); got != (rpcapi.SpecialListener{VpnOverIcmpListener: true}) {
			t.Fatalf("a refused Set changed the state: %+v", got)
		}
		f.FailSpecialListener(140)
		_, err = a.SetSpecialListener(ctx, server, rpcapi.SpecialListener{})
		if err != nil {
			t.Fatalf("turn all off: %v", err)
		}
		_, err = a.SetSpecialListener(ctx, server, rpcapi.SpecialListener{VpnOverIcmpListener: true})
		wantCode(t, "ICMP on", err, 140)
		f.FailSpecialListener(0)
		if _, err := a.SetSpecialListener(ctx, server, both); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a Virtual Hub Administrator is refused", func(t *testing.T) {
		f, a := newFake(t)
		f.SetPassword("srv") // with none, whoever comes in is the server administrator
		before := f.Keep()
		calls := map[string]func() error{
			"GetDDnsClientStatus": func() error { _, err := a.GetDDnsClientStatus(ctx, hubAdmin); return err },
			"ChangeDDnsClientHostname": func() error {
				_, err := a.ChangeDDnsClientHostname(ctx, hubAdmin, rpcapi.Test{StrValue: "abcd"})
				return err
			},
			"GetDDnsInternetSetting": func() error { _, err := a.GetDDnsInternetSetting(ctx, hubAdmin); return err },
			"SetDDnsInternetSetting": func() error {
				_, err := a.SetDDnsInternetSetting(ctx, hubAdmin, rpcapi.InternetSetting{ProxyPort: 1})
				return err
			},
			"GetDDnsInternetSettng": func() error { _, err := a.GetDDnsInternetSettng(ctx, hubAdmin); return err },
			"SetDDnsInternetSettng": func() error {
				_, err := a.SetDDnsInternetSettng(ctx, hubAdmin, rpcapi.InternetSetting{ProxyPort: 1})
				return err
			},
			"GetAzureStatus": func() error { _, err := a.GetAzureStatus(ctx, hubAdmin); return err },
			"SetAzureStatus": func() error {
				_, err := a.SetAzureStatus(ctx, hubAdmin, rpcapi.AzureStatus{IsEnabled: true})
				return err
			},
			"GetKeep": func() error { _, err := a.GetKeep(ctx, hubAdmin, rpcapi.Keep{}); return err },
			"SetKeep": func() error {
				_, err := a.SetKeep(ctx, hubAdmin, rpcapi.Keep{KeepConnectHost: "x", KeepConnectPort: 1, KeepConnectInterval: 9})
				return err
			},
			"GetSpecialListener": func() error { _, err := a.GetSpecialListener(ctx, hubAdmin); return err },
			"SetSpecialListener": func() error {
				_, err := a.SetSpecialListener(ctx, hubAdmin, rpcapi.SpecialListener{VpnOverIcmpListener: true})
				return err
			},
		}
		for name, call := range calls {
			wantCode(t, name, call(), 52)
		}
		if f.Keep() != before || f.Azure().IsEnabled || f.DDnsHostname() != "vpn123456789" || f.SpecialListener() != (rpcapi.SpecialListener{}) {
			t.Fatal("a refused call changed the state")
		}
	})

	t.Run("the hostname takes the time the DDNS service takes", func(t *testing.T) {
		// Margins of seconds, not of milliseconds: the test must hold under
		// -race on a busy machine. The status is read while the change is in
		// flight and has to answer first.
		const delay = 1500 * time.Millisecond
		f, a := newFake(t)
		f.SetDDnsDelay(delay)
		done := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := a.ChangeDDnsClientHostname(ctx, server, rpcapi.Test{StrValue: "slow-one"})
			done <- err
		}()
		time.Sleep(50 * time.Millisecond) // let the change start; a late start only makes the check weaker, not wrong
		if _, err := a.GetDDnsClientStatus(ctx, server); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("the change answered (%v) before the status call did, after %v", err, time.Since(start))
		default:
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < delay {
			t.Fatalf("answered after %v", d)
		}
	})

	t.Run("the delay is for a call that reaches the service", func(t *testing.T) {
		const delay = 1500 * time.Millisecond
		f, a := newFake(t)
		f.SetDDnsDelay(delay)
		// A name the server refuses itself is not sent to the service.
		start := time.Now()
		wantCode(t, "too long", func() error {
			_, err := a.ChangeDDnsClientHostname(ctx, server, rpcapi.Test{StrValue: strings.Repeat("a", 33)})
			return err
		}(), 135)
		if d := time.Since(start); d >= delay {
			t.Fatalf("a name refused by the server waited %v", d)
		}
		// DDNS off: the answer is 33 at once, the delay is not applied.
		f.SetDDnsEnabled(false)
		start = time.Now()
		wantCode(t, "DDNS off", func() error {
			_, err := a.ChangeDDnsClientHostname(ctx, server, rpcapi.Test{StrValue: "slow-one"})
			return err
		}(), 33)
		if d := time.Since(start); d >= delay {
			t.Fatalf("a call refused with 33 waited %v", d)
		}
		// DDNS on again: the delay is applied.
		f.SetDDnsEnabled(true)
		start = time.Now()
		if _, err := a.ChangeDDnsClientHostname(ctx, server, rpcapi.Test{StrValue: "slow-one"}); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < delay {
			t.Fatalf("answered after %v, want the delay", d)
		}
	})

	t.Run("the DDNS service is unreachable", func(t *testing.T) {
		f, a := newFake(t)
		f.SetDDnsOffline(true)
		change := func(name string) error {
			_, err := a.ChangeDDnsClientHostname(ctx, server, rpcapi.Test{StrValue: name})
			return err
		}
		wantCode(t, "valid name", change("branch-1"), 139)
		wantCode(t, "33 characters (the server's own check)", change(strings.Repeat("a", 33)), 135)
		if f.DDnsHostname() != "vpn123456789" {
			t.Fatalf("a refused change moved the hostname to %q", f.DDnsHostname())
		}
		f.SetDDnsEnabled(false)
		wantCode(t, "DDNS off", change("branch-1"), 33)
		// A new configuration keeps the service unreachable, as it keeps the reserved names.
		f.SetDDnsEnabled(true)
		wantCode(t, "DDNS on again", change("branch-1"), 139)
		f.SetDDnsOffline(false)
		if err := change("branch-1"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("NAT traversal and DDNS are read from the file", func(t *testing.T) {
		f, a := newFake(t)
		first := f.DDnsHostname()
		if _, err := a.SetDDnsInternetSetting(ctx, server, rpcapi.InternetSetting{ProxyType: rpcapi.ProxyTypeSOCKS, ProxyHostName: "p", ProxyPort: 1080}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SetAzureStatus(ctx, server, rpcapi.AzureStatus{IsEnabled: true}); err != nil {
			t.Fatal(err)
		}

		restore(t, f, a, 1,
			softcfg.Edit{Path: []string{"DDnsClient"}, Type: "bool", Name: "Disabled", Value: "true"},
			softcfg.Edit{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "DisableNatTraversal", Value: "true"})
		if f.DDnsEnabled() || f.NatTraversal() || f.Azure().IsEnabled {
			t.Fatalf("after the restart: ddns %v, nat %v, azure %+v", f.DDnsEnabled(), f.NatTraversal(), f.Azure())
		}
		_, err := a.GetDDnsClientStatus(ctx, server)
		wantCode(t, "GetDDnsClientStatus", err, 33)
		_, err = a.ChangeDDnsClientHostname(ctx, server, rpcapi.Test{StrValue: "abcd"})
		wantCode(t, "ChangeDDnsClientHostname", err, 33)
		_, err = a.GetDDnsInternetSetting(ctx, server)
		wantCode(t, "GetDDnsInternetSetting", err, 33)
		_, err = a.SetDDnsInternetSetting(ctx, server, rpcapi.InternetSetting{})
		wantCode(t, "SetDDnsInternetSetting", err, 33)
		_, err = a.GetAzureStatus(ctx, server)
		wantCode(t, "GetAzureStatus", err, 33)
		_, err = a.SetAzureStatus(ctx, server, rpcapi.AzureStatus{IsEnabled: true})
		wantCode(t, "SetAzureStatus", err, 33)
		// Keep-alive and the special listeners do not depend on DDNS.
		if _, err := a.GetKeep(ctx, server, rpcapi.Keep{}); err != nil {
			t.Fatal(err)
		}
		c := caps(t, a)
		for _, n := range []string{"b_support_ddns", "b_support_ddns_proxy", "b_support_azure"} {
			if v, ok := c[n]; !ok || v != 0 {
				t.Errorf("%s = %d (present %v), want 0", n, v, ok)
			}
		}
		if c["b_support_special_listener"] != 1 {
			t.Error("b_support_special_listener is not 1")
		}
		// The file keeps only Disabled in the folder, and no Azure line.
		file := getConfig(t, f).FileData
		if v, ok, _ := softcfg.Lookup(file, []string{"DDnsClient"}, "Disabled"); !ok || v.Value != "true" {
			t.Fatalf("Disabled = %+v (present %v)", v, ok)
		}
		for _, n := range []string{"Key", "LocalHostname", "ProxyType", "ProxyHostName", "CustomHttpHeader"} {
			if _, ok, _ := softcfg.Lookup(file, []string{"DDnsClient"}, n); ok {
				t.Errorf("%s is in the folder of a disabled DDNS", n)
			}
		}
		if v, ok, _ := softcfg.Lookup(file, []string{"ServerConfiguration"}, "DisableNatTraversal"); !ok || v.Value != "true" {
			t.Errorf("DisableNatTraversal = %+v (present %v)", v, ok)
		}
		if _, ok, _ := softcfg.Lookup(file, []string{"ServerConfiguration"}, "EnableVpnAzure"); ok {
			t.Error("EnableVpnAzure in the file without Azure")
		}

		// Turned on again, the DDNS has a new hostname, no proxy, and Azure
		// stays off.
		restore(t, f, a, 2, softcfg.Edit{Path: []string{"DDnsClient"}, Type: "bool", Name: "Disabled", Value: "false"})
		if !f.DDnsEnabled() || f.DDnsHostname() == first || !strings.HasPrefix(f.DDnsHostname(), "vpn") || len(f.DDnsHostname()) != 12 {
			t.Fatalf("hostname %q (first %q)", f.DDnsHostname(), first)
		}
		if (f.DDnsInternetSetting() != rpcapi.InternetSetting{}) {
			t.Fatalf("proxy = %+v", f.DDnsInternetSetting())
		}
		if az, err := a.GetAzureStatus(ctx, server); err != nil || az.IsEnabled {
			t.Fatalf("azure = %+v, %v", az, err)
		}
		if f.NatTraversal() {
			t.Fatal("NAT traversal came back on its own")
		}
		st, err := a.GetDDnsClientStatus(ctx, server)
		if err != nil || st.CurrentHostName != f.DDnsHostname() {
			t.Fatalf("status = %+v, %v", st, err)
		}
		if caps(t, a)["b_support_ddns"] != 1 {
			t.Error("b_support_ddns is not back to 1")
		}
	})

	t.Run("Stable Edition", func(t *testing.T) {
		f, a := newFake(t)
		f.AsStableEdition()
		// The cap follows the DDNS client; the 5.x names of the proxy methods
		// are what Stable does not know.
		if caps(t, a)["b_support_ddns_proxy"] != 1 {
			t.Error("b_support_ddns_proxy is not 1 with the DDNS on")
		}
		_, err := a.GetDDnsInternetSetting(ctx, server)
		wantCode(t, "GetDDnsInternetSetting", err, 33)
		_, err = a.SetDDnsInternetSetting(ctx, server, rpcapi.InternetSetting{})
		wantCode(t, "SetDDnsInternetSetting", err, 33)
		if _, err := a.GetDDnsClientStatus(ctx, server); err != nil {
			t.Fatal(err)
		}
		f.SetDDnsEnabled(false)
		if caps(t, a)["b_support_ddns_proxy"] != 0 {
			t.Error("b_support_ddns_proxy is not 0 with the DDNS off")
		}
		// With the DDNS off the 4.x spellings answer 33 as well.
		_, err = a.GetDDnsInternetSettng(ctx, server)
		wantCode(t, "GetDDnsInternetSettng", err, 33)
		_, err = a.SetDDnsInternetSettng(ctx, server, rpcapi.InternetSetting{})
		wantCode(t, "SetDDnsInternetSettng", err, 33)
	})

	t.Run("Stable Edition spells the proxy methods Settng", func(t *testing.T) {
		f, a := newFake(t)
		f.AsStableEdition()
		got, err := a.GetDDnsInternetSettng(ctx, server)
		if err != nil || got != (rpcapi.InternetSetting{}) {
			t.Fatalf("Get: %+v, %v", got, err)
		}
		// The 4.x structure has no CustomHttpHeader: it is neither kept nor shown.
		set := rpcapi.InternetSetting{ProxyType: rpcapi.ProxyTypeHTTP, ProxyHostName: "proxy.example.com", ProxyPort: 3128,
			ProxyUsername: "u", ProxyPassword: "p w", CustomHttpHeader: "X-A: b"}
		out, err := a.SetDDnsInternetSettng(ctx, server, set)
		want := set
		want.CustomHttpHeader = ""
		if err != nil || out != want {
			t.Fatalf("Set: %+v, %v", out, err)
		}
		got, err = a.GetDDnsInternetSettng(ctx, server)
		if err != nil || got != want || f.DDnsInternetSetting() != want {
			t.Fatalf("Get: %+v, %v (state %+v)", got, err, f.DDnsInternetSetting())
		}
		// The 5.x names stay refused.
		_, err = a.GetDDnsInternetSetting(ctx, server)
		wantCode(t, "GetDDnsInternetSetting", err, 33)
		// The proxy is in the file and survives a restart.
		if v, ok := item(t, f, []string{"DDnsClient"}, "ProxyHostName"); !ok || v.Value != "proxy.example.com" {
			t.Fatalf("ProxyHostName = %+v (present %v)", v, ok)
		}
		restore(t, f, a, 1)
		if got := f.DDnsInternetSetting(); got != want {
			t.Fatalf("proxy after a restart = %+v", got)
		}
	})

	t.Run("Developer Edition does not know the Settng spellings", func(t *testing.T) {
		f, a := newFake(t)
		_, err := a.GetDDnsInternetSettng(ctx, server)
		wantCode(t, "GetDDnsInternetSettng", err, 33)
		_, err = a.SetDDnsInternetSettng(ctx, server, rpcapi.InternetSetting{ProxyType: rpcapi.ProxyTypeSOCKS, ProxyHostName: "p", ProxyPort: 1})
		wantCode(t, "SetDDnsInternetSettng", err, 33)
		if f.DDnsInternetSetting() != (rpcapi.InternetSetting{}) {
			t.Fatalf("an unknown method changed the proxy: %+v", f.DDnsInternetSetting())
		}
	})

	// Unsupported and AsStableEdition add to one another, in either order.
	t.Run("Unsupported and AsStableEdition together", func(t *testing.T) {
		for _, order := range []string{"unsupported first", "edition first"} {
			f, a := newFake(t)
			if order == "unsupported first" {
				f.Unsupported("GetKeep")
				f.AsStableEdition()
			} else {
				f.AsStableEdition()
				f.Unsupported("GetKeep")
			}
			_, err := a.GetKeep(ctx, server, rpcapi.Keep{})
			wantCode(t, order+": GetKeep", err, 33)
			_, err = a.GetDDnsInternetSetting(ctx, server)
			wantCode(t, order+": GetDDnsInternetSetting", err, 33)
			if _, err := a.GetDDnsInternetSettng(ctx, server); err != nil {
				t.Errorf("%s: GetDDnsInternetSettng: %v", order, err)
			}
		}
	})

	t.Run("the helpers", func(t *testing.T) {
		f, a := newFake(t)
		first := f.DDnsHostname()
		f.SetDDnsEnabled(false)
		_, err := a.GetDDnsClientStatus(ctx, server)
		wantCode(t, "GetDDnsClientStatus", err, 33)
		f.SetDDnsEnabled(true)
		if f.DDnsHostname() == first {
			t.Error("the DDNS came back with the old hostname")
		}
		if _, err := a.GetDDnsClientStatus(ctx, server); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a file of another server", func(t *testing.T) {
		donor, da := newFake(t)
		if _, err := da.ChangeDDnsClientHostname(ctx, server, rpcapi.Test{StrValue: "donor-1"}); err != nil {
			t.Fatal(err)
		}
		f, a := newFake(t)
		file := getConfig(t, donor).FileData
		if _, err := a.SetConfig(ctx, server, rpcapi.Config{FileData: file}); err != nil {
			t.Fatal(err)
		}
		waitRestarts(t, f, 1)
		a = rpcapi.New(rawClient(t, f)) // the file brought the certificate of the donor
		if !f.DDnsEnabled() || f.DDnsHostname() == "" {
			t.Fatalf("ddns %v %q", f.DDnsEnabled(), f.DDnsHostname())
		}
		// Restoring the same file again gives the same hostname: it is a
		// function of the key.
		got := f.DDnsHostname()
		if _, err := a.SetConfig(ctx, server, rpcapi.Config{FileData: file}); err != nil {
			t.Fatal(err)
		}
		waitRestarts(t, f, 2)
		if f.DDnsHostname() != got {
			t.Fatalf("hostname %q then %q", got, f.DDnsHostname())
		}
	})
}
