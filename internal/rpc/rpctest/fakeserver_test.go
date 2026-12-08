// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func api(t *testing.T, f *rpctest.FakeServer) rpcapi.API {
	return rpcapi.New(rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true))
}
func TestFakeListenerCRUD(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx := context.Background()
	cred := rpc.Credential{}
	list, err := a.EnumListener(ctx, cred)
	if err != nil || len(list.ListenerList) != 4 {
		t.Fatalf("initial: %+v %v", list, err)
	}
	p := rpcapi.Listener{Port: 8443, Enable: true}
	if _, err = a.CreateListener(ctx, cred, p); err != nil {
		t.Fatal(err)
	}
	_, err = a.CreateListener(ctx, cred, p)
	var ae *rpc.APIError
	if !errors.As(err, &ae) || ae.Code != 54 {
		t.Fatalf("duplicate: %v", err)
	}
	p.Enable = false
	if _, err = a.EnableListener(ctx, cred, p); err != nil {
		t.Fatal(err)
	}
	list, err = a.EnumListener(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range list.ListenerList {
		if v.Ports == 8443 && v.Enables {
			t.Fatal("still enabled")
		}
	}
	if _, err = a.DeleteListener(ctx, cred, p); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"DeleteListener", "EnableListener"} {
		err = rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true).Call(ctx, cred, method, p, nil)
		if !errors.As(err, &ae) || ae.Code != 53 {
			t.Fatalf("missing: %v", err)
		}
	}
}
func TestFakeFlush(t *testing.T) {
	f := rpctest.New(t)
	f.SetPassword("secret")
	a := api(t, f)
	ctx := context.Background()
	cred := rpc.Credential{Password: "secret"}
	if _, err := a.Flush(ctx, cred, rpcapi.Test{}); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if n := f.MethodCount("Flush"); n != 1 {
		t.Fatalf("MethodCount(Flush) = %d, want 1", n)
	}
	f.RefuseOnce("Flush", 1)
	_, err := a.Flush(ctx, cred, rpcapi.Test{})
	var ae *rpc.APIError
	if !errors.As(err, &ae) || ae.Code != 1 {
		t.Fatalf("refused flush: %v", err)
	}
	if _, err := a.Flush(ctx, cred, rpcapi.Test{}); err != nil {
		t.Fatalf("flush after refusal: %v", err)
	}
}

func TestFakeCipher(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx := context.Background()
	c := rpc.Credential{}
	v, err := a.GetServerCipher(ctx, c)
	if err != nil || v.String != "AES128-SHA" {
		t.Fatalf("initial: %+v %v", v, err)
	}
	v, err = a.GetServerCipherList(ctx, c)
	if err != nil || v.String != "AES128-SHA;AES256-SHA;ECDHE-RSA-AES256-GCM-SHA384" {
		t.Fatalf("list: %+v %v", v, err)
	}
	if _, err = a.SetServerCipher(ctx, c, rpcapi.Str{String: "AES256-SHA"}); err != nil {
		t.Fatal(err)
	}
	v, err = a.GetServerCipher(ctx, c)
	if err != nil || v.String != "AES256-SHA" {
		t.Fatalf("changed: %+v %v", v, err)
	}
}
func TestFakeHoldMethod(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	arrived, release := f.HoldMethod("Test")
	defer release()
	done := make(chan error, 1)
	go func() { _, err := a.Test(context.Background(), rpc.Credential{}, rpcapi.Test{}); done <- err }()
	select {
	case <-arrived:
	case <-time.After(3 * time.Second):
		t.Fatal("not arrived")
	}
	if f.MethodCount("Test") != 1 {
		t.Fatal("request not counted")
	}
	select {
	case err := <-done:
		t.Fatalf("completed while held: %v", err)
	default:
	}
	release()
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("not released")
	}
}

func TestFakeSetServerCertChangesPresentedCert(t *testing.T) {
	for _, asPEM := range []bool{false, true} {
		t.Run(fmt.Sprint("pem=", asPEM), func(t *testing.T) {
			f := rpctest.New(t)
			donor := rpctest.New(t)
			a := api(t, f)
			ctx := context.Background()
			cred := rpc.Credential{}
			old := rpc.Fingerprint(f.Cert().Raw)
			pair, err := api(t, donor).GetServerCert(ctx, cred)
			if err != nil {
				t.Fatal(err)
			}
			bad := pair
			bad.Key = []byte("invalid")
			_, err = a.SetServerCert(ctx, cred, bad)
			var ae *rpc.APIError
			if !errors.As(err, &ae) || ae.Code != 4 {
				t.Fatalf("invalid: %v", err)
			}
			if rpc.Fingerprint(f.Cert().Raw) != old {
				t.Fatal("invalid pair changed certificate")
			}
			if asPEM {
				pair.Cert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Cert})
				pair.Key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pair.Key})
			}
			if _, err = a.SetServerCert(ctx, cred, pair); err != nil {
				t.Fatal(err)
			}
			expected := rpc.Fingerprint(donor.Cert().Raw)
			if expected == old || rpc.Fingerprint(f.Cert().Raw) != expected {
				t.Fatal("certificate not replaced")
			}
			if _, err = rpc.TrustServerCert(ctx, f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "newpin")}, expected); err != nil {
				t.Fatal(err)
			}
			if _, err = a.GetServerCert(ctx, cred); err == nil {
				t.Fatal("old pinned client accepted replacement")
			}
			got, err := api(t, f).GetServerCert(ctx, cred)
			if err != nil || !bytes.Equal(got.Cert, donor.Cert().Raw) {
				t.Fatalf("readback: %v", err)
			}
		})
	}
}
func TestFakeHoldCancellationAndStop(t *testing.T) {
	for _, stop := range []bool{false, true} {
		t.Run(fmt.Sprint("stop=", stop), func(t *testing.T) {
			f := rpctest.New(t)
			a := api(t, f)
			arrived, release := f.HoldMethod("Test")
			defer release()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := a.Test(ctx, rpc.Credential{}, rpcapi.Test{}); done <- err }()
			select {
			case <-arrived:
			case <-time.After(3 * time.Second):
				t.Fatal("not arrived")
			}
			if stop {
				f.Stop()
			} else {
				cancel()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected transport error")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("held request did not terminate")
			}
		})
	}
}
func TestFakeConcurrentRotation(t *testing.T) {
	f := rpctest.New(t)
	donor := rpctest.New(t)
	ctx := context.Background()
	cred := rpc.Credential{}
	pair, err := api(t, donor).GetServerCert(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	a := api(t, f)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				f.Cert()
				_, _ = rpc.TrustServerCert(ctx, f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, "")
				f.MethodCount("Test")
			}
		}()
	}
	if _, err = a.SetServerCert(ctx, cred, pair); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}

func rawClient(t *testing.T, f *rpctest.FakeServer) *rpc.Client {
	return rpc.NewClient(f.URL(), rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}, true)
}

func apiCode(err error) int {
	var ae *rpc.APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return -1
}

func boolVal(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}

func u32Val(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func setOpts(protocol string, names []string, types []uint32, values ...[]byte) rpcapi.ProtoOptions {
	return rpcapi.ProtoOptions{Protocol: protocol, Name: names, Type: types, Value: values}
}

func TestFakeProtocolInitialState(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	ports, err := a.GetPortsUDP(ctx, c)
	if err != nil || !slices.Equal(ports.Ports, []uint32{443, 992, 1194, 5555}) {
		t.Fatalf("ports: %+v %v", ports, err)
	}
	ov, err := a.GetProtoOptions(ctx, c, rpcapi.ProtoOptions{Protocol: "OpenVPN"})
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []string{"DefaultClientOption", "Enabled", "Obfuscation", "ObfuscationMask", "PingSendInterval", "PushDummyIPv4AddressOnL2Mode", "Timeout"}
	if !slices.Equal(ov.Name, wantNames) || !slices.Equal(ov.Type, []uint32{1, 2, 2, 1, 3, 2, 3}) || len(ov.Value) != 7 {
		t.Fatalf("openvpn options: %+v", ov)
	}
	if !bytes.HasPrefix(ov.Value[0], []byte("dev-type tun,link-mtu 1500")) || ov.Value[0][len(ov.Value[0])-1] != 0 {
		t.Errorf("DefaultClientOption = %q", ov.Value[0])
	}
	if !bytes.Equal(ov.Value[1], []byte{1}) || !bytes.Equal(ov.Value[2], []byte{0}) || !bytes.Equal(ov.Value[3], []byte{0}) ||
		!bytes.Equal(ov.Value[4], u32Val(3000)) || !bytes.Equal(ov.Value[5], []byte{1}) || !bytes.Equal(ov.Value[6], u32Val(30000)) {
		t.Errorf("openvpn values: %q", ov.Value)
	}
	if typ, v, ok := f.ProtoOption("SSTP", "Enabled"); !ok || typ != 2 || !bytes.Equal(v, []byte{1}) {
		t.Errorf("SSTP Enabled: %d %v %v", typ, v, ok)
	}
	wg, err := a.GetProtoOptions(ctx, c, rpcapi.ProtoOptions{Protocol: "WireGuard"})
	if err != nil || !slices.Equal(wg.Name, []string{"Enabled", "PresharedKey", "PrivateKey"}) || !slices.Equal(wg.Type, []uint32{2, 1, 1}) {
		t.Fatalf("wireguard: %+v %v", wg, err)
	}
	for i := 1; i <= 2; i++ {
		v := wg.Value[i]
		if v[len(v)-1] != 0 {
			t.Fatalf("value %d has no NUL: %q", i, v)
		}
		raw, err := base64.StdEncoding.DecodeString(string(v[:len(v)-1]))
		if err != nil || len(raw) != 32 {
			t.Errorf("%s: %d bytes, %v", wg.Name[i], len(raw), err)
		}
	}
	if bytes.Equal(wg.Value[1], wg.Value[2]) {
		t.Error("preshared and private keys are equal")
	}
	ips, err := a.GetIPsecServices(ctx, c)
	if err != nil || ips != (rpcapi.IPsecServices{IPsec_Secret: "vpn", L2TP_DefaultHub: "DEFAULT"}) {
		t.Fatalf("ipsec: %+v %v", ips, err)
	}
	cfg, err := a.GetOpenVpnSstpConfig(ctx, c)
	if err != nil || !cfg.EnableOpenVPN || !cfg.EnableSSTP {
		t.Fatalf("openvpn/sstp config: %+v %v", cfg, err)
	}
}

func TestFakeEnabledIsSharedWithOpenVpnSstpConfig(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	if _, err := a.SetOpenVpnSstpConfig(ctx, c, rpcapi.OpenVpnSstpConfig{EnableOpenVPN: false, EnableSSTP: true}); err != nil {
		t.Fatal(err)
	}
	if _, v, ok := f.ProtoOption("OpenVPN", "Enabled"); !ok || !bytes.Equal(v, []byte{0}) {
		t.Fatalf("OpenVPN Enabled after config: %v %v", v, ok)
	}
	if _, v, _ := f.ProtoOption("SSTP", "Enabled"); !bytes.Equal(v, []byte{1}) {
		t.Fatalf("SSTP Enabled after config: %v", v)
	}
	if _, err := a.SetProtoOptions(ctx, c, setOpts("SSTP", []string{"Enabled"}, []uint32{2}, boolVal(false))); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetProtoOptions(ctx, c, setOpts("OpenVPN", []string{"Enabled"}, []uint32{2}, boolVal(true))); err != nil {
		t.Fatal(err)
	}
	cfg, err := a.GetOpenVpnSstpConfig(ctx, c)
	if err != nil || !cfg.EnableOpenVPN || cfg.EnableSSTP {
		t.Fatalf("config after options: %+v %v", cfg, err)
	}
}

func TestFakeGetProtoOptionsUnknownProtocol(t *testing.T) {
	a := api(t, rpctest.New(t))
	for _, p := range []string{"", "L2TP", "openvpn", "IPsec"} {
		_, err := a.GetProtoOptions(context.Background(), rpc.Credential{}, rpcapi.ProtoOptions{Protocol: p})
		if apiCode(err) != 38 {
			t.Errorf("protocol %q: %v, want code 38", p, err)
		}
	}
}

func TestFakeSetProtoOptions(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	// Only the options sent change.
	if _, err := a.SetProtoOptions(ctx, c, setOpts("OpenVPN", []string{"Timeout"}, []uint32{3}, u32Val(60000))); err != nil {
		t.Fatal(err)
	}
	if _, v, _ := f.ProtoOption("OpenVPN", "Timeout"); !bytes.Equal(v, u32Val(60000)) {
		t.Errorf("Timeout = %v", v)
	}
	if _, v, _ := f.ProtoOption("OpenVPN", "PingSendInterval"); !bytes.Equal(v, u32Val(3000)) {
		t.Errorf("PingSendInterval changed: %v", v)
	}
	_, key, _ := f.ProtoOption("WireGuard", "PrivateKey")
	if _, err := a.SetProtoOptions(ctx, c, setOpts("WireGuard", []string{"Enabled"}, []uint32{2}, boolVal(false))); err != nil {
		t.Fatal(err)
	}
	if _, v, _ := f.ProtoOption("WireGuard", "PrivateKey"); !bytes.Equal(v, key) {
		t.Error("PrivateKey changed by an Enabled-only write")
	}
	if _, err := a.SetProtoOptions(ctx, c, setOpts("WireGuard", []string{"PresharedKey"}, []uint32{1}, []byte{0})); err != nil {
		t.Fatalf("empty PresharedKey: %v", err)
	}
	if _, v, _ := f.ProtoOption("WireGuard", "PresharedKey"); !bytes.Equal(v, []byte{0}) {
		t.Errorf("PresharedKey = %q", v)
	}

	// An unknown name or a wrong type is refused and nothing is applied.
	bad := []rpcapi.ProtoOptions{
		setOpts("OpenVPN", []string{"Timeout", "NoSuchOption"}, []uint32{3, 2}, u32Val(1), boolVal(true)),
		setOpts("OpenVPN", []string{"Timeout", "Obfuscation"}, []uint32{3, 3}, u32Val(1), u32Val(1)),
		setOpts("OpenVPN", []string{"Timeout", "Enabled"}, []uint32{3, 2}, u32Val(1), []byte{1, 0}),
		setOpts("Nope", []string{"Timeout"}, []uint32{3}, u32Val(1)),
	}
	for i, p := range bad {
		if _, err := a.SetProtoOptions(ctx, c, p); apiCode(err) != 38 {
			t.Errorf("bad %d: %v, want code 38", i, err)
		}
	}
	if _, v, _ := f.ProtoOption("OpenVPN", "Timeout"); !bytes.Equal(v, u32Val(60000)) {
		t.Errorf("Timeout changed by a refused write: %v", v)
	}
	if _, _, ok := f.ProtoOption("OpenVPN", "NoSuchOption"); ok {
		t.Error("unknown option was stored")
	}
}

func TestFakePortsUDP(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	if _, err := a.SetPortsUDP(ctx, c, rpcapi.UDPPorts{Ports: []uint32{1194, 4500}}); err != nil {
		t.Fatal(err)
	}
	got, err := a.GetPortsUDP(ctx, c)
	if err != nil || !slices.Equal(got.Ports, []uint32{1194, 4500}) || !slices.Equal(f.PortsUDP(), []uint32{1194, 4500}) {
		t.Fatalf("after replace: %+v %v %v", got, err, f.PortsUDP())
	}
	// null and [] both empty the list, and an empty list is answered as {}.
	for _, in := range []json.RawMessage{json.RawMessage(`{"Ports_u32":[]}`), json.RawMessage(`{"Ports_u32":null}`)} {
		if _, err := a.SetPortsUDP(ctx, c, rpcapi.UDPPorts{Ports: []uint32{80}}); err != nil {
			t.Fatal(err)
		}
		if err := rawClient(t, f).Call(ctx, c, "SetPortsUDP", in, nil); err != nil {
			t.Fatal(err)
		}
		var raw json.RawMessage
		if err := rawClient(t, f).Call(ctx, c, "GetPortsUDP", nil, &raw); err != nil || string(raw) != "{}" {
			t.Fatalf("empty list reply = %s, %v; want {}", raw, err)
		}
		if len(f.PortsUDP()) != 0 {
			t.Fatalf("PortsUDP = %v", f.PortsUDP())
		}
	}
}

func TestFakeEtherIP(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	if l, err := a.EnumEtherIpId(ctx, c); err != nil || len(l.Settings) != 0 {
		t.Fatalf("initial: %+v %v", l, err)
	}
	one := rpcapi.EtherIpId{Id: "site-a", HubName: "NoSuchHub", UserName: "u", Password: "secret"}
	if _, err := a.AddEtherIpId(ctx, c, one); err != nil { // a missing Hub is accepted
		t.Fatal(err)
	}
	// The same ID again overwrites silently.
	two := rpcapi.EtherIpId{Id: "site-a", HubName: "DEFAULT", UserName: "v", Password: "other"}
	if _, err := a.AddEtherIpId(ctx, c, two); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	l, err := a.EnumEtherIpId(ctx, c)
	if err != nil || len(l.Settings) != 1 || l.Settings[0] != two { // passwords included
		t.Fatalf("enum: %+v %v", l, err)
	}
	if got := f.EtherIP(); len(got) != 1 || got[0] != two {
		t.Fatalf("EtherIP() = %+v", got)
	}
	if _, err := a.DeleteEtherIpId(ctx, c, rpcapi.EtherIpId{Id: "site-a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DeleteEtherIpId(ctx, c, rpcapi.EtherIpId{Id: "site-a"}); apiCode(err) != 29 {
		t.Fatalf("delete missing: %v, want code 29", err)
	}
}

func TestFakeIPsecServices(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}
	want := rpcapi.IPsecServices{L2TP_IPsec: true, IPsec_Secret: "", L2TP_DefaultHub: "NoSuchHub"}
	if _, err := a.SetIPsecServices(ctx, c, want); err != nil {
		t.Fatal(err)
	}
	if got, err := a.GetIPsecServices(ctx, c); err != nil || got != want || f.IPsec() != want {
		t.Fatalf("got %+v %v, IPsec() %+v", got, err, f.IPsec())
	}
}

func TestFakeWgk(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	var raw json.RawMessage
	if err := rawClient(t, f).Call(ctx, c, "EnumWgk", nil, &raw); err != nil || string(raw) != "{}" {
		t.Fatalf("empty reply = %s, %v; want {}", raw, err)
	}
	if l, err := a.EnumWgk(ctx, c); err != nil || len(l.Key) != 0 {
		t.Fatalf("empty enum: %+v %v", l, err)
	}
	k := rpcapi.WgkList{Key: []string{"xyz"}, Hub: []string{"DEFAULT"}, User: []string{"alice"}} // any string is a key
	if _, err := a.AddWgk(ctx, c, k); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AddWgk(ctx, c, k); apiCode(err) != 112 {
		t.Fatalf("duplicate: %v, want code 112", err)
	}
	l, err := a.EnumWgk(ctx, c)
	if err != nil || !slices.Equal(l.Key, k.Key) || !slices.Equal(l.Hub, k.Hub) || !slices.Equal(l.User, k.User) {
		t.Fatalf("enum: %+v %v", l, err)
	}
	if got := f.Wgk(); !slices.Equal(got.Key, k.Key) || !slices.Equal(got.User, k.User) {
		t.Fatalf("Wgk() = %+v", got)
	}
	if _, err := a.DeleteWgk(ctx, c, rpcapi.WgkList{Key: []string{"xyz"}, Hub: []string{}, User: []string{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DeleteWgk(ctx, c, rpcapi.WgkList{Key: []string{"xyz"}, Hub: []string{}, User: []string{}}); apiCode(err) != 29 {
		t.Fatalf("delete missing: %v, want code 29", err)
	}
}

func TestFakeEnumHub(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}
	hubNames := func() []string {
		l, err := a.EnumHub(ctx, c)
		if err != nil || int(l.NumHub) != len(l.HubList) {
			t.Fatalf("enum: %+v %v", l, err)
		}
		var names []string
		for _, h := range l.HubList {
			if !h.Online {
				t.Errorf("hub %s offline", h.HubName)
			}
			names = append(names, h.HubName)
		}
		return names
	}
	if got := hubNames(); !slices.Equal(got, []string{"DEFAULT"}) {
		t.Fatalf("default hubs = %v", got)
	}
	f.SetHubs("A", "B")
	if got := hubNames(); !slices.Equal(got, []string{"A", "B"}) {
		t.Fatalf("hubs = %v", got)
	}
}

func TestFakeMakeOpenVpnConfigFile(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	out, err := a.MakeOpenVpnConfigFile(ctx, c)
	if err != nil || out.FilePath != "openvpn_sample.zip" {
		t.Fatalf("got %q %v", out.FilePath, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out.Buffer), int64(len(out.Buffer)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, zf := range zr.File {
		names = append(names, zf.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"fake_openvpn_remote_access_l3.ovpn", "readme.txt"}) {
		t.Fatalf("zip entries = %v", names)
	}
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || len(body) == 0 {
			t.Errorf("%s: %d bytes, %v", zf.Name, len(body), err)
		}
	}

	if _, err := a.SetProtoOptions(ctx, c, setOpts("OpenVPN", []string{"Enabled"}, []uint32{2}, boolVal(false))); err != nil {
		t.Fatal(err)
	}
	if _, err := a.MakeOpenVpnConfigFile(ctx, c); apiCode(err) != 142 {
		t.Fatalf("OpenVPN off: %v, want code 142", err)
	}
}

func TestFakeProtoOptionsRaw(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	raw := rpcapi.ProtoOptions{Name: []string{"Enabled", "Extra"}, Type: []uint32{2}, Value: [][]byte{{1}}} // deliberately ragged
	f.SetProtoOptionsRaw("OpenVPN", raw)
	got, err := a.GetProtoOptions(ctx, c, rpcapi.ProtoOptions{Protocol: "OpenVPN"})
	if err != nil || !slices.Equal(got.Name, raw.Name) || !slices.Equal(got.Type, raw.Type) || len(got.Value) != 1 {
		t.Fatalf("raw reply: %+v %v", got, err)
	}
	// Set still works against the normal state; the raw reply stays until cleared.
	if _, err := a.SetProtoOptions(ctx, c, setOpts("OpenVPN", []string{"Timeout"}, []uint32{3}, u32Val(7))); err != nil {
		t.Fatal(err)
	}
	if _, v, _ := f.ProtoOption("OpenVPN", "Timeout"); !bytes.Equal(v, u32Val(7)) {
		t.Errorf("Timeout = %v", v)
	}
	if got, _ := a.GetProtoOptions(ctx, c, rpcapi.ProtoOptions{Protocol: "OpenVPN"}); len(got.Name) != 2 {
		t.Errorf("raw override lost: %+v", got)
	}
	if got, _ := a.GetProtoOptions(ctx, c, rpcapi.ProtoOptions{Protocol: "SSTP"}); len(got.Name) != 1 {
		t.Errorf("other protocol affected: %+v", got)
	}
	f.SetProtoOptionsRaw("OpenVPN", rpcapi.ProtoOptions{})
	got, err = a.GetProtoOptions(ctx, c, rpcapi.ProtoOptions{Protocol: "OpenVPN"})
	if err != nil || len(got.Name) != 7 {
		t.Fatalf("after clear: %+v %v", got, err)
	}
}

func TestFakeLastParams(t *testing.T) {
	f := rpctest.New(t)
	a := api(t, f)
	ctx, c := context.Background(), rpc.Credential{}

	if f.LastParams("SetPortsUDP") != nil {
		t.Fatal("LastParams before any call is not nil")
	}
	if _, err := a.SetPortsUDP(ctx, c, rpcapi.UDPPorts{Ports: []uint32{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetPortsUDP(ctx, c, rpcapi.UDPPorts{Ports: []uint32{2, 3}}); err != nil {
		t.Fatal(err)
	}
	if got := string(f.LastParams("SetPortsUDP")); got != `{"Ports_u32":[2,3]}` {
		t.Fatalf("LastParams = %s", got)
	}
	// Recorded even when the call fails.
	f.RefuseOnce("SetPortsUDP", 38)
	if _, err := a.SetPortsUDP(ctx, c, rpcapi.UDPPorts{Ports: []uint32{9}}); apiCode(err) != 38 {
		t.Fatalf("refused: %v", err)
	}
	if got := string(f.LastParams("SetPortsUDP")); got != `{"Ports_u32":[9]}` {
		t.Fatalf("LastParams after refused call = %s", got)
	}
}

func TestFakeHooksApplyToProtocolMethods(t *testing.T) {
	f := rpctest.New(t)
	ctx, c := context.Background(), rpc.Credential{}
	call := func(ports ...uint32) error {
		return rawClient(t, f).Call(ctx, c, "SetPortsUDP", rpcapi.UDPPorts{Ports: ports}, nil)
	}

	f.RefuseOnce("SetPortsUDP", 38)
	if err := call(1); apiCode(err) != 38 || !slices.Equal(f.PortsUDP(), []uint32{443, 992, 1194, 5555}) {
		t.Fatalf("RefuseOnce: %v, ports %v", err, f.PortsUDP())
	}
	f.DropAfter("SetPortsUDP")
	if err := call(2); err == nil || !slices.Equal(f.PortsUDP(), []uint32{2}) {
		t.Fatalf("DropAfter: %v, ports %v", err, f.PortsUDP())
	}
	f.StopAfter("SetPortsUDP")
	if err := call(3); err == nil || !slices.Equal(f.PortsUDP(), []uint32{3}) {
		t.Fatalf("StopAfter: %v, ports %v", err, f.PortsUDP())
	}
	f.Start()
	arrived, release := f.HoldMethod("SetPortsUDP")
	done := make(chan error, 1)
	go func() { done <- call(4) }()
	select {
	case <-arrived:
	case <-time.After(3 * time.Second):
		t.Fatal("not arrived")
	}
	if !slices.Equal(f.PortsUDP(), []uint32{3}) {
		t.Fatalf("applied while held: %v", f.PortsUDP())
	}
	release()
	if err := <-done; err != nil || !slices.Equal(f.PortsUDP(), []uint32{4}) {
		t.Fatalf("HoldMethod: %v, ports %v", err, f.PortsUDP())
	}
}

func TestFakeRawReplies(t *testing.T) {
	f := rpctest.New(t)
	ctx, c := context.Background(), rpc.Credential{}
	raw := func(method string) string {
		var r json.RawMessage
		if err := rawClient(t, f).Call(ctx, c, method, nil, &r); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return string(r)
	}
	if got := raw("GetOpenVpnSstpConfig"); got != `{"EnableOpenVPN_bool":true,"EnableSSTP_bool":true}` {
		t.Errorf("GetOpenVpnSstpConfig = %s", got)
	}
	if got := raw("EnumEtherIpId"); got != `{"NumItem_u32":0,"Settings":[]}` {
		t.Errorf("empty EnumEtherIpId = %s", got)
	}
	if _, err := api(t, f).AddEtherIpId(ctx, c, rpcapi.EtherIpId{Id: "a", HubName: "DEFAULT", UserName: "u", Password: "p"}); err != nil {
		t.Fatal(err)
	}
	var l struct {
		Settings []json.RawMessage
		NumItem  uint32 `json:"NumItem_u32"`
	}
	if err := json.Unmarshal([]byte(raw("EnumEtherIpId")), &l); err != nil || l.NumItem != 1 || len(l.Settings) != 1 {
		t.Errorf("EnumEtherIpId with one entry: %+v %v", l, err)
	}
}

func TestFakeHubs(t *testing.T) {
	ctx, c := context.Background(), rpc.Credential{}
	create := func(a rpcapi.API, in rpcapi.CreateHub) (rpcapi.CreateHub, error) { return a.CreateHub(ctx, c, in) }

	t.Run("names", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := create(a, rpcapi.CreateHub{HubName: "Test", Online: true}); err != nil {
			t.Fatal(err)
		}
		_, err := create(a, rpcapi.CreateHub{HubName: "test", Online: true})
		if got := apiCode(err); got != 57 {
			t.Fatalf("duplicate: code %d, want 57", got)
		}
		for _, bad := range []string{"a/b", "", " A", "A.", "città"} {
			_, err = create(a, rpcapi.CreateHub{HubName: bad})
			if got := apiCode(err); got != 38 {
				t.Fatalf("%q: code %d, want 38", bad, got)
			}
		}
		// Like the real server: a long name is truncated to 255 bytes, then checked.
		if _, err := create(a, rpcapi.CreateHub{HubName: strings.Repeat("H", 300)}); err != nil {
			t.Fatal(err)
		}
		hubs := f.Hubs()
		if last := hubs[len(hubs)-1]; len(last.Name) != 255 {
			t.Fatalf("long name stored with %d bytes, want 255", len(last.Name))
		}
	})

	t.Run("types", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		_, err := create(a, rpcapi.CreateHub{HubName: "S", HubType: rpcapi.HubTypeFarmStatic})
		if got := apiCode(err); got != 38 {
			t.Fatalf("static on standalone: code %d, want 38", got)
		}
		farm, err := a.GetFarmSetting(ctx, c)
		if err != nil || farm.ServerType != rpcapi.ServerTypeStandalone {
			t.Fatalf("farm = %+v, %v", farm, err)
		}

		f.SetServerType(rpcapi.ServerTypeFarmController)
		farm, err = a.GetFarmSetting(ctx, c)
		if err != nil || farm.ServerType != rpcapi.ServerTypeFarmController {
			t.Fatalf("farm = %+v, %v", farm, err)
		}
		_, err = create(a, rpcapi.CreateHub{HubName: "S", HubType: rpcapi.HubTypeStandalone})
		if got := apiCode(err); got != 38 {
			t.Fatalf("standalone on controller: code %d, want 38", got)
		}
		if _, err := create(a, rpcapi.CreateHub{HubName: "D", HubType: rpcapi.HubTypeFarmDynamic}); err != nil {
			t.Fatal(err)
		}
		if _, err := create(a, rpcapi.CreateHub{HubName: "T", HubType: rpcapi.HubTypeFarmStatic}); err != nil {
			t.Fatal(err)
		}

		f.SetServerType(rpcapi.ServerTypeFarmMember)
		_, err = create(a, rpcapi.CreateHub{HubName: "M", HubType: rpcapi.HubTypeFarmDynamic})
		if got := apiCode(err); got != 46 {
			t.Fatalf("create on member: code %d, want 46", got)
		}
		_, err = a.SetHubOnline(ctx, c, rpcapi.SetHubOnline{HubName: "D", Online: false})
		if got := apiCode(err); got != 46 {
			t.Fatalf("online on member: code %d, want 46", got)
		}
		_, err = a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "D"})
		if got := apiCode(err); got != 46 {
			t.Fatalf("delete on member: code %d, want 46", got)
		}
	})

	t.Run("create reply and GetHub", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		in := rpcapi.CreateHub{HubName: "Lab", AdminPasswordPlainText: "s3cret", Online: true, MaxSession: 5, NoEnum: true}
		out, err := create(a, in)
		if err != nil {
			t.Fatal(err)
		}
		if out.AdminPasswordPlainText != "s3cret" || out.MaxSession != 5 {
			t.Fatalf("reply = %+v, want the request echoed", out)
		}
		got, err := a.GetHub(ctx, c, rpcapi.CreateHub{HubName: "LAB"})
		if err != nil {
			t.Fatal(err)
		}
		if got.MaxSession != 0 || !got.NoEnum || !got.Online || got.HubName != "Lab" || got.AdminPasswordPlainText != "" {
			t.Fatalf("GetHub = %+v", got)
		}
		// MaxSession is dropped at creation; the option lists (41 and 61) are
		// checked in hubadmin_test.go.
		if hubs := f.Hubs(); len(hubs) != 2 || hubs[1].Name != "Lab" || !hubs[1].Online || !hubs[1].NoEnum || hubs[1].Password != "s3cret" ||
			hubs[1].MaxSession != 0 || hubs[1].Msg != "" || len(hubs[1].AdminOpts) != 41 || len(hubs[1].ExtOpts) != 61 {
			t.Fatalf("Hubs() = %+v", hubs)
		}
		_, err = a.GetHub(ctx, c, rpcapi.CreateHub{HubName: "nope"})
		if got := apiCode(err); got != 8 {
			t.Fatalf("GetHub unknown: code %d, want 8", got)
		}
	})

	t.Run("online and enum", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := create(a, rpcapi.CreateHub{HubName: "Hidden", Online: true, NoEnum: true}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := a.SetHubOnline(ctx, c, rpcapi.SetHubOnline{HubName: "hidden", Online: false}); err != nil {
				t.Fatalf("offline #%d: %v", i, err)
			}
		}
		_, err := a.SetHubOnline(ctx, c, rpcapi.SetHubOnline{HubName: "nope", Online: true})
		if got := apiCode(err); got != 8 {
			t.Fatalf("online unknown: code %d, want 8", got)
		}
		l, err := a.EnumHub(ctx, c)
		if err != nil || l.NumHub != 2 {
			t.Fatalf("EnumHub = %+v, %v", l, err)
		}
		if h := l.HubList[1]; h.HubName != "Hidden" || h.Online || h.HubType != rpcapi.HubTypeStandalone {
			t.Fatalf("hidden hub listed as %+v", h)
		}
	})

	t.Run("delete and what names the Hub", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := create(a, rpcapi.CreateHub{HubName: "Other", Online: true}); err != nil {
			t.Fatal(err)
		}
		ip := f.IPsec()
		ip.L2TP_DefaultHub = "Other"
		if _, err := a.SetIPsecServices(ctx, c, ip); err != nil {
			t.Fatal(err)
		}
		if _, err := a.AddEtherIpId(ctx, c, rpcapi.EtherIpId{Id: "id1", HubName: "Other"}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.AddWgk(ctx, c, rpcapi.WgkList{Key: []string{"k1"}, Hub: []string{"Other"}, User: []string{"u"}}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "other"}); err != nil {
			t.Fatal(err)
		}
		if got := f.IPsec().L2TP_DefaultHub; got != "DEFAULT" {
			t.Fatalf("L2TP_DefaultHub = %q, want DEFAULT", got)
		}
		if e := f.EtherIP(); len(e) != 1 || e[0].HubName != "Other" {
			t.Fatalf("EtherIP = %+v, want the orphan kept", e)
		}
		if w := f.Wgk(); len(w.Key) != 1 || w.Hub[0] != "Other" {
			t.Fatalf("Wgk = %+v, want the orphan kept", w)
		}

		if _, err := a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "default"}); err != nil {
			t.Fatal(err)
		}
		if hubs := f.Hubs(); len(hubs) != 0 {
			t.Fatalf("Hubs() = %+v, want none", hubs)
		}
		_, err := a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "default"})
		if got := apiCode(err); got != 8 {
			t.Fatalf("second delete: code %d, want 8", got)
		}
	})

	// Observed on vpnserver 5.2.5189: the IPsec default Hub of a deleted Hub
	// becomes DEFAULT while the Hub DEFAULT exists, and is empty otherwise.
	t.Run("delete the IPsec default Hub without DEFAULT", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "DEFAULT"}); err != nil {
			t.Fatal(err)
		}
		if got := f.IPsec().L2TP_DefaultHub; got != "" {
			t.Fatalf("after deleting DEFAULT itself: L2TP_DefaultHub = %q, want empty", got)
		}
		if _, err := create(a, rpcapi.CreateHub{HubName: "Other", Online: true}); err != nil {
			t.Fatal(err)
		}
		ip := f.IPsec()
		ip.L2TP_DefaultHub = "Other"
		if _, err := a.SetIPsecServices(ctx, c, ip); err != nil {
			t.Fatal(err)
		}
		if _, err := a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "Other"}); err != nil {
			t.Fatal(err)
		}
		if got := f.IPsec().L2TP_DefaultHub; got != "" {
			t.Fatalf("with DEFAULT gone: L2TP_DefaultHub = %q, want empty", got)
		}
	})

	t.Run("SetHubs", func(t *testing.T) {
		f := rpctest.New(t)
		f.SetHubs("A", "B")
		hubs := f.Hubs()
		if len(hubs) != 2 || hubs[0].Name != "A" || !hubs[0].Online || hubs[0].NoEnum || hubs[0].Password != "" || hubs[1].Name != "B" {
			t.Fatalf("Hubs() = %+v", hubs)
		}
	})
}

// linkIn is a cascade request with a hash, the way the web UI sends one.
func linkIn(name string) rpcapi.CreateLink {
	return rpcapi.CreateLink{
		HubName_Ex: "DEFAULT", AccountName: name, Hostname: "remote.example", Port: 443, HubName: "REMOTE",
		MaxConnection: 8, UseEncrypt: true, AuthType: rpcapi.ClientAuthTypeSHA0_Hashed_Password,
		Username: "casc", HashedPassword: bytes.Repeat([]byte{7}, 20), PolicyVer3: true,
	}
}

// clientMaterial returns a client certificate (DER), its RSA key as PKCS#1 and
// as PKCS#8 (DER), the way a user has them.
func clientMaterial(t *testing.T) (cert, pkcs1, pkcs8 []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "casc"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if cert, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key); err != nil {
		t.Fatal(err)
	}
	if pkcs8, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
		t.Fatal(err)
	}
	return cert, x509.MarshalPKCS1PrivateKey(key), pkcs8
}

func linkRef(hub, name string) rpcapi.Link { return rpcapi.Link{HubName: hub, AccountName: name} }

func TestFakeLinks(t *testing.T) {
	ctx, c := context.Background(), rpc.Credential{}

	t.Run("create, duplicate and read back", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		in := linkIn("VERSO-B")
		in.Online = true // ignored: a cascade is created offline
		in.PlainPassword = "ignored-for-hash"
		in.ProxyPassword = "proxy-secret"
		in.NoTls1 = true // not implemented by the server
		if _, err := a.CreateLink(ctx, c, in); err != nil {
			t.Fatal(err)
		}
		dup := linkIn("verso-b")
		if _, err := a.CreateLink(ctx, c, dup); apiCode(err) != 59 {
			t.Fatalf("duplicate with other case: %v, want 59", err)
		}
		if links := f.Links(); len(links) != 1 || links[0].Online || links[0].Hub != "DEFAULT" || links[0].Config.AccountName != "VERSO-B" {
			t.Fatalf("Links() = %+v", links)
		}
		got, err := a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "default", AccountName: "verso-B"})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.HashedPassword, in.HashedPassword) {
			t.Errorf("GetLink hash = %x, want the one sent", got.HashedPassword)
		}
		if got.PlainPassword != "" || got.NoTls1 || got.Online {
			t.Errorf("GetLink kept PlainPassword %q, NoTls1 %v or Online %v", got.PlainPassword, got.NoTls1, got.Online)
		}
		if got.AccountName != "VERSO-B" || got.HubName_Ex != "default" || got.HubName != "REMOTE" || got.Hostname != "remote.example" || got.Port != 443 || got.ProxyPassword != "proxy-secret" {
			t.Errorf("GetLink = %+v", got)
		}
		// What CreateLink rewrites (spec 3.16).
		if got.DeviceName != "_SEHUBLINKCLI_" || got.NumRetry != 4294967295 || got.RetryInterval != 10 || !got.NoRoutingTracking ||
			!got.RequireBridgeRoutingMode || got.RequireMonitorMode || !got.PolicyAccess || got.PolicyMaxConnection != 32 || got.PolicyTimeOut != 20 {
			t.Errorf("not rewritten as the server does: %+v", got)
		}
		if len(got.HostUniqueKey) != 20 || got.BindLocalIP != "::" || !got.PolicyVer3 {
			t.Errorf("HostUniqueKey %x, BindLocalIP %q, Ver3 %v", got.HostUniqueKey, got.BindLocalIP, got.PolicyVer3)
		}
		// What it does not touch: the normalization takes the values to Access,
		// 32 and 20 only.
		in2 := linkIn("two")
		in2.PolicyNoBridge, in2.PolicyNoRouting, in2.PolicyMonitorPort, in2.PolicyFixPassword = true, true, true, true
		in2.PolicyMaxMac, in2.PolicyVLanId, in2.AddDefaultCA, in2.CustomHttpHeader = 12, 100, true, "X-A: 1"
		if _, err := a.CreateLink(ctx, c, in2); err != nil {
			t.Fatal(err)
		}
		got, err = a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "two"})
		if err != nil {
			t.Fatal(err)
		}
		if got.PolicyNoBridge || got.PolicyNoRouting || got.PolicyMonitorPort || got.PolicyFixPassword ||
			got.PolicyMaxMac != 12 || got.PolicyVLanId != 100 || !got.AddDefaultCA || got.CustomHttpHeader != "X-A: 1" {
			t.Errorf("policies after CreateLink: %+v", got)
		}
	})

	t.Run("ChangeLink stores what SetLink would, without a request", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		in := linkIn("Alpha")
		in.PolicyNoBridge, in.PolicyMaxMac = true, 5
		if _, err := a.CreateLink(ctx, c, in); err != nil {
			t.Fatal(err)
		}
		f.ChangeLink("default", "ALPHA", func(l *rpcapi.CreateLink) {
			l.PolicyNoBridge, l.PolicyNoRouting, l.PolicyMonitorPort, l.PolicyFixPassword = true, true, true, true
		})
		f.ChangeLink("DEFAULT", "nobody", func(l *rpcapi.CreateLink) { t.Error("an unknown cascade was changed") })
		got, err := a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "Alpha"})
		if err != nil {
			t.Fatal(err)
		}
		if !got.PolicyNoBridge || !got.PolicyNoRouting || !got.PolicyMonitorPort || !got.PolicyFixPassword || got.PolicyMaxMac != 5 {
			t.Errorf("the four policies are not stored as a SetLink stores them, or another field changed: %+v", got)
		}
		if f.MethodCount("SetLink") != 0 || f.LastParams("SetLink") != nil {
			t.Error("ChangeLink was counted as a SetLink")
		}
	})

	t.Run("secrets of every authentication type", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		cert := f.Cert().Raw
		clientCert, key1, key8 := clientMaterial(t)
		anon := linkIn("anon")
		anon.AuthType, anon.HashedPassword, anon.PlainPassword = rpcapi.ClientAuthTypeAnonymous, bytes.Repeat([]byte{1}, 20), "p"
		plain := linkIn("plain")
		plain.AuthType, plain.HashedPassword, plain.PlainPassword = rpcapi.ClientAuthTypePlainPassword, bytes.Repeat([]byte{1}, 20), "radius-pass"
		pki := linkIn("pki")
		pki.AuthType, pki.HashedPassword, pki.PlainPassword, pki.ClientX, pki.ClientK = rpcapi.ClientAuthTypeCert, bytes.Repeat([]byte{1}, 20), "p", clientCert, key1
		pki8 := linkIn("pki8") // a PKCS#8 key reads back as PKCS#1
		pki8.AuthType, pki8.ClientX, pki8.ClientK = rpcapi.ClientAuthTypeCert, clientCert, key8
		pkiPEM := linkIn("pkiPEM") // PEM and junk are not recorded (spec 3.20)
		pkiPEM.AuthType = rpcapi.ClientAuthTypeCert
		pkiPEM.ClientX = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert})
		pkiPEM.ClientK = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: key1})
		pkiJunk := linkIn("pkiJunk")
		pkiJunk.AuthType, pkiJunk.ClientX, pkiJunk.ClientK = rpcapi.ClientAuthTypeCert, []byte("client-cert"), []byte("private-key-der")
		pkiEC := linkIn("pkiEC") // the key must be RSA
		pkiEC.AuthType, pkiEC.ClientX = rpcapi.ClientAuthTypeCert, clientCert
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if pkiEC.ClientK, err = x509.MarshalPKCS8PrivateKey(ec); err != nil {
			t.Fatal(err)
		}
		short := linkIn("short")
		short.HashedPassword = []byte{1, 2, 3} // not 20 bytes: not copied
		pinned := linkIn("pinned")
		pinned.CheckServerCert, pinned.ServerCert = true, cert
		pemSrv := linkIn("pemSrv")
		pemSrv.CheckServerCert, pemSrv.ServerCert = true, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
		for _, in := range []rpcapi.CreateLink{anon, plain, pki, pki8, pkiPEM, pkiJunk, pkiEC, short, pinned, pemSrv} {
			if _, err := a.CreateLink(ctx, c, in); err != nil {
				t.Fatal(err)
			}
		}
		get := func(name string) rpcapi.CreateLink {
			l, err := a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: name})
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
		if l := get("anon"); len(l.HashedPassword) != 0 || l.PlainPassword != "" || l.Username != "casc" {
			t.Errorf("anonymous kept a secret: %+v", l)
		}
		if l := get("plain"); len(l.HashedPassword) != 0 || l.PlainPassword != "radius-pass" {
			t.Errorf("plain password: %+v", l)
		}
		if l := get("pki"); l.PlainPassword != "" || len(l.HashedPassword) != 0 || !bytes.Equal(l.ClientX, clientCert) || !bytes.Equal(l.ClientK, key1) {
			t.Errorf("certificate: %+v", l)
		}
		if l := get("pki8"); !bytes.Equal(l.ClientX, clientCert) || !bytes.Equal(l.ClientK, key1) {
			t.Errorf("PKCS#8 key must read back as PKCS#1: %+v", l)
		}
		for _, n := range []string{"pkiPEM", "pkiJunk", "pkiEC"} {
			l := get(n)
			if len(l.ClientK) != 0 || (n != "pkiEC" && len(l.ClientX) != 0) || (n == "pkiEC" && !bytes.Equal(l.ClientX, clientCert)) {
				t.Errorf("%s: PEM, junk and a non-RSA key must not be recorded: X %d bytes, K %d bytes", n, len(l.ClientX), len(l.ClientK))
			}
		}
		if l := get("short"); !bytes.Equal(l.HashedPassword, make([]byte, 20)) {
			t.Errorf("a hash of 3 bytes reads back as %x, want 20 zero bytes", l.HashedPassword)
		}
		if l := get("pinned"); !l.CheckServerCert || !bytes.Equal(l.ServerCert, cert) {
			t.Errorf("pinned certificate: %+v", l)
		}
		if l := get("pemSrv"); !l.CheckServerCert || len(l.ServerCert) != 0 {
			t.Errorf("a PEM server certificate must not be recorded (spec 3.20): %+v", l)
		}
		in := linkIn("bad-auth")
		in.AuthType = 4
		if _, err := a.CreateLink(ctx, c, in); apiCode(err) != 23 {
			t.Errorf("authentication type 4: %v, want 23", err)
		}
	})

	t.Run("SetLink replaces the whole configuration", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		in := linkIn("Alpha")
		in.PolicyMaxMac, in.AddDefaultCA, in.PolicyNoBridge = 5, true, false
		in.PolicyMaxIPv6 = 9 // a version 3 policy
		if _, err := a.CreateLink(ctx, c, in); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "Alpha")); err != nil {
			t.Fatal(err)
		}
		f.SetLinkState("DEFAULT", "Alpha", true, 0)

		partial := rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "ALPHA", Hostname: "new.example", Port: 5555}
		if _, err := a.SetLink(ctx, c, partial); err != nil {
			t.Fatal(err)
		}
		got, err := a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "alpha"})
		if err != nil {
			t.Fatal(err)
		}
		// Hostname and port are the new ones; everything else the request did
		// not carry is zero: SetLink does not normalize (spec 3.17).
		if got.Hostname != "new.example" || got.Port != 5555 || got.HubName != "" || got.MaxConnection != 0 || got.UseEncrypt ||
			got.PolicyMaxMac != 0 || got.AddDefaultCA || got.PolicyMaxConnection != 0 || got.PolicyTimeOut != 0 || got.PolicyAccess {
			t.Errorf("SetLink did not replace: %+v", got)
		}
		if got.AccountName != "ALPHA" {
			t.Errorf("the name is the one of the request: %q, want ALPHA", got.AccountName)
		}
		// The six keys the server rewrites on every SetLink, and Ver3 reads true.
		if got.DeviceName != "_SEHUBLINKCLI_" || got.NumRetry != 4294967295 || got.RetryInterval != 10 || !got.NoRoutingTracking ||
			!got.RequireBridgeRoutingMode || got.RequireMonitorMode || !got.PolicyVer3 {
			t.Errorf("rewritten keys: %+v", got)
		}
		// The online state and the connection in progress are untouched.
		l := f.Links()[0]
		if !l.Online || !l.Connected || !got.Online {
			t.Errorf("SetLink changed the state: link %+v, GetLink online %v", l, got.Online)
		}
		// With Ver3 false the version 3 policies of the stored link stay.
		keep := linkIn("Alpha")
		keep.PolicyVer3, keep.PolicyMaxIPv6, keep.PolicyMaxMac = false, 77, 3
		if _, err := a.SetLink(ctx, c, keep); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "Alpha", PolicyVer3: true, PolicyMaxIPv6: 9}); err != nil {
			t.Fatal(err)
		}
		keep.PolicyMaxIPv6 = 1234
		if _, err := a.SetLink(ctx, c, keep); err != nil {
			t.Fatal(err)
		}
		got, _ = a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "Alpha"})
		if got.PolicyMaxIPv6 != 9 || got.PolicyMaxMac != 3 || !got.PolicyVer3 {
			t.Errorf("Ver3 false: MaxIPv6 %d (want 9, the old one), MaxMac %d (want 3)", got.PolicyMaxIPv6, got.PolicyMaxMac)
		}

		if _, err := a.SetLink(ctx, c, linkIn("nope")); apiCode(err) != 29 {
			t.Errorf("SetLink of an unknown cascade: %v, want 29", err)
		}
		if _, err := a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "nope"}); apiCode(err) != 29 {
			t.Errorf("GetLink of an unknown cascade: %v, want 29", err)
		}
	})

	// Only SetLink honours Ver3 false; NewLink copies the whole policy.
	t.Run("CreateLink with Ver3 false keeps the version 3 policies", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		in := linkIn("V")
		in.PolicyVer3, in.PolicyMaxIPv6, in.PolicyVLanId, in.PolicyFilterNonIP = false, 5, 100, true
		if _, err := a.CreateLink(ctx, c, in); err != nil {
			t.Fatal(err)
		}
		got, err := a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "V"})
		if err != nil || got.PolicyMaxIPv6 != 5 || got.PolicyVLanId != 100 || !got.PolicyFilterNonIP || !got.PolicyVer3 {
			t.Fatalf("GetLink = %+v, %v", got, err)
		}
	})

	t.Run("online and offline", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := a.CreateLink(ctx, c, linkIn("A")); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := a.SetLinkOnline(ctx, c, linkRef("default", "a")); err != nil {
				t.Fatalf("online #%d: %v", i, err)
			}
		}
		if l := f.Links()[0]; !l.Online || l.Connected {
			t.Fatalf("after online: %+v", l)
		}
		f.SetLinkState("DEFAULT", "A", true, 0)
		for i := 0; i < 2; i++ {
			if _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "A")); err != nil {
				t.Fatal(err)
			}
		}
		if l := f.Links()[0]; !l.Online || !l.Connected {
			t.Fatalf("online again changed the connection: %+v", l)
		}
		for i := 0; i < 2; i++ {
			if _, err := a.SetLinkOffline(ctx, c, linkRef("DEFAULT", "A")); err != nil {
				t.Fatalf("offline #%d: %v", i, err)
			}
		}
		if l := f.Links()[0]; l.Online || l.Connected {
			t.Fatalf("after offline: %+v", l)
		}
		for _, call := range []func(string) error{
			func(n string) error { _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", n)); return err },
			func(n string) error { _, err := a.SetLinkOffline(ctx, c, linkRef("DEFAULT", n)); return err },
			func(n string) error { _, err := a.DeleteLink(ctx, c, linkRef("DEFAULT", n)); return err },
		} {
			if err := call("nope"); apiCode(err) != 29 {
				t.Errorf("unknown cascade: %v, want 29", err)
			}
			if err := call("  "); apiCode(err) != 38 {
				t.Errorf("blank name: %v, want 38", err)
			}
		}
		if _, err := a.SetLinkOnline(ctx, c, linkRef("nohub", "A")); apiCode(err) != 8 {
			t.Errorf("unknown Hub: %v, want 8", err)
		}
	})

	t.Run("rename", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		for _, n := range []string{"Alpha", "Beta"} {
			if _, err := a.CreateLink(ctx, c, linkIn(n)); err != nil {
				t.Fatal(err)
			}
		}
		rename := func(from, to string) error {
			_, err := a.RenameLink(ctx, c, rpcapi.RenameLink{HubName: "DEFAULT", OldAccountName: from, NewAccountName: to})
			return err
		}
		names := func() string {
			var s []string
			for _, l := range f.Links() {
				s = append(s, l.Config.AccountName)
			}
			return strings.Join(s, ",")
		}
		if err := rename("nope", "X"); apiCode(err) != 29 {
			t.Errorf("unknown: %v, want 29", err)
		}
		if err := rename("alpha", "BETA"); apiCode(err) != 59 {
			t.Errorf("onto another cascade: %v, want 59", err)
		}
		// Only the case changes: ok and nothing happens, even if the cascade
		// does not exist (spec 3.22).
		if err := rename("Alpha", "ALPHA"); err != nil || names() != "Alpha,Beta" {
			t.Errorf("case only: %v, names %s", err, names())
		}
		if err := rename("nope", "NOPE"); err != nil {
			t.Errorf("case only on an unknown cascade: %v, want ok", err)
		}
		if err := rename("Alpha", " \t"); apiCode(err) != 38 {
			t.Errorf("blank new name: %v, want 38", err)
		}
		if err := rename("Alpha", "Alpha-tmp"); err != nil || names() != "Alpha-tmp,Beta" {
			t.Errorf("rename: %v, names %s", err, names())
		}
		if err := rename("ALPHA-TMP", "ALPHA"); err != nil || names() != "ALPHA,Beta" {
			t.Errorf("second rename: %v, names %s", err, names())
		}
		if err := rename("Beta", strings.Repeat("b", 300)); err != nil || len(f.Links()[1].Config.AccountName) != 255 {
			t.Errorf("long new name: %v", err)
		}
		if _, err := a.RenameLink(ctx, c, rpcapi.RenameLink{HubName: "nohub", OldAccountName: "ALPHA", NewAccountName: "Z"}); apiCode(err) != 8 {
			t.Errorf("unknown Hub: %v, want 8", err)
		}
	})

	t.Run("delete", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := a.CreateLink(ctx, c, linkIn("A")); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "A")); err != nil {
			t.Fatal(err)
		}
		if _, err := a.DeleteLink(ctx, c, linkRef("DEFAULT", "a")); err != nil {
			t.Fatalf("delete of an online cascade: %v", err)
		}
		if _, err := a.DeleteLink(ctx, c, linkRef("DEFAULT", "A")); apiCode(err) != 29 {
			t.Fatalf("second delete: %v, want 29", err)
		}
		if len(f.Links()) != 0 {
			t.Fatalf("Links() = %+v", f.Links())
		}
	})

	t.Run("names", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		create := func(n string) error { _, err := a.CreateLink(ctx, c, linkIn(n)); return err }
		for _, bad := range []string{"", " ", " \t "} {
			if err := create(bad); apiCode(err) != 23 {
				t.Errorf("%q: %v, want 23", bad, err)
			}
		}
		// Longer than 255 characters: cut silently, and then it exists.
		long := strings.Repeat("é", 256)
		if err := create(long); err != nil {
			t.Fatal(err)
		}
		if got := f.Links()[0].Config.AccountName; got != strings.Repeat("é", 255) {
			t.Errorf("long name stored with %d bytes", len(got))
		}
		if err := create(strings.Repeat("é", 255)); apiCode(err) != 59 {
			t.Errorf("the cut name is the existing one: %v, want 59", err)
		}
		// The case is folded for ASCII letters only.
		if err := create("Città"); err != nil {
			t.Fatal(err)
		}
		if err := create("CITTÀ"); err != nil {
			t.Errorf("CITTÀ is another cascade than Città: %v", err)
		}
		if err := create("cittÀ"); apiCode(err) != 59 {
			t.Errorf("cittÀ duplicates Città: %v, want 59", err)
		}
		// Spaces at the edges are kept; NUL cuts the name; what CheckCascadeName
		// refuses for the page the server accepts.
		for _, n := range []string{" x ", "x", "a/b\\c\"#:..", "tab\there", "nul\x00cut", " "} {
			if err := create(n); err != nil {
				t.Errorf("%q: %v", n, err)
			}
		}
		if err := create("nul"); apiCode(err) != 59 {
			t.Errorf("a NUL cuts the name to nul: %v, want 59", err)
		}
		if _, err := a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: " x "}); err != nil {
			t.Errorf("GetLink with edge spaces: %v", err)
		}
	})

	t.Run("a server that is not stand-alone", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := a.CreateLink(ctx, c, linkIn("A")); err != nil {
			t.Fatal(err)
		}
		for _, st := range []rpcapi.ServerType{rpcapi.ServerTypeFarmController, rpcapi.ServerTypeFarmMember} {
			f.SetServerType(st)
			get := rpcapi.CreateLink{HubName_Ex: "DEFAULT", AccountName: "A"}
			calls := map[string]func() error{
				"GetLink":       func() error { _, err := a.GetLink(ctx, c, get); return err },
				"SetLink":       func() error { _, err := a.SetLink(ctx, c, linkIn("A")); return err },
				"EnumLink":      func() error { _, err := a.EnumLink(ctx, c, rpcapi.EnumLink{HubName: "DEFAULT"}); return err },
				"SetLinkOnline": func() error { _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "A")); return err },
				"SetLinkOffline": func() error {
					_, err := a.SetLinkOffline(ctx, c, linkRef("DEFAULT", "A"))
					return err
				},
				"DeleteLink": func() error { _, err := a.DeleteLink(ctx, c, linkRef("DEFAULT", "A")); return err },
				"RenameLink": func() error {
					_, err := a.RenameLink(ctx, c, rpcapi.RenameLink{HubName: "DEFAULT", OldAccountName: "A", NewAccountName: "B"})
					return err
				},
				"GetLinkStatus": func() error {
					_, err := a.GetLinkStatus(ctx, c, rpcapi.LinkStatus{HubName_Ex: "DEFAULT", AccountName: "A"})
					return err
				},
			}
			for name, call := range calls {
				if got := apiCode(call()); got != 33 {
					t.Errorf("type %d, %s: code %d, want 33 (not supported)", st, name, got)
				}
			}
			if _, err := a.CreateLink(ctx, c, linkIn("B")); apiCode(err) != 60 {
				t.Errorf("type %d, CreateLink: %v, want 60 (cannot create on a farm)", st, err)
			}
		}
		if len(f.Links()) != 1 || f.Links()[0].Config.AccountName != "A" {
			t.Fatalf("a refused call changed the cascades: %+v", f.Links())
		}
	})

	t.Run("Hub errors", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		in := linkIn("A")
		in.HubName_Ex = "nohub"
		if _, err := a.CreateLink(ctx, c, in); apiCode(err) != 8 {
			t.Errorf("CreateLink: %v, want 8", err)
		}
		in.HubName_Ex = ""
		if _, err := a.CreateLink(ctx, c, in); apiCode(err) != 38 {
			t.Errorf("CreateLink without Hub: %v, want 38", err)
		}
		if _, err := a.EnumLink(ctx, c, rpcapi.EnumLink{HubName: "nohub"}); apiCode(err) != 8 {
			t.Errorf("EnumLink: %v, want 8", err)
		}
		if _, err := a.GetLink(ctx, c, rpcapi.CreateLink{HubName_Ex: "nohub", AccountName: "A"}); apiCode(err) != 8 {
			t.Errorf("GetLink: %v, want 8", err)
		}
		if _, err := a.GetLinkStatus(ctx, c, rpcapi.LinkStatus{HubName_Ex: "nohub", AccountName: "A"}); apiCode(err) != 8 {
			t.Errorf("GetLinkStatus: %v, want 8", err)
		}
	})

	t.Run("enumeration and state", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		f.SetHubs("DEFAULT", "Other")
		if l, err := a.EnumLink(ctx, c, rpcapi.EnumLink{HubName: "DEFAULT"}); err != nil || l.NumLink != 0 || len(l.LinkList) != 0 {
			t.Fatalf("empty EnumLink = %+v, %v", l, err)
		}
		for _, n := range []string{"One", "Two"} {
			if _, err := a.CreateLink(ctx, c, linkIn(n)); err != nil {
				t.Fatal(err)
			}
		}
		other := linkIn("Elsewhere")
		other.HubName_Ex = "Other"
		if _, err := a.CreateLink(ctx, c, other); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "One")); err != nil {
			t.Fatal(err)
		}
		f.SetLinkState("DEFAULT", "one", false, 85)
		l, err := a.EnumLink(ctx, c, rpcapi.EnumLink{HubName: "default"})
		if err != nil || l.NumLink != 2 || len(l.LinkList) != 2 {
			t.Fatalf("EnumLink = %+v, %v", l, err)
		}
		one, two := l.LinkList[0], l.LinkList[1]
		if one.AccountName != "One" || !one.Online || one.Connected || one.LastError != 85 || one.Hostname != "remote.example" || one.TargetHubName != "REMOTE" {
			t.Errorf("online row = %+v", one)
		}
		if two.AccountName != "Two" || two.Online || two.Connected || two.LastError != 0 {
			t.Errorf("offline row = %+v", two)
		}
		// An offline cascade has no session: the error it had is not shown.
		f.SetLinkState("DEFAULT", "Two", false, 7)
		if l, _ = a.EnumLink(ctx, c, rpcapi.EnumLink{HubName: "DEFAULT"}); l.LinkList[1].LastError != 0 {
			t.Errorf("offline row shows LastError %d", l.LinkList[1].LastError)
		}
		f.SetLinkState("DEFAULT", "One", true, 0)
		if l, _ = a.EnumLink(ctx, c, rpcapi.EnumLink{HubName: "DEFAULT"}); !l.LinkList[0].Connected || l.LinkList[0].LastError != 0 || l.LinkList[0].ConnectedTime.IsZero() {
			t.Errorf("connected row = %+v", l.LinkList[0])
		}
		f.SetLinkState("DEFAULT", "nope", true, 1) // unknown: nothing happens
		f.SetLinkServerCert("DEFAULT", "nope", []byte{1})
	})

	t.Run("status", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		in := linkIn("S")
		clientCert, key1, _ := clientMaterial(t)
		in.MaxConnection, in.AuthType, in.ClientX, in.ClientK = 1, rpcapi.ClientAuthTypeCert, clientCert, key1
		if _, err := a.CreateLink(ctx, c, in); err != nil {
			t.Fatal(err)
		}
		status := func() (rpcapi.LinkStatus, error) {
			return a.GetLinkStatus(ctx, c, rpcapi.LinkStatus{HubName_Ex: "DEFAULT", AccountName: "s"})
		}
		// Offline: error 61, not an empty status (spec 3.25).
		if _, err := status(); apiCode(err) != 61 {
			t.Fatalf("offline: %v, want 61", err)
		}
		if _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "S")); err != nil {
			t.Fatal(err)
		}
		st, err := status()
		if err != nil {
			t.Fatal(err)
		}
		if !st.Active || st.Connected || st.SessionStatus != rpcapi.ClientSessionStatusRetry || st.ServerName != "" || st.ServerPort != 0 || len(st.ServerX) != 0 {
			t.Errorf("online, not connected: %+v", st)
		}
		if string(st.SessionKey) != rpctest.LinkSessionKey {
			t.Errorf("SessionKey = %q, want the fixed one", st.SessionKey)
		}
		f.SetLinkState("DEFAULT", "S", true, 0)
		f.SetLinkServerCert("default", "s", f.Cert().Raw)
		st, err = status()
		if err != nil {
			t.Fatal(err)
		}
		if !st.Connected || st.SessionStatus != rpcapi.ClientSessionStatusEstablished || st.ServerName != "remote.example" || st.ServerPort != 443 ||
			!bytes.Equal(st.ServerX, f.Cert().Raw) || !bytes.Equal(st.ClientX, clientCert) || !st.UseEncrypt || st.AccountName != "s" || st.HubName_Ex != "DEFAULT" {
			t.Errorf("connected: %+v", st)
		}
		// MaxConnection 1 gives 2 connections with the QoS control on (spec 3.19).
		if st.MaxTcpConnections != 2 {
			t.Errorf("MaxTcpConnections = %d, want 2", st.MaxTcpConnections)
		}
		if got := f.Links()[0].ServerX; !bytes.Equal(got, f.Cert().Raw) {
			t.Errorf("Links()[0].ServerX = %x", got)
		}
		again, _ := status()
		if !bytes.Equal(again.SessionKey, st.SessionKey) || len(st.SessionKey) != 20 || bytes.Equal(st.SessionKey, make([]byte, 20)) {
			t.Errorf("SessionKey changes or is null: %x then %x", st.SessionKey, again.SessionKey)
		}
		if _, err := a.GetLinkStatus(ctx, c, rpcapi.LinkStatus{HubName_Ex: "DEFAULT", AccountName: "nope"}); apiCode(err) != 29 {
			t.Errorf("unknown cascade: %v, want 29", err)
		}
		if _, err := a.GetLinkStatus(ctx, c, rpcapi.LinkStatus{HubName_Ex: "DEFAULT", AccountName: " "}); apiCode(err) != 38 {
			t.Errorf("blank name: %v, want 38", err)
		}
	})

	t.Run("Links is a copy", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		clientCert, key1, _ := clientMaterial(t)
		in := linkIn("A")
		in.AuthType, in.ClientX, in.ClientK, in.CheckServerCert, in.ServerCert = rpcapi.ClientAuthTypeCert, clientCert, key1, true, f.Cert().Raw
		if _, err := a.CreateLink(ctx, c, in); err != nil {
			t.Fatal(err)
		}
		f.SetLinkServerCert("DEFAULT", "A", []byte{1, 2, 3})
		hashed := linkIn("H")
		if _, err := a.CreateLink(ctx, c, hashed); err != nil {
			t.Fatal(err)
		}
		l := f.Links()
		l[1].Config.HashedPassword[0] = 99
		for _, b := range [][]byte{l[0].Config.ClientX, l[0].Config.ClientK, l[0].Config.ServerCert, l[0].Config.HostUniqueKey, l[0].ServerX} {
			if len(b) == 0 {
				t.Fatalf("a secret is missing from the copy: %+v", l[0])
			}
			b[0] ^= 0xff
		}
		l[0].Config.AccountName = "changed"
		got := f.Links()
		if got[1].Config.HashedPassword[0] != 7 || got[0].Config.AccountName != "A" ||
			!bytes.Equal(got[0].Config.ClientX, clientCert) || !bytes.Equal(got[0].Config.ClientK, key1) ||
			!bytes.Equal(got[0].Config.ServerCert, f.Cert().Raw) || !bytes.Equal(got[0].ServerX, []byte{1, 2, 3}) || got[0].Config.HostUniqueKey[0] != 0 {
			t.Fatalf("Links() shares memory with the server: %+v", got)
		}
	})

	t.Run("deleting a Hub deletes its cascades", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		f.SetHubs("DEFAULT", "Gone", "Replaced")
		for _, h := range []string{"DEFAULT", "Gone", "Replaced"} {
			in := linkIn("A")
			in.HubName_Ex = h
			if _, err := a.CreateLink(ctx, c, in); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "gone"}); err != nil {
			t.Fatal(err)
		}
		if links := f.Links(); len(links) != 2 || links[0].Hub != "DEFAULT" || links[1].Hub != "Replaced" {
			t.Fatalf("Links() = %+v", links)
		}
		// A Hub created again with that name starts without cascades.
		if _, err := a.CreateHub(ctx, c, rpcapi.CreateHub{HubName: "Gone", Online: true}); err != nil {
			t.Fatal(err)
		}
		if l, err := a.EnumLink(ctx, c, rpcapi.EnumLink{HubName: "Gone"}); err != nil || l.NumLink != 0 {
			t.Fatalf("EnumLink of the new Hub = %+v, %v", l, err)
		}
		f.SetHubs("DEFAULT")
		if links := f.Links(); len(links) != 1 || links[0].Hub != "DEFAULT" {
			t.Fatalf("after SetHubs: %+v", links)
		}
	})

	t.Run("the hooks apply to the cascade methods", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := a.CreateLink(ctx, c, linkIn("A")); err != nil {
			t.Fatal(err)
		}
		if f.MethodCount("CreateLink") != 1 || !strings.Contains(string(f.LastParams("CreateLink")), `"AccountName_utf":"A"`) {
			t.Fatalf("MethodCount %d, LastParams %s", f.MethodCount("CreateLink"), f.LastParams("CreateLink"))
		}
		f.RefuseOnce("SetLinkOnline", 38)
		if _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "A")); apiCode(err) != 38 || f.Links()[0].Online {
			t.Fatalf("RefuseOnce: %v, link %+v", err, f.Links()[0])
		}
		f.DropAfter("SetLinkOnline")
		if _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "A")); err == nil || !f.Links()[0].Online {
			t.Fatalf("DropAfter: %v, link %+v", err, f.Links()[0])
		}
		f.DropBefore("SetLinkOffline")
		if _, err := a.SetLinkOffline(ctx, c, linkRef("DEFAULT", "A")); err == nil || !f.Links()[0].Online {
			t.Fatalf("DropBefore: %v, link %+v", err, f.Links()[0])
		}
		f.MalformedAfter("SetLinkOffline")
		if _, err := a.SetLinkOffline(ctx, c, linkRef("DEFAULT", "A")); err == nil || f.Links()[0].Online {
			t.Fatalf("MalformedAfter: %v, link %+v", err, f.Links()[0])
		}
		f.ReplyOnce("SetLinkOnline", rpcapi.Link{})
		if _, err := a.SetLinkOnline(ctx, c, linkRef("DEFAULT", "A")); err != nil || f.Links()[0].Online {
			t.Fatalf("ReplyOnce: %v, link %+v (applied)", err, f.Links()[0])
		}
		if got := f.MethodCount("SetLinkOnline"); got == 0 {
			t.Fatal("ReplyOnce: call not counted")
		}
		arrived, release := f.HoldMethod("DeleteLink")
		done := make(chan error, 1)
		go func() { _, err := a.DeleteLink(ctx, c, linkRef("DEFAULT", "A")); done <- err }()
		select {
		case <-arrived:
		case <-time.After(3 * time.Second):
			t.Fatal("DeleteLink not arrived")
		}
		if len(f.Links()) != 1 {
			t.Fatal("applied while held")
		}
		release()
		if err := <-done; err != nil || len(f.Links()) != 0 {
			t.Fatalf("HoldMethod: %v, links %+v", err, f.Links())
		}
	})
}
