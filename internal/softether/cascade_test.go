// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// TestHashCascadePassword uses values checked against vpnserver 5.2.5189: the
// cascade built with the first one connected to a user created with the same
// password (spec 3.4 and 3.27).
func TestHashCascadePassword(t *testing.T) {
	for _, tc := range []struct{ user, password, want string }{
		{"casc", "Segreta-B1", "9IafGJi0xFF8O2kknPGt0QA7QH0="},
		// The user name is upper-cased before hashing, so its case does not matter.
		{"Casc", "Segreta-B1", "9IafGJi0xFF8O2kknPGt0QA7QH0="},
		{"CASC", "Segreta-B1", "9IafGJi0xFF8O2kknPGt0QA7QH0="},
		// The password is hashed as its UTF-8 bytes; the server accepted this one.
		{"Casc2", "Pässwörd-€-日本", "gABUh1nJkXIKGxKM25jV8Fpegqs="},
		{"casc", "", "GwokLP1/WyDc5E0mdm7Kyqnyjuo="},
		// StrUpper is ASCII only: a non-ASCII letter in the user name stays as it is.
		{"ùser", "pw", "VMTEti8uJnH9Vy5LhvRaBmYKj4A="},
	} {
		got := HashCascadePassword(tc.user, tc.password)
		if len(got) != 20 {
			t.Fatalf("hash of %q has %d bytes, want 20", tc.user, len(got))
		}
		if b64 := base64.StdEncoding.EncodeToString(got); b64 != tc.want {
			t.Errorf("HashCascadePassword(%q, %q) = %s, want %s", tc.user, tc.password, b64, tc.want)
		}
	}
	if bytes.Equal(HashCascadePassword("ùser", "pw"), HashCascadePassword("Ùser", "pw")) {
		t.Error("a non-ASCII user name was case-folded")
	}
}

// TestCheckCascadeName pins what the real server does with a cascade name
// (spec 3.21): the limit is 255 characters, not bytes; longer names are cut
// silently; characters outside the Basic Multilingual Plane come back
// corrupted; an empty or blank name is refused. It also accepts '/', accents,
// quotes and spaces, which the server accepts.
func TestCheckCascadeName(t *testing.T) {
	for _, tc := range []struct {
		label string
		name  string
		want  error
	}{
		{"simple", "verso-milano", nil},
		{"slash", "sede/nord", nil},
		{"backslash", `a\b`, nil},
		{"accents", "città-é", nil},
		{"quote and hash", `a"b #1`, nil},
		{"inner and edge spaces", " a  b ", nil},
		{"zero width space", "a​b", nil},
		{"255 ASCII characters", strings.Repeat("n", MaxCascadeNameLen), nil},
		{"255 two-byte characters (510 bytes)", strings.Repeat("é", MaxCascadeNameLen), nil},
		{"255 three-byte characters (765 bytes)", strings.Repeat("日", MaxCascadeNameLen), nil},
		{"256 ASCII characters", strings.Repeat("n", MaxCascadeNameLen+1), ErrCascadeNameLong},
		{"256 two-byte characters", strings.Repeat("é", MaxCascadeNameLen+1), ErrCascadeNameLong},
		{"empty", "", ErrCascadeNameEmpty},
		{"spaces only", "   ", ErrCascadeNameEmpty},
		{"tab only", "\t", ErrCascadeNameEmpty},
		{"no-break space only", " ", ErrCascadeNameEmpty},
		{"tab", "a\tb", ErrCascadeNameChars},
		{"newline", "a\nb", ErrCascadeNameChars},
		{"carriage return", "a\rb", ErrCascadeNameChars},
		{"NUL (the server cuts the name here)", "a\x00b", ErrCascadeNameChars},
		{"control 0x01", "a\x01b", ErrCascadeNameChars},
		{"DEL", "a\x7fb", ErrCascadeNameChars},
		{"C1 control", "a\u0085b", ErrCascadeNameChars},
		{"bidirectional override", "a‮b", ErrCascadeNameChars},
		{"bidirectional isolate", "a⁦b", ErrCascadeNameChars},
		{"emoji (the server corrupts it)", "v\U0001F600", ErrCascadeNameChars},
		{"invalid UTF-8", "a\xffb", ErrCascadeNameChars},
	} {
		if got := CheckCascadeName(tc.name); !errors.Is(got, tc.want) {
			t.Errorf("%s: CheckCascadeName = %v, want %v", tc.label, got, tc.want)
		}
	}
}

func TestNewCascade(t *testing.T) {
	base := CascadeInput{Hub: "SEDE", Name: "verso-b", Host: "b.example.net", Port: 443, RemoteHub: "DEFAULT", Username: "casc"}
	// What vpncmd CascadeCreate sends and what the live server stored (spec 3.13):
	// 8 TCP connections, encryption on, 1 second between connections, everything
	// else zero or false, every editable policy zero, policy version 3. Access,
	// MaxConnection and TimeOut are what NormalizeLinkPolicy sets at creation
	// (true, 32, 20); SetLink does not normalize, so they are sent.
	want := func(f func(*rpcapi.CreateLink)) rpcapi.CreateLink {
		l := rpcapi.CreateLink{
			HubName_Ex: "SEDE", AccountName: "verso-b", Hostname: "b.example.net", Port: 443, HubName: "DEFAULT",
			MaxConnection: 8, UseEncrypt: true, AdditionalConnectionInterval: 1,
			Username: "casc", PolicyVer3: true,
			PolicyAccess: true, PolicyMaxConnection: 32, PolicyTimeOut: 20,
		}
		f(&l)
		return l
	}

	t.Run("anonymous", func(t *testing.T) {
		in := base
		in.Auth = rpcapi.ClientAuthTypeAnonymous
		in.Password = "ignored"
		got := NewCascade(in)
		if w := want(func(*rpcapi.CreateLink) {}); !reflect.DeepEqual(got, w) {
			t.Errorf("got %+v\nwant %+v", got, w)
		}
	})
	t.Run("password sends the hash, not the password", func(t *testing.T) {
		in := base
		in.Auth, in.Password = rpcapi.ClientAuthTypeSHA0_Hashed_Password, "Segreta-B1"
		got := NewCascade(in)
		if w := want(func(l *rpcapi.CreateLink) {
			l.AuthType = rpcapi.ClientAuthTypeSHA0_Hashed_Password
			l.HashedPassword = HashCascadePassword("casc", "Segreta-B1")
		}); !reflect.DeepEqual(got, w) {
			t.Errorf("got %+v\nwant %+v", got, w)
		}
		if got.PlainPassword != "" {
			t.Error("password authentication also sent the plain password")
		}
		if base64.StdEncoding.EncodeToString(got.HashedPassword) != "9IafGJi0xFF8O2kknPGt0QA7QH0=" {
			t.Error("not the hash verified against the live server")
		}
	})
	t.Run("RADIUS or NT sends the plain password", func(t *testing.T) {
		in := base
		in.Auth, in.Password = rpcapi.ClientAuthTypePlainPassword, "radius-secret"
		got := NewCascade(in)
		if w := want(func(l *rpcapi.CreateLink) {
			l.AuthType = rpcapi.ClientAuthTypePlainPassword
			l.PlainPassword = "radius-secret"
		}); !reflect.DeepEqual(got, w) {
			t.Errorf("got %+v\nwant %+v", got, w)
		}
		if len(got.HashedPassword) != 0 {
			t.Error("plain password authentication also sent a hash")
		}
	})
	t.Run("certificate sends the DER certificate and key", func(t *testing.T) {
		in := base
		in.Auth, in.Password = rpcapi.ClientAuthTypeCert, "ignored"
		in.ClientCert, in.ClientKey = []byte{0x30, 0x82, 1}, []byte{0x30, 0x82, 2}
		got := NewCascade(in)
		if w := want(func(l *rpcapi.CreateLink) {
			l.AuthType = rpcapi.ClientAuthTypeCert
			l.ClientX, l.ClientK = []byte{0x30, 0x82, 1}, []byte{0x30, 0x82, 2}
		}); !reflect.DeepEqual(got, w) {
			t.Errorf("got %+v\nwant %+v", got, w)
		}
		if got.PlainPassword != "" || len(got.HashedPassword) != 0 {
			t.Error("certificate authentication sent a password")
		}
	})
	t.Run("AddDefaultCA and the options the page does not set stay off", func(t *testing.T) {
		got := NewCascade(base)
		if got.AddDefaultCA || got.CheckServerCert || got.CustomHttpHeader != "" || got.HideStatusWindow || got.HideNicInfoWindow || got.ProxyType != 0 {
			t.Errorf("unexpected defaults: %+v", got)
		}
	})
	t.Run("online is passed on", func(t *testing.T) {
		in := base
		in.Online = true
		if !NewCascade(in).Online {
			t.Error("Online was dropped")
		}
	})
}

func TestCascadePolicies(t *testing.T) {
	wantNames := []string{
		"DHCPFilter", "DHCPNoServer", "DHCPForce", "CheckMac", "CheckIP", "ArpDhcpOnly", "PrivacyFilter", "NoServer",
		"NoBroadcastLimiter", "MaxMac", "MaxIP", "MaxUpload", "MaxDownload", "RSandRAFilter", "RAFilter",
		"DHCPv6Filter", "DHCPv6NoServer", "CheckIPv6", "NoServerV6", "MaxIPv6", "FilterIPv4", "FilterIPv6",
		"FilterNonIP", "NoIPv6DefaultRouterInRA", "VLanId",
	}
	if len(CascadePolicies) != 25 {
		t.Fatalf("%d policies, want 25", len(CascadePolicies))
	}
	numeric := map[string]bool{"MaxMac": true, "MaxIP": true, "MaxUpload": true, "MaxDownload": true, "MaxIPv6": true, "VLanId": true}
	for i, p := range CascadePolicies {
		if p.Name != wantNames[i] {
			t.Errorf("policy %d is %s, want %s", i, p.Name, wantNames[i])
		}
		if p.Numeric != numeric[p.Name] {
			t.Errorf("%s: Numeric = %v", p.Name, p.Numeric)
		}
		wantMax := map[string]uint32{"MaxMac": 65535, "MaxIP": 65535, "MaxIPv6": 65535, "VLanId": 4095, "MaxUpload": math.MaxUint32, "MaxDownload": math.MaxUint32}[p.Name]
		if !p.Numeric {
			wantMax = 1
		}
		if p.Max != wantMax {
			t.Errorf("%s: Max = %d, want %d", p.Name, p.Max, wantMax)
		}
	}

	t.Run("round trip, one policy at a time", func(t *testing.T) {
		for i, p := range CascadePolicies {
			var l rpcapi.CreateLink
			v := uint32(1)
			if p.Numeric {
				v = p.Max
			}
			if err := SetPolicy(&l, p.Name, v); err != nil {
				t.Fatalf("SetPolicy %s: %v", p.Name, err)
			}
			if got, ok := PolicyValue(&l, p.Name); !ok || got != v {
				t.Errorf("%s: PolicyValue = %d, %v; want %d", p.Name, got, ok, v)
			}
			// Only this policy changed: every other reads zero.
			for j, other := range CascadePolicies {
				if j == i {
					continue
				}
				if got, _ := PolicyValue(&l, other.Name); got != 0 {
					t.Errorf("setting %s also changed %s", p.Name, other.Name)
				}
			}
			if err := SetPolicy(&l, p.Name, 0); err != nil {
				t.Fatal(err)
			}
			if got, _ := PolicyValue(&l, p.Name); got != 0 {
				t.Errorf("%s did not go back to zero", p.Name)
			}
		}
	})

	// What goes on the wire: the key the server reads, for each of the 25. A
	// field mapped to the wrong policy, or a policy with the wrong key, shows
	// here and in no other test.
	t.Run("each policy is sent under its own JSON key", func(t *testing.T) {
		for _, p := range CascadePolicies {
			var l rpcapi.CreateLink
			v := uint32(1)
			key := "policy:" + p.Name + "_bool"
			if p.Numeric {
				v, key = p.Max, "policy:"+p.Name+"_u32"
			}
			if err := SetPolicy(&l, p.Name, v); err != nil {
				t.Fatalf("SetPolicy %s: %v", p.Name, err)
			}
			raw, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			var sent map[string]any
			if err := json.Unmarshal(raw, &sent); err != nil {
				t.Fatal(err)
			}
			for k, got := range sent {
				if !strings.HasPrefix(k, "policy:") {
					continue
				}
				switch want := k == key; {
				case want && p.Numeric && got != float64(v), want && !p.Numeric && got != true:
					t.Errorf("%s: %s = %v, want %d", p.Name, k, got, v)
				case !want && got != false && got != float64(0) && k != "policy:Ver3_bool":
					t.Errorf("setting %s also sent %s = %v", p.Name, k, got)
				}
			}
			if _, ok := sent[key]; !ok {
				t.Errorf("%s: the key %s is not in what is sent", p.Name, key)
			}
		}
	})

	t.Run("the four policies whose JSON names were wrong", func(t *testing.T) {
		var l rpcapi.CreateLink
		for _, name := range []string{"CheckMac", "CheckIP", "RAFilter", "CheckIPv6"} {
			if err := SetPolicy(&l, name, 1); err != nil {
				t.Fatal(err)
			}
		}
		if !l.PolicyCheckMac || !l.PolicyCheckIP || !l.PolicyRAFilter || !l.PolicyCheckIPv6 {
			t.Errorf("fields not set: %+v", l)
		}
	})

	t.Run("limits and unknown names", func(t *testing.T) {
		var l rpcapi.CreateLink
		for _, tc := range []struct {
			name string
			v    uint32
			ok   bool
		}{
			{"VLanId", 4095, true}, {"VLanId", 4096, false}, {"VLanId", 0, true},
			{"MaxUpload", math.MaxUint32, true}, {"MaxDownload", math.MaxUint32, true},
			{"MaxMac", 65535, true}, {"MaxMac", 65536, false}, {"MaxIP", 65535, true}, {"MaxIP", 65536, false},
			{"MaxIPv6", 65535, true}, {"MaxIPv6", 65536, false}, {"MaxMac", 0, true},
			{"CheckMac", 1, true}, {"CheckMac", 2, false},
			{"Access", 1, false}, {"NoBridge", 0, false}, {"checkmac", 1, false}, {"", 0, false},
		} {
			err := SetPolicy(&l, tc.name, tc.v)
			if (err == nil) != tc.ok {
				t.Errorf("SetPolicy(%q, %d) = %v, want ok=%v", tc.name, tc.v, err, tc.ok)
			}
		}
		if _, ok := PolicyValue(&l, "Access"); ok {
			t.Error("PolicyValue accepted a policy a cascade does not support")
		}
		if err := SetPolicy(&l, "VLanId", 4095); err != nil {
			t.Fatal(err)
		}
		if err := SetPolicy(&l, "VLanId", 4096); !errors.Is(err, ErrCascadePolicyRange) {
			t.Errorf("VLanId 4096: %v, want ErrCascadePolicyRange", err)
		}
		if err := SetPolicy(&l, "Access", 1); !errors.Is(err, ErrCascadePolicyUnknown) {
			t.Errorf("Access: %v, want ErrCascadePolicyUnknown", err)
		}
		if l.PolicyVLanId != 4095 {
			t.Errorf("a rejected value changed the field: %d", l.PolicyVLanId)
		}
	})
}

func TestCheckExistingCascadeName(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"verso-b", nil}, {" x ", nil}, {"tab\there", nil}, {"ctl\x01\x7f", nil}, {"emoji \U0001F600", nil},
		{"rtl ‮ x", nil}, {strings.Repeat("è", 255), nil}, {strings.Repeat("a", 255), nil},
		{"", ErrCascadeNameEmpty}, {" \t ", ErrCascadeNameEmpty},
		{"a\x00b", ErrCascadeNameChars}, {"bad\xffutf8", ErrCascadeNameChars},
		{strings.Repeat("a", 256), ErrCascadeNameLong}, {strings.Repeat("è", 256), ErrCascadeNameLong},
	} {
		if got := CheckExistingCascadeName(tc.name); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The keys of the CreateLink request, sorted. A key the server reads that is
// not here is lost by a read-modify-write (spec 3.17): the 28 that the stub of
// CreateLink did not have (extra.json) are in it, and so are the four policies
// whose generated names were wrong (spec 3.14), under the names the server uses.
func TestCreateLinkKeys(t *testing.T) {
	want := []string{
		"AccountName_utf", "AddDefaultCA_bool", "AdditionalConnectionInterval_u32", "AuthType_u32", "BindLocalIP_ip",
		"BindLocalPort_u32", "CheckServerCert_bool", "ClientK_bin", "ClientX_bin", "ConnectionDisconnectSpan_u32",
		"CustomHttpHeader_str", "DeviceName_str", "DisableQoS_bool", "FromAdminPack_bool", "HalfConnection_bool",
		"HashedPassword_bin", "HideNicInfoWindow_bool", "HideStatusWindow_bool", "HostUniqueKey_bin", "Hostname_str",
		"HubName_Ex_str", "HubName_str", "MaxConnection_u32", "NoRoutingTracking_bool", "NoTls1_bool",
		"NoUdpAcceleration_bool", "NumRetry_u32", "Online_bool", "PlainPassword_str", "PortUDP_u32", "Port_u32",
		"ProxyName_str", "ProxyPassword_str", "ProxyPort_u32", "ProxyType_u32", "ProxyUsername_str",
		"RequireBridgeRoutingMode_bool", "RequireMonitorMode_bool", "RetryInterval_u32", "ServerCert_bin",
		"UseCompress_bool", "UseEncrypt_bool", "Username_str",
		"policy:Access_bool", "policy:ArpDhcpOnly_bool", "policy:AutoDisconnect_u32", "policy:CheckIP_bool",
		"policy:CheckIPv6_bool", "policy:CheckMac_bool", "policy:DHCPFilter_bool", "policy:DHCPForce_bool",
		"policy:DHCPNoServer_bool", "policy:DHCPv6Filter_bool", "policy:DHCPv6NoServer_bool", "policy:FilterIPv4_bool",
		"policy:FilterIPv6_bool", "policy:FilterNonIP_bool", "policy:FixPassword_bool", "policy:MaxConnection_u32",
		"policy:MaxDownload_u32", "policy:MaxIP_u32", "policy:MaxIPv6_u32", "policy:MaxMac_u32", "policy:MaxUpload_u32",
		"policy:MonitorPort_bool", "policy:MultiLogins_u32", "policy:NoBridge_bool", "policy:NoBroadcastLimiter_bool",
		"policy:NoIPv6DefaultRouterInRAWhenIPv6_bool", "policy:NoIPv6DefaultRouterInRA_bool", "policy:NoQoS_bool",
		"policy:NoRoutingV6_bool", "policy:NoRouting_bool", "policy:NoSavePassword_bool", "policy:NoServerV6_bool",
		"policy:NoServer_bool", "policy:PrivacyFilter_bool", "policy:RAFilter_bool", "policy:RSandRAFilter_bool",
		"policy:TimeOut_u32", "policy:VLanId_u32", "policy:Ver3_bool",
	}
	raw, err := json.Marshal(rpcapi.CreateLink{})
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	var got []string
	for k := range sent {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		for _, k := range got {
			if !slices.Contains(want, k) {
				t.Errorf("key %s is sent and not in the list", k)
			}
		}
		for _, k := range want {
			if !slices.Contains(got, k) {
				t.Errorf("key %s is in the list and not sent", k)
			}
		}
	}
}
