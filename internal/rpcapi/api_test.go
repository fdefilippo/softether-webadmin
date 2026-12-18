// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpcapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
)

func TestWrappersUseTransport(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		user, pass, ok := r.BasicAuth()
		if !ok || user != "hub" || pass != "secret" {
			t.Error("credential was not passed to transport")
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      string          `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if req.JSONRPC != "2.0" || req.ID == "" {
			t.Errorf("invalid envelope: %+v", req)
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "CreateListener":
			if string(req.Params) != `{"Port_u32":443,"Enable_bool":true}` {
				t.Errorf("params: %s", req.Params)
			}
			_, _ = w.Write([]byte(`{"result":{"Port_u32":443,"Enable_bool":true}}`))
		case "EnumListener":
			if string(req.Params) != `{}` {
				t.Errorf("no-input params: %s", req.Params)
			}
			_, _ = w.Write([]byte(`{"result":{"ListenerList":[{"Ports_u32":443,"Enables_bool":true,"Errors_bool":false}]}}`))
		case "GetServerCipherList":
			if string(req.Params) != `{}` {
				t.Errorf("no-input params: %s", req.Params)
			}
			_, _ = w.Write([]byte(`{"result":{"String_str":"AES128-SHA;AES256-SHA"}}`))
		case "DeleteListener":
			_, _ = w.Write([]byte(`{"error":{"code":53,"message":"listener not found"}}`))
		default:
			t.Errorf("unexpected method %q", req.Method)
		}
	}))
	defer server.Close()
	pins := rpc.PinStore{Path: filepath.Join(t.TempDir(), "pins", "pin")}
	api := New(rpc.NewClient(server.URL, pins, true))
	cred := rpc.Credential{Username: "hub", Password: "secret"}
	listener, err := api.CreateListener(context.Background(), cred, Listener{Port: 443, Enable: true})
	if err != nil || listener.Port != 443 || !listener.Enable {
		t.Fatalf("%+v: %v", listener, err)
	}
	list, err := api.EnumListener(context.Background(), cred)
	if err != nil || len(list.ListenerList) != 1 || list.ListenerList[0].Ports != 443 {
		t.Fatalf("%+v: %v", list, err)
	}
	ciphers, err := api.GetServerCipherList(context.Background(), cred)
	if err != nil || ciphers.String != "AES128-SHA;AES256-SHA" {
		t.Fatalf("%+v: %v", ciphers, err)
	}
	_, err = api.DeleteListener(context.Background(), cred, Listener{Port: 999})
	var apiError *rpc.APIError
	if !errors.As(err, &apiError) || apiError.Code != 53 {
		t.Fatalf("error was not preserved: %v", err)
	}
	if calls.Load() != 4 {
		t.Fatalf("calls %d, want 4", calls.Load())
	}
}

var (
	_ = API.CreateListener
	_ = API.EnumListener
	_ = API.GetServerCipherList
)

func TestGeneratedShapes(t *testing.T) {
	b, err := json.Marshal(Listener{Port: 443, Enable: true})
	if err != nil || string(b) != `{"Port_u32":443,"Enable_bool":true}` {
		t.Fatalf("%s: %v", b, err)
	}
	list := ListenerList{ListenerList: []ListenerListItem{{Ports: 443, Enables: true, Errors: false}}}
	b, err = json.Marshal(list)
	if err != nil || string(b) != `{"ListenerList":[{"Ports_u32":443,"Enables_bool":true,"Errors_bool":false}]}` {
		t.Fatalf("%s: %v", b, err)
	}
	if ServerTypeFarmController != 1 {
		t.Fatal("wrong enum value")
	}
}

func TestKeyPairHasCorrectiveFields(t *testing.T) {
	b, err := json.Marshal(KeyPair{Cert: []byte{1}, Key: []byte{2}, Flag1: 1, Chain: [][]byte{{3}, {4}}})
	if err != nil || string(b) != `{"Cert_bin":"AQ==","Key_bin":"Ag==","Flag1_u32":1,"Chain_bin":["Aw==","BA=="]}` {
		t.Fatalf("%s: %v", b, err)
	}
	var key KeyPair
	if err := json.Unmarshal(b, &key); err != nil || len(key.Chain) != 2 || key.Chain[1][0] != 4 {
		t.Fatalf("%+v: %v", key, err)
	}
}

func TestTimeJSON(t *testing.T) {
	want := time.Date(2024, 8, 1, 12, 24, 36, 123000000, time.UTC)
	for _, s := range []string{"2024-08-01T12:24:36.123", "2024-08-01T12:24:36.123Z", "2024-08-01T14:24:36.123+02:00"} {
		var got Time
		if err := json.Unmarshal([]byte(`"`+s+`"`), &got); err != nil || !got.Equal(want) {
			t.Fatalf("%s => %v: %v", s, got, err)
		}
		b, err := json.Marshal(got)
		if err != nil || string(b) != `"2024-08-01T12:24:36.123Z"` {
			t.Fatalf("%s: %v", b, err)
		}
	}
	for _, s := range []string{"2024-08-01T12:24:36", "2024-08-01T12:24:36Z"} {
		var got Time
		if err := json.Unmarshal([]byte(`"`+s+`"`), &got); err != nil || !got.Equal(want.Truncate(time.Second)) {
			t.Fatalf("%s: %v", s, err)
		}
	}
	var zero Time
	if err := json.Unmarshal([]byte(`""`), &zero); err != nil || !zero.IsZero() {
		t.Fatalf("%v: %v", zero, err)
	}
	for _, s := range []string{`null`, `123`, `"invalid"`} {
		if err := json.Unmarshal([]byte(s), &zero); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}

// The server reads and writes every cascade policy as policy:<Name>; the pinned
// C# stubs name four of them SecPol_ by mistake, and the generator corrects it.
func TestCreateLinkSerializesPolicyNames(t *testing.T) {
	b, err := json.Marshal(CreateLink{PolicyCheckMac: true, PolicyCheckIP: true, PolicyRAFilter: true, PolicyCheckIPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CheckMac", "CheckIP", "RAFilter", "CheckIPv6"} {
		if got["policy:"+name+"_bool"] != true {
			t.Errorf("policy:%s_bool missing or false in %s", name, b)
		}
	}
	if strings.Contains(string(b), "SecPol_") {
		t.Errorf("SecPol_ name serialized: %s", b)
	}
}

// A GetLink reply keeps the keys the stubs omit, and a SetLink body sends them
// back, so a save does not reset them.
func TestCreateLinkRoundTripsOmittedKeys(t *testing.T) {
	reply := `{"AddDefaultCA_bool":true,"CustomHttpHeader_str":"X-A: 1","HideStatusWindow_bool":true,"HideNicInfoWindow_bool":true,
		"policy:Access_bool":true,"policy:MaxConnection_u32":32,"policy:TimeOut_u32":20,"BindLocalIP_ip":"::","HostUniqueKey_bin":"AAECAwQFBgcICQoLDA0ODxAREhM=","PortUDP_u32":5555}`
	var l CreateLink
	if err := json.Unmarshal([]byte(reply), &l); err != nil {
		t.Fatal(err)
	}
	if !l.AddDefaultCA || l.CustomHttpHeader != "X-A: 1" || !l.HideStatusWindow || !l.HideNicInfoWindow || !l.PolicyAccess || l.PolicyMaxConnection != 32 || l.PolicyTimeOut != 20 || l.PortUDP != 5555 || len(l.HostUniqueKey) != 20 {
		t.Fatalf("not decoded: %+v", l)
	}
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(reply), &want); err != nil {
		t.Fatal(err)
	}
	for k, v := range want {
		if !reflect.DeepEqual(got[k], v) {
			t.Errorf("%s: sent %v, read %v", k, got[k], v)
		}
	}
}

func TestSetUserOmitEmpty(t *testing.T) {
	b, err := json.Marshal(SetUser{})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"Auth_Password_str", "UserX_bin", "Serial_bin", "HashedKey_bin", "NtLmSecureHash_bin"} {
		if strings.Contains(string(b), key) {
			t.Errorf("an empty SetUser sends %s: %s", key, b)
		}
	}
	b, err = json.Marshal(SetUser{HashedKey: []byte{1}, NtLmSecureHash: []byte{2}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"HashedKey_bin", "NtLmSecureHash_bin"} {
		if !strings.Contains(string(b), key) {
			t.Errorf("SetUser lacks %s: %s", key, b)
		}
	}
}

// TestAccessAlwaysSendsProtocol: the server counts the rules of
// SetAccessList by the Protocol_u32 elements it receives, so a rule without
// it (protocol 0, "any") would empty the list (spec 3.4). The generated
// struct must send the key even when it is 0: no omitempty.
func TestAccessAlwaysSendsProtocol(t *testing.T) {
	b, err := json.Marshal(Access{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"Protocol_u32":0`) {
		t.Errorf("an Access with protocol 0 lacks Protocol_u32: %s", b)
	}
	b, err = json.Marshal(EnumAccessList{HubName: "HQ", AccessList: []Access{{}, {Protocol: 6}}})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), `"Protocol_u32":`); n != 2 {
		t.Errorf("two rules carry Protocol_u32 %d times: %s", n, b)
	}
}

func TestInternetSettingCarriesCustomHttpHeader(t *testing.T) {
	b, err := json.Marshal(InternetSetting{ProxyHostName: "p", CustomHttpHeader: "X-A: b"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"CustomHttpHeader_str":"X-A: b"`) {
		t.Fatalf("%s", b)
	}
	var in InternetSetting
	if err := json.Unmarshal([]byte(`{"CustomHttpHeader_str":"X-C: d"}`), &in); err != nil || in.CustomHttpHeader != "X-C: d" {
		t.Fatalf("%+v: %v", in, err)
	}
}
