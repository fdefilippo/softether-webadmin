// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGenerateIsUpToDate(t *testing.T) {
	got, err := generate(read(t, "../../../third_party/softether-rpc/VPNServerRpc.cs"), read(t, "../../../third_party/softether-rpc/VPNServerRpcTypes.cs"), read(t, "extra.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, read(t, "../zz_generated.go")) {
		t.Fatal("run go generate ./internal/rpcapi")
	}
}

const fixtureTypes = `namespace Example
{
public class VpnRpcFoo
{
/// <summary>A counter.</summary>
[JsonProperty("Recv.BroadcastBytes_u64")]
public ulong Recv_BroadcastBytes_u64;
}
}`

func TestJsonPropertyOverride(t *testing.T) {
	b, err := generate(nil, []byte(fixtureTypes), []byte(`{}`))
	if err != nil || !strings.Contains(string(b), "RecvBroadcastBytes uint64 `json:\"Recv.BroadcastBytes_u64\"`") || !strings.Contains(string(b), "// A counter.") {
		t.Fatalf("%s: %v", b, err)
	}
}

func TestExtraRejectsDuplicate(t *testing.T) {
	method := `public async Task<VpnRpcFoo> ReadAsync() => await CallAsync<VpnRpcFoo>("Read", new VpnRpcFoo());`
	for _, extra := range []string{`{"methods":[{"method":"Read","in":"","out":"VpnRpcFoo"}]}`, `{"fields":{"VpnRpcFoo":[{"json":"Recv.BroadcastBytes_u64","cstype":"ulong"}]}}`} {
		if _, err := generate([]byte(method), []byte(fixtureTypes), []byte(extra)); err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
}

func TestExtraRejectsUnknownType(t *testing.T) {
	for _, extra := range []string{`{"methods":[{"method":"Read","in":"Unknown","out":"VpnRpcFoo"}]}`, `{"methods":[{"method":"Read","out":"Unknown"}]}`, `{"fields":{"Unknown":[{"json":"X_u32","cstype":"uint"}]}}`, `{"fields":{"VpnRpcFoo":[{"json":"X_u32","cstype":"Unknown"}]}}`} {
		if _, err := generate(nil, []byte(fixtureTypes), []byte(extra)); err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
}

func TestAllStubMethodsGenerated(t *testing.T) {
	rpc := read(t, "../../../third_party/softether-rpc/VPNServerRpc.cs")
	b, err := generate(rpc, read(t, "../../../third_party/softether-rpc/VPNServerRpcTypes.cs"), read(t, "extra.json"))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, m := range regexp.MustCompile(`CallAsync<[^>]+>\("([^"]+)"`).FindAllSubmatch(rpc, -1) {
		names[string(m[1])] = true
	}
	for name := range names {
		if !strings.Contains(string(b), "func (a API) "+name+"(") {
			t.Errorf("missing %s", name)
		}
	}
	if len(names) != 135 {
		t.Fatalf("pinned stub count changed: %d", len(names))
	}
	if got := bytes.Count(b, []byte("func (a API) ")); got != len(names)+12 {
		t.Fatalf("got %d wrappers for %d stubs plus supplement", got, len(names))
	}
}

func TestExtraMethodSummary(t *testing.T) {
	extra := `{"methods":[{"method":"Read","out":"VpnRpcFoo","summary":"Stable 4.x spelling."}]}`
	b, err := generate(nil, []byte(fixtureTypes), []byte(extra))
	if err != nil || !strings.Contains(string(b), "// Stable 4.x spelling.\nfunc (a API) Read(") {
		t.Fatalf("%s: %v", b, err)
	}
}

func TestRejectsUnsupportedAndCollisions(t *testing.T) {
	for _, types := range []string{
		`public class VpnRpcFoo { public int Bad; }`,
		"public class VpnRpcFoo\n{\npublic int Bad;\n}",
		"public class VpnRpcFoo\n{\npublic uint A_u32;\npublic bool A_bool;\n}",
		"public class VpnRpcFoo\n{\npublic uint A_u32;\npublic uint A_u32;\n}",
		"public class VpnRpcFoo\n{\n}\npublic class VpnFoo\n{\n}",
		"public class VpnRpcAPI\n{\n}",
		"public class VpnRpcTime\n{\n}",
		"public class VpnRpcNew\n{\n}",
		"public enum VpnRpcE\n{\nA = 0,\nA = 1,\n}",
		"public class VpnRpcFoo\n{\npublic uint A { get; set; }\n}",
	} {
		if _, err := generate(nil, []byte(types), []byte(`{}`)); err == nil {
			t.Errorf("accepted %q", types)
		}
	}
	for _, method := range []string{
		`public async Task<VpnRpcFoo> ReadAsync() => await CallAsync<VpnRpcFoo>("Read", bad);`,
		`public async Task<VpnRpcFoo> ReadAsync() => await Other("Read");`,
		`public async Task<VpnRpcFoo> ReadAsync() => await CallAsync<VpnRpcFoo>("c", new VpnRpcFoo());`,
	} {
		if _, err := generate([]byte(method), []byte(fixtureTypes), []byte(`{}`)); err == nil {
			t.Errorf("accepted %q", method)
		}
	}
}

func TestExplicitGoNames(t *testing.T) {
	src := []byte("public class VpnAdminOption\n{\n}\npublic class VpnRpcAdminOption\n{\npublic VpnAdminOption[] Items;\n}")
	if _, err := generate(nil, src, []byte(`{}`)); err == nil {
		t.Fatal("unconfigured collision accepted")
	}
	b, err := generate(nil, src, []byte(`{"go_names":{"VpnRpcAdminOption":"RpcAdminOption"}}`))
	if err != nil || !strings.Contains(string(b), "type RpcAdminOption struct") || !strings.Contains(string(b), "Items []AdminOption") {
		t.Fatalf("%s: %v", b, err)
	}
	for _, extra := range []string{
		`{"go_names":{"Unknown":"Thing"}}`,
		`{"go_names":{"VpnRpcAdminOption":"AdminOption"}}`,
		`{"go_names":{"VpnRpcAdminOption":"API"}}`,
		`{"go_names":{"VpnRpcAdminOption":"Time"}}`,
		`{"go_names":{"VpnRpcAdminOption":"New"}}`,
		`{"go_names":{"VpnRpcAdminOption":"invalid-name"}}`,
		`{"go_names":{"VpnRpcAdminOption":"private"}}`,
	} {
		if _, err := generate(nil, src, []byte(extra)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}

func TestSupplementalShapesAndValidation(t *testing.T) {
	extra := []byte(`{"methods":[{"method":"Read","out":"VpnRpcFoo"}],"fields":{"VpnRpcFoo":[{"json":"Chain_bin","cstype":"byte[][]","summary":"Certificate chain."}]}}`)
	b, err := generate(nil, []byte(fixtureTypes), extra)
	if err != nil || !strings.Contains(string(b), "[][]byte `json:\"Chain_bin\"`") || !strings.Contains(string(b), `a.c.Call(ctx, cred, "Read", nil, &out)`) {
		t.Fatalf("%s: %v", b, err)
	}
	for _, extra := range []string{
		`{"methods":[{"method":"Read","out":"VpnRpcFoo"},{"method":"Read","out":"VpnRpcFoo"}]}`,
		`{"fields":{"VpnRpcFoo":[{"json":"A_u32","cstype":"uint"},{"json":"A_u32","cstype":"uint"}]}}`,
		`{"fields":{"VpnRpcFoo":[{"json":"A_u32","cstype":"uint"},{"json":"A_bool","cstype":"bool"}]}}`,
		`{"unknown":[]}`,
		`{} {}`,
	} {
		if _, err := generate(nil, []byte(fixtureTypes), []byte(extra)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}

func TestPinnedSources(t *testing.T) {
	for name, want := range map[string]string{
		"VPNServerRpc.cs":      "0769167338019ebcd689ad8a596c26eb8bc32b7358a11d3309b5c46448fd64c8",
		"VPNServerRpcTypes.cs": "842407a93154146462e69287fe93053e163866bd842dfe0a80b826e773294579",
	} {
		if got := fmt.Sprintf("%x", sha256.Sum256(read(t, "../../../third_party/softether-rpc/"+name))); got != want {
			t.Errorf("%s hash %s; expected exact pinned bytes", name, got)
		}
	}
}

func TestAllTypesAndFieldsGenerated(t *testing.T) {
	types := read(t, "../../../third_party/softether-rpc/VPNServerRpcTypes.cs")
	b, err := generate(read(t, "../../../third_party/softether-rpc/VPNServerRpc.cs"), types, read(t, "extra.json"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "generated.go", b, 0)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	fieldCount := 0
	ast.Inspect(file, func(n ast.Node) bool {
		if typ, ok := n.(*ast.TypeSpec); ok {
			names[typ.Name.Name] = true
		}
		if field, ok := n.(*ast.Field); ok && field.Tag != nil {
			fieldCount++
		}
		return true
	})
	wantTypes := regexp.MustCompile(`public (?:class|enum) (\w+)`).FindAllSubmatch(types, -1)
	// Five more types come from extra.json: UDPPorts, ProtoOptions, WgkList,
	// EnumEthVLanItem, EnumEthVLan.
	if len(names) != len(wantTypes)+5 || len(wantTypes) != 118 {
		t.Fatalf("generated %d types for %d stubs", len(names), len(wantTypes))
	}
	for _, m := range wantTypes {
		n := strings.TrimPrefix(string(m[1]), "Vpn")
		n = strings.TrimPrefix(n, "Rpc")
		if string(m[1]) == "VpnRpcAdminOption" {
			n = "RpcAdminOption"
		}
		if !names[n] {
			t.Errorf("missing type %s", m[1])
		}
	}
	wantFields := len(regexp.MustCompile(`(?m)^\s*public [\w\[\]]+ \w+(?: = [^;]+)?;`).FindAll(types, -1)) + 2 + 8 + 28 + 2 + 2 + 1 + 8
	if fieldCount != wantFields {
		t.Fatalf("generated %d fields, want %d including corrections, the extra types, the 28 CreateLink keys, the 2 CreateHub keys, the 2 SetUser hashes, the InternetSetting header and the 8 fields of the two EnumEthVLan types the stubs lack", fieldCount, wantFields)
	}
}

func TestExtraDeclaresTypes(t *testing.T) {
	decl := `"VpnRpcX": {"summary": "An extra type.", "fields": [{"json": "A_u32", "cstype": "uint[]", "summary": ""}]}`
	b, err := generate(nil, []byte(fixtureTypes), []byte(`{"types":{`+decl+`},"methods":[{"method":"ReadX","in":"VpnRpcX","out":"VpnRpcX"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"// An extra type.", "type X struct {", "A []uint32 `json:\"A_u32\"`", "func (a API) ReadX(ctx context.Context, cred rpc.Credential, in X) (X, error)"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %q in\n%s", want, b)
		}
	}
	// A declared type is usable from fields of other declarations too.
	b, err = generate(nil, []byte(fixtureTypes), []byte(`{"types":{`+decl+`},"fields":{"VpnRpcFoo":[{"json":"X","cstype":"VpnRpcX"}]}}`))
	if err != nil || !regexp.MustCompile("\\bX\\s+X\\s+`json:\"X\"`").Match(b) {
		t.Fatalf("%s: %v", b, err)
	}
	b, err = generate(nil, []byte(fixtureTypes), []byte(`{"types":{"VpnRpcX":{"fields":[{"json":"A_u32","cstype":"uint"}]}},"go_names":{"VpnRpcX":"Xtra"}}`))
	if err != nil || !strings.Contains(string(b), "type Xtra struct") {
		t.Fatalf("go_names on a new type: %s: %v", b, err)
	}
	for _, extra := range []string{
		// Collides with a stub type, by C# name and by Go name.
		`{"types":{"VpnRpcFoo":{"fields":[]}}}`,
		`{"types":{"VpnFoo":{"fields":[]}}}`,
		`{"types":{"VpnRpcAPI":{"fields":[]}}}`,
		`{"types":{"VpnRpcX":{"fields":[{"json":"A_u32","cstype":"uint"},{"json":"A_u32","cstype":"uint"}]}}}`,
		`{"types":{"VpnRpcX":{"fields":[{"json":"A_u32","cstype":"Unknown"}]}}}`,
		`{"types":{"VpnRpcX":{"fields":[]}},"go_names":{"VpnRpcX":"Foo"}}`,
		`{"types":{"VpnRpcX":{"unknown":1}}}`,
	} {
		if _, err := generate(nil, []byte(fixtureTypes), []byte(extra)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}

const fixturePolicyTypes = "public class VpnRpcBar\n{\npublic bool SecPol_CheckMac_bool;\npublic uint Other_u32;\n}"

func TestJSONNamesRenamesAStubField(t *testing.T) {
	extra := `{"json_names":{"VpnRpcBar":{"SecPol_CheckMac_bool":"policy:CheckMac_bool"}}}`
	b, err := generate(nil, []byte(fixturePolicyTypes), []byte(extra))
	if err != nil {
		t.Fatal(err)
	}
	// The Go field name follows the corrected JSON name, in place.
	if !regexp.MustCompile("PolicyCheckMac\\s+bool\\s+`json:\"policy:CheckMac_bool\"`").Match(b) || strings.Contains(string(b), "SecPol_") {
		t.Fatalf("field not renamed:\n%s", b)
	}
	if strings.Index(string(b), "PolicyCheckMac") > strings.Index(string(b), "Other ") {
		t.Fatalf("field order changed:\n%s", b)
	}
	// Corrections also reach fields added by extra.json.
	extra = `{"fields":{"VpnRpcBar":[{"json":"Added_bool","cstype":"bool"}]},"json_names":{"VpnRpcBar":{"Added_bool":"policy:Added_bool"}}}`
	if b, err = generate(nil, []byte(fixturePolicyTypes), []byte(extra)); err != nil || !strings.Contains(string(b), "`json:\"policy:Added_bool\"`") {
		t.Fatalf("%s: %v", b, err)
	}
}

func TestJSONNamesRejectsBadCorrections(t *testing.T) {
	types := fixturePolicyTypes + "\npublic enum VpnE\n{\nA = 0,\n}"
	for _, extra := range []string{
		`{"json_names":{"Unknown":{"SecPol_CheckMac_bool":"policy:CheckMac_bool"}}}`,
		`{"json_names":{"VpnE":{"A":"B"}}}`,
		`{"json_names":{"VpnRpcBar":{"Missing_bool":"policy:Missing_bool"}}}`,
		`{"json_names":{"VpnRpcBar":{"SecPol_CheckMac_bool":""}}}`,
		`{"json_names":{"VpnRpcBar":{"SecPol_CheckMac_bool":"SecPol_CheckMac_bool"}}}`,
		`{"json_names":{"VpnRpcBar":{"SecPol_CheckMac_bool":"Other_u32"}}}`,
		// A rename whose Go name collides with another field.
		`{"json_names":{"VpnRpcBar":{"SecPol_CheckMac_bool":"Other_bool"}}}`,
	} {
		if _, err := generate(nil, []byte(types), []byte(extra)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}

func TestCreateLinkPolicyNamesAreCorrected(t *testing.T) {
	b, err := generate(read(t, "../../../third_party/softether-rpc/VPNServerRpc.cs"), read(t, "../../../third_party/softether-rpc/VPNServerRpcTypes.cs"), read(t, "extra.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "SecPol_") {
		t.Error("a SecPol_ name is still generated")
	}
	for _, name := range []string{"CheckMac", "CheckIP", "RAFilter", "CheckIPv6"} {
		if !regexp.MustCompile("Policy" + name + "\\s+bool\\s+`json:\"policy:" + name + "_bool\"`").Match(b) {
			t.Errorf("missing corrected policy %s", name)
		}
	}
}

// GetLink returns 28 keys the stub class lacks; SetLink replaces the whole
// cascade, so a type without them would zero them on every save (spec 3.17).
func TestCreateLinkCarriesEveryKeyTheServerReturns(t *testing.T) {
	b, err := generate(read(t, "../../../third_party/softether-rpc/VPNServerRpc.cs"), read(t, "../../../third_party/softether-rpc/VPNServerRpcTypes.cs"), read(t, "extra.json"))
	if err != nil {
		t.Fatal(err)
	}
	for field, tag := range map[string]string{
		"AddDefaultCA bool": "AddDefaultCA_bool", "CustomHttpHeader string": "CustomHttpHeader_str",
		"HideStatusWindow bool": "HideStatusWindow_bool", "HideNicInfoWindow bool": "HideNicInfoWindow_bool",
		"BindLocalIP string": "BindLocalIP_ip", "BindLocalPort uint32": "BindLocalPort_u32", "PortUDP uint32": "PortUDP_u32",
		"HostUniqueKey []byte": "HostUniqueKey_bin", "NumRetry uint32": "NumRetry_u32", "RetryInterval uint32": "RetryInterval_u32",
		"PolicyAccess bool": "policy:Access_bool", "PolicyMaxConnection uint32": "policy:MaxConnection_u32", "PolicyTimeOut uint32": "policy:TimeOut_u32",
		"PolicyNoBridge bool": "policy:NoBridge_bool", "PolicyAutoDisconnect uint32": "policy:AutoDisconnect_u32",
		"PolicyNoIPv6DefaultRouterInRAWhenIPv6 bool": "policy:NoIPv6DefaultRouterInRAWhenIPv6_bool",
	} {
		name, typ, _ := strings.Cut(field, " ")
		if !regexp.MustCompile(`\b` + name + `\s+` + regexp.QuoteMeta(typ) + "\\s+`json:\"" + regexp.QuoteMeta(tag) + "\"`").Match(b) {
			t.Errorf("CreateLink lacks %s (%s)", field, tag)
		}
	}
}

func TestOmitEmptyMarksTheNamedFields(t *testing.T) {
	extra := `{"omitempty":{"VpnRpcBar":["Other_u32"]}}`
	b, err := generate(nil, []byte(fixturePolicyTypes), []byte(extra))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile("Other\\s+uint32\\s+`json:\"Other_u32,omitempty\"`").Match(b) {
		t.Fatalf("Other_u32 not omitempty:\n%s", b)
	}
	if strings.Contains(string(b), "SecPol_CheckMac_bool,omitempty") {
		t.Fatalf("an unnamed field is omitempty:\n%s", b)
	}
	// It applies to a field added by extra.json and follows a corrected name.
	extra = `{"fields":{"VpnRpcBar":[{"json":"Added_bin","cstype":"byte[]"}]},"json_names":{"VpnRpcBar":{"SecPol_CheckMac_bool":"policy:CheckMac_bool"}},"omitempty":{"VpnRpcBar":["Added_bin","policy:CheckMac_bool"]}}`
	if b, err = generate(nil, []byte(fixturePolicyTypes), []byte(extra)); err != nil || !strings.Contains(string(b), "`json:\"Added_bin,omitempty\"`") || !strings.Contains(string(b), "`json:\"policy:CheckMac_bool,omitempty\"`") {
		t.Fatalf("%s: %v", b, err)
	}
}

func TestOmitEmptyRejectsBadEntries(t *testing.T) {
	types := fixturePolicyTypes + "\npublic enum VpnE\n{\nA = 0,\n}"
	for _, extra := range []string{
		`{"omitempty":{"Unknown":["Other_u32"]}}`,
		`{"omitempty":{"VpnE":["A"]}}`,
		`{"omitempty":{"VpnRpcBar":["Missing_u32"]}}`,
		`{"omitempty":{"VpnRpcBar":["Other_u32","Other_u32"]}}`,
	} {
		if _, err := generate(nil, []byte(types), []byte(extra)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}

// SetUser sends the password hashes and leaves out every credential it does not
// set: the server prefers a hash to the password, and an empty Auth_Password
// would turn into the hash of the empty password (spec 3.3).
func TestSetUserCarriesHashesAndOmitsEmptyCredentials(t *testing.T) {
	b, err := generate(read(t, "../../../third_party/softether-rpc/VPNServerRpc.cs"), read(t, "../../../third_party/softether-rpc/VPNServerRpcTypes.cs"), read(t, "extra.json"))
	if err != nil {
		t.Fatal(err)
	}
	for field, tag := range map[string]string{
		"Auth_Password string": "Auth_Password_str,omitempty", "UserX []byte": "UserX_bin,omitempty", "Serial []byte": "Serial_bin,omitempty",
		"HashedKey []byte": "HashedKey_bin,omitempty", "NtLmSecureHash []byte": "NtLmSecureHash_bin,omitempty",
	} {
		name, typ, _ := strings.Cut(field, " ")
		if !regexp.MustCompile(`\b` + name + `\s+` + regexp.QuoteMeta(typ) + "\\s+`json:\"" + regexp.QuoteMeta(tag) + "\"`").Match(b) {
			t.Errorf("SetUser lacks %s (%s)", field, tag)
		}
	}
}
