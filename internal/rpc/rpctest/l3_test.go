// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeL3(t *testing.T) {
	ctx, c := context.Background(), rpc.Credential{}
	sw := func(name string) rpcapi.L3Sw { return rpcapi.L3Sw{Name: name} }
	ifc := func(name, hub, ip, mask string) rpcapi.L3If {
		return rpcapi.L3If{Name: name, HubName: hub, IpAddress: ip, SubnetMask: mask}
	}
	route := func(name, net, mask, gw string, metric uint32) rpcapi.L3Table {
		return rpcapi.L3Table{Name: name, NetworkAddress: net, SubnetMask: mask, GatewayAddress: gw, Metric: metric}
	}
	mustOK := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	// item returns the enum row of the switch, failing the test if it is missing.
	item := func(t *testing.T, a rpcapi.API, name string) rpcapi.EnumL3SwItem {
		t.Helper()
		out, err := a.EnumL3Switch(ctx, c)
		mustOK(t, err)
		for _, it := range out.L3SWList {
			if it.Name == name {
				return it
			}
		}
		t.Fatalf("no switch %q in %+v", name, out.L3SWList)
		return rpcapi.EnumL3SwItem{}
	}
	wantState := func(t *testing.T, a rpcapi.API, name string, active, online bool) {
		t.Helper()
		if it := item(t, a, name); it.Active != active || it.Online != online {
			t.Fatalf("%s: active %v online %v, want %v %v", name, it.Active, it.Online, active, online)
		}
	}
	// newCore returns a server with the stopped switch core and two interfaces,
	// on the online Hubs DEFAULT and H2.
	newCore := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		a := api(t, f)
		if _, err := a.CreateHub(ctx, c, rpcapi.CreateHub{HubName: "H2", Online: true}); err != nil {
			t.Fatal(err)
		}
		_, err := a.AddL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		_, err = a.AddL3If(ctx, c, ifc("core", "DEFAULT", "10.1.0.1", "255.255.255.0"))
		mustOK(t, err)
		_, err = a.AddL3If(ctx, c, ifc("core", "H2", "10.2.0.1", "255.255.255.0"))
		mustOK(t, err)
		return f, a
	}

	t.Run("create and names", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		_, err := a.AddL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		_, err = a.AddL3Switch(ctx, c, sw("CORE"))
		wantCode(t, "duplicate", err, 92)
		for _, bad := range []string{"", "a/b", " a", "a ", "é", "a,b", "a:b", "a\tb"} {
			_, err = a.AddL3Switch(ctx, c, sw(bad))
			wantCode(t, "name "+bad, err, 38)
		}
		for _, ok := range []string{"a b", "a(b)-_#%&.c", "Mixed_Case"} {
			_, err = a.AddL3Switch(ctx, c, sw(ok))
			mustOK(t, err)
		}
		want := []rpctest.FakeL3Switch{{Name: "a b"}, {Name: "a(b)-_#%&.c"}, {Name: "core"}, {Name: "Mixed_Case"}}
		if got := f.L3Switches(); !reflect.DeepEqual(got, want) {
			t.Fatalf("L3Switches() = %+v, want %+v", got, want)
		}
		wantState(t, a, "Mixed_Case", false, false)
		// Lookup ignores case, the name stays as written.
		_, err = a.StartL3Switch(ctx, c, sw("MIXED_case"))
		wantCode(t, "start without interfaces", err, 102)
		_, err = a.DelL3Switch(ctx, c, sw("nope"))
		wantCode(t, "delete unknown", err, 93)
		_, err = a.StartL3Switch(ctx, c, sw(""))
		wantCode(t, "start empty", err, 38)
		_, err = a.StopL3Switch(ctx, c, sw("nope"))
		wantCode(t, "stop unknown", err, 93)
		_, err = a.AddL3If(ctx, c, ifc("nope", "DEFAULT", "10.1.0.1", "255.255.255.0"))
		wantCode(t, "add if unknown", err, 93)
		_, err = a.DelL3If(ctx, c, ifc("nope", "DEFAULT", "", ""))
		wantCode(t, "del if unknown", err, 93)
		_, err = a.AddL3Table(ctx, c, route("nope", "10.0.0.0", "255.0.0.0", "10.1.0.2", 1))
		wantCode(t, "add route unknown", err, 93)
		_, err = a.DelL3Table(ctx, c, route("nope", "10.0.0.0", "255.0.0.0", "10.1.0.2", 1))
		wantCode(t, "del route unknown", err, 93)
		_, err = a.EnumL3If(ctx, c, rpcapi.EnumL3If{Name: "nope"})
		wantCode(t, "enum if unknown", err, 93)
		_, err = a.EnumL3Table(ctx, c, rpcapi.EnumL3Table{Name: "nope"})
		wantCode(t, "enum routes unknown", err, 93)
		_, err = a.EnumL3Table(ctx, c, rpcapi.EnumL3Table{})
		wantCode(t, "enum routes empty", err, 38)
		_, err = a.DelL3Switch(ctx, c, sw("CORE"))
		mustOK(t, err)
		if got := f.L3Switches(); len(got) != 3 {
			t.Fatalf("after delete: %+v", got)
		}
	})

	t.Run("start, stop and online", func(t *testing.T) {
		f, a := newCore(t)
		wantState(t, a, "core", false, false)
		if it := item(t, a, "core"); it.NumInterfaces != 2 || it.NumTables != 0 {
			t.Fatalf("counts: %+v", it)
		}
		_, err := a.StopL3Switch(ctx, c, sw("core"))
		mustOK(t, err) // already stopped
		_, err = a.StartL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		wantState(t, a, "core", true, true)
		_, err = a.StartL3Switch(ctx, c, sw("CORE"))
		mustOK(t, err) // already started
		wantState(t, a, "core", true, true)

		// One Hub offline: started, not operating; and back.
		_, err = a.SetHubOnline(ctx, c, rpcapi.SetHubOnline{HubName: "H2", Online: false})
		mustOK(t, err)
		wantState(t, a, "core", true, false)
		_, err = a.SetHubOnline(ctx, c, rpcapi.SetHubOnline{HubName: "H2", Online: true})
		mustOK(t, err)
		wantState(t, a, "core", true, true)

		// A deleted Hub: the interfaces stay, the switch is not operating,
		// and a Hub created again (any case) brings it back.
		_, err = a.DeleteHub(ctx, c, rpcapi.DeleteHub{HubName: "H2"})
		mustOK(t, err)
		wantState(t, a, "core", true, false)
		list, err := a.EnumL3If(ctx, c, rpcapi.EnumL3If{Name: "core"})
		mustOK(t, err)
		if len(list.L3IFList) != 2 {
			t.Fatalf("interfaces after DeleteHub: %+v", list.L3IFList)
		}
		_, err = a.CreateHub(ctx, c, rpcapi.CreateHub{HubName: "h2", Online: true})
		mustOK(t, err)
		wantState(t, a, "core", true, true)

		// An interface on a dynamic Hub of a cluster never operates.
		f.SetServerType(rpcapi.ServerTypeFarmController)
		_, err = a.CreateHub(ctx, c, rpcapi.CreateHub{HubName: "DYN", Online: true, HubType: rpcapi.HubTypeFarmDynamic})
		mustOK(t, err)
		_, err = a.StopL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		wantState(t, a, "core", false, false)
		_, err = a.DelL3If(ctx, c, ifc("core", "h2", "", ""))
		mustOK(t, err)
		_, err = a.AddL3If(ctx, c, ifc("core", "DYN", "10.3.0.1", "255.255.255.0"))
		mustOK(t, err)
		_, err = a.StartL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		wantState(t, a, "core", true, false)

		// Deleting a started switch works.
		_, err = a.DelL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		if got := f.L3Switches(); len(got) != 0 {
			t.Fatalf("after delete: %+v", got)
		}
	})

	t.Run("a started switch refuses changes", func(t *testing.T) {
		_, a := newCore(t)
		_, err := a.AddL3Table(ctx, c, route("core", "10.9.0.0", "255.255.0.0", "10.1.0.2", 1))
		mustOK(t, err)
		_, err = a.StartL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		_, err = a.AddL3If(ctx, c, ifc("core", "H3", "10.3.0.1", "255.255.255.0"))
		wantCode(t, "add if", err, 95)
		_, err = a.DelL3If(ctx, c, ifc("core", "H2", "", ""))
		wantCode(t, "del if", err, 96)
		_, err = a.AddL3Table(ctx, c, route("core", "10.8.0.0", "255.255.0.0", "10.1.0.2", 1))
		wantCode(t, "add route", err, 98)
		_, err = a.DelL3Table(ctx, c, route("core", "10.9.0.0", "255.255.0.0", "10.1.0.2", 1))
		wantCode(t, "del route", err, 99)
		// The same Hub again: 97 comes before the started check.
		_, err = a.AddL3If(ctx, c, ifc("core", "h2", "10.4.0.1", "255.255.255.0"))
		wantCode(t, "same Hub", err, 97)
		_, err = a.StopL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		_, err = a.DelL3Table(ctx, c, route("core", "10.9.0.0", "255.255.0.0", "10.1.0.2", 1))
		mustOK(t, err)
	})

	t.Run("interfaces", func(t *testing.T) {
		f, a := newCore(t)
		bad := [][2]string{
			{"10.5.0.1", "255.0.255.0"}, // mask not contiguous
			{"0.0.0.0", "255.255.255.0"},
			{"255.255.255.255", "255.255.255.0"},
			{"10.5.0.0", "255.255.255.0"}, // host part zero
			{"10.5.0.1", "255.255.255.255"},
		}
		for _, b := range bad {
			_, err := a.AddL3If(ctx, c, ifc("core", "H5", b[0], b[1]))
			wantCode(t, b[0]+"/"+b[1], err, 38)
		}
		// Accepted although odd: broadcast address, /31, mask 0.0.0.0.
		for i, ok := range [][2]string{{"10.5.0.255", "255.255.255.0"}, {"10.6.0.1", "255.255.255.254"}, {"10.7.0.1", "0.0.0.0"}} {
			_, err := a.AddL3If(ctx, c, ifc("core", "X"+string(rune('0'+i)), ok[0], ok[1]))
			mustOK(t, err)
		}
		// A Hub that does not exist and an empty one are accepted.
		_, err := a.AddL3If(ctx, c, ifc("core", "", "10.8.0.1", "255.255.255.0"))
		mustOK(t, err)
		// The Hub is stored as written and matches without regard to case.
		_, err = a.AddL3If(ctx, c, ifc("core", "DEFAULT", "10.9.0.1", "255.255.255.0"))
		wantCode(t, "same Hub", err, 97)
		_, err = a.DelL3If(ctx, c, ifc("core", "DEFAULT", "9.9.9.9", "255.0.0.0"))
		mustOK(t, err) // IP and mask are ignored
		_, err = a.AddL3If(ctx, c, ifc("core", "default", "10.1.0.1", "255.255.255.0"))
		mustOK(t, err)
		got := f.L3Switches()[0].Ifs
		if got[len(got)-1] != (rpctest.FakeL3If{Hub: "default", IP: "10.1.0.1", Mask: "255.255.255.0"}) {
			t.Fatalf("Ifs = %+v", got)
		}
		_, err = a.StartL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		// "default" is the Hub DEFAULT; the others do not exist.
		if it := item(t, a, "core"); !it.Active || it.Online {
			t.Fatalf("with missing Hubs: %+v", it)
		}
		_, err = a.StopL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		for _, h := range []string{"H2", "X0", "X1", "X2", ""} {
			_, err = a.DelL3If(ctx, c, ifc("core", h, "", ""))
			mustOK(t, err)
		}
		_, err = a.DelL3If(ctx, c, ifc("core", "H2", "", ""))
		wantCode(t, "del missing", err, 96)
		wantState(t, a, "core", false, false)
		_, err = a.StartL3Switch(ctx, c, sw("core"))
		mustOK(t, err)
		wantState(t, a, "core", true, true) // only default is left, and it is DEFAULT
	})

	t.Run("routes", func(t *testing.T) {
		f, a := newCore(t)
		bad := []rpcapi.L3Table{
			route("core", "10.0.0.1", "255.0.0.0", "10.1.0.2", 1), // not aligned
			route("core", "10.0.0.0", "255.0.255.0", "10.1.0.2", 1),
			route("core", "10.0.0.0", "255.0.0.0", "0.0.0.0", 1),
			route("core", "10.0.0.0", "255.0.0.0", "255.255.255.255", 1),
		}
		for _, r := range bad {
			_, err := a.AddL3Table(ctx, c, r)
			wantCode(t, r.NetworkAddress+"/"+r.SubnetMask, err, 38)
		}
		_, err := a.AddL3Table(ctx, c, route("core", "10.0.0.0", "255.0.0.0", "10.1.0.2", 0))
		wantCode(t, "metric 0", err, 98)
		first := route("core", "10.0.0.0", "255.0.0.0", "10.1.0.2", 1)
		_, err = a.AddL3Table(ctx, c, first)
		mustOK(t, err)
		_, err = a.AddL3Table(ctx, c, first)
		wantCode(t, "duplicate", err, 98)
		// Another gateway, metric or mask is another entry; so is a default route.
		for _, r := range []rpcapi.L3Table{
			route("core", "10.0.0.0", "255.0.0.0", "10.2.0.2", 1),
			route("core", "10.0.0.0", "255.0.0.0", "10.1.0.2", 2),
			route("core", "0.0.0.0", "0.0.0.0", "10.1.0.9", 1),
		} {
			_, err = a.AddL3Table(ctx, c, r)
			mustOK(t, err)
		}
		want := []rpctest.FakeL3Route{
			{Network: "10.0.0.0", Mask: "255.0.0.0", Gateway: "10.1.0.2", Metric: 1},
			{Network: "10.0.0.0", Mask: "255.0.0.0", Gateway: "10.2.0.2", Metric: 1},
			{Network: "10.0.0.0", Mask: "255.0.0.0", Gateway: "10.1.0.2", Metric: 2},
			{Network: "0.0.0.0", Mask: "0.0.0.0", Gateway: "10.1.0.9", Metric: 1},
		}
		if got := f.L3Switches()[0].Routes; !reflect.DeepEqual(got, want) {
			t.Fatalf("Routes = %+v, want %+v", got, want)
		}
		if it := item(t, a, "core"); it.NumTables != 4 {
			t.Fatalf("NumTables = %d", it.NumTables)
		}
		_, err = a.DelL3Table(ctx, c, route("core", "10.0.0.0", "255.0.0.0", "10.1.0.2", 3))
		wantCode(t, "other metric", err, 99)
		_, err = a.DelL3Table(ctx, c, route("core", "10.0.0.0", "255.0.0.0", "10.9.0.2", 1))
		wantCode(t, "other gateway", err, 99)
		_, err = a.DelL3Table(ctx, c, route("core", "10.0.0.0", "255.0.0.0", "10.1.0.2", 2))
		mustOK(t, err)
		if got := f.L3Switches()[0].Routes; len(got) != 3 {
			t.Fatalf("after delete: %+v", got)
		}
	})

	t.Run("routes come in the order of the raw values", func(t *testing.T) {
		_, a := newCore(t)
		for _, r := range []rpcapi.L3Table{
			route("core", "10.9.9.9", "255.255.255.255", "10.1.0.2", 1),
			route("core", "192.168.1.0", "255.255.255.0", "10.1.0.2", 1),
		} {
			_, err := a.AddL3Table(ctx, c, r)
			mustOK(t, err)
		}
		out, err := a.EnumL3Table(ctx, c, rpcapi.EnumL3Table{Name: "core"})
		mustOK(t, err)
		// Dotted order would list 10.9.9.9 first, as the real server does not.
		if len(out.L3Table) != 2 || out.L3Table[0].NetworkAddress != "192.168.1.0" {
			t.Fatalf("EnumL3Table = %+v", out.L3Table)
		}
	})

	t.Run("rows carry no switch name", func(t *testing.T) {
		f, a := newCore(t)
		_, err := a.AddL3Table(ctx, c, route("core", "10.0.0.0", "255.0.0.0", "10.1.0.2", 1))
		mustOK(t, err)
		raw := rawClient(t, f)
		var ifs, tables json.RawMessage
		mustOK(t, raw.Call(ctx, c, "EnumL3If", rpcapi.EnumL3If{Name: "core"}, &ifs))
		mustOK(t, raw.Call(ctx, c, "EnumL3Table", rpcapi.EnumL3Table{Name: "core"}, &tables))
		wantIf := `{"Name_str":"core","L3IFList":[{"HubName_str":"DEFAULT","IpAddress_ip":"10.1.0.1","SubnetMask_ip":"255.255.255.0"},{"HubName_str":"H2","IpAddress_ip":"10.2.0.1","SubnetMask_ip":"255.255.255.0"}]}`
		wantTable := `{"Name_str":"core","L3Table":[{"NetworkAddress_ip":"10.0.0.0","SubnetMask_ip":"255.0.0.0","GatewayAddress_ip":"10.1.0.2","Metric_u32":1}]}`
		if !jsonEqual(t, ifs, wantIf) {
			t.Fatalf("EnumL3If = %s, want %s", ifs, wantIf)
		}
		if !jsonEqual(t, tables, wantTable) {
			t.Fatalf("EnumL3Table = %s, want %s", tables, wantTable)
		}
		if strings.Count(string(ifs), `"Name_str"`) != 1 || strings.Count(string(tables), `"Name_str"`) != 1 {
			t.Fatalf("rows carry Name_str: %s %s", ifs, tables)
		}
	})

	t.Run("raw registration", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		f.AddL3SwitchRaw(rpctest.FakeL3Switch{
			Name: "we,ird", Active: true,
			Ifs:    []rpctest.FakeL3If{{Hub: "default", IP: "10.1.0.1", Mask: "255.255.255.0"}, {Hub: ""}},
			Routes: []rpctest.FakeL3Route{{Network: "10.0.0.0", Mask: "255.0.0.0", Gateway: "10.1.0.2", Metric: 1}},
		})
		it := item(t, a, "we,ird")
		if !it.Active || it.Online || it.NumInterfaces != 2 || it.NumTables != 1 {
			t.Fatalf("item = %+v", it) // the empty Hub does not exist
		}
		_, err := a.StopL3Switch(ctx, c, sw("WE,IRD"))
		mustOK(t, err)
		_, err = a.DelL3If(ctx, c, ifc("we,ird", "", "", ""))
		mustOK(t, err)
		_, err = a.StartL3Switch(ctx, c, sw("we,ird"))
		mustOK(t, err)
		wantState(t, a, "we,ird", true, true)
	})

	t.Run("fault hooks apply", func(t *testing.T) {
		f := rpctest.New(t)
		a := api(t, f)
		f.RefuseOnce("AddL3Switch", 33)
		_, err := a.AddL3Switch(ctx, c, sw("core"))
		wantCode(t, "refused", err, 33)
		if len(f.L3Switches()) != 0 {
			t.Fatal("a refused call was applied")
		}
		f.DropAfter("AddL3Switch")
		_, err = a.AddL3Switch(ctx, c, sw("core"))
		if err == nil || len(f.L3Switches()) != 1 {
			t.Fatalf("DropAfter: err %v, switches %+v", err, f.L3Switches())
		}
		f.DropBefore("StartL3Switch")
		_, err = a.StartL3Switch(ctx, c, sw("core"))
		if err == nil || f.L3Switches()[0].Active {
			t.Fatalf("DropBefore: err %v", err)
		}
	})
}

func jsonEqual(t *testing.T, got json.RawMessage, want string) bool {
	t.Helper()
	var a, b any
	if err := json.Unmarshal(got, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &b); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(a, b)
}
