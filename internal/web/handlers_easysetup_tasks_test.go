// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// tasksEnv is a server administrator's browser on a fake with the Virtual Hub
// VPN alone, as Easy Setup leaves it.
func tasksEnv(t *testing.T) (*env, *browser) {
	t.Helper()
	e, b := listenerBrowser(t)
	e.fake.SetHubs("VPN")
	return e, b
}

// taskIDs are the tasks of the page, in its order.
func taskIDs(body string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`<section class="card" id="task-([a-z]+)">`).FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

// taskCard is the card of the task id, or "".
func taskCard(body, id string) string {
	return regexp.MustCompile(`(?s)<section class="card" id="task-` + id + `">.*?</section>`).FindString(body)
}

// The tasks follow the type of VPN server, as the VPN Easy Setup Tasks of the
// VPN Server Manager and the dialogs it opens before them do.
func TestEasySetupTasksByChoice(t *testing.T) {
	accepts := []string{"ddns", "ipsec", "azure", "users"}
	for query, want := range map[string][]string{
		"remote=1":             append(slices.Clone(accepts), "bridge"),
		"site=center":          append(slices.Clone(accepts), "bridge"),
		"remote=1&site=center": append(slices.Clone(accepts), "bridge"),
		"site=edge":            {"cascade", "bridge"},
		"remote=1&site=edge":   append(slices.Clone(accepts), "cascade", "bridge"),
	} {
		for _, bridging := range []bool{true, false} {
			e, b := tasksEnv(t)
			e.fake.SetBridgeSupported(bridging)
			want := slices.Clone(want)
			if !bridging {
				want[len(want)-1] = "securenat"
			}
			r := b.get(easySetupTasksPath + "?hub=VPN&" + query)
			if r.Code != 200 {
				t.Fatalf("%s: %d\n%s", query, r.Code, r.Body.String())
			}
			if got := taskIDs(r.Body.String()); !slices.Equal(got, want) {
				t.Errorf("%s, Local Bridges %v: tasks %v, want %v", query, bridging, got, want)
			}
			// The page writes nothing, and its notice comes only with its key.
			if strings.Contains(r.Body.String(), e.tr("easysetup.done")) {
				t.Errorf("%s: a notice nobody asked for", query)
			}
		}
	}
}

func TestEasySetupTasksStates(t *testing.T) {
	admin := rpc.Credential{Password: adminPassword}
	ctx := context.Background()
	const all = easySetupTasksPath + "?hub=VPN&remote=1&site=edge"

	t.Run("as Easy Setup leaves the server", func(t *testing.T) {
		for _, lang := range []string{"en", "it"} {
			e, b := tasksEnv(t)
			b.cookies[LangCookie] = lang
			r := b.get(all)
			body := r.Body.String()
			wantBody(t, r, e.trLang(lang, "easysetup.tasks_title"), e.trLang(lang, "easysetup.tasks_lead"), e.trLang(lang, "easysetup.remote"),
				e.trLang(lang, "easysetup.site")+": "+e.trLang(lang, "easysetup.edge"), `<a href="/hub/status?hub=VPN">`)
			for id, wants := range map[string][]string{
				"ddns":    {e.trLang(lang, "easysetup.task_ddns"), `href="` + ddnsPath + `"`, `<span class="mono"><bdi>` + e.fake.DDnsHostname() + "."},
				"ipsec":   {e.trLang(lang, "easysetup.task_ipsec_desc"), `href="/server/protocols"`, `<span class="pill off">` + e.trLang(lang, "easysetup.state_off")},
				"azure":   {e.trLang(lang, "easysetup.task_azure"), `href="` + azurePath + `"`, `<span class="pill off">`},
				"users":   {e.trLang(lang, "easysetup.task_users"), `href="/hub/users/new?hub=VPN"`, e.trLang(lang, "easysetup.state_users", 0)},
				"cascade": {e.trLang(lang, "easysetup.task_cascade"), `href="/cascades/new?hub=VPN"`, e.trLang(lang, "easysetup.state_cascades", 0)},
				"bridge":  {e.trLang(lang, "easysetup.task_bridge"), `href="/bridges/new?hub=VPN"`, e.trLang(lang, "easysetup.state_no_bridge")},
			} {
				card := taskCard(body, id)
				for _, w := range wants {
					if !strings.Contains(card, w) {
						t.Errorf("%s (%s) lacks %q:\n%s", id, lang, w, card)
					}
				}
			}
			if strings.Contains(body, `id="task-bridge-vm"`) {
				t.Error("the note of a virtual machine on a server that is in none")
			}
		}
	})

	t.Run("once the tasks are done", func(t *testing.T) {
		e, b := tasksEnv(t)
		e.fake.SetHubStatus("VPN", rpcapi.HubStatus{NumUsers: 3})
		seedCascade(t, e, "VPN", "to-center", "vpn.example.it", "HQ")
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "vpn", Device: "eth0"})
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "VPN", Device: "tap_lab", Tap: true})
		e.fake.AddBridgeRaw(rpctest.FakeBridge{Hub: "OTHER", Device: "eth9"})
		ipsec := e.fake.IPsec()
		ipsec.L2TP_IPsec = true
		if _, err := e.srv.d.API.SetIPsecServices(ctx, admin, ipsec); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.d.API.SetAzureStatus(ctx, admin, rpcapi.AzureStatus{IsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		e.fake.SetCaps("b_is_in_vm", 1)
		r := b.get(all)
		body := r.Body.String()
		for id, wants := range map[string][]string{
			"ipsec":   {`<span class="pill ok">` + e.tr("easysetup.state_on")},
			"azure":   {`<span class="pill ok">`},
			"users":   {`href="/hub/users?hub=VPN"`, e.tr("easysetup.state_users", 3)},
			"cascade": {`href="/cascades?hub=VPN"`, e.tr("easysetup.state_cascades", 1)},
			"bridge":  {`href="/bridges"`, "Local Bridges of the Virtual Hub: 2 (", "eth0", "tap_lab", `id="task-bridge-vm"`, e.tr("bridges.note_vm")},
		} {
			card := taskCard(body, id)
			for _, w := range wants {
				if !strings.Contains(card, w) {
					t.Errorf("%s lacks %q:\n%s", id, w, card)
				}
			}
		}
		if strings.Contains(taskCard(body, "bridge"), "eth9") {
			t.Error("the Local Bridge of another Virtual Hub")
		}
	})

	t.Run("a function the server has not", func(t *testing.T) {
		e, b := tasksEnv(t)
		e.fake.SetCaps("b_support_azure", 0)
		e.fake.SetCaps("b_support_ipsec", 0)
		if got := taskIDs(b.get(all).Body.String()); !slices.Equal(got, []string{"ddns", "users", "cascade", "bridge"}) {
			t.Errorf("tasks %v", got)
		}
	})

	t.Run("a state that is not read", func(t *testing.T) {
		for method, id := range map[string]string{"GetDDnsClientStatus": "ddns", "GetIPsecServices": "ipsec", "GetAzureStatus": "azure",
			"EnumLink": "cascade", "EnumLocalBridge": "bridge"} {
			e, b := tasksEnv(t)
			e.fake.RefuseOnce(method, 52)
			r := b.get(all)
			if r.Code != 200 {
				t.Fatalf("%s: %d", method, r.Code)
			}
			if got := taskIDs(r.Body.String()); len(got) != 6 {
				t.Errorf("%s: tasks %v", method, got)
			}
			card := taskCard(r.Body.String(), id)
			if !strings.Contains(card, `<span class="pill warn">`+e.tr("easysetup.state_unknown")) || !strings.Contains(card, `<a class="btn" href="`) {
				t.Errorf("%s: the task %s does not say that its state is not known, or lost its link:\n%s", method, id, card)
			}
		}
		// Without the answer of the server the last task is the Local Bridge.
		e, b := tasksEnv(t)
		e.fake.SetBridgeSupported(false)
		e.fake.RefuseOnce("GetBridgeSupport", 52)
		if got := taskIDs(b.get(all).Body.String()); !slices.Contains(got, "bridge") || slices.Contains(got, "securenat") {
			t.Errorf("without GetBridgeSupport: %v", got)
		}
	})

	t.Run("the Virtual Hub is not there", func(t *testing.T) {
		for _, lang := range []string{"en", "it"} {
			e, b := tasksEnv(t)
			b.cookies[LangCookie] = lang
			r := b.get(easySetupTasksPath + "?hub=Gone&remote=1")
			if r.Code != http.StatusNotFound {
				t.Fatalf("code %d", r.Code)
			}
			wantBody(t, r, e.trLang(lang, "easysetup.tasks_no_hub", isolate("Gone")), `href="/server/easysetup"`)
		}
	})

	t.Run("a read the page cannot do without", func(t *testing.T) {
		for _, method := range []string{"GetHubStatus", "GetCaps"} {
			e, b := tasksEnv(t)
			e.fake.RefuseOnce(method, 52)
			if r := b.get(all); r.Code != http.StatusBadGateway {
				t.Errorf("a failed %s: %d", method, r.Code)
			}
		}
	})

	t.Run("addresses the page does not make", func(t *testing.T) {
		_, b := tasksEnv(t)
		for _, q := range []string{"", "hub=VPN", "remote=1", "hub=VPN&remote=2", "hub=VPN&site=both", "hub=a/b&remote=1", "hub=VPN&hub=B&remote=1",
			"hub=VPN&remote=1&remote=1", "hub=VPN&site=edge&site=center", "hub=&remote=1"} {
			if r := b.get(easySetupTasksPath + "?" + q); r.Code != http.StatusBadRequest {
				t.Errorf("%q: code %d", q, r.Code)
			}
		}
	})

	t.Run("notices", func(t *testing.T) {
		e, b := tasksEnv(t)
		r := b.get(withNotice(all, "easysetup.done"))
		wantBody(t, r, `<div class="alert ok" role="status">`, e.tr("easysetup.done"))
		r = b.get(withNotice(all, "easysetup.done_no_securenat"))
		wantBody(t, r, `<div class="alert warn" role="status">`, e.tr("easysetup.done_no_securenat"))
		r = b.get(withNotice(all, "bridges.deleted"))
		if strings.Contains(r.Body.String(), e.tr("bridges.deleted")) {
			t.Error("a notice of another page")
		}
	})

	t.Run("the name of the Virtual Hub in the links", func(t *testing.T) {
		e, b := listenerBrowser(t)
		e.fake.SetHubs("A&B")
		r := b.get(easyChoice{Remote: true, Site: "edge", Hub: "A&B"}.TasksURL())
		if r.Code != 200 {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `href="/hub/users/new?hub=A%26B"`, `href="/cascades/new?hub=A%26B"`, `href="/bridges/new?hub=A%26B"`)
	})

	t.Run("Virtual Hub Administrator", func(t *testing.T) {
		_, _, hub := propsEnv(t)
		for _, p := range []string{easySetupPath, easySetupTasksPath + "?hub=HQ&remote=1"} {
			if r := hub.get(p); r.Code == 200 {
				t.Errorf("%s as a Virtual Hub Administrator: %d", p, r.Code)
			}
		}
	})
}
