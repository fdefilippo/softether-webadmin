// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// clusterSecret is the password of the Cluster Controller the tests type: it
// is the administrator password of no server of theirs, so that finding it
// anywhere means the form leaked it.
const clusterSecret = "Segreta-del-Controller-77"

// clusterEnv is a server administrator's browser and a Virtual Hub
// Administrator's on the fake, with a short wait for the restart.
func clusterEnv(t *testing.T) (e *env, server, hub *browser) {
	t.Helper()
	e, server, hub = propsEnv(t)
	fastRestart(e, 5*time.Second)
	return e, server, hub
}

// clusterForm is the form of the Clustering Configuration as the page sends
// it for a Standalone Server, with the fields of kv in place of its own; a
// name given twice is sent twice.
func clusterForm(b *browser, kv ...string) url.Values {
	f := url.Values{"csrf": {b.sessionCSRF()}, "role": {"standalone"}, "weight": {"100"}, "public_ip": {""},
		"ports": {""}, "controller_host": {""}, "controller_port": {""}, "password": {""}}
	seen := map[string]bool{}
	for i := 0; i+1 < len(kv); i += 2 {
		if !seen[kv[i]] {
			f.Del(kv[i])
			seen[kv[i]] = true
		}
		f.Add(kv[i], kv[i+1])
	}
	return f
}

func clusterPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	return b.post(clusterPath, clusterForm(b, kv...))
}

// memberFields are the fields of a Cluster Member Server that passes the
// checks of the form, with those of extra in place of its own.
func memberFields(extra ...string) []string {
	kv := []string{"role", "member", "controller_host", "ctl.example.it", "controller_port", "5555",
		"ports", "443, 992", "password", clusterSecret}
	for i := 0; i+1 < len(extra); i += 2 {
		if j := slices.Index(kv, extra[i]); j >= 0 && j%2 == 0 {
			kv[j+1] = extra[i+1]
		} else {
			kv = append(kv, extra[i], extra[i+1])
		}
	}
	return kv
}

// clusterToken is the token of the change in the confirmation page.
func clusterToken(t *testing.T, r *httptest.ResponseRecorder) string {
	t.Helper()
	m := regexp.MustCompile(`<input type="hidden" name="change" value="([^"]+)">`).FindStringSubmatch(r.Body.String())
	if m == nil {
		t.Fatalf("no confirmation form (code %d):\n%s", r.Code, r.Body.String())
	}
	return m[1]
}

func clusterApply(b *browser, token string) *httptest.ResponseRecorder {
	return b.post(clusterPath+"/apply", url.Values{"csrf": {b.sessionCSRF()}, "change": {token}})
}

// clusterPendingOf is the change awaiting confirmation of the browser's
// session.
func clusterPendingOf(e *env, b *browser) (clusterChange, bool) {
	return e.srv.clusterPending.Get(b.cookies[SessionCookie])
}

// clusterChangeTo posts a form that passes the checks, downloads the
// configuration and confirms the change.
func clusterChangeTo(t *testing.T, b *browser, kv ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := clusterPost(b, kv...)
	if r.Code != http.StatusOK {
		t.Fatalf("form: code %d\n%s", r.Code, r.Body.String())
	}
	token := clusterToken(t, r)
	downloadConfig(t, b)
	return clusterApply(b, token)
}

func TestClusterPage(t *testing.T) {
	t.Run("standalone server", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		r := server.get(clusterPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		// The menu item, after Internet services.
		item := `<a href="/server/cluster" aria-current="page"><svg`
		if p, i, l := strings.Index(body, `<a href="/server/internet"`), strings.Index(body, item), strings.Index(body, `<a href="/server/log"`); i < 0 || p < 0 || p > i || i > l {
			t.Errorf("menu item not right after Internet services: %d %d %d", p, i, l)
		}
		nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
		if strings.Count(nav, "<a ") != 2 ||
			!strings.Contains(nav, `href="/server/cluster" aria-current="page">Clustering Configuration`) ||
			!strings.Contains(nav, `href="/server/cluster/status">Clustering Status`) {
			t.Errorf("tabs:\n%s", nav)
		}
		current := regexp.MustCompile(`(?s)<dl class="kv" id="cluster-current">.*?</dl>`).FindString(body)
		if !strings.Contains(current, "<strong>Standalone Server</strong>") {
			t.Errorf("current mode:\n%s", current)
		}
		for _, want := range []string{
			`<form class="cluster-form" method="post" action="/server/cluster">`,
			`<input type="radio" id="role-standalone" name="role" value="standalone" checked>`,
			`<input type="radio" id="role-controller" name="role" value="controller">`,
			`<input type="radio" id="role-member" name="role" value="member">`,
			`id="weight" name="weight" value="100"`,
			`data-cluster="controller"`, `data-cluster="weight"`, `data-cluster="member"`,
			`id="password" name="password" type="password" value=""`,
			"Performance Standard Ratio", "Controller Functions Only", "Public Port List", "Public IP Address",
			"Controller Host Name or IP Address", "Administration Password",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("page lacks %q", want)
			}
		}
		wantBody(t, r, e.tr("cluster.f_password_hint"), e.tr("cluster.restart_note"))
		if strings.Contains(body, "has-err") || strings.Contains(body, e.tr("cluster.unsupported")) {
			t.Error("error or note on a new page")
		}
		if n := e.fake.MethodCount("SetFarmSetting"); n != 0 {
			t.Errorf("SetFarmSetting called %d times by a page", n)
		}
	})

	t.Run("cluster member server", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmMember, Weight: 250, Ports: []uint32{443, 8443},
			PublicIp: "198.51.100.7", ControllerName: "ctl.example.it", ControllerPort: 5555, MemberPasswordPlaintext: clusterSecret})
		r := server.get(clusterPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		for _, want := range []string{
			"<strong>Cluster Member Server</strong>",
			`<input type="radio" id="role-member" name="role" value="member" checked>`,
			`name="weight" value="250"`, `name="ports" value="443, 8443"`, `name="public_ip" value="198.51.100.7"`,
			`name="controller_host" value="ctl.example.it"`, `name="controller_port" value="5555"`,
			`id="password" name="password" type="password" value=""`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("page lacks %q", want)
			}
		}
		wantBody(t, r, e.tr("cluster.f_password_keep"))
		if strings.Contains(body, clusterSecret) {
			t.Error("the page shows the password of the controller")
		}
	})

	t.Run("cluster controller", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, Weight: 100, ControllerOnly: true})
		r := server.get(clusterPath)
		wantBody(t, r, "<strong>Cluster Controller</strong>",
			`<input type="radio" id="role-controller" name="role" value="controller" checked>`,
			`id="controller_only" name="controller_only" value="1" checked`)
	})

	t.Run("no clustering", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		e.fake.SetCaps("b_support_cluster", 0)
		r := server.get(clusterPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cluster.unsupported"), "<strong>Standalone Server</strong>")
		if strings.Contains(r.Body.String(), `<form class="cluster-form"`) {
			t.Error("form on a server without clustering")
		}
		// A form sent all the same is refused, and nothing is kept.
		r = clusterPost(server, "role", "controller")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cluster.unsupported"))
		if _, ok := clusterPendingOf(e, server); ok {
			t.Error("a change awaits confirmation on a server without clustering")
		}
	})
}

func TestClusterFormErrors(t *testing.T) {
	e, server, _ := clusterEnv(t)
	manyPorts := make([]string, maxPublicPorts+1)
	for i := range manyPorts {
		manyPorts[i] = strconv.Itoa(1000 + i)
	}
	cases := []struct {
		name  string
		kv    []string
		field string
		key   string
	}{
		{"weight zero", []string{"role", "controller", "weight", "0"}, "weight", "cluster.weight_bad"},
		{"weight empty", []string{"role", "controller", "weight", ""}, "weight", "cluster.weight_bad"},
		{"weight not a number", []string{"role", "controller", "weight", "1e2"}, "weight", "cluster.weight_bad"},
		{"weight too large", []string{"role", "controller", "weight", "4294967296"}, "weight", "cluster.weight_bad"},
		{"weight of a member", memberFields("weight", "-1"), "weight", "cluster.weight_bad"},
		{"public IP not an address", memberFields("public_ip", "pubblico"), "public_ip", "cluster.public_ip_bad"},
		{"public IP v6", memberFields("public_ip", "2001:db8::1"), "public_ip", "cluster.public_ip_bad"},
		{"no ports", memberFields("ports", ""), "ports", "cluster.ports_empty"},
		{"only separators", memberFields("ports", " , "), "ports", "cluster.ports_empty"},
		{"port zero", memberFields("ports", "443, 0"), "ports", "cluster.ports_bad"},
		{"port too large", memberFields("ports", "65536"), "ports", "cluster.ports_bad"},
		{"port not a number", memberFields("ports", "443;992"), "ports", "cluster.ports_bad"},
		{"port repeated", memberFields("ports", "443 992,443"), "ports", "cluster.ports_repeated"},
		{"too many ports", memberFields("ports", strings.Join(manyPorts, ",")), "ports", "cluster.ports_many"},
		{"no controller", memberFields("controller_host", ""), "controller_host", "cluster.controller_host_empty"},
		{"controller with a space", memberFields("controller_host", "ctl example"), "controller_host", "cluster.controller_host_bad"},
		{"controller too long", memberFields("controller_host", strings.Repeat("a", 256)), "controller_host", "cluster.controller_host_long"},
		{"no controller port", memberFields("controller_port", ""), "controller_port", "cluster.controller_port_bad"},
		{"controller port zero", memberFields("controller_port", "0"), "controller_port", "cluster.controller_port_bad"},
		{"controller port too large", memberFields("controller_port", "70000"), "controller_port", "cluster.controller_port_bad"},
		{"no password", memberFields("password", ""), "password", "cluster.password_empty"},
		{"password too long", memberFields("password", strings.Repeat("p", 256)), "password", "cluster.password_long"},
		{"password with a control character", memberFields("password", "se\tgreta"), "password", "cluster.password_bad"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := clusterPost(server, c.kv...)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, `<span class="err" id="`+c.field+`-e">`+e.tr(c.key)+`</span>`)
			// The group of the field does not hide, and the role stays chosen.
			group := "member"
			if c.field == "weight" {
				group = "weight"
			}
			if !strings.Contains(body, `class="auth-fields has-err" data-cluster="`+group+`"`) {
				t.Errorf("the group %s can hide its error", group)
			}
			form := clusterForm(server, c.kv...)
			if !strings.Contains(body, `name="role" value="`+form.Get("role")+`" checked>`) {
				t.Error("the role chosen is not kept")
			}
			if strings.Contains(body, clusterSecret) || strings.Contains(body, strings.Repeat("p", 256)) || strings.Contains(body, "se\tgreta") {
				t.Error("the page shows the password typed")
			}
			if _, ok := clusterPendingOf(e, server); ok {
				t.Error("a form with an error awaits confirmation")
			}
		})
	}

	t.Run("what was typed is shown again", func(t *testing.T) {
		r := clusterPost(server, memberFields("ports", "443, zero", "public_ip", "198.51.100.7", "weight", "300")...)
		wantBody(t, r, `name="ports" value="443, zero"`, `name="public_ip" value="198.51.100.7"`, `name="weight" value="300"`,
			`name="controller_host" value="ctl.example.it"`, `name="controller_port" value="5555"`,
			`id="password" name="password" type="password" value=""`)
	})

	t.Run("several errors at once", func(t *testing.T) {
		r := clusterPost(server, "role", "member", "weight", "0")
		for _, key := range []string{"cluster.weight_bad", "cluster.ports_empty", "cluster.controller_host_empty", "cluster.controller_port_bad", "cluster.password_empty"} {
			wantBody(t, r, e.tr(key))
		}
	})

	t.Run("the fields of another role are not read", func(t *testing.T) {
		// A Standalone Server with rubbish in the fields of a member: the
		// server is one already, so nothing changes.
		wantRedirect(t, clusterPost(server, "role", "standalone", "weight", "zero", "ports", "x", "controller_port", "0"),
			clusterPath+"?notice=cluster.unchanged")
	})

	t.Run("a form not made by the page", func(t *testing.T) {
		bad := [][]string{
			{"role", "bridge"},
			{"role", ""},
			{"role", "controller", "role", "member"},
			{"role", "controller", "controller_only", "yes"},
			{"role", "controller", "weight", "100", "weight", "200"},
		}
		for _, kv := range bad {
			if r := clusterPost(server, kv...); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), e.tr("error.bad_request")) {
				t.Errorf("%v: code %d\n%s", kv, r.Code, r.Body.String())
			}
		}
		// A field left out altogether.
		f := clusterForm(server, "role", "controller")
		f.Del("ports")
		if r := server.post(clusterPath, f); r.Code != http.StatusOK {
			// formValue takes an absent field as empty: the form goes on.
			t.Errorf("form without a field of another role: code %d", r.Code)
		}
		e.srv.clusterPending.Drop(server.cookies[SessionCookie])
	})

	if n := e.fake.MethodCount("SetFarmSetting"); n != 0 {
		t.Errorf("SetFarmSetting called %d times by forms", n)
	}
	if got := e.fake.FarmSetting().ServerType; got != rpcapi.ServerTypeStandalone {
		t.Errorf("the role of the server is %d", got)
	}
}

func TestClusterConfirm(t *testing.T) {
	e, server, hub := clusterEnv(t)

	t.Run("to cluster member server", func(t *testing.T) {
		r := clusterPost(server, memberFields("weight", "150")...)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		token := clusterToken(t, r)
		wantBody(t, r, e.tr("cluster.confirm_title"), e.tr("cluster.confirm_restart"),
			e.tr("cluster.confirm_member_hubs"), e.tr("cluster.confirm_member_pages"), e.tr("cluster.confirm_member_admins"),
			e.tr("cluster.confirm_member_wireguard"), e.tr("cluster.confirm_not_standalone"),
			e.tr("cluster.confirm_backup"), `href="/server/config/download"`,
			`<form method="post" action="/server/cluster/apply">`, `<form method="post" action="/server/cluster/cancel">`,
			e.tr("cluster.password_typed"), "<code><bdi>ctl.example.it</bdi></code>", e.tr("cluster.port", 5555), "443, 992",
			e.tr("cluster.public_ip_auto"))
		change := regexp.MustCompile(`(?s)<dl class="kv" id="cluster-change">.*?</dl>`).FindString(body)
		if !strings.Contains(change, "<dd>Standalone Server</dd>") || !strings.Contains(change, "<dd><strong>Cluster Member Server</strong></dd>") || !strings.Contains(change, "<dd>150</dd>") {
			t.Errorf("the change:\n%s", change)
		}
		if strings.Contains(body, clusterSecret) {
			t.Error("the confirmation shows the password")
		}
		if strings.Contains(body, e.tr("cluster.confirm_controller_hubs")) || strings.Contains(body, e.tr("cluster.confirm_standalone_from_member")) {
			t.Error("notes of another change")
		}
		c, ok := clusterPendingOf(e, server)
		if !ok || c.Token != token || c.Farm.MemberPasswordPlaintext != clusterSecret || c.From != rpcapi.ServerTypeStandalone ||
			c.Farm.ServerType != rpcapi.ServerTypeFarmMember || c.Farm.Weight != 150 || !slices.Equal(c.Farm.Ports, []uint32{443, 992}) ||
			c.Farm.NumPort != 2 || c.Farm.ControllerName != "ctl.example.it" || c.Farm.ControllerPort != 5555 || c.Farm.PublicIp != "" {
			t.Errorf("change awaiting confirmation: %v %+v", ok, c.Farm.ServerType)
		}
		if n := e.fake.MethodCount("SetFarmSetting"); n != 0 {
			t.Errorf("SetFarmSetting called %d times before the confirmation", n)
		}
	})

	t.Run("to cluster controller", func(t *testing.T) {
		r := clusterPost(server, "role", "controller", "controller_only", "1", "weight", "100")
		token := clusterToken(t, r)
		wantBody(t, r, e.tr("cluster.confirm_controller_hubs"), e.tr("cluster.confirm_not_standalone"), e.tr("cluster.confirm_hub_admins"), "<dd><strong>Cluster Controller</strong></dd>")
		if strings.Contains(r.Body.String(), e.tr("cluster.confirm_member_hubs")) || strings.Contains(r.Body.String(), e.tr("cluster.f_ports")) {
			t.Error("notes or fields of a member")
		}
		// It replaced the change of the session.
		if c, ok := clusterPendingOf(e, server); !ok || c.Token != token || !c.Farm.ControllerOnly || c.Farm.MemberPasswordPlaintext != "" {
			t.Errorf("change awaiting confirmation: %v", ok)
		}
	})

	t.Run("back to standalone server", func(t *testing.T) {
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, Weight: 100})
		r := clusterPost(server, "role", "standalone")
		wantBody(t, r, e.tr("cluster.confirm_standalone_from_controller"))
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmMember, Weight: 100, Ports: []uint32{443},
			ControllerName: "ctl.example.it", ControllerPort: 5555, MemberPasswordPlaintext: clusterSecret})
		r = clusterPost(server, "role", "standalone")
		wantBody(t, r, e.tr("cluster.confirm_standalone_from_member"))
		if strings.Contains(r.Body.String(), e.tr("cluster.confirm_not_standalone")) {
			t.Error("note of a server that leaves Standalone Server")
		}
	})

	t.Run("a member keeps its password", func(t *testing.T) {
		// The server is a member (the subtest before): an empty password is
		// accepted, and the confirmation says which one stays.
		r := clusterPost(server, memberFields("password", "", "ports", "443", "weight", "120")...)
		clusterToken(t, r)
		wantBody(t, r, e.tr("cluster.password_kept"))
		if strings.Contains(r.Body.String(), e.tr("cluster.confirm_member_hubs")) {
			t.Error("a member that stays one is told that it loses its Virtual Hubs")
		}
		// The same values and no password: nothing to change.
		wantRedirect(t, clusterPost(server, memberFields("password", "", "ports", "443")...), clusterPath+"?notice=cluster.unchanged")
		if _, ok := clusterPendingOf(e, server); ok {
			t.Error("an unchanged form awaits confirmation")
		}
		r = server.get(clusterPath + "?notice=cluster.unchanged")
		wantBody(t, r, e.tr("cluster.unchanged"))
		// The same values with a password: a change, the password is new.
		clusterToken(t, clusterPost(server, memberFields("ports", "443")...))
	})

	t.Run("cancel", func(t *testing.T) {
		if _, ok := clusterPendingOf(e, server); !ok {
			t.Fatal("no change awaits confirmation")
		}
		wantRedirect(t, server.post(clusterPath+"/cancel", url.Values{"csrf": {server.sessionCSRF()}}), clusterPath+"?notice=cluster.cancelled")
		if _, ok := clusterPendingOf(e, server); ok {
			t.Error("the cancelled change still awaits confirmation")
		}
		wantBody(t, server.get(clusterPath+"?notice=cluster.cancelled"), e.tr("cluster.cancelled"))
	})

	t.Run("the change goes with its session", func(t *testing.T) {
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeStandalone})
		token := clusterToken(t, clusterPost(server, memberFields()...))
		// Another session cannot confirm it.
		other := e.browser()
		other.mustLogin(adminPassword)
		downloadConfig(t, other)
		if r := clusterApply(other, token); r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), e.tr("cluster.pending_none")) {
			t.Fatalf("another session: code %d\n%s", r.Code, r.Body.String())
		}
		// It expires.
		e.clock.Add(pendingTTL)
		if _, ok := clusterPendingOf(e, server); ok {
			t.Error("the change did not expire")
		}
		token = clusterToken(t, clusterPost(server, memberFields()...))
		// It goes at logout.
		id := server.cookies[SessionCookie]
		server.post("/logout", url.Values{"csrf": {server.sessionCSRF()}})
		if _, ok := e.srv.clusterPending.Get(id); ok {
			t.Error("the change outlived its session")
		}
		_ = token
	})

	_ = hub
	if n := e.fake.MethodCount("SetFarmSetting"); n != 0 {
		t.Errorf("SetFarmSetting called %d times without a confirmation", n)
	}
}

// clusterAudit is the one audit line of a change of the clustering
// configuration.
func clusterAudit(t *testing.T, e *env) string {
	t.Helper()
	lines := configAudit(e, "cluster_setting_changed")
	if len(lines) != 1 {
		t.Fatalf("audit lines: %q", lines)
	}
	return lines[0]
}

func TestClusterApply(t *testing.T) {
	t.Run("needs the downloaded configuration", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		r := clusterPost(server, "role", "controller")
		token := clusterToken(t, r)
		r = clusterApply(server, token)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		// The confirmation again, with the download and the same change.
		wantBody(t, r, e.tr("cluster.need_backup"), `href="/server/config/download"`)
		if clusterToken(t, r) != token {
			t.Error("the change is another")
		}
		if n := e.fake.MethodCount("SetFarmSetting"); n != 0 || e.fake.Restarts() != 0 {
			t.Fatalf("SetFarmSetting called %d times, %d restarts", n, e.fake.Restarts())
		}
		if len(configAudit(e, "cluster_setting_changed")) != 0 {
			t.Error("audit event for a change that was not attempted")
		}
		// The download of another session does not count.
		other := e.browser()
		other.mustLogin(adminPassword)
		downloadConfig(t, other)
		if r := clusterApply(server, token); r.Code != http.StatusConflict {
			t.Fatalf("with the download of another session: code %d", r.Code)
		}
		// With the download, the same confirmation goes through.
		downloadConfig(t, server)
		wantRedirect(t, clusterApply(server, token), clusterPath+"?notice=cluster.outcome.done")
	})

	t.Run("the configuration changed after the download", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		token := clusterToken(t, clusterPost(server, "role", "controller"))
		downloadConfig(t, server)
		e.fake.BumpConfigRevision()
		r := clusterApply(server, token)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cluster.backup_stale"))
		if n := e.fake.MethodCount("SetFarmSetting"); n != 0 {
			t.Fatalf("SetFarmSetting called %d times", n)
		}
		downloadConfig(t, server)
		wantRedirect(t, clusterApply(server, clusterToken(t, r)), clusterPath+"?notice=cluster.outcome.done")
	})

	t.Run("done: cluster controller", func(t *testing.T) {
		e, server, hub := clusterEnv(t)
		wantRedirect(t, clusterChangeTo(t, server, "role", "controller", "controller_only", "1", "weight", "200"),
			clusterPath+"?notice=cluster.outcome.done")
		got := e.fake.FarmSetting()
		if got.ServerType != rpcapi.ServerTypeFarmController || !got.ControllerOnly || got.Weight != 200 {
			t.Errorf("the server has %+v", got)
		}
		if n, rs := e.fake.MethodCount("SetFarmSetting"), e.fake.Restarts(); n != 1 || rs != 1 {
			t.Errorf("SetFarmSetting called %d times, %d restarts", n, rs)
		}
		line := clusterAudit(t, e)
		for _, want := range []string{`"detail":"standalone-\u003econtroller"`, `"result":"done"`, `"method":"SetFarmSetting"`, `"role":"server_admin"`} {
			if !strings.Contains(line, want) && !strings.Contains(line, strings.ReplaceAll(want, `\u003e`, ">")) {
				t.Errorf("audit line lacks %s: %s", want, line)
			}
		}
		r := server.get(clusterPath + "?notice=cluster.outcome.done")
		wantBody(t, r, e.tr("cluster.outcome.done"), "<strong>Cluster Controller</strong>")
		// The change is consumed: the confirmation does not go twice.
		if _, ok := clusterPendingOf(e, server); ok {
			t.Error("the applied change still awaits confirmation")
		}
		// The Virtual Hub Administrators are signed out (design, decision 3),
		// the server administrator is not.
		if sessionLive(e, hub) || !sessionLive(e, server) {
			t.Errorf("sessions: hub %v server %v", sessionLive(e, hub), sessionLive(e, server))
		}
		// The downloaded copy is not of the configuration of the server any
		// more: another change needs another download.
		token := clusterToken(t, clusterPost(server, "role", "standalone"))
		if r := clusterApply(server, token); r.Code != http.StatusConflict {
			t.Fatalf("second change without a download: code %d", r.Code)
		}
	})

	t.Run("done: cluster member server", func(t *testing.T) {
		e, server, hub := clusterEnv(t)
		wantRedirect(t, clusterChangeTo(t, server, memberFields("public_ip", "198.51.100.7")...),
			clusterStatusPath+"?notice=cluster.outcome.done")
		got := e.fake.FarmSetting()
		if got.ServerType != rpcapi.ServerTypeFarmMember || got.ControllerName != "ctl.example.it" || got.ControllerPort != 5555 ||
			!slices.Equal(got.Ports, []uint32{443, 992}) || got.PublicIp != "198.51.100.7" || got.MemberPasswordPlaintext != clusterSecret || got.Weight != 100 {
			t.Errorf("the server has %+v", got.ServerType)
		}
		if len(e.fake.Hubs()) != 0 {
			t.Errorf("the member has Virtual Hubs: %v", fakeHubNames(e))
		}
		line := clusterAudit(t, e)
		if !strings.Contains(line, `controller=ctl.example.it:5555`) || !strings.Contains(line, `member`) || !strings.Contains(line, `"result":"done"`) {
			t.Errorf("audit line: %s", line)
		}
		if strings.Contains(e.audit.String(), clusterSecret) {
			t.Error("the password is in the log")
		}
		// The Virtual Hub Administrator is signed out, the server
		// administrator is not.
		if sessionLive(e, hub) || !sessionLive(e, server) {
			t.Errorf("sessions: hub %v server %v", sessionLive(e, hub), sessionLive(e, server))
		}
		r := server.get(clusterStatusPath + "?notice=cluster.outcome.done")
		wantBody(t, r, e.tr("cluster.outcome.done"), `id="cluster-online"`, "<code><bdi>ctl.example.it</bdi></code>")
	})

	t.Run("replayed and foreign confirmations", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		r := clusterPost(server, "role", "controller")
		token := clusterToken(t, r)
		downloadConfig(t, server)
		for _, form := range []url.Values{
			{"csrf": {server.sessionCSRF()}, "change": {"not-the-token"}},
			{"csrf": {server.sessionCSRF()}, "change": {token, token}},
		} {
			code := http.StatusConflict
			if len(form["change"]) > 1 {
				code = http.StatusBadRequest
			}
			if r := server.post(clusterPath+"/apply", form); r.Code != code {
				t.Errorf("%v: code %d", form["change"], r.Code)
			}
		}
		if r := server.post(clusterPath+"/apply", url.Values{"csrf": {server.sessionCSRF()}}); r.Code != http.StatusBadRequest {
			t.Errorf("no token: code %d", r.Code)
		}
		if n := e.fake.MethodCount("SetFarmSetting"); n != 0 {
			t.Fatalf("SetFarmSetting called %d times", n)
		}
		wantRedirect(t, clusterApply(server, token), clusterPath+"?notice=cluster.outcome.done")
		r = clusterApply(server, token)
		if r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), e.tr("cluster.pending_none")) {
			t.Fatalf("replay: code %d\n%s", r.Code, r.Body.String())
		}
		if n := e.fake.MethodCount("SetFarmSetting"); n != 1 {
			t.Errorf("SetFarmSetting called %d times", n)
		}
	})

	t.Run("unchanged: the server has it already", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		token := clusterToken(t, clusterPost(server, "role", "controller"))
		// Someone else made it a controller meanwhile, with the same values.
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, Weight: 100})
		downloadConfig(t, server)
		wantRedirect(t, clusterApply(server, token), clusterPath+"?notice=cluster.unchanged")
		if n, rs := e.fake.MethodCount("SetFarmSetting"), e.fake.Restarts(); n != 0 || rs != 0 {
			t.Errorf("SetFarmSetting called %d times, %d restarts", n, rs)
		}
		if line := clusterAudit(t, e); !strings.Contains(line, `"result":"unchanged"`) {
			t.Errorf("audit line: %s", line)
		}
	})

	t.Run("not applied: the server answers and changes nothing", func(t *testing.T) {
		e, server, hub := clusterEnv(t)
		fastRestart(e, 200*time.Millisecond)
		// SiSetServerType leaves in silence: an answer without an error, no
		// restart, the role of before.
		e.fake.ReplyOnce("SetFarmSetting", rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmMember})
		wantRedirect(t, clusterChangeTo(t, server, memberFields()...), clusterPath+"?notice=cluster.outcome.not_applied")
		if got := e.fake.FarmSetting().ServerType; got != rpcapi.ServerTypeStandalone {
			t.Errorf("the role of the server is %d", got)
		}
		if line := clusterAudit(t, e); !strings.Contains(line, `"result":"not_applied"`) {
			t.Errorf("audit line: %s", line)
		}
		r := server.get(clusterPath + "?notice=cluster.outcome.not_applied")
		wantBody(t, r, e.tr("cluster.outcome.not_applied"), "<strong>Standalone Server</strong>")
		if !strings.Contains(r.Body.String(), `class="alert warn"`) {
			t.Error("the notice does not warn")
		}
		if !sessionLive(e, hub) {
			t.Error("the Virtual Hub Administrator was signed out for a change that was not applied")
		}
		if _, ok := clusterPendingOf(e, server); ok {
			t.Error("the change still awaits confirmation")
		}
	})

	t.Run("unverified: the server does not come back", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		fastRestart(e, 200*time.Millisecond)
		e.fake.StopAfter("SetFarmSetting")
		r := clusterChangeTo(t, server, "role", "controller")
		e.fake.Start()
		wantRedirect(t, r, clusterPath+"?notice=cluster.outcome.unverified")
		if line := clusterAudit(t, e); !strings.Contains(line, `"result":"unverified"`) {
			t.Errorf("audit line: %s", line)
		}
		if n := e.fake.MethodCount("SetFarmSetting"); n != 1 {
			t.Errorf("SetFarmSetting sent %d times: an uncertain write is not repeated", n)
		}
		e.srv.ProbeOnce(context.Background())
		wantBody(t, server.get(clusterPath+"?notice=cluster.outcome.unverified"), e.tr("cluster.outcome.unverified"))
	})

	t.Run("failed: the server refuses", func(t *testing.T) {
		e, server, hub := clusterEnv(t)
		e.fake.RefuseOnce("SetFarmSetting", 33)
		r := clusterChangeTo(t, server, memberFields()...)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cluster.outcome.failed"), e.tr("error.api", 33))
		if strings.Contains(r.Body.String(), clusterSecret) {
			t.Error("the error page shows the password")
		}
		if got := e.fake.FarmSetting().ServerType; got != rpcapi.ServerTypeStandalone || e.fake.Restarts() != 0 {
			t.Errorf("the role of the server is %d, %d restarts", got, e.fake.Restarts())
		}
		if line := clusterAudit(t, e); !strings.Contains(line, `"result":"failed"`) {
			t.Errorf("audit line: %s", line)
		}
		if !sessionLive(e, hub) || !sessionLive(e, server) {
			t.Error("a session was closed for a refused change")
		}
		if _, ok := clusterPendingOf(e, server); ok {
			t.Error("the refused change, with its password, is still kept")
		}
	})

	t.Run("no clustering by the time of the confirmation", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		token := clusterToken(t, clusterPost(server, "role", "controller"))
		downloadConfig(t, server)
		e.fake.SetCaps("b_support_cluster", 0)
		r := clusterApply(server, token)
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("cluster.outcome.failed"), e.tr("error.api", 33))
	})
}

// The password of the Cluster Controller is in no page, no redirect and no
// log, whatever becomes of the form.
func TestClusterNoSecrets(t *testing.T) {
	fake := rpctest.New(t)
	dir := t.TempDir()
	pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
	if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
		t.Fatal(err)
	}
	e := newEnvLevel(t, fake, pins, dir, slog.LevelDebug)
	e.writeAdminIP("127.0.0.1/32\n")
	e.srv.ProbeOnce(context.Background())
	fastRestart(e, 300*time.Millisecond)
	b := e.browser()
	wantRedirect(t, b.postSetup(e.setupToken(), adminPassword, adminPassword), "/dashboard")

	var answers []*httptest.ResponseRecorder
	add := func(r *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		answers = append(answers, r)
		return r
	}
	add(b.get(clusterPath))
	add(clusterPost(b, memberFields("ports", "")...))            // a field error
	add(clusterPost(b, memberFields("controller_port", "0")...)) // another
	token := clusterToken(t, add(clusterPost(b, memberFields()...)))
	add(clusterApply(b, token)) // no download yet
	add(b.get("/server/config/download"))
	fake.RefuseOnce("SetFarmSetting", 12)
	add(clusterApply(b, token)) // refused
	token = clusterToken(t, add(clusterPost(b, memberFields()...)))
	downloadConfig(t, b)
	fake.ReplyOnce("SetFarmSetting", rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmMember, MemberPasswordPlaintext: clusterSecret})
	add(clusterApply(b, token)) // not applied: the reply echoes the password
	token = clusterToken(t, add(clusterPost(b, memberFields()...)))
	downloadConfig(t, b)
	add(clusterApply(b, token)) // done
	if got := fake.FarmSetting(); got.ServerType != rpcapi.ServerTypeFarmMember || got.MemberPasswordPlaintext != clusterSecret {
		t.Fatalf("the server did not get the password: role %d", got.ServerType)
	}
	add(b.get(clusterStatusPath + "?notice=cluster.outcome.done"))
	add(b.get(clusterPath))
	add(b.get("/server/config"))
	// A member that changes its weight keeps its password, and one that types
	// it again sends it again.
	token = clusterToken(t, add(clusterPost(b, memberFields("weight", "300")...)))
	downloadConfig(t, b)
	add(clusterApply(b, token))
	add(b.get(clusterPath))

	for i, r := range answers {
		if strings.Contains(r.Body.String(), clusterSecret) {
			t.Errorf("answer %d (code %d) shows the password:\n%s", i, r.Code, r.Body.String())
		}
		for name, vals := range r.Header() {
			if strings.Contains(strings.Join(vals, " "), clusterSecret) {
				t.Errorf("answer %d: header %s holds the password", i, name)
			}
		}
	}
	log := e.audit.String()
	if strings.Contains(log, clusterSecret) {
		t.Error("the log holds the password")
	}
	if !strings.Contains(log, `"action":"cluster_setting_changed"`) || !strings.Contains(log, "rpc call") {
		t.Fatalf("the log lacks the audit event or the RPC trace:\n%s", log)
	}
	// The change awaiting confirmation is gone with its password.
	if _, ok := clusterPendingOf(e, b); ok {
		t.Error("a change still awaits confirmation")
	}
}

func TestClusterStatus(t *testing.T) {
	t.Run("standalone server", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		r := server.get(clusterStatusPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, `id="cluster-standalone"`, e.tr("cluster.standalone_status"), `<a href="/server/cluster">Clustering Configuration</a>`,
			`href="/server/cluster/status" aria-current="page">Clustering Status`, `id="cluster-refresh" href="/server/cluster/status"`)
		// The menu item stays current on the second tab.
		if !strings.Contains(r.Body.String(), `<a href="/server/cluster" aria-current="true"><svg`) {
			t.Error("menu item not current on the Clustering Status tab")
		}
		for _, m := range []string{"EnumFarmMember", "GetFarmConnectionStatus", "GetFarmInfo"} {
			if n := e.fake.MethodCount(m); n != 0 {
				t.Errorf("%s called %d times on a Standalone Server", m, n)
			}
		}
	})

	member := rpctest.FakeFarmMember{Hostname: "m1.example.it", IP: "192.0.2.21", ConnectedTime: time.Date(2026, 12, 30, 8, 15, 0, 0, time.UTC),
		Point: 4321, Weight: 150, Ports: []uint32{443, 8443}, Sessions: 7, TCPConnections: 21, ClientLicenses: 5, BridgeLicenses: 2,
		Hubs: []rpcapi.FarmHub{{HubName: "STAT"}, {HubName: "DYN", DynamicHub: true}}}

	t.Run("cluster controller: members with one Id", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, Weight: 100})
		e.fake.SetFarmMembers(member)
		r := server.get(clusterStatusPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		table := regexp.MustCompile(`(?s)<section class="card" id="cluster-members">.*?</section>`).FindString(body)
		if strings.Count(table, "<tr><td>") != 2 {
			t.Fatalf("rows:\n%s", table)
		}
		for _, want := range []string{"Host Name", "Connection Started at", "Point", "Number of Sessions", "Number of TCP Connections",
			"Number of Operating Hubs", "Using Client Connection Licenses", "Using Bridge Connection Licenses",
			">Controller</td>", ">Member</td>", "<bdi>m1.example.it</bdi>", "192.0.2.21", "2026-12-30", "08:15:00 UTC",
			`<td class="num">4321</td><td class="num">7</td><td class="num">21</td><td class="num">2</td><td class="num">5</td><td class="num">2</td>`} {
			if !strings.Contains(table, want) {
				t.Errorf("list lacks %q:\n%s", want, table)
			}
		}
		// Real servers give every member the same Id: only the first row,
		// the one GetFarmInfo answers with, has a page.
		id := e.fake.FarmMemberID(0)
		if id != e.fake.FarmMemberID(1) {
			t.Fatal("the fake gives the members distinct Ids by default")
		}
		if strings.Count(table, `<a href="`) != 1 || !strings.Contains(table, `<a href="`+clusterMemberURL(id)+`"><strong><bdi>fake-vpnserver</bdi>`) {
			t.Errorf("links:\n%s", table)
		}
		if strings.Contains(table, `<bdi>m1.example.it</bdi></strong></a>`) {
			t.Error("the member links to a page that is the controller's")
		}
		wantBody(t, r, `id="cluster-same-id"`, e.tr("cluster.same_id_note"))
		// The page of the first row is the controller's.
		r = server.get(clusterMemberURL(id))
		if r.Code != http.StatusOK {
			t.Fatalf("member: code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, "<h1><bdi>fake-vpnserver</bdi></h1>", "<dd>Cluster Controller</dd>")
	})

	t.Run("cluster controller: members with their own Id", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, Weight: 100})
		e.fake.SetFarmDistinctIDs(true)
		m := member
		m.Cert = e.fake.Cert().Raw
		e.fake.SetFarmMembers(m)
		r := server.get(clusterStatusPath)
		body := r.Body.String()
		id := e.fake.FarmMemberID(1)
		if strings.Contains(body, `id="cluster-same-id"`) || strings.Count(body, `<a href="`+clusterMemberPath+`?id=`) != 2 ||
			!strings.Contains(body, `<a href="`+clusterMemberURL(id)+`"><strong><bdi>m1.example.it</bdi></strong></a>`) {
			t.Fatalf("list:\n%s", body)
		}

		r = server.get(clusterMemberURL(id))
		if r.Code != http.StatusOK {
			t.Fatalf("member: code %d\n%s", r.Code, r.Body.String())
		}
		for _, want := range []string{"<h1><bdi>m1.example.it</bdi></h1>", "<dd>Cluster Member Server</dd>", "2026-12-30 08:15:00 UTC",
			`<span class="mono">192.0.2.21</span>`, "<dd>4321</dd>", "<dd>150</dd>", "<dd>443, 8443</dd>", "<dd>7</dd>", "<dd>21</dd>",
			"<bdi>STAT</bdi></strong></td><td>" + e.tr("hubs.type_static"), "<bdi>DYN</bdi></strong></td><td>" + e.tr("hubs.type_dynamic"),
			`<dd class="fp">` + rpc.Fingerprint(m.Cert) + `</dd>`,
			`id="cluster-cert-download" href="/server/cluster/member/cert?id=`,
			`<a href="/server/cluster/status">` + e.tr("nav.cluster") + `</a>`} {
			if !strings.Contains(r.Body.String(), want) {
				t.Errorf("member page lacks %q\n%s", want, r.Body.String())
			}
		}

		// The certificate, in PEM.
		r = server.get(clusterMemberPath + "/cert?id=" + strings.TrimPrefix(clusterMemberURL(id), clusterMemberPath+"?id="))
		if r.Code != http.StatusOK || r.Header().Get("Content-Type") != "application/x-pem-file" ||
			r.Header().Get("Content-Disposition") != `attachment; filename="cluster-member.pem"` || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("certificate: code %d headers %v", r.Code, r.Header())
		}
		if block, rest := pem.Decode(r.Body.Bytes()); block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || string(block.Bytes) != string(m.Cert) {
			t.Error("the certificate downloaded is another")
		}

		// A member that left: back to the list, which says so.
		wantRedirect(t, server.get(clusterMemberPath+"?id=4242"), clusterStatusPath+"?notice=cluster.member_gone")
		wantRedirect(t, server.get(clusterMemberPath+"/cert?id=4242"), clusterStatusPath+"?notice=cluster.member_gone")
		r = server.get(clusterStatusPath + "?notice=cluster.member_gone")
		wantBody(t, r, e.tr("cluster.member_gone"), `id="cluster-refresh" href="/server/cluster/status"`)

		// An id that is not one.
		for _, q := range []string{"", "?id=", "?id=abc", "?id=-1", "?id=4294967296", "?id=1&id=2", "?id=007"} {
			if r := server.get(clusterMemberPath + q); r.Code != http.StatusBadRequest {
				t.Errorf("%q: code %d", q, r.Code)
			}
		}

		// The controller, whose row has no certificate of a member but its
		// own, and the Hubs it hosts.
		r = server.get(clusterMemberURL(e.fake.FarmMemberID(0)))
		wantBody(t, r, "<dd>Cluster Controller</dd>", `<span class="mono">127.0.0.1</span>`)
	})

	t.Run("cluster controller that is one no more", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		// A link of the list, followed after the server left the cluster.
		wantRedirect(t, server.get(clusterMemberPath+"?id=1751925682"), clusterStatusPath)
		wantBody(t, server.get(clusterStatusPath), e.tr("cluster.standalone_status"))
	})

	t.Run("cluster member server", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmMember, Weight: 100, Ports: []uint32{443},
			ControllerName: "ctl.example.it", ControllerPort: 5555, MemberPasswordPlaintext: clusterSecret})
		r := server.get(clusterStatusPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		for _, want := range []string{"Connection to Cluster Controller Status", `<span class="pill ok" id="cluster-online">Online</span>`,
			"<code><bdi>ctl.example.it</bdi></code>", "Controller IP Address", `<span class="mono">192.0.2.10</span>`, "Controller TCP/IP Port", "<dd>5555</dd>",
			"First Connection Established at", "Current Connection Established at", "Number of Connection Attempts",
			"Number of Successful Connections", "Number of Failed Connections"} {
			if !strings.Contains(body, want) {
				t.Errorf("page lacks %q", want)
			}
		}
		if strings.Contains(body, `id="cluster-last-error"`) || strings.Contains(body, clusterSecret) {
			t.Error("last error while Online, or the password")
		}
		if n := e.fake.MethodCount("EnumFarmMember"); n != 0 {
			t.Errorf("EnumFarmMember called %d times on a member", n)
		}

		// Offline: the wrong password.
		never := rpcapi.Time{Time: time.Unix(32400, 0).UTC()}
		e.fake.SetFarmConnectionStatus(rpcapi.FarmConnectionStatus{Ip: "0.0.0.0", Online: false, LastError: 12,
			StartedTime: rpcapi.Time{Time: time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)}, FirstConnectedTime: never, CurrentConnectedTime: never,
			NumTry: 14, NumFailed: 13})
		r = server.get(clusterStatusPath)
		body = r.Body.String()
		for _, want := range []string{`<span class="pill danger" id="cluster-offline">Offline</span>`,
			softetherErrorText("en", 12), e.tr("cluster.error_code", 12), "(Not Connected)", "2026-12-31 09:00:00 UTC", "<dd>14</dd>", "<dd>13</dd>",
			"<code><bdi>ctl.example.it</bdi></code>"} {
			if !strings.Contains(body, want) {
				t.Errorf("offline page lacks %q\n%s", want, body)
			}
		}
		if strings.Contains(body, "1970") || strings.Contains(body, "0.0.0.0") {
			t.Error("the page shows the times or the address of a connection that is not there")
		}
		if softetherErrorText("en", 12) == "" {
			t.Fatal("no text for error 12")
		}
	})

	t.Run("a read that fails", func(t *testing.T) {
		e, server, _ := clusterEnv(t)
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, Weight: 100})
		e.fake.RefuseOnce("EnumFarmMember", 52)
		if r := server.get(clusterStatusPath); r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
	})
}

// On a Cluster Member Server every page of a Virtual Hub says where the
// Virtual Hubs are managed, in place of the 502 the refusal of GetHub would
// make.
func TestHubPagesOnClusterMember(t *testing.T) {
	e, server, hub := clusterEnv(t)
	e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmMember, Weight: 100, Ports: []uint32{443},
		ControllerName: "ctl.example.it", ControllerPort: 5555, MemberPasswordPlaintext: clusterSecret})

	t.Run("server administrator", func(t *testing.T) {
		// The pages that check their own parameters before they read the
		// Hub get the ones their links carry.
		queries := map[string]url.Values{
			"/hub/certs/crl/edit": {"key": {"1"}, "token": {strings.Repeat("a", 64)}},
			"/hub/certs/create":   {},
			"/hub/access/rule":    {"new": {"4"}},
			"/hub/access/ip/rule": {"new": {"1"}},
		}
		// Two routes never read the Hub from the server: the search of the
		// pickers answers JSON to the pages above, which a member does not
		// show, and the download serves a file the panel itself keeps.
		skip := []string{"/hub/pick", "/hub/certs/create/download"}
		var pages int
		for _, p := range e.srv.routes {
			method, path, _ := strings.Cut(p, " ")
			if method != http.MethodGet || !strings.HasPrefix(path, "/hub/") || slices.Contains(skip, path) {
				continue
			}
			pages++
			q, ok := queries[path]
			if !ok {
				q = url.Values{"name": {"x"}, "key": {"1"}, "id": {"1"}, "user": {"x"}, "group": {"x"}, "file": {"x"}, "server": {"x"}, "offset": {"0"}}
			}
			q.Set("hub", "HQ")
			r := server.get(path + "?" + q.Encode())
			if r.Code != http.StatusConflict {
				t.Errorf("%s: code %d\n%s", path, r.Code, r.Body.String())
				continue
			}
			body := r.Body.String()
			if !strings.Contains(body, `id="hub-member"`) || !strings.Contains(body, "<code><bdi>ctl.example.it:5555</bdi></code>") ||
				!strings.Contains(body, `<a class="btn" href="/server/cluster/status">Clustering Status</a>`) {
				t.Errorf("%s: not the page of a Cluster Member Server\n%s", path, body)
			}
			// No menu group of a Hub that cannot be managed here.
			if strings.Contains(body, `href="/hub/users?hub=HQ"`) || strings.Contains(body, clusterSecret) {
				t.Errorf("%s: menu of the Hub, or the password", path)
			}
		}
		if pages < 30 {
			t.Fatalf("only %d pages of a Virtual Hub were tried", pages)
		}
		// A Hub that does not exist gets the same answer: the member does
		// not look at the name.
		if r := server.get("/hub/status?hub=NOPE"); r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), `id="hub-member"`) {
			t.Errorf("unknown Hub: code %d", r.Code)
		}
		wantBody(t, server.get("/hub/status?hub=HQ"), e.tr("hubmember.title"), e.tr("hubmember.why"))
		// The list of the Virtual Hubs says it too, as before.
		wantBody(t, server.get("/hubs"), e.tr("hubs.member"))
	})

	t.Run("the address of the controller cannot be read", func(t *testing.T) {
		e.fake.RefuseOnce("GetFarmSetting", 52)
		r := server.get("/hub/status?hub=HQ")
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hubmember.body"))
	})

	t.Run("virtual hub administrator", func(t *testing.T) {
		// The session opened before the server became a member: the server
		// refuses its password, and the session ends.
		r := hub.get("/hub/status")
		wantRedirect(t, r, "/login?notice="+noticeSessionExpired)
		if sessionLive(e, hub) {
			t.Error("the session of the Virtual Hub Administrator is still open")
		}
		// The login is refused by the server like a wrong password; the form
		// says why, without the address of the controller.
		r = hub.hubLogin("HQ", hubPassword)
		if r.Code != http.StatusOK {
			t.Fatalf("login: code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("login.failed"), `<span class="err" id="hub-e">`+e.tr("login.hub_member")+`</span>`)
		if strings.Contains(r.Body.String(), "ctl.example.it") || strings.Contains(r.Body.String(), e.tr("login.hub_nopassword")) {
			t.Error("the login form names the controller, or blames the password of the Hub")
		}
	})

	t.Run("the login form forgets the role with the server", func(t *testing.T) {
		// Back to Standalone Server: once a page of the server administrator
		// has read the role, a refused login is a wrong password again.
		e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeStandalone})
		if r := server.get("/dashboard"); r.Code != http.StatusOK {
			t.Fatalf("dashboard: code %d", r.Code)
		}
		r := hub.hubLogin("HQ", "not the password")
		wantBody(t, r, e.tr("login.hub_nopassword"))
		if strings.Contains(r.Body.String(), e.tr("login.hub_member")) {
			t.Error("the login form still says Cluster Member Server")
		}
	})
}

// The dashboard, where the server administrator lands, is enough for the
// login form to know a Cluster Member Server.
func TestLoginOnClusterMemberAfterDashboard(t *testing.T) {
	e := hubAdminEnv(t)
	e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmMember, Weight: 100, Ports: []uint32{443},
		ControllerName: "ctl.example.it", ControllerPort: 5555, MemberPasswordPlaintext: clusterSecret})
	hub := e.browser()
	// Nobody has read the role yet: the usual note.
	wantBody(t, hub.hubLogin("HQ", hubPassword), e.tr("login.hub_nopassword"))
	server := e.browser()
	server.mustLogin(adminPassword)
	if r := server.get("/dashboard"); r.Code != http.StatusOK {
		t.Fatalf("dashboard: code %d", r.Code)
	}
	wantBody(t, hub.hubLogin("HQ", hubPassword), e.tr("login.hub_member"))
}

// On a Cluster Controller the General tab of a Virtual Hub shows its type,
// which cannot be changed; on a Standalone Server it shows none.
func TestHubPropertiesClusterType(t *testing.T) {
	e, server, hub := clusterEnv(t)
	r := server.get("/hub/properties?hub=HQ")
	if strings.Contains(r.Body.String(), `id="hub-type"`) {
		t.Error("type of the Hub on a Standalone Server")
	}
	e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, Weight: 100})
	for _, c := range []struct {
		t          rpcapi.HubType
		name, desc string
	}{
		{rpcapi.HubTypeFarmStatic, "hub.type_static", "hub.type_static_desc"},
		{rpcapi.HubTypeFarmDynamic, "hub.type_dynamic", "hub.type_dynamic_desc"},
	} {
		e.fake.SetHubType("HQ", c.t)
		for _, b := range []*browser{server, hub} {
			r := b.get("/hub/properties?hub=HQ")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			box := regexp.MustCompile(`(?s)<dl class="kv" id="hub-type">.*?</dl>`).FindString(r.Body.String())
			if !strings.Contains(box, "<strong>"+e.tr(c.name)+"</strong>") || !strings.Contains(box, e.tr(c.desc)) || !strings.Contains(box, e.tr("hub.type_fixed")) {
				t.Errorf("type %d:\n%s", c.t, box)
			}
			if strings.Contains(r.Body.String(), `name="type"`) {
				t.Error("the tab offers to change the type")
			}
		}
	}
	// Saving the settings sends the type the Hub has.
	f := url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "max_sessions": {"5"}}
	server.post("/hub/settings", f)
	if got := lastSetHub(t, e); got.HubType != rpcapi.HubTypeFarmDynamic {
		t.Errorf("SetHub sent type %d", got.HubType)
	}
}

// A function the server refuses as not supported is explained by the edition
// on a Standalone Server; in a cluster, where the server refuses with the
// same code what only a Standalone Server has, the page names the cluster
// too, once the panel has read the role.
func TestNotSupportedInCluster(t *testing.T) {
	e, server, _ := clusterEnv(t)
	refused := func() *httptest.ResponseRecorder {
		t.Helper()
		e.fake.RefuseOnce("GetIPsecServices", 33)
		r := server.get("/server/protocols")
		if r.Code != http.StatusNotImplemented {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		return r
	}
	wantBody(t, refused(), e.tr("error.not_supported", "GetIPsecServices"))
	e.fake.SetFarmSetting(rpcapi.Farm{ServerType: rpcapi.ServerTypeFarmController, Weight: 100})
	if r := server.get("/dashboard"); r.Code != http.StatusOK {
		t.Fatalf("dashboard: code %d", r.Code)
	}
	r := refused()
	wantBody(t, r, e.tr("error.not_supported_cluster", "GetIPsecServices"))
	if strings.Contains(r.Body.String(), e.tr("error.not_supported", "GetIPsecServices")) {
		t.Error("both explanations")
	}
}
