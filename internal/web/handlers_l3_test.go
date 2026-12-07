// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// l3RowOf is the table row that shows the name in a <bdi>, or "".
func l3RowOf(body, name string) string {
	for _, r := range tableRows(body) {
		if strings.Contains(r, "<bdi>"+html.EscapeString(name)+"</bdi>") {
			return r
		}
	}
	return ""
}

func TestL3Nav(t *testing.T) {
	_, b := listenerBrowser(t)
	r := b.get("/l3switches")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	side := regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(r.Body.String())
	group := regexp.MustCompile(`(?s)<div class="nav-group"><h2>Virtual network</h2>.*?</div>`).FindString(side)
	item := regexp.MustCompile(`<a href="/l3switches"[^>]*>`).FindString(group)
	if !strings.Contains(item, `aria-current="page"`) {
		t.Errorf("menu item %q", item)
	}
	if strings.Index(group, `href="/bridges"`) > strings.Index(group, `href="/l3switches"`) {
		t.Error("the Virtual Layer 3 Switch item is not after the Local Bridge one")
	}
	for p, want := range map[string]string{
		"/l3switches": "/l3switches", "/l3switches/status": "/l3switches", "/l3switches/new": "/l3switches/new",
		"/l3switches/interfaces/add": "/l3switches",
	} {
		if got := backPath(p); got != want {
			t.Errorf("backPath(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestL3List(t *testing.T) {
	for _, lang := range []string{"en", "it"} {
		t.Run(lang, func(t *testing.T) {
			e, b := listenerBrowser(t)
			b.cookies[LangCookie] = lang
			seedLab(t, e) // LAB is offline
			e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "beta"})
			e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "Gamma", Active: true,
				Ifs: []rpctest.FakeL3If{
					{Hub: "DEFAULT", IP: "10.2.0.1", Mask: "255.255.255.0"},
					{Hub: "LAB", IP: "10.3.0.1", Mask: "255.255.255.0"},
				},
				Routes: []rpctest.FakeL3Route{{Network: "10.9.0.0", Mask: "255.255.0.0", Gateway: "10.2.0.254", Metric: 1}},
			})
			e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "alpha", Active: true,
				Ifs: []rpctest.FakeL3If{{Hub: "DEFAULT", IP: "10.1.0.1", Mask: "255.255.255.0"}},
				Routes: []rpctest.FakeL3Route{
					{Network: "10.8.0.0", Mask: "255.255.0.0", Gateway: "10.1.0.254", Metric: 1},
					{Network: "0.0.0.0", Mask: "0.0.0.0", Gateway: "10.1.0.254", Metric: 1},
				},
			})
			before := e.fake.MethodCount("EnumL3If")
			r := b.get("/l3switches")
			if r.Code != 200 {
				t.Fatal(r.Code)
			}
			body := r.Body.String()
			if strings.Contains(body, "!l3.") || strings.Contains(body, "!nav.") {
				t.Errorf("a catalog key is missing\n%s", body)
			}
			// EnumL3If only for the switch that is started but not running.
			if n := e.fake.MethodCount("EnumL3If") - before; n != 1 {
				t.Errorf("EnumL3If called %d times, want 1", n)
			}
			cases := []struct {
				name, state, ifs, routes string
			}{
				{"alpha", "l3.state_running", "1", "2"},
				{"beta", "l3.state_stopped", "0", "0"},
				{"Gamma", "l3.state_error", "2", "1"},
			}
			last := -1
			for _, c := range cases {
				row := l3RowOf(body, c.name)
				if row == "" {
					t.Fatalf("no row for %s\n%s", c.name, body)
				}
				if pill := ">" + e.trLang(lang, c.state) + "<"; !strings.Contains(row, pill) {
					t.Errorf("%s: no %s in\n%s", c.name, pill, row)
				}
				if want := `<td class="num">` + c.ifs + `</td><td class="num">` + c.routes + `</td>`; !strings.Contains(row, want) {
					t.Errorf("%s: no counts %s in\n%s", c.name, want, row)
				}
				if !strings.Contains(row, `href="/l3switches/status?name=`+c.name+`"`) {
					t.Errorf("%s: no link to the Status tab in\n%s", c.name, row)
				}
				if !strings.Contains(row, `action="/l3switches/delete"`) || !strings.Contains(row, `name="name" value="`+c.name+`"`) {
					t.Errorf("%s: no delete form in\n%s", c.name, row)
				}
				if i := strings.Index(body, row); i < last {
					t.Errorf("%s is out of order", c.name)
				} else {
					last = i
				}
			}
			if n := len(tableRows(body)); n != len(cases) {
				t.Errorf("%d rows, want %d", n, len(cases))
			}
			// The switch that does not run names the offline Hub and what to do.
			gamma := l3RowOf(body, "Gamma")
			if !strings.Contains(gamma, "<bdi>LAB</bdi>") || strings.Contains(gamma, "<bdi>DEFAULT</bdi>") {
				t.Errorf("Gamma does not name LAB alone\n%s", gamma)
			}
			if !strings.Contains(gamma, html.EscapeString(e.trLang(lang, "l3.hub_offline"))) {
				t.Errorf("Gamma: no Hub state\n%s", gamma)
			}
			// Start for a stopped switch, disabled without interfaces, with the reason.
			beta := l3RowOf(body, "beta")
			start := regexp.MustCompile(`(?s)<form method="post" action="/l3switches/start">.*?</form>`).FindString(beta)
			if start == "" || !strings.Contains(start, " disabled") {
				t.Errorf("beta: Start is not disabled\n%s", beta)
			}
			if !strings.Contains(beta, html.EscapeString(e.trLang(lang, "l3.state_no_interfaces"))) {
				t.Errorf("beta: no reason for the disabled Start\n%s", beta)
			}
			for _, name := range []string{"alpha", "Gamma"} {
				row := l3RowOf(body, name)
				if strings.Contains(row, `action="/l3switches/start"`) || !strings.Contains(row, `action="/l3switches/stop"`) {
					t.Errorf("%s: a started switch offers Stop, not Start\n%s", name, row)
				}
			}
			// The tabs: the list is current, the creation form the other one.
			if tag := tabTag(body, "/l3switches"); !strings.Contains(tag, `aria-current="page"`) {
				t.Errorf("list tab: %q", tag)
			}
			if tag := tabTag(body, "/l3switches/new"); tag == "" || strings.Contains(tag, "aria-current") {
				t.Errorf("new tab: %q", tag)
			}
			if !strings.Contains(body, `<div class="table-wrap"><table class="data">`) || !strings.Contains(body, `class="act-end"`) {
				t.Error("no table wrapper or actions column")
			}
			seen := map[string]string{}
			for _, k := range []string{"state_stopped", "state_running", "state_error", "hub_online", "hub_offline", "hub_missing", "hub_dynamic"} {
				txt := e.trLang(lang, "l3."+k)
				if prev, ok := seen[txt]; ok {
					t.Errorf("%s and %s read the same: %q", prev, k, txt)
				}
				seen[txt] = k
			}
		})
	}
}

func TestL3StatusHubStates(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.SetHubs("DEFAULT", "H2")
	seedLab(t, e)
	seedDynamicHub(t, e, "CLUSTER")
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{
		{Hub: "H2", IP: "10.1.0.1", Mask: "255.255.255.0"},
		{Hub: "LAB", IP: "10.2.0.1", Mask: "255.255.255.0"},
		{Hub: "GHOST", IP: "10.3.0.1", Mask: "255.255.255.0"},
		{Hub: "CLUSTER", IP: "10.4.0.1", Mask: "255.255.255.0"},
		{Hub: "default", IP: "10.5.0.1", Mask: "255.255.255.0"},
		{Hub: "", IP: "10.6.0.1", Mask: "255.255.255.0"},
	}})
	r := b.get("/l3switches/status?name=core")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	if strings.Contains(body, "!l3.") {
		t.Errorf("a catalog key is missing\n%s", body)
	}
	wantBody(t, r, e.tr("l3.state_error"), e.tr("l3.tab_status"), e.tr("l3.tab_interfaces"), e.tr("l3.tab_routes"))
	if tag := tabTag(body, "/l3switches/status?name=core"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("status tab: %q", tag)
	}
	// The interface table, one row per interface, with the state of its Hub.
	ifs := regexp.MustCompile(`(?s)<table class="data"><caption class="sr-only">` + regexp.QuoteMeta(e.tr("l3.ifs_title")) + `</caption>.*?</table>`).FindString(body)
	rowOf := func(ip string) string {
		for _, r := range regexp.MustCompile(`(?s)<tr>.*?</tr>`).FindAllString(ifs, -1) {
			if strings.Contains(r, ">"+ip+"/24<") {
				return r
			}
		}
		return ""
	}
	for ip, state := range map[string]string{
		"10.1.0.1": "l3.hub_online", "10.2.0.1": "l3.hub_offline", "10.3.0.1": "l3.hub_missing",
		"10.4.0.1": "l3.hub_dynamic", "10.5.0.1": "l3.hub_online", "10.6.0.1": "l3.hub_missing",
	} {
		row := rowOf(ip)
		if row == "" {
			t.Errorf("no interface row for %s\n%s", ip, ifs)
			continue
		}
		if !strings.Contains(row, ">"+html.EscapeString(e.tr(state))+"<") {
			t.Errorf("%s: no %s in\n%s", ip, state, row)
		}
	}
	if !strings.Contains(rowOf("10.5.0.1"), "<bdi>default</bdi>") {
		t.Error("the Hub is not shown as registered")
	}
	if !strings.Contains(rowOf("10.6.0.1"), html.EscapeString(e.tr("l3.hub_empty"))) {
		t.Error("the empty Hub name is not shown as such")
	}
	// What blocks the switch, and what to do about it.
	block := regexp.MustCompile(`(?s)<div class="alert warn" role="status">.*?</div></div>`).FindString(body)
	for _, want := range []string{"l3.fix_missing", "l3.fix_offline", "l3.fix_dynamic"} {
		if !strings.Contains(block, html.EscapeString(e.tr(want))) {
			t.Errorf("no %s in\n%s", want, block)
		}
	}
	for _, hub := range []string{"LAB", "GHOST", "CLUSTER"} {
		if !strings.Contains(block, "<bdi>"+hub+"</bdi>") {
			t.Errorf("%s is not named as blocking\n%s", hub, block)
		}
	}
	for _, hub := range []string{"H2", "default"} {
		if strings.Contains(block, "<bdi>"+hub+"</bdi>") {
			t.Errorf("%s is named as blocking\n%s", hub, block)
		}
	}
	if strings.Contains(block, html.EscapeString(e.tr("l3.waiting"))) {
		t.Error("waiting while Hubs block")
	}
	// A started switch: Stop, not Start.
	if !strings.Contains(body, `action="/l3switches/stop"`) || strings.Contains(body, `action="/l3switches/start"`) {
		t.Error("no Stop button, or a Start one")
	}
}

func TestL3HubState(t *testing.T) {
	hubs := []rpcapi.EnumHubItem{
		{HubName: "UP", Online: true}, {HubName: "DOWN"},
		{HubName: "DYN", Online: true, HubType: rpcapi.HubTypeFarmDynamic},
		{HubName: "STATIC", Online: true, HubType: rpcapi.HubTypeFarmStatic},
	}
	for hub, want := range map[string]string{
		"UP": "l3.hub_online", "up": "l3.hub_online", "STATIC": "l3.hub_online",
		"DOWN": "l3.hub_offline", "dyn": "l3.hub_dynamic", "NONE": "l3.hub_missing", "": "l3.hub_missing",
	} {
		if got := l3HubState(hub, hubs); got != want {
			t.Errorf("l3HubState(%q) = %s, want %s", hub, got, want)
		}
	}
	for _, c := range []struct {
		it   rpcapi.EnumL3SwItem
		want string
	}{
		{rpcapi.EnumL3SwItem{}, "l3.state_stopped"},
		{rpcapi.EnumL3SwItem{Online: true}, "l3.state_stopped"},
		{rpcapi.EnumL3SwItem{Active: true}, "l3.state_error"},
		{rpcapi.EnumL3SwItem{Active: true, Online: true}, "l3.state_running"},
	} {
		if got := l3State(c.it); got != c.want {
			t.Errorf("l3State(%+v) = %s, want %s", c.it, got, c.want)
		}
	}
}

func TestL3Interfaces(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Ifs: []rpctest.FakeL3If{
		{Hub: "DEFAULT", IP: "10.1.0.1", Mask: "255.255.255.0"},
		{Hub: "LAB", IP: "172.16.5.9", Mask: "255.255.240.0"},
	}})
	r := b.get("/l3switches/interfaces?name=core")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	if tag := tabTag(body, "/l3switches/interfaces?name=core"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("interfaces tab: %q", tag)
	}
	rows := tableRows(body)
	if len(rows) != 2 {
		t.Fatalf("%d rows\n%s", len(rows), body)
	}
	// Ordered by Hub; IP, mask in both forms, network.
	for i, want := range [][]string{
		{"<bdi>DEFAULT</bdi>", ">10.1.0.1<", "255.255.255.0", "/24", ">10.1.0.0/24<", e.tr("l3.hub_online")},
		{"<bdi>LAB</bdi>", ">172.16.5.9<", "255.255.240.0", "/20", ">172.16.0.0/20<", e.tr("l3.hub_missing")},
	} {
		for _, w := range want {
			if !strings.Contains(rows[i], w) {
				t.Errorf("row %d: no %q in\n%s", i, w, rows[i])
			}
		}
	}
	// A stopped switch: Start.
	if !strings.Contains(body, `action="/l3switches/start"`) || strings.Contains(body, `action="/l3switches/stop"`) {
		t.Error("no Start button, or a Stop one")
	}
}

func TestL3OddName(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "a,b", Ifs: []rpctest.FakeL3If{{Hub: "DEFAULT", IP: "10.1.0.1", Mask: "255.255.255.0"}}})
	r := b.get("/l3switches")
	row := l3RowOf(r.Body.String(), "a,b")
	if row == "" {
		t.Fatalf("no row\n%s", r.Body.String())
	}
	if !strings.Contains(row, `href="/l3switches/status?name=a%2Cb"`) {
		t.Errorf("no link to the Status tab\n%s", row)
	}
	for _, p := range []string{"/l3switches/status?name=a,b", "/l3switches/interfaces?name=a%2Cb", "/l3switches/routes?name=A,B"} {
		r := b.get(p)
		if r.Code != 200 {
			t.Errorf("%s: %d\n%s", p, r.Code, r.Body.String())
			continue
		}
		// The name as the server writes it.
		if !strings.Contains(r.Body.String(), "<h1><bdi>a,b</bdi></h1>") {
			t.Errorf("%s: no heading with the name", p)
		}
	}
}

func TestL3NotFound(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core"})
	for _, p := range []string{"/l3switches/status?name=nope", "/l3switches/interfaces?name=nope", "/l3switches/routes?name=nope"} {
		r := b.get(p)
		if r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.Code)
		}
		wantBody(t, r, html.EscapeString(e.tr("l3.not_found")), `href="/l3switches"`)
	}
	for _, p := range []string{"/l3switches/status", "/l3switches/status?name=", "/l3switches/status?name=a&name=b"} {
		if r := b.get(p); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
}

func TestL3RoutesOrder(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core",
		Ifs: []rpctest.FakeL3If{{Hub: "DEFAULT", IP: "10.1.0.1", Mask: "255.255.255.0"}},
		Routes: []rpctest.FakeL3Route{
			{Network: "192.168.1.0", Mask: "255.255.255.0", Gateway: "10.1.0.254", Metric: 1},
			{Network: "10.9.9.9", Mask: "255.255.255.255", Gateway: "10.1.0.254", Metric: 1},
			{Network: "10.0.0.0", Mask: "255.0.0.0", Gateway: "10.1.0.253", Metric: 2},
			{Network: "10.0.0.0", Mask: "255.0.0.0", Gateway: "10.1.0.254", Metric: 1},
		}})
	r := b.get("/l3switches/routes?name=core")
	if r.Code != 200 {
		t.Fatalf("%d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	if tag := tabTag(body, "/l3switches/routes?name=core"); !strings.Contains(tag, `aria-current="page"`) {
		t.Errorf("routes tab: %q", tag)
	}
	rows := tableRows(body)
	want := [][]string{
		{">10.0.0.0/8<", ">10.1.0.254<", `<td class="num">1</td>`},
		{">10.0.0.0/8<", ">10.1.0.253<", `<td class="num">2</td>`},
		{">10.9.9.9/32<", ">10.1.0.254<", `<td class="num">1</td>`},
		{">192.168.1.0/24<", ">10.1.0.254<", `<td class="num">1</td>`},
	}
	if len(rows) != len(want) {
		t.Fatalf("%d rows\n%s", len(rows), body)
	}
	for i, ws := range want {
		for _, w := range ws {
			if !strings.Contains(rows[i], w) {
				t.Errorf("row %d: no %q in\n%s", i, w, rows[i])
			}
		}
	}
}

func TestL3Empty(t *testing.T) {
	e, b := listenerBrowser(t)
	r := b.get("/l3switches")
	if r.Code != 200 {
		t.Fatal(r.Code)
	}
	if !strings.Contains(r.Body.String(), e.tr("l3.empty")+` <a href="/l3switches/new">`+e.tr("l3.empty_link")+`</a>`) {
		t.Errorf("no empty text with a link to the form\n%s", r.Body.String())
	}
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "idle"})
	r = b.get("/l3switches/routes?name=idle")
	wantBody(t, r, e.tr("l3.routes_empty"))
	r = b.get("/l3switches/interfaces?name=idle")
	wantBody(t, r, e.tr("l3.ifs_empty"))
}

func TestL3ReadFailed(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core", Active: true, Ifs: []rpctest.FakeL3If{{Hub: "GHOST", IP: "10.1.0.1", Mask: "255.255.255.0"}}})
	e.fake.RefuseOnce("EnumL3Switch", 1)
	r := b.get("/l3switches")
	if r.Code != http.StatusBadGateway {
		t.Errorf("a failed EnumL3Switch: %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, html.EscapeString(e.tr("error.upstream")))
	if strings.Contains(r.Body.String(), "<table") {
		t.Error("a table on a failed read")
	}
	for _, c := range []struct{ method, path string }{
		{"EnumHub", "/l3switches"},
		{"EnumL3If", "/l3switches"},
		{"EnumL3Switch", "/l3switches/status?name=core"},
		{"EnumL3If", "/l3switches/status?name=core"},
		{"EnumL3Table", "/l3switches/routes?name=core"},
		{"EnumHub", "/l3switches/interfaces?name=core"},
	} {
		e.fake.RefuseOnce(c.method, 52)
		if r := b.get(c.path); r.Code != http.StatusBadGateway {
			t.Errorf("%s with a failed %s: %d", c.path, c.method, r.Code)
		}
	}
	e.fake.MalformedAfter("EnumL3Switch")
	if r := b.get("/l3switches"); r.Code == 200 {
		t.Error("a malformed reply was shown as a page")
	}
}

func TestL3Notice(t *testing.T) {
	e, b := listenerBrowser(t)
	e.fake.AddL3SwitchRaw(rpctest.FakeL3Switch{Name: "core"})
	for k := range l3Notices {
		wantBody(t, b.get("/l3switches?notice="+k), html.EscapeString(e.tr(k)))
		wantBody(t, b.get("/l3switches/interfaces?name=core&notice="+k), html.EscapeString(e.tr(k)))
	}
	for _, k := range []string{"l3.created", "l3.deleted", "l3.already_deleted", "l3.started", "l3.stopped",
		"l3.if_added", "l3.if_deleted", "l3.route_added", "l3.route_deleted", "l3.item_gone"} {
		if _, ok := l3Notices[k]; !ok {
			t.Errorf("notice %s missing", k)
		}
	}
	r := b.get("/l3switches?notice=bridges.deleted")
	if strings.Contains(r.Body.String(), e.tr("bridges.deleted")) {
		t.Error("a notice outside the closed set is shown")
	}
}
