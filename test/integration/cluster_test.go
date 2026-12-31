// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// clusterWait bounds the waits for a state of the cluster: a member that
// connects to its controller, a controller that sees a member come and go.
// The real servers take from a fraction of a second to about seven.
const clusterWait = 45 * time.Second

// TestRealCluster drives the Clustering page against two real servers on one
// container network, on the Developer Edition 5.2.5189 and the Stable Edition
// 4.42: the first becomes a Cluster Controller, the second a Cluster Member
// Server of the first; the Clustering Status of the controller lists both and
// that of the member says Online; a page of a Virtual Hub on the member says
// where the Virtual Hubs are managed; the member returns to Standalone
// Server, and the controller sees it go. The two servers are shared by the
// steps, which follow one another.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealCluster
func TestRealCluster(t *testing.T) {
	for _, edition := range []struct{ name, image string }{
		{"developer", vpnserverImage},
		{"stable", stableVPNServerImage},
	} {
		t.Run(edition.name, func(t *testing.T) { testRealCluster(t, edition.image) })
	}
}

var (
	clusterChangeRe = regexp.MustCompile(`<input type="hidden" name="change" value="([^"]+)">`)
	clusterRowsRe   = regexp.MustCompile(`(?s)<section class="card" id="cluster-members">.*?</section>`)
	clusterLinkRe   = regexp.MustCompile(`<a href="(/server/cluster/member\?id=[0-9]+)">`)
)

// clusterChange fills in the Clustering Configuration form of d with fields,
// downloads the configuration from the confirmation and confirms: it returns
// the confirmation page and the answer to the confirmation.
func clusterChange(t *testing.T, d *daemon, fields url.Values) (confirm string, applied *httptest.ResponseRecorder) {
	t.Helper()
	form := formFromPage(t, d.do("GET", "/server/cluster", nil).Body.String(), "/server/cluster")
	// The form sends every field, whatever the role: the ones the page was
	// drawn with, then those of the change.
	for _, name := range []string{"weight", "public_ip", "ports", "controller_host", "controller_port", "password"} {
		if _, ok := form[name]; !ok {
			form.Set(name, "")
		}
	}
	form.Del("controller_only")
	for name, v := range fields {
		form[name] = v
	}
	rec := d.do("POST", "/server/cluster", form)
	m := clusterChangeRe.FindStringSubmatch(rec.Body.String())
	if rec.Code != http.StatusOK || m == nil {
		t.Fatalf("the form did not lead to the confirmation: %s", brief(rec))
	}
	confirm = rec.Body.String()
	apply := url.Values{"csrf": {csrfRe.FindStringSubmatch(confirm)[1]}, "change": {m[1]}}
	// Without the download the confirmation is refused, and shown again.
	if rec := d.do("POST", "/server/cluster/apply", apply); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), m[1]) {
		t.Fatalf("confirmation without the download: %s", brief(rec))
	}
	if rec := d.do("GET", "/server/config/download", nil); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("download of the configuration: %s", brief(rec))
	}
	return confirm, d.do("POST", "/server/cluster/apply", apply)
}

// waitPage loads page of d until ok accepts its body, for clusterWait at
// most, and returns the body it accepted.
func waitPage(t *testing.T, d *daemon, page, what string, ok func(body string) bool) string {
	t.Helper()
	var body string
	for deadline := time.Now().Add(clusterWait); ; time.Sleep(250 * time.Millisecond) {
		rec := d.do("GET", page, nil)
		body = rec.Body.String()
		if rec.Code == http.StatusOK && ok(body) {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s; the last answer was %s\n%s", what, clusterWait, brief(rec), body)
		}
	}
}

func testRealCluster(t *testing.T, image string) {
	started := time.Now()
	eng := engine(t)
	network := createNetwork(t, eng)
	start := func(suffix string) VPNServer {
		name := network + "-" + suffix
		srv, _ := startImage(t, eng, image, "--network", network, "--name", name)
		srv.Name = name
		return srv
	}
	ctl, mem := start("ctl"), start("mem")

	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	tr := func(key string, args ...any) string { return cat.T("en", key, args...) }

	// The member has another administrator password than the controller: the
	// one typed in its form is the controller's, and is in none of its logs.
	const memberPassword = "another pa:ss, of the member"
	ctlLog, memLog := &logBuffer{}, &logBuffer{}
	dc := newDaemonLog(t, ctl.APIURL, audit.NewWithLevel(ctlLog, slog.LevelDebug))
	dm := newDaemonLog(t, mem.APIURL, audit.NewWithLevel(memLog, slog.LevelDebug))
	for _, d := range []*daemon{dc, dm} {
		if st := d.probe(); st != softether.StateEmptyPassword {
			t.Fatalf("initial probe = %v", st)
		}
	}
	dc.wantRedirect(dc.setupPassword(adminPassword), "/dashboard")
	dm.wantRedirect(dm.setupPassword(memberPassword), "/dashboard")
	t.Logf("two servers ready after %s", time.Since(started).Round(time.Millisecond))

	var pages []string // of the member: none shows the password of the controller

	// The first server becomes a Cluster Controller.
	body := dc.do("GET", "/server/cluster", nil).Body.String()
	if !strings.Contains(body, "<strong>Standalone Server</strong>") || !strings.Contains(body, `id="role-member"`) {
		t.Fatalf("a new server is not a Standalone Server with the form:\n%s", body)
	}
	confirm, rec := clusterChange(t, dc, url.Values{"role": {"controller"}, "weight": {"100"}})
	if !strings.Contains(confirm, tr("cluster.confirm_controller_hubs")) {
		t.Errorf("the confirmation does not say what becomes of the Virtual Hubs:\n%s", confirm)
	}
	dc.wantRedirect(rec, "/server/cluster?notice=cluster.outcome.done")
	if body := dc.do("GET", "/server/cluster", nil).Body.String(); !strings.Contains(body, "<strong>Cluster Controller</strong>") {
		t.Fatalf("the first server is not a Cluster Controller:\n%s", body)
	}
	// Its Virtual Hub became a Dynamic Virtual Hub, and says that the type
	// stays; a Static one is created as such.
	if body := dc.do("GET", "/hub/properties?hub=DEFAULT", nil).Body.String(); !strings.Contains(body, "<strong>Dynamic Virtual Hub</strong>") || !strings.Contains(body, tr("hub.type_fixed")) {
		t.Errorf("the Virtual Hub of the new controller does not show its type:\n%s", body)
	}
	hubForm := formFromPage(t, dc.do("GET", "/hubs/new", nil).Body.String(), "/hubs/new")
	hubForm.Set("name", "STAT")
	hubForm.Set("type", "1")
	dc.wantRedirect(dc.do("POST", "/hubs/new", hubForm), "/hubs?notice=hubs.created")
	if body := dc.do("GET", "/hub/properties?hub=STAT", nil).Body.String(); !strings.Contains(body, "<strong>Static Virtual Hub</strong>") {
		t.Errorf("the Static Virtual Hub does not show its type:\n%s", body)
	}
	// Alone in its cluster.
	body = waitPage(t, dc, "/server/cluster/status", "the controller lists itself", func(b string) bool {
		return strings.Count(clusterRowsRe.FindString(b), "<tr><td>") == 1
	})
	if !strings.Contains(body, ">Controller</td>") {
		t.Errorf("the only row is not the controller:\n%s", clusterRowsRe.FindString(body))
	}

	// The second server becomes a Cluster Member Server of the first, by the
	// name of its container and with the controller's password.
	confirm, rec = clusterChange(t, dm, url.Values{"role": {"member"}, "weight": {"100"}, "ports": {"443, 992"},
		"controller_host": {ctl.Name}, "controller_port": {"5555"}, "password": {adminPassword}})
	for _, key := range []string{"cluster.confirm_member_hubs", "cluster.confirm_member_admins", "cluster.confirm_not_standalone"} {
		if !strings.Contains(confirm, tr(key)) {
			t.Errorf("the confirmation lacks %s", key)
		}
	}
	pages = append(pages, confirm, rec.Body.String())
	dm.wantRedirect(rec, "/server/cluster/status?notice=cluster.outcome.done")
	body = waitPage(t, dm, "/server/cluster/status", "the member is Online", func(b string) bool {
		return strings.Contains(b, `id="cluster-online"`)
	})
	pages = append(pages, body)
	if !strings.Contains(body, "<code><bdi>"+ctl.Name+"</bdi></code>") || strings.Contains(body, `id="cluster-last-error"`) {
		t.Errorf("the status of the member:\n%s", body)
	}
	body = dm.do("GET", "/server/cluster", nil).Body.String()
	pages = append(pages, body)
	if !strings.Contains(body, "<strong>Cluster Member Server</strong>") || !strings.Contains(body, `name="controller_host" value="`+ctl.Name+`"`) ||
		!strings.Contains(body, `name="ports" value="443, 992"`) {
		t.Errorf("the configuration of the member:\n%s", body)
	}

	// The controller lists two servers.
	body = waitPage(t, dc, "/server/cluster/status", "the controller lists the member", func(b string) bool {
		return strings.Count(clusterRowsRe.FindString(b), "<tr><td>") == 2
	})
	table := clusterRowsRe.FindString(body)
	if !strings.Contains(table, ">Controller</td>") || !strings.Contains(table, ">Member</td>") {
		t.Errorf("the rows of the cluster:\n%s", table)
	}
	links := clusterLinkRe.FindAllStringSubmatch(table, -1)
	switch len(links) {
	case 1:
		// Both editions give every member the same Id, and answer a request
		// about it with the first: the controller. The list links only that
		// one, and says why.
		if !strings.Contains(body, `id="cluster-same-id"`) {
			t.Errorf("one link and no note about the others:\n%s", body)
		}
		page := dc.do("GET", links[0][1], nil)
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "<dd>Cluster Controller</dd>") ||
			!strings.Contains(page.Body.String(), "<bdi>STAT</bdi>") || !strings.Contains(page.Body.String(), `id="cluster-cert-download"`) {
			t.Errorf("the page of the first server of the cluster: %s\n%s", brief(page), page.Body.String())
		}
		cert := dc.do("GET", strings.Replace(links[0][1], "/member?", "/member/cert?", 1), nil)
		if cert.Code != http.StatusOK || !strings.HasPrefix(cert.Body.String(), "-----BEGIN CERTIFICATE-----") {
			t.Errorf("the certificate of the first server of the cluster: %s", brief(cert))
		}
		t.Logf("the members share one Id: only the controller has a page")
	case 2:
		// A server that numbers its members apart: the member has its page.
		page := dc.do("GET", links[1][1], nil)
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "<dd>Cluster Member Server</dd>") {
			t.Errorf("the page of the member: %s\n%s", brief(page), page.Body.String())
		}
		t.Logf("the members have their own Id: the member has a page")
	default:
		t.Errorf("%d links in the list of the cluster:\n%s", len(links), table)
	}

	// On the member a page of a Virtual Hub says where they are managed.
	for _, target := range []string{"/hub/status?hub=DEFAULT", "/hub/users?hub=STAT", "/hub/properties/radius?hub=DEFAULT"} {
		page := dm.do("GET", target, nil)
		pages = append(pages, page.Body.String())
		if page.Code != http.StatusConflict || !strings.Contains(page.Body.String(), `id="hub-member"`) ||
			!strings.Contains(page.Body.String(), "<code><bdi>"+ctl.Name+":5555</bdi></code>") {
			t.Errorf("%s on the member: %s\n%s", target, brief(page), page.Body.String())
		}
	}

	// The member returns to Standalone Server: it has no Virtual Hub left.
	confirm, rec = clusterChange(t, dm, url.Values{"role": {"standalone"}})
	if !strings.Contains(confirm, tr("cluster.confirm_standalone_from_member")) {
		t.Errorf("the confirmation does not say that no Virtual Hub comes back:\n%s", confirm)
	}
	pages = append(pages, confirm, rec.Body.String())
	dm.wantRedirect(rec, "/server/cluster?notice=cluster.outcome.done")
	if body := dm.do("GET", "/server/cluster/status", nil).Body.String(); !strings.Contains(body, `id="cluster-standalone"`) {
		t.Errorf("the status of the server that left the cluster:\n%s", body)
	}
	if body := dm.do("GET", "/hubs", nil).Body.String(); strings.Contains(body, "<bdi>DEFAULT</bdi>") || !strings.Contains(body, tr("hubs.empty")) {
		t.Errorf("the Virtual Hubs of the server that left the cluster:\n%s", body)
	}
	// The controller sees it go.
	waitPage(t, dc, "/server/cluster/status", "the controller is alone again", func(b string) bool {
		return strings.Count(clusterRowsRe.FindString(b), "<tr><td>") == 1
	})

	// The password of the controller, typed on the member, is in none of its
	// pages and in neither log; the audit names the controller.
	for _, p := range pages {
		noSecret(t, "page of the member", p, adminPassword)
	}
	noSecret(t, "log of the member", memLog.String(), adminPassword)
	noSecret(t, "log of the controller", ctlLog.String(), adminPassword)
	if log := memLog.String(); !strings.Contains(log, "standalone->member controller="+ctl.Name+":5555") && !strings.Contains(log, `standalone-\u003emember controller=`+ctl.Name+":5555") {
		t.Errorf("no audit event of the change to member:\n%s", log)
	}
	t.Logf("cluster test on %s: %s", image, time.Since(started).Round(time.Millisecond))
}
