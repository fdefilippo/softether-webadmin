// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

// TestRealServerManagerParity drives three things the panel does as Server
// Manager does, against the real server, on the Developer Edition 5.2.5189
// and the Stable Edition 4.42: the message for the administrator on the
// first dashboard of a session, the defaults of the server beside the Admin
// Options of a Virtual Hub, and the proposal to put the Dynamic DNS name on
// the certificate of the server.
//
// What the real servers do (observed with this test and a probe of the same
// calls, the same on both editions):
//
//   - GetAdminMsg answers an empty message, to the server administrator and
//     to a Virtual Hub Administrator: the text is the OSS notice, which no
//     build turns on, and the warnings about the Windows version of the
//     server. The dashboard shows nothing.
//
//   - GetDefaultHubAdminOptions answers the 41 options of admin_options, all
//     with default 0 and each with its description, to the server
//     administrator and to a Virtual Hub Administrator, whatever Hub name the
//     call carries; no Hub name comes back. They are the options a new Hub
//     has: the server adds the ones it knows to every Hub, so the page never
//     has an option to add. An option the server does not know stays on the
//     Hub it was written to, with the text "The description of the item was
//     not found..." as its description, and has no default.
//
//   - The certificate the server makes for itself is self-signed, with the
//     host name of the machine as CN and no other name.
//
// Never done here: ChangeDDnsClientHostname (see TestRealInternetServices).
// Whether the DDNS client has a name depends on the container reaching the
// DDNS service: the test reads the status and expects the proposal for the
// name there is, or none when there is none.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealServerManagerParity
func TestRealServerManagerParity(t *testing.T) {
	for _, edition := range []struct {
		name  string
		start func(*testing.T) (string, func())
	}{
		{"developer", StartVPNServer},
		{"stable", StartStableVPNServer},
	} {
		t.Run(edition.name, func(t *testing.T) { testRealServerManagerParity(t, edition.start) })
	}
}

func testRealServerManagerParity(t *testing.T, start func(*testing.T) (string, func())) {
	const (
		hub      = "PARITY"
		hubPw    = "ParitaSegreta5"
		optsPage = "/hub/properties/admin?hub=" + hub
		unknown  = "future_limit"
	)
	apiURL, _ := start(t)
	log := &logBuffer{}
	d := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api := d.prober.API
	cred := rpc.Credential{Password: adminPassword}
	hubCred := rpc.Credential{Username: hub, Password: hubPw}
	cat, err := web.EmbeddedCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	tr := func(key string, args ...any) string { return template.HTMLEscapeString(cat.T("en", key, args...)) }
	if _, err := api.CreateHub(callCtx(t), cred, rpcapi.CreateHub{HubName: hub, AdminPasswordPlainText: hubPw, Online: true}); err != nil {
		t.Fatalf("CreateHub: %v", err)
	}
	// notLogged fails when the panel logged msg since the mark off: the
	// reads these pages add are not allowed to fail them, so a read the
	// server refused shows only there (at debug level).
	notLogged := func(t *testing.T, off int, msg string) {
		t.Helper()
		for _, line := range log.since(t, off) {
			if line["msg"] == msg {
				t.Errorf("the panel logged %q: %v", msg, line)
			}
		}
	}
	page := func(t *testing.T, d *daemon, path string) string {
		t.Helper()
		rec := d.do("GET", path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %s", path, brief(rec))
		}
		return rec.Body.String()
	}

	t.Run("admin_msg", func(t *testing.T) {
		d := d.with(t)
		for who, c := range map[string]rpc.Credential{"the server administrator": cred, "a Virtual Hub Administrator": hubCred} {
			msg, err := api.GetAdminMsg(callCtx(t), c)
			if err != nil || strings.TrimSpace(string(msg.Msg)) != "" {
				t.Errorf("GetAdminMsg as %s: %q, %v; want an empty message", who, msg.Msg, err)
			}
		}
		// The first dashboard of the session asks the server, which answers,
		// and has nothing to show.
		off := log.mark()
		if body := page(t, d, "/dashboard"); strings.Contains(body, `id="admin-msg"`) {
			t.Errorf("the dashboard shows a message of the server:\n%s", body)
		}
		notLogged(t, off, "message for the administrator not read")
	})

	t.Run("admin_option_defaults", func(t *testing.T) {
		d := d.with(t)
		ctx := callCtx(t)
		hubOpts, err := api.GetHubAdminOptions(ctx, cred, rpcapi.RpcAdminOption{HubName: hub})
		if err != nil {
			t.Fatalf("GetHubAdminOptions: %v", err)
		}
		onHub := optMap(hubOpts.AdminOptionList)
		for who, c := range map[string]rpc.Credential{"the server administrator": cred, "a Virtual Hub Administrator": hubCred} {
			for _, name := range []string{"", hub, "DEFAULT"} {
				def, err := api.GetDefaultHubAdminOptions(ctx, c, rpcapi.RpcAdminOption{HubName: name})
				if err != nil || len(def.AdminOptionList) != 41 || def.HubName != "" {
					t.Fatalf("GetDefaultHubAdminOptions as %s, Hub %q: %d options, Hub %q, %v", who, name, len(def.AdminOptionList), def.HubName, err)
				}
				for _, o := range def.AdminOptionList {
					if _, ok := onHub[o.Name]; !ok || o.Value != 0 || o.Descrption == "" {
						t.Errorf("default %s = %d, description %q, on a new Hub %v", o.Name, o.Value, o.Descrption, ok)
					}
				}
			}
		}
		if len(onHub) != 41 {
			t.Errorf("a new Hub has %d Admin Options, want the 41 the server knows", len(onHub))
		}

		// The page of a new Hub: the default beside each, none that differs.
		differs := `<span class="tag">` + tr("hubopt.differs") + `</span>`
		body := page(t, d, optsPage)
		if n := strings.Count(body, "<small>"+tr("hubopt.default", 0)+"</small>"); n != 41 {
			t.Errorf("%d rows with the default 0, want 41", n)
		}
		if strings.Contains(body, differs) || strings.Contains(body, `id="opt-nodefaults"`) {
			t.Errorf("a value that differs on a new Hub, or the note of the missing defaults:\n%s", body)
		}

		// An option the server does not know, and one that is not at its
		// default.
		list := append([]rpcapi.AdminOption(nil), hubOpts.AdminOptionList...)
		for i := range list {
			if list[i].Name == "max_users" {
				list[i].Value = 5
			}
		}
		list = append(list, rpcapi.AdminOption{Name: unknown, Value: 7})
		if _, err := api.SetHubAdminOptions(ctx, cred, rpcapi.RpcAdminOption{HubName: hub, AdminOptionList: list}); err != nil {
			t.Fatalf("SetHubAdminOptions: %v", err)
		}
		row := func(body, name string) string {
			for _, r := range strings.Split(body, "<tr>") {
				if strings.Contains(r, "<code><bdi>"+name+"</bdi></code>") {
					return r
				}
			}
			return ""
		}
		check := func(t *testing.T, who, body string) {
			t.Helper()
			if n := strings.Count(body, `<td class="key">`); n != 42 {
				t.Errorf("%s: %d rows, want 42", who, n)
			}
			if n := strings.Count(body, `class="muted opt-default"`); n != 41 {
				t.Errorf("%s: %d defaults, want 41", who, n)
			}
			if r := row(body, unknown); r == "" || strings.Contains(r, "opt-default") || !strings.Contains(r, "The description of the item was not found.") {
				t.Errorf("%s: the row of %s:\n%s", who, unknown, r)
			}
			if r := row(body, "max_users"); !strings.Contains(r, differs) || !strings.Contains(r, tr("hubopt.default", 0)) {
				t.Errorf("%s: the row of max_users:\n%s", who, r)
			}
			if n := strings.Count(body, differs); n != 1 {
				t.Errorf("%s: %d rows differ, want 1", who, n)
			}
		}
		check(t, "the server administrator", page(t, d, optsPage))
		// The Virtual Hub Administrator reads the same defaults.
		h := d.fresh()
		h.wantRedirect(h.loginHub(hub, hubPw), "/hub/status?hub="+hub)
		off := log.mark()
		check(t, "the Virtual Hub Administrator", page(t, h, optsPage))
		notLogged(t, off, "default Admin Options not read")

		// A save from the page sends the list as before: the option the
		// server does not know stays, the one changed is written.
		f := formFromPage(t, page(t, d, optsPage), "/hub/properties/admin")
		f.Set("opt_max_users", "0")
		f.Set("opt_no_enum_session", "1")
		d.wantRedirect(d.do("POST", "/hub/properties/admin", f), optsPage+"&notice=hubopt.saved")
		after, err := api.GetHubAdminOptions(ctx, cred, rpcapi.RpcAdminOption{HubName: hub})
		if err != nil {
			t.Fatalf("GetHubAdminOptions: %v", err)
		}
		got := optMap(after.AdminOptionList)
		if len(got) != 42 || got[unknown] != 7 || got["max_users"] != 0 || got["no_enum_session"] != 1 {
			t.Errorf("after the save: %d options, %s %d, max_users %d, no_enum_session %d", len(got), unknown, got[unknown], got["max_users"], got["no_enum_session"])
		}
	})

	t.Run("ddns_certificate", func(t *testing.T) {
		d := d.with(t)
		ctx := callCtx(t)
		pair, err := api.GetServerCert(ctx, cred)
		if err != nil {
			t.Fatalf("GetServerCert: %v", err)
		}
		sum, err := certutil.Summarize(pair.Cert)
		if err != nil {
			t.Fatalf("the certificate of the server: %v", err)
		}
		info, err := api.GetServerInfo(ctx, cred)
		if err != nil {
			t.Fatalf("GetServerInfo: %v", err)
		}
		if !sum.SelfSigned || sum.CommonName != info.ServerHostName || len(sum.DNSNames) != 0 {
			t.Errorf("the certificate of a new server: self-signed %v, CN %q, DNS names %v; want self-signed for %q alone", sum.SelfSigned, sum.CommonName, sum.DNSNames, info.ServerHostName)
		}

		// The DDNS tab proposes the name of the DDNS client, when it has
		// one: the name may come while the test looks, so the status is read
		// before and after the page.
		fqdn := func(t *testing.T) string {
			t.Helper()
			st, err := api.GetDDnsClientStatus(callCtx(t), cred)
			if err != nil {
				t.Fatalf("GetDDnsClientStatus: %v", err)
			}
			if st.CurrentFqdn != "" || st.CurrentHostName == "" {
				return st.CurrentFqdn
			}
			return st.CurrentHostName + st.DnsSuffix
		}
		var name, tab string
		for deadline := time.Now().Add(30 * time.Second); ; {
			name = fqdn(t)
			tab = page(t, d, "/server/internet/ddns")
			if fqdn(t) == name {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the name of the DDNS client keeps changing")
			}
		}
		if name == "" {
			t.Log("the DDNS client has no name: no proposal is expected")
			if strings.Contains(tab, `id="ddns-cert"`) {
				t.Errorf("a proposal without a name:\n%s", tab)
			}
		} else {
			t.Logf("the DDNS client is %s: the note is expected", name)
			if !strings.Contains(tab, `<p class="muted note-foot" id="ddns-cert">`) || !strings.Contains(tab, `href="/server/certificate?cn=`+url.QueryEscape(name)+`#generate"`) {
				t.Errorf("no note for %s, which the certificate (CN %s) does not bear:\n%s", name, sum.CommonName, tab)
			}
		}

		notLogged(t, 0, "server certificate not read for the DDNS tab")

		// The link of the proposal fills in the common name and writes
		// nothing.
		const proposed = "vpn-parity.softether.net"
		body := page(t, d, "/server/certificate?cn="+proposed)
		field := regexp.MustCompile(`<input[^>]* name="cn"[^>]*>`).FindString(body)
		if !strings.Contains(field, `value="`+proposed+`"`) || !strings.Contains(field, " autofocus") || !strings.Contains(body, tr("cert.cn_proposed")) {
			t.Errorf("the common name field of the proposal: %s", field)
		}
		if field := regexp.MustCompile(`<input[^>]* name="cn"[^>]*>`).FindString(page(t, d, "/server/certificate")); !strings.Contains(field, `value="`+info.ServerHostName+`"`) {
			t.Errorf("the common name field without a proposal: %s", field)
		}
		after, err := api.GetServerCert(ctx, cred)
		if err != nil || rpc.Fingerprint(after.Cert) != sum.SHA256 {
			t.Errorf("the certificate of the server changed, or was not read: %v", err)
		}
	})
}
