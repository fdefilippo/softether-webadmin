// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// configTempHub is the Hub the restore test creates after the download, and
// the restore must remove.
const configTempHub = "TEMP"

var configNameRe = regexp.MustCompile(`^attachment; filename="(vpn_server_[A-Za-z0-9.-]+_\d{8}-\d{6}Z_([0-9a-f]{12})\.config)"$`)

// callCtx is a context for a call to the server, over when the test ends.
func callCtx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return c
}

// configUpload posts the multipart form of the upload (fields csrf and config)
// as a browser does, and keeps the cookies the response sets.
func (d *daemon) configUpload(csrf string, file []byte) *httptest.ResponseRecorder {
	d.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("csrf", csrf); err != nil {
		d.t.Fatal(err)
	}
	part, err := mw.CreateFormFile("config", "uploaded.config")
	if err != nil {
		d.t.Fatal(err)
	}
	if _, err := part.Write(file); err != nil {
		d.t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		d.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/server/config/restore", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for k, v := range d.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	d.srv.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(d.cookies, c.Name)
		} else {
			d.cookies[c.Name] = c.Value
		}
	}
	return rec
}

// TestRealConfigBackup drives the Backup page of the server against the real
// server, on the Developer Edition and the Stable Edition: the download of
// the configuration, the restore of that file after a Hub was created (the
// server restarts in process, with a new StartTime, and comes back without
// the Hub), the refusal of a file that is not a configuration, and the audit.
//
// The subtests share the server and run in this order: download, restore,
// sealed (SetConfig with the downloaded bytes, BOM and line included),
// refused, audit; each needs what the one before left.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealConfigBackup
func TestRealConfigBackup(t *testing.T) {
	for _, edition := range []struct {
		name  string
		start func(*testing.T) (VPNServer, func())
	}{
		{"developer", func(t *testing.T) (VPNServer, func()) { return StartVPNServerNamed(t) }},
		{"stable", func(t *testing.T) (VPNServer, func()) { return StartStableVPNServerNamed(t) }},
	} {
		t.Run(edition.name, func(t *testing.T) {
			testRealConfigBackup(t, edition.start)
		})
	}
}

func testRealConfigBackup(t *testing.T, start func(*testing.T) (VPNServer, func())) {
	srv, _ := start(t)
	log := &logBuffer{}
	d := newDaemonLog(t, srv.APIURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	api := d.prober.API
	cred := rpc.Credential{Password: adminPassword}
	start0 := log.mark()

	startTime := func(t *testing.T) time.Time {
		t.Helper()
		st, err := api.GetServerStatus(callCtx(t), cred)
		if err != nil {
			t.Fatalf("GetServerStatus: %v", err)
		}
		return st.StartTime.Time
	}
	hubs := func(t *testing.T) []string {
		t.Helper()
		got, err := api.EnumHub(callCtx(t), cred)
		if err != nil {
			t.Fatalf("EnumHub: %v", err)
		}
		var names []string
		for _, h := range got.HubList {
			names = append(names, h.HubName)
		}
		return names
	}
	hasHub := func(names []string, name string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return softcfg.SameName(n, name) })
	}
	// serverConfig is the summary of the configuration the server has now.
	serverConfig := func(t *testing.T) softcfg.Summary {
		t.Helper()
		got, err := api.GetConfig(callCtx(t), cred)
		if err != nil {
			t.Fatalf("GetConfig: %v", err)
		}
		_, _, _, s, refusals := softcfg.Read(bytes.TrimRight(got.FileData, "\x00"))
		if len(refusals) > 0 {
			t.Fatalf("the configuration of the server is not readable: %v", refusals)
		}
		return s
	}
	// download is GET /server/config/download, checked, and the file.
	download := func(t *testing.T, d *daemon) []byte {
		t.Helper()
		rec := d.do("GET", "/server/config/download", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("download: %s", brief(rec))
		}
		h := rec.Header()
		for k, v := range map[string]string{
			"Content-Type":           "application/octet-stream",
			"Cache-Control":          "no-store",
			"X-Content-Type-Options": "nosniff",
		} {
			if h.Get(k) != v {
				t.Errorf("%s = %q, want %q", k, h.Get(k), v)
			}
		}
		m := configNameRe.FindStringSubmatch(h.Get("Content-Disposition"))
		if m == nil {
			t.Fatalf("Content-Disposition = %q", h.Get("Content-Disposition"))
		}
		// The name ends in the first 12 characters of the fingerprint.
		if _, _, sum, _, _ := softcfg.Read(rec.Body.Bytes()); sum[:12] != m[2] {
			t.Errorf("the name of the file has %s, the fingerprint starts with %s", m[2], sum[:12])
		}
		return rec.Body.Bytes()
	}

	var downloaded []byte
	var downloadedSum softcfg.Summary

	t.Run("download", func(t *testing.T) {
		d := d.with(t)
		file := download(t, d)
		_, integ, _, s, refusals := softcfg.Read(file)
		if len(refusals) > 0 {
			t.Fatalf("softcfg.Read refuses the downloaded file: %v", refusals)
		}
		if integ != softcfg.Intact {
			t.Errorf("integrity = %q, want intact", integ)
		}
		if got := softcfg.Check(s, s, 0); len(got) != 0 {
			t.Errorf("Check(file, file, 0) = %v, want no refusal (a panel port that is not in the configuration must not trigger panel_port)", got)
		}
		if !hasHub(s.Hubs, "DEFAULT") {
			t.Errorf("the file has the Hubs %q, want DEFAULT among them", s.Hubs)
		}
		if !bytes.HasPrefix(file, []byte("\xef\xbb\xbf"+softcfg.HeaderPrefix)) {
			t.Errorf("the file does not start with the BOM and the comment line")
		}
		downloaded, downloadedSum = file, s
		t.Logf("downloaded %d bytes, hubs %q, ConfigRevision %d", len(file), s.Hubs, s.Revision)
	})
	if downloaded == nil {
		t.Fatal("no downloaded file: the next subtests need it")
	}

	t.Run("restore", func(t *testing.T) {
		d := d.with(t)
		ctx := callCtx(t)
		if _, err := api.CreateHub(ctx, cred, rpcapi.CreateHub{HubName: configTempHub, AdminPasswordPlainText: usersHubPwd, Online: true}); err != nil {
			t.Fatalf("CreateHub %s: %v", configTempHub, err)
		}
		if !hasHub(hubs(t), configTempHub) {
			t.Fatalf("EnumHub lacks %s just created", configTempHub)
		}
		before := startTime(t)
		revBefore := serverConfig(t).Revision

		page := d.do("GET", "/server/config", nil)
		if page.Code != http.StatusOK {
			t.Fatalf("GET /server/config: %s", brief(page))
		}
		csrf := csrfRe.FindStringSubmatch(page.Body.String())
		if csrf == nil {
			t.Fatal("no csrf on the Backup page")
		}
		up := d.configUpload(csrf[1], downloaded)
		if up.Code != http.StatusOK {
			t.Fatalf("upload: %s", brief(up))
		}
		summary := up.Body.String()
		if !regexp.MustCompile(`Removed:\s*<bdi>` + configTempHub + `</bdi>`).MatchString(summary) {
			t.Errorf("the summary does not list %s among the Hubs removed", configTempHub)
		}
		if strings.Contains(summary, "Added:") {
			t.Errorf("the summary lists Hubs added")
		}
		form := formFromPage(t, summary, "/server/config/restore/apply")
		if form.Get("sum") == "" || form.Get("csrf") == "" {
			t.Fatalf("the confirmation form lacks sum or csrf: %v", form)
		}

		// Without the copy of the current configuration the restore is refused.
		form.Set("restart", "1")
		if rec := d.do("POST", "/server/config/restore/apply", form); rec.Code != http.StatusConflict {
			t.Fatalf("apply before the copy: %s; want 409", brief(rec))
		}
		if !hasHub(hubs(t), configTempHub) || !startTime(t).Equal(before) {
			t.Fatalf("a refused confirmation changed the server")
		}
		// Step 1 of the summary: the copy, after the upload.
		download(t, d)

		rec := d.do("POST", "/server/config/restore/apply", form)
		if rec.Code != http.StatusOK {
			t.Fatalf("apply: %s", brief(rec))
		}
		body := rec.Body.String()
		if !strings.Contains(body, `id="config-result"`) || !strings.Contains(body, "Configuration restored and verified") {
			t.Errorf("the outcome is not verified: %s", resultText(body))
		}
		after := startTime(t)
		t.Logf("StartTime before %s, after %s (ConfigRevision before %d, file %d)", before.Format(time.RFC3339Nano), after.Format(time.RFC3339Nano), revBefore, downloadedSum.Revision)
		if after.Equal(before) {
			t.Errorf("StartTime did not change: %s", after)
		}

		got := hubs(t)
		if hasHub(got, configTempHub) {
			t.Errorf("EnumHub still has %s after the restore: %q", configTempHub, got)
		}
		if !hasHub(got, "DEFAULT") {
			t.Errorf("EnumHub lacks DEFAULT after the restore: %q", got)
		}
		cur := serverConfig(t)
		if cur.Revision != downloadedSum.Revision {
			t.Errorf("ConfigRevision after the restore = %d, the file's is %d", cur.Revision, downloadedSum.Revision)
		}
		if slices.Compare(foldNames(cur.Hubs), foldNames(downloadedSum.Hubs)) != 0 {
			t.Errorf("Hubs in the configuration after the restore = %q, the file's are %q", cur.Hubs, downloadedSum.Hubs)
		}

		// The session still works, and the restore is consumed.
		if p := d.do("GET", "/server/config", nil); p.Code != http.StatusOK || strings.Contains(p.Body.String(), "/server/config/restore/apply") {
			t.Errorf("Backup page after the restore: %s, or the restore is still pending", brief(p))
		}
		if p := d.do("GET", "/dashboard", nil); p.Code != http.StatusOK {
			t.Errorf("dashboard after the restore: %s", brief(p))
		}
	})

	// SoftEther itself takes the file as the panel hands it out: the BOM and
	// the panel's line before D are a comment for it. One SetConfig with the
	// downloaded bytes, past the panel, after a Hub was created again.
	t.Run("sealed", func(t *testing.T) {
		ctx := callCtx(t)
		if _, err := api.CreateHub(ctx, cred, rpcapi.CreateHub{HubName: configTempHub, AdminPasswordPlainText: usersHubPwd, Online: true}); err != nil {
			t.Fatalf("CreateHub %s: %v", configTempHub, err)
		}
		before := startTime(t)
		if _, err := api.SetConfig(ctx, cred, rpcapi.Config{FileData: downloaded}); err != nil {
			t.Fatalf("SetConfig with the downloaded file: %v", err)
		}
		// The old server answers for a while: wait for another StartTime.
		deadline := time.Now().Add(90 * time.Second)
		for {
			st, err := api.GetServerStatus(ctx, cred)
			if err == nil && !st.StartTime.Time.Equal(before) {
				t.Logf("StartTime before %s, after %s", before.Format(time.RFC3339Nano), st.StartTime.Time.Format(time.RFC3339Nano))
				break
			}
			var mm *rpc.CertMismatchError
			if errors.As(err, &mm) || errors.Is(err, rpc.ErrUnauthorized) {
				// A server that did not find root starts with a fresh
				// configuration: new certificate, empty password.
				t.Fatalf("the server came back without the file's certificate or password: %v", err)
			}
			if time.Now().After(deadline) {
				t.Fatalf("the server did not come back with a new StartTime in 90 s (last error %v)", err)
			}
			time.Sleep(250 * time.Millisecond)
		}

		got := hubs(t)
		if hasHub(got, configTempHub) {
			t.Errorf("EnumHub still has %s after SetConfig: %q", configTempHub, got)
		}
		cur := serverConfig(t)
		if slices.Compare(foldNames(cur.Hubs), foldNames(downloadedSum.Hubs)) != 0 {
			t.Errorf("Hubs after SetConfig = %q, the file's are %q", cur.Hubs, downloadedSum.Hubs)
		}
		if cur.Revision != downloadedSum.Revision || !bytes.Equal(cur.AdminHash, downloadedSum.AdminHash) || !bytes.Equal(cur.CertDER, downloadedSum.CertDER) {
			t.Errorf("the server does not run the file: ConfigRevision %d (file %d), same password %v, same certificate %v",
				cur.Revision, downloadedSum.Revision, bytes.Equal(cur.AdminHash, downloadedSum.AdminHash), bytes.Equal(cur.CertDER, downloadedSum.CertDER))
		}
	})

	t.Run("refused", func(t *testing.T) {
		d := d.with(t)
		before := startTime(t)
		csrf := d.csrf("/server/config")
		rec := d.configUpload(csrf, []byte("hello"))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "is not a SoftEther configuration in text form") {
			t.Fatalf("upload of \"hello\": %s; want 400 config.refused.unreadable", brief(rec))
		}
		if !hasHub(hubs(t), "DEFAULT") {
			t.Errorf("the server lost its Hubs")
		}
		if got := startTime(t); !got.Equal(before) {
			t.Errorf("StartTime changed (%s -> %s): the server restarted", before, got)
		}
	})

	t.Run("audit", func(t *testing.T) {
		var downloads, restored, refused int
		for _, l := range log.since(t, start0) {
			if l["msg"] != "audit" {
				continue
			}
			switch l["action"] {
			case "config_downloaded":
				if l["method"] == "GetConfig" && l["result"] == "ok" && regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(l["object"]) {
					downloads++
				}
			case "config_restored":
				if l["method"] == "SetConfig" && l["result"] == "verified" && l["detail"] == "intact" && regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(l["object"]) {
					restored++
				}
			case "config_restore_refused":
				if l["detail"] == "unreadable" && l["result"] == "refused" {
					refused++
				}
			}
		}
		if downloads < 2 {
			t.Errorf("config_downloaded ok events = %d, want at least 2", downloads)
		}
		if restored != 1 {
			t.Errorf("config_restored verified/intact events = %d, want 1", restored)
		}
		if refused != 1 {
			t.Errorf("config_restore_refused unreadable events = %d, want 1", refused)
		}
	})
}

// foldNames is names in upper case (SoftEther compares Hub names folding
// ASCII letters) and sorted.
func foldNames(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strings.ToUpper(n)
	}
	slices.Sort(out)
	return out
}

// resultText is the text of the outcome alert of the Backup page.
func resultText(body string) string {
	m := regexp.MustCompile(`(?s)id="config-result".*?</div></div>`).FindString(body)
	return strings.TrimSpace(tagRe.ReplaceAllString(m, " "))
}
