// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

func TestConfigFileName(t *testing.T) {
	at := time.Date(2026, 12, 17, 9, 5, 7, 0, time.FixedZone("CET", 3600))
	const sum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for host, want := range map[string]string{
		"fake-vpnserver":   "vpn_server_fake-vpnserver_20261217-080507Z_0123456789ab.config",
		"my host/é":        "vpn_server_myhost_20261217-080507Z_0123456789ab.config",
		"vpn.example.org":  "vpn_server_vpn.example.org_20261217-080507Z_0123456789ab.config",
		"../../etc/passwd": "vpn_server_....etcpasswd_20261217-080507Z_0123456789ab.config",
		"":                 "vpn_server_server_20261217-080507Z_0123456789ab.config",
		"é/ \"x\"\r\n;":    "vpn_server_x_20261217-080507Z_0123456789ab.config",
		"éè  ":             "vpn_server_server_20261217-080507Z_0123456789ab.config",
	} {
		if got := configFileName(host, at, sum); got != want {
			t.Errorf("configFileName(%q) = %q, want %q", host, got, want)
		}
	}
}

// configAudit are the audit lines of action.
func configAudit(e *env, action string) []string {
	var out []string
	for _, l := range strings.Split(e.audit.String(), "\n") {
		if strings.Contains(l, `"action":"`+action+`"`) {
			out = append(out, l)
		}
	}
	return out
}

func TestConfigDownload(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.clock.Add(5*time.Minute + 7*time.Second) // 12:05:07 UTC

	t.Run("sealed file", func(t *testing.T) {
		r := server.get("/server/config/download")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.Bytes()
		for k, v := range map[string]string{
			"Content-Type":           "application/octet-stream",
			"Cache-Control":          "no-store",
			"X-Content-Type-Options": "nosniff",
			"Content-Length":         strconv.Itoa(len(body)),
		} {
			if got := r.Header().Get(k); got != v {
				t.Errorf("%s: %q, want %q", k, got, v)
			}
		}
		if !bytes.HasPrefix(body, []byte("\xEF\xBB\xBF"+softcfg.HeaderPrefix)) {
			t.Fatalf("file begins %q", body[:min(len(body), 80)])
		}
		line, d, _ := bytes.Cut(body, []byte("\r\n"))
		if len(d) == 0 || len(line) != len("\xEF\xBB\xBF")+len(softcfg.HeaderPrefix)+64 {
			t.Fatalf("header line %q, %d bytes of data", line, len(d))
		}
		got, integ, sum := softcfg.Unseal(body)
		if integ != softcfg.Intact || !bytes.Equal(got, d) {
			t.Errorf("integrity %q", integ)
		}
		if bytes.Contains(d, []byte{0}) || bytes.HasPrefix(d, []byte("\xEF\xBB\xBF")) {
			t.Error("data has a null byte or a BOM")
		}
		want := `attachment; filename="vpn_server_fake-vpnserver_20260101-120507Z_` + sum[:12] + `.config"`
		if got := r.Header().Get("Content-Disposition"); got != want {
			t.Errorf("Content-Disposition %q, want %q", got, want)
		}
		if e.fake.MethodCount("GetConfig") != 1 {
			t.Errorf("%d GetConfig calls", e.fake.MethodCount("GetConfig"))
		}
		lines := configAudit(e, "config_downloaded")
		if len(lines) != 1 {
			t.Fatalf("audit lines %q", lines)
		}
		for _, w := range []string{`"role":"` + roleServerAdmin + `"`, `"object":"` + sum[:12] + `"`, `"method":"GetConfig"`, `"result":"ok"`} {
			if !strings.Contains(lines[0], w) {
				t.Errorf("audit %s lacks %s", lines[0], w)
			}
		}
		if strings.Contains(lines[0], `"detail"`) || strings.Contains(lines[0], sum) {
			t.Errorf("audit %s", lines[0])
		}
	})

	t.Run("get config refused", func(t *testing.T) {
		n := len(configAudit(e, "config_downloaded"))
		e.fake.RefuseOnce("GetConfig", 9)
		r := server.get("/server/config/download")
		if r.Code != http.StatusBadGateway {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		if ct := r.Header().Get("Content-Disposition"); ct != "" {
			t.Errorf("Content-Disposition %q on an error page", ct)
		}
		got := configAudit(e, "config_downloaded")[n:]
		if len(got) != 1 || !strings.Contains(got[0], `"result":"failed"`) || !strings.Contains(got[0], `"method":"GetConfig"`) || strings.Contains(got[0], `"object"`) {
			t.Errorf("audit %q", got)
		}
	})

	t.Run("head", func(t *testing.T) {
		before := e.fake.Requests()
		rec := server.do("HEAD", "/server/config/download", nil, nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("code %d", rec.Code)
		}
		if n := e.fake.Requests() - before; n != 0 {
			t.Errorf("%d requests to the server", n)
		}
	})

	t.Run("hub administrator", func(t *testing.T) {
		before := e.fake.MethodCount("GetConfig")
		if r := hub.get("/server/config/download"); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		if e.fake.MethodCount("GetConfig") != before {
			t.Error("GetConfig was called for a Hub administrator")
		}
	})
}

func TestConfigPage(t *testing.T) {
	e, server, hub := propsEnv(t)
	r := server.get("/server/config")
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("config.title"), e.tr("config.download_title"), e.tr("config.download"), e.tr("config.restore_title"), e.tr("config.upload"))
	for _, w := range []string{
		`action="/server/config/restore"`, `enctype="multipart/form-data"`, `name="config"`, `accept=".config"`,
		`name="csrf"`, `href="/server/config/download"`,
	} {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %s", w)
		}
	}
	side := regexp.MustCompile(`(?s)<nav class="sidebar".*?</nav>`).FindString(body)
	group := regexp.MustCompile(`(?s)<div class="nav-group"><h2>Server</h2>.*?</div>`).FindString(side)
	item := regexp.MustCompile(`<a href="/server/config"[^>]*>`).FindString(group)
	if item == "" || !strings.Contains(item, `aria-current="page"`) {
		t.Errorf("menu item %q in the Server group %q", item, group)
	}
	if i, j := strings.Index(group, `href="/server/log"`), strings.Index(group, `href="/server/config"`); i < 0 || j < i {
		t.Errorf("the Backup item is not after the Log one")
	}
	if !strings.Contains(group, ">"+e.tr("nav.config")+"<") && !strings.Contains(group, e.tr("nav.config")) {
		t.Errorf("no %q label", e.tr("nav.config"))
	}
	if e.fake.MethodCount("GetConfig") != 0 {
		t.Error("the page read the configuration")
	}
	// Sub-pages are under the item.
	if got := backPath("/server/config/restore/apply"); got != "/server/config" {
		t.Errorf("backPath = %q", got)
	}

	for _, p := range []string{"/server/config", "/server/config/download"} {
		if hr := hub.get(p); hr.Code != http.StatusForbidden {
			t.Errorf("%s for a Hub administrator: %d", p, hr.Code)
		}
	}
	hr := hub.get("/hub/status?hub=HQ")
	if strings.Contains(hr.Body.String(), `href="/server/config"`) {
		t.Error("the Hub administrator's menu has the Backup item")
	}
}
