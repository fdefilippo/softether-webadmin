// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"html"
	"maps"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

// configUploadBody is the multipart body of the restore form: the CSRF token
// (left out when csrf is empty) and the file.
func configUploadBody(t *testing.T, csrf, name string, file []byte) (ctype string, body []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if csrf != "" {
		if err := mw.WriteField("csrf", csrf); err != nil {
			t.Fatal(err)
		}
	}
	p, err := mw.CreateFormFile("config", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Write(file); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return mw.FormDataContentType(), buf.Bytes()
}

// uploadConfig posts file to the restore form of the browser's session.
func uploadConfig(t *testing.T, b *browser, name string, file []byte) *httptest.ResponseRecorder {
	t.Helper()
	ctype, body := configUploadBody(t, b.sessionCSRF(), name, file)
	return sendRaw(b, "POST", "/server/config/restore", ctype, string(body))
}

// downloadConfig downloads the current configuration of the server.
func downloadConfig(t *testing.T, b *browser) []byte {
	t.Helper()
	r := b.get("/server/config/download")
	if r.Code != http.StatusOK {
		t.Fatalf("download: code %d\n%s", r.Code, r.Body.String())
	}
	return r.Body.Bytes()
}

// pendingOf is the restore awaiting confirmation of the browser's session.
func pendingOf(e *env, b *browser) (*pendingRestore, bool) {
	return e.srv.pending.Get(b.cookies[SessionCookie])
}

// confirmSum is the value of the hidden sum field of the confirmation form.
func confirmSum(body string) string {
	m := regexp.MustCompile(`name="sum" value="([^"]*)"`).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

func TestConfigRestoreUpload(t *testing.T) {
	e, server, hub := propsEnv(t)
	sealed := downloadConfig(t, server)
	d, integ, sum := softcfg.Unseal(sealed)
	if integ != softcfg.Intact {
		t.Fatalf("the downloaded file is %s", integ)
	}

	t.Run("intact", func(t *testing.T) {
		gets := e.fake.MethodCount("GetConfig")
		r := uploadConfig(t, server, "backup.config", sealed)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("config.pending_title"), "backup.config", e.tr("config.integrity.intact"),
			e.tr("config.ports_same"), e.tr("config.password_same"), e.tr("config.cert_same"), e.tr("config.role_same"),
			e.tr("config.server_type.standalone"), "<bdi>HQ</bdi>", "<bdi>Branch</bdi>", e.tr("config.backup_none"),
			e.tr("config.restart_ack"))
		for _, w := range []string{e.tr("config.hubs_added"), e.tr("config.hubs_removed"), e.tr("config.unverified_ack"),
			e.tr("config.password_changed"), e.tr("config.cert_changed")} {
			if strings.Contains(body, html.EscapeString(w)) {
				t.Errorf("summary of the same configuration shows %q", w)
			}
		}
		for _, w := range []string{`action="/server/config/restore/apply"`, `name="restart" value="1"`, `action="/server/config/restore/cancel"`} {
			if !strings.Contains(body, w) {
				t.Errorf("page lacks %s", w)
			}
		}
		if got := confirmSum(body); got != sum {
			t.Errorf("sum field %q, want %q", got, sum)
		}
		p, ok := pendingOf(e, server)
		if !ok || p.Sum != sum || !bytes.Equal(p.D, d) || p.Integrity != softcfg.Intact || p.Name != "backup.config" || p.Size != len(sealed) {
			t.Fatalf("pending restore %+v, %v", p, ok)
		}
		if n := e.fake.MethodCount("GetConfig") - gets; n != 1 {
			t.Errorf("%d GetConfig calls", n)
		}
		if e.fake.MethodCount("SetConfig") != 0 {
			t.Error("SetConfig was called")
		}
		// The page shows the restore awaiting confirmation too.
		page := server.get("/server/config")
		if got := confirmSum(page.Body.String()); got != sum {
			t.Errorf("page sum field %q, want %q", got, sum)
		}
		if strings.Contains(e.audit.String(), sum[:12]+`","method":"SetConfig`) {
			t.Error("audit of a restore")
		}
	})

	t.Run("altered", func(t *testing.T) {
		rev := "uint ConfigRevision " + strconv.FormatUint(uint64(e.fake.ConfigRevision()), 10) + "\r\n"
		changed := bytes.Replace(sealed, []byte(rev), []byte("uint ConfigRevision 4242\r\n"), 1)
		if bytes.Equal(changed, sealed) {
			t.Fatalf("no %q in the file", rev)
		}
		r := uploadConfig(t, server, "backup.config", changed)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.integrity.altered"), e.tr("config.unverified_ack"))
		if !strings.Contains(r.Body.String(), `name="unverified" value="1"`) {
			t.Error("no unverified checkbox")
		}
		if p, _ := pendingOf(e, server); p.Integrity != softcfg.Altered || p.Sum == sum || confirmSum(r.Body.String()) != p.Sum {
			t.Errorf("pending restore %s %s, form %s", p.Integrity, p.Sum, confirmSum(r.Body.String()))
		}
	})

	t.Run("unverifiable", func(t *testing.T) {
		r := uploadConfig(t, server, "vpn_server.config", d)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.integrity.unverifiable"), e.tr("config.unverified_ack"), "vpn_server.config")
		if p, _ := pendingOf(e, server); p.Integrity != softcfg.Unverifiable || p.Sum != sum {
			t.Errorf("pending restore %s %s", p.Integrity, p.Sum)
		}
	})

	emptyHash := base64.StdEncoding.EncodeToString([]byte{
		0xf9, 0x6c, 0xea, 0x19, 0x8a, 0xd1, 0xdd, 0x56, 0x17, 0xac,
		0x08, 0x4a, 0x3d, 0x92, 0xc6, 0x10, 0x77, 0x08, 0xc0, 0xef,
	})
	replace := func(t *testing.T, re, with string) []byte {
		t.Helper()
		out := regexp.MustCompile(re).ReplaceAll(d, []byte(with))
		if bytes.Equal(out, d) {
			t.Fatalf("%s does not change the file", re)
		}
		return out
	}
	for _, tc := range []struct {
		code  softcfg.Refusal
		file  func(t *testing.T) []byte
		parse bool // refused before the current configuration is read
	}{
		{softcfg.RefuseNul, func(t *testing.T) []byte { return replace(t, `declare VirtualHUB`, "declare\x00VirtualHUB") }, true},
		{softcfg.RefuseUnreadable, func(t *testing.T) []byte { return []byte("hello\r\n") }, true},
		{softcfg.RefuseNotServer, func(t *testing.T) []byte {
			return replace(t, `declare ServerConfiguration`, "declare ClientConfiguration")
		}, true},
		{softcfg.RefuseEmptyPassword, func(t *testing.T) []byte {
			return replace(t, `byte HashedPassword [^\r]*`, "byte HashedPassword "+emptyHash)
		}, false},
		{softcfg.RefusePanelPort, func(t *testing.T) []byte {
			return replace(t, `bool Enabled true(\r\n\t*uint Port 5555\r\n)`, "bool Enabled false$1")
		}, false},
		{softcfg.RefuseJSONRPCOff, func(t *testing.T) []byte {
			return replace(t, `bool DisableJsonRpcWebApi false`, "bool DisableJsonRpcWebApi true")
		}, false},
		{softcfg.RefuseNoTLS, func(t *testing.T) []byte {
			return replace(t, `bool Tls_Disable1_(\d) false`, "bool Tls_Disable1_$1 true")
		}, false},
		{softcfg.RefuseBadCert, func(t *testing.T) []byte { return replace(t, `\t*byte ServerKey [^\r]*\r\n`, "") }, false},
	} {
		t.Run(string(tc.code), func(t *testing.T) {
			server.post("/server/config/restore/cancel", url.Values{"csrf": {server.sessionCSRF()}})
			if tc.code == softcfg.RefusePanelPort {
				// The panel reaches the server on 5555, a listener of the
				// current configuration.
				saved := e.srv.protectedPort
				e.srv.protectedPort = 5555
				defer func() { e.srv.protectedPort = saved }()
			}
			gets := e.fake.MethodCount("GetConfig")
			n := len(configAudit(e, "config_restore_refused"))
			r := uploadConfig(t, server, "x.config", tc.file(t))
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("config.refused."+string(tc.code)), e.tr("config.restore_title"))
			if strings.Contains(r.Body.String(), `action="/server/config/restore/apply"`) {
				t.Error("a refused file has a confirmation form")
			}
			if _, ok := pendingOf(e, server); ok {
				t.Error("a refused file awaits confirmation")
			}
			if e.fake.MethodCount("SetConfig") != 0 {
				t.Error("SetConfig was called")
			}
			if got := e.fake.MethodCount("GetConfig") - gets; tc.parse && got != 0 || !tc.parse && got != 1 {
				t.Errorf("%d GetConfig calls", got)
			}
			got := configAudit(e, "config_restore_refused")[n:]
			if len(got) != 1 {
				t.Fatalf("audit %q", got)
			}
			for _, w := range []string{`"detail":"` + string(tc.code) + `"`, `"result":"refused"`, `"role":"` + roleServerAdmin + `"`} {
				if !strings.Contains(got[0], w) {
					t.Errorf("audit %s lacks %s", got[0], w)
				}
			}
		})
	}

	t.Run("size", func(t *testing.T) {
		server.post("/server/config/restore/cancel", url.Values{"csrf": {server.sessionCSRF()}})
		n := len(configAudit(e, "config_restore_refused"))
		big := bytes.Repeat([]byte("a"), 8<<20+1)
		r := uploadConfig(t, server, "big.config", big)
		if r.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("code %d\n%.2000s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.refused.too_large"))
		if _, ok := pendingOf(e, server); ok {
			t.Error("a refused file awaits confirmation")
		}
		got := configAudit(e, "config_restore_refused")[n:]
		if len(got) != 1 || !strings.Contains(got[0], `"detail":"too_large"`) {
			t.Errorf("audit %q", got)
		}
		// A request over the limit of the whole form is refused the same way.
		r = uploadConfig(t, server, "big.config", bytes.Repeat([]byte("a"), 9<<20))
		if r.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("9 MiB: code %d\n%.2000s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.refused.too_large"))
		// 8 MiB exactly is within the limit, far over the general one of 1
		// MiB: the file is read, and refused for what it is.
		r = uploadConfig(t, server, "big.config", big[:8<<20])
		if r.Code != http.StatusBadRequest {
			t.Fatalf("8 MiB: code %d\n%.2000s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.refused.unreadable"))
	})

	t.Run("general limit", func(t *testing.T) {
		// The other forms keep the limit of 1 MiB: a body of 2 MiB is cut,
		// the form does not parse and nothing reaches the server.
		before := e.fake.Requests()
		form := url.Values{"csrf": {server.sessionCSRF()}, "type": {"0"}, "host": {strings.Repeat("x", 2<<20)}, "port": {"514"}}
		r := server.do("POST", "/server/log/syslog", form, map[string]string{"X-CSRF-Token": server.sessionCSRF()})
		if r.Code != http.StatusBadRequest {
			t.Errorf("code %d", r.Code)
		}
		if n := e.fake.Requests() - before; n != 0 {
			t.Errorf("%d requests to the server", n)
		}
	})

	t.Run("csrf", func(t *testing.T) {
		gets := e.fake.MethodCount("GetConfig")
		for _, tok := range []string{"", "wrong"} {
			ctype, body := configUploadBody(t, tok, "backup.config", sealed)
			r := sendRaw(server, "POST", "/server/config/restore", ctype, string(body))
			if r.Code != http.StatusForbidden {
				t.Errorf("token %q: code %d", tok, r.Code)
			}
		}
		if _, ok := pendingOf(e, server); ok {
			t.Error("a forged upload awaits confirmation")
		}
		if e.fake.MethodCount("GetConfig") != gets {
			t.Error("GetConfig was called")
		}
	})

	t.Run("hub administrator", func(t *testing.T) {
		ctype, body := configUploadBody(t, hub.sessionCSRF(), "backup.config", bytes.Repeat([]byte("a"), 8<<20+1))
		read := &readTrap{r: bytes.NewReader(body)}
		req := httptest.NewRequest("POST", "/server/config/restore", read)
		req.Header.Set("Content-Type", ctype)
		for k, v := range hub.cookies {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), e.tr("error.forbidden")) {
			t.Errorf("code %d\n%s", rec.Code, rec.Body.String())
		}
		if read.n != 0 {
			t.Errorf("%d bytes of the file read", read.n)
		}
		if _, ok := pendingOf(e, hub); ok {
			t.Error("the Hub administrator has a restore")
		}
		if r := hub.post("/server/config/restore/cancel", url.Values{"csrf": {hub.sessionCSRF()}}); r.Code != http.StatusForbidden {
			t.Errorf("cancel: code %d", r.Code)
		}
	})
}

// readTrap counts the bytes read from r.
type readTrap struct {
	r *bytes.Reader
	n int
}

func (t *readTrap) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.n += n
	return n, err
}

// Hub names with spaces and letters outside ASCII are shown as the server
// spells them, the added and the removed ones.
func TestConfigRestoreHubNames(t *testing.T) {
	e := configured(t)
	server := e.browser()
	server.mustLogin(adminPassword)
	e.fake.SetHubs("DEFAULT", "Ufficio è", "Prova <1>")
	file := downloadConfig(t, server)
	e.fake.SetHubs("DEFAULT", "vecchio hub")
	r := uploadConfig(t, server, "hubs.config", file)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	body := r.Body.String()
	added := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(html.EscapeString(e.tr("config.hubs_added"))) + `(.*?)</span>`).FindStringSubmatch(body)
	removed := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(html.EscapeString(e.tr("config.hubs_removed"))) + `(.*?)</span>`).FindStringSubmatch(body)
	if added == nil || removed == nil {
		t.Fatalf("no added or removed Hubs\n%s", body)
	}
	if !strings.Contains(added[1], "<bdi>Prova &lt;1&gt;</bdi>") || !strings.Contains(added[1], "<bdi>Ufficio è</bdi>") || strings.Contains(added[1], "DEFAULT") {
		t.Errorf("added %q", added[1])
	}
	if !strings.Contains(removed[1], "<bdi>vecchio hub</bdi>") || strings.Contains(removed[1], "DEFAULT") {
		t.Errorf("removed %q", removed[1])
	}
	wantBody(t, r, "<bdi>DEFAULT</bdi>")
}

// Spec 5.4: the copy of the current configuration that the confirmation
// needs, downloaded after the upload.
func TestConfigRestoreBackup(t *testing.T) {
	e, server, _ := propsEnv(t)
	sealed := downloadConfig(t, server) // before any upload: it does not count

	r := uploadConfig(t, server, "backup.config", sealed)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.backup_none"))
	if p, _ := pendingOf(e, server); !p.BackupAt.IsZero() {
		t.Fatalf("a download before the upload counted: %+v", p.BackupAt)
	}

	e.fake.BumpConfigRevision() // the copy is of what the server has now
	e.clock.Add(3*time.Minute + 30*time.Second)
	downloadConfig(t, server)
	p, ok := pendingOf(e, server)
	if !ok || !p.BackupAt.Equal(e.clock.Now()) || p.BackupRevision != e.fake.ConfigRevision() {
		t.Fatalf("after the download: %+v, %v (revision %d)", p, ok, e.fake.ConfigRevision())
	}
	page := server.get("/server/config")
	wantBody(t, page, e.tr("config.backup_done", "12:03"))
	if strings.Contains(page.Body.String(), html.EscapeString(e.tr("config.backup_none"))) {
		t.Error("the page still asks for the copy")
	}

	// A second upload replaces the first and wants a new copy.
	other := downloadConfig(t, server)
	_, _, otherSum := softcfg.Unseal(other)
	r = uploadConfig(t, server, "other.config", other)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	if p, _ := pendingOf(e, server); p.Sum != otherSum || p.Name != "other.config" || !p.BackupAt.IsZero() || p.BackupRevision != 0 {
		t.Fatalf("after a second upload: %+v", p)
	}
	wantBody(t, r, e.tr("config.backup_none"), "other.config")

	// Cancel drops it.
	r = server.post("/server/config/restore/cancel", url.Values{"csrf": {server.sessionCSRF()}})
	wantRedirect(t, r, "/server/config")
	if _, ok := pendingOf(e, server); ok {
		t.Fatal("the restore is still there after cancel")
	}
	page = server.get("/server/config")
	if strings.Contains(page.Body.String(), `name="sum"`) {
		t.Error("the page still shows the restore")
	}
	// Without the token, cancel is refused like the other forms.
	uploadConfig(t, server, "backup.config", sealed)
	if r := server.post("/server/config/restore/cancel", url.Values{}); r.Code != http.StatusForbidden {
		t.Errorf("cancel without token: code %d", r.Code)
	}
	if _, ok := pendingOf(e, server); !ok {
		t.Fatal("a forged cancel dropped the restore")
	}

	// Logout drops it.
	id := server.cookies[SessionCookie]
	wantRedirect(t, server.post("/logout", url.Values{"csrf": {server.sessionCSRF()}}), "/login")
	if _, ok := e.srv.pending.Get(id); ok {
		t.Fatal("the restore is still there after logout")
	}
}

// Ruling R8: a refused upload that passed the CSRF check replaces the restore
// awaiting confirmation as an accepted one would, so the refusal is not shown
// above a file the user meant to replace; a refusal for size, which comes
// before the CSRF check, leaves it.
func TestConfigRestoreRefusalDropsPending(t *testing.T) {
	e, server, _ := propsEnv(t)
	sealed := downloadConfig(t, server)
	d, _, _ := softcfg.Unseal(sealed)
	jsonOff := bytes.Replace(d, []byte("bool DisableJsonRpcWebApi false"), []byte("bool DisableJsonRpcWebApi true"), 1)
	if bytes.Equal(jsonOff, d) {
		t.Fatal("no DisableJsonRpcWebApi in the file")
	}

	upload := func() {
		t.Helper()
		if r := uploadConfig(t, server, "backup.config", sealed); r.Code != http.StatusOK {
			t.Fatalf("upload: code %d\n%s", r.Code, r.Body.String())
		}
		if _, ok := pendingOf(e, server); !ok {
			t.Fatal("no restore awaiting confirmation after the upload")
		}
	}

	upload()
	r := uploadConfig(t, server, "big.config", bytes.Repeat([]byte("a"), 8<<20+1))
	if r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: code %d", r.Code)
	}
	if _, ok := pendingOf(e, server); !ok {
		t.Fatal("a refusal before the CSRF check dropped the restore")
	}
	wantBody(t, r, e.tr("config.refused.too_large"), e.tr("config.pending_title"))

	for _, tc := range []struct {
		name string
		file []byte
		code softcfg.Refusal
	}{
		{"file alone", []byte("hello\r\n"), softcfg.RefuseUnreadable},
		{"against the server", jsonOff, softcfg.RefuseJSONRPCOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upload()
			r := uploadConfig(t, server, "x.config", tc.file)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			if _, ok := pendingOf(e, server); ok {
				t.Error("the restore awaiting confirmation is still there")
			}
			wantBody(t, r, e.tr("config.refused."+string(tc.code)))
			body := r.Body.String()
			if strings.Contains(body, html.EscapeString(e.tr("config.pending_title"))) || strings.Contains(body, `name="sum"`) {
				t.Error("the page shows a restore under the refusal")
			}
		})
	}
}

// The page an upload answers with is not the restore the store holds: a
// download in another tab of the session, which marks the copy while the
// page renders, does not race with it (run with -race).
func TestConfigRestoreUploadRaceWithDownload(t *testing.T) {
	e, server, _ := propsEnv(t)
	sealed := downloadConfig(t, server)
	id := server.cookies[SessionCookie]
	ctype, body := configUploadBody(t, server.sessionCSRF(), "backup.config", sealed)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := uint32(0); ; i++ {
			select {
			case <-stop:
				return
			default:
				e.srv.pending.MarkBackup(id, e.clock.Now(), i)
			}
		}
	}()
	for i := 0; i < 5; i++ {
		r := sendRaw(server, "POST", "/server/config/restore", ctype, string(body))
		if r.Code != http.StatusOK {
			close(stop)
			<-done
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
	}
	close(stop)
	<-done
}

// readyRestore uploads file as the restore awaiting confirmation of the
// browser's session and downloads the copy of the current configuration
// the confirmation needs; it returns the sum of the form.
func readyRestore(t *testing.T, e *env, b *browser, file []byte) string {
	t.Helper()
	r := uploadConfig(t, b, "restore.config", file)
	if r.Code != http.StatusOK {
		t.Fatalf("upload: code %d\n%s", r.Code, r.Body.String())
	}
	downloadConfig(t, b)
	p, ok := pendingOf(e, b)
	if !ok || !p.BackupDone() {
		t.Fatalf("no restore ready: %+v", p)
	}
	return p.Sum
}

// applyForm is the confirmation form of a restore with the restart box
// ticked.
func applyForm(b *browser, sum string) url.Values {
	return url.Values{"csrf": {b.sessionCSRF()}, "sum": {sum}, "restart": {"1"}}
}

// fastRestart shortens the wait for the restart of the server in a test.
func fastRestart(e *env, wait time.Duration) {
	e.srv.restart = restartTiming{wait: wait, poll: 10 * time.Millisecond}
}

// createHub creates a Virtual Hub on the fake through the API, as the server
// administrator: the Hubs already there keep their settings.
func createHub(t *testing.T, e *env, name string) {
	t.Helper()
	if _, err := e.srv.d.API.CreateHub(context.Background(), rpc.Credential{Password: adminPassword}, rpcapi.CreateHub{HubName: name, Online: true}); err != nil {
		t.Fatal(err)
	}
}

// fakeHubNames are the names of the Virtual Hubs of the fake.
func fakeHubNames(e *env) []string {
	var out []string
	for _, h := range e.fake.Hubs() {
		out = append(out, h.Name)
	}
	return out
}

// sessionLive tells whether the browser's session is still valid.
func sessionLive(e *env, b *browser) bool {
	return e.srv.d.Sessions.Live(b.cookies[SessionCookie])
}

func TestConfigRestoreApplyRefused(t *testing.T) {
	e, server, hub := propsEnv(t)
	sealed := downloadConfig(t, server)
	d, _, _ := softcfg.Unseal(sealed)
	apply := func(form url.Values) *httptest.ResponseRecorder {
		return server.post("/server/config/restore/apply", form)
	}

	t.Run("no restore", func(t *testing.T) {
		r := apply(applyForm(server, "00"))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.pending_none"))
	})

	sum := readyRestore(t, e, server, sealed)
	t.Run("restart box", func(t *testing.T) {
		form := applyForm(server, sum)
		form.Del("restart")
		r := apply(form)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.restart_required"), `id="restart-e"`)
	})
	t.Run("sum of another file", func(t *testing.T) {
		r := apply(applyForm(server, strings.Repeat("0", 64)))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.pending_changed"))
		if confirmSum(r.Body.String()) != sum {
			t.Error("the page does not show the restore awaiting confirmation")
		}
	})
	t.Run("stale copy", func(t *testing.T) {
		e.fake.BumpConfigRevision()
		defer readyRestore(t, e, server, sealed)
		r := apply(applyForm(server, sum))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.backup_stale"))
		if _, ok := pendingOf(e, server); !ok {
			t.Error("the restore is gone")
		}
	})
	t.Run("no copy", func(t *testing.T) {
		if r := uploadConfig(t, server, "restore.config", sealed); r.Code != http.StatusOK {
			t.Fatalf("upload: code %d", r.Code)
		}
		r := apply(applyForm(server, sum))
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.need_backup"))
	})
	t.Run("unverified box", func(t *testing.T) {
		altered := bytes.Replace(sealed, []byte("bool Online true"), []byte("bool Online false"), 1)
		if bytes.Equal(altered, sealed) {
			t.Fatal("no Online in the file")
		}
		asum := readyRestore(t, e, server, altered)
		r := apply(applyForm(server, asum))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.unverified_required"), `id="unverified-e"`)
		// Unverifiable, the same.
		usum := readyRestore(t, e, server, d)
		if r := apply(applyForm(server, usum)); r.Code != http.StatusBadRequest {
			t.Fatalf("unverifiable: code %d", r.Code)
		}
	})
	t.Run("csrf", func(t *testing.T) {
		form := applyForm(server, sum)
		form.Del("csrf")
		if r := apply(form); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
	})
	t.Run("hub administrator", func(t *testing.T) {
		r := hub.post("/server/config/restore/apply", url.Values{"csrf": {hub.sessionCSRF()}, "sum": {sum}, "restart": {"1"}})
		if r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
	})
	if n := e.fake.MethodCount("SetConfig"); n != 0 {
		t.Errorf("%d SetConfig calls", n)
	}
	if got := configAudit(e, "config_restored"); len(got) != 0 {
		t.Errorf("audit %q", got)
	}
}

// The checks and the summary of the upload are judged again at the
// confirmation, against the configuration read under the gate: a server that
// changed without a new ConfigRevision is refused (409), nothing is sent and
// the restore still awaits confirmation.
func TestConfigRestoreApplySummaryChanged(t *testing.T) {
	refused := func(t *testing.T, e *env, server *browser, form url.Values) {
		t.Helper()
		gets := e.fake.MethodCount("GetConfig")
		r := server.post("/server/config/restore/apply", form)
		if r.Code != http.StatusConflict {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("config.summary_changed"))
		if e.fake.MethodCount("GetConfig") != gets+1 {
			t.Error("the current configuration was not read again")
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig calls", n)
		}
		if p, ok := pendingOf(e, server); !ok || p.Sum != form.Get("sum") {
			t.Error("the restore no longer awaits confirmation")
		}
		if got := configAudit(e, "config_restored"); len(got) != 0 {
			t.Errorf("audit %q", got)
		}
	}

	t.Run("summary", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		sealed := downloadConfig(t, server)
		sum := readyRestore(t, e, server, sealed)
		// The fake keeps its ConfigRevision: the copy is not stale.
		createHub(t, e, "TEMP")
		refused(t, e, server, applyForm(server, sum))
	})
	t.Run("checks", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		sealed := downloadConfig(t, server)
		off := regexp.MustCompile(`bool Enabled true(\r\n\t*uint Port 5555\r\n)`).ReplaceAll(sealed, []byte("bool Enabled false$1"))
		if bytes.Equal(off, sealed) {
			t.Fatal("no listener 5555 in the file")
		}
		sum := readyRestore(t, e, server, off)
		// The summary is the same; the panel's port, judged again, is not
		// in the file.
		e.srv.protectedPort = 5555
		form := applyForm(server, sum)
		form.Set("unverified", "1")
		refused(t, e, server, form)
	})
}

// A pin store that cannot be read before SetConfig: nothing is sent, an
// error page, the restore still awaits confirmation.
func TestConfigRestoreApplyPinUnreadable(t *testing.T) {
	e, server, _ := propsEnv(t)
	sealed := downloadConfig(t, server)
	sum := readyRestore(t, e, server, sealed)
	// The handler's store only: the RPC client keeps its own.
	e.srv.d.Pins = rpc.PinStore{Path: t.TempDir()}
	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	if r.Code != http.StatusInternalServerError {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("error.internal"))
	if n := e.fake.MethodCount("SetConfig"); n != 0 {
		t.Errorf("%d SetConfig calls", n)
	}
	if p, ok := pendingOf(e, server); !ok || p.Sum != sum {
		t.Error("the restore no longer awaits confirmation")
	}
	if got := configAudit(e, "config_restored"); len(got) != 0 {
		t.Errorf("audit %q", got)
	}
	if !strings.Contains(e.audit.String(), "pin") {
		t.Errorf("the failure is not logged\n%s", e.audit.String())
	}
}

// A pin store that cannot be read once the server is back: the certificate
// cannot be compared, so the outcome is "unverified", not "verified" on an
// empty pin, and the failure is logged.
func TestConfigRestoreVerifyPinUnreadable(t *testing.T) {
	e, server, _ := propsEnv(t)
	_, _, _, file, refusals := softcfg.Read(downloadConfig(t, server))
	if len(refusals) != 0 {
		t.Fatalf("refusals %v", refusals)
	}
	e.srv.d.Pins = rpc.PinStore{Path: t.TempDir()}
	var res restoreResult
	e.srv.verifyRestore(context.Background(), rpc.Credential{Password: adminPassword}, file, &res)
	if res.Outcome != restoreUnverified {
		t.Errorf("outcome %q, want %q", res.Outcome, restoreUnverified)
	}
	if res.CertPresented != "" || len(res.HubsMissing) != 0 || len(res.HubsExtra) != 0 {
		t.Errorf("result %+v", res)
	}
	if !strings.Contains(e.audit.String(), "pin") {
		t.Errorf("the failure is not logged\n%s", e.audit.String())
	}
}

func TestConfigRestoreApply(t *testing.T) {
	e, server, hub := propsEnv(t)
	other := e.browser()
	other.mustLogin(adminPassword)
	sealed := downloadConfig(t, server)
	_, _, sum := softcfg.Unseal(sealed)
	createHub(t, e, "TEMP")
	readyRestore(t, e, server, sealed)

	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.result_title"), e.tr("config.outcome.verified"), e.tr("config.sessions_closed", 2))
	if got := fakeHubNames(e); strings.Join(got, ",") != "HQ,Branch" {
		t.Errorf("hubs of the server %q", got)
	}
	if e.fake.Restarts() != 1 {
		t.Errorf("%d restarts", e.fake.Restarts())
	}
	if !bytes.Equal(e.fake.LastConfig(), mustUnseal(t, sealed)) {
		t.Error("SetConfig was not sent the file without its line and BOM")
	}
	if _, ok := pendingOf(e, server); ok {
		t.Error("the restore still awaits confirmation")
	}
	if strings.Contains(r.Body.String(), `name="sum"`) {
		t.Error("the page shows a restore to confirm")
	}
	got := configAudit(e, "config_restored")
	if len(got) != 1 {
		t.Fatalf("audit %q", got)
	}
	for _, w := range []string{`"method":"SetConfig"`, `"object":"` + sum[:12] + `"`, `"detail":"intact"`, `"result":"verified"`, `"role":"` + roleServerAdmin + `"`} {
		if !strings.Contains(got[0], w) {
			t.Errorf("audit %s lacks %s", got[0], w)
		}
	}
	if strings.Contains(got[0], "TEMP") || strings.Contains(got[0], "HQ") {
		t.Errorf("audit names Hubs: %s", got[0])
	}
	if !regexp.MustCompile(`"msg":"config restore".*"outcome":"verified".*"sessions_closed":2`).MatchString(e.audit.String()) {
		t.Errorf("no log line of the restore\n%s", e.audit.String())
	}
	// The other sessions are closed, a server administrator's and a Hub
	// administrator's; the own one goes on.
	if sessionLive(e, other) || sessionLive(e, hub) {
		t.Error("another session is still valid")
	}
	wantRedirect(t, other.get("/dashboard"), "/login")
	if r := server.get("/server/config"); r.Code != http.StatusOK {
		t.Errorf("own session: code %d", r.Code)
	}
}

func mustUnseal(t *testing.T, sealed []byte) []byte {
	t.Helper()
	d, integ, _ := softcfg.Unseal(sealed)
	if integ != softcfg.Intact {
		t.Fatalf("file %s", integ)
	}
	return d
}

// Review focus 1: the old server answers for a while after SetConfig; its
// StartTime does not count as the restart.
func TestConfigRestoreApplyWaitsForRestart(t *testing.T) {
	e, server, _ := propsEnv(t)
	e.fake.SetRestartDelay(500 * time.Millisecond)
	sealed := downloadConfig(t, server)
	createHub(t, e, "TEMP")
	sum := readyRestore(t, e, server, sealed)
	polls := e.fake.MethodCount("GetServerStatus")
	start := time.Now()
	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.outcome.verified"))
	if e.fake.Restarts() != 1 || time.Since(start) < 500*time.Millisecond {
		t.Errorf("answered before the restart: %d restarts after %v", e.fake.Restarts(), time.Since(start))
	}
	// The old server was asked, and did not count.
	if n := e.fake.MethodCount("GetServerStatus") - polls; n < 3 {
		t.Errorf("%d GetServerStatus", n)
	}
	if slices.Contains(fakeHubNames(e), "TEMP") {
		t.Error("TEMP is still there")
	}
}

// replaceCert puts a new certificate and key in a configuration file.
func replaceCert(t *testing.T, d []byte) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "restored"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	b64 := base64.StdEncoding.EncodeToString
	out := regexp.MustCompile(`byte ServerCert [^\r]*`).ReplaceAll(d, []byte("byte ServerCert "+b64(der)))
	out = regexp.MustCompile(`byte ServerKey [^\r]*`).ReplaceAll(out, []byte("byte ServerKey "+b64(keyDER)))
	if bytes.Equal(out, d) {
		t.Fatal("no certificate in the file")
	}
	return out, cert
}

// A file with another certificate: the panel trusts that one, and only
// that one, and goes on working.
func TestConfigRestoreApplyCertificate(t *testing.T) {
	e, server, _ := propsEnv(t)
	d := mustUnseal(t, downloadConfig(t, server))
	withCert, cert := replaceCert(t, d)
	file, _ := softcfg.Seal(withCert)
	sum := readyRestore(t, e, server, file)
	if p, _ := pendingOf(e, server); !p.Diff.CertChanged {
		t.Fatal("the summary does not see the new certificate")
	}
	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.outcome.verified"))
	pin, ok, err := e.pins.Load()
	if err != nil || !ok || pin != rpc.Fingerprint(cert.Raw) {
		t.Fatalf("pin %q %v %v, want %s", pin, ok, err, rpc.Fingerprint(cert.Raw))
	}
	if !e.fake.Cert().Equal(cert) {
		t.Fatal("the fake does not present the certificate of the file")
	}
	if r := server.get("/server/certificate"); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "restored") {
		t.Errorf("certificate page: code %d", r.Code)
	}
}

// A server that presents yet another certificate after the restart is not
// trusted: the outcome is different.
func TestConfigRestoreApplyThirdCertificate(t *testing.T) {
	e, server, _ := propsEnv(t)
	d := mustUnseal(t, downloadConfig(t, server))
	withCert, cert := replaceCert(t, d)
	file, _ := softcfg.Seal(withCert)
	sum := readyRestore(t, e, server, file)
	e.fake.OnRestart(e.fake.NewCert)
	pinBefore, _, _ := e.pins.Load()
	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.outcome.different"), e.tr("config.check_different"), e.tr("config.diff_cert", rpc.Fingerprint(e.fake.Cert().Raw)))
	if pin, _, _ := e.pins.Load(); pin != pinBefore || pin == rpc.Fingerprint(cert.Raw) {
		t.Errorf("pin %s, before %s", pin, pinBefore)
	}
	if got := configAudit(e, "config_restored"); len(got) != 1 || !strings.Contains(got[0], `"result":"different"`) {
		t.Errorf("audit %q", got)
	}
}

// The server comes back with Hubs that are not those of the file.
func TestConfigRestoreApplyDifferent(t *testing.T) {
	e, server, _ := propsEnv(t)
	sealed := downloadConfig(t, server)
	sum := readyRestore(t, e, server, sealed)
	e.fake.OnRestart(func() { e.fake.SetHubs("hq", "Extra") })
	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.outcome.different"), e.tr("config.check_different"),
		e.tr("config.diff_hubs_missing")+" <bdi>Branch</bdi>", e.tr("config.diff_hubs_extra")+" <bdi>Extra</bdi>")
	// "hq" is HQ for SoftEther.
	if strings.Contains(r.Body.String(), "<bdi>hq</bdi>") || strings.Contains(r.Body.String(), "<bdi>HQ</bdi>") {
		t.Error("HQ is listed as a difference")
	}
	if got := configAudit(e, "config_restored"); len(got) != 1 || !strings.Contains(got[0], `"result":"different"`) || strings.Contains(got[0], "Extra") {
		t.Errorf("audit %q", got)
	}
}

// Review focus 4: the restore changes the administrator password; the
// session that restored ends on the login page, which says why.
func TestConfigRestoreApplyPasswordChanged(t *testing.T) {
	e, server, hub := propsEnv(t)
	sealed := downloadConfig(t, server)
	sum := readyRestore(t, e, server, sealed)
	e.fake.OnRestart(func() { e.fake.SetPassword("nuova") })
	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	wantRedirect(t, r, "/login?notice=config.restored_relogin")
	if _, ok := server.cookies[SessionCookie]; ok {
		t.Error("the session cookie is still there")
	}
	if sessionLive(e, hub) {
		t.Error("the other session is still valid")
	}
	if e.srv.d.Sessions.DestroyOthers("") != 0 {
		t.Error("a session is left")
	}
	if got := configAudit(e, "config_restored"); len(got) != 1 || !strings.Contains(got[0], `"result":"unverified"`) {
		t.Errorf("audit %q", got)
	}
	wantBody(t, server.get("/login?notice=config.restored_relogin"), e.tr("config.restored_relogin"))
	server.mustLogin("nuova")
}

// The server does not come back within the wait: unverified, and the page
// says what to check.
func TestConfigRestoreApplyNoRestart(t *testing.T) {
	e, server, _ := propsEnv(t)
	fastRestart(e, 300*time.Millisecond)
	sealed := downloadConfig(t, server)
	sum := readyRestore(t, e, server, sealed)
	release := make(chan struct{})
	defer close(release)
	e.fake.OnRestart(func() { <-release })
	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.outcome.unverified"), e.tr("config.check_unverified"))
	if got := configAudit(e, "config_restored"); len(got) != 1 || !strings.Contains(got[0], `"result":"unverified"`) {
		t.Errorf("audit %q", got)
	}
	if _, ok := pendingOf(e, server); ok {
		t.Error("the restore still awaits confirmation")
	}
}

// SetConfig refused: nothing changed, the restore still awaits confirmation
// and no session is closed.
func TestConfigRestoreApplyFailed(t *testing.T) {
	e, server, hub := propsEnv(t)
	sealed := downloadConfig(t, server)
	sum := readyRestore(t, e, server, sealed)
	e.fake.RefuseOnce("SetConfig", 1)
	r := server.post("/server/config/restore/apply", applyForm(server, sum))
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.outcome.failed"), e.tr("error.api", 1))
	if p, ok := pendingOf(e, server); !ok || p.Sum != sum {
		t.Error("the restore no longer awaits confirmation")
	}
	if confirmSum(r.Body.String()) != sum {
		t.Error("the page does not offer the confirmation again")
	}
	if !sessionLive(e, hub) {
		t.Error("a session was closed")
	}
	if e.fake.Restarts() != 0 {
		t.Error("the server restarted")
	}
	if got := configAudit(e, "config_restored"); len(got) != 1 || !strings.Contains(got[0], `"result":"failed"`) {
		t.Errorf("audit %q", got)
	}
}

// A request the browser cancels after SetConfig: the wait and the check go
// on, detached from it, and the restore is recorded.
func TestConfigRestoreApplyCanceled(t *testing.T) {
	e, server, _ := propsEnv(t)
	sealed := downloadConfig(t, server)
	createHub(t, e, "TEMP")
	sum := readyRestore(t, e, server, sealed)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.fake.OnRestart(cancel)
	req := httptest.NewRequest("POST", "/server/config/restore/apply", strings.NewReader(applyForm(server, sum).Encode())).WithContext(ctx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range server.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	e.srv.ServeHTTP(httptest.NewRecorder(), req)
	if ctx.Err() == nil {
		t.Fatal("the request was not canceled")
	}
	if got := configAudit(e, "config_restored"); len(got) != 1 || !strings.Contains(got[0], `"result":"verified"`) {
		t.Errorf("audit %q", got)
	}
	if slices.Contains(fakeHubNames(e), "TEMP") {
		t.Error("TEMP is still there")
	}
}

// Ruling R9: a restore awaiting confirmation goes with its session.
func TestConfigRestorePendingDiesWithSession(t *testing.T) {
	e, server, _ := propsEnv(t)
	sealed := downloadConfig(t, server)
	readyRestore(t, e, server, sealed)
	id := server.cookies[SessionCookie]

	// Expired: the sweep of the probe loop drops it.
	e.clock.Add(e.cfg.SessionIdle + time.Minute)
	e.srv.ProbeOnce(context.Background())
	if _, ok := e.srv.pending.Get(id); ok {
		t.Fatal("the restore of an expired session is still there")
	}

	// A new login over a session drops the restore of the old one.
	server.mustLogin(adminPassword)
	readyRestore(t, e, server, sealed)
	id = server.cookies[SessionCookie]
	again := e.browser()
	tok := again.formCSRF("/login")
	again.cookies[SessionCookie] = id
	wantRedirect(t, again.post("/login", url.Values{"csrf": {tok}, "password": {adminPassword}}), "/dashboard")
	if sessionLive(e, server) {
		t.Fatal("the replaced session is still valid")
	}
	if _, ok := e.srv.pending.Get(id); ok {
		t.Fatal("the restore of a replaced session is still there")
	}

	// The server no longer takes the password of the session.
	server = again
	readyRestore(t, e, server, sealed)
	id = server.cookies[SessionCookie]
	e.fake.SetPassword(otherPassword)
	server.get("/server/config/download")
	if sessionLive(e, server) {
		t.Fatal("the session is still valid")
	}
	if _, ok := e.srv.pending.Get(id); ok {
		t.Fatal("the restore of a session gone unauthorized is still there")
	}
}

// postAsync posts form to target with the browser's cookies as they are now,
// in a goroutine: the browser itself is not touched, so several requests of
// one session can run at once. The channel gets the response.
func postAsync(e *env, b *browser, target string, form url.Values) <-chan *httptest.ResponseRecorder {
	cookies := maps.Clone(b.cookies)
	out := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest("POST", target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range cookies {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		out <- rec
	}()
	return out
}

// waitFor waits, up to 5 s, for cond.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A second confirmation of the same restore (double click, second tab) that
// comes while the first is applied waits for it, then finds the restore
// consumed: one SetConfig, one restart.
func TestConfigRestoreApplyTwice(t *testing.T) {
	e, server, _ := propsEnv(t)
	e.fake.SetRestartDelay(300 * time.Millisecond)
	sealed := downloadConfig(t, server)
	createHub(t, e, "TEMP")
	sum := readyRestore(t, e, server, sealed)
	form := applyForm(server, sum)

	first := postAsync(e, server, "/server/config/restore/apply", form)
	waitFor(t, "the first SetConfig", func() bool { return e.fake.MethodCount("SetConfig") == 1 })
	second := postAsync(e, server, "/server/config/restore/apply", form)
	r1, r2 := <-first, <-second
	if r1.Code != http.StatusOK || !strings.Contains(r1.Body.String(), html.EscapeString(e.tr("config.outcome.verified"))) {
		t.Errorf("first: code %d\n%s", r1.Code, r1.Body.String())
	}
	if r2.Code != http.StatusConflict {
		t.Fatalf("second: code %d\n%s", r2.Code, r2.Body.String())
	}
	wantBody(t, r2, e.tr("config.pending_none"))
	time.Sleep(400 * time.Millisecond) // a second restart would come by now
	if n, rs := e.fake.MethodCount("SetConfig"), e.fake.Restarts(); n != 1 || rs != 1 {
		t.Errorf("%d SetConfig, %d restarts", n, rs)
	}
	if got := configAudit(e, "config_restored"); len(got) != 1 {
		t.Errorf("audit %q", got)
	}
}

// Review focus 3, while a restore is under way: a confirmation that waits
// for the lock, of a file another upload has replaced meanwhile, is refused.
func TestConfigRestoreApplyQueuedAfterUpload(t *testing.T) {
	e, server, _ := propsEnv(t)
	sealed := downloadConfig(t, server)
	sum := readyRestore(t, e, server, sealed)
	form := applyForm(server, sum)

	unlock := e.srv.objects.Lock("server-config") // a restore under way
	queued := postAsync(e, server, "/server/config/restore/apply", form)
	time.Sleep(100 * time.Millisecond) // the confirmation is queued on the lock
	createHub(t, e, "TEMP")
	other := downloadConfig(t, server)
	_, _, otherSum := softcfg.Unseal(other)
	if r := uploadConfig(t, server, "other.config", other); r.Code != http.StatusOK {
		t.Fatalf("upload: code %d", r.Code)
	}
	unlock()
	r := <-queued
	if r.Code != http.StatusConflict {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("config.pending_changed"))
	if confirmSum(r.Body.String()) != otherSum {
		t.Error("the page does not show the restore awaiting confirmation now")
	}
	if n := e.fake.MethodCount("SetConfig"); n != 0 {
		t.Errorf("%d SetConfig", n)
	}
}
