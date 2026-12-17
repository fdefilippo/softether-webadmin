// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// syslogSaved is the Syslog tab with the notice key.
func syslogSaved(key string) string { return withNotice(syslogPath, key) }

// syslogPost posts the Syslog form with b's CSRF token and the pairs kv; a
// name given twice is sent twice.
func syslogPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	f := url.Values{"csrf": {b.sessionCSRF()}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return b.post(syslogPath, f)
}

// syslogState fails unless the fake holds want.
func wantSyslogState(t *testing.T, e *env, want rpcapi.SyslogSetting) {
	t.Helper()
	if got := e.fake.Syslog(); !reflect.DeepEqual(got, want) {
		t.Errorf("state %+v, want %+v", got, want)
	}
}

// syslogMenu is the <option> elements of the menu of the form.
func syslogMenu(t *testing.T, form string) []logOption {
	t.Helper()
	sel := logSelect(form, "type")
	if sel == "" {
		t.Fatalf("no menu in the form:\n%s", form)
	}
	return logOptions(sel)
}

// syslogField is the value attribute of the text field name of the form.
func syslogField(t *testing.T, form, name string) string {
	t.Helper()
	ins := logInputs(form, name)
	if len(ins) != 1 {
		t.Fatalf("%s fields: %v", name, ins)
	}
	m := regexp.MustCompile(`value="([^"]*)"`).FindStringSubmatch(ins[0])
	if m == nil {
		t.Fatalf("%s has no value: %s", name, ins[0])
	}
	return strings.NewReplacer("&#34;", `"`, "&amp;", "&").Replace(m[1])
}

// syslogSent is what a browser sends from the form: what logSent sends, and
// the text fields with their value.
func syslogSent(t *testing.T, form string) url.Values {
	v := logSent(form)
	for _, name := range []string{"host", "port"} {
		v.Set(name, syslogField(t, form, name))
	}
	return v
}

func TestSyslogPage(t *testing.T) {
	t.Run("new server", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		r := server.get(syslogPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		body := r.Body.String()
		wantBody(t, r, e.tr("syslog.intro"), e.tr("syslog.resolve_note"), e.tr("syslog.save"))
		nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
		if strings.Count(nav, "<a ") != 2 || !strings.Contains(nav, `href="/server/log/syslog" aria-current="page">`+e.tr("serverlog.tab_syslog")) ||
			!strings.Contains(nav, `href="/server/log">`+e.tr("serverlog.tab_files")) {
			t.Errorf("tabs:\n%s", nav)
		}
		if !strings.Contains(body, `<a href="/server/log" aria-current="true"><svg`) {
			t.Error("menu item not current")
		}
		if !strings.Contains(body, ` aria-describedby="host-h"><span class="hint" id="host-h">`) || strings.Contains(body, "host-e") {
			t.Error("without an error the host field describes only its hint")
		}
		f := formOf(body, syslogPath)
		if f == "" {
			t.Fatalf("no form:\n%s", body)
		}
		opts := syslogMenu(t, f)
		if len(opts) != 4 {
			t.Fatalf("options %v", opts)
		}
		for i, o := range opts {
			if o.Value != string(rune('0'+i)) || o.Text != e.tr("syslog.type_"+string(rune('0'+i))) || o.Selected != (i == 0) {
				t.Errorf("option %d: %+v", i, o)
			}
		}
		if got := syslogField(t, f, "host"); got != "" {
			t.Errorf("host %q", got)
		}
		if got := syslogField(t, f, "port"); got != "514" {
			t.Errorf("port %q", got)
		}
		if strings.Contains(body, "disabled") {
			t.Error("a disabled field")
		}
		if strings.Contains(body, e.tr("syslog.unsupported")) {
			t.Error("unsupported text on a server that supports syslog")
		}
	})
	t.Run("values", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetSyslogState(rpcapi.SyslogSetting{SaveType: 3, Hostname: "192.0.2.10", Port: 1514})
		f := formOf(server.get(syslogPath).Body.String(), syslogPath)
		for i, o := range syslogMenu(t, f) {
			if o.Selected != (i == 3) {
				t.Errorf("option %d: %+v", i, o)
			}
		}
		if h, p := syslogField(t, f, "host"), syslogField(t, f, "port"); h != "192.0.2.10" || p != "1514" {
			t.Errorf("host %q port %q", h, p)
		}
	})
	t.Run("out of range", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetSyslogState(rpcapi.SyslogSetting{SaveType: 9, Hostname: "h", Port: 70000})
		f := formOf(server.get(syslogPath).Body.String(), syslogPath)
		opts := syslogMenu(t, f)
		if len(opts) != 5 || opts[0].Value != "" || !opts[0].Selected || opts[0].Text != e.tr("syslog.unknown", "9") {
			t.Errorf("options %v", opts)
		}
		for _, o := range opts[1:] {
			if o.Selected {
				t.Errorf("option selected: %+v", o)
			}
		}
		if got := syslogField(t, f, "port"); got != "70000" {
			t.Errorf("port %q", got)
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetCaps("b_support_syslog", 0)
		r := server.get(syslogPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, e.tr("syslog.unsupported"))
		if strings.Contains(r.Body.String(), "<form method=\"post\" action=\""+syslogPath) || strings.Contains(r.Body.String(), `name="type"`) {
			t.Error("a form on a server without syslog")
		}
		if e.fake.MethodCount("GetSysLog") != 0 {
			t.Error("GetSysLog asked of a server without syslog")
		}
	})
	t.Run("hub admin", func(t *testing.T) {
		_, _, hub := propsEnv(t)
		if r := hub.get(syslogPath); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		if r := syslogPost(hub, "type", "1", "host", "h", "port", "1"); r.Code != http.StatusForbidden {
			t.Errorf("post: code %d", r.Code)
		}
	})
	t.Run("read fails", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("GetSysLog", 1)
		if r := server.get(syslogPath); r.Code == http.StatusOK {
			t.Errorf("code %d", r.Code)
		}
	})
}

func TestSyslogNotices(t *testing.T) {
	e, server, _ := propsEnv(t)
	for key, warn := range map[string]bool{"syslog.saved": false, "syslog.not_applied": true, "syslog.unverified": true} {
		r := server.get(syslogSaved(key))
		class := `class="alert ok"`
		if warn {
			class = `class="alert warn"`
		}
		wantBody(t, r, class, e.tr(key))
	}
	if r := server.get(syslogSaved("syslog.other")); strings.Contains(r.Body.String(), "syslog.other") || strings.Contains(r.Body.String(), `role="status"`) {
		t.Error("a notice outside the list")
	}
}

func TestSyslogSave(t *testing.T) {
	cases := []struct {
		name string
		kv   []string
		want rpcapi.SyslogSetting
	}{
		{"server logs", []string{"type", "1", "host", " syslog.example.lan ", "port", "514"}, rpcapi.SyslogSetting{SaveType: 1, Hostname: "syslog.example.lan", Port: 514}},
		{"hub logs", []string{"type", "2", "host", "10.0.0.1", "port", "65535"}, rpcapi.SyslogSetting{SaveType: 2, Hostname: "10.0.0.1", Port: 65535}},
		{"all logs", []string{"type", "3", "host", "h", "port", "1"}, rpcapi.SyslogSetting{SaveType: 3, Hostname: "h", Port: 1}},
		{"off keeps the server", []string{"type", "0", "host", "keep.me", "port", ""}, rpcapi.SyslogSetting{SaveType: 0, Hostname: "keep.me", Port: 0}},
		{"off with all", []string{"type", "0", "host", "", "port", ""}, rpcapi.SyslogSetting{}},
		{"off with a port", []string{"type", "0", "host", "keep.me", "port", "1514"}, rpcapi.SyslogSetting{SaveType: 0, Hostname: "keep.me", Port: 1514}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, server, _ := propsEnv(t)
			r := syslogPost(server, c.kv...)
			wantRedirect(t, r, syslogSaved("syslog.saved"))
			wantSyslogState(t, e, c.want)
			if got := e.fake.MethodCount("SetSysLog"); got != 1 {
				t.Errorf("%d SetSysLog", got)
			}
			wantBody(t, server.get(syslogSaved("syslog.saved")), `class="alert ok"`, e.tr("syslog.saved"))
		})
	}
	t.Run("twice", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		for i := range 2 {
			wantRedirect(t, syslogPost(server, "type", "1", "host", "h", "port", "514"), syslogSaved("syslog.saved"))
			if got := e.fake.MethodCount("SetSysLog"); got != i+1 {
				t.Errorf("%d SetSysLog after %d posts", got, i+1)
			}
		}
	})
	t.Run("audit", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		syslogPost(server, "type", "1", "host", " syslog.example.lan ", "port", "514")
		if !auditLine(e, `"action":"syslog_set"`, `"role":"server_admin"`, `"object":"type=1 host=syslog.example.lan port=514"`, `"method":"SetSysLog"`, `"result":"ok"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("request", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		syslogPost(server, "type", "1", "host", " syslog.example.lan ", "port", "514")
		var p rpcapi.SyslogSetting
		if err := json.Unmarshal(e.fake.LastParams("SetSysLog"), &p); err != nil || p != (rpcapi.SyslogSetting{SaveType: 1, Hostname: "syslog.example.lan", Port: 514}) {
			t.Errorf("request %+v (%v)", p, err)
		}
	})
	t.Run("from the page", func(t *testing.T) {
		// What a browser sends from the form of the page is accepted as it is.
		e, server, _ := propsEnv(t)
		e.fake.SetSyslogState(rpcapi.SyslogSetting{SaveType: 2, Hostname: "h.lan", Port: 1514})
		sent := syslogSent(t, formOf(server.get(syslogPath).Body.String(), syslogPath))
		sent.Set("host", "other.lan")
		r := server.post(syslogPath, sent)
		wantRedirect(t, r, syslogSaved("syslog.saved"))
		wantSyslogState(t, e, rpcapi.SyslogSetting{SaveType: 2, Hostname: "other.lan", Port: 1514})
	})
}

func TestSyslogSaveFieldErrors(t *testing.T) {
	long := strings.Repeat("a", 256)
	cases := []struct {
		name  string
		field string
		key   string
		kv    []string
	}{
		{"type 4", "type", "syslog.choose", []string{"type", "4", "host", "h", "port", "514"}},
		{"type -1", "type", "syslog.choose", []string{"type", "-1", "host", "h", "port", "514"}},
		{"type x", "type", "syslog.choose", []string{"type", "x", "host", "h", "port", "514"}},
		{"type empty", "type", "syslog.choose", []string{"type", "", "host", "h", "port", "514"}},
		{"type missing", "type", "syslog.choose", []string{"host", "h", "port", "514"}},
		{"host required", "host", "syslog.host_required", []string{"type", "1", "host", "  ", "port", "514"}},
		{"port required", "port", "syslog.port_required", []string{"type", "2", "host", "h", "port", ""}},
		{"port 0", "port", "syslog.port_bad", []string{"type", "1", "host", "h", "port", "0"}},
		{"port 65536", "port", "syslog.port_bad", []string{"type", "1", "host", "h", "port", "65536"}},
		{"port abc", "port", "syslog.port_bad", []string{"type", "1", "host", "h", "port", "abc"}},
		{"port bad when off", "port", "syslog.port_bad", []string{"type", "0", "host", "h", "port", "99999"}},
		{"host space", "host", "syslog.host_bad", []string{"type", "1", "host", "a b", "port", "514"}},
		{"host control", "host", "syslog.host_bad", []string{"type", "1", "host", "a\x01b", "port", "514"}},
		{"host newline", "host", "syslog.host_bad", []string{"type", "1", "host", "a\nb", "port", "514"}},
		{"host trailing control", "host", "syslog.host_bad", []string{"type", "1", "host", "ab\x00", "port", "514"}},
		{"host 256 bytes", "host", "syslog.host_bad", []string{"type", "1", "host", long, "port", "514"}},
		{"host bad when off", "host", "syslog.host_bad", []string{"type", "0", "host", "a b", "port", ""}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, server, _ := propsEnv(t)
			r := syslogPost(server, c.kv...)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			if c.field == "host" {
				// The host has a hint, which stays described next to the error.
				wantBody(t, r, `aria-invalid="true" aria-describedby="host-h host-e"`, `<span class="err" id="host-e">`, e.tr(c.key))
			} else {
				wantFieldError(t, r, c.field, e.tr(c.key))
			}
			if n := strings.Count(r.Body.String(), `class="err"`); n != 1 {
				t.Errorf("%d errors, want 1", n)
			}
			if e.fake.MethodCount("SetSysLog") != 0 {
				t.Error("SetSysLog called")
			}
			wantSyslogState(t, e, rpcapi.SyslogSetting{})
			if strings.Contains(e.audit.String(), "syslog_set") {
				t.Errorf("audit of a write not made:\n%s", e.audit.String())
			}
			// The form comes back with what was sent.
			f := formOf(r.Body.String(), syslogPath)
			sent := url.Values{}
			for i := 0; i+1 < len(c.kv); i += 2 {
				sent.Set(c.kv[i], c.kv[i+1])
			}
			if c.field != "host" && strings.TrimSpace(sent.Get("host")) != "" {
				if got := syslogField(t, f, "host"); got != strings.TrimSpace(sent.Get("host")) {
					t.Errorf("host %q", got)
				}
			}
			if c.field != "port" && sent.Has("port") {
				if got := syslogField(t, f, "port"); got != sent.Get("port") {
					t.Errorf("port %q", got)
				}
			}
			if c.field == "port" {
				if got := syslogField(t, f, "port"); got != sent.Get("port") {
					t.Errorf("port %q, want the one sent", got)
				}
			}
			if c.name == "host space" {
				if got := syslogField(t, f, "host"); got != sent.Get("host") {
					t.Errorf("host %q, want the one sent", got)
				}
			}
			opts := syslogMenu(t, f)
			if c.field == "type" {
				if len(opts) != 5 || opts[0].Value != "" || !opts[0].Selected || opts[0].Text != "" {
					t.Errorf("menu %v", opts)
				}
			} else {
				if len(opts) != 4 {
					t.Fatalf("menu %v", opts)
				}
				for i, o := range opts {
					if o.Selected != (c.kv[1] == string(rune('0'+i))) {
						t.Errorf("option %d: %+v", i, o)
					}
				}
			}
		})
	}
	t.Run("server value out of range, form sent as it is", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetSyslogState(rpcapi.SyslogSetting{SaveType: 9, Hostname: "h", Port: 514})
		sent := syslogSent(t, formOf(server.get(syslogPath).Body.String(), syslogPath))
		if v, ok := sent["type"]; !ok || len(v) != 1 || v[0] != "" {
			t.Fatalf("sent type %v", sent["type"])
		}
		r := server.post(syslogPath, sent)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantFieldError(t, r, "type", e.tr("syslog.choose"))
		if e.fake.MethodCount("SetSysLog") != 0 {
			t.Error("SetSysLog called")
		}
	})
	t.Run("two errors", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		r := syslogPost(server, "type", "1", "host", "", "port", "")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, `aria-invalid="true" aria-describedby="host-h host-e"`, `<span class="err" id="host-e">`, e.tr("syslog.host_required"))
		wantFieldError(t, r, "port", e.tr("syslog.port_required"))
	})
}

func TestSyslogSaveBadRequests(t *testing.T) {
	for _, kv := range [][]string{
		{"type", "1", "type", "2", "host", "h", "port", "1"},
		{"type", "1", "host", "h", "host", "i", "port", "1"},
		{"type", "1", "host", "h", "port", "1", "port", "2"},
	} {
		e, server, _ := propsEnv(t)
		r := syslogPost(server, kv...)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("%v: code %d", kv, r.Code)
		}
		wantBody(t, r, e.tr("error.bad_request"))
		if strings.Contains(r.Body.String(), `name="type"`) {
			t.Errorf("%v: a form after a repeated field", kv)
		}
		if e.fake.MethodCount("SetSysLog") != 0 {
			t.Errorf("%v: SetSysLog called", kv)
		}
	}
	t.Run("no csrf", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		r := server.post(syslogPath, url.Values{"type": {"1"}, "host": {"h"}, "port": {"1"}})
		if r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		if e.fake.MethodCount("SetSysLog") != 0 {
			t.Error("SetSysLog called")
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetCaps("b_support_syslog", 0)
		r := syslogPost(server, "type", "1", "host", "h", "port", "1")
		wantBody(t, r, e.tr("syslog.unsupported"))
		if e.fake.MethodCount("SetSysLog") != 0 {
			t.Error("SetSysLog called")
		}
	})
}

func TestSyslogOutcomes(t *testing.T) {
	ok := []string{"type", "1", "host", "syslog.example.lan", "port", "514"}
	t.Run("not applied", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetSyslogState(rpcapi.SyslogSetting{SaveType: 2, Hostname: "old.lan", Port: 1514})
		e.fake.ReplyOnce("SetSysLog", rpcapi.SyslogSetting{SaveType: 1, Hostname: "syslog.example.lan", Port: 514})
		wantRedirect(t, syslogPost(server, ok...), syslogSaved("syslog.not_applied"))
		wantSyslogState(t, e, rpcapi.SyslogSetting{SaveType: 2, Hostname: "old.lan", Port: 1514})
		r := server.get(syslogSaved("syslog.not_applied"))
		wantBody(t, r, `class="alert warn"`, e.tr("syslog.not_applied"), `value="old.lan"`, `value="1514"`)
	})
	t.Run("unverified", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		// The read under the lock goes through, the read back is refused.
		e.fake.RefuseAfter("GetSysLog", 1, 1)
		wantRedirect(t, syslogPost(server, ok...), syslogSaved("syslog.unverified"))
		wantSyslogState(t, e, rpcapi.SyslogSetting{SaveType: 1, Hostname: "syslog.example.lan", Port: 514})
		wantBody(t, server.get(syslogSaved("syslog.unverified")), `class="alert warn"`, e.tr("syslog.unverified"))
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.DropAfter("SetSysLog")
		r := syslogPost(server, ok...)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("syslog.current", e.tr("syslog.type_1"), isolate("syslog.example.lan"), "514"))
		if e.fake.MethodCount("SetSysLog") != 1 {
			t.Error("SetSysLog retried")
		}
		if !auditLine(e, `"action":"syslog_set"`, `"result":"uncertain"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("uncertain, current unreadable", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.StopAfter("SetSysLog")
		r := syslogPost(server, ok...)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("write.uncertain_unreadable"))
	})
	t.Run("region", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("SetSysLog", 147)
		r := syslogPost(server, ok...)
		wantBody(t, r, e.tr("syslog.region_disabled"), e.tr("error.api", 147))
		if r.Code != http.StatusBadGateway {
			t.Errorf("code %d", r.Code)
		}
		if !strings.Contains(r.Body.String(), `href="`+syslogPath+`"`) {
			t.Error("no way back to the tab")
		}
		if !auditLine(e, `"action":"syslog_set"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("not supported on write", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("SetSysLog", 33)
		r := syslogPost(server, ok...)
		wantBody(t, r, e.tr("syslog.unsupported"))
		if !auditLine(e, `"action":"syslog_set"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
	t.Run("other error", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("SetSysLog", 58)
		r := syslogPost(server, ok...)
		wantBody(t, r, e.tr("error.api", 58))
	})
}

func TestParseSyslogForm(t *testing.T) {
	cases := []struct {
		name string
		form url.Values
		want rpcapi.SyslogSetting
		errs map[string]string
		ok   bool
	}{
		{"good", url.Values{"type": {"2"}, "host": {"  h.lan\t"}, "port": {" 99 "}}, rpcapi.SyslogSetting{SaveType: 2, Hostname: "h.lan", Port: 99}, map[string]string{}, true},
		{"off, empty", url.Values{"type": {"0"}}, rpcapi.SyslogSetting{}, map[string]string{}, true},
		{"nothing", url.Values{}, rpcapi.SyslogSetting{}, map[string]string{"type": "syslog.choose"}, true},
		{"repeated", url.Values{"type": {"0", "1"}}, rpcapi.SyslogSetting{}, nil, false},
		{"three", url.Values{"type": {"1"}, "host": {""}, "port": {""}}, rpcapi.SyslogSetting{}, map[string]string{"host": "syslog.host_required", "port": "syslog.port_required"}, true},
		{"255 bytes", url.Values{"type": {"1"}, "host": {strings.Repeat("a", 255)}, "port": {"1"}}, rpcapi.SyslogSetting{SaveType: 1, Hostname: strings.Repeat("a", 255), Port: 1}, map[string]string{}, true},
		{"invalid utf-8", url.Values{"type": {"1"}, "host": {"a\xffb"}, "port": {"1"}}, rpcapi.SyslogSetting{}, map[string]string{"host": "syslog.host_bad"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, errs, ok := parseSyslogForm(c.form)
			if ok != c.ok {
				t.Fatalf("ok %v", ok)
			}
			if !ok {
				return
			}
			if !reflect.DeepEqual(errs, c.errs) {
				t.Errorf("errors %v, want %v", errs, c.errs)
			}
			if len(errs) == 0 && got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestSyslogObject(t *testing.T) {
	if got := syslogObject(rpcapi.SyslogSetting{SaveType: 1, Hostname: "syslog.example.lan", Port: 514}); got != "type=1 host=syslog.example.lan port=514" {
		t.Errorf("object %q", got)
	}
	if got := syslogObject(rpcapi.SyslogSetting{}); got != "type=0 host= port=0" {
		t.Errorf("object %q", got)
	}
}

func TestSyslogCatalogs(t *testing.T) {
	e, _, _ := propsEnv(t)
	for key, want := range map[string]string{
		"syslog.type_0": "Disable Syslog Send Function",
		"syslog.type_1": "Send Server Logs by Syslog",
		"syslog.type_2": "Send Server and Virtual Hub Security Logs by Syslog",
		"syslog.type_3": "Send Server, Virtual Hub Security, and Packet Logs by Syslog",
	} {
		if got := e.tr(key); got != want {
			t.Errorf("en %s = %q", key, got)
		}
	}
	for key, want := range map[string]string{
		"syslog.type_0": "Disabilita la funzione di invio Syslog",
		"syslog.type_1": "Invia i log del server tramite Syslog",
		"syslog.type_2": "Invia i log del server e i log di sicurezza degli Hub virtuali tramite Syslog",
		"syslog.type_3": "Invia i log del server, i log di sicurezza degli Hub virtuali e i log dei pacchetti tramite Syslog",
	} {
		if got := e.trLang("it", key); got != want {
			t.Errorf("it %s = %q", key, got)
		}
	}
}
