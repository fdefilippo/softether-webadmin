// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const logHQ = "/hub/properties/log?hub=HQ"

// logInputs are the <input> elements of the form whose name is name.
func logInputs(form, name string) []string {
	return regexp.MustCompile(`<input[^>]*name="`+name+`"[^>]*>`).FindAllString(form, -1)
}

// logSelect is the <select> of the form whose name is name, or "".
func logSelect(form, name string) string {
	return regexp.MustCompile(`(?s)<select[^>]*name="` + name + `".*?</select>`).FindString(form)
}

// logOptions are the <option> elements of a menu, with their value and
// whether they are selected.
type logOption struct {
	Value, Text string
	Selected    bool
}

func logOptions(sel string) []logOption {
	var out []logOption
	for _, m := range regexp.MustCompile(`<option value="([^"]*)"( selected)?>([^<]*)</option>`).FindAllStringSubmatch(sel, -1) {
		out = append(out, logOption{Value: m[1], Selected: m[2] != "", Text: m[3]})
	}
	return out
}

// logChecked is the value of the radio of the row pkt_n that is checked, or
// "" when none is, and how many radios the row has.
func logChecked(form string, n int) (checked string, radios int) {
	for _, in := range logInputs(form, fmt.Sprintf("pkt_%d", n)) {
		if !strings.Contains(in, `type="radio"`) {
			continue
		}
		radios++
		if strings.Contains(in, " checked") {
			checked += regexp.MustCompile(`value="([^"]*)"`).FindStringSubmatch(in)[1]
		}
	}
	return checked, radios
}

// wantLogForm fails unless the form of the page shows the log settings l, as
// the radios and the menus of the page say.
func wantLogForm(t *testing.T, e *env, form string, l rpcapi.HubLog) {
	t.Helper()
	for name, on := range map[string]bool{"sec": l.SaveSecurityLog, "pkt": l.SavePacketLog} {
		ins := logInputs(form, name)
		if len(ins) != 1 || !strings.Contains(ins[0], `type="checkbox"`) || strings.Contains(ins[0], " checked") != on {
			t.Errorf("%s box (want checked=%v): %v", name, on, ins)
		}
	}
	for name, cycle := range map[string]rpcapi.LogSwitchType{"sec_switch": l.SecurityLogSwitchType, "pkt_switch": l.PacketLogSwitchType} {
		opts := logOptions(logSelect(form, name))
		if len(opts) != 6 {
			t.Errorf("%s: %d options, want 6: %v", name, len(opts), opts)
			continue
		}
		for i, o := range opts {
			if o.Value != fmt.Sprint(i) || o.Text != e.tr(fmt.Sprintf("hublog.switch_%d", i)) || o.Selected != (uint32(cycle) == uint32(i)) {
				t.Errorf("%s option %d: %+v, cycle %d", name, i, o, cycle)
			}
		}
	}
	for i := 0; i < 8; i++ {
		want := fmt.Sprint(l.PacketLogConfig[i])
		checked, radios := logChecked(form, i)
		if radios != 3 || checked != want {
			t.Errorf("row %d: %d radios, checked %q, want %q", i, radios, checked, want)
		}
	}
}

// freshLog is the log settings of a new Hub.
func freshLog() rpcapi.HubLog {
	return rpcapi.HubLog{
		SaveSecurityLog: true, SecurityLogSwitchType: rpcapi.LogSwitchTypeDay,
		SavePacketLog: true, PacketLogSwitchType: rpcapi.LogSwitchTypeDay,
		PacketLogConfig: []rpcapi.PacketLogSetting{1, 0, 1, 0, 0, 0, 0, 0},
	}
}

func TestHubLogPage(t *testing.T) {
	e, server, hub := propsEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get("/hub/properties/log?hub=hq")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, "<h1><bdi>HQ</bdi></h1>",
				`href="/hub/properties/log?hub=HQ" aria-current="page">`+e.tr("hubprops.tab_log"),
				e.tr("hublog.title"), e.tr("hublog.lead", "HQ"), e.tr("hublog.warn_load"), e.tr("hublog.warn_payload"),
				e.tr("hublog.sec"), e.tr("hublog.pkt"))
			// Six tabs, the log the current one.
			nav := regexp.MustCompile(`(?s)<nav class="tabs".*?</nav>`).FindString(body)
			if n := strings.Count(nav, "<a "); n != 6 || strings.Count(nav, `aria-current="page"`) != 1 {
				t.Errorf("tabs: %d links\n%s", n, nav)
			}
			f := formOf(body, "/hub/properties/log")
			if f == "" || !strings.Contains(f, `name="hub" value="HQ"`) || !strings.Contains(f, `name="csrf"`) {
				t.Fatalf("form:\n%s", f)
			}
			wantLogForm(t, e, f, freshLog())
			// "Rotazione ogni giorno" is the one selected, with the server's texts.
			for _, name := range []string{"sec_switch", "pkt_switch"} {
				for _, o := range logOptions(logSelect(f, name)) {
					if o.Selected && o.Value != "4" {
						t.Errorf("%s: %+v selected", name, o)
					}
				}
			}
			for i := 0; i < 8; i++ {
				if !strings.Contains(f, e.tr(fmt.Sprintf("hublog.type_%d", i))) {
					t.Errorf("no text for type %d", i)
				}
			}
			for _, w := range []string{"hublog.content_0", "hublog.content_1", "hublog.content_2"} {
				if !strings.Contains(f, e.tr(w)) {
					t.Errorf("no text %s", w)
				}
			}
			// Nothing in the form is disabled: a field of a log that is off still goes.
			if strings.Contains(f, "disabled") {
				t.Errorf("a disabled attribute in the form:\n%s", f)
			}
			// The text before the number, in the language of the page.
			if strings.Contains(body, strings.SplitN(e.tr("hublog.unknown", 0), "0", 2)[0]) {
				t.Error("a value shown as unexpected")
			}
		})
	}
	// Another Hub: refused before any call.
	before := e.fake.Requests()
	if r := hub.get("/hub/properties/log?hub=Branch"); r.Code != http.StatusForbidden {
		t.Fatalf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}
	if r := server.get("/hub/properties/log?hub=GHOST"); r.Code != http.StatusNotFound {
		t.Fatalf("GHOST: code %d", r.Code)
	}
	// The other tabs lead here.
	wantBody(t, server.get(adminOptsHQ), `href="/hub/properties/log?hub=HQ"`)
}

func TestHubLogPageValues(t *testing.T) {
	e, server, _ := propsEnv(t)
	l := rpcapi.HubLog{
		SaveSecurityLog: false, SecurityLogSwitchType: rpcapi.LogSwitchTypeNo,
		SavePacketLog: true, PacketLogSwitchType: rpcapi.LogSwitchTypeMonth,
		PacketLogConfig: []rpcapi.PacketLogSetting{2, 0, 1, 2, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	}
	e.fake.SetHubLogState("HQ", l)
	r := server.get(logHQ)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	wantLogForm(t, e, formOf(r.Body.String(), "/hub/properties/log"), l)
}

func TestHubLogPageOutOfRange(t *testing.T) {
	e, server, _ := propsEnv(t)
	l := freshLog()
	l.PacketLogSwitchType = 9
	l.PacketLogConfig = []rpcapi.PacketLogSetting{1, 0, 1, 7, 0, 0, 0, 0}
	e.fake.SetHubLogState("HQ", l)
	r := server.get(logHQ)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	f := formOf(r.Body.String(), "/hub/properties/log")
	// The row of the UDP packet has the value 7: no radio is checked, the row says so.
	if checked, radios := logChecked(f, 3); checked != "" || radios != 3 {
		t.Errorf("row 3: %d radios, checked %q", radios, checked)
	}
	if !strings.Contains(f, e.tr("hublog.unknown", 7)) {
		t.Errorf("no text for the value 7:\n%s", f)
	}
	// The hint has an id and the radios of the row point at it.
	if !strings.Contains(f, `id="pkt_3-h"`) || strings.Count(f, `aria-describedby="pkt_3-h"`) != 3 {
		t.Errorf("the hint of row 3 is not linked to its radios:\n%s", f)
	}
	if strings.Contains(f, `aria-describedby="pkt_0-h"`) {
		t.Error("a hint linked to a row that has none")
	}
	// The other rows are as they were.
	for i, want := range []string{"1", "0", "1", "", "0", "0", "0", "0"} {
		if checked, _ := logChecked(f, i); checked != want {
			t.Errorf("row %d: checked %q, want %q", i, checked, want)
		}
	}
	// The cycle 9 is a selected option with no value that says so; the other
	// menu is as it was.
	opts := logOptions(logSelect(f, "pkt_switch"))
	if len(opts) != 7 || opts[0].Value != "" || !opts[0].Selected || opts[0].Text != e.tr("hublog.unknown", 9) {
		t.Errorf("pkt_switch: %+v", opts)
	}
	for _, o := range opts[1:] {
		if o.Selected {
			t.Errorf("pkt_switch: %+v selected", o)
		}
	}
	if opts := logOptions(logSelect(f, "sec_switch")); len(opts) != 6 || !opts[4].Selected {
		t.Errorf("sec_switch: %+v", opts)
	}
}

func TestHubLogPageNoConfigChange(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetHubAdminOption("HQ", logDenied, 1)
	l := freshLog()
	l.SaveSecurityLog = false
	l.PacketLogSwitchType = rpcapi.LogSwitchTypeHour
	l.PacketLogConfig = []rpcapi.PacketLogSetting{2, 0, 1, 0, 0, 0, 0, 1}
	e.fake.SetHubLogState("HQ", l)

	r := hub.get(logHQ)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	body := r.Body.String()
	// The values and the reason, no form.
	if strings.Contains(body, `action="/hub/properties/log"`) || strings.Contains(body, "<select") || strings.Contains(body, `type="radio"`) {
		t.Errorf("a form for a tab that cannot be changed:\n%s", body)
	}
	wantBody(t, r, e.tr("hublog.readonly", logDenied),
		e.tr("hublog.switch_3"), e.tr("hublog.switch_4"), e.tr("hublog.content_2"), e.tr("hublog.content_1"),
		e.tr("hublog.type_7"))
	// The server administrator is not bound by the option.
	wantLogForm(t, e, formOf(server.get(logHQ).Body.String(), "/hub/properties/log"), l)
}

// A value the Virtual Hub Administrator cannot change is shown, never as a
// request to choose; the cycles are labelled with a colon as the lines above.
func TestHubLogPageNoConfigChangeOutOfRange(t *testing.T) {
	e, _, hub := propsEnv(t)
	e.fake.SetHubAdminOption("HQ", logDenied, 1)
	l := freshLog()
	l.SecurityLogSwitchType, l.PacketLogSwitchType = 8, 9
	l.PacketLogConfig = []rpcapi.PacketLogSetting{1, 7, 0, 0, 0}
	e.fake.SetHubLogState("HQ", l)

	r := hub.get(logHQ)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	body := r.Body.String()
	wantBody(t, r, e.tr("hublog.unknown_ro", 8), e.tr("hublog.unknown_ro", 9), e.tr("hublog.unknown_ro", 7), e.tr("hublog.missing_ro"),
		e.tr("hublog.sec_cycle")+": <strong>", e.tr("hublog.pkt_cycle")+": <strong>")
	for _, k := range []string{"hublog.unknown", "hublog.missing"} {
		// The text before the ": choose one" of the key, in any of the values.
		if strings.Contains(body, e.tr(k, 8)) || strings.Contains(body, e.tr(k, 9)) || strings.Contains(body, e.tr(k, 7)) {
			t.Errorf("%s: the Virtual Hub Administrator is told to choose", k)
		}
	}
}

func TestHubLogPageNoSwitchChange(t *testing.T) {
	e, server, hub := propsEnv(t)
	e.fake.SetHubAdminOption("HQ", logSwitchDenied, 1)
	l := freshLog()
	l.SecurityLogSwitchType = rpcapi.LogSwitchTypeMonth
	l.PacketLogSwitchType = 9
	e.fake.SetHubLogState("HQ", l)

	r := hub.get(logHQ)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d", r.Code)
	}
	body := r.Body.String()
	f := formOf(body, "/hub/properties/log")
	// The rest of the form is there; the two cycles are text, not fields.
	if f == "" {
		t.Fatalf("no form:\n%s", body)
	}
	if strings.Contains(f, "<select") || len(logInputs(f, "sec_switch")) != 0 || len(logInputs(f, "pkt_switch")) != 0 {
		t.Errorf("a field for a cycle that cannot be changed:\n%s", f)
	}
	if len(logInputs(f, "sec")) != 1 || len(logInputs(f, "pkt")) != 1 {
		t.Errorf("boxes: %v %v", logInputs(f, "sec"), logInputs(f, "pkt"))
	}
	for i := 0; i < 8; i++ {
		if _, radios := logChecked(f, i); radios != 3 {
			t.Errorf("row %d: %d radios", i, radios)
		}
	}
	wantBody(t, r, e.tr("hublog.switch_readonly", logSwitchDenied), e.tr("hublog.switch_5"), e.tr("hublog.unknown_ro", 9))
	// Nobody can choose here: the text does not ask for it.
	if strings.Contains(body, e.tr("hublog.unknown", 9)) {
		t.Error("the Virtual Hub Administrator is told to choose a cycle they cannot change")
	}
	// The server administrator sees the menus as usual.
	sf := formOf(server.get(logHQ).Body.String(), "/hub/properties/log")
	if len(logOptions(logSelect(sf, "sec_switch"))) != 6 || logSelect(sf, "pkt_switch") == "" {
		t.Errorf("menus of the server administrator:\n%s", sf)
	}
	if strings.Contains(server.get(logHQ).Body.String(), e.tr("hublog.switch_readonly", logSwitchDenied)) {
		t.Error("the server administrator is told of a limit that is not theirs")
	}
}

// logPairs is the form that sends the log settings l, every field filled in
// as the page sends it.
func logPairs(l rpcapi.HubLog) []string {
	var kv []string
	if l.SaveSecurityLog {
		kv = append(kv, "sec", "1")
	}
	if l.SavePacketLog {
		kv = append(kv, "pkt", "1")
	}
	kv = append(kv, "sec_switch", fmt.Sprint(uint32(l.SecurityLogSwitchType)), "pkt_switch", fmt.Sprint(uint32(l.PacketLogSwitchType)))
	for i := 0; i < 8; i++ {
		kv = append(kv, fmt.Sprintf("pkt_%d", i), fmt.Sprint(uint32(l.PacketLogConfig[i])))
	}
	return kv
}

// logSet is kv with the field name set to v (added when it is not there);
// logDrop is kv without the field name.
func logSet(kv []string, name, v string) []string {
	out := logDrop(kv, name)
	return append(out, name, v)
}

func logDrop(kv []string, name string) []string {
	var out []string
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i] != name {
			out = append(out, kv[i], kv[i+1])
		}
	}
	return out
}

// logPost posts the Log form of HQ with b's CSRF token and the pairs kv; a
// name given twice is sent twice.
func logPost(b *browser, kv ...string) *httptest.ResponseRecorder {
	f := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return b.post("/hub/properties/log", f)
}

// logSaved is the Log tab of HQ with the notice key.
func logSaved(key string) string { return withNotice(logHQ, key) }

var (
	logInputRe  = regexp.MustCompile(`<input[^>]*>`)
	logAttrRe   = regexp.MustCompile(`\s(type|name|value)="([^"]*)"`)
	logSelectRe = regexp.MustCompile(`(?s)<select[^>]*name="([^"]*)".*?</select>`)
)

// logSent is what a browser sends from the form: the hidden fields, the
// boxes and radios checked, the option selected of each menu.
func logSent(form string) url.Values {
	v := url.Values{}
	for _, in := range logInputRe.FindAllString(form, -1) {
		attr := map[string]string{}
		for _, m := range logAttrRe.FindAllStringSubmatch(in, -1) {
			attr[m[1]] = html.UnescapeString(m[2])
		}
		switch attr["type"] {
		case "hidden":
		case "checkbox", "radio":
			if !strings.Contains(in, " checked") {
				continue
			}
		default:
			continue
		}
		v.Add(attr["name"], attr["value"])
	}
	for _, m := range logSelectRe.FindAllStringSubmatch(form, -1) {
		for _, o := range logOptions(m[0]) {
			if o.Selected {
				v.Add(m[1], o.Value)
			}
		}
	}
	return v
}

// logState is the log settings as the fake holds them after a SetHubLog:
// l with its contents in an array of 16, 8 to 15 at zero.
func logState(l rpcapi.HubLog) rpcapi.HubLog {
	out := l
	out.HubName = ""
	out.PacketLogConfig = make([]rpcapi.PacketLogSetting, 16)
	copy(out.PacketLogConfig, l.PacketLogConfig)
	return out
}

// wantLogState fails unless the fake holds want for HQ.
func wantLogState(t *testing.T, e *env, want rpcapi.HubLog) {
	t.Helper()
	if got := e.fake.HubLog("HQ"); !reflect.DeepEqual(got, want) {
		t.Errorf("state %+v, want %+v", got, want)
	}
}

// lastSetHubLog is the request of the latest SetHubLog.
func lastSetHubLog(t *testing.T, e *env) rpcapi.HubLog {
	t.Helper()
	raw := e.fake.LastParams("SetHubLog")
	if raw == nil {
		t.Fatal("SetHubLog was not called")
	}
	var p rpcapi.HubLog
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// logChanged is a setting of HQ other than a new Hub's: security log off
// every second, packet log on every month, every content in use.
var logChanged = rpcapi.HubLog{
	SaveSecurityLog: false, SecurityLogSwitchType: rpcapi.LogSwitchTypeSecond,
	SavePacketLog: true, PacketLogSwitchType: rpcapi.LogSwitchTypeMonth,
	PacketLogConfig: []rpcapi.PacketLogSetting{2, 0, 1, 2, 0, 1, 2, 0},
}

func TestHubLogSave(t *testing.T) {
	pktOff := logChanged
	pktOff.SavePacketLog = false
	pktOff.PacketLogConfig = []rpcapi.PacketLogSetting{0, 2, 2, 1, 1, 0, 0, 2}
	cases := []struct {
		name string
		l    rpcapi.HubLog
	}{
		{name: "changed", l: logChanged},
		// The contents of a packet log that is off are saved too.
		{name: "packet log off", l: pktOff},
		{name: "as a new Hub", l: freshLog()},
		{name: "all none", l: rpcapi.HubLog{PacketLogConfig: make([]rpcapi.PacketLogSetting, 8)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, server, _ := propsEnv(t)
			flushes, sets := e.fake.MethodCount("Flush"), e.fake.MethodCount("SetHubLog")
			wantRedirect(t, logPost(server, logPairs(c.l)...), logSaved("hublog.saved"))
			wantLogState(t, e, logState(c.l))
			if e.fake.MethodCount("SetHubLog") != sets+1 {
				t.Error("not one SetHubLog")
			}
			if e.fake.MethodCount("Flush") != flushes+1 {
				t.Error("no Flush after the write of the server administrator")
			}
			// Sent as Server Manager sends it: 16 contents, 8 to 15 at zero.
			sent := lastSetHubLog(t, e)
			if want := logState(c.l); sent.HubName != "HQ" || !reflect.DeepEqual(sent.PacketLogConfig, want.PacketLogConfig) {
				t.Errorf("sent %+v", sent)
			}
			r := server.get(logSaved("hublog.saved"))
			wantBody(t, r, `class="alert ok"`, e.tr("hublog.saved"))
			wantLogForm(t, e, formOf(r.Body.String(), "/hub/properties/log"), c.l)
		})
	}
	// The audit names the two logs and their cycles.
	e, server, _ := propsEnv(t)
	wantRedirect(t, logPost(server, logPairs(logChanged)...), logSaved("hublog.saved"))
	if !auditLine(e, `"action":"hub_log_set"`, `"role":"server_admin"`, `"hub":"HQ"`, `"object":"sec=off/second pkt=on/month"`, `"method":"SetHubLog"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestHubLogSaveFromPage(t *testing.T) {
	// What the page sends as it is saves what it shows.
	e, server, _ := propsEnv(t)
	e.fake.SetHubLogState("HQ", logChanged)
	sent := logSent(formOf(server.get(logHQ).Body.String(), "/hub/properties/log"))
	wantRedirect(t, server.post("/hub/properties/log", sent), logSaved("hublog.saved"))
	wantLogState(t, e, logState(logChanged))
}

func TestHubLogSaveTwice(t *testing.T) {
	// The same form sent twice (a double click) is saved both times.
	e, server, _ := propsEnv(t)
	for i := range 2 {
		if r := logPost(server, logPairs(logChanged)...); r.Code != http.StatusSeeOther || r.Header().Get("Location") != logSaved("hublog.saved") {
			t.Fatalf("post %d: code %d Location %q", i+1, r.Code, r.Header().Get("Location"))
		}
	}
	wantLogState(t, e, logState(logChanged))
}

func TestHubLogSaveFieldErrors(t *testing.T) {
	base := logPairs(logChanged)
	cases := []struct {
		name  string
		field string
		form  []string
	}{
		{"cycle 6", "sec_switch", logSet(base, "sec_switch", "6")},
		{"cycle -1", "sec_switch", logSet(base, "sec_switch", "-1")},
		{"cycle abc", "sec_switch", logSet(base, "sec_switch", "abc")},
		{"cycle empty", "sec_switch", logSet(base, "sec_switch", "")},
		{"cycle missing", "pkt_switch", logDrop(base, "pkt_switch")},
		{"content 3", "pkt_3", logSet(base, "pkt_3", "3")},
		{"content missing", "pkt_3", logDrop(base, "pkt_3")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, server, _ := propsEnv(t)
			sets := e.fake.MethodCount("SetHubLog")
			r := logPost(server, c.form...)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantFieldError(t, r, c.field, e.tr("hublog.choose"))
			if n := strings.Count(r.Body.String(), `class="err"`); n != 1 {
				t.Errorf("%d errors, want 1", n)
			}
			f := formOf(r.Body.String(), "/hub/properties/log")
			// The form comes back as sent: the field in error has no value,
			// the others have the one sent.
			want := logChanged
			want.PacketLogConfig = slices.Clone(want.PacketLogConfig)
			for name, on := range map[string]bool{"sec": want.SaveSecurityLog, "pkt": want.SavePacketLog} {
				if ins := logInputs(f, name); len(ins) != 1 || strings.Contains(ins[0], " checked") != on {
					t.Errorf("%s box: %v", name, ins)
				}
			}
			for i := 0; i < 8; i++ {
				wantChecked := fmt.Sprint(want.PacketLogConfig[i])
				if c.field == fmt.Sprintf("pkt_%d", i) {
					wantChecked = ""
				}
				if checked, radios := logChecked(f, i); radios != 3 || checked != wantChecked {
					t.Errorf("row %d: %d radios, checked %q, want %q", i, radios, checked, wantChecked)
				}
			}
			for name, cycle := range map[string]string{"sec_switch": "1", "pkt_switch": "5"} {
				var selected []string
				for _, o := range logOptions(logSelect(f, name)) {
					if o.Selected {
						selected = append(selected, o.Value)
					}
				}
				if name == c.field {
					cycle = ""
				}
				if len(selected) != 1 || selected[0] != cycle {
					t.Errorf("%s: selected %q, want %q", name, selected, cycle)
				}
			}
			// The error says what to do; the row does not say that the
			// server sent nothing.
			if strings.Contains(r.Body.String(), e.tr("hublog.missing")) {
				t.Error("the server is said to have sent no value")
			}
			if e.fake.MethodCount("SetHubLog") != sets {
				t.Error("SetHubLog called")
			}
			wantLogState(t, e, logState(freshLog()))
			if strings.Contains(e.audit.String(), "hub_log_set") {
				t.Errorf("audit of a write not made:\n%s", e.audit.String())
			}
		})
	}
	// Two fields in error at once: both are marked.
	e, server, _ := propsEnv(t)
	r := logPost(server, logSet(logDrop(base, "pkt_0"), "pkt_switch", "9")...)
	if r.Code != http.StatusBadRequest {
		t.Fatalf("code %d", r.Code)
	}
	wantFieldError(t, r, "pkt_0", e.tr("hublog.choose"))
	wantFieldError(t, r, "pkt_switch", e.tr("hublog.choose"))
	for key, want := range map[string][2]string{
		"hublog.choose": {"Scegli un valore.", "Choose a value."},
	} {
		if got := e.trLang("it", key); got != want[0] {
			t.Errorf("it %s %q", key, got)
		}
		if got := e.tr(key); got != want[1] {
			t.Errorf("en %s %q", key, got)
		}
	}
}

func TestHubLogSaveOutOfRange(t *testing.T) {
	// A value out of range read from the server, and the form sent as the
	// page has it: the panel does not choose for the user.
	t.Run("content", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		l := freshLog()
		l.PacketLogConfig = []rpcapi.PacketLogSetting{1, 0, 1, 7, 0, 0, 0, 0}
		e.fake.SetHubLogState("HQ", l)
		sent := logSent(formOf(server.get(logHQ).Body.String(), "/hub/properties/log"))
		if sent.Has("pkt_3") {
			t.Fatalf("the page sends a value for row 3: %v", sent)
		}
		sets := e.fake.MethodCount("SetHubLog")
		r := server.post("/hub/properties/log", sent)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "pkt_3", e.tr("hublog.choose"))
		if e.fake.MethodCount("SetHubLog") != sets {
			t.Error("SetHubLog called")
		}
		wantLogState(t, e, l)
	})
	t.Run("cycle", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		l := freshLog()
		l.PacketLogSwitchType = 9
		e.fake.SetHubLogState("HQ", l)
		sent := logSent(formOf(server.get(logHQ).Body.String(), "/hub/properties/log"))
		r := server.post("/hub/properties/log", sent)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "pkt_switch", e.tr("hublog.choose"))
		wantLogState(t, e, l)
	})
}

func TestHubLogSaveBadRequests(t *testing.T) {
	e, server, _ := propsEnv(t)
	base := logPairs(logChanged)
	sets := e.fake.MethodCount("SetHubLog")
	// No CSRF token.
	f := url.Values{"hub": {"HQ"}}
	for i := 0; i+1 < len(base); i += 2 {
		f.Add(base[i], base[i+1])
	}
	if r := server.post("/hub/properties/log", f); r.Code != http.StatusForbidden {
		t.Errorf("no CSRF: code %d", r.Code)
	}
	// A field sent twice, or a box with another value.
	for _, form := range [][]string{
		append(logSet(base, "sec", "1"), "sec", "1"),
		append(slices.Clone(base), "pkt", "1"),
		append(slices.Clone(base), "sec_switch", "1"),
		append(slices.Clone(base), "pkt_switch", "5"),
		append(slices.Clone(base), "pkt_0", "2"),
		append(slices.Clone(base), "pkt_7", "0"),
		logSet(base, "pkt", "on"),
		logSet(base, "sec", "0"),
	} {
		r := logPost(server, form...)
		if r.Code != http.StatusBadRequest {
			t.Errorf("%q: code %d", form, r.Code)
			continue
		}
		wantBody(t, r, e.tr("error.bad_request"))
		if strings.Contains(r.Body.String(), `action="/hub/properties/log"`) {
			t.Errorf("%q: the form for a request the page did not make", form)
		}
	}
	if e.fake.MethodCount("SetHubLog") != sets {
		t.Error("SetHubLog called")
	}
	wantLogState(t, e, logState(freshLog()))
}

func TestHubLogOutcomes(t *testing.T) {
	t.Run("not applied", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.ReplyOnce("SetHubLog", nil)
		wantRedirect(t, logPost(server, logPairs(logChanged)...), logSaved("hublog.not_applied"))
		wantLogState(t, e, logState(freshLog()))
		wantBody(t, server.get(logSaved("hublog.not_applied")), `class="alert warn"`, e.tr("hublog.not_applied"))
		// A notice that is not in the list is not shown.
		if r := server.get(logSaved("hublog.other")); strings.Contains(r.Body.String(), "hublog.other") {
			t.Error("a notice outside the list")
		}
	})
	t.Run("unverified", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		// The read under the lock goes through, the read back is refused.
		e.fake.RefuseAfter("GetHubLog", 1, 1)
		wantRedirect(t, logPost(server, logPairs(logChanged)...), logSaved("hublog.unverified"))
		wantLogState(t, e, logState(logChanged))
		wantBody(t, server.get(logSaved("hublog.unverified")), `class="alert warn"`, e.tr("hublog.unverified"))
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.DropAfter("SetHubLog")
		sets := e.fake.MethodCount("SetHubLog")
		r := logPost(server, logPairs(logChanged)...)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hublog.current", isolate("HQ"),
			e.tr("hublog.off"), e.tr("hublog.switch_1"), e.tr("hublog.on"), e.tr("hublog.switch_5")))
		if e.fake.MethodCount("SetHubLog") != sets+1 {
			t.Error("SetHubLog retried")
		}
		if got := e.tr("hublog.current", "HQ", "on", "a", "off", "b"); got != "Virtual Hub HQ now has the security log on (a) and the packet log off (b)." {
			t.Errorf("current %q", got)
		}
		if got := e.trLang("it", "hublog.current", "HQ", "attivo", "a", "spento", "b"); got != "Il Virtual Hub HQ ha ora il log di sicurezza attivo (a) e il log dei pacchetti spento (b)." {
			t.Errorf("it current %q", got)
		}
	})
	t.Run("uncertain, cycle out of range", func(t *testing.T) {
		// A cycle out of range (kept by no_change_log_switch_type) is
		// named by its number.
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", logSwitchDenied, 1)
		l := freshLog()
		l.SecurityLogSwitchType = 9
		e.fake.SetHubLogState("HQ", l)
		e.fake.DropAfter("SetHubLog")
		r := logPost(hub, logPairs(freshLog())...)
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hublog.current", isolate("HQ"),
			e.tr("hublog.on"), e.tr("hublog.cycle_other", 9), e.tr("hublog.on"), e.tr("hublog.switch_4")))
		if got, it := e.tr("hublog.cycle_other", 9), e.trLang("it", "hublog.cycle_other", 9); got != "value 9" || it != "valore 9" {
			t.Errorf("cycle_other %q / %q", got, it)
		}
	})
}

func TestHubLogSaveRefused(t *testing.T) {
	t.Run("hub gone", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("SetHubLog", 8)
		if r := logPost(server, logPairs(logChanged)...); r.Code != http.StatusNotFound {
			t.Errorf("deleted Hub: code %d", r.Code)
		}
		if r := server.post("/hub/properties/log", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"GHOST"}}); r.Code != http.StatusNotFound {
			t.Errorf("GHOST: code %d", r.Code)
		}
	})
	t.Run("other error", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.RefuseOnce("SetHubLog", 58)
		r := logPost(server, logPairs(logChanged)...)
		wantErrorPage(t, r, logHQ)
		wantBody(t, r, e.tr("error.api", 58))
		if !auditLine(e, `"action":"hub_log_set"`, `"result":"refused"`) {
			t.Errorf("audit:\n%s", e.audit.String())
		}
	})
}

func TestHubLogSaveHubAdmin(t *testing.T) {
	e, _, hub := propsEnv(t)
	flushes := e.fake.MethodCount("Flush")
	wantRedirect(t, logPost(hub, logPairs(logChanged)...), logSaved("hublog.saved"))
	wantLogState(t, e, logState(logChanged))
	if e.fake.MethodCount("Flush") != flushes {
		t.Error("Flush for the Virtual Hub Administrator")
	}
	if !auditLine(e, `"action":"hub_log_set"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"object":"sec=off/second pkt=on/month"`, `"method":"SetHubLog"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	// Another Hub in the form: refused before any call.
	before := e.fake.Requests()
	if r := hub.post("/hub/properties/log", url.Values{"csrf": {hub.sessionCSRF()}, "hub": {"Branch"}, "sec_switch": {"1"}}); r.Code != http.StatusForbidden {
		t.Errorf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}
}

func TestHubLogSaveNoConfigChange(t *testing.T) {
	t.Run("option set", func(t *testing.T) {
		e, server, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", logDenied, 1)
		sets := e.fake.MethodCount("SetHubLog")
		r := logPost(hub, logPairs(logChanged)...)
		if r.Code != http.StatusForbidden {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantErrorPage(t, r, logHQ)
		wantBody(t, r, e.tr("hub.denied_option", logDenied))
		if e.fake.MethodCount("SetHubLog") != sets {
			t.Error("SetHubLog called against no_change_log_config")
		}
		wantLogState(t, e, logState(freshLog()))
		// The server administrator is not bound by the option.
		wantRedirect(t, logPost(server, logPairs(logChanged)...), logSaved("hublog.saved"))
		wantLogState(t, e, logState(logChanged))
	})
	t.Run("option set after the read", func(t *testing.T) {
		// The server answers 52: the same page, naming the option.
		e, _, hub := propsEnv(t)
		e.fake.RefuseOnce("SetHubLog", 52)
		r := logPost(hub, logPairs(logChanged)...)
		if r.Code != http.StatusForbidden {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantErrorPage(t, r, logHQ)
		wantBody(t, r, e.tr("hub.denied_option", logDenied))
		wantLogState(t, e, logState(freshLog()))
	})
}

func TestHubLogSaveNoSwitchChange(t *testing.T) {
	// The Virtual Hub Administrator under no_change_log_switch_type: the
	// panel sends the cycles it reads under the lock, never the form's.
	wantSent := func(t *testing.T, e *env, sec, pkt rpcapi.LogSwitchType) {
		t.Helper()
		if p := lastSetHubLog(t, e); p.SecurityLogSwitchType != sec || p.PacketLogSwitchType != pkt {
			t.Errorf("sent cycles %d/%d, want %d/%d", p.SecurityLogSwitchType, p.PacketLogSwitchType, sec, pkt)
		}
	}
	t.Run("cycles of the form ignored", func(t *testing.T) {
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", logSwitchDenied, 1)
		form := logPairs(rpcapi.HubLog{
			SaveSecurityLog: false, SecurityLogSwitchType: rpcapi.LogSwitchTypeSecond,
			SavePacketLog: false, PacketLogSwitchType: rpcapi.LogSwitchTypeMinute,
			PacketLogConfig: []rpcapi.PacketLogSetting{2, 2, 2, 2, 1, 1, 1, 1},
		})
		wantRedirect(t, logPost(hub, form...), logSaved("hublog.saved"))
		want := logState(rpcapi.HubLog{
			SaveSecurityLog: false, SecurityLogSwitchType: rpcapi.LogSwitchTypeDay,
			SavePacketLog: false, PacketLogSwitchType: rpcapi.LogSwitchTypeDay,
			PacketLogConfig: []rpcapi.PacketLogSetting{2, 2, 2, 2, 1, 1, 1, 1},
		})
		wantLogState(t, e, want)
		wantSent(t, e, rpcapi.LogSwitchTypeDay, rpcapi.LogSwitchTypeDay)
	})
	t.Run("form of the page", func(t *testing.T) {
		// The page has no cycle fields: not required, and a cycle in error
		// is not one.
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", logSwitchDenied, 1)
		form := logDrop(logDrop(logPairs(logChanged), "sec_switch"), "pkt_switch")
		wantRedirect(t, logPost(hub, form...), logSaved("hublog.saved"))
		wantSent(t, e, rpcapi.LogSwitchTypeDay, rpcapi.LogSwitchTypeDay)
		wantRedirect(t, logPost(hub, logSet(form, "sec_switch", "abc")...), logSaved("hublog.saved"))
		// What the page sends, as it is, saves.
		sent := logSent(formOf(hub.get(logHQ).Body.String(), "/hub/properties/log"))
		wantRedirect(t, hub.post("/hub/properties/log", sent), logSaved("hublog.saved"))
		want := logChanged
		want.SecurityLogSwitchType, want.PacketLogSwitchType = rpcapi.LogSwitchTypeDay, rpcapi.LogSwitchTypeDay
		wantLogState(t, e, logState(want))
	})
	t.Run("cycle out of range", func(t *testing.T) {
		// A cycle out of range on the server is sent back as it is: it is
		// the server's, not a choice of the user.
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", logSwitchDenied, 1)
		l := freshLog()
		l.PacketLogSwitchType = 9
		e.fake.SetHubLogState("HQ", l)
		wantRedirect(t, logPost(hub, logPairs(logChanged)...), logSaved("hublog.saved"))
		wantSent(t, e, rpcapi.LogSwitchTypeDay, 9)
	})
	t.Run("field error", func(t *testing.T) {
		// A content in error is still one; the cycles stay text.
		e, _, hub := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", logSwitchDenied, 1)
		r := logPost(hub, logSet(logPairs(logChanged), "pkt_5", "9")...)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantFieldError(t, r, "pkt_5", e.tr("hublog.choose"))
		if n := strings.Count(r.Body.String(), `class="err"`); n != 1 {
			t.Errorf("%d errors, want 1", n)
		}
		if f := formOf(r.Body.String(), "/hub/properties/log"); strings.Contains(f, "<select") {
			t.Errorf("a menu for a cycle that cannot be changed:\n%s", f)
		}
		wantBody(t, r, e.tr("hublog.switch_readonly", logSwitchDenied), e.tr("hublog.switch_4"))
		wantLogState(t, e, logState(freshLog()))
	})
	t.Run("server administrator", func(t *testing.T) {
		e, server, _ := propsEnv(t)
		e.fake.SetHubAdminOption("HQ", logSwitchDenied, 1)
		wantRedirect(t, logPost(server, logPairs(logChanged)...), logSaved("hublog.saved"))
		wantLogState(t, e, logState(logChanged))
	})
}

func TestParseHubLogForm(t *testing.T) {
	v := url.Values{"sec": {"1"}, "sec_switch": {"0"}, "pkt_switch": {"5"}}
	for i, c := range []string{"2", "1", "0", "2", "1", "0", "2", "1"} {
		v.Set(fmt.Sprintf("pkt_%d", i), c)
	}
	l, errs, ok := parseHubLogForm(v)
	want := rpcapi.HubLog{
		SaveSecurityLog: true, SecurityLogSwitchType: 0, SavePacketLog: false, PacketLogSwitchType: 5,
		PacketLogConfig: []rpcapi.PacketLogSetting{2, 1, 0, 2, 1, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0},
	}
	if !ok || len(errs) != 0 || !reflect.DeepEqual(l, want) {
		t.Errorf("got %+v %v %v", l, errs, ok)
	}
	// Every choice missing: an error on each, none on the boxes.
	l, errs, ok = parseHubLogForm(url.Values{})
	if !ok || len(errs) != 10 || l.SaveSecurityLog || l.SavePacketLog || len(l.PacketLogConfig) != 16 {
		t.Errorf("empty: %+v %v %v", l, errs, ok)
	}
	for field, key := range errs {
		if key != "hublog.choose" {
			t.Errorf("%s: %q", field, key)
		}
	}
	// Bounds and forms of the numbers.
	for _, c := range []struct {
		field, value string
		bad          bool
	}{
		{"sec_switch", "5", false}, {"sec_switch", "6", true}, {"pkt_switch", "+1", true},
		{"pkt_switch", " 1", true}, {"pkt_switch", "4294967300", true},
		{"pkt_0", "2", false}, {"pkt_0", "3", true}, {"pkt_7", "-0", true}, {"pkt_7", "0x1", true},
	} {
		w := url.Values{}
		for k, vs := range v {
			w[k] = vs
		}
		w.Set(c.field, c.value)
		_, errs, ok := parseHubLogForm(w)
		if !ok || (errs[c.field] != "") != c.bad || len(errs) > 1 {
			t.Errorf("%s=%q: %v %v", c.field, c.value, errs, ok)
		}
	}
	// Not made by the page.
	for _, w := range []url.Values{
		{"sec": {"1", "1"}}, {"pkt": {"yes"}}, {"sec": {"0"}},
		{"sec_switch": {"1", "1"}}, {"pkt_switch": {"", ""}}, {"pkt_4": {"0", "1"}},
	} {
		if _, _, ok := parseHubLogForm(w); ok {
			t.Errorf("%v accepted", w)
		}
	}
}

func TestHubLogObject(t *testing.T) {
	for want, l := range map[string]rpcapi.HubLog{
		"sec=on/day pkt=off/day":      {SaveSecurityLog: true, SecurityLogSwitchType: 4, PacketLogSwitchType: 4},
		"sec=off/second pkt=on/month": logChanged,
		"sec=off/none pkt=off/minute": {PacketLogSwitchType: 2},
		"sec=on/hour pkt=on/9":        {SaveSecurityLog: true, SecurityLogSwitchType: 3, SavePacketLog: true, PacketLogSwitchType: 9},
	} {
		if got := hubLogObject(l); got != want {
			t.Errorf("%+v: %q, want %q", l, got, want)
		}
	}
}
