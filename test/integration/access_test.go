// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/acl"
	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The Access List and the Source IP Address Limit List of a Virtual Hub
// against a real vpnserver, on both editions (spec 3, 6): rules made straight
// through the API as the Server Manager makes them, then changed from the
// panel; after every change the rule nobody touched is the same, field for
// field, on the server. Then the Virtual Hub Administrator with the Admin
// Options of spec 3.6, and the capabilities of spec 3.7 as GetCaps gives them
// to the Virtual Hub Administrator.

const aclHub = "Filtri"

// The notes that tell the rules apart: the IDs are positions, and the server
// renumbers the list at every write (spec 3.3).
const (
	v4Note    = "regola IPv4 completa"
	v6Note    = "regola IPv6 semplice"
	v6Edited  = "regola IPv6 modificata"
	cloneNote = "copia della IPv6"
	formNote  = "regola dal modulo"
)

// accessCaps are the capabilities of spec 3.7.
var accessCaps = []string{"b_support_check_mac", "b_support_check_tcp_state", "b_support_ex_acl", "b_support_redirect_url_acl", "b_support_acl_group", "i_max_access_lists"}

func TestRealAccessList(t *testing.T) {
	t.Run("5.2.5189", func(t *testing.T) {
		srv, _ := startImage(t, engine(t), defaultVPNServerImage)
		runAccessList(t, srv.APIURL)
	})
	t.Run("4.42", func(t *testing.T) {
		apiURL, _ := StartStableVPNServer(t)
		runAccessList(t, apiURL)
	})
}

// pageForm is formFromPage with the radio buttons a browser sends: the
// checked one of each group (formFromPage keeps the last button).
func pageForm(t *testing.T, body, action string) url.Values {
	t.Helper()
	f := formFromPage(t, body, action)
	for _, form := range formRe.FindAllString(body, -1) {
		if attrs(form[:strings.Index(form, ">")+1])["action"] != action {
			continue
		}
		radios := inputRe.FindAllString(form, -1)
		for _, tag := range radios {
			if a := attrs(tag); a["type"] == "radio" {
				f.Del(a["name"])
			}
		}
		for _, tag := range radios {
			if a := attrs(tag); a["type"] == "radio" && checkedRe.MatchString(tag) {
				f.Set(a["name"], a["value"])
			}
		}
		break
	}
	return f
}

// rowWith is the one row of the table of body that holds text inside a
// <bdi> (a note, the contents of an entry).
func rowWith(t *testing.T, body, text string) string {
	t.Helper()
	var found []string
	for _, r := range rowRe.FindAllString(body, -1) {
		if strings.Contains(r, "<bdi>"+text+"</bdi>") {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d rows of the page hold %q, want 1", len(found), text)
	}
	return found[0]
}

// linkWith is the one link of html whose target holds every part.
func linkWith(t *testing.T, html string, parts ...string) string {
	t.Helper()
	var found []string
	for _, h := range hrefs(html) {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(h, p)
		}
		if ok {
			found = append(found, h)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d links hold %q, want 1: %q", len(found), parts, found)
	}
	return found[0]
}

// rawRule is one rule of EnumAccess as the server sends it, by JSON key: it
// holds UniqueId_u32, which rpcapi.Access drops.
type rawRule map[string]json.RawMessage

// note is the note of the rule.
func (r rawRule) note() string {
	var s string
	_ = json.Unmarshal(r["Note_utf"], &s)
	return s
}

// diffRaw lists the keys in which a and b differ, skip aside.
func diffRaw(a, b rawRule, skip ...string) []string {
	var out []string
	for k, v := range a {
		if slices.Contains(skip, k) {
			continue
		}
		if w, ok := b[k]; !ok || string(w) != string(v) {
			out = append(out, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok && !slices.Contains(skip, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func randomPassword(t *testing.T) string {
	t.Helper()
	var b [9]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("random password: %v", err)
	}
	return "Hub-" + hex.EncodeToString(b[:]) + "!"
}

func runAccessList(t *testing.T, apiURL string) {
	log := &logBuffer{}
	admin := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := admin.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	admin.wantRedirect(admin.setupPassword(adminPassword), "/dashboard")
	api, cred := admin.prober.API, rpc.Credential{Password: adminPassword}
	// A second client for the raw JSON of the server, with a throwaway pin
	// store of its own.
	raw := rpc.NewClient(apiURL, rpc.PinStore{Path: filepath.Join(t.TempDir(), "raw-pin")}, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	hubPw := randomPassword(t)
	hubCred := rpc.Credential{Username: aclHub, Password: hubPw}
	if _, err := api.CreateHub(ctx, cred, rpcapi.CreateHub{HubName: aclHub, AdminPasswordPlainText: hubPw, Online: true}); err != nil {
		t.Fatalf("CreateHub %s: %v", aclHub, err)
	}

	enum := func() []rpcapi.Access {
		t.Helper()
		got, err := api.EnumAccess(ctx, cred, rpcapi.EnumAccessList{HubName: aclHub})
		if err != nil {
			t.Fatalf("EnumAccess: %v", err)
		}
		return got.AccessList
	}
	enumRaw := func() []rawRule {
		t.Helper()
		var got struct{ AccessList []rawRule }
		if err := raw.Call(ctx, cred, "EnumAccess", rpcapi.EnumAccessList{HubName: aclHub}, &got); err != nil {
			t.Fatalf("EnumAccess (raw): %v", err)
		}
		return got.AccessList
	}
	byNote := func(list []rpcapi.Access, note string) (rpcapi.Access, bool) {
		for _, a := range list {
			if a.Note == note {
				return a, true
			}
		}
		return rpcapi.Access{}, false
	}
	mustNote := func(list []rpcapi.Access, note string) rpcapi.Access {
		t.Helper()
		a, ok := byNote(list, note)
		if !ok {
			t.Fatalf("the server has no rule with the note %q", note)
		}
		return a
	}
	rawByNote := func(list []rawRule, note string) rawRule {
		t.Helper()
		for _, r := range list {
			if r.note() == note {
				return r
			}
		}
		t.Fatalf("the raw EnumAccess has no rule with the note %q", note)
		return nil
	}

	// --- 1. the rules, straight through the API ------------------------------
	v4 := rpcapi.Access{
		Note: v4Note, Active: true, Priority: 100,
		SrcIpAddress: "10.1.2.0", SrcSubnetMask: "255.0.255.0", // a non-contiguous mask
		DestIpAddress: "192.168.10.0", DestSubnetMask: "255.255.255.0",
		Protocol:     6,
		SrcPortStart: 1000, SrcPortEnd: 2000, DestPortStart: 80, DestPortEnd: 443,
		SrcUsername: "include:/tmp/x", DestUsername: "bob",
		CheckSrcMac: true, SrcMacAddress: []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, SrcMacMask: []byte{0xff, 0xff, 0xff, 0x00, 0x00, 0x00},
		CheckDstMac: true, DstMacAddress: []byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}, DstMacMask: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		CheckTcpState: true, Established: true,
		Delay: 100, Jitter: 10, Loss: 5,
		RedirectUrl: "http://example.invalid/<INFO>",
	}
	v6 := rpcapi.Access{
		Note: v6Note, Active: true, Priority: 200, IsIPv6: true,
		SrcIpAddress6:  []byte{0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		SrcSubnetMask6: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Protocol:       58,
	}
	if _, err := api.SetAccessList(ctx, cred, rpcapi.EnumAccessList{HubName: aclHub, AccessList: []rpcapi.Access{v4, v6}}); err != nil {
		t.Fatalf("SetAccessList: %v", err)
	}
	first := enum()
	if len(first) != 2 {
		t.Fatalf("EnumAccess after SetAccessList: %d rules, want 2", len(first))
	}
	// The live check of the compare of the panel: what was sent is what the
	// server reads back, in the form of acl.ReadForm.
	if !acl.Same([]rpcapi.Access{v4, v6}, first) {
		t.Errorf("acl.Same(sent, read) = false after SetAccessList:\nsent %+v\nread %+v", []rpcapi.Access{v4, v6}, first)
	}
	v4First := mustNote(first, v4Note)
	if d := diffStruct(acl.ReadForm(v4), withID(v4First, 0)); len(d) > 0 {
		t.Errorf("the IPv4 rule as read differs from acl.ReadForm of the one sent in %v", d)
	}
	// The IPv6 rule too, with the sentinels of its IPv4 fields.
	if d := diffStruct(acl.ReadForm(v6), withID(mustNote(first, v6Note), 0)); len(d) > 0 {
		t.Errorf("the IPv6 rule as read differs from acl.ReadForm of the one sent in %v", d)
	}
	rawFirst := enumRaw()
	v4RawFirst := rawByNote(rawFirst, v4Note)
	if _, ok := v4RawFirst["UniqueId_u32"]; !ok {
		t.Error("the raw EnumAccess has no UniqueId_u32")
	}
	if b, err := json.Marshal(rawByNote(rawFirst, v6Note)); err == nil {
		t.Logf("raw JSON of the IPv6 rule as EnumAccess sends it: %s", b)
	}
	if b, err := json.Marshal(v4RawFirst); err == nil {
		t.Logf("raw JSON of the IPv4 rule as EnumAccess sends it: %s", b)
	}

	// checkV4 is step 3: the IPv4 rule, found by its note, is the first one
	// read field for field, Id and UniqueId aside (Active as active).
	checkV4 := func(what string, active bool) {
		t.Helper()
		list := enum()
		got := mustNote(list, v4Note)
		want := v4First
		want.Active = active
		if d := diffStruct(withID(want, 0), withID(got, 0)); len(d) > 0 {
			t.Errorf("%s: the IPv4 rule differs from the first read in %v", what, d)
		}
		if !acl.Same([]rpcapi.Access{want}, []rpcapi.Access{got}) {
			t.Errorf("%s: acl.Same(first read, now) = false for the IPv4 rule", what)
		}
		r := rawByNote(enumRaw(), v4Note)
		if d := diffRaw(v4RawFirst, r, "Id_u32", "UniqueId_u32", "Active_bool"); len(d) > 0 {
			t.Errorf("%s: the raw IPv4 rule differs from the first read in %v", what, d)
		}
		if want, _ := json.Marshal(active); string(r["Active_bool"]) != string(want) {
			t.Errorf("%s: raw Active_bool = %s, want %s", what, r["Active_bool"], want)
		}
	}
	checkV4("first read", true)

	listPage := hubPath("/hub/access", aclHub)
	saved := withNoticeKey(listPage, "hubacl.saved")
	get := func(d *daemon, path string) string {
		t.Helper()
		rec := d.do("GET", path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %s", path, brief(rec))
		}
		return rec.Body.String()
	}
	wantLoc := func(rec *httptest.ResponseRecorder, what, want string) {
		t.Helper()
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Fatalf("%s: %s; want 303 %s", what, brief(rec), want)
		}
		get(admin, want)
	}

	// --- 2. from the panel, as the server administrator ----------------------
	// The note of the IPv6 rule.
	editPage := linkWith(t, rowWith(t, get(admin, listPage), v6Note), "/hub/access/rule?", "id=")
	f := pageForm(t, get(admin, editPage), "/hub/access/rule")
	f.Set("note", v6Edited)
	wantLoc(admin.do("POST", "/hub/access/rule", f), "edit the note of the IPv6 rule", saved)
	v6Want := withID(v6, 0)
	v6Want.Note = v6Edited
	if got, ok := byNote(enum(), v6Edited); !ok || !acl.Same([]rpcapi.Access{v6Want}, []rpcapi.Access{got}) {
		t.Errorf("the IPv6 rule after the edit: %+v (found %v), want %+v", got, ok, v6Want)
	}
	checkV4("after the edit of the IPv6 rule", true)

	// Disable and enable the IPv4 rule.
	for _, c := range []struct {
		what   string
		active bool
	}{{"disable the IPv4 rule", false}, {"enable the IPv4 rule", true}} {
		row := rowWith(t, get(admin, listPage), v4Note)
		wantLoc(admin.do("POST", "/hub/access/toggle", formFromPage(t, row, "/hub/access/toggle")), c.what, saved)
		checkV4("after "+c.what, c.active)
	}

	// Clone the IPv6 rule: the copy gets the first free priority from 200.
	clonePage := linkWith(t, rowWith(t, get(admin, listPage), v6Edited), "/hub/access/rule?", "clone=")
	f = pageForm(t, get(admin, clonePage), "/hub/access/rule")
	if f.Get("priority") != "201" || f.Get("note") != v6Edited {
		t.Errorf("the clone form: priority %q, note %q; want 201 and %q", f.Get("priority"), f.Get("note"), v6Edited)
	}
	f.Set("note", cloneNote)
	wantLoc(admin.do("POST", "/hub/access/rule", f), "clone the IPv6 rule", saved)
	cloneWant := v6Want
	cloneWant.Note, cloneWant.Priority = cloneNote, 201
	if got, ok := byNote(enum(), cloneNote); !ok || !acl.Same([]rpcapi.Access{cloneWant}, []rpcapi.Access{got}) {
		t.Errorf("the clone: %+v (found %v), want %+v", got, ok, cloneWant)
	}
	checkV4("after the clone", true)

	// A rule from the form of a new IPv4 rule.
	newPage := linkWith(t, get(admin, listPage), "/hub/access/rule?", "new=4")
	f = pageForm(t, get(admin, newPage), "/hub/access/rule")
	for k, v := range map[string]string{
		"action": "pass", "active": "on", "priority": "500", "note": formNote,
		"src_all": "", "src_ip": "172.16.0.0", "src_mask": "12",
		"protocol": "udp", "dst_port_start": "53", "src_user": "alice",
	} {
		f.Set(k, v)
	}
	wantLoc(admin.do("POST", "/hub/access/rule", f), "a rule from the form", saved)
	formWant := rpcapi.Access{
		Note: formNote, Active: true, Priority: 500,
		SrcIpAddress: "172.16.0.0", SrcSubnetMask: "255.240.0.0", DestIpAddress: "0.0.0.0", DestSubnetMask: "0.0.0.0",
		Protocol: 17, DestPortStart: 53, DestPortEnd: 53, SrcUsername: "alice",
	}
	if got, ok := byNote(enum(), formNote); !ok || !acl.Same([]rpcapi.Access{formWant}, []rpcapi.Access{got}) {
		t.Errorf("the rule from the form: %+v (found %v), want %+v", got, ok, formWant)
	}
	checkV4("after the rule from the form", true)

	// Delete the clone, through the confirmation.
	row := rowWith(t, get(admin, listPage), cloneNote)
	rec := admin.do("POST", "/hub/access/delete", formFromPage(t, row, "/hub/access/delete"))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete the clone: %s; want the confirmation", brief(rec))
	}
	answer := formFromPage(t, rec.Body.String(), "/hub/access/delete")
	if answer.Get("confirm") != "yes" {
		t.Fatalf("the confirmation of the delete has confirm = %q", answer.Get("confirm"))
	}
	wantLoc(admin.do("POST", "/hub/access/delete", answer), "delete the clone", saved)
	if _, ok := byNote(enum(), cloneNote); ok {
		t.Error("the clone is still there")
	}
	checkV4("after the delete of the clone", true)
	if got, want := enum(), []rpcapi.Access{v4, v6Want, formWant}; !acl.Same(want, got) {
		t.Errorf("the list after step 2: %+v, want %+v", got, want)
	}

	// --- 4. the Source IP Address Limit List ---------------------------------
	acPage := hubPath("/hub/access/ip", aclHub)
	acSaved := withNoticeKey(acPage, "hubac.saved")
	acList := func(what string, want []rpcapi.Ac) {
		t.Helper()
		got, err := api.GetAcList(ctx, cred, rpcapi.AcList{HubName: aclHub})
		if err != nil {
			t.Fatalf("GetAcList: %v", err)
		}
		if !acl.SameAC(want, got.ACList) {
			t.Errorf("%s: GetAcList = %+v, want %+v", what, got.ACList, want)
		}
		var rawAC json.RawMessage
		if err := raw.Call(ctx, cred, "GetAcList", rpcapi.AcList{HubName: aclHub}, &rawAC); err != nil {
			t.Fatalf("GetAcList (raw): %v", err)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, rawAC); err != nil {
			t.Fatalf("GetAcList (raw): %v", err)
		}
		t.Logf("%s: raw GetAcList: %s", what, compact.String())
	}
	acSave := func(what, page string, fields map[string]string) {
		t.Helper()
		f := pageForm(t, get(admin, page), "/hub/access/ip/rule")
		for k, v := range fields {
			f.Set(k, v)
		}
		wantLoc(admin.do("POST", "/hub/access/ip/rule", f), what, acSaved)
	}
	host := rpcapi.Ac{Priority: 100, IpAddress: "192.168.5.7"}
	net6 := rpcapi.Ac{Priority: 200, Deny: true, Masked: true, IpAddress: "2001:db8::", SubnetMask: "ffff:ffff::"}
	acSave("add the host 192.168.5.7", linkWith(t, get(admin, acPage), "/hub/access/ip/rule?", "new=1"),
		map[string]string{"priority": "100", "action": "allow", "ip": "192.168.5.7", "scope": "host", "mask": ""})
	acList("after the host", []rpcapi.Ac{host})
	acSave("add 2001:db8::/32", linkWith(t, get(admin, acPage), "/hub/access/ip/rule?", "new=1"),
		map[string]string{"priority": "200", "action": "deny", "ip": "2001:db8::", "scope": "net", "mask": "32"})
	acList("after 2001:db8::/32", []rpcapi.Ac{host, net6})
	// The IPv6 network on its page: the mask as the server sent it reads
	// back as the prefix length.
	if p := pageForm(t, get(admin, linkWith(t, rowWith(t, get(admin, acPage), "2001:db8::/32"), "/hub/access/ip/rule?", "id=")), "/hub/access/ip/rule"); p.Get("mask") != "32" || p.Get("scope") != "net" {
		t.Errorf("the page of 2001:db8::/32: scope %q, mask %q; want net and 32", p.Get("scope"), p.Get("mask"))
	}
	acSave("edit the host", linkWith(t, rowWith(t, get(admin, acPage), "192.168.5.7"), "/hub/access/ip/rule?", "id="),
		map[string]string{"priority": "50", "action": "deny"})
	host.Priority, host.Deny = 50, true
	acList("after the edit of the host", []rpcapi.Ac{host, net6})
	row = rowWith(t, get(admin, acPage), "2001:db8::/32")
	rec = admin.do("POST", "/hub/access/ip/delete", formFromPage(t, row, "/hub/access/ip/delete"))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete 2001:db8::/32: %s; want the confirmation", brief(rec))
	}
	wantLoc(admin.do("POST", "/hub/access/ip/delete", formFromPage(t, rec.Body.String(), "/hub/access/ip/delete")), "delete 2001:db8::/32", acSaved)
	acList("after the delete", []rpcapi.Ac{host})

	// --- 5. the Virtual Hub Administrator -------------------------------------
	hub := admin.fresh()
	hub.wantRedirect(hub.loginHub(aclHub, hubPw), "/hub/status?hub="+aclHub)

	// no_change_access_list: read only, and a forced POST is refused by the
	// panel; the server would refuse the write too.
	setHubOptions(t, ctx, api, cred, aclHub, map[string]uint32{"no_change_access_list": 1})
	before := enum()
	page := get(hub, listPage)
	if strings.Contains(page, `action="/hub/access/toggle"`) || !strings.Contains(page, `id="acl-readonly-why"`) {
		t.Error("the Access List is not read only for the Virtual Hub Administrator with no_change_access_list")
	}
	off := log.mark()
	rec = hub.do("POST", "/hub/access/toggle", url.Values{
		"csrf": {hub.csrf(listPage)}, "hub": {aclHub}, "ver": {acl.Ver(before)},
		"id": {"1"}, "active": {"off"},
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("toggle by the Virtual Hub Administrator with no_change_access_list: %s; want 403", brief(rec))
	}
	stopped := false
	for _, l := range log.since(t, off) {
		stopped = stopped || l["msg"] == "access list not written" && l["reason"] == "denied"
		if l["action"] == "hub_access_saved" {
			t.Errorf("the refused toggle was written: %v", l)
		}
	}
	if !stopped {
		t.Error("the panel did not log the toggle it stopped (reason denied)")
	}
	if _, err := api.SetAccessList(ctx, hubCred, rpcapi.EnumAccessList{HubName: aclHub, AccessList: before}); apiCode(err) != 52 {
		t.Errorf("SetAccessList by the Virtual Hub Administrator with no_change_access_list: err = %v, want 52", err)
	}
	if after := enum(); !reflect.DeepEqual(before, after) {
		t.Errorf("the list changed after the refused writes:\nbefore %+v\nafter  %+v", before, after)
	}

	// no_delay_jitter_packet_loss: disabling another rule asks first, and
	// after the confirmation the IPv4 rule has lost its delay.
	setHubOptions(t, ctx, api, cred, aclHub, map[string]uint32{"no_change_access_list": 0, "no_delay_jitter_packet_loss": 1})
	row = rowWith(t, get(hub, listPage), v6Edited)
	rec = hub.do("POST", "/hub/access/toggle", formFromPage(t, row, "/hub/access/toggle"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "no_delay_jitter_packet_loss") {
		t.Fatalf("disable the IPv6 rule with no_delay_jitter_packet_loss: %s; want the confirmation that names the option", brief(rec))
	}
	if got := mustNote(enum(), v4Note); got.Delay != 100 || got.Jitter != 10 || got.Loss != 5 {
		t.Errorf("before the confirmation the IPv4 rule has delay %d, jitter %d, loss %d; want 100, 10, 5", got.Delay, got.Jitter, got.Loss)
	}
	answer = formFromPage(t, rec.Body.String(), "/hub/access/toggle")
	if answer.Get("confirm") != "yes" {
		t.Fatalf("the confirmation of the toggle has confirm = %q", answer.Get("confirm"))
	}
	if rec := hub.do("POST", "/hub/access/toggle", answer); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != saved {
		t.Fatalf("confirm the toggle: %s; want 303 %s", brief(rec), saved)
	}
	list := enum()
	got := mustNote(list, v4Note)
	if got.Delay != 0 || got.Jitter != 0 || got.Loss != 0 {
		t.Errorf("after the confirmation the IPv4 rule has delay %d, jitter %d, loss %d; want 0", got.Delay, got.Jitter, got.Loss)
	}
	if mustNote(list, v6Edited).Active {
		t.Error("the IPv6 rule is still enabled")
	}
	if d := diffRaw(v4RawFirst, rawByNote(enumRaw(), v4Note), "Id_u32", "UniqueId_u32", "Delay_u32", "Jitter_u32", "Loss_u32"); len(d) > 0 {
		t.Errorf("after the confirmation the raw IPv4 rule differs from the first read in %v, beyond the delay, jitter and loss", d)
	}
	setHubOptions(t, ctx, api, cred, aclHub, map[string]uint32{"no_delay_jitter_packet_loss": 0})

	// --- 6. the capabilities, as the Virtual Hub Administrator gets them -----
	caps, err := api.GetCaps(ctx, hubCred)
	if err != nil {
		t.Fatalf("GetCaps by the Virtual Hub Administrator: %v", err)
	}
	var capsLog []string
	for _, name := range accessCaps {
		i := slices.IndexFunc(caps.CapsList, func(c rpcapi.Caps) bool { return c.CapsName == name })
		if i < 0 {
			capsLog = append(capsLog, name+"=absent")
			continue
		}
		capsLog = append(capsLog, name+"="+jsonNumber(caps.CapsList[i].CapsValue))
	}
	t.Logf("GetCaps by the Virtual Hub Administrator: %s", strings.Join(capsLog, ", "))

	noSecret(t, "the panel's log", log.String(), hubPw)
}

// withID returns a with the Id id.
func withID(a rpcapi.Access, id uint32) rpcapi.Access {
	a.Id = id
	return a
}

func jsonNumber(n uint32) string {
	b, _ := json.Marshal(n)
	return string(b)
}
