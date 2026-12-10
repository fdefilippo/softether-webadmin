// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/acl"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The form of one rule of the Access List (spec 5.5): edit, new (IPv4 or
// IPv6) and clone, with every field of the Server Manager. The six "tabs" of
// the spec are sections of one form: without a script, real tabs on the same
// form would lose the values of the hidden ones or need six submissions. The
// fields that do not apply to the choices made hide with CSS :has() and are
// still sent; ParseRule keeps the values the user did not change.

// ruleOption is one choice of a select of the rule form.
type ruleOption struct{ Value, Label string }

// ruleField is one control of the rule form, its texts translated. Locked
// is a control the user cannot change (a capability the server lacks, or an
// Admin Option that strips it): a text box is readonly, a box or a select
// is disabled with a hidden twin that sends its value. Refs are the ids of
// the notes of the page that are about the field.
type ruleField struct {
	Name, Label, Hint, Value, Err string
	Focus, Locked, Numeric, Auto  bool
	Refs                          []string
	Options                       []ruleOption
}

// Checked reports whether the box is on.
func (f ruleField) Checked() bool { return f.Value == "on" }

// Described is the aria-describedby of the field: its hint, the notes about
// it and its error.
func (f ruleField) Described() string {
	var ids []string
	if f.Hint != "" {
		ids = append(ids, f.Name+"-h")
	}
	ids = append(ids, f.Refs...)
	if f.Err != "" {
		ids = append(ids, f.Name+"-e")
	}
	return strings.Join(ids, " ")
}

// ruleTexts are the label and hint keys of the fields ("" for none).
var ruleTexts = map[string][2]string{
	"action":          {"hubacl.action", ""},
	"active":          {"hubacl.f_active", ""},
	"priority":        {"hubacl.priority", "hubacl.priority_hint"},
	"note":            {"hubacl.note", "hubacl.note_hint"},
	"src_all":         {"hubacl.addr_all", ""},
	"src_ip":          {"hubacl.ip", ""},
	"src_mask":        {"hubacl.mask", ""},
	"dst_all":         {"hubacl.addr_all", ""},
	"dst_ip":          {"hubacl.ip", ""},
	"dst_mask":        {"hubacl.mask", ""},
	"protocol":        {"hubacl.protocol", ""},
	"protocol_number": {"hubacl.protocol_number", "hubacl.protocol_number_hint"},
	"src_port_start":  {"hubacl.port_start", "hubacl.port_hint"},
	"src_port_end":    {"hubacl.port_end", ""},
	"dst_port_start":  {"hubacl.port_start", "hubacl.port_hint"},
	"dst_port_end":    {"hubacl.port_end", ""},
	"tcp_state":       {"hubacl.tcp_state", ""},
	"src_user":        {"hubacl.src_user", ""},
	"dst_user":        {"hubacl.dst_user", ""},
	"src_mac_check":   {"hubacl.src_mac_check", ""},
	"src_mac":         {"hubacl.mac", ""},
	"src_mac_mask":    {"hubacl.mac_mask", ""},
	"dst_mac_check":   {"hubacl.dst_mac_check", ""},
	"dst_mac":         {"hubacl.mac", ""},
	"dst_mac_mask":    {"hubacl.mac_mask", ""},
	"delay":           {"hubacl.delay", "hubacl.delay_hint"},
	"jitter":          {"hubacl.jitter", "hubacl.percent_hint"},
	"loss":            {"hubacl.loss", "hubacl.percent_hint"},
	"redirect":        {"hubacl.redirect", ""},
	"redirect_url":    {"hubacl.redirect_url", ""},
}

// ruleNumeric are the fields that take a number; ruleAuto those of free
// text in any script (dir="auto").
var (
	ruleNumeric = []string{"priority", "protocol_number", "src_port_start", "src_port_end", "dst_port_start", "dst_port_end", "delay", "jitter", "loss"}
	ruleAuto    = []string{"note", "src_user", "dst_user"}
)

// The choices of the selects, with their label keys.
var (
	protocolChoices = []ruleOption{{"any", "hubacl.proto_any"}, {"tcp", "hubacl.proto_tcp"}, {"udp", "hubacl.proto_udp"}, {"icmp4", "hubacl.proto_icmp4"}, {"icmp6", "hubacl.proto_icmp6"}, {"number", "hubacl.proto_number"}}
	tcpChoices      = []ruleOption{{"any", "hubacl.tcp_any"}, {"established", "hubacl.tcp_established"}, {"unestablished", "hubacl.tcp_unestablished"}}
)

// hubAccessRuleData is the model of the rule page. F are the fields by
// name, Notes the texts of the notes the fields point to, by id. Ignored
// are the labels of the values of the rule that the server ignores. Stale
// is a form whose list changed (a conflict on a rule already there): sent
// again it would fail the same way, so Save is off. LimitWhy is why the
// save would put the list over the limit (limitWhy), so Save is off too.
type hubAccessRuleData struct {
	hubPage
	Title         string
	Ver, ID, Kind string // Kind is the ipv6 field, "0" or "1"
	Clone         string
	F             map[string]ruleField
	Notes         map[string]string
	Ignored       []string
	KindErr       string
	ReadOnly      bool
	ReadOnlyWhy   string
	LimitWhy      string
	Conflict      bool
	Stale         bool
	ListURL       string
}

// ErrIn reports whether one of the fields has an error: its part of the form
// does not hide.
func (d hubAccessRuleData) ErrIn(names ...string) bool {
	for _, n := range names {
		if d.F[n].Err != "" {
			return true
		}
	}
	return false
}

// IPv6 reports whether the rule is an IPv6 one.
func (d hubAccessRuleData) IPv6() bool { return d.Kind == "1" }

// kindName is the name of the kind of a rule in titles.
func kindName(ipv6 bool) string {
	if ipv6 {
		return "IPv6"
	}
	return "IPv4"
}

// ruleTitle is the title of the rule page: the rule and its kind, a new
// rule or a copy.
func (s *Server) ruleTitle(r *http.Request, id, clone string, ipv6 bool) string {
	switch {
	case id != "":
		return s.text(r, "hubacl.rule_title", id, kindName(ipv6))
	case clone != "":
		return s.text(r, "hubacl.clone_title", kindName(ipv6), clone)
	}
	return s.text(r, "hubacl.new_title", kindName(ipv6))
}

// fillRuleForm builds the fields of d from the form values and the field
// errors fe, with what limits allow.
func (s *Server) fillRuleForm(r *http.Request, d *hubAccessRuleData, values map[string]string, fe acl.FieldErrors, limits accessLimits) {
	d.ListURL = accessListURL(d.Hub, "")
	d.Tabs = hubAccessTabs(d.Hub)
	if limits.ReadOnly != "" {
		d.ReadOnly, d.ReadOnlyWhy = true, s.hubError52(r, limits.ReadOnly)
	}
	d.F = make(map[string]ruleField, len(acl.RuleFields))
	focus := false
	for _, n := range acl.RuleFields {
		t := ruleTexts[n]
		f := ruleField{Name: n, Label: s.text(r, t[0]), Value: values[n], Numeric: slices.Contains(ruleNumeric, n), Auto: slices.Contains(ruleAuto, n)}
		if t[1] != "" {
			f.Hint = s.text(r, t[1])
		}
		if key := fe[n]; key != "" {
			f.Err, f.Focus = s.text(r, key), !focus
			focus = true
		}
		d.F[n] = f
	}
	if key := fe["kind"]; key != "" {
		d.KindErr = s.text(r, key)
	}
	mask := "hubacl.mask4_hint"
	if d.IPv6() {
		mask = "hubacl.mask6_hint"
	}
	for _, n := range []string{"src_mask", "dst_mask"} {
		f := d.F[n]
		f.Hint = s.text(r, mask)
		d.F[n] = f
	}
	for _, n := range []string{"src_mac", "dst_mac"} {
		f := d.F[n]
		f.Hint = s.text(r, "hubacl.mac_hint")
		d.F[n] = f
	}
	choose := func(n string, choices []ruleOption) {
		f := d.F[n]
		for _, c := range choices {
			f.Options = append(f.Options, ruleOption{c.Value, s.text(r, c.Label)})
		}
		d.F[n] = f
	}
	choose("protocol", protocolChoices)
	choose("tcp_state", tcpChoices)

	d.Notes = map[string]string{}
	note := func(id, text string, lock bool, names ...string) {
		d.Notes[id] = text
		for _, n := range names {
			f := d.F[n]
			f.Refs = append(f.Refs, id)
			f.Locked = f.Locked || lock
			d.F[n] = f
		}
	}
	note("acl-ports-n", s.text(r, "hubacl.only_tcp_udp"), false, "src_port_start", "src_port_end", "dst_port_start", "dst_port_end")
	note("acl-tcp-n", s.text(r, "hubacl.only_tcp"), false, "tcp_state")
	note("acl-pass-n", s.text(r, "hubacl.only_pass"), false, "delay", "jitter", "loss", "redirect", "redirect_url")
	note("acl-user-help", s.text(r, "hubacl.help_user"), false, "src_user", "dst_user")
	note("acl-redirect-help", s.text(r, "hubacl.help_redirect"), false, "redirect_url")
	noCap := s.text(r, "hubacl.no_cap")
	if !limits.Caps.MAC {
		note("acl-mac-l", noCap, true, "src_mac_check", "src_mac", "src_mac_mask", "dst_mac_check", "dst_mac", "dst_mac_mask")
	}
	if !limits.Caps.TCPState {
		note("acl-tcp-l", noCap, true, "tcp_state")
	}
	switch {
	case limits.Strip.NoSimulation:
		note("acl-sim-l", s.text(r, "hubacl.stripped_by", noSimulation), true, "delay", "jitter", "loss")
	case !limits.Caps.Simulation:
		note("acl-sim-l", noCap, true, "delay", "jitter", "loss")
	}
	if !limits.Caps.Redirect {
		note("acl-redirect-l", noCap, true, "redirect", "redirect_url")
	}
	// Plain names still work: only include: and exclude: ones are dropped,
	// and the confirmation of spec 5.6 lists them before any write.
	if limits.Strip.NoIncludeFile {
		note("acl-user-l", s.text(r, "hubacl.stripped_include", noIncludeFile), false, "src_user", "dst_user")
	}
}

// ignoredLabels are the labels of the values of a that the server ignores.
func (s *Server) ignoredLabels(r *http.Request, a rpcapi.Access, caps acl.Caps) []string {
	var out []string
	for _, k := range acl.NotApplicable(a, caps) {
		out = append(out, s.text(r, k))
	}
	return out
}

// newRuleValues are the values of the form of a new rule: enabled, with the
// priority the Server Manager proposes (SmAddAccess: 100 over the highest of
// the list, 1000 for an empty list).
func newRuleValues(list []rpcapi.Access, ipv6 bool) map[string]string {
	v := acl.RuleValues(acl.ReadForm(rpcapi.Access{IsIPv6: ipv6}))
	var top uint32
	for _, a := range list {
		top = max(top, a.Priority)
	}
	if top == 0 {
		top = 900
	}
	if top <= math.MaxUint32-100 {
		top += 100
	}
	v["active"], v["priority"] = "on", strconv.FormatUint(uint64(top), 10)
	return v
}

// clonePriority is the priority the Server Manager proposes for a copy of a
// rule with priority p (SmCloneAccess): the first one from p that no rule of
// the list has.
func clonePriority(list []rpcapi.Access, p uint32) uint32 {
	for ; p != math.MaxUint32; p++ {
		if !slices.ContainsFunc(list, func(a rpcapi.Access) bool { return a.Priority == p }) {
			break
		}
	}
	return p
}

// rulesAfter is how many rules the list of n has after the save of the rule
// form: as many for an edit (id set), one more for a new rule or a copy.
func rulesAfter(n int, id string) int {
	if id != "" {
		return n
	}
	return n + 1
}

// ruleID reads an ID of the query or the form: "" or a uint32.
func ruleID(s string) (uint32, bool) {
	if s == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil
}

// hubAccessRule is the rule page: id+ver for a rule of the list, clone+ver
// for a copy of one, new=4 or new=6 for a new rule.
func (s *Server) hubAccessRule(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	listURL := accessListURL(hubFrom(r.Context()).Name, "")
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", listURL) }
	q := r.URL.Query()
	var v [4]string
	for i, name := range []string{"id", "clone", "new", "ver"} {
		var ok bool
		if v[i], ok = formValue(q, name); !ok {
			bad()
			return
		}
	}
	idText, cloneText, kind, ver := v[0], v[1], v[2], v[3]
	id, okID := ruleID(idText)
	cloneID, okClone := ruleID(cloneText)
	set := 0
	for _, x := range v[:3] {
		if x != "" {
			set++
		}
	}
	switch {
	case set == 0:
		s.redirect(w, r, listURL)
		return
	case set > 1 || !okID || !okClone || kind != "" && kind != "4" && kind != "6" || kind == "" && ver == "":
		bad()
		return
	}
	var d hubAccessRuleData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	limits, list, ok := s.readAccess(w, r, sess, &d.hubPage)
	if !ok {
		return
	}
	if limits.Cluster {
		s.redirect(w, r, accessListURL(d.Hub, ""))
		return
	}
	cur := acl.Ver(list)
	var values map[string]string
	ipv6 := kind == "6"
	if kind == "" {
		if ver != cur {
			// The IDs are positions: the rule may be another one now.
			s.redirect(w, r, accessListURL(d.Hub, "hubacl.conflict"))
			return
		}
		i := ruleIndex(list, max(id, cloneID))
		if i < 0 {
			bad()
			return
		}
		src := list[i]
		ipv6, values = src.IsIPv6, acl.RuleValues(src)
		d.Ignored = s.ignoredLabels(r, src, limits.Caps)
		if cloneText != "" {
			values["priority"] = strconv.FormatUint(uint64(clonePriority(list, src.Priority)), 10)
		}
	} else {
		values = newRuleValues(list, ipv6)
	}
	d.Ver, d.ID, d.Clone, d.Kind = cur, idText, cloneText, "0"
	if ipv6 {
		d.Kind = "1"
	}
	d.Title = s.ruleTitle(r, idText, cloneText, ipv6)
	d.LimitWhy = s.limitWhy(r, limits, len(list), rulesAfter(len(list), idText))
	s.fillRuleForm(r, &d, values, nil, limits)
	s.rnd.Page(w, r, "hub_access_rule", d)
}

// hubAccessRuleSave saves the rule form with writeAccess: the rule with the
// ID replaces the one of the list (edited), a new rule or a copy goes at the
// end (added, cloned). ParseRule compares the form with the rule read under
// the lock, which ver guarantees is the one the page showed; for a copy, the
// rule copied, so the values the user left alone are kept as they are. A
// form with field errors is shown again, filled, with no write.
func (s *Server) hubAccessRuleSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	listURL := accessListURL(hubFrom(r.Context()).Name, "")
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", listURL) }
	form := make(map[string]string, len(acl.RuleFields))
	for _, n := range acl.RuleFields {
		v, ok := formValue(r.PostForm, n)
		if !ok {
			bad()
			return
		}
		form[n] = v
	}
	var m [5]string
	for i, name := range []string{"ver", "id", "clone", "ipv6", "confirm"} {
		var ok bool
		if m[i], ok = formValue(r.PostForm, name); !ok {
			bad()
			return
		}
	}
	ver, idText, cloneText, kind, confirm := m[0], m[1], m[2], m[3], m[4]
	id, okID := ruleID(idText)
	cloneID, okClone := ruleID(cloneText)
	if ver == "" || !okID || !okClone || idText != "" && cloneText != "" || kind != "0" && kind != "1" || confirm != "" && confirm != "yes" {
		bad()
		return
	}
	ipv6 := kind == "1"
	fields := maps.Clone(form)
	maps.Copy(fields, map[string]string{"hub": hubFrom(r.Context()).Name, "ver": ver, "id": idText, "clone": cloneText, "ipv6": kind})

	var d hubAccessRuleData
	var src *rpcapi.Access // the rule edited or copied, as read under the lock
	var rules int          // how many rules the list read under the lock has
	show := func(status int, formVer string, fe acl.FieldErrors, limits accessLimits) {
		d.Ver, d.ID, d.Clone, d.Kind = formVer, idText, cloneText, kind
		d.Title = s.ruleTitle(r, idText, cloneText, ipv6)
		if src != nil {
			d.Ignored = s.ignoredLabels(r, *src, limits.Caps)
		}
		d.LimitWhy = s.limitWhy(r, limits, rules, rulesAfter(rules, idText))
		s.fillRuleForm(r, &d, form, fe, limits)
		s.rnd.PageStatus(w, r, status, "hub_access_rule", d)
	}
	change := func(list []rpcapi.Access, limits accessLimits) ([]rpcapi.Access, string, string, error) {
		rules = len(list)
		var old *rpcapi.Access
		i := -1
		if idText != "" || cloneText != "" {
			if i = ruleIndex(list, max(id, cloneID)); i < 0 {
				return nil, "", "", errNoRule
			}
			a := list[i]
			src = &a
			o := a
			if cloneText != "" {
				o.Id = 0 // a new rule, with the values of the one copied
			}
			old = &o
		}
		rule, fe := acl.ParseRule(form, old, ipv6, limits.Caps)
		if fe != nil {
			return nil, "", "", fe
		}
		next := slices.Clone(list)
		if idText != "" {
			rule.Id = id
			next[i] = rule
			return next, "edited", idText, nil
		}
		rule.Id = 0
		detail := "added"
		if cloneText != "" {
			detail = "cloned"
		}
		return append(next, rule), detail, "", nil
	}
	s.writeAccess(w, r, sess, &d.hubPage, ver, confirm, "/hub/access/rule", fields, change, accessHooks{
		OnInvalid: func(fe acl.FieldErrors, limits accessLimits) {
			show(http.StatusOK, ver, fe, limits)
		},
		OnConflict: func(current []rpcapi.Access, limits accessLimits) {
			d.Conflict, d.Notice, d.NoticeWarn = true, s.text(r, "hubacl.conflict"), true
			// A new rule goes at the end of whatever list there is: it can
			// be sent again on the list as it is now. A rule of the list,
			// or a copy of one, cannot: its ID may be another rule now.
			d.Stale = idText != "" || cloneText != ""
			formVer := acl.Ver(current)
			if d.Stale {
				formVer = ver
			}
			rules = len(current)
			show(http.StatusConflict, formVer, nil, limits)
		},
		// The form again, filled, with Save off and the reason: a
		// redirect would lose what the user typed.
		OnLimit: func(limits accessLimits) {
			show(http.StatusConflict, ver, nil, limits)
		},
	})
}
