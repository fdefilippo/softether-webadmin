// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/snat"
)

// The Settings tab of SecureNAT (spec 5.4, 5.5): the form of the 20 settings
// of the virtual host, and its save. The one rule of the save is that it never
// changes what the user did not touch: the form is compared with the settings
// read under the lock of the Hub (internal/snat does the comparing, the
// validation and the building of what is sent), and the values that do not
// change, in range or not, are sent as they were read.

// The Admin Options that keep the Virtual Hub Administrator from turning the
// Virtual NAT and the Virtual DHCP Server on (spec 3.5).
const (
	noSecureNATEnableNat  = "no_securenat_enablenat"
	noSecureNATEnableDhcp = "no_securenat_enabledhcp"
)

// snatBoxes are the fields that are check boxes: absent means off.
var snatBoxes = []string{"use_nat", "use_dhcp", "save_log"}

// snatLock is the snat.Lock of sess on the Hub (spec 5.4): the Admin Options
// bind the Virtual Hub Administrator only, the capabilities every session.
func snatLock(sess *Session, opts hubOpts, st snatState) snat.Lock {
	return snat.Lock{
		All:      opts.blocks(sess, noSecureNAT),
		NatOn:    opts.blocks(sess, noSecureNATEnableNat),
		DhcpOn:   opts.blocks(sess, noSecureNATEnableDhcp),
		NoNat:    st.NoVirtualNAT,
		RoutesRO: st.NoRouteConfig,
	}
}

// snatField is one control of the form, its texts translated. Locked is a
// control the user cannot change: a text box is readonly, a check box is
// disabled and a hidden twin of the same name sends its value. Refs are the
// ids of the notes of the page that are about the field.
type snatField struct {
	Name, Label, Hint, Value, Err string
	Focus, Locked, Numeric        bool
	Refs                          []string
}

// Checked reports whether the box is on.
func (f snatField) Checked() bool { return f.Value == "on" }

// Described is the aria-describedby of the field: its hint, the notes about
// it and its error.
func (f snatField) Described() string {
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

// snatLabels are the label keys of the fields.
var snatLabels = map[string]string{
	"mac": "hubsnat.f_mac", "ip": "hubsnat.f_ip", "mask": "hubsnat.f_mask",
	"use_nat": "hubsnat.f_use_nat", "mtu": "hubsnat.f_mtu", "tcp_timeout": "hubsnat.f_tcp_timeout", "udp_timeout": "hubsnat.f_udp_timeout",
	"save_log": "hubsnat.f_save_log", "use_dhcp": "hubsnat.f_use_dhcp",
	"dhcp_start": "hubsnat.f_dhcp_start", "dhcp_end": "hubsnat.f_dhcp_end", "dhcp_mask": "hubsnat.f_dhcp_mask", "lease": "hubsnat.f_lease",
	"gateway": "hubsnat.f_gateway", "dns1": "hubsnat.f_dns1", "dns2": "hubsnat.f_dns2", "domain": "hubsnat.f_domain",
	"routes": "hubsnat.routes_help_5",
}

// snatHints are the hint keys of the fields ("" for none): the unit of a
// number, how to write a MAC address, what an empty address means.
var snatHints = map[string]string{
	"mac": "hubsnat.mac_hint", "mtu": "hubsnat.unit_bytes", "tcp_timeout": "hubsnat.unit_seconds", "udp_timeout": "hubsnat.unit_seconds",
	"lease": "hubsnat.unit_seconds", "gateway": "hubsnat.hint_empty", "dns1": "hubsnat.hint_empty", "dns2": "hubsnat.hint_empty",
}

// snatNumeric are the fields that take a number.
var snatNumeric = []string{"mtu", "tcp_timeout", "udp_timeout", "lease"}

// hubSnatSettingsData is the model of the Settings tab. Values are the values
// of the form (the settings read, or what the user sent), Ver the fingerprint
// of the settings read that the form carries, Lock what the form may not
// change. F are the controls by name, Notes the texts of the notes the
// controls point to, by id; Block is the Admin Option that makes the form read
// only ("" when none does). Conflict marks the form of a save that found the
// settings changed: it shows what was sent.
type hubSnatSettingsData struct {
	hubPage
	Ver      string
	Values   map[string]string
	Lock     snat.Lock
	State    snatState
	Conflict bool
	F        map[string]snatField
	Notes    map[string]string
	Block    string
}

// SettingsURL is the Settings tab of the Hub.
func (d hubSnatSettingsData) SettingsURL() string { return hubURL("/hub/securenat/settings", d.Hub) }

// ErrIn reports whether one of the fields has an error: its group does not
// dim.
func (d hubSnatSettingsData) ErrIn(names ...string) bool {
	for _, n := range names {
		if d.F[n].Err != "" {
			return true
		}
	}
	return false
}

// fillSnatForm builds the controls of d from the values of the form, the
// settings read (old: what decides which controls are locked, whatever the
// form says) and the errors of the fields fe.
func (s *Server) fillSnatForm(r *http.Request, d *hubSnatSettingsData, values map[string]string, old rpcapi.VhOption, fe snat.FieldErrors) {
	d.Values = values
	if d.Lock.All {
		d.Block = noSecureNAT
	}
	d.F = make(map[string]snatField, len(snat.Fields))
	focus := false
	for _, n := range snat.Fields {
		f := snatField{Name: n, Label: s.text(r, snatLabels[n]), Value: values[n], Numeric: slices.Contains(snatNumeric, n), Locked: d.Lock.All}
		if k := snatHints[n]; k != "" {
			f.Hint = s.text(r, k)
		}
		if key := fe[n]; key != "" {
			f.Err, f.Focus = s.text(r, key), !focus
			focus = true
		}
		d.F[n] = f
	}
	d.Notes = map[string]string{}
	// note says why the fields are as they are; lock locks them.
	note := func(id, text string, lock bool, names ...string) {
		d.Notes[id] = text
		for _, n := range names {
			f := d.F[n]
			f.Refs = append(f.Refs, id)
			f.Locked = f.Locked || lock
			d.F[n] = f
		}
	}
	// A box that is locked shows, and sends, the value read (a Virtual NAT
	// the server cannot have is off).
	pin := func(name string, on bool) {
		f := d.F[name]
		f.Value = ""
		if on {
			f.Value = "on"
		}
		d.F[name] = f
	}
	switch {
	case d.Lock.NoNat:
		pin("use_nat", false)
		note("snat-nat-why", s.text(r, "hubsnat.nat_cluster"), true, "use_nat")
	case d.Lock.NatOn && !d.Lock.All && !old.UseNat:
		pin("use_nat", false)
		note("snat-nat-why", s.text(r, "hub.blocked_by", noSecureNATEnableNat), true, "use_nat")
	case d.Lock.NatOn && !d.Lock.All:
		note("snat-nat-once", s.text(r, "hubsnat.nat_once"), false, "use_nat")
	case d.Lock.All:
		pin("use_nat", old.UseNat)
	}
	switch {
	case d.Lock.DhcpOn && !d.Lock.All && !old.UseDhcp:
		pin("use_dhcp", false)
		note("snat-dhcp-why", s.text(r, "hub.blocked_by", noSecureNATEnableDhcp), true, "use_dhcp")
	case d.Lock.DhcpOn && !d.Lock.All:
		note("snat-dhcp-once", s.text(r, "hubsnat.dhcp_once"), false, "use_dhcp")
	case d.Lock.All:
		pin("use_dhcp", old.UseDhcp)
	}
	if d.Lock.All {
		pin("save_log", old.SaveLog)
	}
	if d.Lock.RoutesRO {
		note("snat-routes-why", s.text(r, "hubsnat.routes_ro"), true, "routes")
	}
	if d.State.RoutesRestricted && strings.TrimSpace(old.DhcpPushRoutes) != "" {
		d.Notes["snat-routes-restricted"] = s.text(r, "hubsnat.routes_restricted")
	}
	// The WireGuard pool of the Hub that the lease range of the form (the
	// saved one, or what was sent) touches (spec 6.11). It warns, it does not
	// stop the save.
	if pool, ok := s.wgPoolOverlap(d.Hub, d.F["use_dhcp"].Checked(), d.F["dhcp_start"].Value, d.F["dhcp_end"].Value); ok {
		d.Notes["snat-wg-pool"] = s.text(r, "hubsnat.wg_pool_overlap", pool.Start.String()+"–"+pool.End.String())
	}
}

// readSnatOption reads the settings of SecureNAT of the Hub hub. It writes the
// answer, and returns false, when the read failed.
func (s *Server) readSnatOption(w http.ResponseWriter, r *http.Request, sess *Session, hub string) (rpcapi.VhOption, bool) {
	var old rpcapi.VhOption
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		old, err = s.d.API.GetSecureNATOption(ctx, sess.Cred, rpcapi.VhOption{RpcHubName: hub})
		return err
	})
	if s.hubReadErr(w, r, sess, "GetSecureNATOption", gen, err) {
		return rpcapi.VhOption{}, false
	}
	return old, true
}

// hubSecureNATSettings is the Settings tab.
func (s *Server) hubSecureNATSettings(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubSnatSettingsData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Tabs = hubSecureNATTabs(d.Hub)
	var ok bool
	if d.State, ok = s.readSnatState(w, r, sess, d.Hub); !ok {
		return
	}
	s.noticeIn(r, &d.hubPage, hubSecureNATNotices)
	if d.State.Supported {
		old, ok := s.readSnatOption(w, r, sess, d.Hub)
		if !ok {
			return
		}
		d.Lock = snatLock(sess, d.Opts, d.State)
		d.Ver = snat.Ver(old)
		values := snat.Values(old)
		if d.Lock.NoNat {
			values["use_nat"] = ""
		}
		s.fillSnatForm(r, &d, values, old, nil)
	}
	s.rnd.Page(w, r, "hub_securenat_settings", d)
}

// snatFormValues reads the form of the save: ver and the 18 fields of
// snat.Fields, each once. The three boxes may be absent (off) or hold "" or
// "on"; any other field or ver that is missing, any that is repeated, is not
// a form of this page. ok is false for those.
func snatFormValues(r *http.Request) (ver string, form map[string]string, ok bool) {
	one := func(name string, may bool) (string, bool) {
		vals := r.PostForm[name]
		switch {
		case len(vals) > 1, len(vals) == 0 && !may:
			return "", false
		case len(vals) == 0:
			return "", true
		}
		return vals[0], true
	}
	if ver, ok = one("ver", false); !ok {
		return "", nil, false
	}
	form = make(map[string]string, len(snat.Fields))
	for _, n := range snat.Fields {
		box := slices.Contains(snatBoxes, n)
		v, ok := one(n, box)
		if !ok || box && v != "" && v != "on" {
			return "", nil, false
		}
		form[n] = v
	}
	return ver, form, true
}

// hubSecureNATSettingsSave saves the Settings form (spec 5.5), under the lock
// of the Hub: the settings are read, ver says they are the ones the page
// showed, Parse builds what to send from the form and what was read, and one
// SetSecureNATOption writes it. A form with errors is shown again, filled,
// with no write.
func (s *Server) hubSecureNATSettingsSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	tab := hubURL("/hub/securenat/settings", hubFrom(r.Context()).Name)
	ver, form, ok := snatFormValues(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", tab)
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubSnatSettingsData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	if d.State, ok = s.readSnatState(w, r, sess, d.Hub); !ok {
		return
	}
	tab = hubURL("/hub/securenat/settings", d.Hub)
	if !d.State.Supported {
		s.snatStopped(d.Hub, "unsupported")
		s.redirect(w, r, tab)
		return
	}
	old, ok := s.readSnatOption(w, r, sess, d.Hub)
	if !ok {
		return
	}
	d.Tabs = hubSecureNATTabs(d.Hub)
	d.Lock = snatLock(sess, d.Opts, d.State)
	d.Ver = snat.Ver(old)
	if d.Ver != ver {
		// Somebody changed the settings after the page was opened. The form
		// shows what was sent, with the fingerprint it was sent with, and
		// Save is off: forced on, the same ver gets this answer again, so
		// the other administrator's change is never written over (as in
		// the stale forms of 5d). The way on is the current settings.
		s.snatStopped(d.Hub, "conflict")
		d.Ver = ver
		d.Conflict, d.Notice, d.NoticeWarn = true, s.text(r, "hubsnat.conflict"), true
		s.fillSnatForm(r, &d, form, old, nil)
		s.rnd.PageStatus(w, r, http.StatusConflict, "hub_securenat_settings", d)
		return
	}
	if d.Lock.All {
		s.snatStopped(d.Hub, "denied")
		s.hubDenied(w, r, noSecureNAT)
		return
	}
	next, fe := snat.Parse(form, old, d.Lock)
	if fe != nil {
		s.snatStopped(d.Hub, "invalid")
		s.fillSnatForm(r, &d, form, old, fe)
		s.rnd.PageStatus(w, r, http.StatusOK, "hub_securenat_settings", d)
		return
	}
	// A server without the Virtual NAT has it off: that is what a form
	// that leaves it alone means (spec 5.5, step 5).
	same := old
	if d.Lock.NoNat {
		same.UseNat = false
	}
	if snat.Same(next, same) {
		s.snatStopped(d.Hub, "unchanged")
		s.redirect(w, r, withNotice(tab, "hubsnat.nothing_changed"))
		return
	}
	next.RpcHubName = d.Hub
	const method = "SetSecureNATOption"
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: method}, func(ctx context.Context) error {
		_, err := s.d.API.SetSecureNATOption(ctx, sess.Cred, next)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_securenat_saved", Role: roleOf(sess), Hub: d.Hub, Detail: strings.Join(snat.Changed(old, next), ","), Method: method, Result: outcome.Result()})
	s.listWritten(w, r, sess, listOutcome{
		Method: method, Option: noSecureNAT, Prefix: "hubsnat",
		URL: func(notice string) string { return withNotice(tab, notice) },
		Compare: func(ctx context.Context) (bool, bool, error) {
			got, err := s.d.API.GetSecureNATOption(ctx, sess.Cred, rpcapi.VhOption{RpcHubName: d.Hub})
			return snat.Same(next, got), snat.Same(old, got), err
		},
	}, outcome, err)
}
