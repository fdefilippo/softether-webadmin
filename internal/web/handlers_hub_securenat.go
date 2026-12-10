// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/snat"
)

// The SecureNAT page of a Virtual Hub (spec 5.1-5.3): the Status tab, and the
// switch that turns SecureNAT on and off. The other tabs are in their own
// files.

// Admin Option that guards enabling and disabling SecureNAT, and the changes
// of its settings, of a Virtual Hub Administrator (spec 3.5).
const noSecureNAT = "no_securenat"

// hubSecureNATNotices are the notices the pages of SecureNAT show, by catalog
// key; the value tells whether the notice warns.
var hubSecureNATNotices = map[string]bool{
	"hubsnat.enabled":           false,
	"hubsnat.disabled":          false,
	"hubsnat.already_on":        false,
	"hubsnat.already_off":       false,
	"hubsnat.state_not_applied": true,
	"hubsnat.saved":             false,
	"hubsnat.not_applied":       true,
	"hubsnat.uncertain":         true,
	"hubsnat.nothing_changed":   false,
}

// hubSecureNATTabs are the tabs of the SecureNAT page of the Hub hub: Status
// /hub/securenat, Settings /hub/securenat/settings, NAT table
// /hub/securenat/nat, DHCP table /hub/securenat/dhcp (keys hubsnat.tab_*).
func hubSecureNATTabs(hub string) []Tab {
	tabs := []Tab{
		{Path: "/hub/securenat", Key: "hubsnat.tab_status"},
		{Path: "/hub/securenat/settings", Key: "hubsnat.tab_settings"},
		{Path: "/hub/securenat/nat", Key: "hubsnat.tab_nat"},
		{Path: "/hub/securenat/dhcp", Key: "hubsnat.tab_dhcp"},
	}
	for i := range tabs {
		tabs[i].Href = hubURL(tabs[i].Path, hub)
	}
	return tabs
}

// snatState is what every tab knows of SecureNAT: from GetCaps
// (b_support_securenat, b_virtual_nat_disabled, b_suppport_push_route_config,
// b_suppport_push_route) and GetHubStatus (Online, SecureNATEnabled). A server
// that does not support SecureNAT is not asked for the status of the Hub.
type snatState struct {
	Supported, Enabled, Online  bool
	NoVirtualNAT, NoRouteConfig bool
	RoutesRestricted            bool // b_suppport_push_route false
}

// Running reports whether SecureNAT works: it is on and the Hub is online
// (spec 3.2). On an offline Hub it stays on, but it starts only when the Hub
// comes online.
func (st snatState) Running() bool { return st.Enabled && st.Online }

// readSnatState reads the state of SecureNAT of the Virtual Hub hub in one
// withRPC. When it returns false it has answered the request: the failed
// read, or the Hub that is gone.
func (s *Server) readSnatState(w http.ResponseWriter, r *http.Request, sess *Session, hub string) (snatState, bool) {
	var st snatState
	method := "GetCaps"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		caps, err := s.d.API.GetCaps(ctx, sess.Cred)
		if err != nil {
			return err
		}
		st.Supported = capsBool(caps, "b_support_securenat")
		st.NoVirtualNAT = capsBool(caps, "b_virtual_nat_disabled") // absent: the NAT is there
		st.NoRouteConfig = !capsBool(caps, "b_suppport_push_route_config")
		st.RoutesRestricted = !capsBool(caps, "b_suppport_push_route")
		if !st.Supported {
			return nil
		}
		method = "GetHubStatus"
		hs, err := s.d.API.GetHubStatus(ctx, sess.Cred, rpcapi.HubStatus{HubName: hub})
		st.Enabled, st.Online = hs.SecureNATEnabled, hs.Online
		return err
	})
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return snatState{}, false
	}
	return st, true
}

// snatStopped logs, at info level and without any value of the settings, a
// write of SecureNAT that the panel stopped before the call: it is not a
// write, so it is not audited.
func (s *Server) snatStopped(hub, reason string) {
	s.d.Audit.Slog().Info("securenat not written", "hub", hub, "reason", reason)
}

// hubSecureNATData is the model of the Status tab. Block is the Admin Option
// that keeps the Virtual Hub Administrator from the switch ("" when nothing
// does). Status holds the counters, read only while SecureNAT runs. Refresh
// is the URL of the Refresh button.
type hubSecureNATData struct {
	hubPage
	State   snatState
	Block   string
	Status  rpcapi.NatStatus
	Refresh string
}

// StatusURL is the Status page of the Hub, the link of the waiting state.
func (d hubSecureNATData) StatusURL() string { return hubURL("/hub/status", d.Hub) }

// ExtURL is the Extended Options tab of the Properties of the Hub, where the
// options of SecureNAT beyond these pages are.
func (d hubSecureNATData) ExtURL() string { return hubURL("/hub/properties/ext", d.Hub) }

// hubSecureNAT is the Status tab.
func (s *Server) hubSecureNAT(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubSecureNATData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	d.Tabs = hubSecureNATTabs(d.Hub)
	d.Refresh = refreshURL(r)
	var ok bool
	if d.State, ok = s.readSnatState(w, r, sess, d.Hub); !ok {
		return
	}
	if d.Opts.blocks(sess, noSecureNAT) {
		d.Block = noSecureNAT
	}
	// The counters are zeros for SecureNAT that does not run (spec 3.4):
	// there is nothing to ask then.
	if d.State.Supported && d.State.Running() {
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
			var err error
			d.Status, err = s.d.API.GetSecureNATStatus(ctx, sess.Cred, rpcapi.NatStatus{HubName: d.Hub})
			return err
		})
		if s.hubReadErr(w, r, sess, "GetSecureNATStatus", gen, err) {
			return
		}
	}
	s.noticeIn(r, &d.hubPage, hubSecureNATNotices)
	s.rnd.Page(w, r, "hub_securenat", d)
}

// hubSecureNATEnable turns SecureNAT on (spec 5.3), after a confirmation that
// says what it creates and shows the settings it starts with.
func (s *Server) hubSecureNATEnable(w http.ResponseWriter, r *http.Request) {
	s.snatSwitch(w, r, true)
}

// hubSecureNATDisable turns SecureNAT off (spec 5.3), with no confirmation, as
// the Server Manager does: the note by the button says what it closes.
func (s *Server) hubSecureNATDisable(w http.ResponseWriter, r *http.Request) {
	s.snatSwitch(w, r, false)
}

// snatSwitch is the write of enable and disable: under the lock of the Hub,
// the Admin Option, a fresh read of the state (a server that does not support
// SecureNAT, or SecureNAT already as wanted, is no write), the confirmation of
// the enabling, one call, and the outcome by the state a read finds.
func (s *Server) snatSwitch(w http.ResponseWriter, r *http.Request, enable bool) {
	sess, _ := SessionFrom(r.Context())
	confirm, ok := formValue(r.PostForm, "confirm")
	if enable && (!ok || (confirm != "" && confirm != "yes")) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubPage
	if !s.openHubPage(w, r, sess, &d) {
		return
	}
	if d.Opts.blocks(sess, noSecureNAT) {
		s.snatStopped(d.Hub, "denied")
		s.hubDenied(w, r, noSecureNAT)
		return
	}
	st, ok := s.readSnatState(w, r, sess, d.Hub)
	if !ok {
		return
	}
	tab := hubURL("/hub/securenat", d.Hub)
	if !st.Supported {
		s.snatStopped(d.Hub, "unsupported")
		s.redirect(w, r, tab)
		return
	}
	method, action, done, already := "DisableSecureNAT", "hub_securenat_disabled", "hubsnat.disabled", "hubsnat.already_off"
	if enable {
		method, action, done, already = "EnableSecureNAT", "hub_securenat_enabled", "hubsnat.enabled", "hubsnat.already_on"
	}
	if st.Enabled == enable {
		s.snatStopped(d.Hub, "already")
		s.redirect(w, r, withNotice(tab, already))
		return
	}
	if enable && confirm != "yes" {
		s.snatEnableConfirm(w, r, sess, d.Hub, st)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: method}, func(ctx context.Context) error {
		var err error
		if enable {
			_, err = s.d.API.EnableSecureNAT(ctx, sess.Cred, rpcapi.Hub{HubName: d.Hub})
		} else {
			_, err = s.d.API.DisableSecureNAT(ctx, sess.Cred, rpcapi.Hub{HubName: d.Hub})
		}
		return err
	})
	s.audit(r, audit.Event{Action: action, Role: roleOf(sess), Hub: d.Hub, Method: method, Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, withNotice(tab, done))
	case WriteUncertain:
		// The reply is lost: the call is never sent again. The state the
		// server holds now says whether it was applied.
		var now bool
		if !s.reconcile(r.Context(), func(ctx context.Context) error {
			hs, err := s.d.API.GetHubStatus(ctx, sess.Cred, rpcapi.HubStatus{HubName: d.Hub})
			now = hs.SecureNATEnabled
			return err
		}) {
			s.renderWriteResult(w, r, sess, method, outcome, err, nil)
			return
		}
		notice := done
		if now != enable {
			notice = "hubsnat.state_not_applied"
		}
		s.redirect(w, r, withNotice(tab, notice))
	default:
		if s.hubGone(w, r, sess, err) {
			return
		}
		s.hubWriteFailed(w, r, sess, method, outcome, err, nil, noSecureNAT)
	}
}

// snatEnableConfirm asks to confirm the enabling (SM_SECURE_NAT_MSG): what
// SecureNAT creates, the conflict with a DHCP server that is already there,
// and, for the decision, the settings it starts with, read now, with the way
// to change them. It writes nothing.
func (s *Server) snatEnableConfirm(w http.ResponseWriter, r *http.Request, sess *Session, hub string, st snatState) {
	var opt rpcapi.VhOption
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		opt, err = s.d.API.GetSecureNATOption(ctx, sess.Cred, rpcapi.VhOption{RpcHubName: hub})
		return err
	})
	if s.hubReadErr(w, r, sess, "GetSecureNATOption", gen, err) {
		return
	}
	opt = snat.Canonical(opt)
	notes := []ConfirmNote{{Text: s.text(r, "hubsnat.sum_host", isolate(opt.Ip), isolate(opt.Mask))}}
	switch {
	case st.NoVirtualNAT:
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubsnat.sum_nat_unavailable")})
	case opt.UseNat:
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubsnat.sum_nat_on")})
	default:
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubsnat.sum_nat_off")})
	}
	if opt.UseDhcp {
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubsnat.sum_dhcp_on", isolate(opt.DhcpLeaseIPStart), isolate(opt.DhcpLeaseIPEnd))})
	} else {
		notes = append(notes, ConfirmNote{Text: s.text(r, "hubsnat.sum_dhcp_off")})
	}
	notes = append(notes, ConfirmNote{Text: s.text(r, "hubsnat.sum_change"), Href: hubURL("/hub/securenat/settings", hub), LinkKey: "hubsnat.tab_settings"})
	s.confirm(w, r, ConfirmData{
		TitleKey: "hubsnat.enable_head", BodyKey: "hubsnat.enable_body",
		Action: "/hub/securenat/enable", Fields: map[string]string{"hub": hub},
		Back: hubURL("/hub/securenat", hub), Notes: notes, SubmitKey: "hubsnat.enable",
	})
}
