// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// bridgesLock serialises every Local Bridge creation and deletion, taken after
// the lock of the Hub (hubLock): the checks of a creation look at the bridges
// of every Hub (spec 5.6).
const bridgesLock = "bridges"

// hubLock is the name of the lock of a Virtual Hub. Hub names do not
// distinguish case: one lock for every spelling.
func hubLock(name string) string { return "hub:" + strings.ToLower(name) }

// How long a creation waits for the new bridge to start before it leaves for
// the list, and how often it looks: a bridge starts in its own thread, in about
// half a second (spec 3.19). Variables for the tests.
var (
	bridgeStartWait = 2 * time.Second
	bridgeStartPoll = 200 * time.Millisecond
)

// maxBridgeInput caps what the creation form shows again of a field.
const maxBridgeInput = 256

// bridgeForm is what the creation form sent. kind is "physical" or "tap";
// other, the adapter written by hand, counts only when device is empty.
type bridgeForm struct {
	hub, kind, device, other, tap string
	confirm                       bool
	// confirmDevice is the adapter or TAP name the warnings that "Create anyway"
	// answers were about.
	confirmDevice string
}

// name is the adapter or the TAP name the form asks for, and the form field it
// comes from.
func (f bridgeForm) name() (name, field string) {
	switch {
	case f.kind == "tap":
		return f.tap, "tap_name"
	case f.device != "":
		return f.device, "device"
	}
	return f.other, "device_other"
}

// hubSpelled is the Hub of the form's menu that the server would take for name
// (compared as it does), as it spells it; empty when there is none.
func (d bridgesData) hubSpelled(name string) string {
	for _, h := range d.Hubs {
		if softether.SameBridgeName(h, name) {
			return h
		}
	}
	return ""
}

// HubSelected reports whether the Hub is the one the creation form shows; the
// first one is the default.
func (d bridgesData) HubSelected(hub string) bool {
	if v, ok := d.Input["hub"]; ok {
		return v == hub
	}
	return len(d.Hubs) > 0 && d.Hubs[0] == hub
}

// HubValue is the Hub the creation form shows in its search field: as sent,
// the first one otherwise.
func (d bridgesData) HubValue() string { return inputOrFirst(d.Input, "hub", d.Hubs) }

// DeviceSelected reports whether the adapter is the one the menu of the
// creation form shows; the first one is the default.
func (d bridgesData) DeviceSelected(dev string) bool {
	if v, ok := d.Input["device"]; ok {
		return v == dev
	}
	return len(d.Devices) > 0 && d.Devices[0] == dev
}

// OtherSelected reports whether the menu shows "Other adapter…": chosen, or
// the only entry.
func (d bridgesData) OtherSelected() bool {
	if v, ok := d.Input["device"]; ok {
		return v == "" || !slices.Contains(d.Devices, v)
	}
	return len(d.Devices) == 0
}

// TapChosen reports whether the creation form shows the TAP type chosen.
func (d bridgesData) TapChosen() bool { return d.TapSupported && d.Input["type"] == "tap" }

// bridgeFieldErrors checks the fields that need no reply of the server: a Hub
// is named (and can be, before its name becomes the key of a lock), and the TAP
// name or the adapter written by hand have a valid shape (spec 5.3, checks 2
// and 3). A menu value is checked later, against the adapters the server lists.
// A physical bridge refuses a filled field that does not count, the adapter
// written by hand beside a chosen one and a TAP name, instead of dropping it:
// the bridge would be made on another adapter than the one typed.
func (s *Server) bridgeFieldErrors(r *http.Request, f bridgeForm) map[string]string {
	errs := map[string]string{}
	if softether.CheckHubName(f.hub) != nil {
		errs["hub"] = s.text(r, "bridges.hub_unknown")
	}
	switch {
	case f.kind == "tap":
		if softether.CheckTapName(f.tap) != nil {
			errs["tap_name"] = s.text(r, "bridges.tap_invalid")
		}
	case f.device != "":
		if f.other != "" {
			errs["device_other"] = s.text(r, "bridges.other_ignored")
		}
	default:
		if softether.CheckDeviceName(f.other) != nil {
			errs["device_other"] = s.text(r, "bridges.device_invalid")
		}
	}
	if f.kind == "physical" && f.tap != "" {
		errs["tap_name"] = s.text(r, "bridges.tap_ignored")
	}
	return errs
}

// bridgeChecks are the outcome of the checks of a creation against what the
// server has: the Hub as the server writes it, the name to send, problems by
// form field with the status of the page, and the warnings that need a
// confirmation.
type bridgeChecks struct {
	hub, name string
	errs      map[string]string
	status    int
	warnings  []string
}

// confirmed reports whether "Create anyway" answers these warnings: it echoes
// the name they were about, so a name changed on the warning page is warned
// about again.
func (c bridgeChecks) confirmed(f bridgeForm) bool {
	return f.confirm && f.confirmDevice == c.name
}

// bridgeCheck runs checks 1 to 6 of spec 5.3 on fresh reads, in that order:
// the first failing one wins. The server makes none of them.
func (s *Server) bridgeCheck(r *http.Request, d bridgesData, f bridgeForm) bridgeChecks {
	c := bridgeChecks{errs: map[string]string{}}
	c.hub = d.hubSpelled(f.hub)
	if c.hub == "" { // gone since the form was read: the server would make an orphan
		c.errs["hub"], c.status = s.text(r, "bridges.hub_unknown"), http.StatusConflict
		return c
	}
	name, field := f.name()
	c.name = name
	tap := f.kind == "tap"
	listed := slices.Contains(d.Devices, name)
	if !tap && !listed {
		// Not one the server lists, even if sent from the menu: it is checked,
		// and shown again, as written by hand.
		field = "device_other"
		if softether.CheckDeviceName(name) != nil {
			c.errs[field], c.status = s.text(r, "bridges.device_invalid"), http.StatusBadRequest
			return c
		}
	}
	for _, b := range d.Rows {
		// Whatever the type: the server compares Hub and name only (spec 3.4, 3.5).
		if softether.SameBridgeName(b.Hub, c.hub) && softether.SameBridgeName(b.Device, name) {
			c.errs[field], c.status = s.text(r, "bridges.exists"), http.StatusConflict
			return c
		}
	}
	if tap {
		iface := softether.TapInterface(name)
		for _, b := range d.Rows {
			if b.Tap && softether.TapInterface(b.Device) == iface {
				c.errs[field], c.status = s.text(r, "bridges.tap_taken"), http.StatusConflict
				return c
			}
		}
		return c
	}
	if !listed {
		c.warnings = append(c.warnings, s.text(r, "bridges.warn_unlisted", isolate(name)))
	}
	if softether.LooksLikeVPNDevice(name) {
		c.warnings = append(c.warnings, s.text(r, "bridges.warn_vpn", isolate(name)))
	}
	return c
}

// bridgesAgain shows the creation form again with what was sent, the problems
// and the warnings. An adapter sent from the menu that the server does not list
// is shown as written by hand, so that "Create anyway" sends it and not the
// first entry of the menu.
func (s *Server) bridgesAgain(w http.ResponseWriter, r *http.Request, d *bridgesData, f bridgeForm, errs map[string]string, warnings []string, status int) {
	in := map[string]string{"hub": f.hub, "type": f.kind, "device": f.device, "device_other": f.other, "tap_name": f.tap}
	// Not over a name typed in the free field and refused: that is what is shown
	// again, with its error.
	typedRefused := f.other != "" && errs["device_other"] != ""
	if f.kind == "physical" && f.device != "" && !slices.Contains(d.Devices, f.device) && !typedRefused {
		in["device"], in["device_other"] = "", f.device
	}
	if h := d.hubSpelled(f.hub); h != "" {
		in["hub"] = h
	}
	for k, v := range in {
		if len(v) > maxBridgeInput {
			in[k] = ""
		}
	}
	d.Input, d.Errors, d.Warnings = in, errs, warnings
	if len(warnings) > 0 {
		d.ConfirmDevice, _ = f.name()
	}
	s.rnd.PageStatus(w, r, status, "bridges", d)
}

// bridgesUnsupported shows the notice of a server that cannot use Local
// Bridges in place of the form: nothing was written. It is the answer to a
// form, and asks the server nothing more: the tabs are those of every system,
// and the notice the general one.
func (s *Server) bridgesUnsupported(w http.ResponseWriter, r *http.Request) {
	s.rnd.PageStatus(w, r, http.StatusConflict, "bridges", bridgesData{Unsupported: true, Tabs: bridgesTabs(false)})
}

// sameLocalBridge reports whether a row of EnumLocalBridge is the bridge b,
// names compared as the server does.
func sameLocalBridge(row, b rpcapi.LocalBridge) bool {
	return row.TapMode == b.TapMode && softether.SameBridgeName(row.HubNameLB, b.HubNameLB) && softether.SameBridgeName(row.DeviceName, b.DeviceName)
}

// bridgeWaitActive reads the Local Bridges until b is active, for at most
// bridgeStartWait: right after the creation it is online and not active for a
// moment, and the list would show it in error. It stops early when b cannot
// start (not online: its Hub is offline), is not there, or a read fails; the
// list says what it is.
func (s *Server) bridgeWaitActive(ctx context.Context, sess *Session, b rpcapi.LocalBridge) {
	deadline := time.Now().Add(bridgeStartWait)
	for {
		waiting := false
		_, err := s.withRPC(ctx, func(ctx context.Context) error {
			list, err := s.d.API.EnumLocalBridge(ctx, sess.Cred)
			for _, row := range list.LocalBridgeList {
				if sameLocalBridge(row, b) {
					waiting = row.Online && !row.Active
				}
			}
			return err
		})
		if err != nil || !waiting || !time.Now().Before(deadline) {
			return
		}
		t := time.NewTimer(min(bridgeStartPoll, time.Until(deadline)))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// bridgeCurrent is the reconciliation text of an uncertain creation or
// deletion: whether the bridge b is on the server now, as the catalog key
// absent or exists says. Nil when it could not be read.
func (s *Server) bridgeCurrent(r *http.Request, sess *Session, b rpcapi.LocalBridge, absent, exists string) *WriteDisplay {
	found := false
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		list, err := s.d.API.EnumLocalBridge(ctx, sess.Cred)
		for _, row := range list.LocalBridgeList {
			if sameLocalBridge(row, b) {
				found = true
			}
		}
		return err
	})
	if !ok {
		return nil
	}
	key := absent
	if found {
		key = exists
	}
	return &WriteDisplay{Text: s.text(r, key, isolate(b.HubNameLB), isolate(b.DeviceName))}
}

// bridgesCreate creates a Local Bridge after the checks the server does not
// make (spec 5.3): under the lock of the Hub and the bridges lock, on fresh
// reads, so that a deletion of the Hub or another creation cannot slip in
// between.
func (s *Server) bridgesCreate(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/bridges/new") }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	var f bridgeForm
	for name, p := range map[string]*string{"hub": &f.hub, "type": &f.kind, "device": &f.device, "device_other": &f.other, "tap_name": &f.tap, "confirm_device": &f.confirmDevice} {
		v, ok := formValue(r.PostForm, name)
		if !ok {
			bad()
			return
		}
		*p = v
	}
	confirm, ok := formValue(r.PostForm, "confirm")
	if !ok || (confirm != "" && confirm != "yes") || (f.kind != "physical" && f.kind != "tap") {
		bad()
		return
	}
	f.confirm = confirm == "yes"
	// show is the page for d as read when it is not the form: the notice of a
	// server without Local Bridges, the list when there is no Hub, a bad
	// request for a TAP on a server that offers none. It reports whether it
	// wrote one.
	show := func(d bridgesData) bool {
		switch {
		case d.Unsupported:
			s.bridgesUnsupported(w, r)
		case len(d.Hubs) == 0:
			s.redirect(w, r, "/bridges")
		case f.kind == "tap" && !d.TapSupported:
			bad()
		default:
			return false
		}
		return true
	}
	if errs := s.bridgeFieldErrors(r, f); len(errs) > 0 {
		d, method, gen, err := s.readBridges(r, sess, true)
		if err != nil {
			s.readFailed(w, r, sess, method, gen, err)
			return
		}
		if !show(d) {
			s.bridgesAgain(w, r, &d, f, errs, nil, http.StatusBadRequest)
		}
		return
	}
	unlockHub := s.objects.Lock(hubLock(f.hub))
	unlockBridges := s.objects.Lock(bridgesLock)
	locked := true
	unlock := func() {
		if locked {
			locked = false
			unlockBridges()
			unlockHub()
		}
	}
	defer unlock()
	// Every read again, now that nobody else is creating a bridge or deleting
	// the Hub: a failed one stops the creation, since the checks are the only
	// protection there is.
	d, method, gen, err := s.readBridges(r, sess, true)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if show(d) {
		return
	}
	c := s.bridgeCheck(r, d, f)
	if len(c.errs) > 0 {
		s.bridgesAgain(w, r, &d, f, c.errs, nil, c.status)
		return
	}
	if len(c.warnings) > 0 && !c.confirmed(f) {
		s.bridgesAgain(w, r, &d, f, nil, c.warnings, http.StatusOK)
		return
	}
	in := rpcapi.LocalBridge{DeviceName: c.name, HubNameLB: c.hub, TapMode: f.kind == "tap"}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "AddLocalBridge"}, func(ctx context.Context) error {
		_, err := s.d.API.AddLocalBridge(ctx, sess.Cred, in)
		return err
	})
	s.audit(r, audit.Event{Action: "bridge_created", Role: roleServerAdmin, Hub: c.hub, Object: c.name, Detail: f.kind, Method: "AddLocalBridge", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		unlock() // the wait needs no lock
		s.bridgeWaitActive(r.Context(), sess, in)
		s.redirect(w, r, "/bridges?notice=bridges.created")
	case WriteRefused:
		if isBridgesUnsupported(err) {
			s.bridgesUnsupported(w, r)
			return
		}
		s.renderWriteResult(w, r, sess, "AddLocalBridge", outcome, err, nil)
	default:
		// Never repeated: read what the server has now.
		s.renderWriteResult(w, r, sess, "AddLocalBridge", outcome, err, s.bridgeCurrent(r, sess, in, "bridges.current_absent", "bridges.current_exists"))
	}
}
