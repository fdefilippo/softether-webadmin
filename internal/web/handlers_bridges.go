// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"sort"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// SoftEther error codes of the Local Bridge pages: ERR_NOT_SUPPORTED, which
// EnumLocalBridge and AddLocalBridge answer when the server cannot use Local
// Bridges at all, and ERR_OBJECT_NOT_FOUND.
const (
	errBridgeUnsupported = 84
	errBridgeNotFound    = 29
)

// isBridgesUnsupported reports whether err is the answer of a server that cannot
// use Local Bridges at all.
func isBridgesUnsupported(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == errBridgeUnsupported
}

// bridgesNotices are the notices the Local Bridge page shows, by catalog key;
// the value tells whether it reports less than what was asked for.
var bridgesNotices = map[string]bool{
	"bridges.created":         false,
	"bridges.deleted":         false,
	"bridges.already_deleted": true,
	"bridges.deleted_other":   true,
	"bridges.deleted_unsure":  true,
}

// bridgeRow is a row of the Local Bridge table. State is the catalog key of
// the state; Interface is the Linux interface a TAP bridge creates, empty for a
// physical adapter.
type bridgeRow struct {
	Hub, Device, Interface string
	Tap                    bool
	State                  string
}

// bridgesData is the model of the Local Bridge page, whichever tab it shows.
// Hubs and Devices are what the creation form offers (read with form set);
// TapSupported and InVM are two capabilities of the server. Unsupported is a
// server that cannot use Local Bridges: nothing else is read. PcapNeeded says
// why, when the reason is that a Windows server lacks its packet capture
// driver (GetBridgeSupport). VLan, VLanUnsupported and VLanNotice are the
// VLAN tab's (handlers_bridges_vlan.go).
type bridgesData struct {
	Rows               []bridgeRow
	Unsupported        bool
	PcapNeeded         bool
	Hubs, Devices      []string
	TapSupported, InVM bool
	Notice             string
	NoticeWarn         bool
	Errors, Input      map[string]string // by field name
	Warnings           []string
	ConfirmDevice      string // the name the Warnings are about, echoed by "Create anyway"
	Tabs               []Tab
	VLan               []vlanRow
	VLanUnsupported    bool
	VLanNotice         []string
}

// bridgesTabs are the tabs of the page: the list, the creation form and, when
// the server runs on Windows, the VLAN Transparency Setting Tool.
func bridgesTabs(windows bool) []Tab {
	tabs := []Tab{
		{Path: "/bridges", Key: "bridges.tab_list"},
		{Path: "/bridges/new", Key: "bridges.tab_new"},
	}
	if windows {
		tabs = append(tabs, Tab{Path: bridgesVLanPath, Key: "bridges.tab_vlan"})
	}
	return tabs
}

// osIsWindows is OS_IS_WINDOWS of SoftEther (Mayaqua/MayaType.h): the
// thousands digit of the OsType of GetServerInfo is 1 (Windows 9x) or 2
// (Windows NT). Linux is 3100.
func osIsWindows(t rpcapi.OsType) bool {
	k := uint32(t) / 1000 % 10
	return k == 1 || k == 2
}

// serverIsWindows asks the server which system it runs on. A server that
// does not say is not taken for Windows: the page stays as it is without the
// answer. The caller holds an RPC gate mode.
func (s *Server) serverIsWindows(ctx context.Context, cred rpc.Credential) bool {
	info, err := s.d.API.GetServerInfo(ctx, cred)
	if err != nil {
		s.d.Audit.Slog().Debug("system of the server not read", "method", "GetServerInfo", "err", err.Error())
		return false
	}
	return osIsWindows(info.OsType)
}

// bridgeState is the catalog key of the state of a Local Bridge. A bridge that
// works is running. One that is online but does not work lacks its adapter or
// its TAP interface. One that is not online has no Hub (the name is compared as
// the server does), a Hub that is offline, or a Hub that is online but for
// which the server does not run bridges: a dynamic Hub of a cluster.
func bridgeState(b rpcapi.LocalBridge, hubs []rpcapi.EnumHubItem) string {
	switch {
	case b.Active:
		return "bridges.state_running"
	case b.Online && b.TapMode:
		return "bridges.state_error_tap"
	case b.Online:
		return "bridges.state_error_device"
	}
	for _, h := range hubs {
		if softether.SameBridgeName(h.HubName, b.HubNameLB) {
			if !h.Online {
				return "bridges.state_hub_offline"
			}
			return "bridges.state_off"
		}
	}
	return "bridges.state_hub_missing"
}

// capsBool is the value of the capability name of GetCaps as a flag; a
// capability the server does not list is off.
func capsBool(c rpcapi.Capslist, name string) bool {
	for _, v := range c.CapsList {
		if v.CapsName == name {
			return v.CapsValue != 0
		}
	}
	return false
}

// loadBridges reads the Local Bridges and the Hubs into d, and with form the
// adapters and the capabilities too, on failure returning the method that
// failed. A server that cannot use Local Bridges answers 84 to the first read:
// d is then Unsupported and nothing else is asked. The caller holds an RPC gate
// mode.
func (s *Server) loadBridges(ctx context.Context, cred rpc.Credential, d *bridgesData, form bool) (string, error) {
	*d = bridgesData{}
	list, err := s.d.API.EnumLocalBridge(ctx, cred)
	if err != nil && !isBridgesUnsupported(err) {
		return "EnumLocalBridge", err
	}
	// The system of the server decides only whether the VLAN tab is offered.
	d.Tabs = bridgesTabs(s.serverIsWindows(ctx, cred))
	if err != nil {
		d.Unsupported = true
		// A Windows server that could use Local Bridges and lacks its packet
		// capture driver answers 84 too (StEnumLocalBridge asks IsEthSupported):
		// GetBridgeSupport tells the two apart, as the VPN Server Manager asks
		// it. Without its answer the notice is the general one.
		if sup, err := s.d.API.GetBridgeSupport(ctx, cred); err == nil {
			d.PcapNeeded = sup.IsBridgeSupportedOs && sup.IsWinPcapNeeded
		}
		return "", nil
	}
	hubs, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		return "EnumHub", err
	}
	for _, h := range hubs.HubList {
		d.Hubs = append(d.Hubs, h.HubName)
	}
	for _, b := range list.LocalBridgeList {
		row := bridgeRow{Hub: b.HubNameLB, Device: b.DeviceName, Tap: b.TapMode, State: bridgeState(b, hubs.HubList)}
		if b.TapMode {
			row.Interface = softether.TapInterface(b.DeviceName)
		}
		d.Rows = append(d.Rows, row)
	}
	sort.SliceStable(d.Rows, func(i, j int) bool {
		a, b := d.Rows[i], d.Rows[j]
		if x, y := asciiLower(a.Hub), asciiLower(b.Hub); x != y {
			return x < y
		}
		return asciiLower(a.Device) < asciiLower(b.Device)
	})
	if form {
		eth, err := s.d.API.EnumEthernet(ctx, cred)
		if err != nil {
			return "EnumEthernet", err
		}
		for _, e := range eth.EthList {
			d.Devices = append(d.Devices, e.DeviceName)
		}
		caps, err := s.d.API.GetCaps(ctx, cred)
		if err != nil {
			return "GetCaps", err
		}
		d.TapSupported = capsBool(caps, "b_tap_supported")
		d.InVM = capsBool(caps, "b_is_in_vm")
	}
	return "", nil
}

// readBridges reads everything the page shows under one RPC gate hold. On
// failure it returns the method that failed.
func (s *Server) readBridges(r *http.Request, sess *Session, form bool) (bridgesData, string, uint64, error) {
	var d bridgesData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadBridges(ctx, sess.Cred, &d, form)
		return err
	})
	return d, method, gen, err
}

// bridgesNoticeFrom is the notice the request asks for, if it is one of the
// closed set, and whether it reports less than what was asked for.
func (s *Server) bridgesNoticeFrom(r *http.Request) (string, bool) {
	key := r.URL.Query().Get("notice")
	warn, ok := bridgesNotices[key]
	if !ok {
		return "", false
	}
	return s.text(r, key), warn
}

// bridges is the list tab.
func (s *Server) bridges(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readBridges(r, sess, false)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	d.Notice, d.NoticeWarn = s.bridgesNoticeFrom(r)
	s.rnd.Page(w, r, "bridges", d)
}

// bridgesNew is the creation tab: on a server that cannot use Local Bridges it
// has the same notice as the list and nothing else. A server without Hubs has
// nothing to bridge: it goes to the list, which says so.
func (s *Server) bridgesNew(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readBridges(r, sess, true)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if !d.Unsupported && len(d.Hubs) == 0 {
		s.redirect(w, r, "/bridges")
		return
	}
	// A link may name the Virtual Hub to bridge (the tasks of Easy Setup): the
	// form shows it chosen, as the server spells it, if the server has it.
	if hub := d.hubSpelled(r.URL.Query().Get("hub")); hub != "" {
		d.Input = map[string]string{"hub": hub}
	}
	s.rnd.Page(w, r, "bridges", d)
}

// bridgeDelForm is what the deletion form of a row sent: the Hub and the
// adapter or TAP name as the list showed them, and the type.
type bridgeDelForm struct {
	hub, device string
	tap         bool
}

// sameAs reports whether row is the bridge of the form, names compared as the
// server does, and the type too.
func (f bridgeDelForm) sameAs(row bridgeRow) bool {
	return row.Tap == f.tap && softether.SameBridgeName(row.Hub, f.hub) && softether.SameBridgeName(row.Device, f.device)
}

// find is the row of the bridge of the form, nil when it is not in the list,
// and how many rows the server would match for the same Hub and name, whatever
// their type: DeleteLocalBridge ignores the type and removes the first of them
// (spec 3.5).
func (f bridgeDelForm) find(rows []bridgeRow) (row *bridgeRow, sameName int) {
	for i, b := range rows {
		if softether.SameBridgeName(b.Hub, f.hub) && softether.SameBridgeName(b.Device, f.device) {
			sameName++
		}
		if row == nil && f.sameAs(b) {
			row = &rows[i]
		}
	}
	return row, sameName
}

// count is how many rows are the bridge of the form.
func (f bridgeDelForm) count(rows []bridgeRow) (n int) {
	for _, b := range rows {
		if f.sameAs(b) {
			n++
		}
	}
	return n
}

// bridgeDetail is the audit detail of the type of a bridge.
func bridgeDetail(tap bool) string {
	if tap {
		return "tap"
	}
	return "physical"
}

// bridgesDelete deletes a Local Bridge, after a confirmation. The server
// matches the Hub and the name only and removes the first entry, whatever its
// type: with two entries of both types (made outside this page) it may remove
// the other one, so the confirmation warns, and after the deletion the list is
// read again to say which one went (spec 5.4).
func (s *Server) bridgesDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/bridges") }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	var f bridgeDelForm
	var tap, confirmed string
	for name, p := range map[string]*string{"hub": &f.hub, "device": &f.device, "tap": &tap, "confirm": &confirmed} {
		v, ok := formValue(r.PostForm, name)
		if !ok {
			bad()
			return
		}
		*p = v
	}
	if f.hub == "" || f.device == "" || (tap != "0" && tap != "1") || (confirmed != "" && confirmed != "yes") {
		bad()
		return
	}
	f.tap = tap == "1"
	if confirmed != "yes" {
		s.bridgesDeleteConfirm(w, r, sess, f)
		return
	}
	// The lock of the Hub only for a name that can be a Hub: nothing else can
	// be deleted with one, and a name that is not one (a bridge registered by
	// vpncmd) must not become a key of the locks, which are never freed.
	unlockHub := func() {}
	if softether.CheckHubName(f.hub) == nil {
		unlockHub = s.objects.Lock(hubLock(f.hub))
	}
	unlockBridges := s.objects.Lock(bridgesLock)
	defer func() {
		unlockBridges()
		unlockHub()
	}()
	d, method, gen, err := s.readBridges(r, sess, false)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if d.Unsupported { // nothing to delete: the list says why
		s.redirect(w, r, "/bridges")
		return
	}
	row, sameName := f.find(d.Rows)
	if row == nil {
		s.redirect(w, r, "/bridges?notice=bridges.already_deleted")
		return
	}
	// Hub and name as the server writes them.
	in := rpcapi.LocalBridge{HubNameLB: row.Hub, DeviceName: row.Device, TapMode: row.Tap}
	before := f.count(d.Rows)
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteLocalBridge"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteLocalBridge(ctx, sess.Cred, in)
		return err
	})
	s.audit(r, audit.Event{Action: "bridge_deleted", Role: roleServerAdmin, Hub: row.Hub, Object: row.Device, Detail: bridgeDetail(row.Tap), Method: "DeleteLocalBridge", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.redirect(w, r, "/bridges?notice="+s.bridgeDeletedNotice(r, sess, f, before, sameName))
	case WriteRefused:
		var api *rpc.APIError
		if errors.As(err, &api) && api.Code == errBridgeNotFound {
			s.redirect(w, r, "/bridges?notice=bridges.already_deleted")
			return
		}
		s.renderWriteResult(w, r, sess, "DeleteLocalBridge", outcome, err, nil)
	default:
		// Never repeated: read what the server has now.
		s.renderWriteResult(w, r, sess, "DeleteLocalBridge", outcome, err, s.bridgeCurrent(r, sess, in, "bridges.delete_current_absent", "bridges.delete_current_exists"))
	}
}

// bridgeDeletedNotice is the notice of a deletion that went through: the list
// is read again to see which entry the server removed. When the bridge asked
// for is still as many as before, it was another entry of the same Hub and
// name. When the list cannot be read, only a name that no other entry shares
// is certain.
func (s *Server) bridgeDeletedNotice(r *http.Request, sess *Session, f bridgeDelForm, before, sameName int) string {
	var after bridgesData
	_, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		_, err := s.loadBridges(ctx, sess.Cred, &after, false)
		return err
	})
	switch {
	case err != nil && sameName == 1:
		return "bridges.deleted"
	case err != nil:
		return "bridges.deleted_unsure"
	case f.count(after.Rows) < before:
		return "bridges.deleted"
	}
	return "bridges.deleted_other"
}

// bridgesDeleteConfirm asks for the confirmation of a deletion. The warning
// about an entry of the other type is read here, outside the lock: it is
// advisory, and the deletion reads again.
func (s *Server) bridgesDeleteConfirm(w http.ResponseWriter, r *http.Request, sess *Session, f bridgeDelForm) {
	d, method, gen, err := s.readBridges(r, sess, false)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if d.Unsupported {
		s.redirect(w, r, "/bridges")
		return
	}
	row, sameName := f.find(d.Rows)
	if row == nil {
		s.redirect(w, r, "/bridges?notice=bridges.already_deleted")
		return
	}
	c := ConfirmData{
		TitleKey: "bridges.delete_head", BodyKey: "bridges.confirm_delete", Args: []any{isolate(row.Hub), isolate(row.Device)},
		Action: "/bridges/delete", Fields: map[string]string{"hub": row.Hub, "device": row.Device, "tap": "0"},
		Back: "/bridges", Danger: true,
	}
	if row.Tap {
		c.TitleKey, c.Fields["tap"] = "bridges.delete_head_tap", "1"
	}
	if sameName > 1 {
		c.Notes = []ConfirmNote{{Text: s.text(r, "bridges.ambiguous_note", isolate(row.Hub), isolate(row.Device))}}
	}
	s.confirm(w, r, c)
}
