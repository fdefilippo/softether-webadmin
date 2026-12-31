// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The VLAN tab of the Local Bridge page: the "VLAN Transparency Setting Tool"
// of the VPN Server Manager (SmVLanDlg). EnumEthVLan lists the network
// adapters of a Windows server whose driver the tool knows (Intel, Broadcom,
// Marvell); SetEnableEthVLan sets or unsets, in the Windows registry, the
// transparency for the VLAN tags, which applies after Windows is restarted.
//
// Both methods exist on a Windows server only: any other answers
// ERR_NOT_SUPPORTED (33), as vpnserver 5.2.5189 and Stable 4.42 do on Linux.
// The tab is offered when GetServerInfo says Windows (bridgesTabs); asked for
// on another server, it says that there is nothing to set.

const (
	// bridgesVLanPath is the VLAN tab; its form posts to it.
	bridgesVLanPath = "/bridges/vlan"
	// maxVLanDevice caps the adapter name the form may send: the server keeps
	// it in MAX_SIZE (512) bytes.
	maxVLanDevice = 511
)

// vlanRow is a network adapter of the VLAN tab, as the server lists it.
type vlanRow struct {
	Device, DriverType, DriverName, GUID, InstanceID string
	Enabled                                          bool
}

// vlanNotices are the notices of the VLAN tab, by catalog key: whether the
// notice warns. All but vlanNoticeGone name the adapter, which the query
// carries as device and the page shows only if the server lists it.
var vlanNotices = map[string]bool{
	"bridges.vlan_enabled":     false,
	"bridges.vlan_disabled":    false,
	"bridges.vlan_unchanged":   false,
	"bridges.vlan_not_applied": true,
	"bridges.vlan_unverified":  true,
	vlanNoticeGone:             true,
}

// vlanNoticeGone is the notice of an adapter the server no longer lists.
const vlanNoticeGone = "bridges.vlan_gone"

// vlanNoticeParts are the catalog keys of the paragraphs that follow a
// notice: what the VPN Server Manager says after the change (SM_VLAN_MSG_1,
// SM_VLAN_MSG_2).
var vlanNoticeParts = map[string][]string{
	"bridges.vlan_enabled":  {"bridges.vlan_enabled_jumbo", "bridges.vlan_enabled_limits", "bridges.vlan_reboot"},
	"bridges.vlan_disabled": {"bridges.vlan_disabled_jumbo", "bridges.vlan_reboot"},
}

// loadVLan reads the adapters of the VLAN tab into d, on failure returning
// the method that failed. A server that has not the tool (33) is
// VLanUnsupported, with no adapter. The caller holds an RPC gate mode.
func (s *Server) loadVLan(ctx context.Context, cred rpc.Credential, d *bridgesData) (string, error) {
	*d = bridgesData{}
	list, err := s.d.API.EnumEthVLan(ctx, cred)
	if err != nil && !rpc.IsNotSupported(err) {
		return "EnumEthVLan", err
	}
	d.VLanUnsupported = err != nil
	d.Tabs = bridgesTabs(s.serverIsWindows(ctx, cred))
	for _, e := range list.Devices {
		// The VPN Server Manager lists only the adapters the tool can set.
		if e.Support {
			d.VLan = append(d.VLan, vlanRow{Device: e.DeviceName, DriverType: e.DriverType, DriverName: e.DriverName, GUID: e.Guid, InstanceID: e.DeviceInstanceId, Enabled: e.Enabled})
		}
	}
	return "", nil
}

// readVLan is loadVLan under one RPC gate hold.
func (s *Server) readVLan(ctx context.Context, sess *Session) (bridgesData, string, uint64, error) {
	var d bridgesData
	var method string
	gen, err := s.withRPC(ctx, func(ctx context.Context) error {
		var err error
		method, err = s.loadVLan(ctx, sess.Cred, &d)
		return err
	})
	return d, method, gen, err
}

// vlan is the adapter of the tab called device, as the server spells it.
func (d bridgesData) vlan(device string) (vlanRow, bool) {
	i := slices.IndexFunc(d.VLan, func(v vlanRow) bool { return v.Device == device })
	if i < 0 {
		return vlanRow{}, false
	}
	return d.VLan[i], true
}

// vlanURL is the VLAN tab with the notice key about the adapter device.
func vlanURL(key, device string) string {
	return bridgesVLanPath + "?" + url.Values{"notice": {key}, "device": {device}}.Encode()
}

// bridgesVLan is the VLAN tab.
func (s *Server) bridgesVLan(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readVLan(r.Context(), sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	q := r.URL.Query()
	if key := q.Get("notice"); key == vlanNoticeGone {
		d.Notice, d.NoticeWarn = s.text(r, key), true
	} else if warn, ok := vlanNotices[key]; ok {
		// The name comes from the query: it is shown only if it is an adapter of
		// the server.
		if row, found := d.vlan(q.Get("device")); found {
			d.Notice, d.NoticeWarn = s.text(r, key, isolate(row.Device)), warn
			for _, part := range vlanNoticeParts[key] {
				d.VLanNotice = append(d.VLanNotice, s.text(r, part))
			}
		}
	}
	s.rnd.Page(w, r, "bridges", d)
}

// bridgesVLanSet sets or unsets the VLAN transparency of an adapter, after a
// confirmation: one SetEnableEthVLan, never repeated, then the list is read
// again to say what the server holds. The change is in the Windows registry,
// not in the configuration of the VPN Server: no Flush follows it.
func (s *Server) bridgesVLanSet(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", bridgesVLanPath) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	var device, enable, confirmed string
	for name, p := range map[string]*string{"device": &device, "enable": &enable, "confirm": &confirmed} {
		v, ok := formValue(r.PostForm, name)
		if !ok {
			bad()
			return
		}
		*p = v
	}
	if device == "" || len(device) > maxVLanDevice || hasControl(device) || (enable != "0" && enable != "1") || (confirmed != "" && confirmed != "yes") {
		bad()
		return
	}
	on := enable == "1"
	if confirmed == "yes" {
		unlock := s.objects.Lock(bridgesLock)
		defer unlock()
	}
	d, method, gen, err := s.readVLan(r.Context(), sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	row, found := d.vlan(device)
	switch {
	case d.VLanUnsupported: // nothing to set: the tab says why
		s.redirect(w, r, bridgesVLanPath)
		return
	case !found:
		s.redirect(w, r, withNotice(bridgesVLanPath, vlanNoticeGone))
		return
	case row.Enabled == on:
		s.redirect(w, r, vlanURL("bridges.vlan_unchanged", row.Device))
		return
	}
	if confirmed != "yes" {
		c := ConfirmData{
			TitleKey: "bridges.vlan_disable_head", BodyKey: "bridges.vlan_disable_body", Args: []any{isolate(row.Device)},
			Action: bridgesVLanPath, Fields: map[string]string{"device": row.Device, "enable": enable}, Back: bridgesVLanPath,
		}
		if on {
			c.TitleKey, c.BodyKey = "bridges.vlan_enable_head", "bridges.vlan_enable_body"
		}
		s.confirm(w, r, c)
		return
	}
	in := rpcapi.Test{StrValue: row.Device}
	if on {
		in.IntValue = 1
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetEnableEthVLan", NoFlush: true}, func(ctx context.Context) error {
		_, err := s.d.API.SetEnableEthVLan(ctx, sess.Cred, in)
		return err
	})
	s.audit(r, audit.Event{Action: "vlan_transparency_changed", Role: roleServerAdmin, Object: row.Device, Detail: onOff(on), Method: "SetEnableEthVLan", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		done := "bridges.vlan_disabled"
		if on {
			done = "bridges.vlan_enabled"
		}
		// The list again, as the VPN Server Manager reads it after the change.
		after, _, gen, err := s.readVLan(context.WithoutCancel(r.Context()), sess)
		now, found := after.vlan(row.Device)
		switch {
		case err != nil:
			s.observe(gen, err)
			done = "bridges.vlan_unverified"
		case !found || now.Enabled != on:
			done = "bridges.vlan_not_applied"
		}
		s.redirect(w, r, vlanURL(done, row.Device))
	case WriteRefused:
		s.renderWriteResult(w, r, sess, "SetEnableEthVLan", outcome, err, nil)
	default:
		// Never repeated: what the server holds now.
		s.renderWriteResult(w, r, sess, "SetEnableEthVLan", outcome, err, s.vlanCurrent(r, sess, row.Device))
	}
}

// vlanCurrent is the reconciliation text of a change whose outcome is not
// known: the setting of the adapter as the server lists it now.
func (s *Server) vlanCurrent(r *http.Request, sess *Session, device string) *WriteDisplay {
	var d bridgesData
	if !s.reconcile(r.Context(), func(ctx context.Context) error {
		_, err := s.loadVLan(ctx, sess.Cred, &d)
		return err
	}) {
		return nil
	}
	row, found := d.vlan(device)
	key := "bridges.vlan_current_off"
	switch {
	case !found:
		key = "bridges.vlan_current_gone"
	case row.Enabled:
		key = "bridges.vlan_current_on"
	}
	return &WriteDisplay{Text: s.text(r, key, isolate(device))}
}
