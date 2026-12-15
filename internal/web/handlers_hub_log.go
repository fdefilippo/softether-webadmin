// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Properties of a Virtual Hub, Log tab (spec 5f, part 4): what the Hub
// saves in its security log and its packet log, with which rotation cycle of
// the files, and what it saves of each of the 8 kinds of packet. It emulates
// the "Log Save Settings" window of Server Manager (SmLogDlg).

const (
	// logDenied is the Admin Option that keeps the Virtual Hub Administrator
	// from changing the log settings at all.
	logDenied = "no_change_log_config"
	// logSwitchDenied is the Admin Option that keeps the Virtual Hub
	// Administrator from changing the two rotation cycles.
	logSwitchDenied = "no_change_log_switch_type"
	// logCycleMax is the last rotation cycle (LogSwitchType): 0 none, 1 second,
	// 2 minute, 3 hour, 4 day, 5 month.
	logCycleMax = 5
	// logContentMax is the last content setting of a packet type
	// (PacketLogSetting): 0 do not save, 1 header only, 2 headers and payloads.
	logContentMax = 2
	// logTypes is how many packet types there are: TCP connection, TCP
	// packet, DHCP, UDP, ICMP, IP, ARP, Ethernet. The server keeps 16
	// entries and uses only these first 8.
	logTypes = 8
	// logConfigLen is how many contents SetHubLog carries, as Server Manager
	// sends them: the 8 in use, then 8 at zero.
	logConfigLen = 16
)

// logCycleNames are the rotation cycles as the audit names them.
var logCycleNames = [...]string{"none", "second", "minute", "hour", "day", "month"}

// hubLogNotices are the notices the Log tab shows, by catalog key; the value
// tells whether the notice warns.
var hubLogNotices = map[string]bool{
	"hublog.saved":       false,
	"hublog.not_applied": true,
	"hublog.unverified":  true,
}

// logURL is the Log tab of the Hub hub.
func logURL(hub string) string { return hubURL("/hub/properties/log", hub) }

// logMenu is a rotation cycle as the form shows it: Value is the cycle; Unset
// tells that there is none to show, the form sent having no valid one. A
// value that is not one the server defines is shown as it is, never replaced
// by another.
type logMenu struct {
	Value uint32
	Unset bool
}

// Known tells whether the cycle is one of the six.
func (m logMenu) Known() bool { return !m.Unset && m.Value <= logCycleMax }

// Selected tells whether the option i is the one to select.
func (m logMenu) Selected(i int) bool { return m.Known() && m.Value == uint32(i) }

// logRow is one packet type as the form shows it: N its index, Value what is
// saved of it, Present whether there is a value at all (the server sent one,
// or the form sent a valid one).
type logRow struct {
	N       int
	Value   uint32
	Present bool
}

// Known tells whether the value is one of the three.
func (r logRow) Known() bool { return r.Present && r.Value <= logContentMax }

// Checked tells whether the choice c is the one to check.
func (r logRow) Checked(c int) bool { return r.Known() && r.Value == uint32(c) }

// hubLogData is the model of the Log tab. Log is what the form shows: the
// server's settings, or what was typed when the form is shown again.
// Editable tells whether the session may change the settings at all, and
// ConfigBlock is the Admin Option that keeps it from doing so when it may
// not; SwitchBlock is the Admin Option that keeps it from changing the
// cycles. Both are "" when nothing does.
type hubLogData struct {
	hubPage
	Log         rpcapi.HubLog
	Editable    bool
	ConfigBlock string
	SwitchBlock string
	Sec, Pkt    logMenu
	Rows        []logRow
	// Cycles and Contents are the numbers of the choices, for the template to
	// range over.
	Cycles, Contents []int
}

// fill sets what the form shows from the log settings l.
func (d *hubLogData) fill(l rpcapi.HubLog) {
	d.Log = l
	d.Sec = logMenu{Value: uint32(l.SecurityLogSwitchType)}
	d.Pkt = logMenu{Value: uint32(l.PacketLogSwitchType)}
	d.Rows = make([]logRow, logTypes)
	for i := range d.Rows {
		d.Rows[i] = logRow{N: i}
		if i < len(l.PacketLogConfig) {
			d.Rows[i].Value, d.Rows[i].Present = uint32(l.PacketLogConfig[i]), true
		}
	}
	d.Cycles, d.Contents = []int{0, 1, 2, 3, 4, 5}, []int{0, 1, 2}
}

// readHubLog reads the log settings of the Hub hub.
func (s *Server) readHubLog(ctx context.Context, sess *Session, hub string) (rpcapi.HubLog, error) {
	return s.d.API.GetHubLog(ctx, sess.Cred, rpcapi.HubLog{HubName: hub})
}

// loadHubLog reads the Hub of the request, its Admin Options and its log
// settings into d. When it returns false it has answered the request.
func (s *Server) loadHubLog(w http.ResponseWriter, r *http.Request, sess *Session, d *hubLogData) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	var l rpcapi.HubLog
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		l, err = s.readHubLog(ctx, sess, d.Hub)
		return err
	})
	if s.hubReadErr(w, r, sess, "GetHubLog", gen, err) {
		return false
	}
	d.Tabs = hubPropsTabs(d.Hub)
	d.fill(l)
	d.Editable = !d.Opts.blocks(sess, logDenied)
	if !d.Editable {
		d.ConfigBlock = logDenied
	}
	if d.Opts.blocks(sess, logSwitchDenied) {
		d.SwitchBlock = logSwitchDenied
	}
	return true
}

// hubLog is the Log tab: the form for whoever may change the settings, the
// settings alone for whoever may not.
func (s *Server) hubLog(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubLogData
	if !s.loadHubLog(w, r, sess, &d) {
		return
	}
	s.hubNoticeIn(r, &d.hubPage, hubLogNotices)
	s.rnd.Page(w, r, "hub_log", d)
}

// logRowField is the field of the form of the packet type i.
func logRowField(i int) string { return fmt.Sprintf("pkt_%d", i) }

// parseHubLogForm reads the form of the tab into the log settings it asks
// for, HubName left empty, with the contents in an array of 16 (8 to 15 at
// zero). errs has the catalog key of each field without a valid value: a
// cycle that is not an integer from 0 to 5, a content that is not one from 0
// to 2, either of them missing; the value in l is then 0. The cycles are
// checked here even when the session may not change them: the caller drops
// those errors then. ok is false when a field is repeated or a box has a
// value other than "1": the form was not made by the page.
func parseHubLogForm(v url.Values) (l rpcapi.HubLog, errs map[string]string, ok bool) {
	for name, dst := range map[string]*bool{"sec": &l.SaveSecurityLog, "pkt": &l.SavePacketLog} {
		box, single := formValue(v, name)
		if !single || (box != "" && box != "1") {
			return rpcapi.HubLog{}, nil, false
		}
		*dst = box == "1"
	}
	errs = map[string]string{}
	// choice is the field name as an integer from 0 to max.
	choice := func(name string, max uint64) (uint32, bool) {
		s, single := formValue(v, name)
		if !single {
			return 0, false
		}
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil || n > max {
			errs[name] = "hublog.choose"
			return 0, true
		}
		return uint32(n), true
	}
	sec, ok1 := choice("sec_switch", logCycleMax)
	pkt, ok2 := choice("pkt_switch", logCycleMax)
	if !ok1 || !ok2 {
		return rpcapi.HubLog{}, nil, false
	}
	l.SecurityLogSwitchType, l.PacketLogSwitchType = rpcapi.LogSwitchType(sec), rpcapi.LogSwitchType(pkt)
	l.PacketLogConfig = make([]rpcapi.PacketLogSetting, logConfigLen)
	for i := range logTypes {
		c, ok := choice(logRowField(i), logContentMax)
		if !ok {
			return rpcapi.HubLog{}, nil, false
		}
		l.PacketLogConfig[i] = rpcapi.PacketLogSetting(c)
	}
	return l, errs, true
}

// logCycleName is the cycle c as the audit names it: its name, or its number
// when it is not one of the six.
func logCycleName(c rpcapi.LogSwitchType) string {
	if uint32(c) <= logCycleMax {
		return logCycleNames[c]
	}
	return strconv.FormatUint(uint64(c), 10)
}

// hubLogObject is the Object of the audit of a save of l: each log on or off,
// with its cycle, e.g. "sec=on/day pkt=off/day".
func hubLogObject(l rpcapi.HubLog) string {
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	return "sec=" + onOff(l.SaveSecurityLog) + "/" + logCycleName(l.SecurityLogSwitchType) +
		" pkt=" + onOff(l.SavePacketLog) + "/" + logCycleName(l.PacketLogSwitchType)
}

// hubLogApplied reports whether got, read back after the write of sent, is
// what was sent: the two boxes, the two cycles and the 8 contents in use.
func hubLogApplied(sent, got rpcapi.HubLog) bool {
	return got.SaveSecurityLog == sent.SaveSecurityLog && got.SecurityLogSwitchType == sent.SecurityLogSwitchType &&
		got.SavePacketLog == sent.SavePacketLog && got.PacketLogSwitchType == sent.PacketLogSwitchType &&
		len(got.PacketLogConfig) >= logTypes && slices.Equal(got.PacketLogConfig[:logTypes], sent.PacketLogConfig[:logTypes])
}

// hubLogSave saves the log settings of the Hub (spec 5f, part 4): under the
// lock of the Hub it reads the settings and the Admin Options, checks the
// form, sends SetHubLog and reads back. Under no_change_log_switch_type the
// cycles sent are those just read, whatever the form says (the server would
// keep them in its configuration anyway, but apply the ones sent to the open
// log files): the form has no cycle fields then, and any sent are ignored.
func (s *Server) hubLogSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	req, errs, ok := parseHubLogForm(r.PostForm)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubLogData
	if !s.loadHubLog(w, r, sess, &d) {
		return
	}
	if !d.Editable {
		s.hubDenied(w, r, logDenied)
		return
	}
	if d.SwitchBlock != "" {
		// The current cycles, even one out of range: it is the server's
		// value, not a choice of the user.
		req.SecurityLogSwitchType, req.PacketLogSwitchType = d.Log.SecurityLogSwitchType, d.Log.PacketLogSwitchType
		delete(errs, "sec_switch")
		delete(errs, "pkt_switch")
	}
	if len(errs) > 0 {
		d.fill(req)
		d.Sec.Unset, d.Pkt.Unset = errs["sec_switch"] != "", errs["pkt_switch"] != ""
		for i := range d.Rows {
			if errs[logRowField(i)] != "" {
				d.Rows[i].Present = false
			}
		}
		d.Errors = map[string]string{}
		for field, key := range errs {
			d.Errors[field] = s.text(r, key)
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "hub_log", d)
		return
	}
	req.HubName = d.Hub
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHubLog"}, func(ctx context.Context) error {
		_, err := s.d.API.SetHubLog(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_log_set", Role: roleOf(sess), Hub: d.Hub, Object: hubLogObject(req), Method: "SetHubLog", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetHubLog", outcome, err, s.hubLogCurrent(r, sess, d.Hub))
		return
	default:
		if s.hubGone(w, r, sess, err) { // deleted since the read
			return
		}
		s.hubWriteFailed(w, r, sess, "SetHubLog", outcome, err, nil, logDenied)
		return
	}
	var got rpcapi.HubLog
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readHubLog(ctx, sess, d.Hub)
		return err
	})
	notice := "hublog.saved"
	switch {
	case err != nil:
		// The write went through, and the audit says so: a page of errors
		// would say the opposite. The tab shows what there is.
		s.observe(gen, err)
		notice = "hublog.unverified"
	case !hubLogApplied(req, got):
		notice = "hublog.not_applied"
	}
	s.redirect(w, r, withNotice(logURL(d.Hub), notice))
}

// hubLogCurrent is the reconciliation text of an uncertain save: whether the
// Hub saves each log now, and with which cycle. Nil when it could not be read.
func (s *Server) hubLogCurrent(r *http.Request, sess *Session, hub string) *WriteDisplay {
	var got rpcapi.HubLog
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readHubLog(ctx, sess, hub)
		return err
	})
	if !ok {
		return nil
	}
	state := func(on bool) string {
		if on {
			return s.text(r, "hublog.on")
		}
		return s.text(r, "hublog.off")
	}
	cycle := func(c rpcapi.LogSwitchType) string {
		if uint32(c) <= logCycleMax {
			return s.text(r, fmt.Sprintf("hublog.switch_%d", c))
		}
		return s.text(r, "hublog.cycle_other", uint32(c))
	}
	return &WriteDisplay{Text: s.text(r, "hublog.current", isolate(hub),
		state(got.SaveSecurityLog), cycle(got.SecurityLogSwitchType), state(got.SavePacketLog), cycle(got.PacketLogSwitchType))}
}
