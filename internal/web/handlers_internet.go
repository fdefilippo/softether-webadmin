// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

// The Internet services page of the server (spec Tappa 7a, 6.1, 6.2 and
// 6.6) and its Panoramica tab: which services contact servers on the
// Internet, and the two switches that only the configuration file holds,
// Dynamic DNS and NAT Traversal, changed with one restart of the server.

// internetPath is the Panoramica tab of the Internet services page.
const internetPath = "/server/internet"

// The capability that tells whether the DDNS client runs.
const ddnsCap = "b_support_ddns"

// internetTabs are the tabs of the Internet services page.
func internetTabs() []Tab {
	return []Tab{
		{Path: internetPath, Key: "internet.tab_overview"},
		{Path: internetPath + "/ddns", Key: "internet.tab_ddns"},
		{Path: internetPath + "/azure", Key: "internet.tab_azure"},
		{Path: internetPath + "/keep", Key: "internet.tab_keep"},
	}
}

// The items of the configuration file the switches change: "on" is false.
var (
	ddnsItem = softcfg.Edit{Path: []string{"DDnsClient"}, Type: "bool", Name: "Disabled"}
	nattItem = softcfg.Edit{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "DisableNatTraversal"}
)

// itemEdit is the edit that turns the service of item on or off.
func itemEdit(item softcfg.Edit, on bool) softcfg.Edit {
	item.Value = "true"
	if on {
		item.Value = "false"
	}
	return item
}

// itemOn tells whether the value v of an item that disables a service
// leaves it on.
func itemOn(v string) bool { return !strings.EqualFold(v, "true") }

// onOff is the word of the audit and the forms for a state.
func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// internetNotices are the notices the Panoramica shows, by catalog key; the
// value tells whether the notice warns.
var internetNotices = map[string]bool{
	"internet.unchanged":           false,
	"internet.outcome.done":        false,
	"internet.outcome.unchanged":   false,
	"internet.outcome.not_applied": true,
	"internet.outcome.unverified":  true,
	"internet.outcome.failed":      true,
}

// internetOverview is what the Panoramica shows.
type internetOverview struct {
	// DDNS: the DDNS client runs (GetCaps). DDNSKnown and NatTKnown: the
	// configuration file was read, and the switches can be shown.
	DDNS, DDNSKnown bool
	// Hostname is the FQDN of the DDNS client, "" if it is off.
	Hostname string
	// NatT: NAT traversal is on, as the configuration file says and only on
	// a stand-alone server, which Standalone tells.
	NatT, NatTKnown, Standalone bool
	// Azure is nil when the server has no VPN Azure (no DDNS, or not
	// stand-alone: the server answers 33).
	Azure *rpcapi.AzureStatus
	Keep  rpcapi.Keep
	// External are the catalog keys of the services that contact servers
	// on the Internet now: DDNS, VPN Azure on, NAT traversal, keep-alive on
	// (whose key takes its host). NAT traversal of a stand-alone server
	// whose file was not read is listed as unknown.
	External []string
}

// AzureKey is the catalog key of the state of VPN Azure.
func (o internetOverview) AzureKey() string { return azureStateKey(o.Azure) }

// azureStateKey is the catalog key of the state of VPN Azure, nil being a
// server that has none.
func azureStateKey(az *rpcapi.AzureStatus) string {
	switch {
	case az == nil:
		return "internet.azure_absent"
	case az.IsEnabled && az.IsConnected:
		return "internet.azure_connected"
	case az.IsEnabled:
		return "internet.azure_disconnected"
	}
	return "internet.azure_off"
}

// external lists the services of o that contact external servers.
func (o *internetOverview) external() {
	o.External = nil
	if o.DDNS {
		o.External = append(o.External, "internet.svc_ddns")
	}
	if o.Azure != nil && o.Azure.IsEnabled {
		o.External = append(o.External, "internet.svc_azure")
	}
	switch {
	case o.NatT:
		o.External = append(o.External, "internet.svc_natt")
	case o.Standalone && !o.NatTKnown:
		// The file holds it and was not read: it may be on, so the line
		// names it, and never says none.
		o.External = append(o.External, "internet.svc_natt_unknown")
	}
	if o.Keep.UseKeepConnect {
		o.External = append(o.External, "internet.svc_keep")
	}
}

// internetData is the model of the Panoramica.
type internetData struct {
	Tabs       []Tab
	Overview   internetOverview
	Notice     string
	NoticeWarn bool
}

// internetBase is what the Panoramica and the VPN Azure tab both need to know
// of the server: whether the DDNS client runs and its status, and whether the
// server is stand-alone.
type internetBase struct {
	DDNS       bool
	Status     rpcapi.DDnsClientStatus
	Standalone bool
}

// Fqdn is the full name of the DDNS client, "" if it is off.
func (b internetBase) Fqdn() string {
	if !b.DDNS {
		return ""
	}
	return ddnsFqdn(b.Status)
}

// readInternetBase reads the DDNS (GetCaps, then its status when the
// capability is there: an answer of 33 is a DDNS that is off) and the server
// type. It returns the method of a failed call.
func (s *Server) readInternetBase(ctx context.Context, sess *Session) (b internetBase, method string, err error) {
	caps, err := s.d.API.GetCaps(ctx, sess.Cred)
	if err != nil {
		return b, "GetCaps", err
	}
	if b.DDNS = capsBool(caps, ddnsCap); b.DDNS {
		var off bool
		if b.Status, off, err = s.readDDnsStatus(ctx, sess); err != nil {
			return b, "GetDDnsClientStatus", err
		}
		b.DDNS = !off
	}
	farm, err := s.d.API.GetFarmSetting(ctx, sess.Cred)
	if err != nil {
		return b, "GetFarmSetting", err
	}
	b.Standalone = farm.ServerType == rpcapi.ServerTypeStandalone
	return b, "", nil
}

// readInternet reads the overview: the DDNS from GetCaps and, when it runs,
// its hostname; the server type; the items of the configuration file; VPN
// Azure and the keep-alive. A configuration that does not parse leaves the
// switches unknown, a DDNS or a VPN Azure that answers 33 is off or absent:
// neither fails the read. It returns the method of a failed call.
func (s *Server) readInternet(ctx context.Context, sess *Session, o *internetOverview) (string, error) {
	*o = internetOverview{}
	base, method, err := s.readInternetBase(ctx, sess)
	if err != nil {
		return method, err
	}
	o.DDNS, o.Hostname, o.Standalone = base.DDNS, base.Fqdn(), base.Standalone
	cfg, err := s.d.API.GetConfig(ctx, sess.Cred)
	if err != nil {
		return "GetConfig", err
	}
	d := bytes.TrimRight(cfg.FileData, "\x00")
	if _, ok := configSummary(d); ok {
		if v, err := lookupEdits(d, []softcfg.Edit{ddnsItem, nattItem}); err == nil {
			o.DDNSKnown, o.NatTKnown = true, true
			o.NatT = o.Standalone && itemOn(v[nattItem.Key()])
		} else {
			s.d.Audit.Slog().Error("internet services: items of the configuration not read", "err", err.Error())
		}
	}
	az, err := s.d.API.GetAzureStatus(ctx, sess.Cred)
	switch {
	case rpc.IsNotSupported(err):
	case err != nil:
		return "GetAzureStatus", err
	default:
		o.Azure = &az
	}
	if o.Keep, err = s.d.API.GetKeep(ctx, sess.Cred, rpcapi.Keep{}); err != nil {
		return "GetKeep", err
	}
	o.external()
	return "", nil
}

// loadInternet reads the overview into the model of the Panoramica. When it
// returns false it has answered the request.
func (s *Server) loadInternet(w http.ResponseWriter, r *http.Request, sess *Session) (internetData, bool) {
	d := internetData{Tabs: internetTabs()}
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.readInternet(ctx, sess, &d.Overview)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return d, false
	}
	return d, true
}

// internetPage is the Panoramica tab.
func (s *Server) internetPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, ok := s.loadInternet(w, r, sess)
	if !ok {
		return
	}
	d.Notice, d.NoticeWarn = s.queryNotice(r, internetNotices)
	s.rnd.Page(w, r, "server_internet", d)
}

// switchValue reads the switch name of a form: absent, or "on". ok is
// false when it is repeated or has another value.
func switchValue(v map[string][]string, name string) (on, ok bool) {
	switch vs := v[name]; {
	case len(vs) == 0:
		return false, true
	case len(vs) == 1 && vs[0] == "on":
		return true, true
	}
	return false, false
}

// internetPost reads the switches of the Panoramica: nothing to change
// leads back with a notice, a change asks for its confirmation, which says
// what changes, that the server restarts, what the DDNS loses, and offers
// the download of the configuration the confirmation needs.
func (s *Server) internetPost(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", internetPath)
		return
	}
	ddns, ok1 := switchValue(r.PostForm, "ddns")
	natt, ok2 := switchValue(r.PostForm, "natt")
	if !ok1 || !ok2 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", internetPath)
		return
	}
	d, ok := s.loadInternet(w, r, sess)
	if !ok {
		return
	}
	o := d.Overview
	if !o.DDNSKnown {
		s.rnd.PageStatus(w, r, http.StatusConflict, "server_internet", d)
		return
	}
	fields := map[string]string{}
	var notes []ConfirmNote
	change := func(field, name string, from, to bool) {
		if from == to {
			return
		}
		fields[field] = onOff(to)
		notes = append(notes, ConfirmNote{Text: s.text(r, "internet.change", name, s.text(r, "internet."+onOff(from)), s.text(r, "internet."+onOff(to)))})
	}
	change("ddns", s.text(r, "internet.svc_ddns"), o.DDNS, ddns)
	// A server that is not stand-alone keeps NAT traversal off: there is
	// no switch, and nothing it sends counts.
	if o.Standalone {
		change("natt", s.text(r, "internet.svc_natt"), o.NatT, natt)
	}
	if len(fields) == 0 {
		s.redirect(w, r, withNotice(internetPath, "internet.unchanged"))
		return
	}
	if fields["ddns"] == "off" {
		if o.Hostname != "" {
			notes = append(notes, ConfirmNote{Text: s.text(r, "internet.ddns_off_hostname", isolate(o.Hostname))})
		}
		notes = append(notes,
			ConfirmNote{Text: s.text(r, "internet.ddns_off_proxy")},
			ConfirmNote{Text: s.text(r, "internet.ddns_off_azure")})
	}
	notes = append(notes, ConfirmNote{Text: s.text(r, "internet.confirm_backup"), Href: configPath + "/download", LinkKey: "internet.download"})
	s.confirm(w, r, ConfirmData{
		TitleKey: "internet.confirm_title", BodyKey: "internet.confirm_restart",
		Action: internetPath + "/apply", Fields: fields, Back: internetPath,
		Danger: true, Notes: notes, SubmitKey: "internet.confirm_submit",
	})
}

// internetChange is a change the confirmation asks for: the field, the
// item and the state wanted.
type internetChange struct {
	field string
	item  softcfg.Edit
	on    bool
}

// parseInternetConfirm reads the hidden fields of the confirmation: ddns
// and natt, each absent (not changed), "on" or "off", one at least.
func parseInternetConfirm(v map[string][]string) ([]internetChange, bool) {
	var out []internetChange
	for _, c := range []internetChange{{field: "ddns", item: ddnsItem}, {field: "natt", item: nattItem}} {
		switch vs := v[c.field]; {
		case len(vs) == 0:
			continue
		case len(vs) == 1 && (vs[0] == "on" || vs[0] == "off"):
			c.on = vs[0] == "on"
			out = append(out, c)
		default:
			return nil, false
		}
	}
	return out, len(out) > 0
}

// internetApply confirms a change of the switches: the session must have
// downloaded the current configuration (its ConfigRevision is the
// server's), then applyConfigEdits changes the items with one restart. For
// the DDNS a change the file holds must show in b_support_ddns too. The
// sessions of the panel stay.
func (s *Server) internetApply(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", internetPath)
		return
	}
	changes, ok := parseInternetConfirm(r.PostForm)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", internetPath)
		return
	}
	unlock := s.objects.Lock("server-config")
	defer unlock()
	rev, ok := s.backups.Revision(sess.ID)
	if !ok {
		s.errorText(w, r, http.StatusConflict, "internet.need_backup", internetPath)
		return
	}
	edits := make([]softcfg.Edit, len(changes))
	for i, c := range changes {
		edits[i] = itemEdit(c.item, c.on)
	}
	res, err := s.applyConfigEdits(r, sess, edits, &rev)
	if res.Outcome == "" {
		switch {
		case err != nil:
			// Nothing was written: the reads of the server failed.
			gen := uint64(0)
			var ce *rpcCallError
			if errors.As(err, &ce) {
				gen, err = ce.generation, ce.err
			}
			s.readFailed(w, r, sess, res.Method, gen, err)
		case res.Stale:
			s.errorText(w, r, http.StatusConflict, "internet.backup_stale", internetPath)
		default: // Unreadable
			s.errorText(w, r, http.StatusBadGateway, "internet.config_unreadable", internetPath)
		}
		return
	}
	outcome := res.Outcome
	// An unauthorized answer after SetConfig (the wait for the restart, the
	// reread of the configuration, or GetCaps) ends the session once the
	// change is recorded, as the restore does when the server refuses the
	// password: the outcome is the one known (done, or unverified).
	capErr := res.Unauthorized
	for _, c := range changes {
		if outcome == editDone && c.field == "ddns" {
			var err error
			if outcome, err = s.checkDDnsCap(r, sess, c.on); err != nil {
				capErr = err
			}
		}
	}
	detail := make([]string, len(changes))
	for i, c := range changes {
		detail[i] = c.field + ":" + onOff(itemOn(res.Before[c.item.Key()])) + "->" + onOff(c.on)
	}
	s.audit(r, audit.Event{Action: "internet_services_set", Role: roleServerAdmin, Method: "SetConfig", Detail: strings.Join(detail, ","), Result: string(outcome)})
	if capErr != nil {
		// The change is recorded; the password of the session is no longer
		// the server's, which any other read ends the session for.
		// expireSession leaves the session alone if it holds another
		// password by now (retry), and then the outcome is shown as it is.
		if expired, _ := s.expireSession(w, r, sess, unauthorizedMethod(capErr), capErr); expired {
			s.redirect(w, r, "/login?notice="+noticeSessionExpired)
			return
		}
	}
	if outcome == editFailed {
		if err != nil {
			s.failRPC(w, r, sess, "SetConfig", err)
			return
		}
		s.errorPage(w, r, http.StatusBadGateway, ErrorData{Message: s.text(r, "internet.outcome.failed"), Detail: res.Detail, Back: internetPath})
		return
	}
	s.redirect(w, r, withNotice(internetPath, "internet.outcome."+string(outcome)))
}

// unauthorizedMethod is the method named at the head of err ("GetCaps: ..."),
// as the errors that applyConfigEdits and checkDDnsCap return for an
// unauthorized answer have it, for the audit of the session that ends.
func unauthorizedMethod(err error) string {
	m, _, _ := strings.Cut(err.Error(), ":")
	return m
}

// checkDDnsCap is the outcome of a change of the DDNS that the restarted
// server's configuration holds: done if b_support_ddns says the client runs
// as wanted, not applied if not. A GetCaps that fails leaves it done and is
// logged: the configuration file already checked by the caller proves the
// runtime state, because SoftEther serializes DDnsClient/Disabled (StGetConfig,
// Server.c) from the same test, s->DDnsClient == NULL, that b_support_ddns
// reports; the capability can only repeat what the file says. A GetCaps
// refused as unauthorized is also returned (with the generation of the call,
// for expireSession): the session's password is no longer the server's, and
// the caller ends the session as any other read would.
func (s *Server) checkDDnsCap(r *http.Request, sess *Session, on bool) (configEditOutcome, error) {
	var caps rpcapi.Capslist
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		caps, err = s.d.API.GetCaps(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.observe(gen, err)
		s.d.Audit.Slog().Warn("internet services: capabilities of the restarted server not read", "err", err.Error())
		if errors.Is(err, rpc.ErrUnauthorized) {
			return editDone, callError(gen, fmt.Errorf("GetCaps: %w", err))
		}
		return editDone, nil
	}
	if capsBool(caps, ddnsCap) != on {
		s.d.Audit.Slog().Warn("internet services: the DDNS client does not run as its configuration says", "want", onOff(on))
		return editNotApplied, nil
	}
	return editDone, nil
}

// backupMarks records, for each session, the ConfigRevision of the last
// configuration downloaded in full: a change with a restart is confirmed
// only by a session that holds a copy of the configuration it replaces. It
// lives in memory only; the marks go with their sessions.
type backupMarks struct {
	mu        sync.Mutex
	bySession map[string]uint32
}

// Mark records that the session downloaded a configuration with the
// ConfigRevision revision, in place of any earlier one.
func (m *backupMarks) Mark(sessID string, revision uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bySession == nil {
		m.bySession = map[string]uint32{}
	}
	m.bySession[sessID] = revision
}

// Revision is the ConfigRevision of the copy the session downloaded, if any.
func (m *backupMarks) Revision(sessID string) (uint32, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rev, ok := m.bySession[sessID]
	return rev, ok
}

// Drop forgets the copy of the session.
func (m *backupMarks) Drop(sessID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.bySession, sessID)
}

// Reset forgets the copies of every session: writeConfigRestart calls it
// before SetConfig, as the restarted server keeps the ConfigRevision of the
// file it was sent.
func (m *backupMarks) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.bySession)
}

// Sweep forgets the copies of the sessions live does not report as live.
// live is called with the lock held.
func (m *backupMarks) Sweep(live func(sessID string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id := range m.bySession {
		if !live(id) {
			delete(m.bySession, id)
		}
	}
}

// queryNotice is the text of the notice named by the query of r and whether
// it warns, "" if the query has none among known (catalog key -> warns).
func (s *Server) queryNotice(r *http.Request, known map[string]bool) (text string, warn bool) {
	key := r.URL.Query().Get("notice")
	if warn, ok := known[key]; ok {
		return s.text(r, key), warn
	}
	return "", false
}

// saveNotices are the notices of the tabs for the outcome of a save that went
// through, by catalog key: what the reread shows as asked, as different, and
// what could not be read.
type saveNotices struct{ Saved, NotApplied, Unverified string }

// saveReread ends a save whose write went through: it rereads the setting
// (applied tells whether it is what was asked) outside the RPC gate of the
// write, and leads back to tab with the notice that says what the server
// holds. A reread that fails does not make the save fail: the audit says the
// write went through, a page of errors would say the opposite.
func (s *Server) saveReread(w http.ResponseWriter, r *http.Request, tab string, n saveNotices, reread func(ctx context.Context) (applied bool, err error)) {
	applied := false
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		applied, err = reread(ctx)
		return err
	})
	notice := n.Saved
	switch {
	case err != nil:
		s.observe(gen, err)
		notice = n.Unverified
	case !applied:
		notice = n.NotApplied
	}
	s.redirect(w, r, withNotice(tab, notice))
}
