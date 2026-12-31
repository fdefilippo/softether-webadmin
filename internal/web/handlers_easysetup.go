// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// Easy Setup: the "SoftEther VPN Server / Bridge Easy Setup" of the VPN Server
// Manager (SmSetupDlg, SmSetupHubDlg, SmSetupInit in Cedar/SM.c). The
// administrator says what the VPN Server is for (Remote Access VPN Server,
// Site-to-site VPN Server at the center or at an edge) and names a Virtual
// Hub; Easy Setup then deletes every Virtual Layer 3 Switch, every Virtual Hub
// and every Local Bridge of the server and creates that Virtual Hub. What is
// left to do (users, Cascade Connection, Local Bridge...) is a list of links
// to the pages that do it (handlers_easysetup_tasks.go).
//
// The VPN Server Manager offers it by itself to a server that "is new"
// (SmSetupIsNew): so does the dashboard. Here it can also be opened on a
// server that is not new, from the Virtual Hubs page: then it is confirmed
// only by a session that downloaded the configuration it is about to wipe.

const (
	// easySetupPath is the page of Easy Setup; its confirmation and its tasks
	// are under it.
	easySetupPath      = "/server/easysetup"
	easySetupTasksPath = easySetupPath + "/tasks"
	// easyDefaultHub is the name the VPN Server Manager proposes for the
	// Virtual Hub (SmSetupHubDlg), easyNewHub the only Virtual Hub of a new
	// server (SERVER_DEFAULT_HUB_NAME).
	easyDefaultHub = "VPN"
	easyNewHub     = "DEFAULT"
	// easyApplyDeadline is how long the response of a confirmed Easy Setup may
	// take: one call for every object it deletes.
	easyApplyDeadline = 5 * time.Minute
	// easyNamesShown is how many names of a kind the confirmation lists.
	easyNamesShown = 20
	// maxEasyInput caps what the form shows again of the name of the Hub.
	maxEasyInput = 1024
)

// easyChoice is what the form of Easy Setup asks: the type of VPN server
// (Remote, Site or both) and the name of the Virtual Hub. Site is "" (no
// Site-to-site VPN), "center" (VPN Server that Accepts Connection from Other
// Sites) or "edge" (VPN Server or VPN Bridge at Each Site).
type easyChoice struct {
	Remote bool
	Site   string
	Hub    string
}

// Center and Edge tell the role in a Site-to-site VPN.
func (c easyChoice) Center() bool { return c.Site == "center" }
func (c easyChoice) Edge() bool   { return c.Site == "edge" }

// Accepts tells whether the server accepts VPN connections (Remote Access, or
// the center of a Site-to-site VPN): it needs users, and a name on the
// Internet.
func (c easyChoice) Accepts() bool { return c.Remote || c.Center() }

// word is the type as the audit event writes it: remote, center, edge,
// remote+center or remote+edge.
func (c easyChoice) word() string {
	var parts []string
	if c.Remote {
		parts = append(parts, "remote")
	}
	if c.Site != "" {
		parts = append(parts, c.Site)
	}
	return strings.Join(parts, "+")
}

// query is the choice as the URL of the tasks carries it.
func (c easyChoice) query() url.Values {
	q := url.Values{"hub": {c.Hub}}
	if c.Remote {
		q.Set("remote", "1")
	}
	if c.Site != "" {
		q.Set("site", c.Site)
	}
	return q
}

// TasksURL is the page of the tasks of the choice.
func (c easyChoice) TasksURL() string { return easySetupTasksPath + "?" + c.query().Encode() }

// easyFields are the fields of the form of Easy Setup, which its confirmation
// sends again as they were.
var easyFields = []string{"remote", "site", "role", "hub"}

// parseEasyForm reads the form into the choice and the catalog keys of what is
// wrong, by field. ok is false for a value the page cannot have sent.
func parseEasyForm(form map[string]string) (c easyChoice, errs map[string]string, ok bool) {
	errs = map[string]string{}
	for _, f := range []string{"remote", "site"} {
		if v := form[f]; v != "" && v != "1" {
			return c, errs, false
		}
	}
	switch form["role"] {
	case "", "center", "edge":
	default:
		return c, errs, false
	}
	c.Remote, c.Hub = form["remote"] == "1", form["hub"]
	switch {
	case form["site"] == "1" && form["role"] == "":
		errs["role"] = "easysetup.role_required"
	case form["site"] == "1":
		c.Site = form["role"]
	case !c.Remote:
		errs["type"] = "easysetup.type_required"
	}
	if err := softether.CheckHubName(c.Hub); err != nil {
		errs["hub"] = hubNameKeys[err]
	}
	return c, errs, true
}

// easyState is what Easy Setup reads of the server before it changes it: the
// role in a cluster, the names of what it would delete, whether the server
// "is new" and whether it can use Local Bridges. On a server that is not a
// Standalone Server only Role is read.
type easyState struct {
	Role    rpcapi.ServerType
	Hubs    []string
	L3      []string
	Bridges []rpcapi.LocalBridge
	// New is SmSetupIsNew of the VPN Server Manager.
	New bool
	// BridgeKnown tells whether GetBridgeSupport answered, BridgeSupported what
	// it said: without Local Bridges Easy Setup turns SecureNAT on.
	BridgeKnown, BridgeSupported bool
}

// Standalone tells whether the server is a Standalone Server: Easy Setup is
// for no other.
func (st easyState) Standalone() bool { return st.Role == rpcapi.ServerTypeStandalone }

// SecureNAT tells whether Easy Setup turns SecureNAT on in the new Virtual
// Hub: the server is known not to be able to use Local Bridges.
func (st easyState) SecureNAT() bool { return st.BridgeKnown && !st.BridgeSupported }

// Empty tells whether the server has nothing Easy Setup would delete.
func (st easyState) Empty() bool { return len(st.Hubs)+len(st.L3)+len(st.Bridges) == 0 }

// easyObjects reads the names of what Easy Setup deletes: the Virtual Layer
// 3 Switches, the Virtual Hubs and the Local Bridges (none on a server that
// cannot use them, which answers 84). On failure it returns the method that
// failed. The caller holds an RPC gate mode.
func (s *Server) easyObjects(ctx context.Context, cred rpc.Credential, st *easyState) (string, error) {
	st.Hubs, st.L3, st.Bridges = nil, nil, nil
	hubs, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		return "EnumHub", err
	}
	for _, h := range hubs.HubList {
		st.Hubs = append(st.Hubs, h.HubName)
	}
	l3, err := s.d.API.EnumL3Switch(ctx, cred)
	if err != nil {
		return "EnumL3Switch", err
	}
	for _, sw := range l3.L3SWList {
		st.L3 = append(st.L3, sw.Name)
	}
	bridges, err := s.d.API.EnumLocalBridge(ctx, cred)
	if err != nil && !isBridgesUnsupported(err) {
		return "EnumLocalBridge", err
	}
	st.Bridges = bridges.LocalBridgeList
	return "", nil
}

// easyServerNew reads the objects of the server into st and decides whether
// the server "is new", as SmSetupIsNew of the VPN Server Manager does for a
// Standalone Server: no Local Bridge, no Virtual Layer 3 Switch, and no
// Virtual Hub or the one called DEFAULT as the server made it (easyHubNew).
// On failure it returns the method that failed: the VPN Server Manager takes
// a failed read for "not new" (but those of the Local Bridges and of the
// Virtual Hubs, which it ignores), the callers here for "not known". The
// caller holds an RPC gate mode.
func (s *Server) easyServerNew(ctx context.Context, cred rpc.Credential, st *easyState) (string, error) {
	st.New = false
	if method, err := s.easyObjects(ctx, cred, st); err != nil {
		return method, err
	}
	if len(st.L3) > 0 || len(st.Bridges) > 0 || len(st.Hubs) > 1 {
		return "", nil
	}
	if len(st.Hubs) == 0 {
		st.New = true
		return "", nil
	}
	if !softether.SameBridgeName(st.Hubs[0], easyNewHub) { // StrCmpi
		return "", nil
	}
	isNew, method, err := s.easyHubNew(ctx, cred, st.Hubs[0])
	st.New = isNew && err == nil
	return method, err
}

// easyHubNew reports whether the Virtual Hub hub is as the server made it,
// with the checks of SmSetupIsNew in its order: no session, Access List
// entry, user, group, MAC or IP address table entry, no SecureNAT; no Cascade
// Connection; no trusted CA certificate; no revoked certificate; no RADIUS
// server; listed (NoEnum off), without a limit of sessions and online; an
// empty Source IP Address Limit List; every Admin Option 0. It stops at the
// first that fails. On failure it returns the method that failed. The caller
// holds an RPC gate mode.
func (s *Server) easyHubNew(ctx context.Context, cred rpc.Credential, hub string) (bool, string, error) {
	st, err := s.d.API.GetHubStatus(ctx, cred, rpcapi.HubStatus{HubName: hub})
	if err != nil {
		return false, "GetHubStatus", err
	}
	if st.NumSessions != 0 || st.NumAccessLists != 0 || st.NumUsers != 0 || st.NumGroups != 0 ||
		st.NumMacTables != 0 || st.NumIpTables != 0 || st.SecureNATEnabled {
		return false, "", nil
	}
	links, err := s.d.API.EnumLink(ctx, cred, rpcapi.EnumLink{HubName: hub})
	if err != nil {
		return false, "EnumLink", err
	}
	if len(links.LinkList) != 0 {
		return false, "", nil
	}
	cas, err := s.d.API.EnumCa(ctx, cred, rpcapi.HubEnumCA{HubName: hub})
	if err != nil {
		return false, "EnumCa", err
	}
	if len(cas.CAList) != 0 {
		return false, "", nil
	}
	crls, err := s.d.API.EnumCrl(ctx, cred, rpcapi.EnumCrl{HubName: hub})
	if err != nil {
		return false, "EnumCrl", err
	}
	if len(crls.CRLList) != 0 {
		return false, "", nil
	}
	radius, err := s.d.API.GetHubRadius(ctx, cred, rpcapi.Radius{HubName: hub})
	if err != nil {
		return false, "GetHubRadius", err
	}
	if radius.RadiusServerName != "" {
		return false, "", nil
	}
	h, err := s.d.API.GetHub(ctx, cred, rpcapi.CreateHub{HubName: hub})
	if err != nil {
		return false, "GetHub", err
	}
	if h.NoEnum || h.MaxSession != 0 || !h.Online {
		return false, "", nil
	}
	acs, err := s.d.API.GetAcList(ctx, cred, rpcapi.AcList{HubName: hub})
	if err != nil {
		return false, "GetAcList", err
	}
	if len(acs.ACList) != 0 {
		return false, "", nil
	}
	_, opts, err := s.readHubOpts(ctx, cred, hub)
	if err != nil {
		return false, "GetHubAdminOptions", err
	}
	for _, o := range opts {
		if o.Value != 0 {
			return false, "", nil
		}
	}
	return true, "", nil
}

// readEasyState reads everything Easy Setup needs of the server. On failure
// it returns the method that failed. GetBridgeSupport is the one read that
// may fail: the support is then not known. The caller holds an RPC gate mode.
func (s *Server) readEasyState(ctx context.Context, cred rpc.Credential) (easyState, string, error) {
	var st easyState
	farm, err := s.farmSetting(ctx, cred)
	if err != nil {
		return st, "GetFarmSetting", err
	}
	if st.Role = farm.ServerType; !st.Standalone() {
		return st, "", nil
	}
	if method, err := s.easyServerNew(ctx, cred, &st); err != nil {
		return st, method, err
	}
	if sup, err := s.d.API.GetBridgeSupport(ctx, cred); err == nil {
		st.BridgeKnown, st.BridgeSupported = true, sup.IsBridgeSupportedOs
	} else {
		s.d.Audit.Slog().Debug("Local Bridge support not read", "method", "GetBridgeSupport", "err", err.Error())
	}
	return st, "", nil
}

// loadEasyState is readEasyState under one RPC gate hold. When it returns
// false it has answered the request.
func (s *Server) loadEasyState(w http.ResponseWriter, r *http.Request, sess *Session) (easyState, bool) {
	var st easyState
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		st, method, err = s.readEasyState(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return st, false
	}
	return st, true
}

// easySetupOffer tells whether the dashboard offers Easy Setup: the server is
// a Standalone Server (role, already read) and "is new", read now. A read
// that fails offers nothing, and is no failure of the dashboard.
func (s *Server) easySetupOffer(r *http.Request, sess *Session, role rpcapi.ServerType) bool {
	if role != rpcapi.ServerTypeStandalone {
		return false
	}
	var st easyState
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.easyServerNew(ctx, sess.Cred, &st)
		return err
	})
	if err != nil {
		s.observe(gen, err)
		s.d.Audit.Slog().Debug("whether the server is new not read", "method", method, "err", err.Error())
		return false
	}
	return st.New
}

// easySetupData is the model of the page of Easy Setup. Input is what the
// form shows, by field name; Errors what is wrong, translated.
type easySetupData struct {
	State         easyState
	Input, Errors map[string]string
}

// Is reports whether the field name shows v.
func (d easySetupData) Is(name, v string) bool { return d.Input[name] == v }

// easySetupPage is the page of Easy Setup: the form, or why there is none on
// a server that is part of a cluster.
func (s *Server) easySetupPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	st, ok := s.loadEasyState(w, r, sess)
	if !ok {
		return
	}
	s.rnd.Page(w, r, "easysetup", easySetupData{State: st, Input: map[string]string{"hub": easyDefaultHub}})
}

// easyForm reads the fields of the form of Easy Setup; ok is false when one
// is repeated.
func easyForm(form url.Values) (map[string]string, bool) {
	out := map[string]string{}
	for _, f := range easyFields {
		v, ok := formValue(form, f)
		if !ok {
			return nil, false
		}
		out[f] = v
	}
	return out, true
}

// easySetupPost reads the form of Easy Setup: what is wrong shows the form
// again; a valid choice asks for its confirmation, on a page that lists what
// will be deleted. Nothing is sent to the server.
func (s *Server) easySetupPost(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", easySetupPath) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	form, ok := easyForm(r.PostForm)
	if !ok {
		bad()
		return
	}
	choice, errKeys, ok := parseEasyForm(form)
	if !ok {
		bad()
		return
	}
	st, ok := s.loadEasyState(w, r, sess)
	if !ok {
		return
	}
	if !st.Standalone() {
		s.rnd.PageStatus(w, r, http.StatusConflict, "easysetup", easySetupData{State: st})
		return
	}
	if len(errKeys) > 0 {
		d := easySetupData{State: st, Input: map[string]string{}, Errors: map[string]string{}}
		for f, key := range errKeys {
			d.Errors[f] = s.text(r, key)
		}
		for _, f := range easyFields {
			if len(form[f]) <= maxEasyInput {
				d.Input[f] = form[f]
			}
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "easysetup", d)
		return
	}
	s.easyConfirm(w, r, sess, choice, st, http.StatusOK, "")
}

// easyConfirmData is the model of the confirmation of Easy Setup. Token is the
// one-time token of the form; Alert why a confirmation was just refused
// before anything was sent to the server.
type easyConfirmData struct {
	Choice easyChoice
	State  easyState
	Token  string
	Alert  string
}

// shown cuts names to the first easyNamesShown; more is how many are left out.
func shown(names []string) (list []string, more int) {
	if len(names) > easyNamesShown {
		return names[:easyNamesShown], len(names) - easyNamesShown
	}
	return names, 0
}

// HubNames, L3Names and BridgeNames are what the confirmation lists of each
// kind, and how many more there are.
func (d easyConfirmData) HubNames() []string { l, _ := shown(d.State.Hubs); return l }
func (d easyConfirmData) HubsMore() int      { _, n := shown(d.State.Hubs); return n }
func (d easyConfirmData) L3Names() []string  { l, _ := shown(d.State.L3); return l }
func (d easyConfirmData) L3More() int        { _, n := shown(d.State.L3); return n }
func (d easyConfirmData) BridgesMore() int   { return max(len(d.State.Bridges)-easyNamesShown, 0) }
func (d easyConfirmData) BridgeNames() []rpcapi.LocalBridge {
	return d.State.Bridges[:min(len(d.State.Bridges), easyNamesShown)]
}

// easyConfirm shows the confirmation of the choice on the server whose state
// is st, with a new one-time token. alert is the catalog key of why a
// confirmation was just refused, with its status.
func (s *Server) easyConfirm(w http.ResponseWriter, r *http.Request, sess *Session, c easyChoice, st easyState, status int, alert string) {
	d := easyConfirmData{Choice: c, State: st, Token: s.once.Issue(sess.ID)}
	if alert != "" {
		d.Alert = s.text(r, alert)
	}
	s.rnd.PageStatus(w, r, status, "easysetup_confirm", d)
}

// easyOutcome is the outcome of a confirmed Easy Setup, as the audit event
// records it.
type easyOutcome string

const (
	// easyDone: everything was deleted, the Virtual Hub was created and the
	// server, read again, has that Virtual Hub and nothing else.
	easyDone easyOutcome = "done"
	// easyUnverified: every call went through, but the server could not be
	// read again, or has something else too.
	easyUnverified easyOutcome = "unverified"
	// easyStopped: the server refused a call; Easy Setup stopped there.
	easyStopped easyOutcome = "stopped"
	// easyUncertain: the outcome of a call is not known; Easy Setup stopped
	// there, and repeated nothing.
	easyUncertain easyOutcome = "uncertain"
)

// easyResult is what applyEasySetup did.
type easyResult struct {
	// Outcome is "" when nothing was attempted: a read failed (Method), the
	// server is not a Standalone Server (State), or the confirmation lacks
	// something (NeedAck, NeedBackup, Stale, Unreadable).
	Outcome                                easyOutcome
	NeedAck, NeedBackup, Stale, Unreadable bool
	// Method is the read that failed, or the call Easy Setup stopped at.
	Method string
	// Code is the SoftEther error of the call Easy Setup stopped at, 0 when
	// the server did not answer with one.
	Code int
	// State is the server before Easy Setup.
	State easyState
	// L3Deleted, HubsDeleted and BridgesDeleted are how many objects of each
	// kind are gone; Created whether the Virtual Hub was created.
	L3Deleted, HubsDeleted, BridgesDeleted int
	Created                                bool
	// SecureNAT is "on" when Easy Setup turned SecureNAT on in the new Virtual
	// Hub, "failed" when it tried and could not, "" when it had not to.
	SecureNAT string
	// After is the server read again at the end, AfterKnown whether it was.
	After      easyState
	AfterKnown bool
	// Closed is how many sessions of Virtual Hub Administrators were closed.
	Closed int
}

// detail is the audit detail of the result: the type chosen, how many objects
// of each kind were deleted out of those the server had, whether the Virtual
// Hub was created and what became of SecureNAT. Counts and words of a closed
// set only.
func (res easyResult) detail(c easyChoice) string {
	d := fmt.Sprintf("type=%s l3=%d/%d hubs=%d/%d bridges=%d/%d created=%t",
		c.word(), res.L3Deleted, len(res.State.L3), res.HubsDeleted, len(res.State.Hubs), res.BridgesDeleted, len(res.State.Bridges), res.Created)
	if res.SecureNAT != "" {
		d += " securenat=" + res.SecureNAT
	}
	return d
}

// easySetupApply confirms Easy Setup: the form carries the choice again and
// its one-time token, the acknowledgement of what is deleted and, on a server
// that is not new, the session must have downloaded the configuration. Then
// applyEasySetup, the audit event, and the tasks of the choice, or a page
// that says where Easy Setup stopped.
func (s *Server) easySetupApply(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", easySetupPath) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	form, ok := easyForm(r.PostForm)
	token, ok2 := formValue(r.PostForm, "once")
	ack, ok3 := formValue(r.PostForm, "ack")
	if !ok || !ok2 || !ok3 || token == "" || (ack != "" && ack != "1") {
		bad()
		return
	}
	choice, errKeys, ok := parseEasyForm(form)
	if !ok || len(errKeys) > 0 { // the confirmation sends a choice that passed
		bad()
		return
	}
	// The token is spent with the locks held, for the whole apply: a second
	// confirmation (double click, another tab) waits for the first, then finds
	// its token spent. The order of the locks is the one of the pages of the
	// Virtual Hubs: the Hub, the Local Bridges, the Virtual Layer 3 Switches.
	for _, key := range []string{"server-config", hubLock(choice.Hub), bridgesLock, l3Lock} {
		defer s.objects.Lock(key)()
	}
	if !s.once.Use(sess.ID, token) {
		s.errorText(w, r, http.StatusConflict, "easysetup.pending_none", easySetupPath)
		return
	}
	s.extendWriteDeadline(w, easyApplyDeadline)
	res, err := s.applyEasySetup(r, sess, choice, ack == "1")
	if res.Outcome == "" {
		switch {
		case err != nil:
			gen := uint64(0)
			var ce *rpcCallError
			if errors.As(err, &ce) {
				gen, err = ce.generation, ce.err
			}
			s.readFailed(w, r, sess, res.Method, gen, err)
		case !res.State.Standalone():
			s.rnd.PageStatus(w, r, http.StatusConflict, "easysetup", easySetupData{State: res.State})
		case res.NeedAck:
			s.easyConfirm(w, r, sess, choice, res.State, http.StatusConflict, "easysetup.need_ack")
		case res.NeedBackup:
			s.easyConfirm(w, r, sess, choice, res.State, http.StatusConflict, "easysetup.need_backup")
		case res.Stale:
			s.easyConfirm(w, r, sess, choice, res.State, http.StatusConflict, "easysetup.backup_stale")
		default: // Unreadable
			s.errorText(w, r, http.StatusBadGateway, "easysetup.config_unreadable", easySetupPath)
		}
		return
	}
	s.audit(r, audit.Event{Action: "easy_setup_applied", Role: roleServerAdmin, Hub: choice.Hub, Method: res.Method, Detail: res.detail(choice), Result: string(res.Outcome)})
	if errors.Is(err, rpc.ErrUnauthorized) {
		// The server refuses the password of the session: it ends, as on any
		// other page.
		s.failRPC(w, r, sess, res.Method, err)
		return
	}
	if res.Outcome == easyDone {
		notice := "easysetup.done"
		if res.SecureNAT == "failed" {
			notice = "easysetup.done_no_securenat"
		}
		s.redirect(w, r, withNotice(choice.TasksURL(), notice))
		return
	}
	status := http.StatusBadGateway
	if res.Outcome == easyUnverified {
		status = http.StatusOK
	}
	d := easyResultData{Choice: choice, Result: res}
	if res.Code != 0 {
		d.Detail = softetherErrorText(Negotiate(r), res.Code)
	}
	s.rnd.PageStatus(w, r, status, "easysetup_result", d)
}

// easyResultData is the model of the page of an Easy Setup that did not end
// as asked: where it stopped, what it deleted and what the server has now.
// Detail is SoftEther's text for the error of the call it stopped at.
type easyResultData struct {
	Choice easyChoice
	Result easyResult
	Detail string
}

// HubsNow, L3Now and BridgesNow are what the server, read again, has now of
// each kind, cut to easyNamesShown; HubsMore, L3More and BridgesMore how many
// are left out.
func (d easyResultData) HubsNow() []string { l, _ := shown(d.Result.After.Hubs); return l }
func (d easyResultData) HubsMore() int     { _, n := shown(d.Result.After.Hubs); return n }
func (d easyResultData) L3Now() []string   { l, _ := shown(d.Result.After.L3); return l }
func (d easyResultData) L3More() int       { _, n := shown(d.Result.After.L3); return n }
func (d easyResultData) BridgesMore() int {
	return max(len(d.Result.After.Bridges)-easyNamesShown, 0)
}
func (d easyResultData) BridgesNow() []rpcapi.LocalBridge {
	return d.Result.After.Bridges[:min(len(d.Result.After.Bridges), easyNamesShown)]
}

// applyEasySetup does what SmSetupInit of the VPN Server Manager does, in its
// order, under one hold of the RPC gate and detached from the browser: it
// reads the server again (and, when the server is not new, wants the
// acknowledgement and that the copy of the configuration the session
// downloaded is of the configuration of the server now); deletes every
// Virtual Layer 3 Switch, every Virtual Hub and every Local Bridge (the
// server leaves those of a deleted Virtual Hub behind); creates the Virtual
// Hub, online, without an administrator password; turns SecureNAT on in it
// when the server cannot use Local Bridges, as the Easy Setup Tasks of the
// VPN Server Manager do; asks the server to save; reads the objects again.
//
// It stops at the first call the server refuses, or whose outcome is not
// known, and repeats nothing: there is no way back but the downloaded
// configuration. An object that is gone already counts as deleted. The VPN
// Server Manager goes on to create the Virtual Hub when a Local Bridge is not
// deleted; here that stops the run too.
//
// The error is that of a read that failed with nothing written (Outcome ""),
// or of the call Easy Setup stopped at.
//
// The caller holds the "server-config" lock and those of the Hub, of the
// Local Bridges and of the Virtual Layer 3 Switches.
func (s *Server) applyEasySetup(r *http.Request, sess *Session, c easyChoice, ack bool) (easyResult, error) {
	var res easyResult
	cred := sess.Cred
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), easyApplyDeadline)
	defer cancel()
	started := s.d.Now()
	var stopErr error
	gen, err := s.withRPC(ctx, func(ctx context.Context) error {
		var err error
		if res.State, res.Method, err = s.readEasyState(ctx, cred); err != nil {
			return err
		}
		st := res.State
		if !st.Standalone() {
			return nil
		}
		// A server with nothing to lose needs no copy; any other is wiped only
		// by who said so and holds the configuration it has now.
		if !st.New {
			if !ack {
				res.NeedAck = true
				return nil
			}
			rev, ok := s.backups.Revision(sess.ID)
			if !ok {
				res.NeedBackup = true
				return nil
			}
			cur, err := s.d.API.GetConfig(ctx, cred)
			if err != nil {
				res.Method = "GetConfig"
				return err
			}
			switch summary, ok := configSummary(cur.FileData); {
			case !ok:
				res.Unreadable = true
				return nil
			case summary.Revision != rev:
				res.Stale = true
				return nil
			}
		}

		wrote := false
		// call sends one write, never repeated. gone tells the answer of an
		// object that is not there anymore, which is as good as deleted.
		call := func(method string, gone func(error) bool, do func(context.Context) error) bool {
			outcome, err := s.execWriteLocked(ctx, do)
			switch {
			case outcome == WriteOK:
				wrote = true
				return true
			case outcome == WriteRefused && gone != nil && gone(err):
				return true
			}
			res.Method, stopErr = method, err
			res.Outcome = easyStopped
			if outcome == WriteUncertain {
				res.Outcome, wrote = easyUncertain, true
			}
			var api *rpc.APIError
			if errors.As(err, &api) {
				res.Code = api.Code
			}
			return false
		}
		run := func() {
			for _, name := range st.L3 {
				if !call("DelL3Switch", isL3NotFound, func(ctx context.Context) error {
					_, err := s.d.API.DelL3Switch(ctx, cred, rpcapi.L3Sw{Name: name})
					return err
				}) {
					return
				}
				res.L3Deleted++
			}
			for _, name := range st.Hubs {
				if !call("DeleteHub", isHubNotFound, func(ctx context.Context) error {
					_, err := s.d.API.DeleteHub(ctx, cred, rpcapi.DeleteHub{HubName: name})
					return err
				}) {
					return
				}
				res.HubsDeleted++
			}
			for _, b := range st.Bridges {
				in := rpcapi.LocalBridge{HubNameLB: b.HubNameLB, DeviceName: b.DeviceName, TapMode: b.TapMode}
				if !call("DeleteLocalBridge", isBridgeNotFound, func(ctx context.Context) error {
					_, err := s.d.API.DeleteLocalBridge(ctx, cred, in)
					return err
				}) {
					return
				}
				res.BridgesDeleted++
			}
			if !call("CreateHub", nil, func(ctx context.Context) error {
				// No administrator password, as the VPN Server Manager creates
				// it. The reply echoes the request: it is not kept.
				_, err := s.d.API.CreateHub(ctx, cred, rpcapi.CreateHub{HubName: c.Hub, Online: true, HubType: rpcapi.HubTypeStandalone})
				return err
			}) {
				return
			}
			res.Created, res.Method = true, "CreateHub"
			if st.SecureNAT() {
				res.SecureNAT = "on"
				// A SecureNAT that does not start stops nothing: the tasks say
				// that it is off, and lead to its page.
				if outcome, _ := s.execWriteLocked(ctx, func(ctx context.Context) error {
					_, err := s.d.API.EnableSecureNAT(ctx, cred, rpcapi.Hub{HubName: c.Hub})
					return err
				}); outcome != WriteOK {
					res.SecureNAT = "failed"
				}
			}
		}
		run()
		if wrote {
			s.flushConfig(ctx, writeReq{R: r, Cred: cred, Method: "CreateHub"})
		}
		// What the server has now: it tells done from unverified, and what is
		// left when the run stopped.
		if method, err := s.easyObjects(ctx, cred, &res.After); err == nil {
			res.AfterKnown = true
		} else {
			s.d.Audit.Slog().Warn("easy setup: the server could not be read again", "method", method, "err", err.Error())
		}
		if res.Outcome == "" {
			res.Outcome = easyUnverified
			a := res.After
			if res.AfterKnown && len(a.L3) == 0 && len(a.Bridges) == 0 && len(a.Hubs) == 1 && strings.EqualFold(a.Hubs[0], c.Hub) {
				res.Outcome = easyDone
			}
		}
		return nil
	})
	if res.Outcome == "" {
		return res, callError(gen, err)
	}
	// The Virtual Hubs are gone: the sessions of their administrators end
	// here, not at their next request.
	if res.HubsDeleted > 0 {
		res.Closed = s.d.Sessions.DestroyHubAdmins()
		s.sweepSessions()
	}
	s.d.Audit.Slog().Info("easy setup", "outcome", string(res.Outcome), "ms", s.d.Now().Sub(started).Milliseconds(),
		"hub", c.Hub, "hubs_deleted", strings.Join(res.State.Hubs[:res.HubsDeleted], ","),
		"l3_deleted", res.L3Deleted, "bridges_deleted", res.BridgesDeleted, "sessions_closed", res.Closed)
	return res, stopErr
}

// isBridgeNotFound reports whether err is the answer of DeleteLocalBridge for
// a Local Bridge that is not there.
func isBridgeNotFound(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == errBridgeNotFound
}
