// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Clustering page of the server (the "Clustering Configuration" and
// "Clustering Status" buttons of the VPN Server Manager) and its first tab,
// Clustering Configuration: the role of the server in a cluster, read with
// GetFarmSetting and changed with SetFarmSetting, which restarts the VPN
// Server (design "Tappa 7b: cluster", 5.1). The change is confirmed on a
// page that says what it loses, needs a downloaded copy of the configuration
// first, and is checked on the server that comes back.
//
// The password of the Cluster Controller is write-only: the server never
// returns it, and the panel keeps it only in memory, between the form and
// its confirmation (clusterPendingStore). It is in no page, URL, log or audit
// event.

const (
	// clusterPath is the Clustering Configuration tab, clusterStatusPath the
	// Clustering Status one.
	clusterPath       = "/server/cluster"
	clusterStatusPath = clusterPath + "/status"
	// clusterMemberPath is the page of one member of the cluster.
	clusterMemberPath = clusterPath + "/member"
	// clusterCap is the capability of a server that can be part of a cluster;
	// the Bridge edition lacks it.
	clusterCap = "b_support_cluster"
	// maxPublicPorts is MAX_PUBLIC_PORT_NUM: SiSetServerType ignores, without
	// an error, a member with more public ports.
	maxPublicPorts = 128
	// clusterDefaultWeight is FARM_DEFAULT_WEIGHT, the Performance Standard
	// Ratio the form proposes.
	clusterDefaultWeight = 100
	// maxClusterHost is the longest name of the controller (MAX_HOST_NAME_LEN)
	// and maxClusterPassword the longest password the form takes.
	maxClusterHost     = 255
	maxClusterPassword = 255
	// maxClusterInput caps what the form shows again of a field.
	maxClusterInput = 1024
	// clusterApplyDeadline is how long the response of a confirmed change may
	// take: the reads, the write, the wait for the restart and the check.
	clusterApplyDeadline = restoreDeadline + 60*time.Second
)

// clusterTabs are the tabs of the Clustering page.
func clusterTabs() []Tab {
	return []Tab{
		{Path: clusterPath, Key: "cluster.tab_config"},
		{Path: clusterStatusPath, Key: "cluster.tab_status"},
	}
}

// clusterNotices are the notices the Clustering Configuration tab shows, by
// catalog key; the value tells whether the notice warns.
var clusterNotices = map[string]bool{
	"cluster.unchanged":           false,
	"cluster.outcome.done":        false,
	"cluster.outcome.not_applied": true,
	"cluster.outcome.unverified":  true,
	"cluster.cancelled":           false,
}

// roleWord is the word of the forms and of the audit for the role t, "" for
// a role the panel does not know.
func roleWord(t rpcapi.ServerType) string {
	switch t {
	case rpcapi.ServerTypeStandalone:
		return "standalone"
	case rpcapi.ServerTypeFarmController:
		return "controller"
	case rpcapi.ServerTypeFarmMember:
		return "member"
	}
	return ""
}

// ClusterRole is the name of the role t, as the VPN Server Manager spells it;
// a role the panel does not know is shown with its number.
func (v View) ClusterRole(t rpcapi.ServerType) string {
	if w := roleWord(t); w != "" {
		return v.T("cluster.role_" + w)
	}
	return v.T("cluster.role_other", uint32(t))
}

// serverRole is the role the server last answered to GetFarmSetting, kept for
// the one page that cannot ask: the login form, which tells a Virtual Hub
// Administrator refused by a Cluster Member why. It is unknown until a server
// administrator's page has read it.
type serverRole struct{ v atomic.Uint32 } // 0 unknown, else the role + 1

func (r *serverRole) set(t rpcapi.ServerType) { r.v.Store(uint32(t) + 1) }

// member reports whether the server is known to be a Cluster Member.
func (r *serverRole) member() bool { return r.v.Load() == uint32(rpcapi.ServerTypeFarmMember)+1 }

// clustered reports whether the server is known to be part of a cluster, as
// its controller or as a member.
func (r *serverRole) clustered() bool {
	v := r.v.Load()
	return v != 0 && v != uint32(rpcapi.ServerTypeStandalone)+1
}

// farmSetting is GetFarmSetting, whose role the panel remembers (serverRole).
// It is one call, for withRPC or exclusiveRPC.
func (s *Server) farmSetting(ctx context.Context, cred rpc.Credential) (rpcapi.Farm, error) {
	farm, err := s.d.API.GetFarmSetting(ctx, cred)
	if err == nil {
		s.role.set(farm.ServerType)
	}
	return farm, err
}

// clusterChange is a change of the clustering configuration that passed the
// checks of the form and waits for its confirmation. Token names it in the
// confirmation form; Farm is what SetFarmSetting will be sent, with the
// password of the controller; From is the role the server had.
type clusterChange struct {
	Token   string
	Farm    rpcapi.Farm
	From    rpcapi.ServerType
	Created time.Time
}

// clusterPendingStore holds the change awaiting confirmation of each session,
// at most one, for pendingTTL. It lives in memory only: the change holds a
// password, which goes with its session, and at a restart of the daemon.
type clusterPendingStore struct {
	now func() time.Time

	mu        sync.Mutex
	bySession map[string]clusterChange
}

func newClusterPendingStore(now func() time.Time) *clusterPendingStore {
	return &clusterPendingStore{now: now, bySession: map[string]clusterChange{}}
}

func (c clusterChange) expired(now time.Time) bool { return !now.Before(c.Created.Add(pendingTTL)) }

// Put makes c the change awaiting confirmation of the session, in place of
// any other, and drops the expired ones of every session.
func (s *clusterPendingStore) Put(sessID string, c clusterChange) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, q := range s.bySession {
		if q.expired(now) {
			delete(s.bySession, id)
		}
	}
	c.Farm.Ports = slices.Clone(c.Farm.Ports)
	s.bySession[sessID] = c
}

// Get returns the change awaiting confirmation of the session; an expired one
// is dropped and is not there.
func (s *clusterPendingStore) Get(sessID string) (clusterChange, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.bySession[sessID]
	if !ok {
		return clusterChange{}, false
	}
	if c.expired(s.now()) {
		delete(s.bySession, sessID)
		return clusterChange{}, false
	}
	return c, true
}

// Drop forgets the change awaiting confirmation of the session, if any.
func (s *clusterPendingStore) Drop(sessID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.bySession, sessID)
}

// Sweep drops the expired changes and those of the sessions live does not
// report as live. live is called with the store's lock held.
func (s *clusterPendingStore) Sweep(live func(sessID string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, c := range s.bySession {
		if c.expired(now) || !live(id) {
			delete(s.bySession, id)
		}
	}
}

// clusterData is the model of the Clustering Configuration tab. Farm is the
// configuration of the server now; Supported tells whether the server can be
// part of a cluster at all. Input is what the form shows, by field name: the
// configuration of the server, or what was typed when the form is shown
// again. It never holds the password.
type clusterData struct {
	Tabs          []Tab
	Farm          rpcapi.Farm
	Supported     bool
	Input, Errors map[string]string
	Notice        string
	NoticeWarn    bool
}

// Value is what the field name shows.
func (d clusterData) Value(name string) string { return d.Input[name] }

// Is reports whether the field name shows v.
func (d clusterData) Is(name, v string) bool { return d.Input[name] == v }

// ErrIn reports whether one of the fields has an error: a group of fields
// with one never hides.
func (d clusterData) ErrIn(names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return d.Errors[n] != "" })
}

// Member reports whether the server is a Cluster Member now: its form asks
// for the password only to change it.
func (d clusterData) Member() bool { return d.Farm.ServerType == rpcapi.ServerTypeFarmMember }

// portList writes ports as the form takes them: separated by commas.
func portList(ports []uint32) string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.FormatUint(uint64(p), 10)
	}
	return strings.Join(out, ", ")
}

// clusterInput is the form filled with the configuration farm.
func clusterInput(farm rpcapi.Farm) map[string]string {
	in := map[string]string{"role": roleWord(farm.ServerType), "weight": strconv.FormatUint(uint64(farm.Weight), 10)}
	if farm.Weight == 0 {
		in["weight"] = strconv.Itoa(clusterDefaultWeight)
	}
	if farm.ControllerOnly && farm.ServerType == rpcapi.ServerTypeFarmController {
		in["controller_only"] = "1"
	}
	if farm.ServerType == rpcapi.ServerTypeFarmMember {
		// The server says "none" with the unspecified address: an empty field.
		in["public_ip"], in["ports"] = sessionIP(farm.PublicIp), portList(farm.Ports)
		in["controller_host"] = farm.ControllerName
		in["controller_port"] = strconv.FormatUint(uint64(farm.ControllerPort), 10)
	}
	return in
}

// readCluster reads the clustering configuration and whether the server
// supports clustering. On failure it returns the method that failed. The
// caller holds an RPC gate mode.
func (s *Server) readCluster(ctx context.Context, cred rpc.Credential) (farm rpcapi.Farm, supported bool, method string, err error) {
	if farm, err = s.farmSetting(ctx, cred); err != nil {
		return farm, false, "GetFarmSetting", err
	}
	caps, err := s.d.API.GetCaps(ctx, cred)
	if err != nil {
		return farm, false, "GetCaps", err
	}
	return farm, capsBool(caps, clusterCap), "", nil
}

// loadCluster reads the model of the tab. When it returns false it has
// answered the request.
func (s *Server) loadCluster(w http.ResponseWriter, r *http.Request, sess *Session) (clusterData, bool) {
	d := clusterData{Tabs: clusterTabs()}
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		d.Farm, d.Supported, method, err = s.readCluster(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return d, false
	}
	d.Input = clusterInput(d.Farm)
	return d, true
}

// clusterPage is the Clustering Configuration tab.
func (s *Server) clusterPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, ok := s.loadCluster(w, r, sess)
	if !ok {
		return
	}
	d.Notice, d.NoticeWarn = s.queryNotice(r, clusterNotices)
	s.rnd.Page(w, r, "cluster", d)
}

// clusterFields are the fields of the form, the password last: every one is
// sent, whatever the role chosen, and those of another role are not read.
var clusterFields = []string{"role", "controller_only", "weight", "public_ip", "ports", "controller_host", "controller_port", "password"}

// parsePublicPorts reads the Public Port List: numbers from 1 to 65535
// separated by commas or spaces, none repeated, maxPublicPorts at most, as
// the VPN Server Manager takes it (StrToPortList). The catalog key says what
// is wrong, "" when nothing is.
func parsePublicPorts(raw string) ([]uint32, string) {
	tokens := strings.FieldsFunc(raw, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' })
	if len(tokens) == 0 {
		return nil, "cluster.ports_empty"
	}
	ports := make([]uint32, 0, len(tokens))
	for _, t := range tokens {
		n, ok := cascadePort(t)
		switch {
		case !ok:
			return nil, "cluster.ports_bad"
		case slices.Contains(ports, n):
			return nil, "cluster.ports_repeated"
		}
		ports = append(ports, n)
	}
	if len(ports) > maxPublicPorts {
		return nil, "cluster.ports_many"
	}
	return ports, ""
}

// parseClusterForm reads the form into the configuration SetFarmSetting is
// sent and the catalog keys of what is wrong, by field. Only the fields of
// the role chosen are read. wasMember tells that the server is a Cluster
// Member already: it has a password, and an empty one keeps it. ok is false
// for a role that is not one of the three: the form was not made by the page.
func parseClusterForm(form map[string]string, wasMember bool) (farm rpcapi.Farm, errs map[string]string, ok bool) {
	errs = map[string]string{}
	switch form["role"] {
	case "standalone":
		return rpcapi.Farm{ServerType: rpcapi.ServerTypeStandalone}, errs, true
	case "controller":
		farm.ServerType = rpcapi.ServerTypeFarmController
		farm.ControllerOnly = form["controller_only"] == "1"
	case "member":
		farm.ServerType = rpcapi.ServerTypeFarmMember
	default:
		return farm, errs, false
	}
	// The server takes 0 as "the default": the form asks for the number.
	if n, valid := digitsUint32(form["weight"]); valid && n >= 1 {
		farm.Weight = n
	} else {
		errs["weight"] = "cluster.weight_bad"
	}
	if farm.ServerType != rpcapi.ServerTypeFarmMember {
		return farm, errs, true
	}

	if ip := strings.TrimSpace(form["public_ip"]); ip != "" {
		// PublicIp is an IPv4 address on the server (a UINT).
		if a, err := netip.ParseAddr(ip); err != nil || !a.Is4() {
			errs["public_ip"] = "cluster.public_ip_bad"
		} else {
			farm.PublicIp = sessionIP(a.String())
		}
	}
	var key string
	if farm.Ports, key = parsePublicPorts(form["ports"]); key != "" {
		errs["ports"] = key
	}
	farm.NumPort = uint32(len(farm.Ports))
	host := strings.TrimSpace(form["controller_host"])
	switch {
	case host == "":
		errs["controller_host"] = "cluster.controller_host_empty"
	case len(host) > maxClusterHost:
		errs["controller_host"] = "cluster.controller_host_long"
	case cascadeHostKey(host, "") != "":
		errs["controller_host"] = "cluster.controller_host_bad"
	}
	farm.ControllerName = host
	if n, valid := cascadePort(form["controller_port"]); valid {
		farm.ControllerPort = n
	} else {
		errs["controller_port"] = "cluster.controller_port_bad"
	}
	switch password := form["password"]; {
	case password == "" && !wasMember:
		errs["password"] = "cluster.password_empty"
	case len(password) > maxClusterPassword:
		errs["password"] = "cluster.password_long"
	case hasControl(password):
		errs["password"] = "cluster.password_bad"
	default:
		farm.MemberPasswordPlaintext = password
	}
	return farm, errs, true
}

// sameFarm reports whether the server whose configuration is got has the
// role and the values of want: for a controller the weight and
// ControllerOnly; for a member the weight, the public ports and address and
// the controller. The password is not compared: no server returns it.
func sameFarm(got, want rpcapi.Farm) bool {
	if got.ServerType != want.ServerType {
		return false
	}
	switch want.ServerType {
	case rpcapi.ServerTypeFarmController:
		return got.Weight == want.Weight && got.ControllerOnly == want.ControllerOnly
	case rpcapi.ServerTypeFarmMember:
		return got.Weight == want.Weight && slices.Equal(got.Ports, want.Ports) &&
			sessionIP(got.PublicIp) == sessionIP(want.PublicIp) &&
			got.ControllerName == want.ControllerName && got.ControllerPort == want.ControllerPort
	}
	return true
}

// clusterPost reads the form of the Clustering Configuration: what is wrong
// shows the form again; a configuration that is the server's already leads
// back with a notice; a change is kept as the session's change awaiting
// confirmation and asks for it, on a page that says what the change loses and
// offers the download of the configuration the confirmation needs. Nothing is
// sent to the server.
func (s *Server) clusterPost(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clusterPath) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	form := map[string]string{}
	for _, f := range clusterFields {
		v, ok := formValue(r.PostForm, f)
		if !ok {
			bad()
			return
		}
		form[f] = v
	}
	if v := form["controller_only"]; v != "" && v != "1" {
		bad()
		return
	}
	d, ok := s.loadCluster(w, r, sess)
	if !ok {
		return
	}
	if !d.Supported {
		s.rnd.PageStatus(w, r, http.StatusConflict, "cluster", d)
		return
	}
	want, errKeys, ok := parseClusterForm(form, d.Member())
	if !ok {
		bad()
		return
	}
	if len(errKeys) > 0 {
		d.Errors = map[string]string{}
		for f, key := range errKeys {
			d.Errors[f] = s.text(r, key)
		}
		// What was typed, but the password: it never goes back to the browser.
		d.Input = map[string]string{}
		for _, f := range clusterFields {
			if f != "password" && len(form[f]) <= maxClusterInput {
				d.Input[f] = form[f]
			}
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "cluster", d)
		return
	}
	// A role that restarts the server for nothing is not sent: SoftEther
	// restarts even for a Standalone Server that stays one.
	if want.MemberPasswordPlaintext == "" && sameFarm(d.Farm, want) {
		s.clusterPending.Drop(sess.ID)
		s.redirect(w, r, withNotice(clusterPath, "cluster.unchanged"))
		return
	}
	c := clusterChange{Token: randomToken(), Farm: want, From: d.Farm.ServerType, Created: s.d.Now()}
	s.clusterPending.Put(sess.ID, c)
	s.clusterConfirm(w, r, c, http.StatusOK, "")
}

// clusterConfirmData is the model of the confirmation of a change. Change is
// the change without its password, of which PasswordTyped only tells whether
// one was typed; NoteKeys are the catalog keys of what the change loses;
// Alert is why a confirmation was refused before anything was sent to the
// server, "" when the page is the answer to the form.
type clusterConfirmData struct {
	Change        clusterChange
	PasswordTyped bool
	NoteKeys      []string
	Alert         string
}

// ToStandalone, ToController and ToMember tell the role the change leads to.
func (d clusterConfirmData) ToStandalone() bool {
	return d.Change.Farm.ServerType == rpcapi.ServerTypeStandalone
}
func (d clusterConfirmData) ToController() bool {
	return d.Change.Farm.ServerType == rpcapi.ServerTypeFarmController
}
func (d clusterConfirmData) ToMember() bool {
	return d.Change.Farm.ServerType == rpcapi.ServerTypeFarmMember
}

// Ports is the Public Port List of the change.
func (d clusterConfirmData) Ports() string { return portList(d.Change.Farm.Ports) }

// clusterConfirm shows the confirmation of the change c, which is the
// session's change awaiting confirmation: what changes, what the role it
// leads to loses, the download of the configuration the confirmation needs.
// alert is the catalog key of why a confirmation was just refused, with its
// status. The password of the change does not reach the page.
func (s *Server) clusterConfirm(w http.ResponseWriter, r *http.Request, c clusterChange, status int, alert string) {
	d := clusterConfirmData{Change: c, PasswordTyped: c.Farm.MemberPasswordPlaintext != "", NoteKeys: clusterConfirmNotes(c)}
	d.Change.Farm.MemberPasswordPlaintext = ""
	if alert != "" {
		d.Alert = s.text(r, alert)
	}
	s.rnd.PageStatus(w, r, status, "cluster_confirm", d)
}

// clusterConfirmNotes are the catalog keys of what the confirmation of the
// change c says the role it leads to loses, as two real servers showed it
// (design, section 8).
func clusterConfirmNotes(c clusterChange) []string {
	var notes []string
	from, to := c.From, c.Farm.ServerType
	switch to {
	case rpcapi.ServerTypeFarmMember:
		if from != to {
			notes = append(notes, "cluster.confirm_member_hubs", "cluster.confirm_member_pages",
				"cluster.confirm_member_admins", "cluster.confirm_member_wireguard")
		}
	case rpcapi.ServerTypeFarmController:
		if from == rpcapi.ServerTypeStandalone {
			notes = append(notes, "cluster.confirm_controller_hubs")
		}
	case rpcapi.ServerTypeStandalone:
		switch from {
		case rpcapi.ServerTypeFarmController:
			notes = append(notes, "cluster.confirm_standalone_from_controller")
		case rpcapi.ServerTypeFarmMember:
			notes = append(notes, "cluster.confirm_standalone_from_member")
		}
	}
	if from == rpcapi.ServerTypeStandalone && to != from {
		notes = append(notes, "cluster.confirm_not_standalone")
	}
	if from == rpcapi.ServerTypeFarmController && to == rpcapi.ServerTypeFarmMember {
		notes = append(notes, "cluster.confirm_leave_controller")
	}
	// A member has no Virtual Hub Administrator to sign out, and the notes of
	// a server that becomes one say it already.
	if from != to && from != rpcapi.ServerTypeFarmMember && to != rpcapi.ServerTypeFarmMember {
		notes = append(notes, "cluster.confirm_hub_admins")
	}
	return notes
}

// clusterOutcome is the outcome of a confirmed change, as the audit event
// records it.
type clusterOutcome string

const (
	// clusterDone: the server came back with the role and the values asked.
	clusterDone clusterOutcome = "done"
	// clusterUnchanged: the server had them already, nothing was sent.
	clusterUnchanged clusterOutcome = "unchanged"
	// clusterNotApplied: the server answered without an error and has
	// another configuration (SiSetServerType leaves in silence).
	clusterNotApplied clusterOutcome = "not_applied"
	// clusterUnverified: the server did not come back in time, or its
	// configuration could not be read again.
	clusterUnverified clusterOutcome = "unverified"
	// clusterFailed: SetFarmSetting was refused, nothing changed.
	clusterFailed clusterOutcome = "failed"
)

// clusterResult is what applyCluster did.
type clusterResult struct {
	// Outcome is "" when nothing was attempted: a read failed (Method), or
	// the downloaded copy is not of the configuration of the server (Stale),
	// or that could not be read (Unreadable).
	Outcome           clusterOutcome
	Method            string
	Stale, Unreadable bool
	// From is the role the server had when the change was applied.
	From rpcapi.ServerType
	// Detail is the SoftEther error of a refused SetFarmSetting.
	Detail string
	// Unauthorized is set when the restarted server refused the password of
	// the session: the outcome is what is known, and the session ends.
	Unauthorized error
	// Closed is how many sessions of Virtual Hub Administrators were closed.
	Closed int
}

// clusterApply confirms the session's change awaiting confirmation: the form
// carries its token, and the session must have downloaded the configuration
// the change replaces. Then applyCluster, the audit event and the page that
// shows the outcome: Clustering Status for a server that became a Cluster
// Member, which shows its connection to the controller.
func (s *Server) clusterApply(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clusterPath)
		return
	}
	token, ok := formValue(r.PostForm, "change")
	if !ok || token == "" {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clusterPath)
		return
	}
	// The change is read with the lock held, for the whole apply: a second
	// confirmation (double click, another tab) waits for the first, then
	// finds the change consumed.
	unlock := s.objects.Lock("server-config")
	defer unlock()
	c, ok := s.clusterPending.Get(sess.ID)
	if !ok || c.Token != token {
		s.errorText(w, r, http.StatusConflict, "cluster.pending_none", clusterPath)
		return
	}
	rev, ok := s.backups.Revision(sess.ID)
	if !ok {
		// The confirmation again: the download is there, the change is kept.
		s.clusterConfirm(w, r, c, http.StatusConflict, "cluster.need_backup")
		return
	}
	s.extendWriteDeadline(w, clusterApplyDeadline)
	res, err := s.applyCluster(r, sess, c, rev)
	if res.Outcome == "" {
		switch {
		case err != nil:
			gen := uint64(0)
			var ce *rpcCallError
			if errors.As(err, &ce) {
				gen, err = ce.generation, ce.err
			}
			s.readFailed(w, r, sess, res.Method, gen, err)
		case res.Stale:
			s.clusterConfirm(w, r, c, http.StatusConflict, "cluster.backup_stale")
		default: // Unreadable
			s.errorText(w, r, http.StatusBadGateway, "cluster.config_unreadable", clusterPath)
		}
		return
	}
	// The change is consumed, whatever became of it: its password goes.
	s.clusterPending.Drop(sess.ID)
	to := c.Farm.ServerType
	detail := roleWord(res.From) + "->" + roleWord(to)
	if to == rpcapi.ServerTypeFarmMember {
		// The controller, never the password.
		detail += " controller=" + net.JoinHostPort(c.Farm.ControllerName, strconv.FormatUint(uint64(c.Farm.ControllerPort), 10))
	}
	s.audit(r, audit.Event{Action: "cluster_setting_changed", Role: roleServerAdmin, Method: "SetFarmSetting", Detail: detail, Result: string(res.Outcome)})
	if res.Unauthorized != nil {
		if expired, _ := s.expireSession(w, r, sess, unauthorizedMethod(res.Unauthorized), res.Unauthorized); expired {
			s.redirect(w, r, "/login?notice="+noticeSessionExpired)
			return
		}
	}
	switch res.Outcome {
	case clusterFailed:
		if err != nil {
			// Not sent (unreachable server, certificate) or not authorized.
			s.failRPC(w, r, sess, "SetFarmSetting", err)
			return
		}
		s.errorPage(w, r, http.StatusBadGateway, ErrorData{Message: s.text(r, "cluster.outcome.failed"), Detail: res.Detail, Back: clusterPath})
	case clusterUnchanged:
		s.redirect(w, r, withNotice(clusterPath, "cluster.unchanged"))
	case clusterDone:
		if to == rpcapi.ServerTypeFarmMember {
			s.redirect(w, r, withNotice(clusterStatusPath, "cluster.outcome.done"))
			return
		}
		fallthrough
	default:
		s.redirect(w, r, withNotice(clusterPath, "cluster.outcome."+string(res.Outcome)))
	}
}

// applyCluster sends the change c to the server and follows the restart, with
// no other call to the server in flight (exclusiveRPC): GetConfig, refused if
// its ConfigRevision is not rev, the one of the copy the session downloaded;
// the configuration of the server now, and nothing more if it is the one
// asked already; its StartTime; one SetFarmSetting, never repeated on an
// uncertain outcome; the wait for the restart (waitRestart); GetFarmSetting
// and the comparison with what was asked. A server that did not restart is
// read all the same: it tells not applied from unverified. When the role of
// the server changed, the sessions of the Virtual Hub Administrators are
// closed: their Virtual Hub may be gone. Everything after SetFarmSetting is detached
// from the request, as in applyRestore.
//
// The error is that of a call the caller shows: with an empty Outcome a read
// failed and nothing was written; with clusterFailed SetFarmSetting was
// refused other than by SoftEther. A SetFarmSetting refused by SoftEther is
// clusterFailed with Detail and a nil error. Neither the error, the log nor
// the result ever holds the password.
//
// The caller holds the "server-config" object lock.
func (s *Server) applyCluster(r *http.Request, sess *Session, c clusterChange, rev uint32) (clusterResult, error) {
	var (
		res       clusterResult
		attempted bool
		waited    time.Duration
	)
	cred := sess.Cred
	err := s.exclusiveRPC(r.Context(), func(ctx context.Context) error {
		s.mu.RLock()
		generation := s.stateGen
		s.mu.RUnlock()
		failed := func(method string, err error) error {
			res.Method = method
			return callError(generation, fmt.Errorf("%s: %w", method, err))
		}
		cur, err := s.d.API.GetConfig(ctx, cred)
		if err != nil {
			return failed("GetConfig", err)
		}
		summary, ok := configSummary(cur.FileData)
		if !ok {
			res.Unreadable = true
			return nil
		}
		if summary.Revision != rev {
			res.Stale = true
			return nil
		}
		now, err := s.farmSetting(ctx, cred)
		if err != nil {
			return failed("GetFarmSetting", err)
		}
		res.From = now.ServerType
		if c.Farm.MemberPasswordPlaintext == "" && sameFarm(now, c.Farm) {
			res.Outcome = clusterUnchanged
			return nil
		}
		status, err := s.d.API.GetServerStatus(ctx, cred)
		if err != nil {
			return failed("GetServerStatus", err)
		}

		attempted = true
		// The certificate does not change: waitRestart needs no pin.
		cw := s.writeRestart(ctx, r, cred, status.StartTime.Time, "", "", func(wctx context.Context) error {
			// The reply echoes the request, password included: it is not kept.
			_, err := s.d.API.SetFarmSetting(wctx, cred, c.Farm)
			return err
		}, func(ctx context.Context, cw configWrite) {
			switch {
			case cw.WaitErr != nil:
				s.d.Audit.Slog().Error("cluster: wait for the restart failed", "err", cw.WaitErr.Error())
				res.Outcome = clusterUnverified
			case cw.AuthLost:
				s.d.Audit.Slog().Warn("cluster: the restarted server refuses the password of the session")
				res.Outcome = clusterUnverified
				res.Unauthorized = fmt.Errorf("GetServerStatus: %w", rpc.ErrUnauthorized)
			default:
				if !cw.Restarted {
					s.d.Audit.Slog().Warn("cluster: the server did not restart in time")
				}
				var verr error
				res.Outcome, verr = s.verifyCluster(ctx, cred, c.Farm, cw.Restarted)
				if errors.Is(verr, rpc.ErrUnauthorized) {
					res.Unauthorized = fmt.Errorf("GetFarmSetting: %w", verr)
				}
			}
		})
		waited = cw.Waited
		if cw.Refused {
			res.Outcome, res.Detail = clusterFailed, cw.Detail
			return cw.Err // nil when SoftEther refused it: Detail says why
		}
		// A server with another role may have none of its Virtual Hubs left (a
		// member has none, and refuses their administrators): the sessions of
		// the Virtual Hub Administrators end here, not at their next request.
		if res.Outcome == clusterDone && res.From != c.Farm.ServerType {
			res.Closed = s.d.Sessions.DestroyHubAdmins()
			s.sweepSessions()
		}
		return nil
	})
	if attempted {
		s.d.Audit.Slog().Info("cluster setting", "wait_ms", waited.Milliseconds(), "outcome", string(res.Outcome),
			"from", roleWord(res.From), "to", roleWord(c.Farm.ServerType), "sessions_closed", res.Closed)
	}
	return res, err
}

// verifyCluster reads the clustering configuration after SetFarmSetting: done
// if it is the one asked. If it is another, a server that restarted, or that
// answered without a restart, did not apply it; a server that cannot be read
// is unverified, with the error of the read.
func (s *Server) verifyCluster(ctx context.Context, cred rpc.Credential, want rpcapi.Farm, restarted bool) (clusterOutcome, error) {
	got, err := s.farmSetting(ctx, cred)
	if err != nil {
		s.d.Audit.Slog().Error("cluster: configuration of the server not read after the change", "err", err.Error(), "restarted", restarted)
		return clusterUnverified, err
	}
	if sameFarm(got, want) {
		return clusterDone, nil
	}
	return clusterNotApplied, nil
}

// clusterCancel drops the session's change awaiting confirmation: the
// password it holds does not wait for its expiry.
func (s *Server) clusterCancel(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	s.clusterPending.Drop(sess.ID)
	s.redirect(w, r, withNotice(clusterPath, "cluster.cancelled"))
}

// clusterMemberURL is the URL of the page of the member id of the cluster.
func clusterMemberURL(id uint32) string {
	return clusterMemberPath + "?" + url.Values{"id": {strconv.FormatUint(uint64(id), 10)}}.Encode()
}
