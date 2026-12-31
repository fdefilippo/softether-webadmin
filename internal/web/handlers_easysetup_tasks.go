// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The tasks of Easy Setup: the "VPN Easy Setup Tasks" of the VPN Server
// Manager (SmSetupStepDlg) and the dialogs it opens before them (Dynamic DNS,
// IPsec, VPN Azure). The page keeps no state: the type of VPN server and the
// Virtual Hub are in its URL, the state of every task is read from the server,
// and every task is a link to the page that does it. It writes nothing, and
// can be opened again at any time.

// easyTasksNotices are the notices of the page, by catalog key: whether the
// notice warns.
var easyTasksNotices = map[string]bool{
	"easysetup.done":              false,
	"easysetup.done_no_securenat": true,
}

// easyTask is one task of the list. State is its state on the server now,
// translated, "" when it could not be read; On tells, for a task that is on
// or off, which (StateOnOff). Href leads to the page that does the task,
// labelled by LinkKey.
type easyTask struct {
	ID                string
	TitleKey, DescKey string
	State             string
	StateOnOff, On    bool
	Mono              bool // State is a name, shown in the fixed font
	Href, LinkKey     string
}

// easyTasksData is the model of the page: the choice of its URL, the Virtual
// Hub as the server spells it, the tasks and the note for a server in a
// virtual machine.
type easyTasksData struct {
	Choice     easyChoice
	Tasks      []easyTask
	InVM       bool
	Notice     string
	NoticeWarn bool
}

// parseEasyTasksQuery reads the choice from the URL of the tasks:
// hub=<name>&remote=1&site=center|edge, with remote or site at least.
func parseEasyTasksQuery(q map[string][]string) (c easyChoice, ok bool) {
	hub, ok1 := formValue(q, "hub")
	remote, ok2 := formValue(q, "remote")
	site, ok3 := formValue(q, "site")
	if !ok1 || !ok2 || !ok3 || softether.CheckHubName(hub) != nil || (remote != "" && remote != "1") {
		return c, false
	}
	switch site {
	case "", "center", "edge":
	default:
		return c, false
	}
	c = easyChoice{Remote: remote == "1", Site: site, Hub: hub}
	return c, c.Remote || c.Site != ""
}

// onOffTask fills the state of a task that is on or off; known is false when
// the server did not say.
func (t *easyTask) onOff(on, known bool) {
	if known {
		t.StateOnOff, t.On = true, on
	}
}

// easySetupTasks is the page of the tasks. The Virtual Hub must be there
// (GetHubStatus) and the capabilities must be read; the state of a task that
// cannot be read is shown as not known, and the task stays.
func (s *Server) easySetupTasks(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	c, ok := parseEasyTasksQuery(r.URL.Query())
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", easySetupPath)
		return
	}
	d := easyTasksData{Choice: c}
	cred := sess.Cred
	method := "GetHubStatus"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		hub, err := s.d.API.GetHubStatus(ctx, cred, rpcapi.HubStatus{HubName: c.Hub})
		if err != nil {
			return err
		}
		method = "GetCaps"
		caps, err := s.d.API.GetCaps(ctx, cred)
		if err != nil {
			return err
		}
		d.InVM = capsBool(caps, "b_is_in_vm")
		d.Tasks = s.easyTasks(ctx, r, sess, c, hub, caps)
		return nil
	})
	if isHubNotFound(err) {
		s.errorText(w, r, http.StatusNotFound, "easysetup.tasks_no_hub", easySetupPath, isolate(c.Hub))
		return
	}
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	d.Notice, d.NoticeWarn = s.queryNotice(r, easyTasksNotices)
	s.rnd.Page(w, r, "easysetup_tasks", d)
}

// easyTasks builds the tasks of the choice c for the Virtual Hub whose status
// is hub, on the server whose capabilities are caps, reading the state of
// each. The caller holds an RPC gate mode.
func (s *Server) easyTasks(ctx context.Context, r *http.Request, sess *Session, c easyChoice, hub rpcapi.HubStatus, caps rpcapi.Capslist) []easyTask {
	cred := sess.Cred
	unread := func(method string, err error) {
		s.d.Audit.Slog().Debug("easy setup tasks: state not read", "method", method, "err", err.Error())
	}
	var tasks []easyTask
	if c.Accepts() {
		// What the VPN Server Manager asks before the tasks, for a server that
		// accepts connections: its name on the Internet, IPsec, VPN Azure.
		if capsBool(caps, "b_support_ddns") {
			t := easyTask{ID: "ddns", TitleKey: "easysetup.task_ddns", DescKey: "easysetup.task_ddns_desc", Href: ddnsPath, LinkKey: "easysetup.task_ddns_link"}
			if st, err := s.d.API.GetDDnsClientStatus(ctx, cred); err != nil {
				unread("GetDDnsClientStatus", err)
			} else if st.CurrentFqdn != "" {
				t.State, t.Mono = st.CurrentFqdn, true
			} else {
				t.State = s.text(r, "easysetup.state_no_name")
			}
			tasks = append(tasks, t)
		}
		if capsBool(caps, "b_support_ipsec") {
			t := easyTask{ID: "ipsec", TitleKey: "easysetup.task_ipsec", DescKey: "easysetup.task_ipsec_desc", Href: "/server/protocols", LinkKey: "easysetup.task_ipsec_link"}
			st, err := s.d.API.GetIPsecServices(ctx, cred)
			if err != nil {
				unread("GetIPsecServices", err)
			}
			t.onOff(st.L2TP_IPsec || st.L2TP_Raw || st.EtherIP_IPsec, err == nil)
			tasks = append(tasks, t)
		}
		if capsBool(caps, "b_support_azure") {
			t := easyTask{ID: "azure", TitleKey: "easysetup.task_azure", DescKey: "easysetup.task_azure_desc", Href: azurePath, LinkKey: "easysetup.task_azure_link"}
			st, err := s.d.API.GetAzureStatus(ctx, cred)
			if err != nil {
				unread("GetAzureStatus", err)
			}
			t.onOff(st.IsEnabled, err == nil)
			tasks = append(tasks, t)
		}
		// Step 1 of the VPN Server Manager: Create Users.
		t := easyTask{ID: "users", TitleKey: "easysetup.task_users", DescKey: "easysetup.task_users_desc", Href: hubURL("/hub/users", c.Hub), LinkKey: "easysetup.task_users_link"}
		if hub.NumUsers == 0 {
			t.Href = hubURL("/hub/users/new", c.Hub)
		}
		t.State = s.text(r, "easysetup.state_users", hub.NumUsers)
		tasks = append(tasks, t)
	}
	if c.Edge() {
		// Step 2: Configure Connection Setting, the Cascade Connection to the
		// VPN Server of the center.
		t := easyTask{ID: "cascade", TitleKey: "easysetup.task_cascade", DescKey: "easysetup.task_cascade_desc", Href: hubURL("/cascades", c.Hub), LinkKey: "easysetup.task_cascade_link"}
		if links, err := s.d.API.EnumLink(ctx, cred, rpcapi.EnumLink{HubName: c.Hub}); err != nil {
			unread("EnumLink", err)
		} else {
			if len(links.LinkList) == 0 {
				t.Href = hubURL("/cascades/new", c.Hub)
			}
			t.State = s.text(r, "easysetup.state_cascades", len(links.LinkList))
		}
		tasks = append(tasks, t)
	}
	// Step 3: Set Local Bridge, or SecureNAT on a server that cannot use Local
	// Bridges. Without the answer of the server the task is the Local Bridge.
	sup, err := s.d.API.GetBridgeSupport(ctx, cred)
	if err != nil {
		unread("GetBridgeSupport", err)
	}
	if err == nil && !sup.IsBridgeSupportedOs {
		t := easyTask{ID: "securenat", TitleKey: "easysetup.task_securenat", DescKey: "easysetup.task_securenat_desc", Href: hubURL("/hub/securenat", c.Hub), LinkKey: "easysetup.task_securenat_link"}
		t.onOff(hub.SecureNATEnabled, true)
		return append(tasks, t)
	}
	t := easyTask{ID: "bridge", TitleKey: "easysetup.task_bridge", DescKey: "easysetup.task_bridge_desc", Href: "/bridges", LinkKey: "easysetup.task_bridge_link"}
	if list, lerr := s.d.API.EnumLocalBridge(ctx, cred); lerr != nil {
		unread("EnumLocalBridge", lerr)
	} else {
		var devices []string
		for _, b := range list.LocalBridgeList {
			if softether.SameBridgeName(b.HubNameLB, c.Hub) {
				devices = append(devices, isolate(b.DeviceName))
			}
		}
		n := len(devices)
		devices, _ = shown(devices)
		if n == 0 {
			t.Href = hubURL("/bridges/new", c.Hub)
			t.State = s.text(r, "easysetup.state_no_bridge")
		} else {
			t.State = s.text(r, "easysetup.state_bridges", n, strings.Join(devices, ", "))
		}
	}
	return append(tasks, t)
}
