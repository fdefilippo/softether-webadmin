// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The section of a Virtual Hub (spec 5.2): the pages under /hub/, each about
// the Hub its hub parameter names.

// errHubNotFound is ERR_HUB_NOT_FOUND, the answer of the calls on a Hub
// (GetHub, SetHub, SetHubOnline, DeleteHub, ...) for a Hub that is not there.
const errHubNotFound = 8

// hubCtx is the Virtual Hub a request of the section is about. Name is the
// Virtual Hub Administrator's Hub (Session.Hub), or for the server
// administrator the Hub the request names, until loadHubPage replaces it with
// the name as the server spells it.
type hubCtx struct{ Name string }

type hubCtxKey struct{}

// hubFrom is the Hub that requireHubAccess put in ctx; the zero hubCtx
// outside the section.
func hubFrom(ctx context.Context) hubCtx {
	if h, ok := ctx.Value(hubCtxKey{}).(*hubCtx); ok {
		return *h
	}
	return hubCtx{}
}

// setHubName records in ctx the name of the Hub as the server spells it, or
// "" when it is not there. It does nothing outside the section.
func setHubName(ctx context.Context, name string) {
	if h, ok := ctx.Value(hubCtxKey{}).(*hubCtx); ok {
		h.Name = name
	}
}

// requireHubAccess lets through a request for a Hub its session may manage.
// The Hub is the hub parameter: of the query for a GET, of the body alone for
// a POST (a POST with hub in the query is refused, so that the query cannot
// name another Hub behind the body's back). A multipart POST must have its
// form parsed before the guard runs (cascadeSectionMultipart puts the parser
// between RequireSession and CSRF, as adminMultipart does, and this guard
// after CSRF); one that was not is refused rather than read without its
// hub. A repeated or empty hub is refused (400). The Virtual Hub
// Administrator manages their own Hub only: without the parameter it is
// theirs, with another Hub (compared without regard to ASCII case, as the
// server does) the request is refused (403). The server administrator must
// name the Hub. Every refusal comes before any call to the server. It runs
// inside RequireSession and CSRF.
//
// The handlers of the section take the Hub only from hubFrom (or the d.Hub
// loadHubPage fills in), never from r.FormValue, which merges in the query.
func (s *Server) requireHubAccess(next http.Handler) http.Handler {
	return s.hubAccess(next, false)
}

// cascadeAccess is requireHubAccess for the Cascade Connection pages (spec
// 5.8), where the server administrator may leave the Hub out: the request
// goes on with no Hub in the context (hubFrom is the zero hubCtx), which is
// the general list; a page about one cascade then refuses it itself
// (cascadeParams). Everything else, the Virtual Hub Administrator's rule
// included, is requireHubAccess's.
func (s *Server) cascadeAccess(next http.Handler) http.Handler {
	return s.hubAccess(next, true)
}

// hubAccess is requireHubAccess; with optional the server administrator may
// leave the Hub out (cascadeAccess).
func (s *Server) hubAccess(next http.Handler, optional bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := SessionFrom(r.Context())
		if !ok {
			s.errorText(w, r, http.StatusForbidden, "error.forbidden", "/")
			return
		}
		bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", homePath(sess)) }
		form := r.URL.Query()
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if _, inQuery := form["hub"]; inQuery {
				bad()
				return
			}
			if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "multipart/form-data" && r.MultipartForm == nil {
				bad()
				return
			}
			if err := r.ParseForm(); err != nil {
				bad()
				return
			}
			form = r.PostForm
		}
		vals, present := form["hub"]
		if len(vals) > 1 || (present && vals[0] == "") {
			bad()
			return
		}
		hub := ""
		if present {
			hub = vals[0]
		}
		switch {
		case sess.Cred.Username != "":
			if present && !asciiEqualFold(hub, sess.Hub) {
				s.errorText(w, r, http.StatusForbidden, "error.forbidden", "/")
				return
			}
			hub = sess.Hub
		case !present && optional:
			next.ServeHTTP(w, r)
			return
		case !present:
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/hubs")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), hubCtxKey{}, &hubCtx{Name: hub})))
	})
}

// hubURL is the URL of the page at path of the Virtual Hub hub: the name is a
// query parameter, since a Hub made outside this panel can hold characters a
// path cannot.
func hubURL(path, hub string) string {
	return path + "?" + url.Values{"hub": {hub}}.Encode()
}

// hubOpts are the Admin Options of a Hub, by name as the server lists them.
type hubOpts map[string]uint32

// readHubOpts reads the Admin Options of the Hub hub, by name and as the list
// the server sent (names, values and its descriptions, in its order).
func (s *Server) readHubOpts(ctx context.Context, cred rpc.Credential, hub string) (hubOpts, []rpcapi.AdminOption, error) {
	got, err := s.d.API.GetHubAdminOptions(ctx, cred, rpcapi.RpcAdminOption{HubName: hub})
	if err != nil {
		return nil, nil, err
	}
	o := make(hubOpts, len(got.AdminOptionList))
	for _, it := range got.AdminOptionList {
		o[it.Name] = it.Value
	}
	return o, got.AdminOptionList, nil
}

// blocks reports whether the option name keeps the session from doing what it
// guards: only a Virtual Hub Administrator is bound by the Admin Options, by
// an option that is not 0.
func (o hubOpts) blocks(sess *Session, name string) bool {
	return sess.Cred.Username != "" && o[name] != 0
}

// allows reports whether the option name lets the session do what it grants:
// always for the server administrator, for a Virtual Hub Administrator when
// the option is not 0.
func (o hubOpts) allows(sess *Session, name string) bool {
	return sess.Cred.Username == "" || o[name] != 0
}

// hubPage is the common part of the model of the pages of the section: the
// Hub as the server spells it, its Admin Options, the tabs of the page, the
// notice of the previous action, and the errors and input of a form. read is
// what GetHub answered, for the handlers (a SetHub sends back what it does
// not change); optList is the list of Admin Options as the server sent it.
// CertBundle is the URL of the download of a certificate just created with
// its key, on the pages that offer it (the "cert-bundle" partial), "" when
// there is none.
type hubPage struct {
	Hub           string
	Opts          hubOpts
	Tabs          []Tab
	Notice        string
	NoticeWarn    bool
	Errors, Input map[string]string
	CertBundle    string
	read          rpcapi.CreateHub
	optList       []rpcapi.AdminOption
}

// isHubNotFound reports whether err is the server saying that the Hub is not
// there.
func isHubNotFound(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == errHubNotFound
}

// loadHubPage reads, for the Hub of the request (requireHubAccess), its name as
// the server spells it (GetHub) and its Admin Options into d. found is false
// when the Hub is not there; err and method are the failed call, for
// readFailed.
func (s *Server) loadHubPage(r *http.Request, sess *Session, d *hubPage) (found bool, method string, gen uint64, err error) {
	name := hubFrom(r.Context()).Name
	method = "GetHub"
	gen, err = s.withRPC(r.Context(), func(ctx context.Context) error {
		h, err := s.d.API.GetHub(ctx, sess.Cred, rpcapi.CreateHub{HubName: name})
		if isHubNotFound(err) {
			return nil
		} else if err != nil {
			return err
		}
		// The name as the server spells it replaces the one asked for in
		// every later call: it must be the same Hub.
		if h.HubName == "" || !asciiEqualFold(h.HubName, name) {
			return fmt.Errorf("GetHub answered Hub %q: %w", h.HubName, rpc.ErrMalformed)
		}
		found = true
		d.Hub, d.read = h.HubName, h
		method = "GetHubAdminOptions"
		d.Opts, d.optList, err = s.readHubOpts(ctx, sess.Cred, d.Hub)
		return err
	})
	if err != nil {
		return false, method, gen, err
	}
	if !found {
		setHubName(r.Context(), "") // no menu group for a Hub that is not there
		return false, "", gen, nil
	}
	setHubName(r.Context(), d.Hub)
	return true, "", gen, nil
}

// hubNotFound answers a request for a Hub that is not there: for the server
// administrator (an old link) with the way back to the list.
func (s *Server) hubNotFound(w http.ResponseWriter, r *http.Request, sess *Session) {
	back := ""
	if sess.Cred.Username == "" {
		back = "/hubs"
	}
	s.errorText(w, r, http.StatusNotFound, "hub.not_found", back)
}

// errNotFarmController is ERR_NOT_FARM_CONTROLLER: what a Cluster Member
// answers to GetHub, whatever the name, and to the writes of a Virtual Hub.
const errNotFarmController = 46

// isNotFarmController reports whether err is the server saying that it is not
// the Cluster Controller.
func isNotFarmController(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == errNotFarmController
}

// hubMemberData is the model of the page that answers for every page of a
// Virtual Hub on a Cluster Member. Controller is the Cluster Controller the
// server is a member of, "host:port", "" when it could not be read.
type hubMemberData struct {
	Controller string
}

// hubOnMember answers, if err is a Cluster Member refusing to read a Virtual
// Hub (GetHub answers 46 there, before it looks at the name), with the page
// that says where the Virtual Hubs are managed: the Cluster Controller, which
// GetFarmSetting names. It reports whether it did. The status is the one of
// the other pages that explain a limit of the server (hubs.member).
func (s *Server) hubOnMember(w http.ResponseWriter, r *http.Request, sess *Session, err error) bool {
	if !isNotFarmController(err) {
		return false
	}
	setHubName(r.Context(), "") // no menu group: the Hub cannot be managed here
	var d hubMemberData
	// Best effort: the page says what it must without the address too.
	_, _ = s.withRPC(r.Context(), func(ctx context.Context) error {
		farm, err := s.farmSetting(ctx, sess.Cred)
		if err == nil && farm.ServerType == rpcapi.ServerTypeFarmMember && farm.ControllerName != "" {
			d.Controller = net.JoinHostPort(farm.ControllerName, strconv.FormatUint(uint64(farm.ControllerPort), 10))
		}
		return err
	})
	s.rnd.PageStatus(w, r, http.StatusConflict, "hub_member", d)
	return true
}

// openHubPage loads the Hub of the request into d (loadHubPage). When it
// returns false it has answered the request: the failed read, the Hub that
// is not there, or the Cluster Member that has none to manage (hubOnMember).
func (s *Server) openHubPage(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPage) bool {
	found, method, gen, err := s.loadHubPage(r, sess, d)
	switch {
	case s.hubOnMember(w, r, sess, err):
		return false
	case err != nil:
		s.readFailed(w, r, sess, method, gen, err)
		return false
	case !found:
		s.hubNotFound(w, r, sess)
		return false
	}
	return true
}

// hubGone answers, if err says that the Hub is not there (deleted after the
// page read it), with the page of a Hub that is not there and no menu group
// for it. It reports whether it did.
func (s *Server) hubGone(w http.ResponseWriter, r *http.Request, sess *Session, err error) bool {
	if !isHubNotFound(err) {
		return false
	}
	setHubName(r.Context(), "")
	s.hubNotFound(w, r, sess)
	return true
}

// hubReadErr answers the failed read of a page of a Hub: the Hub that is not
// there (hubGone), the Cluster Member (hubOnMember) or readFailed. It reports whether err was one, that is
// whether the handler has to stop; with no error it does nothing.
func (s *Server) hubReadErr(w http.ResponseWriter, r *http.Request, sess *Session, method string, gen uint64, err error) bool {
	if err == nil {
		return false
	}
	if !s.hubGone(w, r, sess, err) && !s.hubOnMember(w, r, sess, err) {
		s.readFailed(w, r, sess, method, gen, err)
	}
	return true
}

// hubStatusView is what the Status page shows of GetHubStatus. Times the
// server does not have are zero.
type hubStatusView struct {
	Online, SecureNAT                               bool
	Sessions, SessionsClient, SessionsBridge        uint32
	Users, Groups, AccessLists, MacTables, IPTables uint32
	Logins                                          uint32
	Created, LastLogin, LastComm                    time.Time
	Traffic                                         []hubTraffic
}

// hubTraffic is one line of the traffic table: what was sent or received, of
// one kind (unicast or broadcast).
type hubTraffic struct {
	Key            string // catalog key of the line
	Bytes, Packets uint64
}

// BytesText is the traffic in binary units.
func (t hubTraffic) BytesText() string { return byteSize(t.Bytes) }

// hubStatusOf copies what the page shows of st.
func hubStatusOf(st rpcapi.HubStatus) hubStatusView {
	return hubStatusView{
		Online: st.Online, SecureNAT: st.SecureNATEnabled,
		Sessions: st.NumSessions, SessionsClient: st.NumSessionsClient, SessionsBridge: st.NumSessionsBridge,
		Users: st.NumUsers, Groups: st.NumGroups, AccessLists: st.NumAccessLists,
		MacTables: st.NumMacTables, IPTables: st.NumIpTables, Logins: st.NumLogin,
		Created: realTime(st.CreatedTime), LastLogin: realTime(st.LastLoginTime), LastComm: realTime(st.LastCommTime),
		Traffic: []hubTraffic{
			{"hub.st_send_unicast", st.SendUnicastBytes, st.SendUnicastCount},
			{"hub.st_send_broadcast", st.SendBroadcastBytes, st.SendBroadcastCount},
			{"hub.st_recv_unicast", st.RecvUnicastBytes, st.RecvUnicastCount},
			{"hub.st_recv_broadcast", st.RecvBroadcastBytes, st.RecvBroadcastCount},
		},
	}
}

// hubStatusData is the model of the Status page.
type hubStatusData struct {
	hubPage
	Status hubStatusView
}

// PropertiesURL is the URL of the Properties of the Hub.
func (d hubStatusData) PropertiesURL() string { return hubURL("/hub/properties", d.Hub) }

// SecureNATURL is the URL of the SecureNAT page of the Hub.
func (d hubStatusData) SecureNATURL() string { return hubURL("/hub/securenat", d.Hub) }

// hubStatus is the Status page of a Hub (spec 5.3): GetHubStatus, no action.
func (s *Server) hubStatus(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubStatusData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	var st rpcapi.HubStatus
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		st, err = s.d.API.GetHubStatus(ctx, sess.Cred, rpcapi.HubStatus{HubName: d.Hub})
		return err
	})
	if s.hubReadErr(w, r, sess, "GetHubStatus", gen, err) { // a Hub deleted since GetHub too
		return
	}
	d.Status = hubStatusOf(st)
	s.rnd.Page(w, r, "hub_status", d)
}
