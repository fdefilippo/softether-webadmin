// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// SoftEther codes a cascade call answers with when the cascade or its Hub is
// not there, or when the cascade is offline.
const (
	errLinkNotFound = 29 // ERR_OBJECT_NOT_FOUND
	errLinkOffline  = 61 // ERR_LINK_IS_OFFLINE
)

var (
	// errCascadeGone is a cascade, or the Hub it is in, that is not there.
	errCascadeGone = errors.New("web: cascade connection or Hub not found")
	// errCascadeNotStandalone is a server that is a cluster controller or
	// member: it has no cascade connections.
	errCascadeNotStandalone = errors.New("web: server is not stand-alone")
)

// cascadeView is what a template knows of the configuration of a cascade: no
// secret, only whether there is one, and a summary of the certificates. viewOf
// is the only way from a rpcapi.CreateLink (which holds the password hash, the
// private key, the proxy password, the custom HTTP header and the host key) to
// a template.
type cascadeView struct {
	Hub, Name, Host                         string
	Port                                    uint32
	RemoteHub                               string
	Auth                                    rpcapi.ClientAuthType
	Username                                string
	HasPassword                             bool
	ClientCert                              *certutil.Summary
	CheckServerCert                         bool
	ServerCert                              *certutil.Summary
	ProxyType                               rpcapi.ProxyType
	ProxyHost                               string
	ProxyPort                               uint32
	ProxyUser                               string
	HasProxyPassword                        bool
	MaxConnection, AdditionalInterval       uint32
	DisconnectSpan                          uint32
	HalfConnection, UseEncrypt, UseCompress bool
	DisableQoS, NoUdpAccel                  bool
	Policies                                map[string]uint32
	Online                                  bool
}

// viewOf makes the view of the cascade l of the local Hub hub. A certificate
// that does not parse is not described.
func viewOf(hub string, l rpcapi.CreateLink, online bool) cascadeView {
	v := cascadeView{
		Hub: hub, Name: l.AccountName, Host: l.Hostname, Port: l.Port, RemoteHub: l.HubName,
		Auth: l.AuthType, Username: l.Username,
		HasPassword:     len(l.HashedPassword) > 0 || l.PlainPassword != "",
		CheckServerCert: l.CheckServerCert,
		ProxyType:       l.ProxyType, ProxyHost: l.ProxyName, ProxyPort: l.ProxyPort, ProxyUser: l.ProxyUsername,
		HasProxyPassword: l.ProxyPassword != "",
		MaxConnection:    l.MaxConnection, AdditionalInterval: l.AdditionalConnectionInterval, DisconnectSpan: l.ConnectionDisconnectSpan,
		HalfConnection: l.HalfConnection, UseEncrypt: l.UseEncrypt, UseCompress: l.UseCompress,
		DisableQoS: l.DisableQoS, NoUdpAccel: l.NoUdpAcceleration,
		Policies: make(map[string]uint32, len(softether.CascadePolicies)),
		Online:   online,
	}
	v.ClientCert = summaryOf(l.ClientX)
	v.ServerCert = summaryOf(l.ServerCert)
	for _, p := range softether.CascadePolicies {
		v.Policies[p.Name], _ = softether.PolicyValue(&l, p.Name)
	}
	return v
}

// summaryOf describes the DER certificate der, or nil when there is none or it
// is not one.
func summaryOf(der []byte) *certutil.Summary {
	if len(der) == 0 {
		return nil
	}
	sum, err := certutil.Summarize(der)
	if err != nil {
		return nil
	}
	return &sum
}

// cascadeStatus is the session of an online cascade, as GetLinkStatus reports
// it. It is copied field by field: the session key, the client certificate and
// the raw certificate of the server stay behind.
type cascadeStatus struct {
	Connected                               bool
	SessionStatus                           rpcapi.ClientSessionStatus
	ServerName                              string
	ServerPort                              uint32
	ServerProduct                           string
	ServerVer, ServerBuild                  uint32
	Cipher                                  string
	UseEncrypt, UseCompress, HalfConnection bool
	QoS                                     bool
	TCP, TCPMax                             uint32
	StartTime, ConnectedTime                time.Time
	Connections                             uint32
	SentBytes, RecvBytes                    uint64
	Underlay                                string
	UDPAccel                                bool
}

// statusOf copies what the page shows of the status ls. The caller drops ls.
func statusOf(ls rpcapi.LinkStatus) cascadeStatus {
	return cascadeStatus{
		Connected: ls.Connected, SessionStatus: ls.SessionStatus,
		ServerName: ls.ServerName, ServerPort: ls.ServerPort,
		ServerProduct: ls.ServerProductName, ServerVer: ls.ServerProductVer, ServerBuild: ls.ServerProductBuild,
		Cipher: ls.CipherName, UseEncrypt: ls.UseEncrypt, UseCompress: ls.UseCompress,
		HalfConnection: ls.HalfConnection, QoS: ls.QoS,
		TCP: ls.NumTcpConnections, TCPMax: ls.MaxTcpConnections,
		StartTime: realTime(ls.StartTime), ConnectedTime: realTime(ls.FirstConnectionEstablisiedTime),
		Connections: ls.NumConnectionsEatablished,
		SentBytes:   ls.TotalSendSize, RecvBytes: ls.TotalRecvSize,
		Underlay: ls.UnderlayProtocol, UDPAccel: ls.IsUsingUdpAcceleration,
	}
}

// realTime is t, or the zero time when the server reports none: the epoch or
// the SoftEther zero time (Unix 32400).
func realTime(t rpcapi.Time) time.Time {
	if softether.IsNever(t.Time) {
		return time.Time{}
	}
	return t.Time
}

// SentText and RecvText are the traffic in binary units.
func (s cascadeStatus) SentText() string { return byteSize(s.SentBytes) }
func (s cascadeStatus) RecvText() string { return byteSize(s.RecvBytes) }

// byteSize writes n in bytes up to a kibibyte, then with one decimal in KiB,
// MiB, GiB or TiB.
func byteSize(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v, unit := float64(n), ""
	for _, unit = range []string{"KiB", "MiB", "GiB", "TiB"} {
		v /= 1024
		if v < 1024 {
			break
		}
	}
	return fmt.Sprintf("%.1f %s", v, unit)
}

// cascadeData is the model of the page of a cascade, whichever tab it shows.
// Status is nil while the cascade is offline (the server answers 61 to the
// status of an offline cascade), PresentedCert the certificate the remote
// server presents while connected. LastError is the SoftEther code of the
// last failed attempt, 0 for none.
type cascadeData struct {
	View          cascadeView
	Status        *cascadeStatus
	PresentedCert *certutil.Summary
	LastError     uint32
	Notice, Error string
	// NoticeWarn is a notice that is not an unqualified success.
	NoticeWarn bool
	Errors     map[string]string
	Input      map[string]string
	Tabs       []Tab
	Reconnect  bool
	// Block is the Admin Option that keeps the Virtual Hub Administrator from
	// changing the cascade (cascadeOption), "" when nothing does.
	Block string
}

// cascadeTabs are the six tabs of the page of the cascade name of the Hub hub.
func cascadeTabs(hub, name string) []Tab {
	var tabs []Tab
	for _, t := range []struct{ path, key string }{
		{"/cascades/status", "cascades.tab_status"},
		{"/cascades/connection", "cascades.tab_connection"},
		{"/cascades/servercert", "cascades.tab_servercert"},
		{"/cascades/proxy", "cascades.tab_proxy"},
		{"/cascades/advanced", "cascades.tab_advanced"},
		{"/cascades/policy", "cascades.tab_policy"},
	} {
		tabs = append(tabs, Tab{Path: t.path, Key: t.key, Href: cascadeURL(t.path, hub, name)})
	}
	return tabs
}

// cascadeGone reports whether err is the server saying the cascade or its Hub
// is not there.
func cascadeGone(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && (api.Code == errLinkNotFound || api.Code == errLinkNoHub)
}

// cascadeFind reads whether the server is stand-alone and the EnumLink row of
// the cascade name of the Hub hub, whichever way the name is spelled. It
// returns errCascadeNotStandalone or errCascadeGone, or the failed method with
// its error. The caller holds an RPC gate mode.
func (s *Server) cascadeFind(ctx context.Context, cred rpc.Credential, hub, name string) (rpcapi.EnumLinkItem, string, error) {
	farm, err := s.d.API.GetFarmSetting(ctx, cred)
	if err != nil {
		return rpcapi.EnumLinkItem{}, "GetFarmSetting", err
	}
	if farm.ServerType != rpcapi.ServerTypeStandalone {
		return rpcapi.EnumLinkItem{}, "", errCascadeNotStandalone
	}
	list, err := s.d.API.EnumLink(ctx, cred, rpcapi.EnumLink{HubName: hub})
	if err != nil {
		if cascadeGone(err) {
			return rpcapi.EnumLinkItem{}, "", errCascadeGone
		}
		return rpcapi.EnumLinkItem{}, "EnumLink", err
	}
	for _, l := range list.LinkList {
		if sameCascade(l.AccountName, name) {
			return l, "", nil
		}
	}
	return rpcapi.EnumLinkItem{}, "", errCascadeGone
}

// loadCascade reads the cascade name of the Hub hub into d: its configuration
// (GetLink), whether it is online and its last error (EnumLink) and, if it is
// online and withStatus, its session (GetLinkStatus). On failure it returns the
// method that failed, or "" with errCascadeGone or errCascadeNotStandalone. The
// secrets the replies hold stay in this function. The caller holds an RPC gate
// mode.
func (s *Server) loadCascade(ctx context.Context, cred rpc.Credential, hub, name string, withStatus bool, d *cascadeData) (string, error) {
	*d = cascadeData{}
	item, method, err := s.cascadeFind(ctx, cred, hub, name)
	if err != nil {
		return method, err
	}
	l, err := s.d.API.GetLink(ctx, cred, rpcapi.CreateLink{HubName_Ex: hub, AccountName: item.AccountName})
	if err != nil {
		if cascadeGone(err) {
			return "", errCascadeGone
		}
		return "GetLink", err
	}
	l.AccountName = item.AccountName // as the server spells it
	d.View = viewOf(hub, l, item.Online)
	d.LastError = item.LastError
	d.Tabs = cascadeTabs(hub, item.AccountName)
	if d.Block, err = s.cascadeBlock(ctx, cred, hub); err != nil {
		return "GetHubAdminOptions", err
	}
	if !item.Online || !withStatus {
		return "", nil
	}
	ls, err := s.d.API.GetLinkStatus(ctx, cred, rpcapi.LinkStatus{HubName_Ex: hub, AccountName: item.AccountName})
	var api *rpc.APIError
	switch {
	case errors.As(err, &api) && api.Code == errLinkOffline:
		d.View.Online = false // taken offline since the list was read
		return "", nil
	case err != nil && cascadeGone(err):
		return "", errCascadeGone
	case err != nil:
		// The page is built: the caller shows it without the session.
		return "GetLinkStatus", err
	}
	st := statusOf(ls)
	d.Status = &st
	if ls.Connected {
		d.PresentedCert = summaryOf(ls.ServerX)
	}
	return "", nil
}

// statusRefused reports whether err is the server refusing GetLinkStatus with
// an error code, as opposed to a failure of the connection or of the login.
func statusRefused(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api)
}

// statusRefusedText is the error line of a page whose status the server
// refused: its code with SoftEther's own message for it.
func (s *Server) statusRefusedText(r *http.Request, err error) string {
	var api *rpc.APIError
	if !errors.As(err, &api) {
		return ""
	}
	if msg := softetherErrorText(Negotiate(r), api.Code); msg != "" {
		return s.text(r, "cascades.status_failed", api.Code, msg)
	}
	return s.text(r, "cascades.status_failed_unknown", api.Code)
}

// cascadeParams reads the Hub and the cascade a request is about: the Hub that
// cascadeAccess let through (never the form's own hub, which the guard has
// checked), and the cascade of form. Both must be there once and valid. The
// cascade already exists, so its name only has to be one the server can hold
// (CheckExistingCascadeName). ok is false for a request no page makes.
func cascadeParams(r *http.Request, form url.Values) (hub, name string, ok bool) {
	hub = hubFrom(r.Context()).Name
	name, ok = formValue(form, "name")
	if !ok || softether.CheckHubName(hub) != nil || softether.CheckExistingCascadeName(name) != nil {
		return "", "", false
	}
	return hub, name, true
}

// cascadeNotices are the notices the cascade pages and the list show, by
// catalog key. cascadeWarnNotices are those that report less than the success
// the user asked for.
var cascadeWarnNotices = map[string]bool{
	"cascades.not_found":              true,
	"cascades.created_offline":        true,
	"cascades.unchanged":              true,
	"cascades.already_deleted":        true,
	"cascades.reconnect_left_offline": true,
	"cascades.reconnect_offline":      true,
	"cascades.saved_online":           true,
	"cascades.no_presented_cert":      true,
}

// noticeFrom is the text of the notice the query names, if it is one of the
// closed set, and whether it is a warning.
func (s *Server) noticeFrom(r *http.Request) (text string, warn bool) {
	key := r.URL.Query().Get("notice")
	if !cascadesNotices[key] {
		return "", false
	}
	return s.text(r, key), cascadeWarnNotices[key]
}

// cascadeRead reads the cascade name of the Hub hub into the model of its page,
// the same for every tab (withStatus: the Status tab also wants its session).
// When it cannot go on it has answered the request.
func (s *Server) cascadeRead(w http.ResponseWriter, r *http.Request, sess *Session, hub, name string, withStatus bool) (cascadeData, bool) {
	var d cascadeData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadCascade(ctx, sess.Cred, hub, name, withStatus, &d)
		return err
	})
	switch {
	case errors.Is(err, errCascadeNotStandalone):
		s.redirect(w, r, "/cascades")
		return d, false
	case errors.Is(err, errCascadeGone):
		s.redirect(w, r, "/cascades?notice=cascades.not_found")
		return d, false
	case method == "GetLinkStatus" && statusRefused(err):
		// GetLink and EnumLink were read, so the page is there, and it is the
		// way to take the cascade offline or delete it: show it without the
		// session, with what the server said.
		d.Error = s.statusRefusedText(r, err)
	case err != nil:
		s.readFailed(w, r, sess, method, gen, err)
		return d, false
	}
	d.Reconnect = d.View.Online
	return d, true
}

// cascadeLoad is cascadeRead for the GET request of a tab: the Hub and the
// cascade are in the query, and so may be a notice.
func (s *Server) cascadeLoad(w http.ResponseWriter, r *http.Request, withStatus bool) (cascadeData, bool) {
	sess, _ := SessionFrom(r.Context())
	hub, name, ok := cascadeParams(r, r.URL.Query())
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return cascadeData{}, false
	}
	d, ok := s.cascadeRead(w, r, sess, hub, name, withStatus)
	if ok {
		d.Notice, d.NoticeWarn = s.noticeFrom(r)
	}
	return d, ok
}

// cascadeStatusPage is the Status tab of a cascade.
func (s *Server) cascadeStatusPage(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.cascadeLoad(w, r, true); ok {
		s.rnd.Page(w, r, "cascade", d)
	}
}

// isolate wraps a name in a first-strong isolate (U+2068 .. U+2069) before it
// is formatted into a sentence, so that a right-to-left override or embedding
// inside the name cannot reorder the text around it.
func isolate(name string) string { return "\u2068" + name + "\u2069" }

// Isolate is isolate for a template that formats a name into a catalog text.
func (v View) Isolate(name string) string { return isolate(name) }

// SessionText is the text of the state of the session of a cascade.
func (v View) SessionText(st rpcapi.ClientSessionStatus) string {
	return v.T(fmt.Sprintf("cascades.session_%d", uint32(st)))
}

// cascadeCall is a request to one of the actions on a cascade, once its form
// is read and the cascade found.
type cascadeCall struct {
	sess *Session
	// hub is the Hub as the request spells it, name the cascade as the server
	// does once it is found.
	hub, name string
	// back is where the action leaves for: "list" or "status".
	back      string
	confirmed bool
	online    bool // the cascade is online now
}

// url is the page the action leaves for, with the notice key.
func (c *cascadeCall) url(notice string) string {
	if c.back == "list" {
		return "/cascades?notice=" + notice
	}
	return cascadeURL("/cascades/status", c.hub, c.name) + "&notice=" + notice
}

// backURL is where Cancel of a confirmation leads.
func (c *cascadeCall) backURL() string {
	if c.back == "list" {
		return "/cascades"
	}
	return cascadeURL("/cascades/status", c.hub, c.name)
}

// fields are the hidden fields of a confirmation of an action, plus extra.
func (c *cascadeCall) fields(extra ...string) map[string]string {
	f := map[string]string{"hub": c.hub, "name": c.name, "back": c.back}
	for i := 0; i+1 < len(extra); i += 2 {
		f[extra[i]] = extra[i+1]
	}
	return f
}

// cascadeParse reads the form of an action: the Hub, the cascade, whether it
// is confirmed and where to leave for. A form no page makes is a 400, before
// the server is asked anything.
func (s *Server) cascadeParse(w http.ResponseWriter, r *http.Request) (*cascadeCall, bool) {
	sess, _ := SessionFrom(r.Context())
	bad := func() (*cascadeCall, bool) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return nil, false
	}
	if err := r.ParseForm(); err != nil {
		return bad()
	}
	hub, name, ok := cascadeParams(r, r.PostForm)
	confirmed, ok2 := formValue(r.PostForm, "confirm")
	if !ok || !ok2 {
		return bad()
	}
	c := &cascadeCall{sess: sess, hub: hub, name: name, back: "status", confirmed: confirmed == "yes"}
	if vals := r.PostForm["back"]; len(vals) > 0 {
		if len(vals) > 1 || (vals[0] != "list" && vals[0] != "status") {
			return bad()
		}
		c.back = vals[0]
	}
	return c, true
}

// cascadeResolve finds the cascade of c, whose lock the caller holds, with the
// name as the server spells it. When it cannot go on it has answered the
// request: gone is the notice for a cascade that is not there.
func (s *Server) cascadeResolve(w http.ResponseWriter, r *http.Request, c *cascadeCall, gone string) bool {
	var item rpcapi.EnumLinkItem
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		item, method, err = s.cascadeFind(ctx, c.sess.Cred, c.hub, c.name)
		return err
	})
	switch {
	case err == nil:
		c.name, c.online = item.AccountName, item.Online
		return true
	case errors.Is(err, errCascadeNotStandalone):
		s.errorText(w, r, http.StatusConflict, "cascades.not_standalone", "/cascades")
	case errors.Is(err, errCascadeGone):
		s.redirect(w, r, "/cascades?notice="+gone)
	default:
		s.readFailed(w, r, c.sess, method, gen, err)
	}
	return false
}

// cascadeLocked takes the lock of the cascade and finds it, with the name as
// the server spells it. When it cannot go on it has answered the request:
// gone is the notice for a cascade that is not there. The caller calls unlock
// when ok.
func (s *Server) cascadeLocked(w http.ResponseWriter, r *http.Request, c *cascadeCall, gone string) (unlock func(), ok bool) {
	unlock = s.objects.Lock(cascadeLock(c.hub, c.name))
	if !s.cascadeResolve(w, r, c, gone) {
		unlock()
		return nil, false
	}
	return unlock, true
}

// Where a cascade is, when a write did not say.
const (
	cascadeAbsent = iota
	cascadeOffline
	cascadeOnline
)

// cascadeNow reads where the cascade is after an uncertain write; ok is false
// when that could not be read.
func (s *Server) cascadeNow(r *http.Request, c *cascadeCall) (state int, ok bool) {
	row, exists, ok := s.cascadeState(r, c.sess, c.hub, c.name)
	switch {
	case !ok:
		return 0, false
	case !exists:
		return cascadeAbsent, true
	case row.Online:
		return cascadeOnline, true
	}
	return cascadeOffline, true
}

// cascadeOption is the Admin Option that keeps a Virtual Hub Administrator
// from every write of a cascade (CreateLink, SetLink, SetLinkOnline,
// SetLinkOffline, RenameLink, DeleteLink: the server answers 52).
const cascadeOption = "no_cascade"

// cascadeBlock reads, for a Virtual Hub Administrator, whether cascadeOption
// keeps them from changing the cascades of their Hub hub: the option's name,
// or "". The server administrator is not bound, and nothing is read for them.
// The caller holds an RPC gate mode.
func (s *Server) cascadeBlock(ctx context.Context, cred rpc.Credential, hub string) (string, error) {
	if cred.Username == "" {
		return "", nil
	}
	opts, _, err := s.readHubOpts(ctx, cred, hub)
	if err != nil || opts[cascadeOption] == 0 {
		return "", err
	}
	return cascadeOption, nil
}

// cascadeWriteResult answers a write of a cascade that did not succeed: the
// Virtual Hub Administrator's 52 names cascadeOption (spec 5.8), anything else
// is renderWriteResult's.
func (s *Server) cascadeWriteResult(w http.ResponseWriter, r *http.Request, sess *Session, method string, outcome WriteOutcome, err error, data any) {
	display, _ := data.(*WriteDisplay)
	s.hubWriteFailed(w, r, sess, method, outcome, err, display, cascadeOption)
}

// cascadeWrite sends one of the calls on a cascade once, and audits it under
// action.
func (s *Server) cascadeWrite(r *http.Request, c *cascadeCall, action, method string, call func(context.Context, rpc.Credential, rpcapi.Link) (rpcapi.Link, error)) (WriteOutcome, error) {
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: c.sess.Cred, Method: method}, func(ctx context.Context) error {
		_, err := call(ctx, c.sess.Cred, rpcapi.Link{HubName: c.hub, AccountName: c.name})
		return err
	})
	s.audit(r, audit.Event{Action: action, Role: roleOf(c.sess), Hub: c.hub, Object: c.name, Method: method, Result: outcome.Result()})
	return outcome, err
}

// cascadeOnlineAction puts a cascade online or takes it offline. Offline asks
// first: the traffic between the Hubs stops.
func (s *Server) cascadeOnlineAction(w http.ResponseWriter, r *http.Request) {
	c, ok := s.cascadeParse(w, r)
	if !ok {
		return
	}
	v, ok := formValue(r.PostForm, "online")
	if !ok || (v != "1" && v != "0") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	want := v == "1"
	unlock, ok := s.cascadeLocked(w, r, c, "cascades.not_found")
	if !ok {
		return
	}
	defer unlock()
	if c.online == want {
		s.redirect(w, r, c.url("cascades.unchanged"))
		return
	}
	if !want && !c.confirmed {
		s.confirm(w, r, ConfirmData{
			TitleKey: "cascades.offline_head", BodyKey: "cascades.confirm_offline", Args: []any{isolate(c.name), isolate(c.hub)},
			Action: "/cascades/online", Fields: c.fields("online", "0"), Back: c.backURL(), Danger: true,
		})
		return
	}
	action, method, done := "cascade_offline", "SetLinkOffline", "cascades.offline_done"
	call := s.d.API.SetLinkOffline
	if want {
		action, method, done = "cascade_online", "SetLinkOnline", "cascades.online_done"
		call = s.d.API.SetLinkOnline
	}
	outcome, err := s.cascadeWrite(r, c, action, method, call)
	switch outcome {
	case WriteOK:
		s.redirect(w, r, c.url(done))
		return
	case WriteRefused:
		if cascadeGone(err) {
			s.redirect(w, r, "/cascades?notice=cascades.not_found")
			return
		}
		s.cascadeWriteResult(w, r, c.sess, method, outcome, err, nil)
		return
	}
	// Uncertain: never repeated. Say where the cascade is.
	st, ok := s.cascadeNow(r, c)
	switch {
	case !ok:
		s.cascadeWriteResult(w, r, c.sess, method, outcome, err, nil)
	case st == cascadeAbsent:
		s.redirect(w, r, "/cascades?notice=cascades.not_found")
	case (st == cascadeOnline) == want:
		s.redirect(w, r, c.url(done))
	default:
		s.cascadeWriteResult(w, r, c.sess, method, outcome, err, s.cascadeDisplay(r, c, st))
	}
}

// cascadeDisplay is the text of where the cascade is.
func (s *Server) cascadeDisplay(r *http.Request, c *cascadeCall, state int) *WriteDisplay {
	key := map[int]string{cascadeAbsent: "cascades.current_absent", cascadeOffline: "cascades.current_offline", cascadeOnline: "cascades.current_online"}[state]
	return &WriteDisplay{Text: s.text(r, key, isolate(c.name))}
}

// cascadeReconnect takes an online cascade offline and puts it online again,
// after a confirmation. Each of the two writes is sent once: when the first is
// uncertain or refused the second is not sent, and when the second is
// uncertain or refused it is not repeated. The page says where the cascade is.
func (s *Server) cascadeReconnect(w http.ResponseWriter, r *http.Request) {
	c, ok := s.cascadeParse(w, r)
	if !ok {
		return
	}
	unlock, ok := s.cascadeLocked(w, r, c, "cascades.not_found")
	if !ok {
		return
	}
	defer unlock()
	if !c.online {
		s.redirect(w, r, c.url("cascades.reconnect_offline"))
		return
	}
	if !c.confirmed {
		s.confirm(w, r, ConfirmData{
			TitleKey: "cascades.reconnect_head", BodyKey: "cascades.confirm_reconnect", Args: []any{isolate(c.name), isolate(c.hub)},
			Action: "/cascades/reconnect", Fields: c.fields(), Back: c.backURL(),
		})
		return
	}
	outcome, err := s.cascadeWrite(r, c, "cascade_reconnected", "SetLinkOffline", s.d.API.SetLinkOffline)
	switch outcome {
	case WriteRefused:
		if cascadeGone(err) {
			s.redirect(w, r, "/cascades?notice=cascades.not_found")
			return
		}
		s.cascadeWriteResult(w, r, c.sess, "SetLinkOffline", outcome, err, nil)
		return
	case WriteUncertain:
		// It may be offline or not: nothing more is sent.
		st, ok := s.cascadeNow(r, c)
		switch {
		case !ok:
			s.cascadeWriteResult(w, r, c.sess, "SetLinkOffline", outcome, err, nil)
		case st == cascadeAbsent:
			s.redirect(w, r, "/cascades?notice=cascades.not_found")
		default:
			s.cascadeWriteResult(w, r, c.sess, "SetLinkOffline", outcome, err, s.cascadeDisplay(r, c, st))
		}
		return
	}
	outcome, err = s.cascadeWrite(r, c, "cascade_reconnected", "SetLinkOnline", s.d.API.SetLinkOnline)
	if outcome == WriteOK {
		s.redirect(w, r, c.url("cascades.reconnected"))
		return
	}
	if outcome == WriteRefused && errors.Is(err, rpc.ErrUnauthorized) {
		s.cascadeWriteResult(w, r, c.sess, "SetLinkOnline", outcome, err, nil)
		return
	}
	// Refused or uncertain: not repeated; what the server has now decides.
	st, ok := s.cascadeNow(r, c)
	switch {
	case !ok:
		s.cascadeWriteResult(w, r, c.sess, "SetLinkOnline", WriteUncertain, err, nil)
	case st == cascadeAbsent:
		s.redirect(w, r, "/cascades?notice=cascades.not_found")
	case st == cascadeOnline:
		s.redirect(w, r, c.url("cascades.reconnected"))
	default:
		s.redirect(w, r, c.url("cascades.reconnect_left_offline"))
	}
}

// cascadeDelete deletes a cascade, always after a confirmation. An active one
// is closed at once: the server accepts it (spec 3.25).
func (s *Server) cascadeDelete(w http.ResponseWriter, r *http.Request) {
	c, ok := s.cascadeParse(w, r)
	if !ok {
		return
	}
	unlock, ok := s.cascadeLocked(w, r, c, "cascades.already_deleted")
	if !ok {
		return
	}
	defer unlock()
	if !c.confirmed {
		data := ConfirmData{
			TitleKey: "cascades.delete_head", BodyKey: "cascades.confirm_delete", Args: []any{isolate(c.name), isolate(c.hub)},
			Action: "/cascades/delete", Fields: c.fields(), Back: c.backURL(), Danger: true,
		}
		if c.online {
			data.Notes = []ConfirmNote{{Text: s.text(r, "cascades.delete_active")}}
		}
		s.confirm(w, r, data)
		return
	}
	outcome, err := s.cascadeWrite(r, c, "cascade_deleted", "DeleteLink", s.d.API.DeleteLink)
	switch outcome {
	case WriteOK:
		s.redirect(w, r, "/cascades?notice=cascades.deleted")
		return
	case WriteRefused:
		if cascadeGone(err) {
			s.redirect(w, r, "/cascades?notice=cascades.already_deleted")
			return
		}
		s.cascadeWriteResult(w, r, c.sess, "DeleteLink", outcome, err, nil)
		return
	}
	st, ok := s.cascadeNow(r, c)
	switch {
	case !ok:
		s.cascadeWriteResult(w, r, c.sess, "DeleteLink", outcome, err, nil)
	case st == cascadeAbsent:
		s.redirect(w, r, "/cascades?notice=cascades.deleted")
	default:
		s.cascadeWriteResult(w, r, c.sess, "DeleteLink", outcome, err, &WriteDisplay{Text: s.text(r, "cascades.current_present", isolate(c.name))})
	}
}
