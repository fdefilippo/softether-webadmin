// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// cascadesNotices are the notices the Cascade connections page and the page of
// a cascade show, by catalog key.
var cascadesNotices = map[string]bool{
	"cascades.not_found":              true,
	"cascades.created":                true,
	"cascades.created_offline":        true,
	"cascades.online_done":            true,
	"cascades.offline_done":           true,
	"cascades.unchanged":              true,
	"cascades.reconnected":            true,
	"cascades.reconnect_left_offline": true,
	"cascades.reconnect_offline":      true,
	"cascades.deleted":                true,
	"cascades.already_deleted":        true,
	"cascades.saved":                  true,
	"cascades.saved_online":           true,
	"cascades.renamed":                true,
	"cascades.no_presented_cert":      true,
}

// cascadeRow is a row of the Cascade connections table. Host and RemoteHub
// are the destination: EnumLink does not return the port, so the table does
// not show it. LastError is the SoftEther error code of the last failed
// attempt, 0 for none.
type cascadeRow struct {
	Hub, Name, Host, RemoteHub string
	Online, Connected          bool
	LastError                  uint32
}

// StatusURL is the URL of the Status tab of the cascade.
func (c cascadeRow) StatusURL() string { return cascadeURL("/cascades/status", c.Hub, c.Name) }

// cascadesData is the model of the Cascade connections page, whichever tab it
// shows. Hubs are the local Hubs the form offers; HubErrors the Hubs whose
// cascades could not be read. NotStandalone is a server that is a cluster
// controller or member: it has no cascade connections. Input holds what the
// create form shows again, never a secret.
type cascadesData struct {
	Rows          []cascadeRow
	HubErrors     []string
	Hubs          []string
	NotStandalone bool
	Notice, Error string
	// NoticeWarn is a notice that reports less than the success asked for.
	NoticeWarn    bool
	Errors, Input map[string]string // by field name
	Tabs          []Tab
	// Hub is the Hub the list is filtered on, as the server spells it: the
	// Virtual Hub Administrator's, or the one the server administrator's link
	// names; "" for the general list.
	Hub string
	// Block is the Admin Option that keeps the Virtual Hub Administrator from
	// changing the cascades (cascadeOption), "" when nothing does.
	Block string
}

// cascadesTabs are the tabs of the list page: the list, and the creation form
// when there is a Hub to create a cascade in. With a Hub (the list filtered
// on it) the tabs keep it.
func cascadesTabs(canCreate bool, hub string) []Tab {
	tabs := []Tab{{Path: "/cascades", Key: "cascades.tab_list"}}
	if canCreate {
		tabs = append(tabs, Tab{Path: "/cascades/new", Key: "cascades.tab_new"})
	}
	if hub != "" {
		for i := range tabs {
			tabs[i].Href = hubURL(tabs[i].Path, hub)
		}
	}
	return tabs
}

// NewURL is the URL of the create tab, filtered on the Hub of the list if any.
func (d cascadesData) NewURL() string {
	if d.Hub == "" {
		return "/cascades/new"
	}
	return hubURL("/cascades/new", d.Hub)
}

// cascadeURL is the URL of a page of the cascade name of the local Hub hub:
// both are query parameters, since names can hold any character.
func cascadeURL(path, hub, name string) string {
	return path + "?" + url.Values{"hub": {hub}, "name": {name}}.Encode()
}

// cascadeLock is the name of the lock that serialises the writes to one
// cascade. A Hub name does not distinguish case; a cascade name does not for
// ASCII letters only, so that "É" and "é" are two cascades.
func cascadeLock(hub, name string) string {
	return "link:" + strings.ToLower(hub) + "/" + asciiLower(name)
}

// asciiLower folds the ASCII letters of s and nothing else.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// Selected reports whether the Hub is the one the create form shows again; the
// first one is the default.
func (d cascadesData) Selected(hub string) bool {
	if want, ok := d.Input["hub"]; ok {
		return want == hub
	}
	return len(d.Hubs) > 0 && d.Hubs[0] == hub
}

// HubValue is the Hub the create form shows in its search field: as sent, the
// first one otherwise.
func (d cascadesData) HubValue() string { return inputOrFirst(d.Input, "hub", d.Hubs) }

// errCascadeHubGone is a list filtered on a Hub that the server does not
// list.
var errCascadeHubGone = errors.New("web: Virtual Hub of the list not found")

// loadCascades reads the server type, the Hubs and the cascades of every Hub
// into d, on failure returning the method that failed. With filter, only the
// Hub of that name (compared as the server does) is read, and d.Hub is its
// name as the server spells it; errCascadeHubGone when the server does not
// list it. A server that is not stand-alone has no cascades and refuses
// EnumLink: it is not asked. A Hub whose EnumLink the server refuses is kept
// in HubErrors and the others are read on; a failure that is not a refusal
// (the connection, a malformed reply) fails the whole read. For a Virtual Hub
// Administrator it also reads whether cascadeOption binds them in their Hub
// (Session.Hub), and d.Hub is that Hub even on a server that is not
// stand-alone. The caller holds an RPC gate mode.
func (s *Server) loadCascades(ctx context.Context, sess *Session, filter string, d *cascadesData) (string, error) {
	*d = cascadesData{}
	cred := sess.Cred
	farm, err := s.d.API.GetFarmSetting(ctx, cred)
	if err != nil {
		return "GetFarmSetting", err
	}
	if farm.ServerType != rpcapi.ServerTypeStandalone {
		d.NotStandalone = true
		if cred.Username != "" {
			d.Hub = sess.Hub
		}
		d.Tabs = cascadesTabs(false, filter)
		return "", nil
	}
	list, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		return "EnumHub", err
	}
	for _, h := range list.HubList {
		if filter != "" {
			if !asciiEqualFold(h.HubName, filter) {
				continue
			}
			d.Hub = h.HubName
		}
		d.Hubs = append(d.Hubs, h.HubName)
		links, err := s.d.API.EnumLink(ctx, cred, rpcapi.EnumLink{HubName: h.HubName})
		if err != nil {
			var api *rpc.APIError
			if !errors.As(err, &api) {
				return "EnumLink", err
			}
			d.HubErrors = append(d.HubErrors, h.HubName)
			continue
		}
		for _, l := range links.LinkList {
			d.Rows = append(d.Rows, cascadeRow{
				Hub: h.HubName, Name: l.AccountName, Host: l.Hostname, RemoteHub: l.TargetHubName,
				Online: l.Online, Connected: l.Connected, LastError: l.LastError,
			})
		}
	}
	if filter != "" && d.Hub == "" {
		return "", errCascadeHubGone
	}
	d.Tabs = cascadesTabs(len(d.Hubs) > 0, d.Hub)
	if len(d.Hubs) > 0 {
		if d.Block, err = s.cascadeBlock(ctx, cred, sess.Hub); err != nil {
			return "GetHubAdminOptions", err
		}
	}
	return "", nil
}

// readCascades reads everything the page shows under one RPC gate hold,
// filtered on filter if not "". On failure it returns the method that failed.
func (s *Server) readCascades(r *http.Request, sess *Session, filter string) (cascadesData, string, uint64, error) {
	var d cascadesData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadCascades(ctx, sess, filter, &d)
		return err
	})
	return d, method, gen, err
}

// readCascadesPage reads the list page filtered on the Hub of the request
// (cascadeAccess): for the Virtual Hub Administrator their own, for the
// server administrator the one the link names, if any. It puts the Hub's
// name as the server spells it in the context, for the menu, or takes it away
// when the Hub is not there. When it cannot go on it has answered the
// request.
func (s *Server) readCascadesPage(w http.ResponseWriter, r *http.Request, sess *Session) (cascadesData, bool) {
	d, method, gen, err := s.readCascades(r, sess, hubFrom(r.Context()).Name)
	switch {
	case errors.Is(err, errCascadeHubGone):
		setHubName(r.Context(), "")
		s.hubNotFound(w, r, sess)
		return d, false
	case err != nil:
		s.readFailed(w, r, sess, method, gen, err)
		return d, false
	}
	setHubName(r.Context(), d.Hub)
	return d, true
}

// LastErrorText is the text of an error code a cascade reports as its last,
// in the language of the page: SoftEther's own message for it, and the code.
// Empty for 0, which is no error.
func (v View) LastErrorText(code uint32) string {
	if code == 0 {
		return ""
	}
	if msg := softetherErrorText(v.Lang, int(code)); msg != "" {
		return v.T("cascades.last_error", code, msg)
	}
	return v.T("cascades.last_error_unknown", code)
}

// cascades is the list tab.
func (s *Server) cascades(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, ok := s.readCascadesPage(w, r, sess)
	if !ok {
		return
	}
	d.Notice, d.NoticeWarn = s.noticeFrom(r)
	s.rnd.Page(w, r, "cascades", d)
}

// cascadesNew is the create tab. A server that is not stand-alone, or that has
// no Hub, has none: it goes to the list, which says why.
func (s *Server) cascadesNew(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, ok := s.readCascadesPage(w, r, sess)
	if !ok {
		return
	}
	if d.NotStandalone || len(d.Hubs) == 0 {
		s.redirect(w, r, "/cascades")
		return
	}
	s.rnd.Page(w, r, "cascades", d)
}

// Limits and codes of the create form. Strings are limited in bytes: the server
// cuts them at 255 without an error (spec 3.23).
const (
	maxCascadeString = 255
	// maxCascadeInput caps what the create form shows again of a field.
	maxCascadeInput = 1024
	// errLinkExists is ERR_LINK_ALREADY_EXISTS; errLinkNoHub is
	// ERR_HUB_NOT_FOUND, CreateLink's answer for a Hub that is gone.
	errLinkExists = 59
	errLinkNoHub  = 8
)

// cascadeNameKeys are the catalog keys of the reasons CheckCascadeName gives.
var cascadeNameKeys = map[error]string{
	softether.ErrCascadeNameEmpty: "cascades.name_empty",
	softether.ErrCascadeNameLong:  "cascades.name_long",
	softether.ErrCascadeNameChars: "cascades.name_chars",
}

// cascadeAuths are the authentication types of the create form.
var cascadeAuths = map[string]rpcapi.ClientAuthType{
	"anonymous": rpcapi.ClientAuthTypeAnonymous,
	"password":  rpcapi.ClientAuthTypeSHA0_Hashed_Password,
	"radius":    rpcapi.ClientAuthTypePlainPassword,
	"cert":      rpcapi.ClientAuthTypeCert,
}

// cascadeInputError shows a request the create form cannot have sent as such
// (malformed, too large) on the error page. It runs before the CSRF check too,
// so it must not call the VPN server.
func (s *Server) cascadeInputError(w http.ResponseWriter, r *http.Request, key string, status int) {
	s.errorText(w, r, status, key, "/cascades/new")
}

// cascadesMultipart reads the create form, which uploads a client certificate
// and key: see pemMultipart.
func (s *Server) cascadesMultipart() func(http.Handler) http.Handler {
	return s.pemMultipart(
		map[string]int{"cert": certificateFileLimit, "key": certificateFileLimit},
		[]string{"csrf", "name", "hub", "host", "port", "remote_hub", "auth", "username", "password", "online"},
		s.cascadeInputError)
}

// cascadeForm is what the create form sent.
type cascadeForm struct {
	name, hub, host, port, remoteHub, auth, username, password string
	online                                                     bool
}

// sameCascade reports whether two cascade names are the same one for the
// server, which folds ASCII letters only.
func sameCascade(a, b string) bool { return asciiLower(a) == asciiLower(b) }

// cascadeFail returns the function that records a problem of a form field in
// errs, in the language of the request; the first problem of a field wins.
func (s *Server) cascadeFail(r *http.Request, errs map[string]string) func(field, key string) {
	return func(field, key string) {
		if _, dup := errs[field]; !dup {
			errs[field] = s.text(r, key)
		}
	}
}

// cascadeEndpoint checks the fields that say where a cascade connects and as
// whom: the host, the port, the remote Hub, the authentication type and the
// shape of the user name. It is the part of the rules that the create form and
// the Connection tab share. The values it accepts go to in; a problem goes to
// fail under the name of the form field.
func (s *Server) cascadeEndpoint(fail func(field, key string), f cascadeForm, in *softether.CascadeInput) {
	if key := cascadeHostKey(f.host, "cascades.host_empty"); key != "" {
		fail("host", key)
	}
	in.Host = f.host
	if n, ok := cascadePort(f.port); !ok {
		fail("port", "cascades.port_bad")
	} else {
		in.Port = n
	}
	if err := softether.CheckHubName(f.remoteHub); err != nil {
		fail("remote_hub", hubNameKeys[err])
	}
	in.RemoteHub = f.remoteHub
	auth, ok := cascadeAuths[f.auth]
	if !ok {
		fail("auth", "cascades.auth_bad")
	}
	in.Auth = auth
	if len(f.username) > maxCascadeString {
		fail("username", "cascades.user_long")
	}
	if badCascadeText(f.username) { // a NUL cuts the name on the server while the hash covers all of it
		fail("username", "cascades.user_bad")
	}
	if ok && f.auth != "anonymous" && strings.TrimSpace(f.username) == "" {
		fail("username", "cascades.user_needed")
	}
	in.Username = f.username
}

// cascadeHostKey is the catalog key of what is wrong with a host name or
// address of a cascade (the server's or the proxy's), or "" when it is
// acceptable. emptyKey is the key for an empty host, which differs by field.
func cascadeHostKey(host, emptyKey string) string {
	switch {
	case host == "":
		return emptyKey
	case len(host) > maxCascadeString:
		return "cascades.host_long"
	case !utf8.ValidString(host) || strings.ContainsFunc(host, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }):
		return "cascades.host_bad"
	}
	return ""
}

// cascadePort reads a TCP port of a cascade form: a number from 1 to 65535.
func cascadePort(raw string) (uint32, bool) {
	n, ok := digitsUint32(raw)
	return n, ok && n >= 1 && n <= 65535
}

// cascadePasswordKey is the catalog key of what is wrong with a typed password
// that is not empty, or "" when it is acceptable.
func cascadePasswordKey(password string) string {
	switch {
	case len(password) > maxCascadeString:
		return "hubs.password_long"
	case badCascadeText(password):
		return "hubs.password_bad"
	}
	return ""
}

// badCascadeText reports whether s cannot be a text field of a cascade (a user,
// a password): it holds a control character, or it is not valid UTF-8, which
// the server would store as it is and the pages could not show. Every text
// field of the cascade forms is checked with it, or with a stricter rule.
func badCascadeText(s string) bool { return !utf8.ValidString(s) || hasControl(s) }

// cascadeCheck validates f against the Hubs the server has and builds the
// request fields from it. A failure is an entry of errs under the name of the
// form field, in the language of the request; the first problem of a field
// wins. Nothing here calls the server.
func (s *Server) cascadeCheck(r *http.Request, hubs []string, f cascadeForm, files pemFiles) (in softether.CascadeInput, errs map[string]string) {
	errs = map[string]string{}
	fail := s.cascadeFail(r, errs)
	if err := softether.CheckCascadeName(f.name); err != nil {
		fail("name", cascadeNameKeys[err])
	}
	in.Name = f.name
	for _, h := range hubs {
		if asciiEqualFold(h, f.hub) {
			in.Hub = h
		}
	}
	if in.Hub == "" {
		fail("hub", "cascades.hub_unknown")
	}
	s.cascadeEndpoint(fail, f, &in)
	if f.auth == "password" || f.auth == "radius" {
		if f.password == "" {
			fail("password", "cascades.password_needed")
		} else if key := cascadePasswordKey(f.password); key != "" {
			fail("password", key)
		}
		in.Password = f.password
	}
	if f.auth == "cert" {
		in.ClientCert, in.ClientKey = s.cascadeCertificate(fail, files["cert"], files["key"])
	}
	return in, errs
}

// cascadeCertificate checks the uploaded client certificate and key, reporting
// through fail, and returns both in DER: the server takes no PEM here (spec
// 3.20). It also asks for an RSA key, which is the only one a cascade
// connects with, and the server never checks.
func (s *Server) cascadeCertificate(fail func(field, key string), certPEM, keyPEM []byte) (certDER, keyDER []byte) {
	haveCert, haveKey := len(strings.TrimSpace(string(certPEM))) > 0, len(strings.TrimSpace(string(keyPEM))) > 0
	if !haveCert {
		fail("cert", "cert.no_cert")
	}
	if !haveKey {
		fail("key", "cert.no_key")
	}
	if !haveCert || !haveKey {
		return nil, nil
	}
	der, _, err := certutil.ParsePair(certPEM, keyPEM)
	if err == nil {
		var key []byte
		if key, err = certutil.RSAKeyDER(keyPEM); err == nil {
			return der, key
		}
	}
	switch {
	case errors.Is(err, certutil.ErrNoCert):
		fail("cert", "cert.no_cert")
	case errors.Is(err, certutil.ErrNoKey):
		fail("key", "cert.no_key")
	case errors.Is(err, certutil.ErrEncryptedKey):
		fail("key", "cert.encrypted_key")
	case errors.Is(err, certutil.ErrKeyMismatch):
		fail("key", "cert.key_mismatch")
	case errors.Is(err, certutil.ErrNotRSA):
		fail("key", "cascades.key_not_rsa")
	default: // not PEM: say which of the two
		if _, kerr := certutil.KeyDER(keyPEM); kerr != nil {
			fail("key", "cert.invalid_pem")
		} else {
			fail("cert", "cert.invalid_pem")
		}
	}
	return nil, nil
}

// cascadeState reads whether the cascade name exists in the Hub now, and if so
// its row, with the name as the server spells it. ok is false when the state
// could not be read. Cascade names fold ASCII letters only.
func (s *Server) cascadeState(r *http.Request, sess *Session, hub, name string) (row rpcapi.EnumLinkItem, exists, ok bool) {
	ok = s.reconcile(r.Context(), func(ctx context.Context) error {
		list, err := s.d.API.EnumLink(ctx, sess.Cred, rpcapi.EnumLink{HubName: hub})
		for _, l := range list.LinkList {
			if sameCascade(l.AccountName, name) {
				row, exists = l, true
			}
		}
		return err
	})
	return row, exists, ok
}

// cascadeCreated leaves the create form for the Status tab of the cascade,
// with the notice key.
func (s *Server) cascadeCreated(w http.ResponseWriter, r *http.Request, hub, name, notice string) {
	s.redirect(w, r, cascadeURL("/cascades/status", hub, name)+"&notice="+notice)
}

// cascadesCreate creates a cascade connection, always offline (the server
// ignores Online on creation), and puts it online afterwards if asked. The
// password, the hash and the key are in the requests only: not in the page, the
// log, the audit.
func (s *Server) cascadesCreate(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	files, ok := pemFilesFrom(r)
	online := r.PostForm.Get("online")
	if !ok || (online != "" && online != "1") {
		s.cascadeInputError(w, r, "error.bad_request", 400)
		return
	}
	// The Hub is the one cascadeAccess let through: the Virtual Hub
	// Administrator's own, or the one the server administrator chose.
	f := cascadeForm{
		name: r.PostForm.Get("name"), hub: hubFrom(r.Context()).Name, host: r.PostForm.Get("host"),
		port: r.PostForm.Get("port"), remoteHub: r.PostForm.Get("remote_hub"), auth: r.PostForm.Get("auth"),
		username: r.PostForm.Get("username"), password: r.PostForm.Get("password"), online: online == "1",
	}
	if sess.Cred.Username == "" {
		// The server administrator's form offers every Hub: shown again, it is
		// the general one, with no Hub's menu group.
		setHubName(r.Context(), "")
	}
	d, method, gen, err := s.readCascades(r, sess, "")
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if d.NotStandalone {
		s.errorText(w, r, http.StatusConflict, "cascades.not_standalone", "/cascades")
		return
	}
	if len(d.Hubs) == 0 {
		s.redirect(w, r, "/cascades")
		return
	}
	in, errs := s.cascadeCheck(r, d.Hubs, f, files)
	// again shows the create form with what was typed, except the password and
	// the files.
	again := func(status int) {
		d.Errors = errs
		d.Input = map[string]string{"online": "0"}
		if f.online {
			d.Input["online"] = "1"
		}
		for k, v := range map[string]string{"name": f.name, "host": f.host, "port": f.port, "remote_hub": f.remoteHub, "username": f.username} {
			if len(v) <= maxCascadeInput {
				d.Input[k] = v
			}
		}
		if _, ok := cascadeAuths[f.auth]; ok {
			d.Input["auth"] = f.auth
		}
		if in.Hub != "" {
			d.Input["hub"] = in.Hub
		}
		s.rnd.PageStatus(w, r, status, "cascades", d)
	}
	if len(errs) > 0 {
		again(http.StatusBadRequest)
		return
	}
	unlock := s.objects.Lock(cascadeLock(in.Hub, in.Name))
	defer unlock()
	// The Hubs again, now that nobody else is creating this cascade: the Hub may
	// be gone since the form was read.
	var hubs []string
	gen, err = s.withRPC(r.Context(), func(ctx context.Context) error {
		list, err := s.d.API.EnumHub(ctx, sess.Cred)
		for _, h := range list.HubList {
			hubs = append(hubs, h.HubName)
		}
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, "EnumHub", gen, err)
		return
	}
	hub := ""
	for _, h := range hubs {
		if asciiEqualFold(h, in.Hub) {
			hub = h
		}
	}
	if hub == "" {
		d.Hubs = hubs
		d.Tabs = cascadesTabs(len(hubs) > 0, "")
		if len(hubs) == 0 {
			s.redirect(w, r, "/cascades")
			return
		}
		in.Hub = ""
		errs["hub"] = s.text(r, "cascades.hub_unknown")
		again(http.StatusConflict)
		return
	}
	in.Hub = hub
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "CreateLink"}, func(ctx context.Context) error {
		// The reply carries the secrets sent: it is not kept.
		_, err := s.d.API.CreateLink(ctx, sess.Cred, softether.NewCascade(in))
		return err
	})
	s.audit(r, audit.Event{Action: "cascade_created", Role: roleOf(sess), Hub: hub, Object: in.Name, Method: "CreateLink", Result: outcome.Result()})
	switch outcome {
	case WriteRefused:
		var api *rpc.APIError
		if errors.As(err, &api) {
			switch api.Code {
			case errLinkExists: // created meanwhile, or a spelling the server folds
				errs["name"] = s.text(r, "cascades.exists")
				again(http.StatusConflict)
				return
			case errLinkNoHub:
				in.Hub = ""
				errs["hub"] = s.text(r, "cascades.hub_unknown")
				again(http.StatusConflict)
				return
			}
		}
		s.cascadeWriteResult(w, r, sess, "CreateLink", outcome, err, nil)
		return
	case WriteUncertain:
		// Never repeated: read what the server has now.
		row, exists, ok := s.cascadeState(r, sess, hub, in.Name)
		switch {
		case !ok:
			s.cascadeWriteResult(w, r, sess, "CreateLink", outcome, err, nil)
		case !exists:
			s.errorText(w, r, http.StatusBadGateway, "cascades.not_created", "/cascades/new", isolate(in.Name))
		case row.Hostname != in.Host || row.TargetHubName != in.RemoteHub:
			// A cascade of that name is there, and it is not the one sent: made
			// meanwhile by someone else. It is not reported as created.
			s.cascadeWriteResult(w, r, sess, "CreateLink", outcome, err,
				&WriteDisplay{Text: s.text(r, "cascades.create_other", isolate(row.AccountName))})
		case f.online && !row.Online:
			// It exists; asked online, it is not: say so, do not switch it blindly.
			s.cascadeCreated(w, r, hub, row.AccountName, "cascades.created_offline")
		default:
			s.cascadeCreated(w, r, hub, row.AccountName, "cascades.created")
		}
		return
	}
	if !f.online {
		s.cascadeCreated(w, r, hub, in.Name, "cascades.created")
		return
	}
	outcome, err = s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetLinkOnline"}, func(ctx context.Context) error {
		_, err := s.d.API.SetLinkOnline(ctx, sess.Cred, rpcapi.Link{HubName: hub, AccountName: in.Name})
		return err
	})
	s.audit(r, audit.Event{Action: "cascade_online", Role: roleOf(sess), Hub: hub, Object: in.Name, Method: "SetLinkOnline", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.cascadeCreated(w, r, hub, in.Name, "cascades.created")
	case WriteRefused:
		if errors.Is(err, rpc.ErrUnauthorized) {
			s.cascadeWriteResult(w, r, sess, "SetLinkOnline", outcome, err, nil)
			return
		}
		// Created, and the server did not put it online: it is offline.
		s.cascadeCreated(w, r, hub, in.Name, "cascades.created_offline")
	default:
		row, exists, ok := s.cascadeState(r, sess, hub, in.Name)
		switch {
		case !ok:
			s.cascadeWriteResult(w, r, sess, "SetLinkOnline", outcome, err, nil)
		case !exists:
			s.redirect(w, r, "/cascades?notice=cascades.not_found")
		case row.Online:
			s.cascadeCreated(w, r, hub, row.AccountName, "cascades.created")
		default:
			s.cascadeCreated(w, r, hub, row.AccountName, "cascades.created_offline")
		}
	}
}
