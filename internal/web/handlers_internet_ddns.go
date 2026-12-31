// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The DDNS tab of the Internet services page (spec Tappa 7a, 4 and 6.3): the
// state of the Dynamic DNS client, the change of its hostname, and the proxy
// it reaches the service through. It emulates the "Dynamic DNS Setting"
// window of Server Manager (SmDDnsDlg).

const (
	// ddnsPath is the DDNS tab.
	ddnsPath = internetPath + "/ddns"
	// ddnsHostnameMax is the longest hostname the panel sends, in bytes: the
	// field SoftEther copies a name into holds 31 (DDNS_MAX_HOSTNAME), and
	// the server refuses a longer one with 135.
	ddnsHostnameMax = 31
	// ddnsChangeTimeout is how long ChangeDDnsClientHostname may take: the
	// server waits up to 15 s to connect to the DDNS service and 60 s for
	// its answer, and the call is made once. The Server field of the same
	// name starts with it; the tests shorten that.
	ddnsChangeTimeout = 150 * time.Second
	// ddnsChangeMargin is the time the detached context of the write has
	// beyond the call's own limit, so that the call's limit is the one that
	// ends it.
	ddnsChangeMargin = 5 * time.Second
	// ddnsProxyTypeMax is the last proxy type: 0 direct, 1 HTTP, 2 SOCKS.
	ddnsProxyTypeMax = 2
	// ddnsProxyFieldMax is the longest host, user name or password of the
	// proxy the panel sends, in bytes.
	ddnsProxyFieldMax = 255
)

// ddnsNotices are the notices the tab shows, by catalog key; the value tells
// whether the notice warns.
var ddnsNotices = map[string]bool{
	"internet.ddns_hostname_saved": false,
	"internet.ddns_proxy_saved":    false,
	"internet.ddns_not_applied":    true,
	"internet.ddns_unverified":     true,
}

// ddnsData is the model of the tab. On: the DDNS client runs. ProxyKnown: the
// server answered GetDDnsInternetSetting or, on Stable 4.x, its own spelling
// GetDDnsInternetSettng, so the proxy can be set; neither answered otherwise. Proxy is what the server
// holds without its password and custom header: HasPassword says there is a
// password. Input is what the forms show, by field name; Errors is the
// message of each field in error.
type ddnsData struct {
	Tabs       []Tab
	On         bool
	Status     rpcapi.DDnsClientStatus
	StatusErrs []string
	ProxyKnown bool
	ProxyErr   bool
	// proxyMethods is the pair of methods that answered the read of the
	// proxy; zero until it is read.
	proxyMethods ddnsProxyMethods
	Proxy        rpcapi.InternetSetting
	HasPassword  bool
	Input        map[string]string
	Errors       map[string]string
	Notice       string
	NoticeWarn   bool
	// CertName is the full name of the DDNS client when the page proposes to
	// put it on the certificate of the server (ddnsCertName), "" when it does
	// not. CertChanged says that the page follows a change of the hostname
	// that was verified: the proposal is then an invitation, a note otherwise.
	CertName    string
	CertChanged bool
}

// Fqdn is the full name of the DDNS client.
func (d ddnsData) Fqdn() string { return ddnsFqdn(d.Status) }

// CertURL is the page of the certificate of the server with CertName in the
// common name of its "generate" form.
func (d ddnsData) CertURL() string {
	return "/server/certificate?" + url.Values{"cn": {d.CertName}}.Encode() + "#generate"
}

// ddnsFqdn is the full name of the DDNS client of status st: the one the
// server says, or the hostname with the suffix.
func ddnsFqdn(st rpcapi.DDnsClientStatus) string {
	if st.CurrentFqdn != "" {
		return st.CurrentFqdn
	}
	if st.CurrentHostName != "" {
		return st.CurrentHostName + st.DnsSuffix
	}
	return ""
}

// statusErrors are the last errors of the DDNS client, one text per address
// family that has one: "IPv4: text". A code the tables of SoftEther errors know
// is shown in their words in lang, one they do not in the string the server
// sent, and a code alone as the number.
func statusErrors(lang string, st rpcapi.DDnsClientStatus) []string {
	var out []string
	for _, e := range []struct {
		family, text string
		code         uint32
	}{{"IPv4", st.ErrStr_IPv4, st.Err_IPv4}, {"IPv6", st.ErrStr_IPv6, st.Err_IPv6}} {
		text := ""
		if e.code != 0 {
			text = softetherErrorText(lang, int(e.code))
		}
		if text == "" {
			text = strings.TrimSpace(e.text)
		}
		if text == "" && e.code != 0 {
			text = strconv.FormatUint(uint64(e.code), 10)
		}
		if text != "" {
			out = append(out, e.family+": "+text)
		}
	}
	return out
}

// Focus tells whether field is the first of the forms with an error, the one
// that takes the focus.
func (d ddnsData) Focus(field string) bool {
	for _, f := range []string{"hostname", "proxy_type", "proxy_host", "proxy_port", "proxy_user", "proxy_password"} {
		if d.Errors[f] != "" {
			return f == field
		}
	}
	return false
}

// TypeKnown tells whether the menu has a value to show among its three.
func (d ddnsData) TypeKnown() bool {
	n, err := strconv.ParseUint(d.Input["proxy_type"], 10, 32)
	return err == nil && n <= ddnsProxyTypeMax
}

// TypeSelected tells whether the option i is the one to select.
func (d ddnsData) TypeSelected(i int) bool {
	return d.TypeKnown() && d.Input["proxy_type"] == strconv.Itoa(i)
}

// ProxyTypes are the numbers of the types, for the template to range over.
func (ddnsData) ProxyTypes() []int { return []int{0, 1, 2} }

// ddnsInput is what the forms show for the hostname and the proxy set.
func ddnsInput(st rpcapi.DDnsClientStatus, set rpcapi.InternetSetting) map[string]string {
	port := ""
	if set.ProxyPort != 0 {
		port = strconv.FormatUint(uint64(set.ProxyPort), 10)
	}
	return map[string]string{
		"hostname":   st.CurrentHostName,
		"proxy_type": strconv.FormatUint(uint64(set.ProxyType), 10),
		"proxy_host": set.ProxyHostName,
		"proxy_port": port,
		"proxy_user": set.ProxyUsername,
	}
}

// readDDnsStatus reads the status of the DDNS client; off is true when the
// server has none (it answers 33).
func (s *Server) readDDnsStatus(ctx context.Context, sess *Session) (st rpcapi.DDnsClientStatus, off bool, err error) {
	st, err = s.d.API.GetDDnsClientStatus(ctx, sess.Cred)
	if rpc.IsNotSupported(err) {
		return st, true, nil
	}
	return st, false, err
}

// ddnsProxyMethods are the names of the methods that read and write the proxy
// of the DDNS client: the 5.x ones, or the ones Stable 4.x has, which spells
// them "Settng". The zero value is the 5.x pair.
type ddnsProxyMethods struct{ stable bool }

// Get is the method that reads the proxy.
func (m ddnsProxyMethods) Get() string {
	if m.stable {
		return "GetDDnsInternetSettng"
	}
	return "GetDDnsInternetSetting"
}

// Set is the method that writes the proxy.
func (m ddnsProxyMethods) Set() string {
	if m.stable {
		return "SetDDnsInternetSettng"
	}
	return "SetDDnsInternetSetting"
}

// readDDnsProxy reads the proxy of the DDNS client with the 5.x method and, if
// the server answers 33, with the spelling of Stable 4.x. m is the pair of
// methods that answered, or the last one tried; known is false when neither
// does. The spelling is found on every call, never remembered: the server
// may have been replaced.
func (s *Server) readDDnsProxy(ctx context.Context, sess *Session) (set rpcapi.InternetSetting, known bool, m ddnsProxyMethods, err error) {
	set, err = s.d.API.GetDDnsInternetSetting(ctx, sess.Cred)
	if !rpc.IsNotSupported(err) {
		return set, err == nil, m, err
	}
	m.stable = true
	set, err = s.d.API.GetDDnsInternetSettng(ctx, sess.Cred)
	if rpc.IsNotSupported(err) {
		return rpcapi.InternetSetting{}, false, m, nil
	}
	// The 4.x structure has no CustomHttpHeader: whatever the reply holds in
	// its place is not the server's.
	set.CustomHttpHeader = ""
	return set, err == nil, m, err
}

// What loadDDns does about the proxy: not read (the change of the hostname
// has no use for it), read with a refusal of the server leaving the tab as it
// is (the page), read and required (the save of the proxy).
const (
	proxySkip = iota
	proxyLenient
	proxyStrict
)

// loadDDns reads the status and, if the client runs and mode says so, the
// proxy of the DDNS into the model; cur is the proxy as the server holds it,
// with its password and custom header, for a save to send back. When it
// returns false it has answered the request.
func (s *Server) loadDDns(w http.ResponseWriter, r *http.Request, sess *Session, mode int) (d ddnsData, cur rpcapi.InternetSetting, ok bool) {
	d.Tabs = internetTabs()
	method := "GetDDnsClientStatus"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		st, off, err := s.readDDnsStatus(ctx, sess)
		if err != nil || off || mode == proxySkip {
			d.On, d.Status = err == nil && !off, st
			return err
		}
		d.On, d.Status = true, st
		cur, d.ProxyKnown, d.proxyMethods, err = s.readDDnsProxy(ctx, sess)
		method = d.proxyMethods.Get()
		var api *rpc.APIError
		if mode == proxyLenient && errors.As(err, &api) {
			d.ProxyErr = true
			return nil
		}
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return d, cur, false
	}
	d.StatusErrs = statusErrors(Negotiate(r), d.Status)
	d.Proxy, d.HasPassword = cur, cur.ProxyPassword != ""
	d.Proxy.ProxyPassword, d.Proxy.CustomHttpHeader = "", ""
	d.Input = ddnsInput(d.Status, cur)
	return d, cur, true
}

// ddnsPage is the DDNS tab.
func (s *Server) ddnsPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, _, ok := s.loadDDns(w, r, sess, proxyLenient)
	if !ok {
		return
	}
	d.Notice, d.NoticeWarn = s.queryNotice(r, ddnsNotices)
	// After a change that was not applied or not verified the page says that
	// the name is not the one asked for, or is in doubt: it proposes no
	// certificate for it.
	if d.On && !d.NoticeWarn {
		d.CertName = s.ddnsCertName(r, sess, d.Fqdn())
		d.CertChanged = d.Notice != "" && r.URL.Query().Get("notice") == "internet.ddns_hostname_saved"
	}
	s.rnd.Page(w, r, "server_internet_ddns", d)
}

// ddnsCertName is fqdn, the full name of the DDNS client, when the page is to
// propose it for the certificate of the server, and "" when it is not: as
// Server Manager does when its DDNS window closes (SmDDnsDlg), the proposal
// is for a self-signed certificate whose CN is another name, since a client
// of MS-SSTP that connects to the DDNS name needs the certificate to bear
// it. A certificate that has the name among its DNS names bears it too, and
// one a certificate authority issued is not to be replaced by a self-signed
// one. A name the "generate" form would refuse is not proposed. The read of
// the certificate is one more call for the page: when it fails the page has
// no proposal and is otherwise as it was, so the failure is only logged.
func (s *Server) ddnsCertName(r *http.Request, sess *Session, fqdn string) string {
	if !validCN(fqdn) || len(fqdn) > maxCertCN {
		return ""
	}
	var pair rpcapi.KeyPair
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		pair, err = s.d.API.GetServerCert(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.observe(gen, err)
		s.d.Audit.Slog().Debug("server certificate not read for the DDNS tab", "method", "GetServerCert", "err", err.Error())
		return ""
	}
	sum, err := certutil.Summarize(pair.Cert)
	if err != nil {
		s.d.Audit.Slog().Debug("server certificate not read for the DDNS tab", "method", "GetServerCert", "err", err.Error())
		return ""
	}
	if !sum.SelfSigned || certBearsName(sum, fqdn) {
		return ""
	}
	return fqdn
}

// certBearsName reports whether the certificate has name as its CN or among
// its DNS names, compared without regard to case as host names are.
func certBearsName(sum certutil.Summary, name string) bool {
	return strings.EqualFold(sum.CommonName, name) ||
		slices.ContainsFunc(sum.DNSNames, func(n string) bool { return strings.EqualFold(n, name) })
}

// ddnsFieldErrors puts the messages of errs (catalog keys by field) into d.
func (s *Server) ddnsFieldErrors(r *http.Request, d *ddnsData, errs map[string]string) {
	d.Errors = map[string]string{}
	for field, key := range errs {
		d.Errors[field] = s.text(r, key)
	}
}

// ddnsRefuse answers a save to a server that cannot take it with the tab: the
// DDNS client is off, or the proxy cannot be set (ProxyKnown false).
func (s *Server) ddnsRefuse(w http.ResponseWriter, r *http.Request, d ddnsData) {
	d.Input = nil
	s.rnd.PageStatus(w, r, http.StatusConflict, "server_internet_ddns", d)
}

// ddnsHostnameSave changes the hostname of the DDNS client: it checks the
// name, asks for confirmation (the old name stops working), then sends
// ChangeDDnsClientHostname once, with the time the DDNS service needs. The
// call is never repeated: an uncertain outcome is judged by reading the
// status back.
func (s *Server) ddnsHostnameSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r)) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	host, ok1 := formValue(r.PostForm, "hostname")
	confirmed, ok2 := formValue(r.PostForm, "confirm")
	if !ok1 || !ok2 || (confirmed != "" && confirmed != "yes") {
		bad()
		return
	}
	host = strings.TrimSpace(host)
	key := ddnsHostnameError(host)
	// The "ddns" lock is for the change itself, which the proxy save must not
	// run beside (it answers busy while the lock is held): only a confirmed
	// request with a valid name takes it, before it reads the status it
	// judges the change by. A validation error and the confirmation page
	// hold nothing, so they never make a proxy save busy.
	unlock := func() {}
	if confirmed == "yes" && key == "" {
		unlock = s.objects.Lock("ddns")
	}
	defer unlock()
	// The proxy is read only for a page that shows the whole tab.
	mode := proxySkip
	if key != "" {
		mode = proxyLenient
	}
	d, _, ok := s.loadDDns(w, r, sess, mode)
	if !ok {
		return
	}
	if !d.On {
		s.ddnsRefuse(w, r, d)
		return
	}
	if key != "" {
		d.Input["hostname"] = host
		s.ddnsFieldErrors(r, &d, map[string]string{"hostname": key})
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "server_internet_ddns", d)
		return
	}
	if confirmed != "yes" {
		s.confirm(w, r, ConfirmData{
			TitleKey: "internet.ddns_hostname_confirm", Args: []any{isolate(host)},
			BodyKey: "internet.ddns_hostname_confirm_body", Action: ddnsPath + "/hostname",
			Fields: map[string]string{"hostname": host}, Back: ddnsPath, Danger: true,
			Notes: []ConfirmNote{{Text: s.text(r, "internet.ddns_hostname_old", isolate(d.Status.CurrentHostName))}},
		})
		return
	}
	// The status was read after the lock: a second click, or a second
	// administrator, that waited for a change in flight finds the name
	// already in place. Nothing is sent and, as for a change of the Internet
	// services that changes nothing, nothing is audited.
	if strings.EqualFold(d.Status.CurrentHostName, host) {
		s.redirect(w, r, withNotice(ddnsPath, "internet.ddns_hostname_saved"))
		return
	}
	timeout := s.ddnsChangeTimeout
	// The server of the panel gives a response 60 s: the change may take
	// longer, so the deadline is moved, from now that the locks are held, and
	// again when the call is over for what follows (Flush, reread).
	s.extendWriteDeadline(w, timeout+ddnsChangeMargin+writeTimeout)
	outcome, err := s.execWriteOutsideGate(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "ChangeDDnsClientHostname"}, timeout+ddnsChangeMargin, func(ctx context.Context) error {
		_, err := s.d.API.ChangeDDnsClientHostname(rpc.WithCallTimeout(ctx, timeout), sess.Cred, rpcapi.Test{StrValue: host})
		return err
	})
	s.extendWriteDeadline(w, 2*writeTimeout)
	s.audit(r, audit.Event{Action: "ddns_hostname_set", Role: roleServerAdmin, Object: host, Method: "ChangeDDnsClientHostname", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "ChangeDDnsClientHostname", outcome, err, s.ddnsHostnameCurrent(r, sess))
		return
	default:
		if rpc.IsNotSupported(err) {
			s.ddnsRefuse(w, r, ddnsData{Tabs: internetTabs()})
			return
		}
		s.renderWriteResult(w, r, sess, "ChangeDDnsClientHostname", outcome, err, nil)
		return
	}
	s.saveReread(w, r, ddnsPath, saveNotices{"internet.ddns_hostname_saved", "internet.ddns_not_applied", "internet.ddns_unverified"}, func(ctx context.Context) (bool, error) {
		got, _, err := s.readDDnsStatus(ctx, sess)
		return strings.EqualFold(got.CurrentHostName, host), err
	})
}

// extendWriteDeadline moves the deadline of the response of the request to d
// from now, past the WriteTimeout of the HTTP server. A response that has no
// deadline (a test's) keeps its own; any other failure is logged.
func (s *Server) extendWriteDeadline(w http.ResponseWriter, d time.Duration) {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.d.Audit.Slog().Warn("write deadline of the response not moved", "err", err.Error())
	}
}

// ddnsHostnameError is the catalog key of what is wrong with the hostname
// host, "" if nothing is: empty, or more than 31 bytes. The rest is the
// service's to judge (it refuses with 134, 136, 137 or 133).
func ddnsHostnameError(host string) string {
	switch {
	case host == "":
		return "internet.ddns_hostname_required"
	case len(host) > ddnsHostnameMax:
		return "internet.ddns_hostname_long"
	}
	return ""
}

// ddnsHostnameCurrent is the reconciliation text of an uncertain change of
// the hostname: the one the server reports now. Nil when it could not be read.
func (s *Server) ddnsHostnameCurrent(r *http.Request, sess *Session) *WriteDisplay {
	var got rpcapi.DDnsClientStatus
	var off bool
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, off, err = s.readDDnsStatus(ctx, sess)
		return err
	})
	if !ok || off {
		return nil
	}
	return &WriteDisplay{Text: s.text(r, "internet.ddns_current", isolate(got.CurrentHostName))}
}

// ddnsProxyForm is the proxy form read: the setting without the password and
// the custom header, the password typed, whether to clear the saved one.
type ddnsProxyForm struct {
	set      rpcapi.InternetSetting
	password string
	clear    bool
}

// parseDDnsProxyForm reads the form of the proxy. errs has the catalog key of
// each field without a valid value: a type that is not 0, 1 or 2; with a
// type other than 0 a host that is empty, has a space or a control character
// or is of more than 255 bytes, and a port that is not an integer from 1 to
// 65535; a user name or a password of more than 255 bytes or with a control
// character; a password typed together with the box that clears it. A direct
// connection (type 0) ignores the other fields, as Server Manager does: they
// are sent empty. ok is false when a field is repeated or the box has a value
// other than "on": the form was not made by the page.
func parseDDnsProxyForm(v url.Values) (f ddnsProxyForm, errs map[string]string, ok bool) {
	typ, ok1 := formValue(v, "proxy_type")
	host, ok2 := formValue(v, "proxy_host")
	port, ok3 := formValue(v, "proxy_port")
	user, ok4 := formValue(v, "proxy_user")
	pw, ok5 := formValue(v, "proxy_password")
	clear, ok6 := switchValue(v, "proxy_clear")
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return f, nil, false
	}
	errs = map[string]string{}
	n, err := strconv.ParseUint(strings.TrimSpace(typ), 10, 32)
	if err != nil || n > ddnsProxyTypeMax {
		errs["proxy_type"] = "internet.ddns_proxy_type_bad"
		return f, errs, true
	}
	f.set.ProxyType = rpcapi.ProxyType(n)
	if n == 0 {
		return f, errs, true
	}
	host = strings.TrimSpace(host)
	if host == "" || len(host) > ddnsProxyFieldMax || !utf8.ValidString(host) || strings.ContainsFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		errs["proxy_host"] = "internet.ddns_proxy_host_bad"
	}
	f.set.ProxyHostName = host
	if p, err := strconv.ParseUint(strings.TrimSpace(port), 10, 32); err != nil || p < 1 || p > 65535 {
		errs["proxy_port"] = "internet.ddns_proxy_port_bad"
	} else {
		f.set.ProxyPort = uint32(p)
	}
	if !ddnsProxyText(user) {
		errs["proxy_user"] = "internet.ddns_proxy_user_bad"
	}
	f.set.ProxyUsername = user
	switch {
	case !ddnsProxyText(pw):
		errs["proxy_password"] = "internet.ddns_proxy_password_bad"
	case pw != "" && clear:
		errs["proxy_password"] = "internet.ddns_proxy_pw_both"
	}
	f.password, f.clear = pw, clear
	return f, errs, true
}

// ddnsProxyText tells whether s is fit for the user name or the password of
// the proxy: up to 255 bytes of valid UTF-8 without a control character.
func ddnsProxyText(s string) bool {
	return len(s) <= ddnsProxyFieldMax && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// ddnsProxyObject is the Object of the audit of a save of the proxy: never
// the password or the custom header.
func ddnsProxyObject(s rpcapi.InternetSetting) string {
	return "type=" + strconv.FormatUint(uint64(s.ProxyType), 10) + " host=" + s.ProxyHostName + " port=" + strconv.FormatUint(uint64(s.ProxyPort), 10)
}

// ddnsProxySave saves the proxy of the DDNS client: read, change what the
// form holds, write. The password stays the server's unless one is typed or
// the box clears it, and the custom header, which the panel does not show,
// is sent back as read (SetDDnsInternetSetting replaces the whole setting).
// A Stable 4.x server has the same methods spelled ...Settng and no custom
// header: the save uses the spelling that answered the read of the same
// request.
// The outcome is judged by the reread: the reply of the write is the request.
func (s *Server) ddnsProxySave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	form, errs, ok := parseDDnsProxyForm(r.PostForm)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	// A change of the hostname holds the lock for as long as the DDNS service
	// takes (up to ddnsChangeTimeout, past the write timeout of the server):
	// a save of the proxy that waited would answer too late for the browser
	// and still write afterwards. It does not wait and writes nothing.
	unlock, free := s.objects.TryLock("ddns")
	if !free {
		s.errorText(w, r, http.StatusConflict, "internet.ddns_busy", ddnsPath)
		return
	}
	defer unlock()
	d, cur, ok := s.loadDDns(w, r, sess, proxyStrict)
	if !ok {
		return
	}
	if !d.On || !d.ProxyKnown {
		s.ddnsRefuse(w, r, d)
		return
	}
	if len(errs) > 0 {
		d.Input = map[string]string{
			"hostname":   d.Status.CurrentHostName,
			"proxy_type": "",
			"proxy_host": strings.TrimSpace(r.PostFormValue("proxy_host")),
			"proxy_port": strings.TrimSpace(r.PostFormValue("proxy_port")),
			"proxy_user": r.PostFormValue("proxy_user"),
		}
		if errs["proxy_type"] == "" {
			d.Input["proxy_type"] = strconv.FormatUint(uint64(form.set.ProxyType), 10)
		}
		s.ddnsFieldErrors(r, &d, errs)
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "server_internet_ddns", d)
		return
	}
	req := form.set
	req.CustomHttpHeader = cur.CustomHttpHeader // always empty with the 4.x spelling
	if req.ProxyType != rpcapi.ProxyTypeDirect && !form.clear {
		req.ProxyPassword = form.password
		if form.password == "" {
			req.ProxyPassword = cur.ProxyPassword
		}
	}
	setMethod := d.proxyMethods.Set()
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: setMethod}, func(ctx context.Context) error {
		call := s.d.API.SetDDnsInternetSetting
		if d.proxyMethods.stable {
			call = s.d.API.SetDDnsInternetSettng
		}
		_, err := call(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "ddns_proxy_set", Role: roleServerAdmin, Object: ddnsProxyObject(req), Method: setMethod, Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, setMethod, outcome, err, s.ddnsProxyCurrent(r, sess))
		return
	default:
		if rpc.IsNotSupported(err) {
			d.ProxyKnown = false
			s.ddnsRefuse(w, r, d)
			return
		}
		s.renderWriteResult(w, r, sess, setMethod, outcome, err, nil)
		return
	}
	s.saveReread(w, r, ddnsPath, saveNotices{"internet.ddns_proxy_saved", "internet.ddns_not_applied", "internet.ddns_unverified"}, func(ctx context.Context) (bool, error) {
		got, _, _, err := s.readDDnsProxy(ctx, sess)
		return got == req, err
	})
}

// ddnsProxyCurrent is the reconciliation text of an uncertain save of the
// proxy: the type, host and port the server holds now, never the password.
// Nil when it could not be read.
func (s *Server) ddnsProxyCurrent(r *http.Request, sess *Session) *WriteDisplay {
	var got rpcapi.InternetSetting
	var known bool
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, known, _, err = s.readDDnsProxy(ctx, sess)
		return err
	})
	if !ok || !known {
		return nil
	}
	if got.ProxyType == rpcapi.ProxyTypeDirect {
		return &WriteDisplay{Text: s.text(r, "internet.ddns_proxy_current_direct")}
	}
	typ := s.text(r, "internet.ddns_proxy_type_other", strconv.FormatUint(uint64(got.ProxyType), 10))
	if uint32(got.ProxyType) <= ddnsProxyTypeMax {
		typ = s.text(r, "internet.ddns_proxy_type_"+strconv.FormatUint(uint64(got.ProxyType), 10))
	}
	return &WriteDisplay{Text: s.text(r, "internet.ddns_proxy_current", typ, isolate(got.ProxyHostName), got.ProxyPort)}
}
