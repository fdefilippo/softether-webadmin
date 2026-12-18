// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The VPN Azure tab and the Keep-alive e ICMP/DNS tab of the Internet services
// page (spec Tappa 7a, 6.4, 6.5 and 6.7). They emulate the "VPN Azure Setting"
// window and the "Keep Alive Internet Connection" and "VPN over ICMP / DNS"
// settings of Server Manager. All of it takes effect at once, without a
// restart of the server.

const (
	// azurePath and keepPath are the two tabs; specialPath is the route that
	// saves the listeners, whose page is the keep tab.
	azurePath   = internetPath + "/azure"
	keepPath    = internetPath + "/keep"
	specialPath = internetPath + "/special"
	// keepHostMax is the longest host name the panel sends, in bytes.
	keepHostMax = 255
	// keepIntervalMin and keepIntervalMax are the limits of the interval of
	// the keep-alive packets, in seconds: the server moves a value outside
	// them to the nearest in silence.
	keepIntervalMin, keepIntervalMax = 5, 600
	// keepProtocolMax is the last protocol: 0 TCP, 1 UDP.
	keepProtocolMax = 1
	// azureSuffix is the domain of the VPN Azure hostnames.
	azureSuffix = ".vpnazure.net"
)

// miscNotices are the notices the two tabs show, by catalog key; the value
// tells whether the notice warns.
var miscNotices = map[string]bool{
	"internet.saved":       false,
	"internet.not_applied": true,
	"internet.unverified":  true,
}

// miscSaved are the notices of the saves of the two tabs.
var miscSaved = saveNotices{"internet.saved", "internet.not_applied", "internet.unverified"}

// What the Azure tab can do on this server.
const (
	azureUsable      = ""
	azureNeedsDDNS   = "ddns_off"
	azureCluster     = "cluster"
	azureUnavailable = "absent"
)

// azureData is the model of the VPN Azure tab. State says whether the tab can
// switch the service (azureUsable) or why it cannot; Status and Hostname are
// set when it can.
type azureData struct {
	Tabs       []Tab
	State      string
	Status     rpcapi.AzureStatus
	Hostname   string
	Notice     string
	NoticeWarn bool
}

// StatusKey is the catalog key of the state of VPN Azure.
func (d azureData) StatusKey() string { return azureStateKey(&d.Status) }

// readAzure reads whether VPN Azure exists on the server and its state into
// d. method is the call that failed, if err is not nil. VPN Azure exists with
// a DDNS client on a stand-alone server: the reason it does not is put first
// that of the DDNS, as the spec words it.
func (s *Server) readAzure(ctx context.Context, sess *Session, d *azureData) (method string, err error) {
	base, method, err := s.readInternetBase(ctx, sess)
	if err != nil {
		return method, err
	}
	switch {
	case !base.DDNS:
		d.State = azureNeedsDDNS
		return "", nil
	case !base.Standalone:
		d.State = azureCluster
		return "", nil
	}
	d.Status, err = s.d.API.GetAzureStatus(ctx, sess.Cred)
	if rpc.IsNotSupported(err) {
		d.State, err = azureUnavailable, nil
	}
	if err != nil {
		return "GetAzureStatus", err
	}
	if d.Status.IsEnabled && base.Status.CurrentHostName != "" {
		d.Hostname = base.Status.CurrentHostName + azureSuffix
	}
	return "", nil
}

// loadAzure reads the model of the VPN Azure tab. When it returns false it
// has answered the request.
func (s *Server) loadAzure(w http.ResponseWriter, r *http.Request, sess *Session) (d azureData, ok bool) {
	d.Tabs = internetTabs()
	method := ""
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.readAzure(ctx, sess, &d)
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return d, false
	}
	return d, true
}

// azurePage is the VPN Azure tab.
func (s *Server) azurePage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, ok := s.loadAzure(w, r, sess)
	if !ok {
		return
	}
	d.Notice, d.NoticeWarn = s.queryNotice(r, miscNotices)
	s.rnd.Page(w, r, "server_internet_azure", d)
}

// azureSave switches VPN Azure on or off: SetAzureStatus, then a read to see
// what the server holds. The call takes effect at once and needs no
// confirmation.
func (s *Server) azureSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	on, ok := switchValue(r.PostForm, "enabled")
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock("azure")
	defer unlock()
	d, ok := s.loadAzure(w, r, sess)
	if !ok {
		return
	}
	if d.State != azureUsable {
		s.rnd.PageStatus(w, r, http.StatusConflict, "server_internet_azure", d)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetAzureStatus"}, func(ctx context.Context) error {
		_, err := s.d.API.SetAzureStatus(ctx, sess.Cred, rpcapi.AzureStatus{IsEnabled: on})
		return err
	})
	s.audit(r, audit.Event{Action: "azure_set", Role: roleServerAdmin, Object: onOff(on), Method: "SetAzureStatus", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetAzureStatus", outcome, err, s.azureCurrent(r, sess))
		return
	default:
		if rpc.IsNotSupported(err) {
			d.State = azureUnavailable
			s.rnd.PageStatus(w, r, http.StatusConflict, "server_internet_azure", d)
			return
		}
		s.renderWriteResult(w, r, sess, "SetAzureStatus", outcome, err, nil)
		return
	}
	s.saveReread(w, r, azurePath, miscSaved, func(ctx context.Context) (bool, error) {
		got, err := s.d.API.GetAzureStatus(ctx, sess.Cred)
		return got.IsEnabled == on, err
	})
}

// azureCurrent is the reconciliation text of an uncertain save: the state of
// VPN Azure now. Nil when it could not be read.
func (s *Server) azureCurrent(r *http.Request, sess *Session) *WriteDisplay {
	var got rpcapi.AzureStatus
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetAzureStatus(ctx, sess.Cred)
		return err
	})
	if !ok {
		return nil
	}
	return &WriteDisplay{Text: s.text(r, "internet.azure_current", s.text(r, azureStateKey(&got)))}
}

// keepData is the model of the Keep-alive e ICMP/DNS tab. Keep is what the
// server holds; Special the two listeners, SpecialKnown false when the server
// has none (it answers 33). Input is what the keep form shows, by field name
// (enabled, host, port, protocol, interval): the server's setting, or what
// was typed when the form is shown again. Errors is the message of each
// field in error.
type keepData struct {
	Tabs         []Tab
	Keep         rpcapi.Keep
	Special      rpcapi.SpecialListener
	SpecialKnown bool
	Input        map[string]string
	Errors       map[string]string
	Notice       string
	NoticeWarn   bool
}

// keepFields are the fields of the keep form in the order of the page.
var keepFields = []string{"host", "port", "protocol", "interval"}

// Focus tells whether field is the first of the keep form with an error, the
// one that takes the focus.
func (d keepData) Focus(field string) bool {
	for _, f := range keepFields {
		if d.Errors[f] != "" {
			return f == field
		}
	}
	return false
}

// ProtocolKnown tells whether the menu has a value to show among its two.
func (d keepData) ProtocolKnown() bool {
	n, err := strconv.ParseUint(d.Input["protocol"], 10, 32)
	return err == nil && n <= keepProtocolMax
}

// ProtocolSelected tells whether the option i is the one to select.
func (d keepData) ProtocolSelected(i int) bool {
	return d.ProtocolKnown() && d.Input["protocol"] == strconv.Itoa(i)
}

// Protocols are the numbers of the choices, for the template to range over.
func (keepData) Protocols() []int { return []int{0, 1} }

// keepInput is what the keep form shows for the setting k.
func keepInput(k rpcapi.Keep) map[string]string {
	in := map[string]string{
		"host":     k.KeepConnectHost,
		"port":     strconv.FormatUint(uint64(k.KeepConnectPort), 10),
		"protocol": strconv.FormatUint(uint64(k.KeepConnectProtocol), 10),
		"interval": strconv.FormatUint(uint64(k.KeepConnectInterval), 10),
	}
	if k.UseKeepConnect {
		in["enabled"] = "on"
	}
	return in
}

// keepProtocolName is the name of the protocol p in the audit.
func keepProtocolName(p rpcapi.KeepAliveProtocol) string {
	if p == rpcapi.KeepAliveProtocolUDP {
		return "udp"
	}
	return "tcp"
}

// keepObject is the Object of the audit of a save of k.
func keepObject(k rpcapi.Keep) string {
	return onOff(k.UseKeepConnect) + " host=" + k.KeepConnectHost +
		" port=" + strconv.FormatUint(uint64(k.KeepConnectPort), 10) +
		" proto=" + keepProtocolName(k.KeepConnectProtocol) +
		" interval=" + strconv.FormatUint(uint64(k.KeepConnectInterval), 10)
}

// parseKeepForm reads the keep form into the setting it asks for. errs has
// the catalog key of each field without a valid value: a host with a space or
// a control character or of more than 255 bytes, and empty when the
// keep-alive is on (the server would turn it off without a word); a port not
// an integer from 1 to 65535; a protocol other than 0 (TCP) or 1 (UDP); an
// interval not an integer from 5 to 600 (the server would move it in
// silence). With the keep-alive off the host may be empty, but the port and
// the interval are sent all the same and must be in range. The setting is
// meaningful only when errs is empty. ok is false when a field is repeated or
// enabled is not a switch: the form was not made by the page.
func parseKeepForm(v url.Values) (k rpcapi.Keep, errs map[string]string, ok bool) {
	on, ok0 := switchValue(v, "enabled")
	host, ok1 := formValue(v, "host")
	port, ok2 := formValue(v, "port")
	proto, ok3 := formValue(v, "protocol")
	interval, ok4 := formValue(v, "interval")
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 {
		return rpcapi.Keep{}, nil, false
	}
	errs = map[string]string{}
	k.UseKeepConnect = on
	host = strings.TrimSpace(host)
	switch {
	case len(host) > keepHostMax || !utf8.ValidString(host) || strings.ContainsFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
		errs["host"] = "internet.keep_host_bad"
	case host == "" && on:
		errs["host"] = "internet.keep_host_required"
	}
	k.KeepConnectHost = host
	if n, err := strconv.ParseUint(strings.TrimSpace(port), 10, 32); err != nil || n < 1 || n > 65535 {
		errs["port"] = "internet.keep_port_bad"
	} else {
		k.KeepConnectPort = uint32(n)
	}
	if n, err := strconv.ParseUint(strings.TrimSpace(proto), 10, 32); err != nil || n > keepProtocolMax {
		errs["protocol"] = "internet.keep_protocol_bad"
	} else {
		k.KeepConnectProtocol = rpcapi.KeepAliveProtocol(n)
	}
	if n, err := strconv.ParseUint(strings.TrimSpace(interval), 10, 32); err != nil || n < keepIntervalMin || n > keepIntervalMax {
		errs["interval"] = "internet.keep_interval_bad"
	} else {
		k.KeepConnectInterval = uint32(n)
	}
	return k, errs, true
}

// loadKeep reads the keep-alive and the special listeners into the model of
// the tab. When it returns false it has answered the request.
func (s *Server) loadKeep(w http.ResponseWriter, r *http.Request, sess *Session) (d keepData, ok bool) {
	d.Tabs = internetTabs()
	method := "GetKeep"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		if d.Keep, err = s.d.API.GetKeep(ctx, sess.Cred, rpcapi.Keep{}); err != nil {
			return err
		}
		method = "GetSpecialListener"
		d.Special, err = s.d.API.GetSpecialListener(ctx, sess.Cred)
		if rpc.IsNotSupported(err) {
			return nil
		}
		d.SpecialKnown = err == nil
		return err
	})
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return d, false
	}
	d.Input = keepInput(d.Keep)
	return d, true
}

// keepPage is the Keep-alive e ICMP/DNS tab.
func (s *Server) keepPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, ok := s.loadKeep(w, r, sess)
	if !ok {
		return
	}
	d.Notice, d.NoticeWarn = s.queryNotice(r, miscNotices)
	s.rnd.Page(w, r, "server_internet_keep", d)
}

// keepSave saves the keep-alive setting: it checks the form before any call,
// sends SetKeep and reads back. The outcome is judged by the reread alone.
// The save of the listeners on the same tab is independent of this one.
func (s *Server) keepSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r)) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	req, errs, ok := parseKeepForm(r.PostForm)
	if !ok {
		bad()
		return
	}
	unlock := s.objects.Lock("keep")
	defer unlock()
	if len(errs) > 0 {
		d, ok := s.loadKeep(w, r, sess)
		if !ok {
			return
		}
		d.Input = map[string]string{
			"host": r.PostFormValue("host"), "port": r.PostFormValue("port"),
			"protocol": r.PostFormValue("protocol"), "interval": r.PostFormValue("interval"),
		}
		if req.UseKeepConnect {
			d.Input["enabled"] = "on"
		}
		if errs["protocol"] == "" {
			d.Input["protocol"] = strconv.FormatUint(uint64(req.KeepConnectProtocol), 10) // "01" is 1
		} else {
			d.Input["protocol"] = ""
		}
		d.Errors = map[string]string{}
		for field, key := range errs {
			d.Errors[field] = s.text(r, key)
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "server_internet_keep", d)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetKeep"}, func(ctx context.Context) error {
		_, err := s.d.API.SetKeep(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "keep_set", Role: roleServerAdmin, Object: keepObject(req), Method: "SetKeep", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetKeep", outcome, err, s.keepCurrent(r, sess))
		return
	default:
		s.renderWriteResult(w, r, sess, "SetKeep", outcome, err, nil)
		return
	}
	s.saveReread(w, r, keepPath, miscSaved, func(ctx context.Context) (bool, error) {
		got, err := s.d.API.GetKeep(ctx, sess.Cred, rpcapi.Keep{})
		return got == req, err
	})
}

// keepCurrent is the reconciliation text of an uncertain save: the keep-alive
// setting now. Nil when it could not be read.
func (s *Server) keepCurrent(r *http.Request, sess *Session) *WriteDisplay {
	var got rpcapi.Keep
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetKeep(ctx, sess.Cred, rpcapi.Keep{})
		return err
	})
	if !ok {
		return nil
	}
	return &WriteDisplay{Text: s.text(r, "internet.keep_current", s.onOffText(r, got.UseKeepConnect), isolate(got.KeepConnectHost), got.KeepConnectPort)}
}

// onOffText is the catalog text of a state, "acceso" or "spento".
func (s *Server) onOffText(r *http.Request, on bool) string {
	if on {
		return s.text(r, "internet.on")
	}
	return s.text(r, "internet.off")
}

// specialSave saves VPN over ICMP and VPN over DNS. Turning one on may fail
// with 140 or 141 (no socket for ICMP, no port 53 for DNS): the page of the
// error says why, as SoftEther does.
func (s *Server) specialSave(w http.ResponseWriter, r *http.Request) {
	r = withBack(r, keepPath)
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r)) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	icmp, ok1 := switchValue(r.PostForm, "icmp")
	dns, ok2 := switchValue(r.PostForm, "dns")
	if !ok1 || !ok2 {
		bad()
		return
	}
	req := rpcapi.SpecialListener{VpnOverIcmpListener: icmp, VpnOverDnsListener: dns}
	unlock := s.objects.Lock("special")
	defer unlock()
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetSpecialListener"}, func(ctx context.Context) error {
		_, err := s.d.API.SetSpecialListener(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "special_listener_set", Role: roleServerAdmin, Object: "icmp=" + onOff(icmp) + " dns=" + onOff(dns), Method: "SetSpecialListener", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetSpecialListener", outcome, err, s.specialCurrent(r, sess))
		return
	default:
		if rpc.IsNotSupported(err) {
			s.errorText(w, r, http.StatusConflict, "internet.special_unsupported", backURL(r))
			return
		}
		s.renderWriteResult(w, r, sess, "SetSpecialListener", outcome, err, nil)
		return
	}
	s.saveReread(w, r, keepPath, miscSaved, func(ctx context.Context) (bool, error) {
		got, err := s.d.API.GetSpecialListener(ctx, sess.Cred)
		return got == req, err
	})
}

// specialCurrent is the reconciliation text of an uncertain save: the two
// listeners now. Nil when they could not be read.
func (s *Server) specialCurrent(r *http.Request, sess *Session) *WriteDisplay {
	var got rpcapi.SpecialListener
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.d.API.GetSpecialListener(ctx, sess.Cred)
		return err
	})
	if !ok {
		return nil
	}
	return &WriteDisplay{Text: s.text(r, "internet.special_current", s.onOffText(r, got.VpnOverIcmpListener), s.onOffText(r, got.VpnOverDnsListener))}
}
