// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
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

// The Syslog tab of the Log page of the server (spec 6a, 5.4): whether the
// VPN Server sends its logs to a syslog server, which logs, and where. It
// emulates the "Syslog Send Function" window of Server Manager (SmSyslog).

const (
	// syslogTypeMax is the last SaveType: 0 none, 1 the server log, 2 that and
	// the security logs of the Virtual Hubs, 3 all of them and the packet logs.
	syslogTypeMax = 3
	// syslogHostMax is the longest host name the panel sends, in bytes.
	syslogHostMax = 255
	// syslogDefaultPort is the port Server Manager shows for a port that is 0.
	syslogDefaultPort = 514
	// syslogCap is the capability of the server that tells it has the function.
	syslogCap = "b_support_syslog"
	// errSyslogRegion is the refusal of SetSysLog where SoftEther has disabled
	// the function by the region of the server.
	errSyslogRegion = 147
)

// syslogNotices are the notices the tab shows, by catalog key; the value tells
// whether the notice warns.
var syslogNotices = map[string]bool{
	"syslog.saved":       false,
	"syslog.not_applied": true,
	"syslog.unverified":  true,
}

// syslogData is the model of the tab. Setting is what the server holds. Input
// is what the form shows, by field name (type, host, port): the server's
// setting, or what was typed when the form is shown again, the field with an
// error as typed, but for the menu, which has no value then. Errors is the
// message of each field in error.
type syslogData struct {
	Tabs       []Tab
	Setting    rpcapi.SyslogSetting
	Supported  bool
	Input      map[string]string
	Errors     map[string]string
	Notice     string
	NoticeWarn bool
}

// TypeKnown tells whether the menu has a value to show among its four.
func (d syslogData) TypeKnown() bool {
	n, err := strconv.ParseUint(d.Input["type"], 10, 32)
	return err == nil && n <= syslogTypeMax
}

// TypeSelected tells whether the option i is the one to select.
func (d syslogData) TypeSelected(i int) bool {
	return d.TypeKnown() && d.Input["type"] == strconv.Itoa(i)
}

// Types are the numbers of the choices, for the template to range over.
func (syslogData) Types() []int { return []int{0, 1, 2, 3} }

// syslogPort is the port as the form shows it: 0 is 514.
func syslogPort(p uint32) string {
	if p == 0 {
		p = syslogDefaultPort
	}
	return strconv.FormatUint(uint64(p), 10)
}

// syslogInput is what the form shows for the setting set.
func syslogInput(set rpcapi.SyslogSetting) map[string]string {
	return map[string]string{
		"type": strconv.FormatUint(uint64(set.SaveType), 10),
		"host": set.Hostname,
		"port": syslogPort(set.Port),
	}
}

// syslogObject is the Object of the audit of a save of s.
func syslogObject(s rpcapi.SyslogSetting) string {
	return fmt.Sprintf("type=%d host=%s port=%d", uint32(s.SaveType), s.Hostname, s.Port)
}

// parseSyslogForm reads the form of the tab into the setting it asks for.
// errs has the catalog key of each field without a valid value: type not an
// integer from 0 to 3, a host with a space or a control character or of more
// than 255 bytes, a port not an integer from 1 to 65535; with a type other
// than 0 an empty host or an empty port too (the server would turn the syslog
// off without a word). With type 0 an empty port is sent as 0, a host as it
// is. The setting is meaningful only when errs is empty. ok is false when a
// field is repeated: the form was not made by the page.
func parseSyslogForm(v url.Values) (set rpcapi.SyslogSetting, errs map[string]string, ok bool) {
	typ, ok1 := formValue(v, "type")
	host, ok2 := formValue(v, "host")
	port, ok3 := formValue(v, "port")
	if !ok1 || !ok2 || !ok3 {
		return rpcapi.SyslogSetting{}, nil, false
	}
	errs = map[string]string{}
	n, err := strconv.ParseUint(typ, 10, 32)
	if err != nil || n > syslogTypeMax {
		errs["type"] = "syslog.choose"
	}
	set.SaveType = rpcapi.SyslogSaveType(n)
	host = strings.TrimSpace(host)
	switch {
	case len(host) > syslogHostMax || !utf8.ValidString(host) || strings.ContainsFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
		errs["host"] = "syslog.host_bad"
	case host == "" && n != 0 && errs["type"] == "":
		errs["host"] = "syslog.host_required"
	}
	set.Hostname = host
	port = strings.TrimSpace(port)
	switch p, err := strconv.ParseUint(port, 10, 32); {
	case port == "":
		if n != 0 && errs["type"] == "" {
			errs["port"] = "syslog.port_required"
		}
	case err != nil || p < 1 || p > 65535:
		errs["port"] = "syslog.port_bad"
	default:
		set.Port = uint32(p)
	}
	return set, errs, true
}

// readSyslog reads the syslog setting of the server.
func (s *Server) readSyslog(ctx context.Context, sess *Session) (rpcapi.SyslogSetting, error) {
	return s.d.API.GetSysLog(ctx, sess.Cred, rpcapi.SyslogSetting{})
}

// loadSyslog reads whether the server has the function and, if it does, its
// setting, into d. When it returns false it has answered the request.
func (s *Server) loadSyslog(w http.ResponseWriter, r *http.Request, sess *Session) (d syslogData, ok bool) {
	d.Tabs = serverLogTabs()
	method := "GetCaps"
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		caps, err := s.d.API.GetCaps(ctx, sess.Cred)
		if err != nil {
			return err
		}
		if !capsBool(caps, syslogCap) {
			return nil
		}
		d.Supported = true
		method = "GetSysLog"
		d.Setting, err = s.readSyslog(ctx, sess)
		return err
	})
	if rpc.IsNotSupported(err) && method == "GetSysLog" {
		d.Supported, err = false, nil
	}
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return d, false
	}
	d.Input = syslogInput(d.Setting)
	return d, true
}

// syslogPage is the Syslog tab.
func (s *Server) syslogPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, ok := s.loadSyslog(w, r, sess)
	if !ok {
		return
	}
	if key := r.URL.Query().Get("notice"); key != "" {
		if warn, ok := syslogNotices[key]; ok {
			d.Notice, d.NoticeWarn = s.text(r, key), warn
		}
	}
	s.rnd.Page(w, r, "server_syslog", d)
}

// syslogSave saves the syslog setting: it checks the form, reads the setting
// under the lock, sends SetSysLog and reads back. The outcome is judged by
// the reread alone: the reply of SetSysLog is the request, not the state.
func (s *Server) syslogSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	req, errs, ok := parseSyslogForm(r.PostForm)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock("syslog")
	defer unlock()
	d, ok := s.loadSyslog(w, r, sess)
	if !ok {
		return
	}
	if !d.Supported {
		d.Input = nil
		s.rnd.PageStatus(w, r, http.StatusConflict, "server_syslog", d)
		return
	}
	if len(errs) > 0 {
		d.Input = map[string]string{"type": r.PostFormValue("type"), "host": r.PostFormValue("host"), "port": r.PostFormValue("port")}
		if errs["type"] != "" {
			d.Input["type"] = ""
		} else {
			d.Input["type"] = strconv.FormatUint(uint64(req.SaveType), 10) // "01" is 1
		}
		d.Errors = map[string]string{}
		for field, key := range errs {
			d.Errors[field] = s.text(r, key)
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "server_syslog", d)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetSysLog"}, func(ctx context.Context) error {
		_, err := s.d.API.SetSysLog(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "syslog_set", Role: roleServerAdmin, Object: syslogObject(req), Method: "SetSysLog", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetSysLog", outcome, err, s.syslogCurrent(r, sess))
		return
	default:
		var api *rpc.APIError
		switch {
		case errors.As(err, &api) && api.Code == errSyslogRegion:
			s.errorPage(w, r, http.StatusBadGateway, ErrorData{
				Message: s.text(r, "error.api", api.Code),
				Detail:  s.text(r, "syslog.region_disabled"),
				Back:    backURL(r),
			})
		case rpc.IsNotSupported(err):
			s.errorText(w, r, http.StatusConflict, "syslog.unsupported", backURL(r))
		default:
			s.renderWriteResult(w, r, sess, "SetSysLog", outcome, err, nil)
		}
		return
	}
	var got rpcapi.SyslogSetting
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readSyslog(ctx, sess)
		return err
	})
	notice := "syslog.saved"
	switch {
	case err != nil:
		// The write went through, and the audit says so: a page of errors
		// would say the opposite. The tab shows what there is.
		s.observe(gen, err)
		notice = "syslog.unverified"
	case got != req:
		notice = "syslog.not_applied"
	}
	s.redirect(w, r, withNotice(syslogPath, notice))
}

// syslogPath is the Syslog tab.
const syslogPath = "/server/log/syslog"

// syslogCurrent is the reconciliation text of an uncertain save: what the
// server sends now and where. Nil when it could not be read.
func (s *Server) syslogCurrent(r *http.Request, sess *Session) *WriteDisplay {
	var got rpcapi.SyslogSetting
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readSyslog(ctx, sess)
		return err
	})
	if !ok {
		return nil
	}
	what := s.text(r, "syslog.type_other", uint32(got.SaveType))
	if uint32(got.SaveType) <= syslogTypeMax {
		what = s.text(r, fmt.Sprintf("syslog.type_%d", got.SaveType))
	}
	host := s.text(r, "syslog.no_host")
	if got.Hostname != "" {
		host = isolate(got.Hostname)
	}
	return &WriteDisplay{Text: s.text(r, "syslog.current", what, host, syslogPort(got.Port))}
}
