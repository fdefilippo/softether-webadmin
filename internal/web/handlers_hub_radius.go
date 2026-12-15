// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Properties of a Virtual Hub, RADIUS server tab (spec 4): the RADIUS
// server the Hub asks to check the users with RADIUS authentication. The
// shared secret is write-only: GetHubRadius returns it, and the panel never
// puts it in a page, a log or an audit record.

const (
	// radiusDefaultPort and radiusDefaultInterval are what the form proposes
	// while no RADIUS server is set, as Server Manager does.
	radiusDefaultPort     = 1812
	radiusDefaultInterval = 1000
	// radiusIntervalMin and radiusIntervalMax bound the retry interval, in
	// milliseconds.
	radiusIntervalMin = 1000
	radiusIntervalMax = 15000
	// radiusHostMax and radiusSecretMax are the longest host and shared
	// secret the server keeps, in bytes.
	radiusHostMax   = 255
	radiusSecretMax = 255
	// radiusHostSeparators are what the Hub splits the host into names on
	// (ParseToken in Cedar/Radius.c): a host made only of them names no
	// server.
	radiusHostSeparators = " ,;\t"
)

// errRadiusRestricted is the server refusing a RADIUS server where the
// enterprise functions are limited (GSF_DISABLE_RADIUS_AUTH): SetHubRadius
// with a name answers ERR_NOT_SUPPORTED_FUNCTION_ON_OPENSOURCE.
const errRadiusRestricted = 147

// hubRadiusNotices are the notices the RADIUS server tab shows, by catalog
// key; the value tells whether the notice warns.
var hubRadiusNotices = map[string]bool{
	"hubradius.saved":       false,
	"hubradius.removed":     false,
	"hubradius.not_applied": true,
	"hubradius.unverified":  true,
}

// radiusURL is the RADIUS server tab of the Hub hub.
func radiusURL(hub string) string { return hubURL("/hub/properties/radius", hub) }

// hubRadiusData is the model of the RADIUS server tab. InUse tells whether the
// Hub has a RADIUS server (a name that is not empty); the other fields are what
// the form shows: the server's settings, or what was typed when the form is
// shown again (Port and Interval as typed, then). There is no secret: the form
// never carries one back.
type hubRadiusData struct {
	hubPage
	InUse       bool
	Use         bool
	Host        string
	Port        string
	Interval    string
	EmptySecret bool
	IntervalMin int
	IntervalMax int
}

// readHubRadius reads the RADIUS server settings of the Hub hub, secret
// included: the caller decides what to keep of it.
func (s *Server) readHubRadius(ctx context.Context, sess *Session, hub string) (rpcapi.Radius, error) {
	return s.d.API.GetHubRadius(ctx, sess.Cred, rpcapi.Radius{HubName: hub})
}

// radiusMember answers err when it is the server saying that it is a cluster
// member (ERR_NOT_SUPPORTED, 33: a member has no RADIUS server of its own), with
// the page of that and no form. It reports whether it did. The read and the
// save of the tab both use it.
func (s *Server) radiusMember(w http.ResponseWriter, r *http.Request, err error) bool {
	if !rpc.IsNotSupported(err) {
		return false
	}
	s.errorText(w, r, http.StatusConflict, "hubradius.member", hubURL("/hub/properties", hubFrom(r.Context()).Name))
	return true
}

// loadHubRadius reads the Hub of the request, its Admin Options and its RADIUS
// server into d, and returns the RADIUS server as read, secret included. When
// ok is false it has answered the request.
func (s *Server) loadHubRadius(w http.ResponseWriter, r *http.Request, sess *Session, d *hubRadiusData) (cur rpcapi.Radius, ok bool) {
	// openHubPage, but with the cluster member answered as such: on a member
	// the read of the Admin Options of the Hub is the first call to be refused
	// with 33, before GetHubRadius is made.
	found, method, gen, err := s.loadHubPage(r, sess, &d.hubPage)
	switch {
	case s.radiusMember(w, r, err):
		return cur, false
	case err != nil:
		s.readFailed(w, r, sess, method, gen, err)
		return cur, false
	case !found:
		s.hubNotFound(w, r, sess)
		return cur, false
	}
	gen, err = s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		cur, err = s.readHubRadius(ctx, sess, d.Hub)
		return err
	})
	if s.radiusMember(w, r, err) || s.hubReadErr(w, r, sess, "GetHubRadius", gen, err) {
		return rpcapi.Radius{}, false
	}
	d.Tabs = hubPropsTabs(d.Hub)
	d.IntervalMin, d.IntervalMax = radiusIntervalMin, radiusIntervalMax
	d.InUse = cur.RadiusServerName != ""
	port, interval := cur.RadiusPort, cur.RadiusRetryInterval
	if !d.InUse {
		port, interval = radiusDefaultPort, radiusDefaultInterval
	}
	d.Use, d.Host = d.InUse, cur.RadiusServerName
	d.Port, d.Interval = strconv.FormatUint(uint64(port), 10), strconv.FormatUint(uint64(interval), 10)
	return cur, true
}

// hubRadius is the RADIUS server tab.
func (s *Server) hubRadius(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubRadiusData
	if _, ok := s.loadHubRadius(w, r, sess, &d); !ok {
		return
	}
	s.hubNoticeIn(r, &d.hubPage, hubRadiusNotices)
	s.rnd.Page(w, r, "hub_radius", d)
}

// radiusForm is the form of the tab as sent. Host, Port and Interval are as
// typed; Secret and Secret2 are the shared secret and its confirmation, which
// only ever go to the server.
type radiusForm struct {
	Use, EmptySecret     bool
	Host, Port, Interval string
	Secret, Secret2      string
}

// parseRadiusForm reads the form of the tab. ok is false when a field is
// repeated or a box has a value other than "1": the form was not made by the
// page.
func parseRadiusForm(v url.Values) (f radiusForm, ok bool) {
	for name, dst := range map[string]*string{"host": &f.Host, "port": &f.Port, "interval": &f.Interval, "secret": &f.Secret, "secret2": &f.Secret2} {
		if *dst, ok = formValue(v, name); !ok {
			return radiusForm{}, false
		}
	}
	for name, dst := range map[string]*bool{"use": &f.Use, "empty_secret": &f.EmptySecret} {
		box, single := formValue(v, name)
		if !single || (box != "" && box != "1") {
			return radiusForm{}, false
		}
		*dst = box == "1"
	}
	return f, true
}

// typed reports whether the form has settings typed into it: a host, a
// secret or its confirmation, or the empty secret box ticked. The port and
// the interval are not counted: the form always has them.
func (f radiusForm) typed() bool {
	return strings.TrimSpace(f.Host) != "" || f.Secret != "" || f.Secret2 != "" || f.EmptySecret
}

// request is the SetHubRadius the form asks for on the Hub hub, whose RADIUS
// server is cur, or the catalog keys of what is wrong with its fields, by
// field. Without Use it is the request that turns RADIUS off (Server
// Manager's: name and secret empty, port and interval 0) and no field is
// read; but with RADIUS already off, settings typed without the Use box are
// an error on the box rather than thrown away. The host is sent trimmed at
// the edges, the secret as typed. Secret fields left empty, without the empty
// secret box, keep the secret of cur, which only a RADIUS server in use has.
// A secret typed is never shown again: when the form comes back with errors,
// the secret field asks for it again, unless it has an error of its own.
func (f radiusForm) request(hub string, cur rpcapi.Radius) (req rpcapi.Radius, errs map[string]string) {
	req, errs = f.check(hub, cur)
	if len(errs) > 0 && (f.Secret != "" || f.Secret2 != "") && errs["secret"] == "" {
		errs["secret"] = "hubradius.secret_retype"
	}
	return req, errs
}

// check is request without the error that asks to type the secret again.
func (f radiusForm) check(hub string, cur rpcapi.Radius) (req rpcapi.Radius, errs map[string]string) {
	req.HubName = hub
	if !f.Use {
		if cur.RadiusServerName == "" && f.typed() {
			return rpcapi.Radius{}, map[string]string{"use": "hubradius.use_required"}
		}
		return req, nil
	}
	errs = map[string]string{}
	host := strings.TrimSpace(f.Host)
	switch {
	case strings.Trim(host, radiusHostSeparators) == "":
		errs["host"] = "hubradius.host_required"
	case !utf8.ValidString(host) || hasControl(host):
		errs["host"] = "hubradius.host_bad"
	case len(host) > radiusHostMax:
		errs["host"] = "hubradius.host_too_long"
	}
	port, err := strconv.ParseUint(f.Port, 10, 16)
	if err != nil || port == 0 {
		errs["port"] = "hubradius.port_bad"
	}
	interval, err := strconv.ParseUint(f.Interval, 10, 32)
	if err != nil || interval < radiusIntervalMin || interval > radiusIntervalMax {
		errs["interval"] = "hubradius.interval_bad"
	}
	secret := cur.RadiusSecret
	switch {
	case f.Secret != "" || f.Secret2 != "":
		switch {
		case f.EmptySecret:
			errs["secret"] = "hubradius.secret_conflict"
		case f.Secret != f.Secret2:
			errs["secret2"] = "hubradius.secret_mismatch"
		case !utf8.ValidString(f.Secret) || hasControl(f.Secret):
			errs["secret"] = "hubradius.secret_bad"
		case len(f.Secret) > radiusSecretMax:
			errs["secret"] = "hubradius.secret_too_long"
		}
		secret = f.Secret
	case f.EmptySecret:
		secret = ""
	case cur.RadiusServerName == "":
		errs["secret"] = "hubradius.secret_required"
	}
	if len(errs) > 0 {
		return rpcapi.Radius{}, errs
	}
	req.RadiusServerName, req.RadiusPort, req.RadiusSecret, req.RadiusRetryInterval = host, uint32(port), secret, uint32(interval)
	return req, nil
}

// radiusApplied reports whether got, read back after the write of sent, is
// what was sent: no RADIUS server when it was turned off, otherwise the same
// host, port, interval and secret.
func radiusApplied(sent, got rpcapi.Radius) bool {
	if sent.RadiusServerName == "" {
		return got.RadiusServerName == ""
	}
	return got.RadiusServerName == sent.RadiusServerName && got.RadiusPort == sent.RadiusPort &&
		got.RadiusRetryInterval == sent.RadiusRetryInterval && got.RadiusSecret == sent.RadiusSecret
}

// hubRadiusSave saves the RADIUS server of the Hub (spec 4): under the lock of
// the Hub it reads the RADIUS server (the secret to send again when the
// secret fields are empty), checks the form, asks before turning off a RADIUS
// server in use, sends SetHubRadius and reads back. The secret is never in a
// page, the audit or the log: the form shown again leaves it empty, and the
// audit names the host and port, or "off".
func (s *Server) hubRadiusSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	f, ok := parseRadiusForm(r.PostForm)
	confirm, single := formValue(r.PostForm, "confirm")
	if !ok || !single || (confirm != "" && confirm != "yes") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubRadiusData
	cur, ok := s.loadHubRadius(w, r, sess, &d)
	if !ok {
		return
	}
	req, errs := f.request(d.Hub, cur)
	if len(errs) > 0 {
		d.Use, d.Host, d.Port, d.Interval, d.EmptySecret = f.Use, f.Host, f.Port, f.Interval, f.EmptySecret
		d.Errors = map[string]string{}
		for field, key := range errs {
			var args []any
			if key == "hubradius.interval_bad" {
				args = []any{radiusIntervalMin, radiusIntervalMax}
			}
			d.Errors[field] = s.text(r, key, args...)
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "hub_radius", d)
		return
	}
	if !f.Use && cur.RadiusServerName != "" && confirm != "yes" {
		// The confirmation posts the Hub alone: turning off reads no field,
		// sends no secret, and a confirmation is not settings typed should
		// RADIUS be off by the time it comes back.
		s.confirm(w, r, ConfirmData{
			TitleKey: "hubradius.off_head", BodyKey: "hubradius.off_body", Args: []any{isolate(d.Hub)},
			Action: "/hub/properties/radius",
			Fields: map[string]string{"hub": d.Hub},
			Back:   radiusURL(d.Hub), Danger: true,
		})
		return
	}
	object := "off"
	if req.RadiusServerName != "" {
		object = req.RadiusServerName + ":" + strconv.FormatUint(uint64(req.RadiusPort), 10)
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHubRadius"}, func(ctx context.Context) error {
		_, err := s.d.API.SetHubRadius(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_radius_set", Role: roleOf(sess), Hub: d.Hub, Object: object, Method: "SetHubRadius", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetHubRadius", outcome, err, s.hubRadiusCurrent(r, sess, d.Hub))
		return
	default:
		var api *rpc.APIError
		switch {
		case s.radiusMember(w, r, err):
		case s.hubGone(w, r, sess, err): // deleted since the read
		case errors.As(err, &api) && api.Code == errRadiusRestricted:
			s.errorPage(w, r, http.StatusBadGateway, ErrorData{
				Message: s.text(r, "error.api", api.Code),
				Detail:  s.text(r, "hubradius.restricted"),
				Back:    radiusURL(d.Hub),
			})
		default:
			// No Admin Option guards the RADIUS server: a 52 is the
			// plain denial.
			s.hubWriteFailed(w, r, sess, "SetHubRadius", outcome, err, nil, "")
		}
		return
	}
	var got rpcapi.Radius
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readHubRadius(ctx, sess, d.Hub)
		return err
	})
	notice := "hubradius.saved"
	if !f.Use {
		notice = "hubradius.removed"
	}
	switch {
	case err != nil:
		// The write went through, and the audit says so: a page of errors
		// would say the opposite. The tab shows what there is.
		s.observe(gen, err)
		notice = "hubradius.unverified"
	case !radiusApplied(req, got):
		notice = "hubradius.not_applied"
	}
	s.redirect(w, r, withNotice(radiusURL(d.Hub), notice))
}

// hubRadiusCurrent is the reconciliation text of an uncertain save: the host
// and port of the RADIUS server the Hub has now, or that it has none; never
// the secret. Nil when it could not be read.
func (s *Server) hubRadiusCurrent(r *http.Request, sess *Session, hub string) *WriteDisplay {
	var got rpcapi.Radius
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readHubRadius(ctx, sess, hub)
		return err
	})
	switch {
	case !ok:
		return nil
	case got.RadiusServerName == "":
		return &WriteDisplay{Text: s.text(r, "hubradius.current_none", isolate(hub))}
	}
	return &WriteDisplay{Text: s.text(r, "hubradius.current", isolate(hub), isolate(got.RadiusServerName), got.RadiusPort)}
}
