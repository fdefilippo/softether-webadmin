// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"strconv"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Advanced tab of a cascade: the options of the connection. A save changes
// these fields and nothing else.
//
// The server keeps any value it is given (spec 3.19), so the limits are the
// page's: 1 to 32 TCP connections, at least 1 second between them, any life of a
// connection from 0 (never closed), and half-duplex only with at least 2
// connections. There is no switch for TLS 1.0: vpnserver 5.2.5189 does not read
// it (spec 3.18).
const (
	minCascadeTCP = 1
	maxCascadeTCP = 32
)

// advancedBoxes are the switches of the tab, by form field.
var advancedBoxes = []string{"half_connection", "use_encrypt", "use_compress", "disable_qos", "no_udp_accel"}

// advancedFields are the fields of the form: what a refused save shows again.
var advancedFields = append([]string{"max_connection", "additional_interval", "disconnect_span"}, advancedBoxes...)

// advancedInput is what the form of the tab shows of the cascade as it is.
func advancedInput(v cascadeView) map[string]string {
	u := func(n uint32) string { return strconv.FormatUint(uint64(n), 10) }
	return map[string]string{
		"max_connection": u(v.MaxConnection), "additional_interval": u(v.AdditionalInterval), "disconnect_span": u(v.DisconnectSpan),
		"half_connection": boolText(v.HalfConnection), "use_encrypt": boolText(v.UseEncrypt), "use_compress": boolText(v.UseCompress),
		"disable_qos": boolText(v.DisableQoS), "no_udp_accel": boolText(v.NoUdpAccel),
	}
}

// cascadeAdvancedPage is the Advanced tab.
func (s *Server) cascadeAdvancedPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.cascadeLoad(w, r, false)
	if !ok {
		return
	}
	d.Input = advancedInput(d.View)
	s.rnd.Page(w, r, "cascade", d)
}

// cascadeAdvancedSave saves the options of a cascade. A switch that is not in
// the form is off.
func (s *Server) cascadeAdvancedSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	hub, name, ok := s.cascadePostParams(r)
	boxes := map[string]bool{}
	for _, f := range advancedBoxes {
		on, ok2 := checkboxField(r.PostForm, f)
		boxes[f], ok = on, ok && ok2
	}
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	s.saveCascade(w, r, sess, hub, name, "advanced", s.advancedEdit(r, boxes))
}

// advancedEdit is the edit of the Advanced tab. Every number is digits only; a
// problem is shown under its field and nothing is sent.
func (s *Server) advancedEdit(r *http.Request, boxes map[string]bool) func(l *rpcapi.CreateLink) map[string]string {
	return func(l *rpcapi.CreateLink) map[string]string {
		errs := map[string]string{}
		fail := s.cascadeFail(r, errs)
		tcp, ok := digitsUint32(r.PostForm.Get("max_connection"))
		tcpOK := ok && tcp >= minCascadeTCP && tcp <= maxCascadeTCP
		if !tcpOK {
			fail("max_connection", "cascades.adv_max_bad")
		}
		interval, ok := digitsUint32(r.PostForm.Get("additional_interval"))
		if !ok || interval < 1 {
			fail("additional_interval", "cascades.adv_interval_bad")
		}
		span, ok := digitsUint32(r.PostForm.Get("disconnect_span"))
		if !ok {
			fail("disconnect_span", "cascades.adv_span_bad")
		}
		// The server accepts half-duplex with one connection and then uses none of
		// it; the page asks for two or more. With no valid count there is nothing
		// to judge it by.
		if boxes["half_connection"] && tcpOK && tcp < 2 {
			fail("half_connection", "cascades.adv_half_few")
		}
		if len(errs) > 0 {
			return errs
		}
		l.MaxConnection, l.AdditionalConnectionInterval, l.ConnectionDisconnectSpan = tcp, interval, span
		l.HalfConnection, l.UseEncrypt, l.UseCompress = boxes["half_connection"], boxes["use_encrypt"], boxes["use_compress"]
		l.DisableQoS, l.NoUdpAcceleration = boxes["disable_qos"], boxes["no_udp_accel"]
		return nil
	}
}
