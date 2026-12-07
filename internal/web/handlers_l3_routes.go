// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// l3GatewayReasons are the catalog keys of the reasons CheckL3Gateway gives
// for a gateway.
var l3GatewayReasons = map[error]string{
	softether.ErrL3NotUnicast:      "l3.route_gw_unicast",
	softether.ErrL3GatewayOutside:  "l3.route_gw_outside",
	softether.ErrL3GatewayReserved: "l3.route_gw_reserved",
}

// l3RouteForm is what the forms of the routing table sent: the switch and the
// route as typed (for a deletion, as the table listed it); restart says that
// the user agreed to stop and restart a started switch.
type l3RouteForm struct {
	name, network, mask, gateway, metric string
	confirm, restart                     bool
}

// l3ReadRouteForm reads the form of a route. It checks only that a switch is
// named: whether it exists is for the server's list to say. When it cannot go
// on it has answered the request.
func (s *Server) l3ReadRouteForm(w http.ResponseWriter, r *http.Request) (l3RouteForm, bool) {
	bad := func() (l3RouteForm, bool) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/l3switches")
		return l3RouteForm{}, false
	}
	if err := r.ParseForm(); err != nil {
		return bad()
	}
	var f l3RouteForm
	var confirm, restart string
	for name, p := range map[string]*string{"name": &f.name, "network": &f.network, "mask": &f.mask, "gateway": &f.gateway,
		"metric": &f.metric, "confirm": &confirm, "restart": &restart} {
		v, ok := formValue(r.PostForm, name)
		if !ok {
			return bad()
		}
		*p = v
	}
	if f.name == "" || (confirm != "" && confirm != "yes") || (restart != "" && restart != "yes") {
		return bad()
	}
	f.confirm, f.restart = confirm == "yes", restart == "yes"
	return f, true
}

// l3Route is a route of the form, converted.
type l3Route struct {
	net     netip.Prefix
	gateway netip.Addr
	metric  uint32
}

// String is the route as the audit and the confirmation say it:
// net/n via gateway metric m.
func (rt l3Route) String() string {
	return rt.net.String() + " via " + rt.gateway.String() + " metric " + strconv.FormatUint(uint64(rt.metric), 10)
}

// l3RouteMetric is the metric of the form: an integer from 1 to 4294967295.
func l3RouteMetric(s string) (uint32, bool) {
	m, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	return uint32(m), err == nil && m >= 1
}

// l3RouteFieldErrors checks the fields of a new route that need no reply of
// the server (spec 5.6, checks 1 and 3, and the form of the gateway), and
// returns the route converted.
func (s *Server) l3RouteFieldErrors(r *http.Request, f l3RouteForm) (l3Route, map[string]string) {
	errs := map[string]string{}
	var rt l3Route
	addr, netErr := softether.ParseIPv4(f.network)
	bits, maskErr := softether.ParseMask(f.mask)
	switch {
	case netErr != nil:
		errs["network"] = s.text(r, "l3.route_net_invalid")
	case maskErr == nil:
		rt.net = netip.PrefixFrom(addr, bits)
		if softether.CheckL3RouteNet(rt.net) != nil {
			errs["network"] = s.text(r, "l3.route_net_invalid")
		}
	}
	if maskErr != nil {
		errs["mask"] = s.text(r, "l3.if_mask_invalid")
	}
	gw, err := softether.ParseIPv4(f.gateway)
	if err != nil {
		errs["gateway"] = s.text(r, "l3.route_gw_invalid")
	}
	rt.gateway = gw
	m, ok := l3RouteMetric(f.metric)
	if !ok {
		errs["metric"] = s.text(r, "l3.route_metric_invalid")
	}
	rt.metric = m
	return rt, errs
}

// l3SameAddr reports whether two dotted addresses are the same, as written or
// as numbers.
func l3SameAddr(a, b string) bool {
	if a == b {
		return true
	}
	x, errX := softether.ParseIPv4(a)
	y, errY := softether.ParseIPv4(b)
	return errX == nil && errY == nil && x == y
}

// l3RouteIndex is the index of the route in the table, -1 when there is none:
// the four values are compared as the server compares them.
func l3RouteIndex(routes []l3RouteRow, network, mask, gateway string, metric uint32) int {
	for i, rt := range routes {
		if rt.Metric == metric && l3SameAddr(rt.Network, network) && l3SameAddr(rt.Mask, mask) && l3SameAddr(rt.Gateway, gateway) {
			return i
		}
	}
	return -1
}

// l3RouteCheck runs checks 2 and 4 of spec 5.6 on a fresh read: the first
// failing one wins. The server makes neither (it answers 38 or 98 at best).
func (s *Server) l3RouteCheck(r *http.Request, d *l3Data, rt l3Route) map[string]string {
	var ifs []netip.Prefix
	for _, i := range d.Ifs {
		if p, ok := l3Prefix(i.IP, i.Mask); ok {
			ifs = append(ifs, p)
		}
	}
	if len(ifs) == 0 {
		return map[string]string{"gateway": s.text(r, "l3.route_no_interfaces")}
	}
	if err := softether.CheckL3Gateway(rt.gateway, ifs); err != nil {
		key, ok := l3GatewayReasons[err]
		if !ok {
			return map[string]string{"gateway": s.text(r, "l3.route_gw_invalid")}
		}
		return map[string]string{"gateway": s.text(r, "l3.route_gw_invalid") + " " + s.text(r, key)}
	}
	if l3RouteIndex(d.Routes, rt.net.Addr().String(), softether.DottedMask(rt.net.Bits()), rt.gateway.String(), rt.metric) >= 0 {
		return map[string]string{"network": s.text(r, "l3.route_exists")}
	}
	return nil
}

// l3RouteAgain shows the Routing table tab again with the form as sent, the
// problems and whether the switch, started, needs the confirmation of the
// restart.
func (s *Server) l3RouteAgain(w http.ResponseWriter, r *http.Request, d *l3Data, f l3RouteForm, status int, errs map[string]string, needRestart bool) {
	in := map[string]string{"network": f.network, "mask": f.mask, "gateway": f.gateway, "metric": f.metric}
	for k, v := range in {
		if len(v) > maxL3Input {
			in[k] = ""
		}
	}
	d.Input, d.Errors, d.NeedRestart = in, errs, needRestart
	s.l3TabPage(w, r, status, "/l3switches/routes", *d)
}

// l3RouteAdd adds a route to a switch after the checks the server does not
// make (spec 5.6): under the lock of the switches, on fresh reads. A started
// switch is stopped and started again (spec 5.7), only when the form said so.
func (s *Server) l3RouteAdd(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	f, ok := s.l3ReadRouteForm(w, r)
	if !ok {
		return
	}
	notFound := func() { s.errorText(w, r, http.StatusNotFound, "l3.not_found", "/l3switches") }
	rt, errs := s.l3RouteFieldErrors(r, f)
	if len(errs) > 0 {
		d, found, ok := s.l3Fresh(w, r, sess, f.name, nil)
		switch {
		case !ok:
		case !found:
			notFound()
		default:
			s.l3RouteAgain(w, r, &d, f, http.StatusBadRequest, errs, false)
		}
		return
	}
	unlock := s.objects.Lock(l3Lock)
	defer unlock()
	d, found, ok := s.l3Fresh(w, r, sess, f.name, nil)
	switch {
	case !ok:
		return
	case !found:
		notFound()
		return
	}
	if errs := s.l3RouteCheck(r, &d, rt); len(errs) > 0 {
		s.l3RouteAgain(w, r, &d, f, http.StatusConflict, errs, false)
		return
	}
	if d.Row.Active && !f.restart { // started since the form was loaded
		s.l3RouteAgain(w, r, &d, f, http.StatusOK, nil, true)
		return
	}
	in := rpcapi.L3Table{Name: d.Name, NetworkAddress: rt.net.Addr().String(), SubnetMask: softether.DottedMask(rt.net.Bits()),
		GatewayAddress: rt.gateway.String(), Metric: rt.metric}
	ev := audit.Event{Action: "l3_route_added", Role: roleServerAdmin, Object: d.Name, Address: rt.String()}
	o := s.l3Apply(r, sess, d.Name, d.Row.Active, true, "AddL3Table", func(ctx context.Context) error {
		_, err := s.d.API.AddL3Table(ctx, sess.Cred, in)
		return err
	}, ev)
	s.l3Done(w, r, sess, d.Name, "/l3switches/routes", "l3.route_added", o)
}

// l3RouteDeleteConfirm asks for the confirmation of the deletion of the route
// row and, for a started switch, of the restart.
func (s *Server) l3RouteDeleteConfirm(w http.ResponseWriter, r *http.Request, d *l3Data, row l3RouteRow) {
	c := ConfirmData{
		TitleKey: "l3.route_delete_head", BodyKey: "l3.confirm_route_delete",
		Args:   []any{cmp.Or(row.Prefix, row.Network), row.Gateway},
		Action: "/l3switches/routes/delete",
		Fields: map[string]string{"name": d.Name, "network": row.Network, "mask": row.Mask, "gateway": row.Gateway,
			"metric": strconv.FormatUint(uint64(row.Metric), 10)},
		Back: l3URL("/l3switches/routes", d.Name), Danger: true,
	}
	if d.Row.Active {
		c.Fields["restart"] = "yes"
		c.Notes = append(c.Notes, ConfirmNote{Text: s.text(r, "l3.restart_needed")})
		c.SubmitKey = "l3.restart_button"
	}
	s.confirm(w, r, c)
}

// l3RouteDelete deletes a route of a switch, after a confirmation. The server
// finds it by switch and the four values, so they are sent as the table
// listed them. A route that is gone is a notice, nothing is sent.
func (s *Server) l3RouteDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	f, ok := s.l3ReadRouteForm(w, r)
	if !ok {
		return
	}
	metric, ok := l3RouteMetric(f.metric)
	if !ok || f.network == "" || f.mask == "" || f.gateway == "" {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/l3switches")
		return
	}
	gone := "/l3switches?notice=l3.already_deleted"
	if !f.confirm {
		d, found, ok := s.l3Fresh(w, r, sess, f.name, nil)
		switch {
		case !ok:
		case !found:
			s.redirect(w, r, gone)
		default:
			if i := l3RouteIndex(d.Routes, f.network, f.mask, f.gateway, metric); i >= 0 {
				s.l3RouteDeleteConfirm(w, r, &d, d.Routes[i])
			} else {
				s.redirect(w, r, l3URL("/l3switches/routes", d.Name)+"&notice=l3.item_gone")
			}
		}
		return
	}
	unlock := s.objects.Lock(l3Lock)
	defer unlock()
	d, found, ok := s.l3Fresh(w, r, sess, f.name, nil)
	switch {
	case !ok:
		return
	case !found:
		s.redirect(w, r, gone)
		return
	}
	i := l3RouteIndex(d.Routes, f.network, f.mask, f.gateway, metric)
	if i < 0 {
		s.redirect(w, r, l3URL("/l3switches/routes", d.Name)+"&notice=l3.item_gone")
		return
	}
	row := d.Routes[i]
	if d.Row.Active && !f.restart { // started since the confirmation was asked
		s.l3RouteDeleteConfirm(w, r, &d, row)
		return
	}
	in := rpcapi.L3Table{Name: d.Name, NetworkAddress: row.Network, SubnetMask: row.Mask, GatewayAddress: row.Gateway, Metric: row.Metric}
	ev := audit.Event{Action: "l3_route_deleted", Role: roleServerAdmin, Object: d.Name, Address: l3RouteAudit(row)}
	o := s.l3Apply(r, sess, d.Name, d.Row.Active, true, "DelL3Table", func(ctx context.Context) error {
		_, err := s.d.API.DelL3Table(ctx, sess.Cred, in)
		return err
	}, ev)
	s.l3Done(w, r, sess, d.Name, "/l3switches/routes", "l3.route_deleted", o)
}

// l3RouteAudit is the route of the table as the audit says it, from the values
// the server listed (the network as given when it does not parse).
func l3RouteAudit(row l3RouteRow) string {
	return cmp.Or(row.Prefix, row.Network) + " via " + row.Gateway + " metric " + strconv.FormatUint(uint64(row.Metric), 10)
}
