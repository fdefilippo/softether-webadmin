// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"slices"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// l3IfKeys are the form field and the catalog key of the reasons
// CheckL3Interface gives for the address of a new interface.
var l3IfKeys = map[error]struct{ field, key string }{
	softether.ErrL3MaskRange:   {"mask", "l3.if_mask_range"},
	softether.ErrL3NotUnicast:  {"ip", "l3.if_ip_unicast"},
	softether.ErrL3NetworkAddr: {"ip", "l3.if_ip_network"},
	softether.ErrL3Broadcast:   {"ip", "l3.if_ip_broadcast"},
}

// l3IfForm is what the forms of the interfaces sent: the switch, the Hub and,
// for an addition, the address and the mask as typed. confirmKey is the
// values the warnings that "Add anyway" answers were about; restart says that
// the user agreed to stop and restart a started switch.
type l3IfForm struct {
	name, hub, ip, mask, confirmKey string
	confirm, restart                bool
}

// l3ReadIfForm reads the form of an interface. It checks only that a switch
// is named: whether it exists is for the server's list to say. When it cannot
// go on it has answered the request.
func (s *Server) l3ReadIfForm(w http.ResponseWriter, r *http.Request) (l3IfForm, bool) {
	bad := func() (l3IfForm, bool) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/l3switches")
		return l3IfForm{}, false
	}
	if err := r.ParseForm(); err != nil {
		return bad()
	}
	var f l3IfForm
	var confirm, restart string
	for name, p := range map[string]*string{"name": &f.name, "hub": &f.hub, "ip": &f.ip, "mask": &f.mask,
		"confirm_key": &f.confirmKey, "confirm": &confirm, "restart": &restart} {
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

// l3IfFieldErrors checks the fields of a new interface that need no reply of
// the server (spec 5.5, check 3, and a Hub named before its name becomes the
// key of a lock), and returns the address with the mask bits.
func (s *Server) l3IfFieldErrors(r *http.Request, f l3IfForm) (netip.Prefix, map[string]string) {
	errs := map[string]string{}
	if softether.CheckHubName(f.hub) != nil {
		errs["hub"] = s.text(r, "l3.if_hub_unknown")
	}
	addr, ipErr := softether.ParseIPv4(f.ip)
	if ipErr != nil {
		errs["ip"] = s.text(r, "l3.if_ip_invalid")
	}
	bits, maskErr := softether.ParseMask(f.mask)
	if maskErr != nil {
		errs["mask"] = s.text(r, "l3.if_mask_invalid")
	}
	if ipErr != nil || maskErr != nil {
		return netip.Prefix{}, errs
	}
	p := netip.PrefixFrom(addr, bits)
	if err := softether.CheckL3Interface(p); err != nil {
		k, ok := l3IfKeys[err]
		if !ok {
			k.field, k.key = "ip", "l3.if_ip_invalid"
		}
		errs[k.field] = s.text(r, k.key)
	}
	return p, errs
}

// l3OtherIf is an interface of another switch.
type l3OtherIf struct {
	sw, hub string
	p       netip.Prefix
}

// l3OtherIfs reads the interfaces of the switches other than name, skipping
// the ones whose address does not parse; a switch deleted meanwhile has none.
// On failure it returns the method that failed. The caller holds an RPC gate
// mode.
func (s *Server) l3OtherIfs(ctx context.Context, cred rpc.Credential, name string) ([]l3OtherIf, string, error) {
	list, err := s.d.API.EnumL3Switch(ctx, cred)
	if err != nil {
		return nil, "EnumL3Switch", err
	}
	var out []l3OtherIf
	for _, it := range list.L3SWList {
		if softether.SameBridgeName(it.Name, name) || it.NumInterfaces == 0 {
			continue
		}
		ifs, err := s.d.API.EnumL3If(ctx, cred, rpcapi.EnumL3If{Name: it.Name})
		switch {
		case isL3NotFound(err):
			continue
		case err != nil:
			return nil, "EnumL3If", err
		}
		for _, i := range ifs.L3IFList {
			if p, ok := l3Prefix(i.IpAddress, i.SubnetMask); ok {
				out = append(out, l3OtherIf{sw: it.Name, hub: i.HubName, p: p})
			}
		}
	}
	return out, "", nil
}

// l3HubName is how a page names the Hub of an interface: an empty name
// (vpncmd accepts one) is said as such.
func (s *Server) l3HubName(r *http.Request, hub string) string {
	if hub == "" {
		return s.text(r, "l3.hub_empty")
	}
	return hub
}

// l3IfChecks are the outcome of the checks of a new interface against what
// the server has: the Hub as the server writes it, problems by form field,
// the warnings that need a confirmation, and the key of the values they are
// about.
type l3IfChecks struct {
	hub      string
	errs     map[string]string
	warnings []string
	key      string
}

// l3IfCheck runs checks 1, 2, 4, 5 and 6 of spec 5.5 on fresh reads, in that
// order: the first failing one wins. The server makes none of them but the
// second (97).
func (s *Server) l3IfCheck(r *http.Request, d *l3Data, others []l3OtherIf, f l3IfForm, p netip.Prefix) l3IfChecks {
	c := l3IfChecks{errs: map[string]string{}}
	online := false
	for _, h := range d.hubItems {
		if h.HubType != rpcapi.HubTypeFarmDynamic && softether.SameBridgeName(h.HubName, f.hub) {
			c.hub, online = h.HubName, h.Online
		}
	}
	if c.hub == "" {
		c.errs["hub"] = s.text(r, "l3.if_hub_unknown")
		return c
	}
	for _, i := range d.Ifs {
		if softether.SameBridgeName(i.Hub, c.hub) {
			c.errs["hub"] = s.text(r, "l3.if_hub_taken")
			return c
		}
	}
	for _, i := range d.Ifs {
		if q, ok := l3Prefix(i.IP, i.Mask); ok && softether.L3Overlap(p, q) {
			c.errs["ip"] = s.text(r, "l3.if_overlap", q.String(), isolate(s.l3HubName(r, i.Hub)))
			return c
		}
	}
	var same []l3OtherIf
	for _, o := range others {
		if softether.SameBridgeName(o.hub, c.hub) {
			same = append(same, o)
		}
	}
	for _, o := range same {
		if o.p.Addr() == p.Addr() {
			c.errs["ip"] = s.text(r, "l3.if_same_ip_other", isolate(o.sw))
			return c
		}
	}
	for _, o := range same {
		if softether.L3Overlap(p, o.p) {
			c.warnings = append(c.warnings, s.text(r, "l3.warn_overlap_other", isolate(o.sw), o.p.String()))
		}
	}
	if !online {
		c.warnings = append(c.warnings, s.text(r, "l3.warn_hub_offline", isolate(c.hub)))
		if d.Row.Active && d.Row.Online {
			c.warnings = append(c.warnings, s.text(r, "l3.warn_stops_routing"))
		}
	}
	c.key = c.hub + "|" + p.String()
	return c
}

// HubSelected reports whether the Hub is the one the form of a new interface
// shows; the first one is the default.
func (d l3Data) HubSelected(hub string) bool {
	if v, ok := d.Input["hub"]; ok {
		return softether.SameBridgeName(v, hub)
	}
	return len(d.Hubs) > 0 && d.Hubs[0] == hub
}

// HubValue is the Hub the form of a new interface shows in its search field:
// as sent, the first one otherwise.
func (d l3Data) HubValue() string { return inputOrFirst(d.Input, "hub", d.Hubs) }

// l3IfAgain shows the Interfaces tab again with the form as sent, the
// problems, the warnings with the key of their values, and whether the
// switch, started, needs the confirmation of the restart.
func (s *Server) l3IfAgain(w http.ResponseWriter, r *http.Request, d *l3Data, f l3IfForm, status int, errs map[string]string, warnings []string, key string, needRestart bool) {
	in := map[string]string{"hub": f.hub, "ip": f.ip, "mask": f.mask}
	for k, v := range in {
		if len(v) > maxL3Input {
			in[k] = ""
		}
	}
	d.Input, d.Errors, d.Warnings, d.NeedRestart = in, errs, warnings, needRestart
	if len(warnings) > 0 {
		d.ConfirmKey = key
	}
	s.l3TabPage(w, r, status, "/l3switches/interfaces", *d)
}

// l3IfAdd adds an interface to a switch after the checks the server does not
// make (spec 5.5): under the lock of the Hub and the lock of the switches, on
// fresh reads, so that a deletion of the Hub or another change cannot slip in
// between. A started switch is stopped and started again (spec 5.7), only
// when the form said so.
func (s *Server) l3IfAdd(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	f, ok := s.l3ReadIfForm(w, r)
	if !ok {
		return
	}
	notFound := func() { s.errorText(w, r, http.StatusNotFound, "l3.not_found", "/l3switches") }
	p, errs := s.l3IfFieldErrors(r, f)
	if len(errs) > 0 {
		d, found, ok := s.l3Fresh(w, r, sess, f.name, nil)
		switch {
		case !ok:
		case !found:
			notFound()
		default:
			s.l3IfAgain(w, r, &d, f, http.StatusBadRequest, errs, nil, "", false)
		}
		return
	}
	unlockHub := s.objects.Lock(hubLock(f.hub))
	defer unlockHub()
	unlock := s.objects.Lock(l3Lock)
	defer unlock()
	// Every read again, now that nobody else changes a switch or deletes the
	// Hub: a failed one stops the addition, since the checks are the only
	// protection there is.
	var others []l3OtherIf
	d, found, ok := s.l3Fresh(w, r, sess, f.name, func(ctx context.Context, d *l3Data) (string, error) {
		var method string
		var err error
		others, method, err = s.l3OtherIfs(ctx, sess.Cred, d.Name)
		return method, err
	})
	switch {
	case !ok:
		return
	case !found:
		notFound()
		return
	}
	c := s.l3IfCheck(r, &d, others, f, p)
	if len(c.errs) > 0 {
		s.l3IfAgain(w, r, &d, f, http.StatusConflict, c.errs, nil, "", false)
		return
	}
	if len(c.warnings) > 0 && (!f.confirm || f.confirmKey != c.key) {
		s.l3IfAgain(w, r, &d, f, http.StatusOK, nil, c.warnings, c.key, false)
		return
	}
	if d.Row.Active && !f.restart { // started since the form was loaded
		s.l3IfAgain(w, r, &d, f, http.StatusOK, nil, c.warnings, c.key, true)
		return
	}
	in := rpcapi.L3If{Name: d.Name, HubName: c.hub, IpAddress: p.Addr().String(), SubnetMask: softether.DottedMask(p.Bits())}
	ev := audit.Event{Action: "l3_interface_added", Role: roleServerAdmin, Object: d.Name, Hub: c.hub, Address: p.String()}
	o := s.l3Apply(r, sess, d.Name, d.Row.Active, true, "AddL3If", func(ctx context.Context) error {
		_, err := s.d.API.AddL3If(ctx, sess.Cred, in)
		return err
	}, ev)
	s.l3Done(w, r, sess, d.Name, "/l3switches/interfaces", "l3.if_added", o)
}

// l3IfIndex is the index of the interface on the Hub, as registered or, failing
// that, compared as the server does; -1 when there is none.
func l3IfIndex(ifs []l3IfRow, hub string) int {
	if i := slices.IndexFunc(ifs, func(i l3IfRow) bool { return i.Hub == hub }); i >= 0 {
		return i
	}
	return slices.IndexFunc(ifs, func(i l3IfRow) bool { return softether.SameBridgeName(i.Hub, hub) })
}

// l3OnlyVia are the routes whose gateway is in the network of the interface
// row and of no other interface: they no longer work without it.
func l3OnlyVia(d *l3Data, row l3IfRow) []l3RouteRow {
	p, ok := l3Prefix(row.IP, row.Mask)
	if !ok {
		return nil
	}
	var out []l3RouteRow
	for _, rt := range d.Routes {
		gw, err := softether.ParseIPv4(rt.Gateway)
		if err != nil || !p.Masked().Contains(gw) {
			continue
		}
		other := slices.ContainsFunc(d.Ifs, func(i l3IfRow) bool {
			q, ok := l3Prefix(i.IP, i.Mask)
			return i != row && ok && q.Masked().Contains(gw)
		})
		if !other {
			out = append(out, rt)
		}
	}
	return out
}

// l3IfDeleteConfirm asks for the confirmation of the deletion of the
// interface row: the routes that stop working with it and, for a started
// switch, the restart or, for its last interface, that it stays stopped.
func (s *Server) l3IfDeleteConfirm(w http.ResponseWriter, r *http.Request, d *l3Data, row l3IfRow) {
	fields := map[string]string{"name": d.Name, "hub": row.Hub}
	c := ConfirmData{
		TitleKey: "l3.if_delete_head", BodyKey: "l3.confirm_if_delete",
		Args:   []any{cmp.Or(row.Prefix, row.IP), isolate(s.l3HubName(r, row.Hub))},
		Action: "/l3switches/interfaces/delete", Fields: fields, Back: d.Row.InterfacesURL(), Danger: true,
	}
	for _, rt := range l3OnlyVia(d, row) {
		c.Notes = append(c.Notes, ConfirmNote{Text: s.text(r, "l3.if_delete_routes", cmp.Or(rt.Prefix, rt.Network), rt.Gateway)})
	}
	switch {
	case d.Row.Active && len(d.Ifs) == 1: // stopped, and not started again
		fields["restart"] = "yes"
		c.Notes = append(c.Notes, ConfirmNote{Text: s.text(r, "l3.if_delete_last")})
	case d.Row.Active:
		fields["restart"] = "yes"
		c.Notes = append(c.Notes, ConfirmNote{Text: s.text(r, "l3.restart_needed")})
		c.SubmitKey = "l3.restart_button"
	}
	s.confirm(w, r, c)
}

// l3IfDelete deletes an interface of a switch, after a confirmation. The
// server finds it by switch and Hub alone, so both are sent as registered,
// an empty Hub too. The routes that used it stay (spec 5.5).
func (s *Server) l3IfDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	f, ok := s.l3ReadIfForm(w, r)
	if !ok {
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
			if i := l3IfIndex(d.Ifs, f.hub); i >= 0 {
				s.l3IfDeleteConfirm(w, r, &d, d.Ifs[i])
			} else {
				s.redirect(w, r, d.Row.InterfacesURL()+"&notice=l3.item_gone")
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
	i := l3IfIndex(d.Ifs, f.hub)
	if i < 0 {
		s.redirect(w, r, d.Row.InterfacesURL()+"&notice=l3.item_gone")
		return
	}
	row := d.Ifs[i]
	if d.Row.Active && !f.restart { // started since the confirmation was asked
		s.l3IfDeleteConfirm(w, r, &d, row)
		return
	}
	in := rpcapi.L3If{Name: d.Name, HubName: row.Hub, IpAddress: row.IP, SubnetMask: row.Mask}
	ev := audit.Event{Action: "l3_interface_deleted", Role: roleServerAdmin, Object: d.Name, Hub: row.Hub, Address: row.Prefix}
	o := s.l3Apply(r, sess, d.Name, d.Row.Active, len(d.Ifs) > 1, "DelL3If", func(ctx context.Context) error {
		_, err := s.d.API.DelL3If(ctx, sess.Cred, in)
		return err
	}, ev)
	s.l3Done(w, r, sess, d.Name, "/l3switches/interfaces", "l3.if_deleted", o)
}
