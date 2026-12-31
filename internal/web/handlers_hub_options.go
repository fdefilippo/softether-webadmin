// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Properties of a Virtual Hub, Admin Options tab (spec 5.5): the options
// the server administrator sets to limit the Virtual Hub Administrator and the
// Hub itself. SetHubAdminOptions replaces the whole list (an option left out
// goes back to its default), so a save always sends every option the tab
// shows: the ones of the Hub and the ones the server knows that the Hub has
// not got (GetDefaultHubAdminOptions), which the server would add by itself at
// the same default. The Extended Options tab (spec 5.6) is below, on the same
// page model.

// adminOptionsRight is the Admin Option that lets the Virtual Hub
// Administrator change the Admin Options.
const adminOptionsRight = "allow_hub_admin_change_option"

// optField is the form field of the option name.
func optField(name string) string { return "opt_" + name }

// switchMarker is the hidden field the form carries for each switch it has a
// box for: an unchecked box sends nothing, so without the marker a switch the
// form never had (an option the server listed after the page was read) could
// not be told from one the user turned off.
func switchMarker(name string) string { return "optsw_" + name }

// hubOptRow is one line of a table of options (Admin Options, and the Extended
// Options of the next tab): the name as the server has it, its description,
// its value, and whether it is a switch (a box, on when not 0) or a number.
// Default is the value the server gives the option on a new Hub, when it said
// so (HasDefault): only the Admin Options have one to show.
type hubOptRow struct {
	Name, Desc string
	Value      uint32
	Bool       bool
	Default    uint32
	HasDefault bool
}

// Differs reports whether the value is not the default of the server.
func (o hubOptRow) Differs() bool { return o.HasDefault && o.Value != o.Default }

// Field is the name of the form field of the row.
func (o hubOptRow) Field() string { return optField(o.Name) }

// Limit reports whether the row is a limit, where 0 means no limit.
func (o hubOptRow) Limit() bool { return strings.HasPrefix(o.Name, "max_") }

// optIsBool reports whether the Admin Option name is a switch: allow_*,
// deny_* and no_*. The others (max_*, and names a later version of the server
// adds) are numbers.
func optIsBool(name string) bool {
	return strings.HasPrefix(name, "allow_") || strings.HasPrefix(name, "deny_") || strings.HasPrefix(name, "no_")
}

// optDesc is the description of the option name: the catalog text
// <prefix><name> when the catalog has it, otherwise the one the server sent
// (a name from a version of the server this panel does not know).
func (s *Server) optDesc(r *http.Request, prefix, name, server string) string {
	if _, ok := s.cat[DefaultLang][prefix+name]; ok {
		return s.text(r, prefix+name)
	}
	return server
}

// badOptForm marks, in the errors of parseAdminOpts, a field that no form of
// this page can have made (a repeated field, a box with another value): the
// request is refused as a whole.
const badOptForm = "error.bad_request"

// parseAdminOpts reads the form of the tab against the list the server sent:
// every option read, in the order read, with the value of the form. A switch
// is on when its box is there (it keeps the value read when that is not 0, so
// that a value other than 1 is not changed by a save that leaves it on) and 0
// when it is not, provided the form has its marker (switchMarker); a switch
// without a marker is not on the form and keeps the value read. A number is a
// u32 in digits. Values of the errors are catalog keys, by form field:
// hubopt.number_invalid for a number that is missing or not a u32, badOptForm
// for a field made by hand. The list read is not changed.
func parseAdminOpts(form url.Values, read []rpcapi.AdminOption) ([]rpcapi.AdminOption, map[string]string) {
	out := make([]rpcapi.AdminOption, 0, len(read))
	errs := map[string]string{}
	for _, o := range read {
		field := optField(o.Name)
		v := uint32(0)
		if optIsBool(o.Name) {
			on, ok := checkboxField(form, field)
			marker, marked := form[switchMarker(o.Name)]
			switch {
			case len(marker) > 1 || (marked && marker[0] != "1"):
				errs[field] = badOptForm
			case !marked:
				v = o.Value // not on the form
			case !ok:
				errs[field] = badOptForm
			case on && o.Value != 0:
				v = o.Value
			case on:
				v = 1
			}
		} else {
			vals := form[field]
			n, ok := uint32(0), false
			if len(vals) == 1 {
				n, ok = digitsUint32(vals[0])
			}
			switch {
			case len(vals) > 1:
				errs[field] = badOptForm
			case !ok:
				errs[field] = "hubopt.number_invalid"
			default:
				v = n
			}
		}
		out = append(out, rpcapi.AdminOption{Name: o.Name, Value: v})
	}
	return out, errs
}

// hubOptsData is the model of a tab of options (Admin Options, Extended
// Options). Editable is false for a Virtual Hub Administrator without the right
// to change them. Input, when the form is shown again, has for every field what
// was submitted. TitleKey, LeadKey and ReadonlyKey are the catalog keys of the
// texts of the tab, Action the path its form posts to. NoDefaults says that
// the server did not list the Admin Options it knows, so the rows have no
// default. adminList is the list a save of the Admin Options is read against:
// the options of the Hub, then the ones the server knows and the Hub has not
// got, at their default.
type hubOptsData struct {
	hubPage
	Rows                           []hubOptRow
	Editable                       bool
	NoDefaults                     bool
	TitleKey, LeadKey, ReadonlyKey string
	Action                         string
	adminList                      []rpcapi.AdminOption
	extList                        []rpcapi.AdminOption
}

// NumberText is what the field of the number row shows: what was typed when
// the form is shown again, the server's value otherwise.
func (d hubOptsData) NumberText(o hubOptRow) string {
	if v, ok := d.Input[o.Field()]; ok {
		return v
	}
	return strconv.FormatUint(uint64(o.Value), 10)
}

// Checked is the state of the box of the switch row: as submitted when the
// form is shown again, the server's otherwise.
func (d hubOptsData) Checked(o hubOptRow) bool {
	if v, ok := d.Input[o.Field()]; ok {
		return v == "1"
	}
	return o.Value != 0
}

// ErrorOf is the error under the field of the row, "" when there is none.
func (d hubOptsData) ErrorOf(o hubOptRow) string { return d.Errors[o.Field()] }

// optsURL is the Admin Options tab of the Hub hub.
func optsURL(hub string) string { return hubURL("/hub/properties/admin", hub) }

// readAdminOptDefaults reads the Admin Options the server knows, with the
// value each has on a new Hub and its description
// (GetDefaultHubAdminOptions, which the server answers to a Virtual Hub
// Administrator too). ok is false when the server did not answer the list:
// the tab then works with the options of the Hub alone, so the failure is
// logged and nothing more.
func (s *Server) readAdminOptDefaults(r *http.Request, sess *Session) (defs []rpcapi.AdminOption, ok bool) {
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetDefaultHubAdminOptions(ctx, sess.Cred, rpcapi.RpcAdminOption{})
		defs = got.AdminOptionList
		return err
	})
	if err != nil {
		s.observe(gen, err)
		s.d.Audit.Slog().Debug("default Admin Options not read", "method", "GetDefaultHubAdminOptions", "err", err.Error())
		return nil, false
	}
	return defs, true
}

// adminOptIndex is the index in list of the option name, compared as the
// server compares the names (without regard to the case of ASCII letters),
// or -1.
func adminOptIndex(list []rpcapi.AdminOption, name string) int {
	return slices.IndexFunc(list, func(o rpcapi.AdminOption) bool { return asciiEqualFold(o.Name, name) })
}

// mergeAdminOpts is the list the Admin Options tab shows and saves: the
// options of the Hub as read, in their order, then the ones the server knows
// (defs) that the Hub has not got, at their default. An option of the Hub
// without a description takes the one of defs.
func mergeAdminOpts(hub, defs []rpcapi.AdminOption) []rpcapi.AdminOption {
	out := make([]rpcapi.AdminOption, 0, len(hub)+len(defs))
	for _, o := range hub {
		if i := adminOptIndex(defs, o.Name); i >= 0 && o.Descrption == "" {
			o.Descrption = defs[i].Descrption
		}
		out = append(out, o)
	}
	for _, o := range defs {
		if o.Name != "" && adminOptIndex(out, o.Name) < 0 {
			out = append(out, o)
		}
	}
	return out
}

// loadHubOptions reads the Hub of the request, its Admin Options and the ones
// the server knows into d. When it returns false it has answered the request.
func (s *Server) loadHubOptions(w http.ResponseWriter, r *http.Request, sess *Session, d *hubOptsData) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	defs, ok := s.readAdminOptDefaults(r, sess)
	d.NoDefaults = !ok
	d.adminList = mergeAdminOpts(d.optList, defs)
	d.Tabs = hubPropsTabs(d.Hub)
	d.TitleKey, d.LeadKey, d.ReadonlyKey, d.Action = "hubopt.title", "hubopt.lead", "hubopt.readonly", "/hub/properties/admin"
	d.Editable = d.Opts.allows(sess, adminOptionsRight)
	d.Rows = make([]hubOptRow, 0, len(d.adminList))
	for _, o := range d.adminList {
		row := hubOptRow{
			Name: o.Name, Desc: s.optDesc(r, "hubopt.", o.Name, o.Descrption),
			Value: o.Value, Bool: optIsBool(o.Name),
		}
		if i := adminOptIndex(defs, o.Name); i >= 0 {
			row.Default, row.HasDefault = defs[i].Value, true
		}
		d.Rows = append(d.Rows, row)
	}
	return true
}

// hubAdminOptions is the Admin Options tab: a table of the options, a form for
// whoever may change them, the values alone for whoever may not.
func (s *Server) hubAdminOptions(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubOptsData
	if !s.loadHubOptions(w, r, sess, &d) {
		return
	}
	s.hubNotice(r, &d.hubPage)
	s.rnd.Page(w, r, "hub_options", d)
}

// hubAdminOptionsSave saves the Admin Options (spec 5.5): SetHubAdminOptions
// with the whole list read just before, under the lock of the Hub, then a read
// back. A Virtual Hub Administrator who takes away their own right first
// confirms it: they cannot give it back.
func (s *Server) hubAdminOptionsSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	confirmed, ok := formValue(r.PostForm, "confirm")
	if !ok || (confirmed != "" && confirmed != "yes") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubOptsData
	if !s.loadHubOptions(w, r, sess, &d) {
		return
	}
	if !d.Editable {
		s.hubDenied(w, r, adminOptionsRight)
		return
	}
	next, errs := parseAdminOpts(r.PostForm, d.adminList)
	for _, key := range errs {
		if key == badOptForm {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
	}
	if len(errs) > 0 {
		d.Errors, d.Input = map[string]string{}, map[string]string{}
		for field, key := range errs {
			d.Errors[field] = s.text(r, key)
		}
		for _, o := range d.Rows {
			typed := r.PostForm.Get(o.Field())
			switch {
			case o.Bool && r.PostForm.Has(o.Field()):
				d.Input[o.Field()] = "1"
			case o.Bool:
				d.Input[o.Field()] = ""
			case len(typed) <= maxNumberInput:
				d.Input[o.Field()] = typed
			}
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "hub_options", d)
		return
	}
	// A Virtual Hub Administrator who has the right and turns it off.
	if sess.Cred.Username != "" && confirmed != "yes" && d.Opts[adminOptionsRight] != 0 && optValue(next, adminOptionsRight) == 0 {
		fields := map[string]string{"hub": d.Hub}
		for _, o := range next {
			if v := strconv.FormatUint(uint64(o.Value), 10); !optIsBool(o.Name) {
				fields[optField(o.Name)] = v
			} else {
				fields[switchMarker(o.Name)] = "1"
				if o.Value != 0 {
					fields[optField(o.Name)] = "1"
				}
			}
		}
		s.confirm(w, r, ConfirmData{TitleKey: "hubopt.confirm_drop_title", BodyKey: "hubopt.confirm_drop_allow", Action: r.URL.Path, Fields: fields, Back: optsURL(d.Hub), Danger: true})
		return
	}
	req := rpcapi.RpcAdminOption{HubName: d.Hub, AdminOptionList: next}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHubAdminOptions"}, func(ctx context.Context) error {
		_, err := s.d.API.SetHubAdminOptions(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_admin_options_saved", Role: roleOf(sess), Hub: d.Hub, Method: "SetHubAdminOptions", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetHubAdminOptions", outcome, err, s.hubOptsCurrent(r, sess, d.Hub))
		return
	default:
		if s.hubGone(w, r, sess, err) { // deleted since the read
			return
		}
		s.hubWriteFailed(w, r, sess, "SetHubAdminOptions", outcome, err, nil, adminOptionsRight)
		return
	}
	var got []rpcapi.AdminOption
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		_, got, err = s.readHubOpts(ctx, sess.Cred, d.Hub)
		return err
	})
	if s.hubReadErr(w, r, sess, "GetHubAdminOptions", gen, err) {
		return
	}
	notice := "hubopt.saved"
	for _, o := range next {
		if optValue(got, o.Name) != o.Value {
			notice = "hubopt.not_applied"
			break
		}
	}
	s.redirect(w, r, withNotice(optsURL(d.Hub), notice))
}

// optValue is the value of the option name in list, 0 when it is not there.
func optValue(list []rpcapi.AdminOption, name string) uint32 {
	if i := slices.IndexFunc(list, func(o rpcapi.AdminOption) bool { return o.Name == name }); i >= 0 {
		return list[i].Value
	}
	return 0
}

// hubOptsCurrent is the reconciliation text of an uncertain save: the options
// that are not 0 on the server now. Nil when they could not be read.
func (s *Server) hubOptsCurrent(r *http.Request, sess *Session, hub string) *WriteDisplay {
	var got []rpcapi.AdminOption
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		_, got, err = s.readHubOpts(ctx, sess.Cred, hub)
		return err
	})
	if !ok {
		return nil
	}
	var set []string
	for _, o := range got {
		if o.Value != 0 {
			set = append(set, o.Name+"="+strconv.FormatUint(uint64(o.Value), 10))
		}
	}
	list := strings.Join(set, ", ")
	if list == "" {
		list = s.text(r, "hubopt.current_none")
	}
	return &WriteDisplay{Text: s.text(r, "hubopt.current", hub, list)}
}

// The Extended Options tab (spec 5.6): the server lists a number for every
// option and does not tell a switch from a count, so every row is a number.
// SetHubExtOptions merges: the options not sent stay as they are, so a save
// sends only the ones that changed.

// extOptionsDenied is the Admin Option that keeps the Virtual Hub
// Administrator from changing the Extended Options.
const extOptionsDenied = "deny_hub_admin_change_ext_option"

// extNotSet is 0xFFFFFFFF, which the server takes to mean "this option is not
// set" and skips (ruling R3): it is not a value the panel can write.
const extNotSet = 1<<32 - 1

// extURL is the Extended Options tab of the Hub hub.
func extURL(hub string) string { return hubURL("/hub/properties/ext", hub) }

// parseExtOpts reads the form of the tab against the list the server sent and
// returns the options whose value differs from the one read, in the order
// read. An option the form has no field for is not changed. Values of the
// errors are catalog keys, by form field: hubext.number_invalid for a value
// that is not a u32 or is 0xFFFFFFFF, badOptForm for a repeated field. The
// list read is not changed.
func parseExtOpts(form url.Values, read []rpcapi.AdminOption) ([]rpcapi.AdminOption, map[string]string) {
	var changed []rpcapi.AdminOption
	errs := map[string]string{}
	for _, o := range read {
		field := optField(o.Name)
		vals := form[field]
		switch {
		case len(vals) == 0:
			continue
		case len(vals) > 1:
			errs[field] = badOptForm
			continue
		}
		n, ok := digitsUint32(vals[0])
		switch {
		case !ok || n == extNotSet:
			errs[field] = "hubext.number_invalid"
		case n != o.Value:
			changed = append(changed, rpcapi.AdminOption{Name: o.Name, Value: n})
		}
	}
	return changed, errs
}

// extApplied reports whether the server holds, after a write of sent, what was
// asked for: got is what it reads back, was what it had read before. A switch
// is kept as 0 or 1, so a larger number for an option that was 0 or 1 comes
// back as 1.
func extApplied(sent, got, was uint32) bool {
	return got == sent || (sent > 1 && got == 1 && was <= 1)
}

// loadHubExt reads the Hub of the request, its Admin Options and its Extended
// Options into d. When it returns false it has answered the request.
func (s *Server) loadHubExt(w http.ResponseWriter, r *http.Request, sess *Session, d *hubOptsData) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		d.extList, err = s.readHubExt(ctx, sess.Cred, d.Hub)
		return err
	})
	if s.hubReadErr(w, r, sess, "GetHubExtOptions", gen, err) {
		return false
	}
	d.Tabs = hubPropsTabs(d.Hub)
	d.TitleKey, d.LeadKey, d.ReadonlyKey, d.Action = "hubext.title", "hubext.lead", "hubext.readonly", "/hub/properties/ext"
	d.Editable = !d.Opts.blocks(sess, extOptionsDenied)
	d.Rows = make([]hubOptRow, 0, len(d.extList))
	for _, o := range d.extList {
		d.Rows = append(d.Rows, hubOptRow{Name: o.Name, Desc: s.optDesc(r, "hubext.", o.Name, o.Descrption), Value: o.Value})
	}
	return true
}

// readHubExt reads the Extended Options of the Hub hub, as the list the
// server sent (names, values and its descriptions, in its order).
func (s *Server) readHubExt(ctx context.Context, cred rpc.Credential, hub string) ([]rpcapi.AdminOption, error) {
	got, err := s.d.API.GetHubExtOptions(ctx, cred, rpcapi.RpcAdminOption{HubName: hub})
	if err != nil {
		return nil, err
	}
	return got.AdminOptionList, nil
}

// hubExtOptions is the Extended Options tab: a table of the options, a form for
// whoever may change them, the values alone for whoever may not.
func (s *Server) hubExtOptions(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubOptsData
	if !s.loadHubExt(w, r, sess, &d) {
		return
	}
	s.hubNotice(r, &d.hubPage)
	s.rnd.Page(w, r, "hub_options", d)
}

// hubExtOptionsSave saves the Extended Options (spec 5.6): SetHubExtOptions with
// the options whose value changed from the one read just before, under the lock
// of the Hub, then a read back. With nothing changed there is no call.
func (s *Server) hubExtOptionsSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubOptsData
	if !s.loadHubExt(w, r, sess, &d) {
		return
	}
	if !d.Editable {
		s.hubDenied(w, r, extOptionsDenied)
		return
	}
	changed, errs := parseExtOpts(r.PostForm, d.extList)
	for _, key := range errs {
		if key == badOptForm {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return
		}
	}
	if len(errs) > 0 {
		d.Errors, d.Input = map[string]string{}, map[string]string{}
		for field, key := range errs {
			d.Errors[field] = s.text(r, key)
		}
		for _, o := range d.Rows {
			if typed := r.PostForm.Get(o.Field()); len(typed) <= maxNumberInput {
				d.Input[o.Field()] = typed
			}
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "hub_options", d)
		return
	}
	if len(changed) == 0 {
		s.redirect(w, r, withNotice(extURL(d.Hub), "hubext.nothing_changed"))
		return
	}
	req := rpcapi.RpcAdminOption{HubName: d.Hub, AdminOptionList: changed}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHubExtOptions"}, func(ctx context.Context) error {
		_, err := s.d.API.SetHubExtOptions(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: "hub_ext_options_saved", Role: roleOf(sess), Hub: d.Hub, Method: "SetHubExtOptions", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetHubExtOptions", outcome, err, s.hubExtCurrent(r, sess, d.Hub, changed))
		return
	default:
		if s.hubGone(w, r, sess, err) { // deleted since the read
			return
		}
		s.hubWriteFailed(w, r, sess, "SetHubExtOptions", outcome, err, nil, extOptionsDenied)
		return
	}
	var got []rpcapi.AdminOption
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readHubExt(ctx, sess.Cred, d.Hub)
		return err
	})
	if s.hubReadErr(w, r, sess, "GetHubExtOptions", gen, err) {
		return
	}
	notice := "hubext.saved"
	for _, o := range changed {
		if !extApplied(o.Value, optValue(got, o.Name), optValue(d.extList, o.Name)) {
			notice = "hubext.not_applied"
			break
		}
	}
	s.redirect(w, r, withNotice(extURL(d.Hub), notice))
}

// hubExtCurrent is the reconciliation text of an uncertain save: what the
// server has now for the options that were being changed. Nil when they could
// not be read.
func (s *Server) hubExtCurrent(r *http.Request, sess *Session, hub string, changed []rpcapi.AdminOption) *WriteDisplay {
	var got []rpcapi.AdminOption
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readHubExt(ctx, sess.Cred, hub)
		return err
	})
	if !ok {
		return nil
	}
	var now []string
	for _, o := range changed {
		if i := slices.IndexFunc(got, func(g rpcapi.AdminOption) bool { return g.Name == o.Name }); i >= 0 {
			now = append(now, o.Name+"="+strconv.FormatUint(uint64(got[i].Value), 10))
		}
	}
	return &WriteDisplay{Text: s.text(r, "hubext.current", hub, strings.Join(now, ", "))}
}
