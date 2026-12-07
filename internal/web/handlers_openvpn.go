// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

const (
	openVPNPath = "/server/protocols/openvpn"
	// maxOptionText is the longest string option accepted, in bytes (spec §5.4),
	// and the longest submitted text shown again after an error.
	maxOptionText = 4096
)

// knownProtoOptions are the options each protocol page may edit, by name. The
// catalog has "proto.<Protocol>.<Name>" and "proto.<Protocol>.<Name>.hint"
// for each. Any other option the server reports is shown read-only and never
// sent back. Enabled is not here: it belongs to the Compatibilità card.
var knownProtoOptions = map[string][]string{
	"OpenVPN": {"DefaultClientOption", "Obfuscation", "ObfuscationMask", "PingSendInterval", "PushDummyIPv4AddressOnL2Mode", "Timeout"},
}

var openVPNNotices = map[string]bool{"openvpn.saved": true, "openvpn.unchanged": true}

// multilineOptions are the string options shown in a text area: their
// values are long. They are still one line: a newline is refused.
var multilineOptions = map[string]bool{"DefaultClientOption": true}

// optionField is one option as the page shows it. Value and Orig are the text
// of the visible and the hidden field (a switch has "1" or "0"); Checked is
// the state of a switch; Multiline asks for a text area.
type optionField struct {
	Name, Label, Hint string
	Kind              string // bool|uint32|string|readonly
	Value, Orig       string
	Checked           bool
	Multiline         bool
	Error             string
}

// openVPNData is the model of the OpenVPN page. It holds no secret.
type openVPNData struct {
	Fields           []optionField
	Enabled          bool
	Notice, Conflict string
	// opts are the options as just read; templates cannot reach them.
	opts []softether.ProtoOption
}

// optionKind is how the page edits o: by its type on the server, and only for
// a name in knownProtoOptions. Anything else is read-only.
func optionKind(protocol string, o softether.ProtoOption) string {
	if !slices.Contains(knownProtoOptions[protocol], o.Name) {
		return "readonly"
	}
	switch o.Type {
	case softether.ProtoOptionBool:
		return "bool"
	case softether.ProtoOptionUint32:
		return "uint32"
	case softether.ProtoOptionString:
		return "string"
	}
	return "readonly"
}

// optionText is the value of o as a form carries it: "1" or "0", the decimal
// number, the string itself. An option of an unknown type has none.
func optionText(o softether.ProtoOption) (string, bool) {
	switch o.Type {
	case softether.ProtoOptionBool:
		v, err := o.Bool()
		return boolText(v), err == nil
	case softether.ProtoOptionUint32:
		v, err := o.Uint32()
		return strconv.FormatUint(uint64(v), 10), err == nil
	case softether.ProtoOptionString:
		v, err := o.String()
		return v, err == nil
	}
	return "", false
}

// readOpenVPN reads the OpenVPN options. On failure it returns the method
// that failed; a reply that does not decode wraps softether.ErrMalformed.
func (s *Server) readOpenVPN(r *http.Request, sess *Session) (openVPNData, string, uint64, error) {
	var d openVPNData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadOpenVPN(ctx, sess.Cred, &d)
		return err
	})
	return d, method, gen, err
}

// loadOpenVPN fills d.opts and d.Enabled; the caller holds an RPC gate mode.
func (s *Server) loadOpenVPN(ctx context.Context, cred rpc.Credential, d *openVPNData) (string, error) {
	*d = openVPNData{}
	const method = "GetProtoOptions"
	raw, err := s.d.API.GetProtoOptions(ctx, cred, rpcapi.ProtoOptions{Protocol: "OpenVPN"})
	if err != nil {
		return method, err
	}
	d.opts, err = softether.DecodeProtoOptions(raw)
	if err != nil {
		return method, err
	}
	seen := map[string]bool{}
	for _, o := range d.opts {
		if seen[o.Name] {
			return method, fmt.Errorf("%w: option %q repeated", softether.ErrMalformed, o.Name)
		}
		seen[o.Name] = true
		if o.Name == "Enabled" {
			if d.Enabled, err = o.Bool(); err != nil {
				return method, err
			}
		}
	}
	return method, nil
}

// buildFields builds the form from the options as they are on the server now.
func (d *openVPNData) buildFields(s *Server, r *http.Request) {
	d.Fields = nil
	for _, o := range d.opts {
		if o.Name == "Enabled" {
			continue
		}
		f := optionField{Name: o.Name, Label: o.Name, Kind: optionKind("OpenVPN", o)}
		text, _ := optionText(o)
		if f.Kind == "readonly" {
			f.Hint = s.text(r, "openvpn.readonly")
			if o.Type == softether.ProtoOptionBool {
				f.Value = s.onOff(r, text == "1")
			} else {
				f.Value = text
			}
		} else {
			f.Label = s.text(r, "proto.OpenVPN."+o.Name)
			f.Hint = s.text(r, "proto.OpenVPN."+o.Name+".hint")
			f.Value, f.Orig, f.Checked = text, text, text == "1" && f.Kind == "bool"
			f.Multiline = f.Kind == "string" && multilineOptions[o.Name]
		}
		d.Fields = append(d.Fields, f)
	}
}

func (s *Server) openVPN(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readOpenVPN(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	d.buildFields(s, r)
	if key := r.URL.Query().Get("notice"); openVPNNotices[key] {
		d.Notice = s.text(r, key)
	}
	s.rnd.Page(w, r, "openvpn", d)
}

// submittedOption is what the form says about one editable option.
type submittedOption struct {
	opt         softether.ProtoOption // the option as just read
	kind        string
	value, orig string
	checked     bool
	changed     bool
	errKey      string
	sent        softether.ProtoOption // the option to send, when changed and valid
}

// parseOpenVPNForm reads the form for every editable option of the server's
// list. ok is false when the form was not made by this page: an orig_* that
// is not a value of the option's type, a missing or repeated field.
func parseOpenVPNForm(form map[string][]string, opts []softether.ProtoOption) (subs []*submittedOption, ok bool) {
	for _, o := range opts {
		kind := optionKind("OpenVPN", o)
		if kind == "readonly" || o.Name == "Enabled" {
			continue
		}
		sub := &submittedOption{opt: o, kind: kind}
		origs, vals := form["orig_"+o.Name], form["opt_"+o.Name]
		if len(origs) != 1 {
			return nil, false
		}
		sub.orig = origs[0]
		switch kind {
		case "bool":
			if len(vals) > 1 || (sub.orig != "0" && sub.orig != "1") {
				return nil, false
			}
			sub.checked = len(vals) == 1 && vals[0] == "1"
			sub.value = boolText(sub.checked)
			sub.changed = sub.value != sub.orig
			sub.sent = softether.NewBoolOption(o.Name, sub.checked)
		case "uint32":
			if len(vals) != 1 {
				return nil, false
			}
			origN, err := strconv.ParseUint(sub.orig, 10, 32)
			if err != nil {
				return nil, false
			}
			sub.value = vals[0]
			sub.changed = sub.value != sub.orig
			if sub.changed {
				n, err := strconv.ParseUint(strings.TrimSpace(sub.value), 10, 32)
				switch {
				case err != nil:
					sub.errKey = "openvpn.uint_bad"
				case n == origN:
					sub.changed = false // the same number, written differently
				default:
					sub.sent = softether.NewUint32Option(o.Name, uint32(n))
				}
			}
		case "string":
			if len(vals) != 1 {
				return nil, false
			}
			sub.value = vals[0]
			sub.changed = sub.value != sub.orig
			if sub.changed {
				if len(sub.value) > maxOptionText || hasControl(sub.value) {
					sub.errKey = "openvpn.string_bad"
				}
				sub.sent = softether.NewStringOption(o.Name, sub.value)
			}
		}
		subs = append(subs, sub)
	}
	return subs, true
}

// openVPNSave saves the options the form changed. Only those are validated,
// checked against the server and sent.
func (s *Server) openVPNSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", openVPNPath)
		return
	}
	unlock := s.objects.Lock("protocols")
	defer unlock()
	d, method, gen, err := s.readOpenVPN(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	subs, ok := parseOpenVPNForm(r.PostForm, d.opts)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", openVPNPath)
		return
	}
	var sent []softether.ProtoOption
	invalid := false
	for _, sub := range subs {
		if !sub.changed {
			continue
		}
		invalid = invalid || sub.errKey != ""
		sent = append(sent, sub.sent)
	}
	d.buildFields(s, r)
	if invalid {
		// The page shows what was typed and the originals the form came with,
		// so that a corrected form still meets a change made meanwhile.
		for i := range d.Fields {
			for _, sub := range subs {
				if d.Fields[i].Name != sub.opt.Name {
					continue
				}
				f := &d.Fields[i]
				f.Orig, f.Checked = sub.orig, sub.checked
				if len(sub.value) <= maxOptionText {
					f.Value = sub.value
				} else {
					f.Value = ""
				}
				if sub.errKey != "" {
					f.Error = s.text(r, sub.errKey)
				}
			}
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "openvpn", d)
		return
	}
	if len(sent) == 0 {
		s.redirect(w, r, openVPNPath+"?notice=openvpn.unchanged")
		return
	}
	for _, sub := range subs {
		if cur, _ := optionText(sub.opt); sub.changed && cur != sub.orig {
			d.Conflict = s.text(r, "openvpn.conflict")
			s.rnd.PageStatus(w, r, http.StatusConflict, "openvpn", d)
			return
		}
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetProtoOptions"}, func(ctx context.Context) error {
		_, err := s.d.API.SetProtoOptions(ctx, sess.Cred, softether.EncodeProtoOptions("OpenVPN", sent))
		return err
	})
	s.audit(r, audit.Event{Action: "openvpn_options_changed", Role: roleServerAdmin, Method: "SetProtoOptions", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, openVPNPath+"?notice=openvpn.saved")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		var current openVPNData
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			_, err := s.loadOpenVPN(ctx, sess.Cred, &current)
			return err
		}) {
			display = &WriteDisplay{Text: s.openVPNApplied(r, current.opts, sent)}
		}
	}
	s.renderWriteResult(w, r, sess, "SetProtoOptions", outcome, err, display)
}

// openVPNApplied says which of the options sent are now, on the server,
// equal to what was sent. It names options, never shows values.
func (s *Server) openVPNApplied(r *http.Request, now, sent []softether.ProtoOption) string {
	var applied []string
	for _, o := range sent {
		if i := slices.IndexFunc(now, func(c softether.ProtoOption) bool { return c.Name == o.Name }); i >= 0 &&
			now[i].Type == o.Type && slices.Equal(now[i].Value, o.Value) {
			applied = append(applied, o.Name)
		}
	}
	slices.Sort(applied)
	switch {
	case len(applied) == 0:
		return s.text(r, "openvpn.not_applied")
	case len(applied) < len(sent):
		return s.text(r, "openvpn.partial", strings.Join(applied, ", "))
	}
	return s.text(r, "openvpn.applied", strings.Join(applied, ", "))
}

// openVPNConfig sends the zip of client configuration files the server makes.
// The server refuses it with SoftEther error 142 when OpenVPN is off.
func (s *Server) openVPNConfig(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var file rpcapi.ReadLogFile
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		file, err = s.d.API.MakeOpenVpnConfigFile(ctx, sess.Cred)
		return err
	})
	if err != nil {
		var api *rpc.APIError
		if errors.As(err, &api) && !errors.Is(err, rpc.ErrUnauthorized) {
			s.audit(r, audit.Event{Action: "openvpn_config_downloaded", Role: roleServerAdmin, Method: "MakeOpenVpnConfigFile", Result: "refused"})
			s.apiErrorPage(w, r, err)
			return
		}
		s.failRPC(w, r, sess, "MakeOpenVpnConfigFile", callError(gen, err))
		return
	}
	if len(file.Buffer) == 0 {
		s.errorText(w, r, http.StatusBadGateway, "error.upstream", openVPNPath)
		return
	}
	s.audit(r, audit.Event{Action: "openvpn_config_downloaded", Role: roleServerAdmin, Method: "MakeOpenVpnConfigFile", Result: "ok"})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="openvpn-config.zip"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(file.Buffer)))
	_, _ = w.Write(file.Buffer)
}
