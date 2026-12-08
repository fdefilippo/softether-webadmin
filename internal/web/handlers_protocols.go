// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// protocolsData is the model of the protocols page. It holds no secret: the
// IPsec pre-shared key is cleared before rendering and the WireGuard private
// and pre-shared keys are reduced to the public key and a flag.
type protocolsData struct {
	OpenVPN, SSTP, WireGuard bool
	IPsec                    rpcapi.IPsecServices // IPsec_Secret always empty
	Hubs                     []string
	Ports                    string
	WGPublic                 string // base64 public key of the server, when WGPublicOK
	WGPublicOK, WGPSKSet     bool
	// The server lacks the protocol options (WireGuard, OpenVPN options) or
	// the UDP port list: methods of the Developer Edition that the Stable
	// Edition answers with ERR_NOT_SUPPORTED. The page shows the rest.
	ProtoOptionsUnsupported, PortsUnsupported bool
	Notice, Conflict                          string
	Errors                                    map[string]string // field name -> message
	Input                                     map[string]string // submitted values to show again, by field name (IPsec switches as "1"/"0"; never the key)
	Origs                                     map[string]string // submitted orig_* values to keep over a 400 re-render, by field name
	// ipsecSecret is the pre-shared key as just read. It is for the write of
	// the IPsec card only; templates cannot reach it.
	ipsecSecret string
	// openVPNPorts is OpenVPNPortList_str as just read: the Stable Edition
	// keeps the OpenVPN UDP ports there and empties them on a write without
	// it; the Developer Edition sends none and ignores it.
	openVPNPorts string
}

// Orig is the value of the hidden orig_<name> field of the card: the one
// submitted with the form when the page is shown again after a field error
// (so that a corrected resubmission still detects a concurrent change), the
// value just read otherwise.
func (d protocolsData) Orig(name string) string {
	if v, ok := d.Origs[name]; ok {
		return v
	}
	switch name {
	case "l2tp_ipsec", "l2tp_raw", "etherip":
		return boolText(d.ipsecSwitch(name))
	case "default_hub":
		return d.IPsec.L2TP_DefaultHub
	case "ports":
		return d.Ports
	}
	return ""
}

// ipsecSwitch is the value just read of an IPsec switch.
func (d protocolsData) ipsecSwitch(name string) bool {
	switch name {
	case "l2tp_ipsec":
		return d.IPsec.L2TP_IPsec
	case "l2tp_raw":
		return d.IPsec.L2TP_Raw
	case "etherip":
		return d.IPsec.EtherIP_IPsec
	}
	return false
}

// IPsecOn is the state an IPsec switch shows: the submitted one when the
// card is shown again after a field error, the value just read otherwise.
func (d protocolsData) IPsecOn(name string) bool {
	if v, ok := d.Input[name]; ok {
		return v == "1"
	}
	return d.ipsecSwitch(name)
}

// hubOption is one choice of the default Hub select. None is the empty
// value; Stale is a Hub that is not on the server (the one just read, or the
// one submitted with a field error).
type hubOption struct {
	Value                 string
	None, Stale, Selected bool
}

// HubOptions are the choices of the default Hub select: the Hubs on the
// server, plus the current value when it is empty or no longer exists, plus
// the submitted value when the card is shown again after a field error and
// that value is not on the server. The selected one is the submitted value
// when there is one, the value just read otherwise.
func (d protocolsData) HubOptions() []hubOption {
	cur := d.IPsec.L2TP_DefaultHub
	sel := cur
	if v, ok := d.Input["default_hub"]; ok {
		sel = v
	}
	var opts []hubOption
	add := func(v string) {
		if slices.ContainsFunc(opts, func(o hubOption) bool { return o.Value == v }) {
			return
		}
		opts = append(opts, hubOption{Value: v, None: v == "", Stale: v != "" && !slices.Contains(d.Hubs, v), Selected: v == sel})
	}
	if cur == "" || !slices.Contains(d.Hubs, cur) {
		add(cur)
	}
	if !slices.Contains(d.Hubs, sel) {
		add(sel)
	}
	for _, h := range d.Hubs {
		add(h)
	}
	return opts
}

// canonicalPorts is the form of a UDP port list shown in, and compared
// against, the "ports" field: sorted, joined by "," with no spaces.
func canonicalPorts(p []uint32) string {
	sorted := slices.Clone(p)
	slices.Sort(sorted)
	parts := make([]string, len(sorted))
	for i, port := range sorted {
		parts[i] = strconv.FormatUint(uint64(port), 10)
	}
	return strings.Join(parts, ",")
}

// readProtocols reads everything the protocols page shows, under one RPC
// gate hold. On failure it returns the method that failed, like readCipher;
// a WireGuard reply that does not decode wraps softether.ErrMalformed.
func (s *Server) readProtocols(r *http.Request, sess *Session) (protocolsData, string, uint64, error) {
	d := protocolsData{}
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadProtocols(ctx, sess.Cred, &d)
		return err
	})
	return d, method, gen, err
}

// loadProtocols fills d with the calls of readProtocols. The caller holds an
// RPC gate mode (a write's reconciliation reads through it too). On failure
// it also returns the method that failed.
func (s *Server) loadProtocols(ctx context.Context, cred rpc.Credential, d *protocolsData) (string, error) {
	method := "GetOpenVpnSstpConfig"
	cfg, err := s.d.API.GetOpenVpnSstpConfig(ctx, cred)
	if err != nil {
		return method, err
	}
	d.OpenVPN, d.SSTP, d.openVPNPorts = cfg.EnableOpenVPN, cfg.EnableSSTP, cfg.OpenVPNPortList

	method = "GetProtoOptions"
	raw, err := s.d.API.GetProtoOptions(ctx, cred, rpcapi.ProtoOptions{Protocol: "WireGuard"})
	switch {
	case rpc.IsNotSupported(err):
		d.ProtoOptionsUnsupported = true
	case err != nil:
		return method, err
	default:
		if err := d.readWireGuard(raw); err != nil {
			return method, err
		}
	}

	method = "GetIPsecServices"
	d.IPsec, err = s.d.API.GetIPsecServices(ctx, cred)
	if err != nil {
		return method, err
	}
	d.ipsecSecret, d.IPsec.IPsec_Secret = d.IPsec.IPsec_Secret, ""

	method = "GetPortsUDP"
	ports, err := s.d.API.GetPortsUDP(ctx, cred)
	switch {
	case rpc.IsNotSupported(err):
		d.PortsUnsupported = true
	case err != nil:
		return method, err
	default:
		d.Ports = canonicalPorts(ports.Ports)
	}

	method = "EnumHub"
	d.Hubs, err = s.loadHubNames(ctx, cred)
	return method, err
}

// loadHubNames reads the names of the Virtual Hubs, in the server's order.
// The caller holds an RPC gate mode.
func (s *Server) loadHubNames(ctx context.Context, cred rpc.Credential) ([]string, error) {
	list, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, h := range list.HubList {
		names = append(names, h.HubName)
	}
	return names, nil
}

// protocolsNotices are the notices the protocols page shows, by catalog key.
var protocolsNotices = map[string]bool{"protocols.saved": true, "protocols.unchanged": true}

// portsText is a UDP port list as the pages say it: the canonical list, or
// "none" when it is empty.
func (s *Server) portsText(r *http.Request, canonical string) string {
	if canonical == "" {
		return s.text(r, "protocols.ports_none")
	}
	return canonical
}

// readWireGuard takes from the WireGuard options what the page shows: whether
// the protocol is enabled, the public key derived from the private key (not
// available when the key is missing or invalid) and whether a pre-shared key
// is set. The keys themselves are not kept.
func (d *protocolsData) readWireGuard(raw rpcapi.ProtoOptions) error {
	opts, err := softether.DecodeProtoOptions(raw)
	if err != nil {
		return err
	}
	for _, o := range opts {
		switch o.Name {
		case "Enabled":
			if d.WireGuard, err = o.Bool(); err != nil {
				return err
			}
		case "PrivateKey":
			if key, err := o.String(); err == nil {
				d.WGPublic, d.WGPublicOK = softether.WireGuardPublicKey(key)
			}
		case "PresharedKey":
			key, err := o.String()
			if err != nil {
				return err
			}
			d.WGPSKSet = key != ""
		}
	}
	return nil
}

func (s *Server) protocols(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readProtocols(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if key := r.URL.Query().Get("notice"); protocolsNotices[key] {
		d.Notice = s.text(r, key)
	}
	s.rnd.Page(w, r, "protocols", d)
}

func (s *Server) protocolsCompat(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/protocols")
		return
	}
	var want, orig [3]bool
	for i, name := range []string{"openvpn", "sstp", "wireguard"} {
		var ok bool
		if want[i], orig[i], ok = boolField(r.PostForm, name); !ok {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/protocols")
			return
		}
	}
	unlock := s.objects.Lock("protocols")
	defer unlock()
	d, method, gen, err := s.readProtocols(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	now := [3]bool{d.OpenVPN, d.SSTP, d.WireGuard}
	var changed [3]bool
	for i := range want {
		changed[i] = want[i] != orig[i]
		if changed[i] && now[i] != orig[i] {
			d.Conflict = s.text(r, "protocols.conflict")
			s.rnd.PageStatus(w, r, http.StatusConflict, "protocols", d)
			return
		}
		if !changed[i] {
			want[i] = now[i] // an untouched switch keeps the value just read
		}
	}
	cfgChanged := changed[0] || changed[1]
	if !cfgChanged && !changed[2] {
		s.redirect(w, r, "/server/protocols?notice=protocols.unchanged")
		return
	}
	partial := false
	if cfgChanged {
		outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetOpenVpnSstpConfig"}, func(ctx context.Context) error {
			_, err := s.d.API.SetOpenVpnSstpConfig(ctx, sess.Cred, rpcapi.OpenVpnSstpConfig{EnableOpenVPN: want[0], EnableSSTP: want[1], OpenVPNPortList: d.openVPNPorts})
			return err
		})
		s.audit(r, audit.Event{Action: "protocols_changed", Role: roleServerAdmin, Method: "SetOpenVpnSstpConfig", Result: outcome.Result()})
		if outcome != WriteOK {
			s.protocolsWriteFailed(w, r, sess, "SetOpenVpnSstpConfig", outcome, err, false)
			return
		}
		partial = changed[2]
	}
	if changed[2] {
		outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetProtoOptions"}, func(ctx context.Context) error {
			_, err := s.d.API.SetProtoOptions(ctx, sess.Cred, softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewBoolOption("Enabled", want[2])}))
			return err
		})
		s.audit(r, audit.Event{Action: "protocols_changed", Role: roleServerAdmin, Method: "SetProtoOptions", Result: outcome.Result()})
		if outcome != WriteOK {
			s.protocolsWriteFailed(w, r, sess, "SetProtoOptions", outcome, err, partial)
			return
		}
	}
	s.redirect(w, r, "/server/protocols?notice=protocols.saved")
}

// protocolsWriteFailed answers a Compatibilità write that was not OK. After
// the first of the two calls was applied (partial), the page says so first:
// that the WireGuard call is the one that failed, or whose outcome is not
// known, matters more than the code.
func (s *Server) protocolsWriteFailed(w http.ResponseWriter, r *http.Request, sess *Session, method string, outcome WriteOutcome, err error, partial bool) {
	if partial && outcome == WriteRefused && !errors.Is(err, rpc.ErrUnauthorized) {
		d := ErrorData{Message: s.text(r, "protocols.partial"), Back: backPath(r.URL.Path)}
		var api *rpc.APIError
		if errors.As(err, &api) {
			// The code is always there, so an unknown one still says why.
			d.Detail = strings.TrimSpace(s.text(r, "error.api", api.Code) + " " + softetherErrorText(Negotiate(r), api.Code))
		}
		s.errorPage(w, r, http.StatusBadGateway, d)
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		var current protocolsData
		text := ""
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			current = protocolsData{}
			_, err := s.loadProtocols(ctx, sess.Cred, &current)
			return err
		}) {
			text = s.text(r, "protocols.current", s.onOff(r, current.OpenVPN), s.onOff(r, current.SSTP), s.onOff(r, current.WireGuard))
		}
		if partial {
			text = strings.TrimSpace(s.text(r, "protocols.partial_uncertain") + " " + text)
		}
		if text != "" {
			display = &WriteDisplay{Text: text}
		}
	}
	s.renderWriteResult(w, r, sess, method, outcome, err, display)
}

func (s *Server) onOff(r *http.Request, v bool) string {
	if v {
		return s.text(r, "protocols.on")
	}
	return s.text(r, "protocols.off")
}

func (s *Server) protocolsPorts(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil || len(r.PostForm["ports"]) != 1 || len(r.PostForm["orig_ports"]) != 1 {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/protocols")
		return
	}
	raw, orig := r.PostForm.Get("ports"), r.PostForm.Get("orig_ports")
	if !wellFormedOrigPorts(orig) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/protocols")
		return
	}
	unlock := s.objects.Lock("ports-udp")
	defer unlock()
	d, method, gen, err := s.readProtocols(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	// The field is changed when its canonical form is not the original.
	ports, key := parseUDPPorts(raw)
	if key != "" {
		d.Errors = map[string]string{"ports": s.text(r, key)}
		d.Origs = map[string]string{"ports": orig}
		if len(raw) <= maxPortsInput {
			d.Input = map[string]string{"ports": raw}
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "protocols", d)
		return
	}
	if canonicalPorts(ports) == orig {
		s.redirect(w, r, "/server/protocols?notice=protocols.unchanged")
		return
	}
	if d.Ports != orig {
		d.Conflict = s.text(r, "protocols.ports_conflict", s.portsText(r, d.Ports))
		s.rnd.PageStatus(w, r, http.StatusConflict, "protocols", d)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetPortsUDP"}, func(ctx context.Context) error {
		_, err := s.d.API.SetPortsUDP(ctx, sess.Cred, rpcapi.UDPPorts{Ports: ports})
		return err
	})
	s.audit(r, audit.Event{Action: "udp_ports_changed", Role: roleServerAdmin, Method: "SetPortsUDP", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, "/server/protocols?notice=protocols.saved")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		var current rpcapi.UDPPorts
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			var err error
			current, err = s.d.API.GetPortsUDP(ctx, sess.Cred)
			return err
		}) {
			display = &WriteDisplay{Text: s.text(r, "protocols.ports_current", s.portsText(r, canonicalPorts(current.Ports)))}
		}
	}
	s.renderWriteResult(w, r, sess, "SetPortsUDP", outcome, err, display)
}

// Limits of the IPsec card, in bytes (spec §5.4; SoftEther's MAX_SIZE is 512
// with the final NUL).
const maxIPsecText = 511

// validIPsecPSK reports whether psk is acceptable as a pre-shared key: 1 to
// 511 bytes, no control character.
func validIPsecPSK(psk string) bool {
	return len(psk) >= 1 && len(psk) <= maxIPsecText && !hasControl(psk)
}

// protocolsIPsec saves the IPsec card: the three switches, the write-only
// pre-shared key and the default Hub. The key is never shown again, logged or
// audited: an empty field keeps the key read under the lock.
func (s *Server) protocolsIPsec(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/server/protocols") }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	var want, orig [3]bool
	names := [3]string{"l2tp_ipsec", "l2tp_raw", "etherip"}
	for i, name := range names {
		var ok bool
		if want[i], orig[i], ok = boolField(r.PostForm, name); !ok {
			bad()
			return
		}
	}
	psks, hubs, origHubs := r.PostForm["psk"], r.PostForm["default_hub"], r.PostForm["orig_default_hub"]
	if len(psks) > 1 || len(hubs) != 1 || len(origHubs) != 1 {
		bad()
		return
	}
	psk, hub, origHub := "", hubs[0], origHubs[0]
	if len(psks) == 1 {
		psk = psks[0]
	}
	// The original Hub is what this page wrote in the hidden field: a name
	// within the limit, without control characters.
	if len(origHub) > maxIPsecText || hasControl(origHub) {
		bad()
		return
	}
	var changed [3]bool
	anyChange := false
	for i := range want {
		changed[i] = want[i] != orig[i]
		anyChange = anyChange || changed[i]
	}
	hubChanged := hub != origHub
	if !anyChange && !hubChanged && psk == "" {
		s.redirect(w, r, "/server/protocols?notice=protocols.unchanged")
		return
	}

	unlock := s.objects.Lock("ipsec")
	defer unlock()
	d, method, gen, err := s.readProtocols(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	// Only the changed fields are validated. After a field error the card
	// shows the submitted switches and Hub with the submitted originals, so
	// that a corrected form keeps the user's changes and still meets a change
	// made meanwhile. The key is not shown again.
	errs := map[string]string{}
	if psk != "" && !validIPsecPSK(psk) {
		errs["psk"] = s.text(r, "protocols.psk_bad")
	}
	if hubChanged && !slices.Contains(d.Hubs, hub) {
		errs["default_hub"] = s.text(r, "protocols.hub_unknown")
	}
	if len(errs) > 0 {
		d.Errors = errs
		d.Origs = map[string]string{"default_hub": origHub}
		d.Input = map[string]string{}
		for i, name := range names {
			d.Origs[name] = boolText(orig[i])
			d.Input[name] = boolText(want[i])
		}
		// A submitted Hub is shown again only when it is a name this page
		// could have offered: within the limit, without control characters.
		if len(hub) <= maxIPsecText && !hasControl(hub) {
			d.Input["default_hub"] = hub
		}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "protocols", d)
		return
	}
	now := [3]bool{d.IPsec.L2TP_IPsec, d.IPsec.L2TP_Raw, d.IPsec.EtherIP_IPsec}
	conflict := hubChanged && d.IPsec.L2TP_DefaultHub != origHub
	for i := range want {
		conflict = conflict || (changed[i] && now[i] != orig[i])
	}
	if conflict {
		d.Conflict = s.text(r, "protocols.ipsec_conflict")
		s.rnd.PageStatus(w, r, http.StatusConflict, "protocols", d)
		return
	}
	// The whole object is sent: an untouched field keeps the value just read.
	ipsec := rpcapi.IPsecServices{
		L2TP_IPsec: now[0], L2TP_Raw: now[1], EtherIP_IPsec: now[2],
		IPsec_Secret: d.ipsecSecret, L2TP_DefaultHub: d.IPsec.L2TP_DefaultHub,
	}
	for i, p := range []*bool{&ipsec.L2TP_IPsec, &ipsec.L2TP_Raw, &ipsec.EtherIP_IPsec} {
		if changed[i] {
			*p = want[i]
		}
	}
	if hubChanged {
		ipsec.L2TP_DefaultHub = hub
	}
	if psk != "" {
		ipsec.IPsec_Secret = psk
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetIPsecServices"}, func(ctx context.Context) error {
		_, err := s.d.API.SetIPsecServices(ctx, sess.Cred, ipsec)
		return err
	})
	s.audit(r, audit.Event{Action: "ipsec_changed", Role: roleServerAdmin, Hub: ipsec.L2TP_DefaultHub, Method: "SetIPsecServices", Result: outcome.Result()})
	if outcome == WriteOK {
		s.redirect(w, r, "/server/protocols?notice=protocols.saved")
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		var current protocolsData
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			current = protocolsData{}
			_, err := s.loadProtocols(ctx, sess.Cred, &current)
			return err
		}) {
			hubText := current.IPsec.L2TP_DefaultHub
			if hubText == "" {
				hubText = s.text(r, "protocols.hub_none")
			}
			display = &WriteDisplay{Text: s.text(r, "protocols.ipsec_current",
				s.onOff(r, current.IPsec.L2TP_IPsec), s.onOff(r, current.IPsec.L2TP_Raw), s.onOff(r, current.IPsec.EtherIP_IPsec), hubText)}
		}
	}
	s.renderWriteResult(w, r, sess, "SetIPsecServices", outcome, err, display)
}
