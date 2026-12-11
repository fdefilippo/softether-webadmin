// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

// wireGuardData is the model of the Server tab of the WireGuard page. It
// holds no secret: the server's private key and pre-shared key are reduced to
// the public key and a flag. Host and Port are the public address form: the
// value saved, the value typed after an error, or the first UDP port of the
// server as a proposal.
type wireGuardData struct {
	Tabs           []Tab
	Public         string // base64 public key of the server, when PublicOK
	PublicOK       bool
	PSKSet         bool
	Enabled        bool // WireGuard is on
	NoPorts        bool // the server listens on no UDP port
	UDPShared      bool // OpenVPN is on too, on the same UDP ports (udpCard.Shared)
	Host, Port     string
	RegistryBroken bool
	Notice         string
	Errors         map[string]string // by field name
}

// wireGuardNotices are the notices of the Server tab, by catalog key.
var wireGuardNotices = map[string]bool{
	"wireguard.psk_saved": true, "wireguard.psk_removed": true, "wireguard.psk_unchanged": true,
	"wireguard.endpoint_saved": true, "wireguard.endpoint_removed": true,
}

const (
	wireGuardPath    = "/server/protocols/wireguard"
	maxWireGuardUser = 255 // bytes (spec §5.4)
	// maxEndpointInput caps what the public address form shows again of a
	// field: a DNS name is at most 253 bytes.
	maxEndpointInput = 255
	// wireGuardEndpointLock serializes the changes of the public address.
	wireGuardEndpointLock = "wireguard:endpoint"
)

// wireGuardTabs are the tabs of the WireGuard page: Server and Client (keys
// wireguard.tab_*).
func wireGuardTabs() []Tab {
	return []Tab{
		{Path: wireGuardPath, Key: "wireguard.tab_server"},
		{Path: wireGuardPath + "/clients", Key: "wireguard.tab_clients"},
	}
}

// wgRegistryPath is the file of the WireGuard registry in the state directory
// dir; "" (no registry) when there is no state directory.
func wgRegistryPath(dir string) string {
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "wireguard.json")
}

// readWireGuard reads what the Server tab shows. On failure it returns the
// method that failed; a reply that does not decode wraps
// softether.ErrMalformed.
func (s *Server) readWireGuard(r *http.Request, sess *Session) (wireGuardData, string, uint64, error) {
	var d wireGuardData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadWireGuard(ctx, sess.Cred, &d)
		return err
	})
	return d, method, gen, err
}

// loadWireGuard fills d: the WireGuard options, the UDP ports, whether
// OpenVPN shares them and the public address of the registry. The caller
// holds an RPC gate mode.
func (s *Server) loadWireGuard(ctx context.Context, cred rpc.Credential, d *wireGuardData) (string, error) {
	*d = wireGuardData{Tabs: wireGuardTabs()}
	method := "GetProtoOptions"
	if err := s.loadWireGuardServer(ctx, cred, d); err != nil {
		return method, err
	}
	method = "GetPortsUDP"
	ports, err := s.d.API.GetPortsUDP(ctx, cred)
	if err != nil {
		return method, err
	}
	d.NoPorts = len(ports.Ports) == 0
	if d.Enabled && !d.NoPorts {
		// The OpenVPN state only decides a warning: a refusal or a reply
		// that does not decode drops the warning, not the tab (the rule of
		// the UDP card of the Listeners page, udpCardFailure).
		cfg, err := s.d.API.GetOpenVpnSstpConfig(ctx, cred)
		switch {
		case err == nil:
			d.UDPShared = cfg.EnableOpenVPN
		case udpCardFailure(err):
			s.d.Audit.Slog().Warn("openvpn state unreadable", "method", "GetOpenVpnSstpConfig", "err", err.Error())
		default:
			return "GetOpenVpnSstpConfig", err
		}
	}
	st, err := s.wgReg.Load()
	switch {
	case err != nil:
		d.RegistryBroken = true
	case st.Endpoint != "":
		// The panel writes host:port; a file edited by hand may not.
		d.Host = st.Endpoint
		if i := strings.LastIndexByte(st.Endpoint, ':'); i >= 0 {
			d.Host, d.Port = st.Endpoint[:i], st.Endpoint[i+1:]
		}
	case !d.NoPorts:
		d.Port = strconv.FormatUint(uint64(ports.Ports[0]), 10)
	}
	return "", nil
}

// loadWireGuardServer fills the server part of d (public key, whether a
// pre-shared key is set, whether WireGuard is on) from the WireGuard options
// alone. A reply that does not decode wraps softether.ErrMalformed. The caller
// holds an RPC gate mode.
func (s *Server) loadWireGuardServer(ctx context.Context, cred rpc.Credential, d *wireGuardData) error {
	raw, err := s.d.API.GetProtoOptions(ctx, cred, rpcapi.ProtoOptions{Protocol: "WireGuard"})
	if err != nil {
		return err
	}
	var p protocolsData
	if err := p.readWireGuard(raw); err != nil {
		return err
	}
	d.Public, d.PublicOK, d.PSKSet, d.Enabled = p.WGPublic, p.WGPublicOK, p.WGPSKSet, p.WireGuard
	return nil
}

// loadWgk reads the client keys.
func (s *Server) loadWgk(ctx context.Context, cred rpc.Credential) ([]softether.WireGuardKey, error) {
	list, err := s.d.API.EnumWgk(ctx, cred)
	if err != nil {
		return nil, err
	}
	return softether.DecodeWgk(list)
}

// wireGuard is the Server tab.
func (s *Server) wireGuard(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	d, method, gen, err := s.readWireGuard(r, sess)
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	if key := r.URL.Query().Get("notice"); wireGuardNotices[key] {
		d.Notice = s.text(r, key)
	}
	s.rnd.Page(w, r, "wireguard", d)
}

// wireGuardPSK replaces or removes the pre-shared key. The key is write-only:
// it is never shown again, logged or audited. Only PresharedKey is sent, so
// the private key stays as it is.
func (s *Server) wireGuardPSK(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", wireGuardPath) }
	if err := r.ParseForm(); err != nil {
		bad()
		return
	}
	psks, removes := r.PostForm["psk"], r.PostForm["psk_remove"]
	if len(psks) != 1 || len(removes) > 1 || (len(removes) == 1 && removes[0] != "1") {
		bad()
		return
	}
	psk, remove := strings.TrimSpace(psks[0]), len(removes) == 1
	if psk == "" && !remove {
		s.redirect(w, r, wireGuardPath+"?notice=wireguard.psk_unchanged")
		return
	}
	// The form is checked on its own; the whole page is read only to show
	// it again with the error.
	errKey := ""
	switch {
	case remove && psk != "":
		errKey = "wireguard.psk_both"
	case psk != "" && !softether.ValidWireGuardKey(psk):
		errKey = "wireguard.key_bad"
	}
	if errKey != "" {
		d, method, gen, err := s.readWireGuard(r, sess)
		if err != nil {
			s.readFailed(w, r, sess, method, gen, err)
			return
		}
		d.Errors = map[string]string{"psk": s.text(r, errKey)}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "wireguard", d)
		return
	}
	unlock := s.objects.Lock("protocols")
	defer unlock()
	// Only the WireGuard options are reread: a failing client key or Hub list
	// does not stop the write.
	var current wireGuardData
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		return s.loadWireGuardServer(ctx, sess.Cred, &current)
	})
	if err != nil {
		s.readFailed(w, r, sess, "GetProtoOptions", gen, err)
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetProtoOptions"}, func(ctx context.Context) error {
		_, err := s.d.API.SetProtoOptions(ctx, sess.Cred, softether.EncodeProtoOptions("WireGuard", []softether.ProtoOption{softether.NewStringOption("PresharedKey", psk)}))
		return err
	})
	s.audit(r, audit.Event{Action: "wireguard_psk_changed", Role: roleServerAdmin, Method: "SetProtoOptions", Result: outcome.Result()})
	if outcome == WriteOK {
		notice := "wireguard.psk_saved"
		if remove {
			notice = "wireguard.psk_removed"
		}
		s.redirect(w, r, wireGuardPath+"?notice="+notice)
		return
	}
	var display *WriteDisplay
	if outcome == WriteUncertain {
		// Only whether a key is set is shown, never the key.
		current = wireGuardData{}
		if s.reconcile(r.Context(), func(ctx context.Context) error {
			return s.loadWireGuardServer(ctx, sess.Cred, &current)
		}) {
			key := "wireguard.psk_current_unset"
			if current.PSKSet {
				key = "wireguard.psk_current_set"
			}
			display = &WriteDisplay{Text: s.text(r, key)}
		}
	}
	s.renderWriteResult(w, r, sess, "SetProtoOptions", outcome, err, display)
}

// wireGuardEndpoint saves the public address of the server in the registry
// (spec 6.2); both fields empty remove it. Nothing is sent to SoftEther, and
// the value is neither logged nor audited.
func (s *Server) wireGuardEndpoint(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	_, hostSent := r.PostForm["endpoint_host"]
	_, portSent := r.PostForm["endpoint_port"]
	host, okHost := formValue(r.PostForm, "endpoint_host")
	port, okPort := formValue(r.PostForm, "endpoint_port")
	if !hostSent || !portSent || !okHost || !okPort {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", wireGuardPath)
		return
	}
	unlock := s.objects.Lock(wireGuardEndpointLock)
	defer unlock()
	endpoint, err := wireguard.ParseEndpoint(host, port)
	if err != nil {
		field, key := "endpoint_host", "wireguard.endpoint_host_bad"
		if errors.Is(err, wireguard.ErrEndpointPort) {
			field, key = "endpoint_port", "wireguard.endpoint_port_bad"
		}
		d, method, gen, rerr := s.readWireGuard(r, sess)
		if rerr != nil {
			s.readFailed(w, r, sess, method, gen, rerr)
			return
		}
		d.Host, d.Port = clip(host, maxEndpointInput), clip(port, maxEndpointInput)
		d.Errors = map[string]string{field: s.text(r, key)}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "wireguard", d)
		return
	}
	// The WireGuard options are read first, as the Server tab does: a server
	// without WireGuard (the Stable Edition) answers here as there, and the
	// registry is not touched.
	var opts wireGuardData
	if gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		return s.loadWireGuardServer(ctx, sess.Cred, &opts)
	}); err != nil {
		s.readFailed(w, r, sess, "GetProtoOptions", gen, err)
		return
	}
	ev := audit.Event{Action: "wireguard_endpoint_saved", Role: roleServerAdmin, Result: "error"}
	// A registry that does not load is not touched (spec 6.9).
	if _, err := s.wgReg.Load(); err != nil {
		s.audit(r, ev)
		s.d.Audit.Slog().Info("wireguard registry unavailable", "err", err.Error())
		s.errorText(w, r, http.StatusConflict, "wireguard.registry_broken", wireGuardPath)
		return
	}
	err = s.wgReg.Update(func(st *wireguard.State) error {
		st.Endpoint = endpoint
		return nil
	})
	if err != nil {
		s.audit(r, ev)
		s.d.Audit.Slog().Warn("wireguard registry not saved", "err", err.Error())
		s.errorText(w, r, http.StatusInternalServerError, "wireguard.registry_write_failed", wireGuardPath)
		return
	}
	ev.Result = "ok"
	s.audit(r, ev)
	notice := "wireguard.endpoint_saved"
	if endpoint == "" {
		notice = "wireguard.endpoint_removed"
	}
	s.redirect(w, r, wireGuardPath+"?notice="+notice)
}

// clip is v, or "" when it is longer than n bytes: a field shown again is
// either what was typed or nothing.
func clip(v string, n int) string {
	if len(v) > n {
		return ""
	}
	return v
}

// wireGuardCurrent is the reconciliation text of an uncertain add or delete:
// whether the key is now on the server. display is nil, and present
// meaningless, when the keys could not be read.
func (s *Server) wireGuardCurrent(r *http.Request, sess *Session, key string) (display *WriteDisplay, present bool) {
	var keys []softether.WireGuardKey
	if !s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		keys, err = s.loadWgk(ctx, sess.Cred)
		return err
	}) {
		return nil, false
	}
	present = slices.ContainsFunc(keys, func(k softether.WireGuardKey) bool { return k.Key == key })
	text := "wireguard.current_absent"
	if present {
		text = "wireguard.current_present"
	}
	return &WriteDisplay{Text: s.text(r, text, key)}, present
}
