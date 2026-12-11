// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

// The network of a Virtual Hub for WireGuard (spec 6.4): the pool the panel
// takes the client addresses from, kept in the registry, and the gateway and
// mask the server gives to the sessions of the Hub, which are the
// DefaultGateway and DefaultSubnet of its SetHub.

const (
	// maxNetInput caps what the form shows again of a field: an address is
	// at most 45 bytes.
	maxNetInput = 64
	// maxNetClients is how many clients the pool error names.
	maxNetClients = 10
)

// wgNetFields are the fields of the network form, in the order of the page.
var wgNetFields = []string{"gateway", "mask", "pool_start", "pool_end"}

// wgNetworkVer is the fingerprint of what the network form shows from the
// server and the registry: the gateway and mask of the Hub as GetHub gave them
// and the pool of the Hub in the registry (the zero Pool when there is none).
// It is the first 16 hex digits of a SHA-256.
func wgNetworkVer(gw, mask uint32, p wireguard.Pool) string {
	sum := sha256.Sum256([]byte(wireguard.IPv4FromUint32(gw).String() + "|" + wireguard.IPv4FromUint32(mask).String() + "|" + p.Start.String() + "|" + p.End.String()))
	return hex.EncodeToString(sum[:])[:16]
}

// wgNetworkData is the model of the network page and what its save reads again
// under the lock of the Hub. Hub is the Hub as EnumHub spells it; Read is what
// GetHub gave; Gateway and Mask are Read's as addresses. Pool and PoolSet are
// the registry's. SNAT is nil when SecureNAT is off; Exit is the exit of the
// Hub. Values are the contents of the fields (by wgNetFields), Errors the
// error of each field as text. Warnings are the warnings as text, but for
// NoExit, the Hub has no exit, which the page shows with its link. Conflict
// marks the form of a save that found the Hub changed.
type wgNetworkData struct {
	Tabs           []Tab
	Hub            string
	Keys           []softether.WireGuardKey
	Reg            wireguard.State
	RegistryBroken bool
	Read           rpcapi.CreateHub
	Gateway, Mask  netip.Addr
	Pool           wireguard.Pool
	PoolSet        bool
	SNAT           *wireguard.SecureNAT
	Exit           wireguard.Exit
	Ver            string
	Values, Errors map[string]string
	F              map[string]wgNetField
	Warnings       []string
	NoExit         bool
	Conflict       bool
	Notice         string
}

// wgNetField is a control of the network form.
type wgNetField struct {
	Name, Label, Value, Err string
	ReadOnly, Focus         bool
}

// ClientsURL is the Client tab of the Hub.
func (d wgNetworkData) ClientsURL() string { return clientsURL(d.Hub) }

// NetworkURL is the form with the current network.
func (d wgNetworkData) NetworkURL() string { return hubURL(wireGuardPath+"/network", d.Hub) }

// entry is the registry entry of the key k of the Hub; an entry of another
// Hub is not the key's (the key was added again to another Hub outside the
// panel).
func (d wgNetworkData) entry(k softether.WireGuardKey) (wireguard.Client, bool) {
	c, ok := d.Reg.Clients[k.Key]
	return c, ok && strings.EqualFold(c.Hub, k.Hub)
}

// unregistered counts the keys of the Hub that have no registry entry: their
// address is not known, so the pool may take it.
func (d wgNetworkData) unregistered() int {
	n := 0
	for _, k := range d.Keys {
		if _, ok := d.entry(k); !ok && strings.EqualFold(k.Hub, d.Hub) {
			n++
		}
	}
	return n
}

// assigned is the address of each client of the Hub that is on the server and
// has one in the registry.
func (d wgNetworkData) assigned() map[string]netip.Addr {
	out := map[string]netip.Addr{}
	for _, k := range d.Keys {
		if !strings.EqualFold(k.Hub, d.Hub) {
			continue
		}
		if c, ok := d.entry(k); ok && c.Address.IsValid() {
			out[k.Key] = c.Address
		}
	}
	return out
}

// old is the network the Hub has now: its gateway and mask and the pool of
// the registry (empty when there is none).
func (d wgNetworkData) old() wireguard.Network {
	return wireguard.Network{Gateway: d.Gateway, Mask: d.Mask, PoolStart: d.Pool.Start, PoolEnd: d.Pool.End}
}

// show puts into d.Values the network n.
func (d *wgNetworkData) show(n wireguard.Network) {
	str := func(a netip.Addr) string {
		if a.IsValid() {
			return a.String()
		}
		return ""
	}
	d.Values = map[string]string{"gateway": str(n.Gateway), "mask": str(n.Mask), "pool_start": str(n.PoolStart), "pool_end": str(n.PoolEnd)}
}

// loadWGNetwork fills d for the Hub d.Hub names, which must be on the server
// (errWGHubUnknown otherwise). It reads EnumHub, EnumWgk, the registry,
// GetHub, GetHubStatus, when SecureNAT is on GetSecureNATOption, and the exit
// of the Hub (hubExit). On a failure it returns the method that failed. The
// caller holds an RPC gate mode.
func (s *Server) loadWGNetwork(ctx context.Context, cred rpc.Credential, d *wgNetworkData) (method string, err error) {
	want := d.Hub
	*d = wgNetworkData{Tabs: wireGuardTabs()}
	method = "EnumHub"
	hubs, err := s.loadHubNames(ctx, cred)
	if err != nil {
		return method, err
	}
	var ok bool
	if d.Hub, ok = s.resolveWGHub(hubs, want); !ok {
		return "", errWGHubUnknown
	}
	method = "GetHub"
	if d.Read, err = s.d.API.GetHub(ctx, cred, rpcapi.CreateHub{HubName: d.Hub}); err != nil {
		return method, err
	}
	d.Gateway, d.Mask = wireguard.IPv4FromUint32(d.Read.DefaultGateway), wireguard.IPv4FromUint32(d.Read.DefaultSubnet)
	method = "GetHubStatus"
	st, err := s.d.API.GetHubStatus(ctx, cred, rpcapi.HubStatus{HubName: d.Hub})
	if err != nil {
		return method, err
	}
	if st.SecureNATEnabled {
		method = "GetSecureNATOption"
		opt, err := s.d.API.GetSecureNATOption(ctx, cred, rpcapi.VhOption{RpcHubName: d.Hub})
		if err != nil {
			return method, err
		}
		d.SNAT = wgSecureNAT(opt)
	}
	if d.Exit, method, err = s.hubExit(ctx, cred, d.Hub); err != nil {
		return method, err
	}
	d.Exit.SecureNAT = d.SNAT != nil
	method = "EnumWgk"
	if d.Keys, err = s.loadWgk(ctx, cred); err != nil {
		return method, err
	}
	reg, err := s.wgReg.Load()
	d.Reg, d.RegistryBroken = reg, err != nil
	if !d.RegistryBroken {
		d.Pool, d.PoolSet = d.Reg.Pool(d.Hub)
	}
	d.Ver = wgNetworkVer(d.Read.DefaultGateway, d.Read.DefaultSubnet, d.Pool)
	return "", nil
}

// readWGNetwork is loadWGNetwork in one withRPC.
func (s *Server) readWGNetwork(r *http.Request, sess *Session, d *wgNetworkData) (string, uint64, error) {
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadWGNetwork(ctx, sess.Cred, d)
		return err
	})
	return method, gen, err
}

// wgNetWarn sets d.Warnings and d.NoExit, the warnings that do not stop the
// save, for the network n the form shows: the Hub with no exit, the factory
// gateway of a Hub that goes out through a bridge or a cascade, the gateway or
// mask that is not SecureNAT's, the keys with no registered address when the
// Hub has no pool yet, and the clients registered outside the pool whose
// address is outside n.
func (s *Server) wgNetWarn(r *http.Request, d *wgNetworkData, n wireguard.Network) {
	d.Warnings, d.NoExit = nil, false
	for _, key := range wireguard.NetworkWarnings(n, d.SNAT, d.Exit) {
		if key == wgNoExit {
			d.NoExit = true
			continue
		}
		d.Warnings = append(d.Warnings, s.text(r, key))
	}
	if c := d.unregistered(); !d.PoolSet && c > 0 {
		d.Warnings = append(d.Warnings, s.text(r, "wireguard.net_warn_unregistered", c))
	}
	if names := wgClientNames(d.Reg, wireguard.OutsideNetwork(n, d.old(), d.assigned())); names != "" {
		d.Warnings = append(d.Warnings, s.text(r, "wireguard.net_warn_outside", names))
	}
}

// wgClientNames names the clients keys for a message: the name of each in
// the registry, else its key shortened, at most maxNetClients of them; ""
// for none.
func wgClientNames(reg wireguard.State, keys []string) string {
	var names []string
	for _, k := range keys {
		name := reg.Clients[k].Name
		if name == "" {
			name = wgClientRow{Key: k}.Short()
		}
		names = append(names, name)
	}
	if len(names) > maxNetClients {
		names = append(names[:maxNetClients], "…")
	}
	return strings.Join(names, ", ")
}

// wgNetLabels are the label keys of the fields.
var wgNetLabels = map[string]string{
	"gateway": "wireguard.gateway", "mask": "wireguard.mask", "pool_start": "wireguard.pool_start", "pool_end": "wireguard.pool_end",
}

// wgNetFill builds the controls of the form from d.Values and d.Errors.
func (s *Server) wgNetFill(r *http.Request, d *wgNetworkData) {
	d.F = make(map[string]wgNetField, len(wgNetFields))
	focus := false
	for _, n := range wgNetFields {
		f := wgNetField{Name: n, Label: s.text(r, wgNetLabels[n]), Value: d.Values[n], Err: d.Errors[n], ReadOnly: d.RegistryBroken}
		f.Focus, focus = f.Err != "" && !focus, focus || f.Err != ""
		d.F[n] = f
	}
}

// wireGuardNetwork is the network form of a Hub.
func (s *Server) wireGuardNetwork(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clientsURL(""))
	d := wgNetworkData{Hub: r.URL.Query().Get("hub")}
	if d.Hub == "" {
		s.errorText(w, r, http.StatusNotFound, "protocols.hub_unknown", clientsURL(""))
		return
	}
	method, gen, err := s.readWGNetwork(r, sess, &d)
	if errors.Is(err, errWGHubUnknown) {
		s.errorText(w, r, http.StatusNotFound, "protocols.hub_unknown", clientsURL(""))
		return
	}
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	n := d.old()
	if !d.PoolSet {
		n = wireguard.ProposeNetwork(d.SNAT, d.Exit.L3, d.Gateway, d.Mask)
	}
	d.show(n)
	s.wgNetWarn(r, &d, n)
	s.wgNetFill(r, &d)
	s.rnd.Page(w, r, "wireguard_network", d)
}

// wgNetAddr parses an address field: the zero address for an empty field;
// ok is false for text that is not an IPv4 address.
func wgNetAddr(v string) (a netip.Addr, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return netip.Addr{}, true
	}
	a, err := netip.ParseAddr(v)
	if err != nil || !a.Unmap().Is4() {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// wgNetErrors are the errors of the form: the keys of ValidateNetwork for the
// network n, the fields typed as something that is not an IPv4 address (bad)
// with their own, and the clients that would be left outside the pool, named.
func (s *Server) wgNetErrors(r *http.Request, d *wgNetworkData, fields map[string]string, bad map[string]bool, outside []string) map[string]string {
	out := map[string]string{}
	for f, key := range fields {
		switch {
		case bad[f]:
			out[f] = s.text(r, "wireguard.net_addr_bad")
		case key == "wireguard.net_pool_assigned":
			out[f] = s.text(r, key, wgClientNames(d.Reg, outside))
		default:
			out[f] = s.text(r, key)
		}
	}
	for f := range bad {
		if _, ok := out[f]; !ok {
			out[f] = s.text(r, "wireguard.net_addr_bad")
		}
	}
	return out
}

// wireGuardNetworkSave saves the network of a Hub, under its lock: reads it
// again, compares ver, validates the form, then SetHub (only when the gateway
// or the mask changes; the rest of the Hub as GetHub gave it, no password) and
// the pool in the registry. SetHub fails or does not apply: the pool is not
// saved. SetHub is applied and the registry is not written: the page says so.
func (s *Server) wireGuardNetworkSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clientsURL(""))
	form := map[string]string{}
	for _, name := range append([]string{"hub", "ver"}, wgNetFields...) {
		if _, sent := r.PostForm[name]; !sent {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clientsURL(""))
			return
		}
		v, ok := formValue(r.PostForm, name)
		if !ok {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clientsURL(""))
			return
		}
		form[name] = v
	}
	unknown := func() { s.errorText(w, r, http.StatusNotFound, "protocols.hub_unknown", clientsURL("")) }
	if form["hub"] == "" {
		unknown()
		return
	}
	unlock := s.objects.Lock(hubLock(form["hub"]))
	defer unlock()
	d := wgNetworkData{Hub: form["hub"]}
	method, gen, err := s.readWGNetwork(r, sess, &d)
	if errors.Is(err, errWGHubUnknown) {
		unknown()
		return
	}
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	r = withBack(r, clientsURL(d.Hub))
	ev := audit.Event{Action: "wireguard_network_saved", Role: roleServerAdmin, Hub: d.Hub, Result: "error"}
	// A registry that does not load is not touched (spec 6.9).
	if d.RegistryBroken {
		s.audit(r, ev)
		s.d.Audit.Slog().Info("wireguard registry unavailable")
		s.errorText(w, r, http.StatusConflict, "wireguard.registry_broken", clientsURL(d.Hub))
		return
	}
	// What the form shows again is what was sent.
	var n wireguard.Network
	bad := map[string]bool{}
	for _, f := range wgNetFields {
		a, ok := wgNetAddr(form[f])
		if !ok {
			bad[f] = true
		}
		switch f {
		case "gateway":
			n.Gateway = a
		case "mask":
			n.Mask = a
		case "pool_start":
			n.PoolStart = a
		case "pool_end":
			n.PoolEnd = a
		}
	}
	sent := make(map[string]string, len(wgNetFields))
	for _, f := range wgNetFields {
		sent[f] = clip(form[f], maxNetInput)
	}
	d.Values = sent
	if form["ver"] != d.Ver {
		// Somebody changed the network after the page was opened. The form
		// shows what was sent, with the fingerprint it was sent with, and
		// Save is off: forced on, the same ver gets this answer again.
		d.Ver = form["ver"]
		d.Conflict, d.Notice = true, s.text(r, "wireguard.net_conflict")
		s.wgNetWarn(r, &d, n)
		s.wgNetFill(r, &d)
		s.rnd.PageStatus(w, r, http.StatusConflict, "wireguard_network", d)
		return
	}
	fields, outside := wireguard.ValidateNetwork(n, d.old(), d.SNAT, d.assigned())
	if len(fields) > 0 || len(bad) > 0 {
		d.Errors = s.wgNetErrors(r, &d, fields, bad, outside)
		s.wgNetWarn(r, &d, n)
		s.wgNetFill(r, &d)
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "wireguard_network", d)
		return
	}
	newGW, newMask := wireguard.Uint32FromIPv4(n.Gateway), wireguard.Uint32FromIPv4(n.Mask)
	hubChanged := newGW != d.Read.DefaultGateway || newMask != d.Read.DefaultSubnet
	pool := wireguard.Pool{Start: n.PoolStart, End: n.PoolEnd}
	poolChanged := !d.PoolSet || pool != d.Pool
	if !hubChanged && !poolChanged {
		s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.net_unchanged"))
		return
	}
	ev.Result = "ok"
	if hubChanged {
		ev.Method = "SetHub"
		req := rpcapi.CreateHub{HubName: d.Hub, Online: d.Read.Online, HubType: d.Read.HubType, MaxSession: d.Read.MaxSession, NoEnum: d.Read.NoEnum,
			DefaultGateway: newGW, DefaultSubnet: newMask}
		outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHub"}, func(ctx context.Context) error {
			_, err := s.d.API.SetHub(ctx, sess.Cred, req)
			return err
		})
		ev.Result = outcome.Result()
		if outcome != WriteOK {
			applied := false
			var display *WriteDisplay
			if outcome == WriteUncertain {
				// Never a second SetHub: the Hub says what it has.
				var got rpcapi.CreateHub
				if s.reconcile(r.Context(), func(ctx context.Context) error {
					var err error
					got, err = s.d.API.GetHub(ctx, sess.Cred, rpcapi.CreateHub{HubName: d.Hub})
					return err
				}) {
					applied = got.DefaultGateway == newGW && got.DefaultSubnet == newMask
					display = &WriteDisplay{Text: s.text(r, "wireguard.net_current", wireguard.IPv4FromUint32(got.DefaultGateway), wireguard.IPv4FromUint32(got.DefaultSubnet))}
				}
			}
			if !applied {
				s.audit(r, ev)
				s.renderWriteResult(w, r, sess, "SetHub", outcome, err, display)
				return
			}
		}
	}
	if poolChanged {
		err := s.wgReg.Update(func(st *wireguard.State) error {
			st.SetPool(d.Hub, pool)
			return nil
		})
		if err != nil {
			s.d.Audit.Slog().Warn("wireguard registry not saved", "err", err.Error())
			ev.Result = "error"
			s.audit(r, ev)
			if !hubChanged {
				s.errorText(w, r, http.StatusInternalServerError, "wireguard.net_pool_not_saved", clientsURL(d.Hub))
				return
			}
			// The gateway and the mask are saved, the pool is not.
			s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.registry_not_saved"))
			return
		}
	}
	s.audit(r, ev)
	s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.network_saved"))
}

// wgPoolOverlap is the pool of the Hub hub in the registry when the DHCP range
// of SecureNAT, as the Settings form shows it (on, start, end), touches it.
// ok is false when there is no such pool, the registry cannot be read or the
// range does not touch it.
func (s *Server) wgPoolOverlap(hub string, dhcp bool, start, end string) (pool wireguard.Pool, ok bool) {
	st, err := s.wgReg.Load()
	if err != nil {
		return wireguard.Pool{}, false
	}
	pool, ok = st.Pool(hub)
	if !ok {
		return wireguard.Pool{}, false
	}
	a, err1 := netip.ParseAddr(strings.TrimSpace(start))
	b, err2 := netip.ParseAddr(strings.TrimSpace(end))
	if err1 != nil || err2 != nil {
		return wireguard.Pool{}, false
	}
	snat := &wireguard.SecureNAT{DHCP: dhcp, Start: a.Unmap(), End: b.Unmap()}
	if !wireguard.PoolTouchesDHCP(pool.Start, pool.End, snat) {
		return wireguard.Pool{}, false
	}
	return pool, true
}
