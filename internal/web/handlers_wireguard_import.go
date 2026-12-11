// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

// Import key and Register address (spec 6.7, 6.8): a key made elsewhere gets
// an address of the pool of its Hub when it is added, and a key the panel did
// not add (before this feature, or with vpncmd) can be given the address its
// device already uses.

const wgRegisterPath = wireGuardPath + "/register"

// wgImportFields are the fields of the Import key form.
var wgImportFields = []string{"key", "hub", "user"}

// wgFormFields reads the fields names of the POST form: each is sent exactly
// once. ok is false for a field that is missing or repeated.
func wgFormFields(r *http.Request, names ...string) (map[string]string, bool) {
	out := make(map[string]string, len(names))
	for _, name := range names {
		v, one := formValue(r.PostForm, name)
		if _, sent := r.PostForm[name]; !sent || !one {
			return nil, false
		}
		out[name] = v
	}
	return out, true
}

// wireGuardAdd adds the public key of a client (Import key, in the Client tab
// of its Hub), for a user of the Hub. Under the lock of the Hub: everything
// read again, the form checked, and with a pool the first free address of
// the pool (spec 6.5); AddWgk (never sent twice); then, when the key is on
// the server, the registry entry that holds its address. The Hub is resolved
// without regard to case and sent as EnumHub spells it, the user as the
// server spells it.
func (s *Server) wireGuardAdd(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clientsURL(""))
	form, ok := wgFormFields(r, wgImportFields...)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clientsURL(""))
		return
	}
	key, hub := strings.TrimSpace(form["key"]), form["hub"]
	unknown := func() { s.errorText(w, r, http.StatusNotFound, "protocols.hub_unknown", clientsURL("")) }
	// An empty Hub would be read as the first one: it is unknown here.
	if hub == "" {
		unknown()
		return
	}
	unlock := s.objects.Lock(hubLock(hub))
	defer unlock()
	d := wgClientsData{Hub: hub}
	method, gen, err := s.readWGClients(r, sess, &d)
	if errors.Is(err, errWGHubUnknown) {
		unknown()
		return
	}
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	r = withBack(r, clientsURL(d.Hub))
	d.Input = map[string]string{"key": clip(key, maxWireGuardUser), "user": clip(form["user"], maxWireGuardUser)}
	errs := map[string]string{}
	if !softether.ValidWireGuardKey(key) {
		errs["key"] = s.text(r, "wireguard.key_bad")
	}
	user := ""
	if i := slices.IndexFunc(d.Users, func(u rpcapi.EnumUserItem) bool { return strings.EqualFold(u.Name, form["user"]) }); i >= 0 {
		user = d.Users[i].Name
	} else {
		errs["user"] = s.text(r, "wireguard.user_not_in_hub")
	}
	status := http.StatusBadRequest
	if _, found := d.find(key); len(errs["key"]) == 0 && found {
		// AddWgk answers an existing key with an error of its own, but the
		// field error is clearer.
		errs["key"] = s.text(r, "wireguard.exists")
		status = http.StatusConflict
	}
	if len(errs) > 0 {
		d.Errors = errs
		s.rnd.PageStatus(w, r, status, "wireguard_clients", d)
		return
	}
	// A registry that does not load is not touched (spec 6.9), and without it
	// the pool, so the address, is not known.
	if d.RegistryBroken {
		s.d.Audit.Slog().Info("wireguard registry unavailable")
		s.errorText(w, r, http.StatusConflict, "wireguard.registry_broken", clientsURL(d.Hub))
		return
	}
	// A pool the network of the Hub no longer holds gives no address.
	if d.poolOutside() {
		d.Error = s.text(r, "wireguard.pool_outside_net")
		s.rnd.PageStatus(w, r, http.StatusConflict, "wireguard_clients", d)
		return
	}
	var address netip.Addr
	if d.PoolSet {
		a, ok := wireguard.Allocate(d.Pool.Start, d.Pool.End, s.takenAddresses(d.Reg, d.Hub, d.IPTable, d.Users))
		if !ok {
			d.Error = s.text(r, "wireguard.pool_full")
			s.rnd.PageStatus(w, r, http.StatusConflict, "wireguard_clients", d)
			return
		}
		address = a
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "AddWgk"}, func(ctx context.Context) error {
		_, err := s.d.API.AddWgk(ctx, sess.Cred, softether.EncodeWgk(softether.WireGuardKey{Key: key, Hub: d.Hub, User: user}))
		return err
	})
	s.audit(r, audit.Event{Action: "wireguard_key_added", Role: roleServerAdmin, Hub: d.Hub, Method: "AddWgk", Result: outcome.Result()})
	if outcome != WriteOK {
		var display *WriteDisplay
		present := false
		if outcome == WriteUncertain {
			// Never a second AddWgk: the keys of the server say.
			display, present = s.wireGuardCurrent(r, sess, key)
		}
		if !present || !address.IsValid() {
			s.renderWriteResult(w, r, sess, "AddWgk", outcome, err, display)
			return
		}
	}
	if !address.IsValid() {
		s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.added"))
		return
	}
	if err := s.wgReg.Update(func(st *wireguard.State) error {
		st.Clients[key] = wireguard.Client{Hub: d.Hub, Address: address}
		return nil
	}); err != nil {
		// The key is on the server: only its address was not reserved.
		s.d.Audit.Slog().Warn("wireguard registry not saved", "err", err.Error())
		s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.registry_not_saved"))
		return
	}
	s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.added_address")+"&"+url.Values{"key": {key}}.Encode())
}

// wgRegisterData is the model of the Register address form: the key, its Hub
// (as EnumHub spells it), the gateway and the mask of the Hub, and the
// registry. Input holds the fields as the form shows them, Errors the error
// of each, as text.
type wgRegisterData struct {
	Tabs           []Tab
	Hub, Key       string
	Gateway, Mask  netip.Addr
	Reg            wireguard.State
	RegistryBroken bool
	Input, Errors  map[string]string
}

// registered reports whether the key has a registry entry in its Hub. An
// entry of another Hub (the key deleted and added again to another Hub
// outside the panel) is replaced by Register address.
func (d wgRegisterData) registered() bool {
	c, ok := d.Reg.Clients[d.Key]
	return ok && strings.EqualFold(c.Hub, d.Hub)
}

// errWGKeyAbsent is loadWGRegister's answer to a key that is not on the server.
var errWGKeyAbsent = errors.New("wireguard: key not on the server")

// ClientsURL is the Client tab of the Hub.
func (d wgRegisterData) ClientsURL() string { return clientsURL(d.Hub) }

// Short is the key as the page shows it, its first characters.
func (d wgRegisterData) Short() string { return wgClientRow{Key: d.Key}.Short() }

// Network is the network of the Hub as text; "" when the gateway and the mask
// do not make one.
func (d wgRegisterData) Network() string {
	if p, ok := (wireguard.Network{Gateway: d.Gateway, Mask: d.Mask}).Prefix(); ok {
		return p.String()
	}
	return ""
}

// loadWGRegister fills d for the key d.Key: errWGKeyAbsent when it is not on
// the server, errWGHubUnknown when its Hub does not exist. It reads EnumWgk,
// EnumHub, GetHub and the registry. The caller holds an RPC gate mode.
func (s *Server) loadWGRegister(ctx context.Context, cred rpc.Credential, d *wgRegisterData) (string, error) {
	key := d.Key
	*d = wgRegisterData{Tabs: wireGuardTabs(), Key: key}
	method := "EnumWgk"
	keys, err := s.loadWgk(ctx, cred)
	if err != nil {
		return method, err
	}
	i := slices.IndexFunc(keys, func(k softether.WireGuardKey) bool { return k.Key == key })
	if i < 0 {
		return "", errWGKeyAbsent
	}
	method = "EnumHub"
	hubs, err := s.loadHubNames(ctx, cred)
	if err != nil {
		return method, err
	}
	hub, ok := s.resolveWGHub(hubs, keys[i].Hub)
	if !ok {
		return "", errWGHubUnknown
	}
	d.Hub = hub
	method = "GetHub"
	h, err := s.d.API.GetHub(ctx, cred, rpcapi.CreateHub{HubName: hub})
	if err != nil {
		return method, err
	}
	d.Gateway, d.Mask = wireguard.IPv4FromUint32(h.DefaultGateway), wireguard.IPv4FromUint32(h.DefaultSubnet)
	reg, err := s.wgReg.Load()
	d.Reg, d.RegistryBroken = reg, err != nil
	return "", nil
}

// readWGRegister is loadWGRegister in one withRPC.
func (s *Server) readWGRegister(r *http.Request, sess *Session, d *wgRegisterData) (string, uint64, error) {
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadWGRegister(ctx, sess.Cred, d)
		return err
	})
	return method, gen, err
}

// wgRegisterFailed answers a read of the Register form that did not give a
// key and a Hub: a key or a Hub that is not there is a 404, anything else is
// the failure of the read.
func (s *Server) wgRegisterFailed(w http.ResponseWriter, r *http.Request, sess *Session, method string, gen uint64, err error) {
	switch {
	case errors.Is(err, errWGKeyAbsent):
		s.errorText(w, r, http.StatusNotFound, "wireguard.key_absent", clientsURL(""))
	case errors.Is(err, errWGHubUnknown):
		s.errorText(w, r, http.StatusNotFound, "protocols.hub_unknown", clientsURL(""))
	default:
		s.readFailed(w, r, sess, method, gen, err)
	}
}

// wireGuardRegister is the Register address form of the key ?key= names: a
// key of the server with no entry in the registry.
func (s *Server) wireGuardRegister(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clientsURL(""))
	keys := r.URL.Query()["key"]
	if len(keys) != 1 || !softether.ValidWireGuardKey(keys[0]) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clientsURL(""))
		return
	}
	d := wgRegisterData{Key: keys[0]}
	method, gen, err := s.readWGRegister(r, sess, &d)
	if err != nil {
		s.wgRegisterFailed(w, r, sess, method, gen, err)
		return
	}
	r = withBack(r, clientsURL(d.Hub))
	if d.RegistryBroken {
		s.errorText(w, r, http.StatusConflict, "wireguard.registry_broken", clientsURL(d.Hub))
		return
	}
	if d.registered() {
		s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.already_registered"))
		return
	}
	d.Input = map[string]string{}
	s.rnd.Page(w, r, "wireguard_register", d)
}

// wgRegisterAddress checks the address a device already uses against the
// network of its Hub: IPv4, not 0.0.0.0, inside the network, not its network
// or broadcast address, not the gateway, not the address of another client of
// the Hub in the registry. It returns the catalog key of the error, "" when
// the address is good. The pool plays no part: a device configured before the
// pool may be outside it.
func wgRegisterAddress(d *wgRegisterData, text string) (netip.Addr, string) {
	a, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil || !a.Is4() || a.IsUnspecified() {
		return netip.Addr{}, "wireguard.reg_bad"
	}
	// Prefix makes no network of a mask of 0.0.0.0 (/0), /31 or /32. A Hub
	// with no network has 0.0.0.0 for the gateway too: nothing is inside it.
	p, ok := (wireguard.Network{Gateway: d.Gateway, Mask: d.Mask}).Prefix()
	if !ok || d.Gateway.IsUnspecified() || !p.Contains(a) {
		return netip.Addr{}, "wireguard.reg_outside"
	}
	if a == p.Addr() || a == lastAddr(p) {
		return netip.Addr{}, "wireguard.reg_outside"
	}
	if a == d.Gateway {
		return netip.Addr{}, "wireguard.reg_gateway"
	}
	for _, c := range d.Reg.ClientsOf(d.Hub) {
		if c.Address == a {
			return netip.Addr{}, "wireguard.reg_taken"
		}
	}
	return a, ""
}

// lastAddr is the last address of the IPv4 prefix p (its broadcast address).
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := range b {
		if bits := p.Bits() - 8*i; bits < 8 {
			if bits < 0 {
				bits = 0
			}
			b[i] |= byte(0xff >> bits)
		}
	}
	return netip.AddrFrom4(b)
}

// wireGuardRegisterSave saves the address of a key of the server in the
// registry (spec 6.8), under the lock of the Hub of the key. Nothing is sent
// to SoftEther. The address is not audited, only that one was registered.
func (s *Server) wireGuardRegisterSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clientsURL(""))
	form, ok := wgFormFields(r, "key", "address", "name")
	if !ok || !softether.ValidWireGuardKey(strings.TrimSpace(form["key"])) {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clientsURL(""))
		return
	}
	d := wgRegisterData{Key: strings.TrimSpace(form["key"])}
	// The Hub is read first, to take its lock; the key is read again under it.
	method, gen, err := s.readWGRegister(r, sess, &d)
	if err != nil {
		s.wgRegisterFailed(w, r, sess, method, gen, err)
		return
	}
	hub := d.Hub
	unlock := s.objects.Lock(hubLock(hub))
	defer unlock()
	if method, gen, err = s.readWGRegister(r, sess, &d); err == nil && !strings.EqualFold(d.Hub, hub) {
		err = errWGKeyAbsent // not the key that was read: it was deleted and added again
	}
	if err != nil {
		s.wgRegisterFailed(w, r, sess, method, gen, err)
		return
	}
	r = withBack(r, clientsURL(d.Hub))
	ev := audit.Event{Action: "wireguard_address_registered", Role: roleServerAdmin, Hub: d.Hub, Result: "error"}
	// A registry that does not load is not touched (spec 6.9).
	if d.RegistryBroken {
		s.audit(r, ev)
		s.d.Audit.Slog().Info("wireguard registry unavailable")
		s.errorText(w, r, http.StatusConflict, "wireguard.registry_broken", clientsURL(d.Hub))
		return
	}
	if d.registered() {
		s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.already_registered"))
		return
	}
	d.Input = map[string]string{"address": clip(form["address"], maxWGNewInput), "name": clip(form["name"], maxWGNewInput)}
	errs := map[string]string{}
	address, errKey := wgRegisterAddress(&d, form["address"])
	if errKey != "" {
		errs["address"] = s.text(r, errKey)
	}
	name := strings.TrimSpace(form["name"])
	if !wgNewName(name) {
		errs["name"] = s.text(r, "wireguard.name_bad")
	}
	if len(errs) > 0 {
		d.Errors = errs
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "wireguard_register", d)
		return
	}
	err = s.wgReg.Update(func(st *wireguard.State) error {
		st.Clients[d.Key] = wireguard.Client{Hub: d.Hub, Name: name, Address: address}
		return nil
	})
	if err != nil {
		s.audit(r, ev)
		s.d.Audit.Slog().Warn("wireguard registry not saved", "err", err.Error())
		s.errorText(w, r, http.StatusInternalServerError, "wireguard.registry_write_failed", clientsURL(d.Hub))
		return
	}
	ev.Result = "ok"
	s.audit(r, ev)
	s.redirect(w, r, withNotice(clientsURL(d.Hub), "wireguard.address_registered"))
}
