// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

// New client (spec 6.6): the panel makes the key pair of a client, adds its
// public key to the server, gives it an address of the pool of the Hub and
// shows its configuration, with the private key, once: in the answer to the
// POST, never in a log, the audit, the registry, a URL or another page.

const (
	wgNewPath = wireGuardPath + "/new"
	// maxWGName is the longest name of a client, in characters.
	maxWGName = 64
	// maxWGNewInput caps what the form shows again of a field.
	maxWGNewInput = 256
)

// wgNewFields are the fields of the New client form after once.
var wgNewFields = []string{"hub", "user", "name", "traffic", "dns"}

// wgNewData is the model of the New client form: the Client tab's model of
// the Hub (with Enabled, whether WireGuard is on), plus whether the server
// listens on a UDP port (a warning) and the token of the form. Input holds the
// fields as the form shows them, Errors the error of each, as text.
// NewBlocked, when set, is shown instead of the form.
type wgNewData struct {
	wgClientsData
	NoPorts bool
	Once    string
}

// ClientsURL is the Client tab of the Hub.
func (d wgNewData) ClientsURL() string { return clientsURL(d.Hub) }

// SplitPrefix is the network of the Hub, which the split tunnel sends
// through the VPN; "" when the gateway and the mask do not make one.
func (d wgNewData) SplitPrefix() string {
	if p, ok := (wireguard.Network{Gateway: d.Gateway, Mask: d.Mask}).Prefix(); ok {
		return p.String()
	}
	return ""
}

// NoExit reports whether the Hub has no exit: the full tunnel would take
// the device off the internet while it is connected (a warning).
func (d wgNewData) NoExit() bool { return !d.Exit.Any() }

// UserIs reports whether the user select has name selected.
func (d wgNewData) UserIs(name string) bool { return d.Input["user"] == name }

// wgPeer is what the configuration of a new client takes from the server:
// its public key and its pre-shared key ("" when none is set). It is never
// part of a page model; String, GoString and LogValue hide the pre-shared key.
type wgPeer struct{ Public, PSK string }

func (p wgPeer) String() string       { return "wgPeer{Public:" + p.Public + " PSK:<redacted>}" }
func (p wgPeer) GoString() string     { return p.String() }
func (p wgPeer) LogValue() slog.Value { return slog.StringValue(p.String()) }

// loadWGNew fills d for the Hub d.Hub names as loadWGClients does (which also
// blocks New client when the keys of the server cannot go into a
// configuration, wireguard.need_server_key), then reads the UDP ports of the
// server. With peer non-nil it stores there the public key and the pre-shared
// key of the server: only the save asks, under the lock of the Hub. The
// caller holds an RPC gate mode.
func (s *Server) loadWGNew(ctx context.Context, cred rpc.Credential, d *wgNewData, peer *wgPeer) (string, error) {
	c := wgClientsData{Hub: d.Hub}
	if method, err := s.loadWGClientsPeer(ctx, cred, &c, peer); err != nil {
		return method, err
	}
	*d = wgNewData{wgClientsData: c}
	method := "GetPortsUDP"
	ports, err := s.d.API.GetPortsUDP(ctx, cred)
	if err != nil {
		return method, err
	}
	d.NoPorts = len(ports.Ports) == 0
	return "", nil
}

// wgPresharedKey is the pre-shared key in the WireGuard options raw, "" when
// none is set.
func wgPresharedKey(raw rpcapi.ProtoOptions) (string, error) {
	opts, err := softether.DecodeProtoOptions(raw)
	if err != nil {
		return "", err
	}
	for _, o := range opts {
		if o.Name == "PresharedKey" {
			return o.String()
		}
	}
	return "", nil
}

// readWGNew is loadWGNew in one withRPC.
func (s *Server) readWGNew(r *http.Request, sess *Session, d *wgNewData, peer *wgPeer) (string, uint64, error) {
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		method, err = s.loadWGNew(ctx, sess.Cred, d, peer)
		return err
	})
	return method, gen, err
}

// wgNewPage renders the New client form with code, with a fresh token when
// the form is there (Ruling 3: the token of the form that was sent is spent).
func (s *Server) wgNewPage(w http.ResponseWriter, r *http.Request, sess *Session, code int, d *wgNewData) {
	if d.NewBlocked == "" {
		d.Once = s.once.Issue(sess.ID)
	}
	s.rnd.PageStatus(w, r, code, "wireguard_new", d)
}

// wireGuardNew is the New client form of the Hub ?hub= names.
func (s *Server) wireGuardNew(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clientsURL(""))
	unknown := func() { s.errorText(w, r, http.StatusNotFound, "protocols.hub_unknown", clientsURL("")) }
	d := wgNewData{wgClientsData: wgClientsData{Hub: r.URL.Query().Get("hub")}}
	if d.Hub == "" {
		unknown()
		return
	}
	method, gen, err := s.readWGNew(r, sess, &d, nil)
	if errors.Is(err, errWGHubUnknown) {
		unknown()
		return
	}
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	r = withBack(r, clientsURL(d.Hub))
	// The DNS of the DHCP of SecureNAT, unless it is no address of a DNS
	// server: 0.0.0.0 is SoftEther's "no DNS".
	dns := ""
	if d.SNAT != nil && wgDNSAddr(d.SNAT.DNS) {
		dns = d.SNAT.DNS.String()
	}
	d.Input = map[string]string{"traffic": "full", "dns": dns}
	s.wgNewPage(w, r, sess, http.StatusOK, &d)
}

// wgDNSAddr reports whether a can be the DNS server of a client: an IPv4
// address that is not 0.0.0.0, the broadcast, multicast, link-local or
// loopback (the device's own, not the VPN's).
func wgDNSAddr(a netip.Addr) bool {
	return a.Is4() && !a.IsUnspecified() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255}) &&
		!a.IsMulticast() && !a.IsLinkLocalUnicast() && !a.IsLoopback()
}

// wgNewName reports whether name is a valid client name: UTF-8, at most
// maxWGName characters, no control characters. Empty is valid.
func wgNewName(name string) bool {
	return utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxWGName && !hasControl(name)
}

// wireGuardNewSave creates a client (spec 6.6). The token of the form is
// spent before anything else: a form sent again goes back to the Client tab
// and creates nothing. Then, under the lock of the Hub: everything read
// again, the form checked, an address of the pool, a new key pair, AddWgk
// (never sent twice); only when the key is on the server, the registry entry
// and the configuration page.
func (s *Server) wireGuardNewSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	r = withBack(r, clientsURL(""))
	bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", clientsURL("")) }
	_, onceSent := r.PostForm["once"]
	once, okOnce := formValue(r.PostForm, "once")
	if !onceSent || !okOnce {
		bad()
		return
	}
	fresh := s.once.Use(sess.ID, once)
	form := map[string]string{}
	for _, name := range wgNewFields {
		v, ok := formValue(r.PostForm, name)
		if _, sent := r.PostForm[name]; !sent || !ok {
			bad()
			return
		}
		form[name] = v
	}
	if !fresh {
		s.redirect(w, r, withNotice(clientsURL(form["hub"]), "wireguard.form_used"))
		return
	}
	unknown := func() { s.errorText(w, r, http.StatusNotFound, "protocols.hub_unknown", clientsURL("")) }
	if form["hub"] == "" {
		unknown()
		return
	}
	unlock := s.objects.Lock(hubLock(form["hub"]))
	defer unlock()
	var peer wgPeer
	d := wgNewData{wgClientsData: wgClientsData{Hub: form["hub"]}}
	method, gen, err := s.readWGNew(r, sess, &d, &peer)
	if errors.Is(err, errWGHubUnknown) {
		unknown()
		return
	}
	if err != nil {
		s.readFailed(w, r, sess, method, gen, err)
		return
	}
	r = withBack(r, clientsURL(d.Hub))
	d.Input = map[string]string{}
	for _, name := range wgNewFields[1:] {
		d.Input[name] = clip(form[name], maxWGNewInput)
	}
	if d.NewBlocked != "" {
		s.wgNewPage(w, r, sess, http.StatusConflict, &d)
		return
	}
	errs := map[string]string{}
	user := ""
	if i := slices.IndexFunc(d.Users, func(u rpcapi.EnumUserItem) bool { return strings.EqualFold(u.Name, form["user"]) }); i >= 0 {
		user = d.Users[i].Name
	} else {
		errs["user"] = s.text(r, "wireguard.user_not_in_hub")
	}
	name := strings.TrimSpace(form["name"])
	if !wgNewName(name) {
		errs["name"] = s.text(r, "wireguard.name_bad")
	}
	var allowed []netip.Prefix
	switch form["traffic"] {
	case "full":
		allowed = wireguard.FullTunnel()
	case "split":
		if p, ok := (wireguard.Network{Gateway: d.Gateway, Mask: d.Mask}).Prefix(); ok {
			allowed = []netip.Prefix{p}
		} else {
			errs["traffic"] = s.text(r, "wireguard.split_bad")
		}
	default:
		errs["traffic"] = s.text(r, "wireguard.traffic_bad")
	}
	dns, ok := wgNetAddr(form["dns"])
	if !ok || (dns.IsValid() && !wgDNSAddr(dns)) {
		errs["dns"] = s.text(r, "wireguard.dns_bad")
	}
	if len(errs) > 0 {
		d.Errors = errs
		s.wgNewPage(w, r, sess, http.StatusBadRequest, &d)
		return
	}
	address, ok := wireguard.Allocate(d.Pool.Start, d.Pool.End, s.takenAddresses(d.Reg, d.Hub, d.IPTable, d.Users))
	if !ok {
		d.NewBlocked = "wireguard.pool_full"
		s.wgNewPage(w, r, sess, http.StatusConflict, &d)
		return
	}
	priv, pub, err := wireguard.GenerateKeyPair(rand.Reader)
	if err != nil {
		s.d.Audit.Slog().Error("wireguard key pair not generated")
		s.errorText(w, r, http.StatusInternalServerError, "error.internal", clientsURL(d.Hub))
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "AddWgk"}, func(ctx context.Context) error {
		_, err := s.d.API.AddWgk(ctx, sess.Cred, softether.EncodeWgk(softether.WireGuardKey{Key: pub, Hub: d.Hub, User: user}))
		return err
	})
	s.audit(r, audit.Event{Action: "wireguard_client_created", Role: roleServerAdmin, Hub: d.Hub, Method: "AddWgk", Result: outcome.Result()})
	if outcome != WriteOK {
		var display *WriteDisplay
		present := false
		if outcome == WriteUncertain {
			// Never a second AddWgk: the keys of the server say.
			display, present = s.wireGuardCurrent(r, sess, pub)
		}
		if !present {
			// The private key is dropped with this function.
			s.renderWriteResult(w, r, sess, "AddWgk", outcome, err, display)
			return
		}
	}
	notSaved := false
	if err := s.wgReg.Update(func(st *wireguard.State) error {
		st.Clients[pub] = wireguard.Client{Hub: d.Hub, Name: name, Address: address}
		return nil
	}); err != nil {
		notSaved = true
		s.d.Audit.Slog().Warn("wireguard registry not saved", "err", err.Error())
	}
	conf := wireguard.ClientConfig{
		PrivateKey: priv, Address: address, DNS: dns,
		ServerPublicKey: peer.Public, PresharedKey: peer.PSK,
		Endpoint: d.Reg.Endpoint, AllowedIPs: allowed,
	}
	s.wgConfPage(w, r, d.Hub, conf, wireguard.ConfFileName(name, user), notSaved)
}

// wgConfData is the model of the configuration page: the text of the
// configuration, its QR code and its download link. QR and Download are the
// only template.URL values of the page, built by wgConfPage from base64 of
// bytes made there. It holds the private key of the client: String, GoString
// and LogValue hide the text.
type wgConfData struct {
	Tabs         []Tab
	Hub          string
	Conf         string
	QR, Download template.URL
	FileName     string
	NotSaved     bool       // the registry entry was not written
	Address      netip.Addr // the address of the client, for the NotSaved warning
}

func (d wgConfData) String() string       { return "wgConfData{Hub:" + d.Hub + " Conf:<redacted>}" }
func (d wgConfData) GoString() string     { return d.String() }
func (d wgConfData) LogValue() slog.Value { return slog.StringValue(d.String()) }

// ClientsURL is the Client tab of the Hub.
func (d wgConfData) ClientsURL() string { return clientsURL(d.Hub) }

// wgConfPage shows the configuration conf of a client of the Hub hub, once:
// a 200 that is not stored (Cache-Control: no-store), with no cookie and no
// redirect.
func (s *Server) wgConfPage(w http.ResponseWriter, r *http.Request, hub string, conf wireguard.ClientConfig, file string, notSaved bool) {
	text := conf.Render()
	d := wgConfData{
		Tabs: wireGuardTabs(), Hub: hub, Conf: text, FileName: file, NotSaved: notSaved, Address: conf.Address,
		Download: template.URL("data:text/plain;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(text))),
	}
	if png, err := wireguard.QRPNG(text); err == nil {
		d.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
	} else {
		s.d.Audit.Slog().Warn("wireguard QR code not made")
	}
	w.Header().Set("Cache-Control", "no-store")
	s.rnd.Page(w, r, "wireguard_conf", d)
}
