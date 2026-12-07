// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"strconv"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Proxy tab of a cascade: how the connection reaches the remote server.
// A save changes the proxy fields and nothing else.

// proxySOCKS5 is the proxy type 3 (PROXY_SOCKS5): the server accepts it though
// the generated API names no constant for it, and a cascade connects through
// such a proxy (spec 3.26). Types above it are recorded and never connect.
const proxySOCKS5 rpcapi.ProxyType = 3

// cascadeProxies are the proxy types of the form, by form value.
var cascadeProxies = map[string]rpcapi.ProxyType{
	"direct": rpcapi.ProxyTypeDirect,
	"http":   rpcapi.ProxyTypeHTTP,
	"socks4": rpcapi.ProxyTypeSOCKS,
	"socks5": proxySOCKS5,
}

// cascadeProxyKeys is cascadeProxies the other way round.
var cascadeProxyKeys = map[rpcapi.ProxyType]string{
	rpcapi.ProxyTypeDirect: "direct",
	rpcapi.ProxyTypeHTTP:   "http",
	rpcapi.ProxyTypeSOCKS:  "socks4",
	proxySOCKS5:            "socks5",
}

// proxyInput is what the form of the tab shows of the cascade as it is. A type
// that is not one of the four (written by something else) is "": no type is
// selected and a save has to choose one. The password is never shown.
func proxyInput(v cascadeView) map[string]string {
	in := map[string]string{
		"proxy_type": cascadeProxyKeys[v.ProxyType],
		"proxy_host": v.ProxyHost, "proxy_user": v.ProxyUser,
	}
	if v.ProxyPort != 0 {
		in["proxy_port"] = strconv.FormatUint(uint64(v.ProxyPort), 10)
	}
	return in
}

// cascadeProxyPage is the Proxy tab.
func (s *Server) cascadeProxyPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.cascadeLoad(w, r, false)
	if !ok {
		return
	}
	d.Input = proxyInput(d.View)
	s.rnd.Page(w, r, "cascade", d)
}

// cascadeProxySave saves the proxy of a cascade. The password left empty is
// unchanged; with no proxy the host, port, user and password are cleared.
func (s *Server) cascadeProxySave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	hub, name, ok := s.cascadePostParams(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	s.saveCascade(w, r, sess, hub, name, "proxy", s.proxyEdit(r))
}

// proxyEdit is the edit of the Proxy tab. A proxy needs a host and a port; no
// proxy needs nothing, and whatever the other fields hold is not looked at.
func (s *Server) proxyEdit(r *http.Request) func(l *rpcapi.CreateLink) map[string]string {
	return func(l *rpcapi.CreateLink) map[string]string {
		errs := map[string]string{}
		fail := s.cascadeFail(r, errs)
		kind := r.PostForm.Get("proxy_type")
		typ, ok := cascadeProxies[kind]
		if !ok {
			fail("proxy_type", "cascades.proxy_type_bad")
			return errs
		}
		if typ == rpcapi.ProxyTypeDirect {
			l.ProxyType, l.ProxyName, l.ProxyPort, l.ProxyUsername, l.ProxyPassword = typ, "", 0, "", ""
			return nil
		}
		host, user, password := r.PostForm.Get("proxy_host"), r.PostForm.Get("proxy_user"), r.PostForm.Get("proxy_password")
		if key := cascadeHostKey(host, "cascades.proxy_host_empty"); key != "" {
			fail("proxy_host", key)
		}
		port, ok := cascadePort(r.PostForm.Get("proxy_port"))
		if !ok {
			fail("proxy_port", "cascades.port_bad")
		}
		switch {
		case len(user) > maxCascadeString:
			fail("proxy_user", "cascades.user_long")
		case badCascadeText(user):
			fail("proxy_user", "cascades.user_bad")
		}
		if password != "" {
			if key := cascadePasswordKey(password); key != "" {
				fail("proxy_password", key)
			}
		}
		if len(errs) > 0 {
			return errs
		}
		l.ProxyType, l.ProxyName, l.ProxyPort, l.ProxyUsername = typ, host, port, user
		if password != "" {
			l.ProxyPassword = password
		}
		return nil
	}
}
