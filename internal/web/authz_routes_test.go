// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// routeClass is what a route is for a Virtual Hub Administrator.
type routeClass int

const (
	// routePublic needs no session and takes no Hub (the login, the setup,
	// the safety pages, the assets): exempt from the checks below.
	routePublic routeClass = iota
	// routeHome is the dashboard: the Virtual Hub Administrator is sent to
	// their Hub.
	routeHome
	// routeServer is a page of the server administrator: 403.
	routeServer
	// routeHub is a page of a Virtual Hub's section or a Cascade Connection
	// page, with an urlencoded form for a POST: another Hub gives 403, a POST
	// with hub in its query 400.
	routeHub
	// routeHubMultipart is routeHub with a multipart form.
	routeHubMultipart
)

// routeTable classifies every pattern NewServer registers. The test walks
// the patterns the server recorded (Server.routes, kept by routeMux at
// registration), not a copy of server.go: a new route that is not in this
// table fails the test until someone decides what it is for a Virtual Hub
// Administrator, and so does an entry for a route that no longer exists.
var routeTable = map[string]routeClass{
	"GET /static/":      routePublic,
	"GET /lang":         routePublic,
	"GET /{$}":          routePublic,
	"GET /setup":        routePublic,
	"POST /setup":       routePublic,
	"GET /login":        routePublic,
	"POST /login":       routePublic,
	"POST /logout":      routePublic,
	"GET /status":       routePublic,
	"GET /unreachable":  routePublic,
	"GET /certmismatch": routePublic,

	"GET /dashboard": routeHome,

	"GET /hub/status":                     routeHub,
	"GET /hub/properties":                 routeHub,
	"POST /hub/online":                    routeHub,
	"POST /hub/settings":                  routeHub,
	"POST /hub/password":                  routeHub,
	"GET /hub/properties/admin":           routeHub,
	"POST /hub/properties/admin":          routeHub,
	"GET /hub/properties/ext":             routeHub,
	"POST /hub/properties/ext":            routeHub,
	"GET /hub/properties/message":         routeHub,
	"POST /hub/properties/message":        routeHub,
	"GET /hub/properties/radius":          routeHub,
	"POST /hub/properties/radius":         routeHub,
	"GET /hub/properties/log":             routeHub,
	"POST /hub/properties/log":            routeHub,
	"GET /hub/pick":                       routeHub,
	"GET /hub/logfiles":                   routeHub,
	"GET /hub/logfiles/download":          routeHub,
	"GET /hub/users":                      routeHub,
	"GET /hub/users/new":                  routeHub,
	"POST /hub/users/new":                 routeHubMultipart,
	"POST /hub/users/delete":              routeHub,
	"GET /hub/user":                       routeHub,
	"POST /hub/user":                      routeHub,
	"GET /hub/user/auth":                  routeHub,
	"POST /hub/user/auth":                 routeHubMultipart,
	"GET /hub/user/cert":                  routeHub,
	"GET /hub/user/policy":                routeHub,
	"POST /hub/user/policy":               routeHub,
	"GET /hub/user/stats":                 routeHub,
	"GET /hub/groups":                     routeHub,
	"GET /hub/groups/new":                 routeHub,
	"POST /hub/groups/new":                routeHub,
	"POST /hub/groups/delete":             routeHub,
	"GET /hub/group":                      routeHub,
	"POST /hub/group":                     routeHub,
	"GET /hub/group/members":              routeHub,
	"POST /hub/group/members":             routeHub,
	"GET /hub/group/policy":               routeHub,
	"POST /hub/group/policy":              routeHub,
	"GET /hub/sessions":                   routeHub,
	"GET /hub/session":                    routeHub,
	"GET /hub/sessions/mac":               routeHub,
	"GET /hub/sessions/ip":                routeHub,
	"POST /hub/sessions/disconnect":       routeHub,
	"POST /hub/sessions/mac/delete":       routeHub,
	"POST /hub/sessions/ip/delete":        routeHub,
	"GET /hub/certs":                      routeHub,
	"GET /hub/certs/ca":                   routeHub,
	"GET /hub/certs/ca.pem":               routeHub,
	"POST /hub/certs/add":                 routeHubMultipart,
	"POST /hub/certs/delete":              routeHub,
	"GET /hub/certs/crl":                  routeHub,
	"GET /hub/certs/crl/new":              routeHub,
	"GET /hub/certs/crl/edit":             routeHub,
	"POST /hub/certs/crl/save":            routeHubMultipart,
	"POST /hub/certs/crl/delete":          routeHub,
	"GET /hub/certs/create":               routeHub,
	"POST /hub/certs/create":              routeHubMultipart,
	"GET /hub/certs/create/download":      routeHub,
	"GET /hub/access":                     routeHub,
	"POST /hub/access/toggle":             routeHub,
	"POST /hub/access/delete":             routeHub,
	"GET /hub/access/rule":                routeHub,
	"POST /hub/access/rule":               routeHub,
	"GET /hub/access/ip":                  routeHub,
	"GET /hub/access/ip/rule":             routeHub,
	"POST /hub/access/ip/rule":            routeHub,
	"POST /hub/access/ip/delete":          routeHub,
	"GET /hub/securenat":                  routeHub,
	"POST /hub/securenat/enable":          routeHub,
	"POST /hub/securenat/disable":         routeHub,
	"GET /hub/securenat/settings":         routeHub,
	"POST /hub/securenat/settings":        routeHub,
	"GET /hub/securenat/nat":              routeHub,
	"GET /hub/securenat/dhcp":             routeHub,
	"GET /cascades":                       routeHub,
	"GET /cascades/new":                   routeHub,
	"POST /cascades/new":                  routeHubMultipart,
	"GET /cascades/status":                routeHub,
	"GET /cascades/connection":            routeHub,
	"POST /cascades/connection":           routeHubMultipart,
	"GET /cascades/servercert":            routeHub,
	"POST /cascades/servercert":           routeHub,
	"POST /cascades/servercert/upload":    routeHubMultipart,
	"POST /cascades/servercert/presented": routeHub,
	"POST /cascades/servercert/remove":    routeHub,
	"GET /cascades/proxy":                 routeHub,
	"POST /cascades/proxy":                routeHub,
	"GET /cascades/advanced":              routeHub,
	"POST /cascades/advanced":             routeHub,
	"GET /cascades/policy":                routeHub,
	"POST /cascades/policy":               routeHub,
	"POST /cascades/rename":               routeHub,
	"POST /cascades/online":               routeHub,
	"POST /cascades/reconnect":            routeHub,
	"POST /cascades/delete":               routeHub,

	"GET /server/pick":                          routeServer,
	"GET /server/listeners":                     routeServer,
	"POST /server/listeners/create":             routeServer,
	"POST /server/listeners/enable":             routeServer,
	"POST /server/listeners/disable":            routeServer,
	"POST /server/listeners/delete":             routeServer,
	"POST /server/listeners/udp":                routeServer,
	"GET /server/connections":                   routeServer,
	"GET /server/connections/info":              routeServer,
	"POST /server/connections/disconnect":       routeServer,
	"GET /server/log":                           routeServer,
	"GET /server/log/download":                  routeServer,
	"GET /server/log/syslog":                    routeServer,
	"POST /server/log/syslog":                   routeServer,
	"GET /server/config":                        routeServer,
	"GET /server/config/download":               routeServer,
	"POST /server/config/restore":               routeServer,
	"POST /server/config/restore/apply":         routeServer,
	"POST /server/config/restore/cancel":        routeServer,
	"GET /server/config/factory":                routeServer,
	"POST /server/config/factory":               routeServer,
	"GET /server/cluster":                       routeServer,
	"POST /server/cluster":                      routeServer,
	"POST /server/cluster/apply":                routeServer,
	"POST /server/cluster/cancel":               routeServer,
	"GET /server/cluster/status":                routeServer,
	"GET /server/cluster/member":                routeServer,
	"GET /server/cluster/member/cert":           routeServer,
	"GET /server/internet":                      routeServer,
	"POST /server/internet":                     routeServer,
	"POST /server/internet/apply":               routeServer,
	"GET /server/internet/ddns":                 routeServer,
	"POST /server/internet/ddns/hostname":       routeServer,
	"POST /server/internet/ddns/proxy":          routeServer,
	"GET /server/internet/azure":                routeServer,
	"POST /server/internet/azure":               routeServer,
	"GET /server/internet/keep":                 routeServer,
	"POST /server/internet/keep":                routeServer,
	"POST /server/internet/special":             routeServer,
	"GET /server/cipher":                        routeServer,
	"POST /server/cipher":                       routeServer,
	"GET /server/protocols":                     routeServer,
	"POST /server/protocols/compat":             routeServer,
	"POST /server/protocols/ipsec":              routeServer,
	"GET /server/protocols/etherip":             routeServer,
	"POST /server/protocols/etherip/add":        routeServer,
	"POST /server/protocols/etherip/delete":     routeServer,
	"GET /server/protocols/wireguard":           routeServer,
	"POST /server/protocols/wireguard/psk":      routeServer,
	"POST /server/protocols/wireguard/endpoint": routeServer,
	"GET /server/protocols/wireguard/clients":   routeServer,
	"GET /server/protocols/wireguard/network":   routeServer,
	"POST /server/protocols/wireguard/network":  routeServer,
	"GET /server/protocols/wireguard/new":       routeServer,
	"POST /server/protocols/wireguard/new":      routeServer,
	"POST /server/protocols/wireguard/add":      routeServer,
	"GET /server/protocols/wireguard/register":  routeServer,
	"POST /server/protocols/wireguard/register": routeServer,
	"POST /server/protocols/wireguard/delete":   routeServer,
	"GET /server/protocols/openvpn":             routeServer,
	"POST /server/protocols/openvpn":            routeServer,
	"GET /server/protocols/openvpn/config.zip":  routeServer,
	"GET /hubs":                          routeServer,
	"GET /hubs/new":                      routeServer,
	"POST /hubs/new":                     routeServer,
	"POST /hubs/online":                  routeServer,
	"POST /hubs/delete":                  routeServer,
	"GET /bridges":                       routeServer,
	"GET /bridges/new":                   routeServer,
	"POST /bridges/new":                  routeServer,
	"POST /bridges/delete":               routeServer,
	"GET /bridges/vlan":                  routeServer,
	"POST /bridges/vlan":                 routeServer,
	"GET /server/easysetup":              routeServer,
	"POST /server/easysetup":             routeServer,
	"POST /server/easysetup/apply":       routeServer,
	"GET /server/easysetup/tasks":        routeServer,
	"GET /l3switches":                    routeServer,
	"GET /l3switches/status":             routeServer,
	"GET /l3switches/interfaces":         routeServer,
	"GET /l3switches/routes":             routeServer,
	"GET /l3switches/new":                routeServer,
	"POST /l3switches/new":               routeServer,
	"POST /l3switches/start":             routeServer,
	"POST /l3switches/stop":              routeServer,
	"POST /l3switches/delete":            routeServer,
	"POST /l3switches/interfaces/add":    routeServer,
	"POST /l3switches/interfaces/delete": routeServer,
	"POST /l3switches/routes/add":        routeServer,
	"POST /l3switches/routes/delete":     routeServer,
	"GET /server/certificate":            routeServer,
	"GET /server/certificate/download":   routeServer,
	"POST /server/certificate/generate":  routeServer,
	"POST /server/certificate/upload":    routeServer,
	"POST /adminip/restrict":             routeServer,
	"POST /config/flush":                 routeServer,
}

// sendRaw sends a request with the browser's cookies and the body as it is.
func sendRaw(b *browser, method, target, ctype, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, req)
	return rec
}

// multipartBody is a multipart form of the fields (name, value pairs).
func multipartBody(t *testing.T, fields ...string) (ctype, body string) {
	t.Helper()
	var buf strings.Builder
	mw := multipart.NewWriter(&buf)
	for i := 0; i < len(fields); i += 2 {
		if err := mw.WriteField(fields[i], fields[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return mw.FormDataContentType(), buf.String()
}

// Spec 5.2 and Review Focus 2, for every route of the server: a Virtual Hub
// Administrator (of HQ) reaches no page of the server administrator and no
// other Hub, and a POST cannot name a Hub in its query; none of these
// requests reaches the VPN Server. Every request carries the session's CSRF
// token, so that a 403 is the role's refusal (the HTML error page), not the
// CSRF check's (plain text).
func TestRouteAuthorization(t *testing.T) {
	e := hubAdminEnv(t)
	b := e.browser()
	b.mustHubLogin()
	csrf := b.sessionCSRF()

	registered := map[string]bool{}
	for _, p := range e.srv.routes {
		if registered[p] {
			t.Errorf("%q registered twice", p)
		}
		registered[p] = true
		if _, ok := routeTable[p]; !ok {
			t.Errorf("route %q is not in routeTable: classify it for the Virtual Hub Administrator", p)
		}
	}
	for p := range routeTable {
		if !registered[p] {
			t.Errorf("routeTable lists %q, which the server does not register", p)
		}
	}

	form := func(kv ...string) (string, string) {
		v := url.Values{"csrf": {csrf}}
		for i := 0; i < len(kv); i += 2 {
			v.Add(kv[i], kv[i+1])
		}
		return "application/x-www-form-urlencoded", v.Encode()
	}
	patterns := slices.Sorted(func(yield func(string) bool) {
		for p := range routeTable {
			if registered[p] && !yield(p) {
				return
			}
		}
	})
	type request struct {
		what, target, ctype, body string
		code                      int
	}
	for _, p := range patterns {
		class := routeTable[p]
		method, path, _ := strings.Cut(p, " ")
		var reqs []request
		switch class {
		case routePublic:
			continue
		case routeHome:
			reqs = []request{{what: "home", target: path, code: http.StatusSeeOther}}
		case routeServer:
			if method == http.MethodGet {
				reqs = []request{{what: "server page", target: path, code: http.StatusForbidden}}
				break
			}
			ctype, body := form("hub", "HQ")
			mctype, mbody := multipartBody(t, "csrf", csrf, "hub", "HQ")
			reqs = []request{
				{"server form", path, ctype, body, http.StatusForbidden},
				{"server multipart form", path, mctype, mbody, http.StatusForbidden},
			}
		case routeHub, routeHubMultipart:
			if method == http.MethodGet {
				reqs = []request{
					{what: "another Hub", target: path + "?hub=Branch", code: http.StatusForbidden},
					{what: "an unknown Hub", target: path + "?hub=OTHER", code: http.StatusForbidden},
				}
				break
			}
			mk := func(kv ...string) (string, string) { return form(kv...) }
			if class == routeHubMultipart {
				mk = func(kv ...string) (string, string) { return multipartBody(t, append([]string{"csrf", csrf}, kv...)...) }
			}
			other, otherBody := mk("hub", "Branch")
			unknown, unknownBody := mk("hub", "OTHER")
			own, ownBody := mk("hub", "HQ")
			reqs = []request{
				{"another Hub", path, other, otherBody, http.StatusForbidden},
				{"an unknown Hub", path, unknown, unknownBody, http.StatusForbidden},
				{"own Hub in the query", path + "?hub=HQ", own, ownBody, http.StatusBadRequest},
				{"another Hub in the query", path + "?hub=Branch", own, ownBody, http.StatusBadRequest},
			}
		default:
			t.Fatalf("%s: unknown class %d", p, class)
		}
		for _, rq := range reqs {
			before := e.fake.Requests()
			r := sendRaw(b, method, rq.target, rq.ctype, rq.body)
			if r.Code != rq.code {
				t.Errorf("%s (%s, %s): code %d, want %d\n%s", p, rq.what, rq.target, r.Code, rq.code, r.Body.String())
			}
			switch rq.code {
			case http.StatusForbidden:
				if ct := r.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") || !strings.Contains(r.Body.String(), e.tr("error.forbidden")) {
					t.Errorf("%s (%s): not the role's refusal (Content-Type %q)\n%s", p, rq.what, ct, r.Body.String())
				}
			case http.StatusSeeOther:
				if loc := r.Header().Get("Location"); loc != "/hub/status?hub=HQ" {
					t.Errorf("%s: Location %q", p, loc)
				}
			}
			if n := e.fake.Requests() - before; n != 0 {
				t.Errorf("%s (%s): %d requests to the server", p, rq.what, n)
			}
		}
		// The session survives every refusal.
		if _, ok := e.srv.d.Sessions.Get(b.cookies[SessionCookie]); !ok {
			t.Fatalf("%s: the session is gone", p)
		}
	}
}
