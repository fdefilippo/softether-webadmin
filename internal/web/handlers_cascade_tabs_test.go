// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"net/http/httptest"
	"testing"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// Saving a tab leaves what the other tabs hold as it was, byte for byte: the
// authentication (hash, clear password, private key), the policies, the options
// and the pinned certificate, whatever the type of authentication. The Advanced
// and Policy tabs are two of the saves: each changes its own fields and leaves
// the policies the page does not edit (Access, MaxConnection, TimeOut, NoBridge,
// NoRouting, MonitorPort, FixPassword and the others), the options and the
// secrets as they were. seedConn
// sets every field the server keeps, so a field that a save loses shows.
func TestCascadeTabsPreserve(t *testing.T) {
	certPEM, keyPEM := rsaPair(t, "casc.example")
	keyDER, err := certutil.RSAKeyDER(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	newPEM, _ := rsaPair(t, "new.example")
	newDER := pemDER(t, newPEM)
	presentedPEM, _ := rsaPair(t, "presented.example")
	presentedDER := pemDER(t, presentedPEM)

	auths := []struct {
		name string
		seed func(*rpcapi.CreateLink)
		keep []string // the secrets the cascade keeps, and so must be sent
	}{
		{"password", func(l *rpcapi.CreateLink) {}, []string{"hash"}},
		{"RADIUS", func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.PlainPassword = rpcapi.ClientAuthTypePlainPassword, nil, "Plain-Segreta-55"
		}, []string{"plain"}},
		{"certificate", func(l *rpcapi.CreateLink) {
			l.AuthType, l.HashedPassword, l.ClientX, l.ClientK = rpcapi.ClientAuthTypeCert, nil, pemDER(t, certPEM), keyDER
		}, []string{"cert", "key"}},
		{"anonymous", func(l *rpcapi.CreateLink) { l.AuthType, l.HashedPassword = rpcapi.ClientAuthTypeAnonymous, nil }, nil},
	}
	saves := []struct {
		name   string
		online bool
		do     func(b *browser) *httptest.ResponseRecorder
		change func(c *rpcapi.CreateLink)
	}{
		{"check off", false, func(b *browser) *httptest.ResponseRecorder { return scCheck(b, false) },
			func(c *rpcapi.CreateLink) { c.CheckServerCert = false }},
		{"upload", false, func(b *browser) *httptest.ResponseRecorder { return scUpload(b, newPEM) },
			func(c *rpcapi.CreateLink) { c.ServerCert = newDER }},
		{"presented", true, func(b *browser) *httptest.ResponseRecorder { return actPost(b, "/cascades/servercert/presented") },
			func(c *rpcapi.CreateLink) { c.ServerCert, c.CheckServerCert = presentedDER, true }},
		{"remove", false, func(b *browser) *httptest.ResponseRecorder { return actPost(b, "/cascades/servercert/remove") },
			func(c *rpcapi.CreateLink) { c.ServerCert = nil }},
		{"proxy", false, func(b *browser) *httptest.ResponseRecorder {
			return proxyPost(b, "proxy_password", "Nuova-Proxy-Segreta-31")
		},
			func(c *rpcapi.CreateLink) {
				c.ProxyType, c.ProxyName, c.ProxyPort, c.ProxyUsername, c.ProxyPassword = rpcapi.ProxyTypeHTTP, "proxy.example.it", 3128, "pu", "Nuova-Proxy-Segreta-31"
			}},
		{"advanced", false, func(b *browser) *httptest.ResponseRecorder {
			return advPost(b, "max_connection", "16", "additional_interval", "5", "disconnect_span", "3600",
				"-half_connection", "", "-use_encrypt", "", "use_compress", "1", "disable_qos", "1", "-no_udp_accel", "")
		},
			func(c *rpcapi.CreateLink) {
				c.MaxConnection, c.AdditionalConnectionInterval, c.ConnectionDisconnectSpan = 16, 5, 3600
				c.HalfConnection, c.UseEncrypt, c.UseCompress, c.DisableQoS, c.NoUdpAcceleration = false, false, true, true, false
			}},
		{"advanced online", true, func(b *browser) *httptest.ResponseRecorder { return advPost(b, "max_connection", "9") },
			func(c *rpcapi.CreateLink) {
				c.MaxConnection, c.AdditionalConnectionInterval, c.ConnectionDisconnectSpan = 9, 2, 600
				c.HalfConnection, c.UseEncrypt, c.UseCompress, c.DisableQoS, c.NoUdpAcceleration = true, true, false, false, true
			}},
		{"policy", false, func(b *browser) *httptest.ResponseRecorder { return polPost(b) }, setAllPolicies},
		{"policy online", true, func(b *browser) *httptest.ResponseRecorder { return polPost(b) }, setAllPolicies},
		{"proxy direct", false, func(b *browser) *httptest.ResponseRecorder { return proxyPost(b, "proxy_type", "direct") },
			func(c *rpcapi.CreateLink) {
				c.ProxyType, c.ProxyName, c.ProxyPort, c.ProxyUsername, c.ProxyPassword = rpcapi.ProxyTypeDirect, "", 0, "", ""
			}},
	}
	for _, a := range auths {
		for _, sv := range saves {
			t.Run(a.name+"/"+sv.name, func(t *testing.T) {
				e, b := listenerBrowser(t)
				before := seedConn(t, e, a.seed)
				if sv.online {
					setOnline(t, e, "DEFAULT", "verso-b")
					e.fake.SetLinkState("DEFAULT", "verso-b", true, 0)
					e.fake.SetLinkServerCert("DEFAULT", "verso-b", presentedDER)
				}
				if r := sv.do(b); r.Code != 303 {
					t.Fatalf("%d\n%s", r.Code, r.Body.String())
				}
				if setLinks(e) != 1 {
					t.Fatalf("SetLink called %d times", setLinks(e))
				}
				// Only the fields of the tab differ, everything else is what it was.
				wantConfig(t, e, before, sv.change)
				// And what was sent carries the secrets of the type, and no other.
				wantSentSecrets(t, e, a.keep...)
				if sent := sentLink(t, e); !bytes.Equal(sent.HostUniqueKey, before.HostUniqueKey) || sent.CustomHttpHeader != before.CustomHttpHeader || sent.AddDefaultCA != before.AddDefaultCA {
					t.Error("the identifier, the header or AddDefaultCA of the cascade was not sent as it was")
				}
			})
		}
	}
}
