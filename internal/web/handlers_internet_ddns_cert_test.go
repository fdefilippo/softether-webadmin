// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The two forms of the proposal of the DDNS tab: the invitation after a
// change of the hostname, and the note in the card of the status.
const (
	ddnsCertInvitation = `<div class="alert info" role="status" id="ddns-cert">`
	ddnsCertNote       = `<p class="muted note-foot" id="ddns-cert">`
)

// testCert makes a certificate with the common name cn and the DNS names
// dns: self-signed, or issued by a certificate authority made for it.
func testCert(t *testing.T, cn string, selfSigned bool, dns ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	parent, signer := tmpl, key
	if !selfSigned {
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		parent = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// ddnsCertLink is the link of the proposal for the name fqdn.
func ddnsCertLink(fqdn string) string {
	return `href="/server/certificate?cn=` + url.QueryEscape(fqdn) + `#generate"`
}

func TestDDnsCertProposal(t *testing.T) {
	t.Run("the note of the page", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		fqdn := e.fake.DDnsHostname() + ".softether.net"
		// The certificate of the fake is self-signed, for another name.
		r := server.get(ddnsTabPath)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, ddnsCertNote, e.tr("internet.ddns_cert_note", fqdn), e.tr("internet.ddns_cert_why"),
			`<a `+ddnsCertLink(fqdn)+`>`+e.tr("internet.ddns_cert_regenerate")+`</a>`)
		if body := r.Body.String(); strings.Contains(body, ddnsCertInvitation) || strings.Count(body, `id="ddns-cert"`) != 1 {
			t.Errorf("the invitation without a change, or the proposal twice:\n%s", body)
		}
		// With the notice of another save it is still the note.
		wantBody(t, server.get(ddnsSaved("internet.ddns_proxy_saved")), ddnsCertNote)
		// The terms of SoftEther stay as they are in Italian.
		r = server.do(http.MethodGet, ddnsTabPath, nil, map[string]string{"Accept-Language": "it"})
		wantBody(t, r, "L'SSL Certificate del VPN Server non porta il nome Dynamic DNS "+fqdn+".", "MS-SSTP", "Rigenera il certificato con questo nome")
	})

	t.Run("the invitation after a change, down to the new certificate", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		wantRedirect(t, ddnsPost(server, "/hostname", "hostname", "newname", "confirm", "yes"), ddnsSaved("internet.ddns_hostname_saved"))
		const fqdn = "newname.softether.net"
		r := server.get(ddnsSaved("internet.ddns_hostname_saved"))
		wantBody(t, r, e.tr("internet.ddns_hostname_saved"), ddnsCertInvitation, e.tr("internet.ddns_cert_now", fqdn), e.tr("internet.ddns_cert_why"),
			`<a class="btn" `+ddnsCertLink(fqdn)+`>`+e.tr("internet.ddns_cert_regenerate")+`</a>`)
		if body := r.Body.String(); strings.Contains(body, ddnsCertNote) || strings.Count(body, `id="ddns-cert"`) != 1 {
			t.Errorf("the note beside the invitation:\n%s", body)
		}

		// The link fills in the common name and does nothing more.
		r = server.get("/server/certificate?cn=" + fqdn)
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		field := regexp.MustCompile(`<input[^>]* name="cn"[^>]*>`).FindString(r.Body.String())
		if !strings.Contains(field, `value="`+fqdn+`"`) || !strings.Contains(field, " autofocus") || !strings.Contains(field, `aria-describedby="cn-h"`) {
			t.Errorf("the common name field: %s", field)
		}
		wantBody(t, r, `<section class="card" id="generate">`, `<span class="hint" id="cn-h">`+e.tr("cert.cn_proposed")+`</span>`)
		if n := e.fake.MethodCount("SetServerCert"); n != 0 {
			t.Fatalf("SetServerCert called %d times by the link", n)
		}

		// The generation stays a choice of its own, with its confirmation.
		v := url.Values{"csrf": {server.sessionCSRF()}, "orig_fp": {certificateFP(t, server)}, "cn": {fqdn}}
		r = server.post("/server/certificate/generate", v)
		wantBody(t, r, `name="confirm" value="yes"`, `name="cn" value="`+fqdn+`"`)
		if n := e.fake.MethodCount("SetServerCert"); n != 0 {
			t.Fatalf("SetServerCert called %d times before the confirmation", n)
		}
		v.Set("confirm", "yes")
		wantBody(t, server.post("/server/certificate/generate", v), e.tr("cert.applied"))

		// The certificate bears the name now: no proposal, in either form.
		for _, page := range []string{ddnsTabPath, ddnsSaved("internet.ddns_hostname_saved")} {
			if r := server.get(page); r.Code != http.StatusOK || strings.Contains(r.Body.String(), `id="ddns-cert"`) {
				t.Errorf("%s: code %d, a proposal for the name the certificate has\n%s", page, r.Code, r.Body.String())
			}
		}
	})

	t.Run("a second click finds the name in place", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		host := e.fake.DDnsHostname()
		wantRedirect(t, ddnsPost(server, "/hostname", "hostname", host, "confirm", "yes"), ddnsSaved("internet.ddns_hostname_saved"))
		wantBody(t, server.get(ddnsSaved("internet.ddns_hostname_saved")), ddnsCertInvitation, e.tr("internet.ddns_cert_now", host+".softether.net"))
	})

	t.Run("no proposal after a change that is not verified", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		before := e.fake.MethodCount("GetServerCert")
		for _, key := range []string{"internet.ddns_unverified", "internet.ddns_not_applied"} {
			r := server.get(ddnsSaved(key))
			wantBody(t, r, e.tr(key))
			if strings.Contains(r.Body.String(), `id="ddns-cert"`) {
				t.Errorf("%s: a proposal\n%s", key, r.Body.String())
			}
		}
		if n := e.fake.MethodCount("GetServerCert") - before; n != 0 {
			t.Errorf("GetServerCert called %d times", n)
		}
		// A change the reread does not confirm leads to that notice.
		e.fake.RefuseAfter("GetDDnsClientStatus", 1, 2)
		wantRedirect(t, ddnsPost(server, "/hostname", "hostname", "other", "confirm", "yes"), ddnsSaved("internet.ddns_unverified"))
	})

	t.Run("certificates that are left alone", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		fqdn := e.fake.DDnsHostname() + ".softether.net"
		for name, c := range map[string]struct {
			cert []byte
			want bool
		}{
			"the name as CN":                       {testCert(t, fqdn, true), false},
			"the name as CN in another case":       {testCert(t, strings.ToUpper(fqdn), true), false},
			"the name among the DNS names":         {testCert(t, "vpn.example.com", true, "other.example.com", strings.ToUpper(fqdn)), false},
			"issued by a certificate authority":    {testCert(t, "vpn.example.com", false), false},
			"self-signed for another name":         {testCert(t, "vpn.example.com", true, "www.example.com"), true},
			"self-signed without a common name":    {testCert(t, "", true), true},
			"a certificate that cannot be read":    {[]byte("not a certificate"), false},
			"a name that is part of the DDNS name": {testCert(t, "softether.net", true), true},
		} {
			e.fake.ReplyOnce("GetServerCert", rpcapi.KeyPair{Cert: c.cert})
			r := server.get(ddnsTabPath)
			if r.Code != http.StatusOK {
				t.Fatalf("%s: code %d\n%s", name, r.Code, r.Body.String())
			}
			if got := strings.Contains(r.Body.String(), ddnsCertNote); got != c.want {
				t.Errorf("%s: note %v, want %v", name, got, c.want)
			}
		}
	})

	t.Run("no name to propose", func(t *testing.T) {
		e, server, _ := internetEnv(t)
		before := e.fake.MethodCount("GetServerCert")
		for name, st := range map[string]rpcapi.DDnsClientStatus{
			"no hostname yet":             {DnsSuffix: ".softether.net", Err_IPv4: 47},
			"a name the form would not":   {CurrentHostName: "a b", CurrentFqdn: "a b.softether.net"},
			"a name longer than the form": {CurrentHostName: "abc", CurrentFqdn: "abc." + strings.Repeat("d", 60) + ".example.net"},
		} {
			e.fake.ReplyOnce("GetDDnsClientStatus", st)
			if r := server.get(ddnsTabPath); r.Code != http.StatusOK || strings.Contains(r.Body.String(), `id="ddns-cert"`) {
				t.Errorf("%s: code %d, or a proposal\n%s", name, r.Code, r.Body.String())
			}
		}
		// A DDNS client that is off has no name at all.
		e.fake.SetDDnsEnabled(false)
		if r := server.get(ddnsTabPath); r.Code != http.StatusOK || strings.Contains(r.Body.String(), `id="ddns-cert"`) {
			t.Errorf("DDNS off: code %d, or a proposal\n%s", r.Code, r.Body.String())
		}
		if n := e.fake.MethodCount("GetServerCert") - before; n != 0 {
			t.Errorf("GetServerCert called %d times", n)
		}
	})

	t.Run("the hostname alone", func(t *testing.T) {
		// A server that does not say the full name: the hostname with the suffix.
		e, server, _ := internetEnv(t)
		e.fake.ReplyOnce("GetDDnsClientStatus", rpcapi.DDnsClientStatus{CurrentHostName: "abc", DnsSuffix: ".softether.net"})
		wantBody(t, server.get(ddnsTabPath), ddnsCertNote, e.tr("internet.ddns_cert_note", "abc.softether.net"), ddnsCertLink("abc.softether.net"))
	})
}

// A failed read of the certificate leaves the tab as it was, without the
// proposal, and is logged at debug level only.
func TestDDnsCertReadFails(t *testing.T) {
	for name, fail := range map[string]func(*env){
		"not supported": func(e *env) { e.fake.Unsupported("GetServerCert") },
		"refused":       func(e *env) { e.fake.RefuseOnce("GetServerCert", 2) },
		"malformed":     func(e *env) { e.fake.MalformedAfter("GetServerCert") },
	} {
		t.Run(name, func(t *testing.T) {
			for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo} {
				fake := rpctest.New(t)
				dir := t.TempDir()
				pins := rpc.PinStore{Path: filepath.Join(dir, "pins", "pin")}
				if err := pins.Save(rpc.Fingerprint(fake.Cert().Raw)); err != nil {
					t.Fatal(err)
				}
				e := newEnvLevel(t, fake, pins, dir, level)
				e.fake.SetPassword(adminPassword)
				e.writeAdminIP("127.0.0.1/32\n::1/128\n")
				e.srv.ProbeOnce(context.Background())
				b := e.browser()
				b.mustLogin(adminPassword)
				fail(e)
				for _, page := range []string{ddnsTabPath, ddnsSaved("internet.ddns_hostname_saved")} {
					if name != "not supported" && page != ddnsTabPath {
						fail(e) // the hook is for one call
					}
					r := b.get(page)
					if r.Code != http.StatusOK || strings.Contains(r.Body.String(), `id="ddns-cert"`) {
						t.Fatalf("%s: code %d, or a proposal\n%s", page, r.Code, r.Body.String())
					}
					wantBody(t, r, e.fake.DDnsHostname()+".softether.net", `action="/server/internet/ddns/hostname"`, `action="/server/internet/ddns/proxy"`)
				}
				logged := strings.Contains(e.audit.String(), "server certificate not read for the DDNS tab")
				if want := level == slog.LevelDebug; logged != want {
					t.Errorf("level %v: failure logged %v, want %v\n%s", level, logged, want, e.audit.String())
				}
			}
		})
	}
}

func TestCertificateProposedCN(t *testing.T) {
	for _, c := range []struct {
		name, query, want string
		ok                bool
	}{
		{"a host name", "cn=vpn123.softether.net", "vpn123.softether.net", true},
		{"spaces around", "cn=+vpn.example.com+", "vpn.example.com", true},
		{"an address", "cn=192.0.2.10", "192.0.2.10", true},
		{"64 characters", "cn=" + strings.Repeat("a", 60) + ".net", strings.Repeat("a", 60) + ".net", true},
		{"no parameter", "notice=x", "", false},
		{"empty", "cn=", "", false},
		{"twice", "cn=a.example&cn=b.example", "", false},
		{"not a name", "cn=a+b.example", "", false},
		{"markup", "cn=%3Cscript%3E", "", false},
		{"65 characters", "cn=" + strings.Repeat("a", 61) + ".net", "", false},
	} {
		q, err := url.ParseQuery(c.query)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := proposedCN(q); got != c.want || ok != c.ok {
			t.Errorf("%s: %q %v, want %q %v", c.name, got, ok, c.want, c.ok)
		}
	}

	// The page ignores a name it would refuse: the field is the host name of
	// the server, as without the parameter.
	e, b := listenerBrowser(t)
	for _, query := range []string{"", "?cn=a+b.example", "?cn=%22%3E%3Cscript%3E", "?cn=a.example&cn=b.example", "?cn=" + strings.Repeat("a", 61) + ".net"} {
		r := b.get("/server/certificate" + query)
		if r.Code != http.StatusOK {
			t.Fatalf("%q: code %d", query, r.Code)
		}
		field := regexp.MustCompile(`<input[^>]* name="cn"[^>]*>`).FindString(r.Body.String())
		if !strings.Contains(field, `value="fake-vpnserver"`) || strings.Contains(field, "autofocus") || strings.Contains(r.Body.String(), `id="cn-h"`) {
			t.Errorf("%q: the common name field: %s", query, field)
		}
	}
	if n := e.fake.MethodCount("SetServerCert"); n != 0 {
		t.Errorf("SetServerCert called %d times", n)
	}
	// An error of the form takes the place of the hint.
	r := b.post("/server/certificate/generate?cn=vpn.example.com", url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {certificateFP(t, b)}, "cn": {"bad name"}})
	if r.Code != http.StatusBadRequest || strings.Contains(r.Body.String(), `id="cn-h"`) {
		t.Errorf("code %d, or the hint beside the error\n%s", r.Code, r.Body.String())
	}
}
