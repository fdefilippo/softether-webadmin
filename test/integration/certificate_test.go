// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

func TestRealCertificateRotation(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	d := newDaemon(t, apiURL)
	if state := d.probe(); state != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", state)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	field := func(body, name string) string {
		t.Helper()
		m := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("missing form field %s", name)
		}
		return html.UnescapeString(m[1])
	}
	pin := func() string {
		t.Helper()
		value, ok, err := d.pins.Load()
		if err != nil || !ok || value == "" {
			t.Fatalf("pin = %q, %v, %v", value, ok, err)
		}
		return value
	}
	readCert := func() *x509.Certificate {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pair, err := d.prober.API.GetServerCert(ctx, rpc.Credential{Password: adminPassword})
		if err != nil {
			t.Fatalf("GetServerCert after rotation: %v", err)
		}
		cert, err := x509.ParseCertificate(pair.Cert)
		if err != nil {
			t.Fatalf("real certificate DER: %v", err)
		}
		return cert
	}
	checkRotation := func(before, cn string, rec *httptest.ResponseRecorder) *x509.Certificate {
		t.Helper()
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Certificate applied and TLS pin updated.") {
			t.Fatalf("rotation did not report cert.applied: %d: %s", rec.Code, rec.Body.String())
		}
		after := pin()
		if after == before || !strings.Contains(rec.Body.String(), after) {
			t.Fatal("result does not display changed pin")
		}
		cert := readCert()
		if cert.Subject.CommonName != cn || rpc.Fingerprint(cert.Raw) != after {
			t.Fatalf("RPC certificate CN=%q does not match requested name/pin", cert.Subject.CommonName)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// An explicit expected fingerprint rejects a different presented certificate;
		// this handshake never accepts an unknown certificate.
		got, err := rpc.TrustServerCert(ctx, apiURL, d.pins, after)
		if err != nil || got != after {
			t.Fatalf("presented certificate differs from pin: %q, %v", got, err)
		}
		if page := d.do("GET", "/dashboard", nil); page.Code != http.StatusOK {
			t.Fatalf("existing session dashboard = %d", page.Code)
		}
		download := d.do("GET", "/server/certificate/download", nil)
		if download.Code != http.StatusOK || download.Header().Get("Cache-Control") != "no-store" || !strings.Contains(download.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("download status/headers: %d %v", download.Code, download.Header())
		}
		if strings.Contains(download.Body.String(), "PRIVATE KEY") {
			t.Fatal("download exposes private key")
		}
		block, rest := pem.Decode(download.Body.Bytes())
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, cert.Raw) {
			t.Fatal("download is not exactly current certificate PEM")
		}
		t.Logf("real certificate rotation CN=%s fingerprint=%s; RPC, pinned handshake, session and download verified", cn, after)
		return cert
	}
	page := d.do("GET", "/server/certificate", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("certificate page = %d", page.Code)
	}
	before := pin()
	if field(page.Body.String(), "orig_fp") != before {
		t.Fatal("initial orig_fp differs from pin")
	}
	cn := "generated.integration.example"
	form := url.Values{"csrf": {field(page.Body.String(), "csrf")}, "orig_fp": {before}, "cn": {cn}}
	confirm := d.do("POST", "/server/certificate/generate", form)
	if confirm.Code != http.StatusOK || !strings.Contains(confirm.Body.String(), `name="confirm"`) {
		t.Fatalf("generate confirmation = %d: %s", confirm.Code, confirm.Body.String())
	}
	if pin() != before || rpc.Fingerprint(readCert().Raw) != before {
		t.Fatal("confirmation step changed certificate")
	}
	form.Set("csrf", field(confirm.Body.String(), "csrf"))
	form.Set("confirm", "yes")
	cert := checkRotation(before, cn, d.do("POST", "/server/certificate/generate", form))
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != 2048 || cert.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Fatal("generated certificate is not RSA2048/SHA256")
	}
	if cert.NotAfter.Sub(cert.NotBefore) != 3650*24*time.Hour || len(cert.DNSNames) != 1 || cert.DNSNames[0] != cn {
		t.Fatal("generated certificate validity/SAN differs from contract")
	}

	// The other fields of the generate form reach the certificate SoftEther
	// serves.
	before = pin()
	full := url.Values{"csrf": {d.csrf("/server/certificate")}, "orig_fp": {before}, "cn": {cn}, "confirm": {"yes"},
		"o": {"Esempio Srl"}, "ou": {"IT"}, "l": {"Torino"}, "st": {"Piemonte"}, "c": {"it"},
		"san": {"alt.integration.example, 192.0.2.7"}, "days": {"730"}}
	cert = checkRotation(before, cn, d.do("POST", "/server/certificate/generate", full))
	if got := cert.Subject.String(); got != "CN="+cn+",OU=IT,O=Esempio Srl,L=Torino,ST=Piemonte,C=IT" {
		t.Fatalf("generated subject %s", got)
	}
	if strings.Join(cert.DNSNames, " ") != cn+" alt.integration.example" || len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "192.0.2.7" || cert.NotAfter.Sub(cert.NotBefore) != 730*24*time.Hour {
		t.Fatalf("generated SAN %v %v, validity %v", cert.DNSNames, cert.IPAddresses, cert.NotAfter.Sub(cert.NotBefore))
	}

	// Exercise actual browser multipart decoding and PKCS#1 PEM to PKCS#8 DER
	// normalization against SoftEther, retaining all key material only in memory.
	uploadCN := "uploaded.integration.example"
	certPEM, keyPEM, err := certutil.SelfSigned(uploadCN, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before = pin()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for name, value := range map[string]string{"csrf": d.csrf("/server/certificate"), "orig_fp": before, "confirm": "yes"} {
		if err := writer.WriteField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string][]byte{"cert": certPEM, "key": keyPEM} {
		part, err := writer.CreateFormFile(name, name+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/server/certificate/upload", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	for name, value := range d.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	uploaded := httptest.NewRecorder()
	d.srv.ServeHTTP(uploaded, req)
	checkRotation(before, uploadCN, uploaded)
	d.wantRedirect(d.do("POST", "/logout", url.Values{"csrf": {d.csrf("/dashboard")}}), "/login")
	d.wantRedirect(d.login(adminPassword), "/dashboard")
	if rec := d.do("GET", "/dashboard", nil); rec.Code != http.StatusOK {
		t.Fatalf("dashboard after fresh login = %d", rec.Code)
	}
}
