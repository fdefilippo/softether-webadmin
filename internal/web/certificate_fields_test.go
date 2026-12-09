// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"html"
	"net"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The generate form takes, besides the common name, the other subject fields
// (O, OU, L, ST, C), more subject alternative names and the validity in days,
// as VPN Server Manager does.

func TestCertificateGenerateFormFields(t *testing.T) {
	_, b := listenerBrowser(t)
	body := b.get("/server/certificate").Body.String()
	for _, want := range []string{`name="o"`, `name="ou"`, `name="l"`, `name="st"`, `name="c"`, `name="san"`, `name="days"`, `value="3650"`} {
		if !strings.Contains(body, want) {
			t.Errorf("form lacks %s", want)
		}
	}
}

func generateForm(b *browser, orig string, fields map[string]string) url.Values {
	v := url.Values{"csrf": {b.sessionCSRF()}, "orig_fp": {orig}, "cn": {"vpn.example.test"}}
	for k, val := range fields {
		v.Set(k, val)
	}
	return v
}

func TestCertificateGenerateAllFields(t *testing.T) {
	e, b := listenerBrowser(t)
	orig := certificateFP(t, b)
	v := generateForm(b, orig, map[string]string{
		"o": "Esempio & Figli Srl", "ou": "IT", "l": "Torino", "st": "Piemonte", "c": "it",
		"san": "alt.example.test, 192.0.2.7\n2001:db8::7  *.example.test", "days": "365",
	})
	r := b.post("/server/certificate/generate", v)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	body := html.UnescapeString(r.Body.String())
	// The confirmation carries every field and says what will be generated.
	for _, want := range []string{
		`name="o" value="Esempio & Figli Srl"`, `name="c" value="IT"`, `name="days" value="365"`,
		e.tr("cert.confirm_subject", "CN=vpn.example.test,OU=IT,O=Esempio & Figli Srl,L=Torino,ST=Piemonte,C=IT"),
		e.tr("cert.confirm_san", "vpn.example.test, alt.example.test, *.example.test, 192.0.2.7, 2001:db8::7"),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("confirmation lacks %q\n%s", want, body)
		}
	}
	if e.fake.MethodCount("SetServerCert") != 0 {
		t.Fatal("unconfirmed")
	}
	v = url.Values{"confirm": {"yes"}}
	for _, m := range regexpAll(`<input type="hidden" name="([^"]+)" value="([^"]*)"`, r.Body.String()) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	r = b.post("/server/certificate/generate", v)
	wantBody(t, r, e.tr("cert.applied"))
	leaf := e.fake.Cert()
	if got := leaf.Subject.String(); got != "CN=vpn.example.test,OU=IT,O=Esempio & Figli Srl,L=Torino,ST=Piemonte,C=IT" {
		t.Errorf("subject %s", got)
	}
	if strings.Join(leaf.DNSNames, " ") != "vpn.example.test alt.example.test *.example.test" || len(leaf.IPAddresses) != 2 || !leaf.IPAddresses[1].Equal(net.ParseIP("2001:db8::7")) {
		t.Errorf("SAN %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d != 365*24*time.Hour {
		t.Errorf("validity %v", d)
	}
}

func TestCertificateGenerateFieldErrors(t *testing.T) {
	cases := []struct {
		name, field, value, key string
	}{
		{"country three letters", "c", "ITA", "cert.invalid_country"},
		{"country digit", "c", "I1", "cert.invalid_country"},
		{"organization too long", "o", strings.Repeat("é", 65), "cert.invalid_text"},
		{"unit control", "ou", "a\x01b", "cert.invalid_text"},
		{"locality too long", "l", strings.Repeat("x", 129), "cert.invalid_text"},
		{"province bad utf-8", "st", "a\xffb", "cert.invalid_text"},
		{"san not a name", "san", "ok.example bad_name", "cert.invalid_san"},
		{"san too many", "san", strings.Repeat("a.example ", 21), "cert.invalid_san"},
		{"days zero", "days", "0", "cert.invalid_days"},
		{"days text", "days", "dieci", "cert.invalid_days"},
		{"days too many", "days", "10951", "cert.invalid_days"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, b := listenerBrowser(t)
			orig := certificateFP(t, b)
			for _, confirm := range []string{"", "yes"} {
				v := generateForm(b, orig, map[string]string{c.field: c.value, "o": "Kept Org"})
				if c.field == "o" {
					v.Set("o", c.value)
				}
				if confirm != "" {
					v.Set("confirm", confirm)
				}
				r := b.post("/server/certificate/generate", v)
				if r.Code != 400 {
					t.Fatalf("confirm=%q: status %d, want 400", confirm, r.Code)
				}
				args := map[string][]any{"cert.invalid_text": {map[string]int{"o": 64, "ou": 64, "l": 128, "st": 128}[c.field]}, "cert.invalid_days": {10950}}[c.key]
				wantBody(t, r, e.tr(c.key, args...), `aria-describedby="`+c.field+`-e"`, `name="cn" value="vpn.example.test"`)
				if c.field != "o" {
					wantBody(t, r, `name="o" value="Kept Org"`)
				}
			}
			if n := e.fake.MethodCount("SetServerCert"); n != 0 {
				t.Fatal("invalid field reached the RPC", n)
			}
		})
	}
}

func TestCertificateGenerateRepeatedField(t *testing.T) {
	e, b := listenerBrowser(t)
	v := generateForm(b, certificateFP(t, b), nil)
	v["o"] = []string{"A", "B"}
	if r := b.post("/server/certificate/generate", v); r.Code != 400 {
		t.Fatal(r.Code)
	}
	if e.fake.MethodCount("SetServerCert") != 0 {
		t.Fatal("wrote")
	}
}

func regexpAll(expr, s string) [][]string {
	return regexp.MustCompile(expr).FindAllStringSubmatch(s, -1)
}
