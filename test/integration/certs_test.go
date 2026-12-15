// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"html/template"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// caChain makes a root CA and an intermediate CA signed by it, and returns
// their DER and a PEM file with both (root first).
func caChain(t *testing.T) (root, inter []byte, file []byte) {
	t.Helper()
	now := time.Now()
	newKey := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	tmpl := func(serial int64, cn string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
		}
	}
	rootKey, interKey := newKey(), newKey()
	rootTmpl := tmpl(1, "Test Root CA")
	root, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(root)
	if err != nil {
		t.Fatal(err)
	}
	inter, err = x509.CreateCertificate(rand.Reader, tmpl(2, "Test Intermediate CA"), rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, der := range [][]byte{root, inter} {
		file = append(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return root, inter, file
}

// TestRealHubCAs drives the trusted CAs of a Virtual Hub against the real
// server: a chain of two CAs added from a PEM file, the same file again, the
// detail and the PEM download, the deletion of one, and the Virtual Hub
// Administrator kept out by no_change_cert_list. What the panel says is
// checked with EnumCa and GetCa.
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealHubCAs
func TestRealHubCAs(t *testing.T) {
	apiURL, _ := StartVPNServer(t)
	log := &logBuffer{}
	d := newDaemonLog(t, apiURL, audit.NewWithLevel(log, slog.LevelDebug))
	if st := d.probe(); st != softether.StateEmptyPassword {
		t.Fatalf("initial probe = %v", st)
	}
	d.wantRedirect(d.setupPassword(adminPassword), "/dashboard")
	root := usersT{t: t, admin: d, hubAdmin: d.fresh(), api: d.prober.API, cred: rpc.Credential{Password: adminPassword}, log: log}
	if _, err := root.api.CreateHub(root.ctx(), root.cred, rpcapi.CreateHub{HubName: usersHub, AdminPasswordPlainText: usersHubPwd, Online: true}); err != nil {
		t.Fatalf("CreateHub: %v", err)
	}
	rootDER, interDER, chainPEM := caChain(t)
	list := hubPath("/hub/certs", usersHub)

	// enumCAs reads the list of the CAs from the server: the key of each
	// certificate, by SHA-256 of its DER, and the DER GetCa gives back.
	enumCAs := func(u usersT) map[string]uint32 {
		u.t.Helper()
		got, err := u.api.EnumCa(u.ctx(), u.cred, rpcapi.HubEnumCA{HubName: usersHub})
		if err != nil {
			u.t.Fatalf("EnumCa: %v", err)
		}
		m := map[string]uint32{}
		for _, it := range got.CAList {
			ca, err := u.api.GetCa(u.ctx(), u.cred, rpcapi.HubGetCA{HubName: usersHub, Key: it.Key})
			if err != nil {
				u.t.Fatalf("GetCa %d: %v", it.Key, err)
			}
			m[rpc.Fingerprint(ca.Cert)] = it.Key
		}
		return m
	}
	// addCAs posts the file of the Add form of the list page.
	addCAs := func(u usersT, d *daemon, file []byte) *httptest.ResponseRecorder {
		u.t.Helper()
		f := url.Values{"csrf": {d.csrf(list)}, "hub": {usersHub}}
		return u.multi(d, "/hub/certs/add", f, file)
	}
	// deleteCA posts the deletion of the CA of key, the way the page does.
	deleteCA := func(d *daemon, key uint32, der []byte, confirm string) *httptest.ResponseRecorder {
		return d.do("POST", "/hub/certs/delete", url.Values{
			"csrf": {d.csrf(list)}, "hub": {usersHub}, "key": {strconv.FormatUint(uint64(key), 10)},
			"sha256": {rpc.Fingerprint(der)}, "confirm": {confirm},
		})
	}
	// audited reports whether the log has, since off, the audit event for the
	// certificate der, with its SHA-256 as the detail.
	audited := func(u usersT, off int, action string, der []byte) bool {
		u.t.Helper()
		sum, err := certutil.Summarize(der)
		if err != nil {
			u.t.Fatal(err)
		}
		for _, l := range u.log.since(u.t, off) {
			if l["msg"] == "audit" && l["action"] == action && l["hub"] == usersHub && l["result"] == "ok" &&
				l["object"] == sum.Subject && l["detail"] == rpc.Fingerprint(der) {
				return true
			}
		}
		return false
	}

	t.Run("add_chain", func(t *testing.T) {
		u := root.at(t)
		if n := len(enumCAs(u)); n != 0 {
			t.Fatalf("the new Hub has %d CAs, want 0", n)
		}
		off := u.log.mark()
		rec := addCAs(u, u.admin, chainPEM)
		u.wantLoc(u.admin, rec, "add the chain", withNoticeKey(list, "hubcerts.add_result")+"&added=2")
		got := enumCAs(u)
		if len(got) != 2 {
			t.Fatalf("EnumCa lists %d CAs, want 2", len(got))
		}
		for what, der := range map[string][]byte{"root": rootDER, "intermediate": interDER} {
			if _, ok := got[rpc.Fingerprint(der)]; !ok {
				t.Errorf("the %s CA is not among the certificates GetCa returns", what)
			}
			if !audited(u, off, "ca_added", der) {
				t.Errorf("no ca_added audit event for the %s CA", what)
			}
		}
		page := u.get(u.admin, list)
		for _, cn := range []string{"Test Root CA", "Test Intermediate CA"} {
			if !strings.Contains(page, cn) {
				t.Errorf("the list does not show %q", cn)
			}
		}
	})

	t.Run("add_again", func(t *testing.T) {
		u := root.at(t)
		before := enumCAs(u)
		rec := addCAs(u, u.admin, chainPEM)
		u.wantLoc(u.admin, rec, "add the chain again", withNoticeKey(list, "hubcerts.add_result")+"&present=2")
		after := enumCAs(u)
		if len(after) != 2 {
			t.Errorf("EnumCa lists %d CAs after the second add, want 2", len(after))
		}
		for fp, key := range before {
			if after[fp] != key {
				t.Errorf("the key of a CA changed from %d to %d", key, after[fp])
			}
		}
	})

	t.Run("detail_download", func(t *testing.T) {
		u := root.at(t)
		for what, der := range map[string][]byte{"root": rootDER, "intermediate": interDER} {
			key := enumCAs(u)[rpc.Fingerprint(der)]
			k := strconv.FormatUint(uint64(key), 10)
			detail := u.get(u.admin, "/hub/certs/ca?"+url.Values{"hub": {usersHub}, "key": {k}}.Encode())
			if !strings.Contains(detail, rpc.Fingerprint(der)) && !strings.Contains(detail, strings.ToUpper(rpc.Fingerprint(der))) {
				t.Errorf("the detail of the %s CA does not show its SHA-256", what)
			}
			dl := u.admin.do("GET", "/hub/certs/ca.pem?"+url.Values{"hub": {usersHub}, "key": {k}}.Encode(), nil)
			block, rest := pem.Decode(dl.Body.Bytes())
			if dl.Code != http.StatusOK || block == nil || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, der) {
				t.Errorf("download of the %s CA: %s", what, brief(dl))
			}
		}
	})

	t.Run("delete", func(t *testing.T) {
		u := root.at(t)
		key := enumCAs(u)[rpc.Fingerprint(interDER)]
		// Without the confirmation the page asks, and nothing goes.
		off := u.log.mark()
		rec := deleteCA(u.admin, key, interDER, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			t.Fatalf("delete without confirm: %s; want the confirmation page", brief(rec))
		}
		if n := len(enumCAs(u)); n != 2 {
			t.Fatalf("EnumCa lists %d CAs before the confirmation, want 2", n)
		}
		rec = deleteCA(u.admin, key, interDER, "yes")
		u.wantLoc(u.admin, rec, "delete the intermediate CA", withNoticeKey(list, "hubcerts.deleted"))
		got := enumCAs(u)
		if _, ok := got[rpc.Fingerprint(interDER)]; ok || len(got) != 1 {
			t.Errorf("EnumCa lists %d CAs after the deletion, intermediate still there: %v; want only the root", len(got), ok)
		}
		if _, ok := got[rpc.Fingerprint(rootDER)]; !ok {
			t.Error("the root CA is gone")
		}
		if !audited(u, off, "ca_deleted", interDER) {
			t.Error("no ca_deleted audit event")
		}
		// A second deletion of the same CA finds it gone.
		rec = deleteCA(u.admin, key, interDER, "yes")
		u.wantLoc(u.admin, rec, "delete again", withNoticeKey(list, "hubcerts.gone"))
	})

	t.Run("hub_admin_blocked", func(t *testing.T) {
		u := root.at(t)
		u.wantLoc(u.hubAdmin, u.hubAdmin.loginHub(usersHub, usersHubPwd), "sign in", "/hub/status?hub="+usersHub)
		u.setAdminOpts(map[string]uint32{"no_change_cert_list": 1})
		before := enumCAs(u)
		rootKey := before[rpc.Fingerprint(rootDER)]

		// The list stays readable, and says what blocks the changes.
		blocked := template.HTMLEscapeString(catalogText(t, "hub.blocked_by", "no_change_cert_list"))
		if page := u.get(u.hubAdmin, list); !strings.Contains(page, blocked) {
			t.Error("the list does not say it is blocked by no_change_cert_list")
		}
		off := u.log.mark()
		if rec := addCAs(u, u.hubAdmin, chainPEM); rec.Code != http.StatusForbidden {
			t.Errorf("add by the Virtual Hub Administrator: %s; want 403", brief(rec))
		}
		for _, confirm := range []string{"", "yes"} {
			if rec := deleteCA(u.hubAdmin, rootKey, rootDER, confirm); rec.Code != http.StatusForbidden {
				t.Errorf("delete (confirm %q) by the Virtual Hub Administrator: %s; want 403", confirm, brief(rec))
			}
		}
		after := enumCAs(u)
		if len(after) != len(before) || after[rpc.Fingerprint(rootDER)] != rootKey {
			t.Errorf("the list changed: %d CAs, was %d", len(after), len(before))
		}
		for _, action := range []string{"ca_added", "ca_deleted"} {
			for _, l := range u.log.since(t, off) {
				if l["msg"] == "audit" && l["action"] == action && l["result"] == "ok" {
					t.Errorf("an ok %s audit event after the refused writes", action)
				}
			}
		}
	})

	// signed_user: a Signed Certificate user that logs in with a certificate
	// signed by the CA needs a VPN client that connects to the Hub with a
	// certificate. The harness has none (its side containers are WireGuard and
	// OpenVPN clients, which do not authenticate through the Hub's CA list),
	// so what is checked is the configuration, above: the CA list the server
	// uses to verify those certificates.
	t.Run("signed_user", func(t *testing.T) {
		t.Skip("the harness has no VPN client that connects with a certificate; the CA list is checked by EnumCa and GetCa above")
	})
}
