// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build integration

package integration

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"html/template"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/crl"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// crlCert makes a self-signed certificate with every name field and the
// serial number 0x8001, whose first byte has the high bit set: its DER has a
// 0 byte before it, which SoftEther does not read as part of the number.
func crlCert(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x8001),
		Subject: pkix.Name{
			CommonName: "revoked user", Organization: []string{"ACME"}, OrganizationalUnit: []string{"Sales"},
			Country: []string{"IT"}, Province: []string{"Piemonte"}, Locality: []string{"Torino"},
		},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// crlEntry is what the panel reads: EnumCrl and, for each key, GetCrl.
type crlEntry struct {
	Key  uint32
	Info string
	Got  rpcapi.Crl
}

var (
	crlDeleteRe = regexp.MustCompile(`name="key" value="(\d+)"><input type="hidden" name="token" value="([0-9a-f]+)"`)
)

// TestRealHubCRL drives the revoked certificates of a Virtual Hub against the
// real server: an entry loaded from a certificate, one with only a name, the
// edit, the entries that share a key, the deletion, the empty entry that
// needs a confirmation, and the Virtual Hub Administrator kept out by
// no_change_crl_list. What the panel says is checked with EnumCrl and GetCrl,
// and the summary the server gives (CrlInfo) with the one the panel builds
// from the entry (crl.Entry.Summary).
//
//	CONTAINER_ENGINE=podman go test -tags integration -count=1 ./test/integration/ -run TestRealHubCRL
func TestRealHubCRL(t *testing.T) {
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
	certDER := crlCert(t)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	list := hubPath("/hub/certs/crl", usersHub)
	const savePath = "/hub/certs/crl/save"
	const deletePath = "/hub/certs/crl/delete"

	// enumCRLs reads the list from the server. Every entry is checked on the
	// way: the summary the server gives is the one the panel builds from the
	// entry GetCrl gives. GetCrl answers with the first entry of a key, so
	// the check is made on the first entry of each key; the entries after it
	// get the same entry back (see shared_key) and are kept as listed.
	enumCRLs := func(u usersT) []crlEntry {
		u.t.Helper()
		got, err := u.api.EnumCrl(u.ctx(), u.cred, rpcapi.EnumCrl{HubName: usersHub})
		if err != nil {
			u.t.Fatalf("EnumCrl: %v", err)
		}
		var out []crlEntry
		seen := map[uint32]bool{}
		for _, it := range got.CRLList {
			c, err := u.api.GetCrl(u.ctx(), u.cred, rpcapi.Crl{HubName: usersHub, Key: it.Key})
			if err != nil {
				u.t.Fatalf("GetCrl %d: %v", it.Key, err)
			}
			first := !seen[it.Key]
			seen[it.Key] = true
			if want := crl.FromAPI(c).Summary(); first && it.CrlInfo != want {
				u.t.Errorf("entry %d: CrlInfo %q, but crl.FromAPI(GetCrl).Summary() is %q", it.Key, it.CrlInfo, want)
			}
			out = append(out, crlEntry{Key: it.Key, Info: it.CrlInfo, Got: c})
		}
		return out
	}
	// find returns the entry with the summary info, and whether it is there.
	find := func(entries []crlEntry, info string) (crlEntry, bool) {
		for _, e := range entries {
			if e.Info == info {
				return e, true
			}
		}
		return crlEntry{}, false
	}
	// must is find for an entry that has to be there.
	must := func(u usersT, info string) crlEntry {
		u.t.Helper()
		e, ok := find(enumCRLs(u), info)
		if !ok {
			u.t.Fatalf("EnumCrl has no entry %q", info)
		}
		return e
	}
	// post sends the form of the entry as the page does: multipart, with the
	// CSRF token of the list.
	post := func(u usersT, d *daemon, path string, f url.Values, file []byte) *httptest.ResponseRecorder {
		u.t.Helper()
		f.Set("csrf", d.csrf(list))
		f.Set("hub", usersHub)
		return u.multi(d, path, f, file)
	}
	// deleteForm is the Delete button of the list for the entry of key.
	deleteForm := func(u usersT, d *daemon, key uint32) url.Values {
		u.t.Helper()
		for _, m := range crlDeleteRe.FindAllStringSubmatch(u.get(d, list), -1) {
			if m[1] == strconv.FormatUint(uint64(key), 10) {
				return url.Values{"csrf": {d.csrf(list)}, "hub": {usersHub}, "key": {m[1]}, "token": {m[2]}}
			}
		}
		u.t.Fatalf("the list has no Delete button for key %d", key)
		return nil
	}
	// deleteEntry deletes the entry of key through the list and the
	// confirmation page, as a user does, and checks the notice.
	deleteEntry := func(u usersT, key uint32) {
		u.t.Helper()
		rec := u.admin.do("POST", deletePath, deleteForm(u, u.admin, key))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			u.t.Fatalf("delete from the list: %s; want the confirmation page", brief(rec))
		}
		f := formFromPage(u.t, rec.Body.String(), deletePath)
		u.wantLoc(u.admin, u.admin.do("POST", deletePath, f), "confirm the deletion", withNoticeKey(list, "hubcrl.deleted"))
	}
	// audited reports whether the log has, since off, the audit event with the
	// summary of e as the object and its fingerprint as the detail.
	audited := func(u usersT, off int, action string, e crl.Entry) bool {
		u.t.Helper()
		for _, l := range u.log.since(u.t, off) {
			if l["msg"] == "audit" && l["action"] == action && l["hub"] == usersHub && l["result"] == "ok" &&
				l["object"] == e.Summary() && l["detail"] == e.Fingerprint() {
				return true
			}
		}
		return false
	}

	certEntry, err := crl.FromCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	const onlyCN = `Subject="CN=only-cn"`
	const renamed = `Subject="CN=renamed-cn"`
	const empty = `Subject=""`

	t.Run("load_and_add", func(t *testing.T) {
		u := root.at(t)
		if n := len(enumCRLs(u)); n != 0 {
			t.Fatalf("the new Hub has %d revoked certificates, want 0", n)
		}
		// Load fills the form from the certificate and writes nothing.
		off := u.log.mark()
		rec := post(u, u.admin, savePath, url.Values{"action": {"load"}}, certPEM)
		if rec.Code != http.StatusOK {
			t.Fatalf("load: %s; want the filled form", brief(rec))
		}
		page := rec.Body.String()
		for _, name := range []string{"cn", "o", "ou", "c", "st", "l", "serial", "md5", "sha1"} {
			if !regexpChecked(page, "use_"+name) {
				t.Errorf("the form loaded from the certificate does not check %q", name)
			}
		}
		if !strings.Contains(page, "80 01") {
			t.Error("the loaded form does not show the serial number 80 01")
		}
		if n := len(enumCRLs(u)); n != 0 {
			t.Fatalf("EnumCrl lists %d entries after a Load, want 0", n)
		}
		for _, l := range u.log.since(t, off) {
			if l["msg"] == "audit" && l["action"] == "crl_added" {
				t.Fatal("an audit event for the Load")
			}
		}

		// Save sends the form as the page filled it.
		f := formFromPage(t, page, savePath)
		f.Set("action", "save")
		u.wantLoc(u.admin, u.multi(u.admin, savePath, f, nil), "save the loaded entry", withNoticeKey(list, "hubcrl.added"))

		got := enumCRLs(u)
		if len(got) != 1 {
			t.Fatalf("EnumCrl lists %d entries, want 1", len(got))
		}
		e := got[0].Got
		md, sh := md5.Sum(certDER), sha1.Sum(certDER)
		if e.CommonName != "revoked user" || e.Organization != "ACME" || e.Unit != "Sales" ||
			e.Country != "IT" || e.State != "Piemonte" || e.Local != "Torino" {
			t.Errorf("GetCrl name fields: CN=%q O=%q OU=%q C=%q ST=%q L=%q", e.CommonName, e.Organization, e.Unit, e.Country, e.State, e.Local)
		}
		if !bytes.Equal(e.Serial, []byte{0x80, 0x01}) {
			t.Errorf("GetCrl Serial = % X, want 80 01", e.Serial)
		}
		if !bytes.Equal(e.DigestMD5, md[:]) {
			t.Errorf("GetCrl DigestMD5 = % X, want the certificate's % X", e.DigestMD5, md[:])
		}
		if !bytes.Equal(e.DigestSHA1, sh[:]) {
			t.Errorf("GetCrl DigestSHA1 = % X, want the certificate's % X", e.DigestSHA1, sh[:])
		}
		// The summary has the name in the order CN, O, OU, S, L, C.
		if want := certEntry.Summary(); got[0].Info != want {
			t.Errorf("CrlInfo = %q, the panel's summary of the certificate is %q", got[0].Info, want)
		}
		if !audited(u, off, "crl_added", certEntry) {
			t.Error("no crl_added audit event for the certificate entry")
		}
		if page := u.get(u.admin, list); !strings.Contains(page, template.HTMLEscapeString(got[0].Info)) {
			t.Error("the list does not show the summary of the entry")
		}
	})

	t.Run("fields_only", func(t *testing.T) {
		u := root.at(t)
		before := enumCRLs(u)
		off := u.log.mark()
		f := url.Values{"action": {"save"}, "use_cn": {"1"}, "cn": {"only-cn"}}
		u.wantLoc(u.admin, post(u, u.admin, savePath, f, nil), "add the entry with a name only", withNoticeKey(list, "hubcrl.added"))
		after := enumCRLs(u)
		if len(after) != len(before)+1 {
			t.Fatalf("EnumCrl lists %d entries, want %d", len(after), len(before)+1)
		}
		e := must(u, onlyCN)
		if strings.Contains(e.Info, "O=") || strings.Contains(e.Info, "OU=") {
			t.Errorf("CrlInfo %q has fields the entry does not have", e.Info)
		}
		if e.Got.CommonName != "only-cn" || e.Got.Organization != "" || e.Got.Unit != "" || e.Got.Country != "" ||
			e.Got.State != "" || e.Got.Local != "" || len(e.Got.Serial) != 0 || len(e.Got.DigestMD5) != 0 || len(e.Got.DigestSHA1) != 0 {
			t.Errorf("GetCrl of the name-only entry: %+v", e.Got)
		}
		if !audited(u, off, "crl_added", crl.Entry{CN: "only-cn"}) {
			t.Error("no crl_added audit event for the name-only entry")
		}
	})

	t.Run("edit", func(t *testing.T) {
		u := root.at(t)
		old := must(u, onlyCN)
		n := len(enumCRLs(u))
		var edit string
		for _, h := range hrefs(u.get(u.admin, list)) {
			if strings.HasPrefix(h, "/hub/certs/crl/edit?") {
				if q, err := url.Parse(h); err == nil && q.Query().Get("key") == strconv.FormatUint(uint64(old.Key), 10) {
					edit = h
				}
			}
		}
		if edit == "" {
			t.Fatalf("the list has no Edit link for key %d", old.Key)
		}
		f := u.form(u.admin, edit, savePath)
		f.Set("action", "save")
		f.Set("cn", "renamed-cn")
		off := u.log.mark()
		rec := u.multi(u.admin, savePath, f, nil)
		after := enumCRLs(u)
		if len(after) != n {
			t.Errorf("EnumCrl lists %d entries after the edit, want %d", len(after), n)
		}
		if _, ok := find(after, onlyCN); ok {
			t.Error("the old entry is still in the list")
		}
		must(u, renamed)
		if !audited(u, off, "crl_changed", crl.Entry{CN: "renamed-cn"}) {
			t.Error("no crl_changed audit event")
		}
		page := u.wantLoc(u.admin, rec, "save the edit", withNoticeKey(list, "hubcrl.saved"))
		if !strings.Contains(page, template.HTMLEscapeString(renamed)) {
			t.Error("the list does not show the edited entry")
		}
		if strings.Contains(page, template.HTMLEscapeString(onlyCN)) {
			t.Error("the list still shows the entry as it was before the edit")
		}
	})

	t.Run("delete", func(t *testing.T) {
		u := root.at(t)
		e := must(u, renamed)
		n := len(enumCRLs(u))
		// From the list the panel asks, and nothing goes.
		off := u.log.mark()
		rec := u.admin.do("POST", deletePath, deleteForm(u, u.admin, e.Key))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			t.Fatalf("delete without confirm: %s; want the confirmation page", brief(rec))
		}
		if got := len(enumCRLs(u)); got != n {
			t.Fatalf("EnumCrl lists %d entries before the confirmation, want %d", got, n)
		}
		f := formFromPage(t, rec.Body.String(), deletePath)
		u.wantLoc(u.admin, u.admin.do("POST", deletePath, f), "confirm the deletion", withNoticeKey(list, "hubcrl.deleted"))
		after := enumCRLs(u)
		if _, ok := find(after, renamed); ok || len(after) != n-1 {
			t.Errorf("EnumCrl lists %d entries after the deletion, the entry still there: %v; want %d without it", len(after), ok, n-1)
		}
		if _, ok := find(after, certEntry.Summary()); !ok {
			t.Error("the certificate entry is gone")
		}
		if !audited(u, off, "crl_deleted", crl.Entry{CN: "renamed-cn"}) {
			t.Error("no crl_deleted audit event")
		}
	})

	// The server cuts the text it lists: the serial number's text to 127
	// characters, the whole CrlInfo to 511 (characters, not bytes: "è" is two
	// in UTF-8). The panel's summary is cut the same, so the addition and the
	// deletion of such an entry are seen.
	t.Run("long_entry", func(t *testing.T) {
		u := root.at(t)
		cn, o := strings.Repeat("è", 255), strings.Repeat("b", 100)
		serial := bytes.Repeat([]byte{0xAB}, 64)
		digest := bytes.Repeat([]byte{0x11}, 16)
		entry := crl.Entry{CN: cn, O: o, Serial: serial, MD5: digest}
		want := `Subject="CN=` + cn + `, O=` + o + `", Serial="` + strings.Repeat("AB ", 42) + `A",`
		if s := entry.Summary(); s != want {
			t.Fatalf("crl.Entry.Summary() = %q, want %q", s, want)
		}
		n := len(enumCRLs(u))
		f := url.Values{"action": {"save"}, "use_cn": {"1"}, "cn": {cn}, "use_o": {"1"}, "o": {o},
			"use_serial": {"1"}, "serial": {crl.HexText(serial)}, "use_md5": {"1"}, "md5": {crl.HexText(digest)}}
		u.wantLoc(u.admin, post(u, u.admin, savePath, f, nil), "add the long entry", withNoticeKey(list, "hubcrl.added"))
		after := enumCRLs(u) // checks CrlInfo against crl.FromAPI(GetCrl).Summary()
		if len(after) != n+1 {
			t.Fatalf("EnumCrl lists %d entries, want %d", len(after), n+1)
		}
		e, ok := find(after, want)
		if !ok {
			var infos []string
			for _, a := range after {
				infos = append(infos, strconv.Quote(a.Info))
			}
			t.Fatalf("EnumCrl has no entry %q; it has %s", want, strings.Join(infos, ", "))
		}
		if got := crl.FromAPI(e.Got); got.Fingerprint() != entry.Fingerprint() {
			t.Errorf("GetCrl of the long entry: %+v, want %+v", got, entry)
		}
		deleteEntry(u, e.Key)
		if _, ok := find(enumCRLs(u), want); ok {
			t.Error("the long entry is still in the list")
		}
	})

	t.Run("empty_entry", func(t *testing.T) {
		u := root.at(t)
		n := len(enumCRLs(u))
		// An entry with no field matches every certificate: the panel asks
		// first, and nothing is added.
		off := u.log.mark()
		rec := post(u, u.admin, savePath, url.Values{"action": {"save"}}, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="confirm"`) {
			t.Fatalf("save of an empty entry: %s; want the confirmation page", brief(rec))
		}
		if got := len(enumCRLs(u)); got != n {
			t.Fatalf("EnumCrl lists %d entries before the confirmation, want %d", got, n)
		}
		f := formFromPage(t, rec.Body.String(), savePath)
		u.wantLoc(u.admin, u.multi(u.admin, savePath, f, nil), "confirm the empty entry", withNoticeKey(list, "hubcrl.added"))
		e := must(u, empty)
		if e.Got.CommonName != "" || e.Got.Organization != "" || e.Got.Unit != "" || e.Got.Country != "" || e.Got.State != "" ||
			e.Got.Local != "" || len(e.Got.Serial) != 0 || len(e.Got.DigestMD5) != 0 || len(e.Got.DigestSHA1) != 0 {
			t.Errorf("GetCrl of the empty entry: %+v", e.Got)
		}
		if !audited(u, off, "crl_added", crl.Entry{}) {
			t.Error("no crl_added audit event for the empty entry")
		}
		// It goes at once: an empty entry refuses every certificate.
		off = u.log.mark()
		deleteEntry(u, e.Key)
		if _, ok := find(enumCRLs(u), empty); ok {
			t.Error("the empty entry is still in the list")
		}
		if got := len(enumCRLs(u)); got != n {
			t.Errorf("EnumCrl lists %d entries, want %d", got, n)
		}
		if !audited(u, off, "crl_deleted", crl.Entry{}) {
			t.Error("no crl_deleted audit event for the empty entry")
		}
	})

	// shared_key pins what the panel relies on: the server gives the same key
	// to every entry without a serial number (it hashes the Serial pointer,
	// which is NULL) and acts on the first entry with that key. The panel
	// offers Edit and Delete only on the first row of a key.
	t.Run("shared_key", func(t *testing.T) {
		u := root.at(t)
		before := len(enumCRLs(u))
		const infoA, infoB, infoA2 = `Subject="CN=shared-a"`, `Subject="CN=shared-b"`, `Subject="CN=shared-a2"`
		for _, cn := range []string{"shared-a", "shared-b"} {
			f := url.Values{"action": {"save"}, "use_cn": {"1"}, "cn": {cn}}
			u.wantLoc(u.admin, post(u, u.admin, savePath, f, nil), "add "+cn, withNoticeKey(list, "hubcrl.added"))
		}
		got := enumCRLs(u)
		if len(got) != before+2 {
			t.Fatalf("EnumCrl lists %d entries, want %d", len(got), before+2)
		}
		a, okA := find(got, infoA)
		b, okB := find(got, infoB)
		if !okA || !okB {
			t.Fatalf("EnumCrl has no both entries: %v", got)
		}
		if a.Key != b.Key {
			t.Errorf("keys of two entries without a serial number: %d and %d; the server gives them the same", a.Key, b.Key)
		}
		// row is the row of the list page that shows info.
		row := func(page, info string) string {
			t.Helper()
			i := strings.Index(page, template.HTMLEscapeString(info))
			if i < 0 {
				t.Fatalf("the list does not show %q", info)
			}
			start := strings.LastIndex(page[:i], "<tr>")
			end := strings.Index(page[i:], "</tr>")
			if start < 0 || end < 0 {
				t.Fatalf("no table row around %q", info)
			}
			return page[start : i+end]
		}
		note := template.HTMLEscapeString(catalogText(t, "hubcrl.ambiguous_note"))
		page := u.get(u.admin, list)
		if r := row(page, infoA); !strings.Contains(r, "/hub/certs/crl/edit?") || !strings.Contains(r, `action="/hub/certs/crl/delete"`) {
			t.Error("the first row of the shared key has no Edit link and Delete form")
		}
		if r := row(page, infoB); strings.Contains(r, "/hub/certs/crl/edit?") || strings.Contains(r, "/hub/certs/crl/delete") || strings.Count(r, "disabled") != 2 {
			t.Errorf("the second row of the shared key is not disabled: %s", r)
		}
		if !strings.Contains(page, note) {
			t.Error("the list does not show the note on entries that share a key")
		}

		// Edit the first one through the panel: the second stays as it was.
		var edit string
		for _, h := range hrefs(page) {
			if strings.HasPrefix(h, "/hub/certs/crl/edit?") {
				if q, err := url.Parse(h); err == nil && q.Query().Get("key") == strconv.FormatUint(uint64(a.Key), 10) {
					edit = h
				}
			}
		}
		if edit == "" {
			t.Fatalf("the list has no Edit link for key %d", a.Key)
		}
		f := u.form(u.admin, edit, savePath)
		f.Set("action", "save")
		f.Set("cn", "shared-a2")
		page = u.wantLoc(u.admin, u.multi(u.admin, savePath, f, nil), "edit the first entry", withNoticeKey(list, "hubcrl.saved"))
		if !strings.Contains(page, template.HTMLEscapeString(infoA2)) || !strings.Contains(page, template.HTMLEscapeString(infoB)) ||
			strings.Contains(page, template.HTMLEscapeString(infoA)) {
			t.Error("the list does not show the edited first entry and the second one untouched")
		}
		got = enumCRLs(u)
		if _, ok := find(got, infoA); ok {
			t.Error("the first entry is still there under its old name")
		}
		if _, ok := find(got, infoA2); !ok {
			t.Error("the first entry did not get its new name")
		}
		if _, ok := find(got, infoB); !ok || len(got) != before+2 {
			t.Errorf("the second entry changed: %d entries, second there %v", len(got), ok)
		}

		// Delete the first: the second becomes the first, with its buttons.
		a2 := must(u, infoA2)
		deleteEntry(u, a2.Key)
		got = enumCRLs(u)
		if _, ok := find(got, infoA2); ok || len(got) != before+1 {
			t.Errorf("after the deletion: %d entries, deleted one there %v; want %d without it", len(got), ok, before+1)
		}
		page = u.get(u.admin, list)
		if r := row(page, infoB); !strings.Contains(r, "/hub/certs/crl/edit?") || !strings.Contains(r, `action="/hub/certs/crl/delete"`) {
			t.Error("the remaining entry has no Edit and Delete after the first one is gone")
		}
		if strings.Contains(page, note) {
			t.Error("the list still shows the note on shared keys with no key shared")
		}
		deleteEntry(u, must(u, infoB).Key)
		if got := len(enumCRLs(u)); got != before {
			t.Errorf("EnumCrl lists %d entries at the end, want %d", got, before)
		}
	})

	t.Run("hub_admin_blocked", func(t *testing.T) {
		u := root.at(t)
		u.wantLoc(u.hubAdmin, u.hubAdmin.loginHub(usersHub, usersHubPwd), "sign in", "/hub/status?hub="+usersHub)
		u.setAdminOpts(map[string]uint32{"no_change_crl_list": 1})
		before := enumCRLs(u)
		if len(before) != 1 {
			t.Fatalf("EnumCrl lists %d entries, want only the certificate entry", len(before))
		}
		target := before[0]

		// The list stays readable, and says what blocks the changes.
		blocked := template.HTMLEscapeString(catalogText(t, "hub.blocked_by", "no_change_crl_list"))
		if page := u.get(u.hubAdmin, list); !strings.Contains(page, blocked) || !strings.Contains(page, template.HTMLEscapeString(target.Info)) {
			t.Error("the list does not show the entry and say it is blocked by no_change_crl_list")
		}
		if rec := u.hubAdmin.do("GET", hubPath("/hub/certs/crl/new", usersHub), nil); rec.Code != http.StatusForbidden {
			t.Errorf("the form to add, as the Virtual Hub Administrator: %s; want 403", brief(rec))
		}
		off := u.log.mark()
		// The tokens the list would have given, had it had the buttons.
		token := crlDeleteRe.FindStringSubmatch(u.admin.do("GET", list, nil).Body.String())
		if token == nil {
			t.Fatal("the list has no Delete button")
		}
		fp := certEntry.Fingerprint()
		for what, rec := range map[string]*httptest.ResponseRecorder{
			"add": post(u, u.hubAdmin, savePath, url.Values{"action": {"save"}, "use_cn": {"1"}, "cn": {"hub-admin"}}, nil),
			"edit": post(u, u.hubAdmin, savePath, url.Values{
				"action": {"save"}, "key": {strconv.FormatUint(uint64(target.Key), 10)}, "fp": {fp}, "use_cn": {"1"}, "cn": {"hub-admin"},
			}, nil),
			"delete from the list": u.hubAdmin.do("POST", deletePath, url.Values{
				"csrf": {u.hubAdmin.csrf(list)}, "hub": {usersHub}, "key": {token[1]}, "token": {token[2]},
			}),
			"delete confirmed": u.hubAdmin.do("POST", deletePath, url.Values{
				"csrf": {u.hubAdmin.csrf(list)}, "hub": {usersHub}, "key": {token[1]}, "fp": {fp}, "confirm": {"yes"},
			}),
		} {
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s by the Virtual Hub Administrator: %s; want 403", what, brief(rec))
			}
		}
		after := enumCRLs(u)
		if len(after) != 1 || after[0].Key != target.Key || after[0].Info != target.Info {
			t.Errorf("the list changed: %d entries, was 1", len(after))
		}
		for _, action := range []string{"crl_added", "crl_changed", "crl_deleted"} {
			for _, l := range u.log.since(t, off) {
				if l["msg"] == "audit" && l["action"] == action && l["result"] == "ok" {
					t.Errorf("an ok %s audit event after the refused writes", action)
				}
			}
		}

		// The server refuses the Virtual Hub Administrator too, whatever the
		// panel does, and still lets it read.
		hubCred := rpc.Credential{Username: usersHub, Password: usersHubPwd}
		if _, err := u.api.EnumCrl(u.ctx(), hubCred, rpcapi.EnumCrl{HubName: usersHub}); err != nil {
			t.Errorf("EnumCrl as the Virtual Hub Administrator: %v", err)
		}
		if _, err := u.api.AddCrl(u.ctx(), hubCred, crl.Entry{CN: "hub-admin"}.API(usersHub, 0)); apiCode(err) != 52 {
			t.Errorf("AddCrl as the Virtual Hub Administrator: %v; want error 52", err)
		}
		if got := len(enumCRLs(u)); got != 1 {
			t.Errorf("EnumCrl lists %d entries after the refused AddCrl, want 1", got)
		}
	})
}
