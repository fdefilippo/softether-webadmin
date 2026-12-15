// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"html"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/crl"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// crlEnv is usersEnv with two revoked certificates: one named with markup, to
// see it escaped, and one with a serial number and an MD5. keys are theirs.
func crlEnv(t *testing.T) (e *env, server, hub *browser, keys []uint32) {
	t.Helper()
	e, server, hub = usersEnv(t)
	k1 := e.fake.AddCRL("HQ", rpcapi.Crl{HubName: "HQ", CommonName: "<b>Mallory</b>", Organization: "Evil & Co"})
	k2 := e.fake.AddCRL("HQ", rpcapi.Crl{HubName: "HQ", CommonName: "Trudy", Serial: []byte{0x0a, 0x0b}})
	if k1 == 0 || k2 == 0 {
		t.Fatal("AddCRL: no key")
	}
	return e, server, hub, []uint32{k1, k2}
}

func TestCRLInfoToken(t *testing.T) {
	sum := sha256.Sum256([]byte("Subject=\"CN=a\""))
	if got, want := crlInfoToken("Subject=\"CN=a\""), hex.EncodeToString(sum[:]); got != want {
		t.Errorf("crlInfoToken = %s, want %s", got, want)
	}
	if got := crlInfoToken(""); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("crlInfoToken(\"\") = %s", got)
	}
}

func TestHubCRLList(t *testing.T) {
	e, server, hub, keys := crlEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get(certsPath(b, server, "/hub/certs/crl"))
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("hubcerts.title"), e.tr("hubcrl.add"), e.tr("hubcrl.count", 2), e.tr("hubcrl.col_summary"), e.tr("hubcrl.lead"))
			if strings.Contains(body, "<b>Mallory</b>") || !strings.Contains(body, "&lt;b&gt;Mallory&lt;/b&gt;") {
				t.Errorf("the summary is not escaped\n%s", body)
			}
			links := hrefs(body)
			if !slices.Contains(links, hubURL("/hub/certs/crl/new", "HQ")) {
				t.Errorf("no link to add in %q", links)
			}
			// One tab bar with the two tabs, the CRL one current.
			if !slices.Contains(links, hubURL("/hub/certs", "HQ")) || !slices.Contains(links, hubURL("/hub/certs/crl", "HQ")) {
				t.Errorf("tabs missing in %q", links)
			}
			if !strings.Contains(body, `<a href="/hub/certs/crl?hub=HQ" aria-current="page">`+e.tr("hubcerts.tab_crl")) {
				t.Errorf("the revoked certificates tab is not the current one\n%s", body)
			}
			var rows []string
			for _, row := range strings.Split(body, "<tr>") {
				if strings.Contains(row, "Mallory") || strings.Contains(row, "Trudy") {
					rows = append(rows, row)
				}
			}
			if len(rows) != 2 {
				t.Fatalf("%d rows for the entries\n%s", len(rows), body)
			}
			infos := map[uint32]string{keys[0]: `Subject="CN=<b>Mallory</b>, O=Evil & Co"`, keys[1]: `Subject="CN=Trudy", Serial="0A 0B"`}
			for i, key := range keys {
				row := rows[i]
				token := crlInfoToken(infos[key])
				ks := strconv.FormatUint(uint64(key), 10)
				edit := "/hub/certs/crl/edit?" + url.Values{"hub": {"HQ"}, "key": {ks}, "token": {token}}.Encode()
				if !slices.Contains(hrefs(row), edit) {
					t.Errorf("row %d: no link %s in %q", i, edit, hrefs(row))
				}
				wantRow := []string{
					`action="/hub/certs/crl/delete"`, `name="csrf"`, `name="hub" value="HQ"`,
					`name="key" value="` + ks + `"`, `name="token" value="` + token + `"`,
					e.tr("hubcrl.edit"), e.tr("hubcrl.delete"),
				}
				for _, w := range wantRow {
					if !strings.Contains(row, w) {
						t.Errorf("row %d lacks %q\n%s", i, w, row)
					}
				}
				if strings.Contains(row, " disabled") {
					t.Errorf("row %d has disabled buttons\n%s", i, row)
				}
			}
			if strings.Contains(body, "!hubcrl.") || strings.Contains(body, "!hubcerts.") {
				t.Error("a catalog key is missing")
			}
		})
	}
	t.Run("ca tab has the tab bar", func(t *testing.T) {
		body := server.get(certsHQ).Body.String()
		links := hrefs(body)
		if !slices.Contains(links, hubURL("/hub/certs", "HQ")) || !slices.Contains(links, hubURL("/hub/certs/crl", "HQ")) {
			t.Errorf("tabs missing in %q", links)
		}
		if !strings.Contains(body, `<a href="/hub/certs?hub=HQ" aria-current="page">`+e.tr("hubcerts.tab_ca")) {
			t.Errorf("the CA tab is not the current one\n%s", body)
		}
	})
	t.Run("menu entry", func(t *testing.T) {
		body := server.get("/hub/certs/crl?hub=HQ").Body.String()
		if !strings.Contains(body, `href="/hub/certs?hub=HQ"`) {
			t.Errorf("no menu entry\n%s", body)
		}
	})
	t.Run("empty", func(t *testing.T) {
		e, server, hub := usersEnv(t)
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			r := b.get(certsPath(b, server, "/hub/certs/crl"))
			if r.Code != http.StatusOK {
				t.Fatalf("%s: code %d", name, r.Code)
			}
			wantBody(t, r, e.tr("hubcrl.empty"), e.tr("hubcrl.count", 0), e.tr("hubcrl.add"))
		}
	})
	t.Run("notice", func(t *testing.T) {
		// hubCRLNotices has no keys yet: nothing outside it is shown.
		if body := server.get(withNotice("/hub/certs/crl?hub=HQ", "hubcerts.gone")).Body.String(); strings.Contains(body, `class="alert`) {
			t.Error("a key outside the list was shown as a notice")
		}
	})
	t.Run("unknown hub", func(t *testing.T) {
		if r := server.get("/hub/certs/crl?hub=NOPE"); r.Code == http.StatusOK {
			t.Errorf("code %d for a Hub that is not there", r.Code)
		}
	})
}

func TestHubCRLHubAdmin(t *testing.T) {
	e, server, hub, _ := crlEnv(t)
	t.Run("sees the list", func(t *testing.T) {
		r := hub.get("/hub/certs/crl")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, "Trudy", e.tr("hubcrl.count", 2))
		if body := r.Body.String(); strings.Contains(body, " disabled") || strings.Contains(body, e.tr("hub.blocked_by", noChangeCRLList)) {
			t.Errorf("buttons disabled or explanation shown without the option\n%s", body)
		}
	})
	e.fake.AddHubAdminOptionRaw("HQ", noChangeCRLList, 1)
	why := e.tr("hub.blocked_by", noChangeCRLList)
	t.Run("blocked", func(t *testing.T) {
		r := hub.get("/hub/certs/crl")
		if r.Code != http.StatusOK {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, "Trudy", why)
		body := r.Body.String()
		if n := strings.Count(body, `<button class="btn primary" id="crl-new" disabled aria-describedby="certs-why">`); n != 1 {
			t.Errorf("%d disabled Add buttons, want 1\n%s", n, body)
		}
		if n := strings.Count(body, `<button class="btn link sm" type="button" disabled aria-describedby="certs-why">`); n != 2 {
			t.Errorf("%d disabled Edit buttons, want 2\n%s", n, body)
		}
		if n := strings.Count(body, `<button class="btn link danger-text sm" type="button" disabled aria-describedby="certs-why">`); n != 2 {
			t.Errorf("%d disabled Delete buttons, want 2\n%s", n, body)
		}
		for _, l := range hrefs(body) {
			if strings.HasPrefix(l, "/hub/certs/crl/") {
				t.Errorf("link %s while the list is closed", l)
			}
		}
		if strings.Contains(body, `action="/hub/certs/crl/delete"`) && strings.Contains(body, `<button class="btn link danger-text sm">`) {
			t.Errorf("an enabled Delete button\n%s", body)
		}
		if !strings.Contains(body, `id="certs-why"`) {
			t.Error("no element for aria-describedby")
		}
	})
	t.Run("server administrator is not kept", func(t *testing.T) {
		body := server.get("/hub/certs/crl?hub=HQ").Body.String()
		if strings.Contains(body, why) || strings.Contains(body, " disabled") {
			t.Errorf("the explanation or a disabled button shown to the server administrator\n%s", body)
		}
		if !slices.Contains(hrefs(body), hubURL("/hub/certs/crl/new", "HQ")) {
			t.Error("no link to add")
		}
	})
}

// crlListURL is the list of the revoked certificates of HQ.
const crlListURL = "/hub/certs/crl?hub=HQ"

// crlSaveRequest is the request of the form of an entry: the fields kv, and
// the file "cert" (an empty part when file is nil, as a browser sends it).
func crlSaveRequest(b *browser, file []byte, kv ...string) *http.Request {
	b.e.t.Helper()
	fields := map[string]string{"csrf": b.sessionCSRF(), "hub": "HQ"}
	for i := 0; i < len(kv); i += 2 {
		fields[kv[i]] = kv[i+1]
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	p, _ := mw.CreateFormFile("cert", "c.pem")
	_, _ = p.Write(file)
	_ = mw.Close()
	r := httptest.NewRequest("POST", "https://web.test/hub/certs/crl/save", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	return r
}

// crlSave posts the form of an entry as action=save with the fields kv.
func crlSave(b *browser, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, crlSaveRequest(b, nil, append([]string{"action", "save"}, kv...)...))
	return rec
}

// crlLoad posts the form of an entry as action=load with the file and the
// fields kv.
func crlLoad(b *browser, file []byte, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, crlSaveRequest(b, file, append([]string{"action", "load"}, kv...)...))
	return rec
}

// jsonText is s as it appears in the audit log: JSON-escaped, no quotes.
func jsonText(s string) string {
	out, _ := json.Marshal(s)
	return string(out[1 : len(out)-1])
}

func TestHubCRLAdd(t *testing.T) {
	md5hex := "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff"
	sha1hex := "01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14"
	for _, tc := range []struct {
		name string
		kv   []string
		want rpcapi.Crl
	}{
		{"name", []string{"use_cn", "1", "cn", "  mario  "}, rpcapi.Crl{CommonName: "mario"}},
		{"every name", []string{"use_cn", "1", "cn", "a", "use_o", "1", "o", "b", "use_ou", "1", "ou", "c", "use_c", "1", "c", "IT", "use_st", "1", "st", "TO", "use_l", "1", "l", "Torino"},
			rpcapi.Crl{CommonName: "a", Organization: "b", Unit: "c", Country: "IT", State: "TO", Local: "Torino"}},
		{"serial", []string{"use_serial", "1", "serial", "00 01 a3"}, rpcapi.Crl{Serial: []byte{1, 0xA3}}},
		{"md5", []string{"use_md5", "1", "md5", md5hex}, rpcapi.Crl{DigestMD5: []byte{0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}}},
		{"sha1", []string{"use_sha1", "1", "sha1", sha1hex}, rpcapi.Crl{DigestSHA1: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}}},
		// The server cuts the text it lists (the serial number to 127
		// characters, the whole to 511): the addition is still seen.
		{"longest", []string{"use_cn", "1", "cn", strings.Repeat("a", 255), "use_o", "1", "o", strings.Repeat("b", 255),
			"use_ou", "1", "ou", strings.Repeat("c", 255), "use_serial", "1", "serial", strings.Repeat("ab ", 64)},
			rpcapi.Crl{CommonName: strings.Repeat("a", 255), Organization: strings.Repeat("b", 255), Unit: strings.Repeat("c", 255),
				Serial: bytes.Repeat([]byte{0xAB}, 64)}},
	} {
		for _, who := range []string{"server", "hub"} {
			t.Run(tc.name+"/"+who, func(t *testing.T) {
				e, server, hub := usersEnv(t)
				b := map[string]*browser{"server": server, "hub": hub}[who]
				r := crlSave(b, tc.kv...)
				wantRedirect(t, r, withNotice(crlListURL, "hubcrl.added"))
				got := e.fake.CRLs("HQ")
				want := crl.FromAPI(tc.want)
				if len(got) != 1 || crl.FromAPI(got[0]).Fingerprint() != want.Fingerprint() {
					t.Fatalf("the Hub has %+v, want %+v", got, tc.want)
				}
				page := b.get(r.Header().Get("Location"))
				wantBody(t, page, e.tr("hubcrl.added"), html.EscapeString(want.Summary()))
				wantAudit(t, e, `"action":"crl_added"`, `"hub":"HQ"`, `"object":"`+jsonText(want.Summary())+`"`,
					`"detail":"`+want.Fingerprint()+`"`, `"method":"AddCrl"`, `"result":"ok"`)
			})
		}
	}
}

func TestHubCRLAddInvalid(t *testing.T) {
	e, server, _ := usersEnv(t)
	long := strings.Repeat("x", 256)
	for _, tc := range []struct {
		field, use, value, key string
		args                   []any
	}{
		{"serial", "use_serial", "12X4", "hubcrl.bad_hex", nil},
		{"serial", "use_serial", "123", "hubcrl.bad_hex", nil},
		{"serial", "use_serial", ":,-", "hubcrl.required", nil},
		{"serial", "use_serial", strings.Repeat("ab ", 65), "hubcrl.too_long", nil},
		{"md5", "use_md5", "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee", "hubcrl.bad_length", []any{16}},
		{"sha1", "use_sha1", "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff", "hubcrl.bad_length", []any{20}},
		{"md5", "use_md5", "zz", "hubcrl.bad_hex", nil},
		{"cn", "use_cn", "  ", "hubcrl.required", nil},
		{"o", "use_o", "", "hubcrl.required", nil},
		{"cn", "use_cn", long, "hubcrl.too_long", nil},
		{"l", "use_l", "a\x01b", "hubuser.text_bad", nil},
	} {
		t.Run(tc.field+"="+tc.value, func(t *testing.T) {
			r := crlSave(server, tc.use, "1", tc.field, tc.value, "use_ou", "1", "ou", "Reparto")
			if r.Code != http.StatusBadRequest {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			msg := html.EscapeString(e.tr(tc.key, tc.args...))
			if !strings.Contains(body, `<span class="err" id="`+tc.field+`-e">`+msg+`</span>`) {
				t.Errorf("no error %q under %s\n%s", msg, tc.field, body)
			}
			if !strings.Contains(body, `id="`+tc.field+`" name="`+tc.field+`" value="`+html.EscapeString(tc.value)+`"`) {
				t.Errorf("the value of %s is not written back\n%s", tc.field, body)
			}
			if !strings.Contains(body, `value="Reparto"`) || strings.Count(body, `class="err"`) != 1 {
				t.Errorf("the other fields, or the errors, are not right\n%s", body)
			}
			if e.fake.MethodCount("AddCrl") != 0 {
				t.Error("AddCrl was called")
			}
		})
	}
	// Every error at once, each under its field.
	r := crlSave(server, "use_cn", "1", "cn", " ", "use_serial", "1", "serial", "12X4", "use_md5", "1", "md5", "00", "use_sha1", "1", "sha1", "")
	if n := strings.Count(r.Body.String(), `class="err"`); r.Code != http.StatusBadRequest || n != 4 {
		t.Errorf("code %d, %d errors, want 400 and 4\n%s", r.Code, n, r.Body.String())
	}
	if e.fake.MethodCount("AddCrl") != 0 || len(e.fake.CRLs("HQ")) != 0 {
		t.Error("an entry was added")
	}
}

func TestHubCRLAddUncheckedIgnored(t *testing.T) {
	e, server, _ := usersEnv(t)
	// Text in a field with its box unchecked is not part of the entry, and a
	// wrong one is no error.
	wantRedirect(t, crlSave(server, "cn", "Mallory", "serial", "12X4", "use_o", "1", "o", "Evil"), withNotice(crlListURL, "hubcrl.added"))
	got := e.fake.CRLs("HQ")
	if len(got) != 1 || got[0].CommonName != "" || got[0].Organization != "Evil" || got[0].Serial != nil {
		t.Errorf("the Hub has %+v", got)
	}
	// A value of the box other than 1 does not check it.
	if r := crlSave(server, "use_cn", "on", "cn", "x", "use_o", "1", "o", "Evil2"); r.Code != http.StatusSeeOther {
		t.Fatalf("code %d", r.Code)
	}
	if got := e.fake.CRLs("HQ"); len(got) != 2 || got[1].CommonName != "" {
		t.Errorf("the Hub has %+v", got)
	}
}

func TestHubCRLAddEmpty(t *testing.T) {
	e, server, hub := usersEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			// No box checked asks first; the fields of boxes that are not
			// checked are not part of the entry and are not carried.
			added := e.fake.MethodCount("AddCrl")
			r := crlSave(b, "cn", "ignored", "use_o", "", "serial", "01")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("hubcrl.empty_warning"), e.tr("hubcrl.empty_head"), `class="btn danger"`, `action="/hub/certs/crl/save"`, `name="confirm" value="yes"`, `name="action" value="save"`, `name="hub" value="HQ"`)
			if strings.Contains(body, `name="cn"`) || strings.Contains(body, `name="serial"`) {
				t.Errorf("the fields of boxes that are not checked are carried\n%s", body)
			}
			if !strings.Contains(body, `enctype="multipart/form-data"`) {
				t.Error("the confirmation does not post multipart, the form of this route")
			}
			if e.fake.MethodCount("AddCrl") != added {
				t.Fatal("AddCrl was called before the confirmation")
			}
			// The confirmation sends the form with confirm=yes.
			c := crlSave(b, "confirm", "yes")
			wantRedirect(t, c, withNotice(crlListURL, "hubcrl.added"))
			if n := e.fake.MethodCount("AddCrl"); n != added+1 {
				t.Errorf("AddCrl called %d times by the confirmation, want 1", n-added)
			}
		})
	}
	got := e.fake.CRLs("HQ")
	if len(got) != 2 || !crl.FromAPI(got[0]).Empty() {
		t.Errorf("the Hub has %+v, want two empty entries", got)
	}
	wantAudit(t, e, `"action":"crl_added"`, `"object":"Subject=\"\""`, `"result":"ok"`)
}

// TestHubCRLAddEmptyCarriesFields: the confirmation of an entry whose only
// checked field is an all-zero digest (the server reads it as absent, so the
// entry is empty) carries the checked fields, to send them again.
func TestHubCRLAddEmptyCarriesFields(t *testing.T) {
	_, server, _ := usersEnv(t)
	r := crlSave(server, "use_md5", "1", "md5", strings.Repeat("00 ", 15)+"00")
	body := r.Body.String()
	for _, w := range []string{`name="use_md5" value="1"`, `name="md5" value="` + strings.Repeat("00 ", 15) + `00"`} {
		if !strings.Contains(body, w) {
			t.Errorf("the confirmation lacks %q\n%s", w, body)
		}
	}
}

func TestHubCRLAddFull(t *testing.T) {
	e, server, _ := usersEnv(t)
	e.fake.AddCRL("HQ", rpcapi.Crl{HubName: "HQ", CommonName: "first"})
	e.fake.SetCRLLimit(1)
	// The server's limit is 4096 entries: with fewer, "not added" has no
	// reason to give.
	r := crlSave(server, "use_cn", "1", "cn", "second")
	wantRedirect(t, r, withNotice(crlListURL, "hubcrl.not_added"))
	old := crlLimit
	crlLimit = 1
	t.Cleanup(func() { crlLimit = old })
	r = crlSave(server, "use_cn", "1", "cn", "second")
	wantRedirect(t, r, withNotice(crlListURL, "hubcrl.not_added_full"))
	page := server.get(r.Header().Get("Location"))
	wantBody(t, page, e.tr("hubcrl.not_added_full"))
	if !strings.Contains(page.Body.String(), `class="alert warn"`) {
		t.Error("the notice does not warn")
	}
	if got := e.fake.CRLs("HQ"); len(got) != 1 || got[0].CommonName != "first" {
		t.Errorf("the Hub has %+v", got)
	}
	// The call went through: the audit says ok.
	if n := strings.Count(e.audit.String(), `"result":"ok"`); n < 2 {
		t.Errorf("audit\n%s", e.audit.String())
	}
	wantAudit(t, e, `"action":"crl_added"`, `"method":"AddCrl"`, `"result":"ok"`)
}

// TestHubCRLAddIdenticalEntry: the entry equal to one the list has is added
// all the same (the server does not check): the list has one more of it.
func TestHubCRLAddIdenticalEntry(t *testing.T) {
	e, server, _ := usersEnv(t)
	e.fake.AddCRL("HQ", rpcapi.Crl{HubName: "HQ", CommonName: "dup"})
	wantRedirect(t, crlSave(server, "use_cn", "1", "cn", "dup"), withNotice(crlListURL, "hubcrl.added"))
	if got := e.fake.CRLs("HQ"); len(got) != 2 {
		t.Errorf("the Hub has %d entries, want 2", len(got))
	}
}

func TestHubCRLAddUncertain(t *testing.T) {
	e, server, _ := usersEnv(t)
	e.fake.DropAfter("AddCrl")
	r := crlSave(server, "use_cn", "1", "cn", "Mallory")
	entry := crl.Entry{CN: "Mallory"}
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcrl.current_added", isolate(entry.Summary())))
	if got := e.fake.CRLs("HQ"); len(got) != 1 {
		t.Errorf("the Hub has %d entries, want 1", len(got))
	}
	if n := e.fake.MethodCount("AddCrl"); n != 1 {
		t.Errorf("AddCrl called %d times, want 1", n)
	}
	wantAudit(t, e, `"action":"crl_added"`, `"method":"AddCrl"`, `"result":"uncertain"`)
}

// TestHubCRLAddUncertainExisting: an uncertain addition that did not happen,
// of an entry the list already has. The text says that the list has no more
// of it, not that the entry is absent.
func TestHubCRLAddUncertainExisting(t *testing.T) {
	e, server, _ := usersEnv(t)
	e.fake.AddCRL("HQ", rpcapi.Crl{CommonName: "dup"})
	e.fake.DropBefore("AddCrl")
	r := crlSave(server, "use_cn", "1", "cn", "dup")
	entry := crl.Entry{CN: "dup"}
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcrl.current_not_added", isolate(entry.Summary())))
	if got := e.fake.CRLs("HQ"); len(got) != 1 {
		t.Errorf("the Hub has %d entries, want 1", len(got))
	}
	for _, absent := range []string{"is not in the list", "no longer in the list"} {
		if strings.Contains(r.Body.String(), absent) {
			t.Errorf("the text claims the entry is absent\n%s", r.Body.String())
		}
	}
}

func TestHubCRLAddRefused(t *testing.T) {
	e, server, hub := usersEnv(t)
	e.fake.RefuseAfter("AddCrl", 0, 52)
	// A Virtual Hub Administrator's refusal names the option that guards it.
	r := crlSave(hub, "use_cn", "1", "cn", "x")
	if r.Code != http.StatusForbidden {
		t.Errorf("hub administrator: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hub.denied_option", noChangeCRLList))
	e.fake.RefuseAfter("AddCrl", 0, 52)
	r = crlSave(server, "use_cn", "1", "cn", "x")
	if r.Code == http.StatusSeeOther || strings.Contains(r.Body.String(), e.tr("hubcrl.added")) {
		t.Errorf("code %d for a refused write\n%s", r.Code, r.Body.String())
	}
	if len(e.fake.CRLs("HQ")) != 0 {
		t.Error("an entry was added")
	}
	wantAudit(t, e, `"action":"crl_added"`, `"method":"AddCrl"`, `"result":"refused"`)
}

// TestHubCRLAddHubGone: the Hub is deleted between the page and the write.
func TestHubCRLAddHubGone(t *testing.T) {
	e, server, _ := usersEnv(t)
	e.fake.RefuseAfter("AddCrl", 0, errHubNotFound)
	r := crlSave(server, "use_cn", "1", "cn", "x")
	if r.Code != http.StatusNotFound {
		t.Errorf("code %d\n%s", r.Code, r.Body.String())
	}
}

// TestHubCRLAddReadFailures: the list is read before the write and after it.
func TestHubCRLAddReadFailures(t *testing.T) {
	e, server, _ := usersEnv(t)
	e.fake.RefuseOnce("EnumCrl", 52)
	r := crlSave(server, "use_cn", "1", "cn", "x")
	if r.Code == http.StatusSeeOther || e.fake.MethodCount("AddCrl") != 0 {
		t.Errorf("code %d, AddCrl %d times after a failed read", r.Code, e.fake.MethodCount("AddCrl"))
	}
	// The read after the write fails: the write went through, and the page
	// says it could not be checked.
	e.fake.RefuseAfter("EnumCrl", 1, 52)
	r = crlSave(server, "use_cn", "1", "cn", "y")
	wantRedirect(t, r, withNotice(crlListURL, "hubcrl.unverified"))
	if got := e.fake.CRLs("HQ"); len(got) != 1 {
		t.Errorf("the Hub has %d entries, want 1", len(got))
	}
	wantAudit(t, e, `"action":"crl_added"`, `"result":"ok"`)
}

// crlTestCert is the DER of a certificate with the serial number serial, a
// subject with two OUs, and no CN when cn is "".
func crlTestCert(t *testing.T, serial int64, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{CommonName: cn, Organization: []string{"ACME"}, OrganizationalUnit: []string{"Prima", "Seconda"},
			Country: []string{"IT"}, Province: []string{"TO"}, Locality: []string{"Torino"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestHubCRLLoad(t *testing.T) {
	e, server, hub := usersEnv(t)
	der := crlTestCert(t, 0x8001, "mario")
	// A PEM with a private key before and after the certificate.
	keyDER, err := x509.MarshalPKCS8PrivateKey(mustKey(t))
	if err != nil {
		t.Fatal(err)
	}
	secret := base64.StdEncoding.EncodeToString(keyDER)
	file := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), pemOf(der)...)
	file = append(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	m, s := md5.Sum(der), sha1.Sum(der)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			// The fields typed before are replaced; the key and the
			// fingerprint of an entry being changed stay.
			r := crlLoad(b, file, "use_l", "1", "l", "Oldtown", "key", "7", "fp", strings.Repeat("ab", 32))
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			for _, w := range []string{
				`name="use_cn" value="1" checked`, `name="cn" value="mario"`,
				`name="use_o" value="1" checked`, `name="o" value="ACME"`,
				`name="use_ou" value="1" checked`, `name="ou" value="Prima"`,
				`name="use_c" value="1" checked`, `name="c" value="IT"`,
				`name="use_st" value="1" checked`, `name="st" value="TO"`,
				`name="use_l" value="1" checked`, `name="l" value="Torino"`,
				`name="use_serial" value="1" checked`, `name="serial" value="80 01"`,
				`name="use_md5" value="1" checked`, `name="md5" value="` + crl.HexText(m[:]) + `"`,
				`name="use_sha1" value="1" checked`, `name="sha1" value="` + crl.HexText(s[:]) + `"`,
				`name="key" value="7"`, `name="fp" value="` + strings.Repeat("ab", 32) + `"`,
			} {
				if !strings.Contains(body, w) {
					t.Errorf("the form lacks %q\n%s", w, body)
				}
			}
			if strings.Contains(body, "Oldtown") || strings.Contains(body, "Seconda") {
				t.Error("an old value, or the second OU, is in the form")
			}
			if strings.Contains(body, secret) || strings.Contains(body, secret[:40]) || strings.Contains(e.audit.String(), secret[:40]) {
				t.Error("the private key is in the page or in the log")
			}
		})
	}
	for _, method := range []string{"AddCrl", "SetCrl", "DelCrl"} {
		if e.fake.MethodCount(method) != 0 {
			t.Errorf("%s was called", method)
		}
	}
	if strings.Contains(e.audit.String(), `"action":"crl_`) {
		t.Errorf("a load is audited\n%s", e.audit.String())
	}

	t.Run("fields the certificate lacks", func(t *testing.T) {
		bare := crlTestCert(t, 0, "")
		r := crlLoad(server, bare, "use_cn", "1", "cn", "typed")
		body := r.Body.String()
		// Serial 0 is one byte 0; no CN: unchecked and empty.
		if !strings.Contains(body, `name="serial" value="00"`) || !strings.Contains(body, `name="use_serial" value="1" checked`) {
			t.Errorf("serial 0\n%s", body)
		}
		if strings.Contains(body, `name="use_cn" value="1" checked`) || !strings.Contains(body, `name="cn" value=""`) {
			t.Errorf("the CN the certificate lacks is checked or filled\n%s", body)
		}
	})
	t.Run("no file", func(t *testing.T) {
		r := crlLoad(server, nil, "use_cn", "1", "cn", "typed", "use_serial", "1", "serial", "12X4")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		body := r.Body.String()
		wantBody(t, r, `<span class="err" id="cert-e">`+html.EscapeString(e.tr("hubcrl.no_cert"))+`</span>`, `name="cn" value="typed"`, `name="serial" value="12X4"`)
		if strings.Contains(body, `id="serial-e"`) {
			t.Error("a load validates the other fields")
		}
	})
	t.Run("unreadable file", func(t *testing.T) {
		r := crlLoad(server, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), "use_cn", "1", "cn", "typed")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %d", r.Code)
		}
		wantBody(t, r, `<span class="err" id="cert-e">`+html.EscapeString(e.tr("hubcrl.invalid_cert"))+`</span>`, `name="cn" value="typed"`)
		r = crlLoad(server, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
		wantBody(t, r, e.tr("hubcrl.no_cert"))
		if strings.Contains(r.Body.String(), secret[:40]) {
			t.Error("the private key is in the page")
		}
	})
	t.Run("too large", func(t *testing.T) {
		r := crlLoad(server, bytes.Repeat([]byte("A"), certificateFileLimit+1))
		if r.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("code %d", r.Code)
		}
	})
	t.Run("DER", func(t *testing.T) {
		r := crlLoad(server, der)
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `name="serial" value="80 01"`) {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
	})
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestHubCRLForm(t *testing.T) {
	e, server, hub := usersEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get(certsPath(b, server, "/hub/certs/crl/new"))
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, e.tr("hubcrl.new_title"), e.tr("hubcrl.f_cn"), e.tr("hubcrl.f_o"), e.tr("hubcrl.f_ou"), e.tr("hubcrl.f_c"), e.tr("hubcrl.f_st"),
				e.tr("hubcrl.f_l"), e.tr("hubcrl.f_serial"), e.tr("hubcrl.f_md5"), e.tr("hubcrl.f_sha1"), e.tr("hubcrl.hex_hint"),
				e.tr("hubcrl.load"), e.tr("hubcrl.save"), `action="/hub/certs/crl/save"`, `enctype="multipart/form-data"`,
				`name="csrf"`, `name="hub" value="HQ"`, `type="file" name="cert"`)
			if strings.Contains(body, `name="key"`) || strings.Contains(body, `name="fp"`) {
				t.Error("an addition carries a key")
			}
			if strings.Contains(body, `class="tabs"`) {
				t.Error("the form has a tab bar")
			}
			if !slices.Contains(hrefs(body), hubURL("/hub/certs/crl", "HQ")) {
				t.Errorf("no way back in %q", hrefs(body))
			}
			if n := strings.Count(body, `<input type="checkbox" id="use_`); n != 9 {
				t.Errorf("%d checkboxes, want 9", n)
			}
			// the six name fields, as the forms of the users and the CAs
			if n := strings.Count(body, `maxlength="255"`); n != 6 {
				t.Errorf("%d fields with maxlength 255, want the 6 names", n)
			}
			if n := strings.Count(body, `name="action" value="load"`); n != 1 {
				t.Errorf("%d load buttons", n)
			}
			// Enter in a field sends the first button of the form: save.
			if i, j := strings.Index(body, `name="action" value="save"`), strings.Index(body, `name="action" value="load"`); i < 0 || j < 0 || i > j {
				t.Error("the first submit button is not Save")
			}
			if strings.Contains(body, "!hubcrl.") {
				t.Error("a catalog key is missing")
			}
		})
	}
	t.Run("save with a key is not an addition", func(t *testing.T) {
		// The key is not in the list: the entry is gone, nothing is added.
		r := crlSave(server, "key", "3", "fp", strings.Repeat("ab", 32), "use_cn", "1", "cn", "x")
		wantRedirect(t, r, withNotice(crlListURL, "hubcrl.gone"))
		if e.fake.MethodCount("AddCrl") != 0 {
			t.Errorf("AddCrl %d times", e.fake.MethodCount("AddCrl"))
		}
		for _, kv := range [][]string{{"key", "x"}, {"key", "0"}, {"fp", "zz"}, {"fp", strings.Repeat("AB", 32)}} {
			if r := crlSave(server, append([]string{"use_cn", "1", "cn", "x"}, kv...)...); r.Code != http.StatusBadRequest {
				t.Errorf("%v: code %d", kv, r.Code)
			}
		}
	})
	t.Run("action", func(t *testing.T) {
		for _, a := range []string{"", "delete", "SAVE"} {
			rec := httptest.NewRecorder()
			e.srv.ServeHTTP(rec, crlSaveRequest(server, nil, "action", a, "use_cn", "1", "cn", "x"))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("action %q: code %d", a, rec.Code)
			}
		}
	})
	t.Run("other pages", func(t *testing.T) {
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, crlSaveRequest(server, nil, "action", "save", "note", "x"))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("an extra field: code %d", rec.Code)
		}
		// A request that is not multipart is refused before anything else.
		if r := server.post("/hub/certs/crl/save", url.Values{"csrf": {server.sessionCSRF()}, "hub": {"HQ"}, "action": {"save"}}); r.Code != http.StatusBadRequest {
			t.Errorf("urlencoded: code %d", r.Code)
		}
	})
	if e.fake.MethodCount("AddCrl") != 0 {
		t.Error("AddCrl was called")
	}
}

func TestHubCRLHubAdminBlocked(t *testing.T) {
	e, _, hub := usersEnv(t)
	e.fake.AddHubAdminOptionRaw("HQ", noChangeCRLList, 1)
	why := e.tr("hub.denied_option", noChangeCRLList)
	for _, r := range []*httptest.ResponseRecorder{
		hub.get("/hub/certs/crl/new"),
		crlSave(hub, "use_cn", "1", "cn", "x"),
		crlSave(hub, "confirm", "yes"),
		crlLoad(hub, crlTestCert(t, 1, "x")),
		hub.get("/hub/certs/crl/edit?hub=HQ&key=1&token=" + crlInfoToken("x")),
		crlSave(hub, "key", "1", "fp", crlInfoToken("x"), "use_cn", "1", "cn", "x"),
		crlDelete(hub, "1", "token", crlInfoToken("x")),
		crlDelete(hub, "1", "fp", crlInfoToken("x"), "confirm", "yes"),
	} {
		if r.Code != http.StatusForbidden {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, why)
	}
	for _, m := range []string{"AddCrl", "SetCrl", "DelCrl", "GetCrl", "EnumCrl"} {
		if e.fake.MethodCount(m) != 0 {
			t.Errorf("%s was called", m)
		}
	}
}

func TestHubCRLSaveCSRF(t *testing.T) {
	e, server, _ := usersEnv(t)
	for _, csrf := range []string{"", "nope"} {
		req := crlSaveRequest(server, nil, "action", "save", "use_cn", "1", "cn", "x", "csrf", csrf)
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("csrf %q: code %d", csrf, rec.Code)
		}
	}
	if e.fake.MethodCount("AddCrl") != 0 || e.fake.MethodCount("EnumCrl") != 0 {
		t.Error("the server was called")
	}
}

// crlDelete posts the form of a deletion of the entry of key (a decimal text)
// for the Hub HQ, with the fields kv.
func crlDelete(b *browser, key string, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "key": {key}}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return b.post("/hub/certs/crl/delete", v)
}

// crlButtons are the Modifica link of the list and the token of the Elimina
// form of the entry of key, as the list draws them.
func crlButtons(t *testing.T, b, server *browser, key uint32) (edit, token string) {
	t.Helper()
	body := b.get(certsPath(b, server, "/hub/certs/crl")).Body.String()
	ks := strconv.FormatUint(uint64(key), 10)
	for _, h := range hrefs(body) {
		if u, err := url.Parse(h); err == nil && u.Path == "/hub/certs/crl/edit" && u.Query().Get("key") == ks {
			edit, token = h, u.Query().Get("token")
		}
	}
	if edit == "" {
		t.Fatalf("no edit link for key %d\n%s", key, body)
	}
	return edit, token
}

// crlElsewhere deletes the entry of key as another administrator would, not
// through the panel.
func crlElsewhere(t *testing.T, e *env, b *browser, key uint32) {
	t.Helper()
	if _, err := e.srv.d.API.DelCrl(context.Background(), b.session().Cred, rpcapi.Crl{HubName: "HQ", Key: key}); err != nil {
		t.Fatal(err)
	}
}

func ks(k uint32) string { return strconv.FormatUint(uint64(k), 10) }

func TestHubCRLEdit(t *testing.T) {
	for name := range map[string]bool{"server": true, "hub": true} {
		t.Run(name, func(t *testing.T) {
			e, server, hub, keys := crlEnv(t)
			b := map[string]*browser{"server": server, "hub": hub}[name]
			edit, _ := crlButtons(t, b, server, keys[1])
			r := b.get(edit)
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			old := crl.FromAPI(e.fake.CRLs("HQ")[1])
			wantBody(t, r, e.tr("hubcrl.edit_title"), e.tr("hubcrl.back"),
				`name="key" value="`+ks(keys[1])+`"`, `name="fp" value="`+old.Fingerprint()+`"`,
				`name="cn" value="Trudy"`, `name="serial" value="0A 0B"`, `action="/hub/certs/crl/save"`)
			body := r.Body.String()
			if !regexp.MustCompile(`name="use_cn" value="1" checked`).MatchString(body) || !regexp.MustCompile(`name="use_serial" value="1" checked`).MatchString(body) ||
				strings.Contains(body, `name="use_o" value="1" checked`) {
				t.Errorf("the boxes are not those of the entry\n%s", body)
			}
			if strings.Contains(body, `aria-current="page"`) && strings.Contains(body, e.tr("hubcerts.tab_ca")) {
				t.Error("the form has the tab bar")
			}
			if !slices.Contains(hrefs(body), hubURL("/hub/certs/crl", "HQ")) {
				t.Errorf("no link back to the list in %q", hrefs(body))
			}
			// Save: the entry is replaced by one with another key.
			newer := crl.Entry{CN: "Trudy", Serial: []byte{0x0a, 0x0c}}
			r = crlSave(b, "key", ks(keys[1]), "fp", old.Fingerprint(), "use_cn", "1", "cn", "Trudy", "use_serial", "1", "serial", "0A 0C")
			wantRedirect(t, r, withNotice(crlListURL, "hubcrl.saved"))
			wantBody(t, b.get(r.Header().Get("Location")), e.tr("hubcrl.saved"), html.EscapeString(newer.Summary()))
			got := e.fake.CRLs("HQ")
			if len(got) != 2 || crl.FromAPI(got[0]).CN != "<b>Mallory</b>" || crl.FromAPI(got[1]).Fingerprint() != newer.Fingerprint() {
				t.Fatalf("the Hub has %+v", got)
			}
			if k := e.fake.CRLKeys("HQ"); k[0] != keys[0] || k[1] == keys[1] {
				t.Errorf("keys %v after the change of key %d", k, keys[1])
			}
			wantAudit(t, e, `"action":"crl_changed"`, `"hub":"HQ"`, `"object":"`+jsonText(newer.Summary())+`"`,
				`"detail":"`+newer.Fingerprint()+`"`, `"method":"SetCrl"`, `"result":"ok"`)
			if e.fake.MethodCount("SetCrl") != 1 {
				t.Errorf("SetCrl called %d times", e.fake.MethodCount("SetCrl"))
			}
		})
	}
}

// TestHubCRLEditKeyReused: the entry the form shows is deleted and another
// one takes its key. Nothing is written to the wrong entry, with the link of
// the list and with the form.
func TestHubCRLEditKeyReused(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	edit, _ := crlButtons(t, server, server, keys[0])
	form := server.get(edit)
	fp := crl.FromAPI(e.fake.CRLs("HQ")[0]).Fingerprint()
	if !strings.Contains(form.Body.String(), `name="fp" value="`+fp+`"`) {
		t.Fatalf("no form\n%s", form.Body.String())
	}
	crlElsewhere(t, e, server, keys[0])
	if k := e.fake.AddCRL("HQ", rpcapi.Crl{HubName: "HQ", CommonName: "Bystander"}); k != keys[0] {
		t.Fatalf("the new entry has key %d, want the old one %d", k, keys[0])
	}
	t.Run("link", func(t *testing.T) {
		wantRedirect(t, server.get(edit), withNotice(crlListURL, "hubcrl.changed"))
		// opening the form writes nothing: the log says so
		if !e.auditHas(`"msg":"CRL entry changed since the list was read"`) || e.auditHas("CRL entry not written") || e.auditHas(`"method":"SetCrl"`) {
			t.Errorf("the log of the link\n%s", e.audit.String())
		}
	})
	t.Run("form", func(t *testing.T) {
		r := crlSave(server, "key", ks(keys[0]), "fp", fp, "use_cn", "1", "cn", "Hijacked")
		wantRedirect(t, r, withNotice(crlListURL, "hubcrl.changed"))
		if !e.auditHas(`"msg":"CRL entry not written: the key is now another entry's"`) || !e.auditHas(`"method":"SetCrl"`) {
			t.Errorf("the log of the save\n%s", e.audit.String())
		}
		wantBody(t, server.get(r.Header().Get("Location")), e.tr("hubcrl.changed"))
	})
	if n := e.fake.MethodCount("SetCrl"); n != 0 {
		t.Errorf("SetCrl called %d times", n)
	}
	got := e.fake.CRLs("HQ")
	if len(got) != 2 || got[1].CommonName != "Bystander" && got[0].CommonName != "Bystander" {
		t.Errorf("the Hub has %+v", got)
	}
	for _, c := range got {
		if c.CommonName == "Hijacked" {
			t.Errorf("the other entry was changed: %+v", got)
		}
	}
	if !strings.Contains(e.audit.String(), `"key":`+ks(keys[0])) || strings.Contains(e.audit.String(), "Bystander") || strings.Contains(e.audit.String(), "Hijacked") {
		t.Errorf("the log of the refusal\n%s", e.audit.String())
	}
	if strings.Contains(e.audit.String(), `"action":"crl_changed"`) {
		t.Error("an audit entry for a write that did not happen")
	}
}

func TestHubCRLEditGone(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	edit, _ := crlButtons(t, server, server, keys[0])
	fp := crl.FromAPI(e.fake.CRLs("HQ")[0]).Fingerprint()
	t.Run("link", func(t *testing.T) {
		crlElsewhere(t, e, server, keys[0])
		r := server.get(edit)
		wantRedirect(t, r, withNotice(crlListURL, "hubcrl.gone"))
		wantBody(t, server.get(r.Header().Get("Location")), e.tr("hubcrl.gone"))
	})
	t.Run("form", func(t *testing.T) {
		r := crlSave(server, "key", ks(keys[0]), "fp", fp, "use_cn", "1", "cn", "x")
		wantRedirect(t, r, withNotice(crlListURL, "hubcrl.gone"))
	})
	t.Run("gone between the list and GetCrl", func(t *testing.T) {
		edit, _ := crlButtons(t, server, server, keys[1])
		e.fake.RefuseOnce("GetCrl", errCRLNotFound)
		wantRedirect(t, server.get(edit), withNotice(crlListURL, "hubcrl.gone"))
	})
	t.Run("gone when SetCrl arrives", func(t *testing.T) {
		e, server, _, keys := crlEnv(t)
		fp := crl.FromAPI(e.fake.CRLs("HQ")[0]).Fingerprint()
		e.fake.RefuseAfter("SetCrl", 0, errCRLNotFound)
		r := crlSave(server, "key", ks(keys[0]), "fp", fp, "use_cn", "1", "cn", "x")
		wantRedirect(t, r, withNotice(crlListURL, "hubcrl.gone"))
	})
	if e.fake.MethodCount("SetCrl") != 0 {
		t.Error("SetCrl was called")
	}
}

// TestHubCRLEditToEmpty: an entry changed to have no field asks first.
func TestHubCRLEditToEmpty(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	fp := crl.FromAPI(e.fake.CRLs("HQ")[1]).Fingerprint()
	r := crlSave(server, "key", ks(keys[1]), "fp", fp)
	if r.Code != http.StatusOK {
		t.Fatalf("code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubcrl.empty_warning"), `name="confirm" value="yes"`, `name="key" value="`+ks(keys[1])+`"`, `name="fp" value="`+fp+`"`, `action="/hub/certs/crl/save"`)
	if e.fake.MethodCount("SetCrl") != 0 {
		t.Fatal("SetCrl was called before the confirmation")
	}
	wantRedirect(t, crlSave(server, "key", ks(keys[1]), "fp", fp, "confirm", "yes"), withNotice(crlListURL, "hubcrl.saved"))
	got := e.fake.CRLs("HQ")
	if len(got) != 2 || !crl.FromAPI(got[1]).Empty() {
		t.Errorf("the Hub has %+v", got)
	}
	wantAudit(t, e, `"action":"crl_changed"`, `"object":"Subject=\"\""`)
}

func TestHubCRLEditUncertain(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	fp := crl.FromAPI(e.fake.CRLs("HQ")[1]).Fingerprint()
	e.fake.DropAfter("SetCrl")
	r := crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "Trudy2")
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcrl.current_saved", isolate(crl.Entry{CN: "Trudy2"}.Summary())))
	if n := e.fake.MethodCount("SetCrl"); n != 1 {
		t.Errorf("SetCrl called %d times, want 1", n)
	}
	wantAudit(t, e, `"action":"crl_changed"`, `"method":"SetCrl"`, `"result":"uncertain"`)
}

func TestHubCRLEditRefusedAndReadFailures(t *testing.T) {
	e, server, hub, keys := crlEnv(t)
	fp := crl.FromAPI(e.fake.CRLs("HQ")[1]).Fingerprint()
	e.fake.RefuseAfter("SetCrl", 0, 52)
	r := crlSave(hub, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "x")
	if r.Code != http.StatusForbidden {
		t.Errorf("hub administrator: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hub.denied_option", noChangeCRLList))
	e.fake.RefuseAfter("SetCrl", 0, 52)
	r = crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "x")
	if r.Code == http.StatusSeeOther || strings.Contains(r.Body.String(), e.tr("hubcrl.saved")) {
		t.Errorf("code %d for a refused write\n%s", r.Code, r.Body.String())
	}
	wantAudit(t, e, `"action":"crl_changed"`, `"method":"SetCrl"`, `"result":"refused"`)
	// The Hub is deleted meanwhile.
	e.fake.RefuseAfter("SetCrl", 0, errHubNotFound)
	if r := crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "x"); r.Code != http.StatusNotFound {
		t.Errorf("hub gone: code %d", r.Code)
	}
	// The list before the write cannot be read: nothing is written.
	n := e.fake.MethodCount("SetCrl")
	e.fake.RefuseOnce("EnumCrl", 52)
	r = crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "x")
	if r.Code == http.StatusSeeOther || e.fake.MethodCount("SetCrl") != n {
		t.Errorf("code %d, SetCrl %d times after a failed read", r.Code, e.fake.MethodCount("SetCrl")-n)
	}
	// The list after the write cannot be read: the write went through.
	e.fake.RefuseAfter("EnumCrl", 1, 52)
	wantRedirect(t, crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "y"), withNotice(crlListURL, "hubcrl.unverified"))
	if got := e.fake.CRLs("HQ"); len(got) != 2 || got[1].CommonName != "y" {
		t.Errorf("the Hub has %+v", got)
	}
}

func TestHubCRLEditBadForm(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	fp, key := crl.FromAPI(e.fake.CRLs("HQ")[1]).Fingerprint(), ks(keys[1])
	before := e.fake.Requests()
	for name, kv := range map[string][]string{
		"key without fp":   {"key", key},
		"fp without key":   {"fp", fp},
		"key 0":            {"key", "0", "fp", fp},
		"key not a number": {"key", "x", "fp", fp},
		"key too large":    {"key", "4294967296", "fp", fp},
		"fp not hex":       {"key", key, "fp", strings.Repeat("g", 64)},
		"fp uppercase":     {"key", key, "fp", strings.ToUpper(fp)},
		"fp too short":     {"key", key, "fp", fp[:63]},
	} {
		if r := crlSave(server, append([]string{"use_cn", "1", "cn", "x"}, kv...)...); r.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d", name, r.Code)
		}
	}
	for name, q := range map[string]string{
		"no key":        "token=" + fp,
		"key 0":         "key=0&token=" + fp,
		"key not num":   "key=x&token=" + fp,
		"two keys":      "key=" + key + "&key=" + key + "&token=" + fp,
		"no token":      "key=" + key,
		"token not hex": "key=" + key + "&token=" + strings.Repeat("g", 64),
		"token upper":   "key=" + key + "&token=" + strings.ToUpper(fp),
		"token short":   "key=" + key + "&token=" + fp[:63],
		"two tokens":    "key=" + key + "&token=" + fp + "&token=" + fp,
	} {
		if r := server.get("/hub/certs/crl/edit?hub=HQ&" + q); r.Code != http.StatusBadRequest {
			t.Errorf("GET %s: code %d", name, r.Code)
		}
	}
	// A key or a fingerprint twice, as a part of the multipart form that a
	// browser never sends: the middleware refuses it.
	for name, kv := range map[string][][2]string{
		"two keys": {{"key", key}, {"key", key}, {"fp", fp}},
		"two fps":  {{"key", key}, {"fp", fp}, {"fp", fp}},
	} {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for _, f := range append([][2]string{{"csrf", server.sessionCSRF()}, {"hub", "HQ"}, {"action", "save"}, {"use_cn", "1"}, {"cn", "x"}}, kv...) {
			_ = mw.WriteField(f[0], f[1])
		}
		_ = mw.Close()
		req := httptest.NewRequest("POST", "https://web.test/hub/certs/crl/save", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		for n, v := range server.cookies {
			req.AddCookie(&http.Cookie{Name: n, Value: v})
		}
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d", name, rec.Code)
		}
	}
	// The form parser refuses a repeated value by itself.
	for name, form := range map[string]url.Values{
		"two keys": {"key": {key, key}, "fp": {fp}},
		"two fps":  {"key": {key}, "fp": {fp, fp}},
	} {
		req := httptest.NewRequest("POST", "/hub/certs/crl/save", nil)
		req.PostForm = form
		if _, errs := parseCRLForm(req); errs["key"] == "" && errs["fp"] == "" {
			t.Errorf("%s: parseCRLForm accepts it", name)
		}
	}
	if n := e.fake.Requests() - before; n != 0 {
		t.Errorf("%d requests to the server", n)
	}
	for _, m := range []string{"GetCrl", "SetCrl", "AddCrl"} {
		if e.fake.MethodCount(m) != 0 {
			t.Errorf("%s was called", m)
		}
	}
}

func TestHubCRLDelete(t *testing.T) {
	for _, who := range []string{"server", "hub"} {
		t.Run(who, func(t *testing.T) {
			e, server, hub, keys := crlEnv(t)
			b := map[string]*browser{"server": server, "hub": hub}[who]
			_, token := crlButtons(t, b, server, keys[1])
			entry := crl.FromAPI(e.fake.CRLs("HQ")[1])
			r := crlDelete(b, ks(keys[1]), "token", token)
			if r.Code != http.StatusOK {
				t.Fatalf("confirmation: code %d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, e.tr("hubcrl.delete_head", isolate(entry.Summary())), e.tr("hubcrl.delete_body"),
				`action="/hub/certs/crl/delete"`, `name="key" value="`+ks(keys[1])+`"`, `name="fp" value="`+entry.Fingerprint()+`"`, `name="hub" value="HQ"`, `name="confirm" value="yes"`, `class="btn danger"`)
			if strings.Contains(r.Body.String(), `name="token"`) {
				t.Error("the confirmation carries the token")
			}
			if e.fake.MethodCount("DelCrl") != 0 || len(e.fake.CRLs("HQ")) != 2 {
				t.Fatal("deleted without the confirmation")
			}
			wantRedirect(t, crlDelete(b, ks(keys[1]), "fp", entry.Fingerprint(), "confirm", "yes"), withNotice(crlListURL, "hubcrl.deleted"))
			if got := e.fake.CRLs("HQ"); len(got) != 1 || got[0].CommonName != "<b>Mallory</b>" {
				t.Errorf("the Hub has %+v", got)
			}
			wantBody(t, b.get(withNotice(certsPath(b, server, "/hub/certs/crl"), "hubcrl.deleted")), e.tr("hubcrl.deleted"))
			wantAudit(t, e, `"action":"crl_deleted"`, `"hub":"HQ"`, `"object":"`+jsonText(entry.Summary())+`"`, `"detail":"`+entry.Fingerprint()+`"`, `"method":"DelCrl"`, `"result":"ok"`)
		})
	}
	t.Run("two identical entries", func(t *testing.T) {
		// Without a serial number the two share the key: the first one is
		// deleted, and the other one stays.
		e, server, _ := usersEnv(t)
		k := e.fake.AddCRL("HQ", rpcapi.Crl{HubName: "HQ", CommonName: "dup"})
		e.fake.AddCRL("HQ", rpcapi.Crl{HubName: "HQ", CommonName: "dup"})
		_, token := crlButtons(t, server, server, k)
		fp := crl.Entry{CN: "dup"}.Fingerprint()
		if r := crlDelete(server, ks(k), "token", token); r.Code != http.StatusOK {
			t.Fatalf("code %d", r.Code)
		}
		wantRedirect(t, crlDelete(server, ks(k), "fp", fp, "confirm", "yes"), withNotice(crlListURL, "hubcrl.deleted"))
		if got := e.fake.CRLs("HQ"); len(got) != 1 || got[0].CommonName != "dup" {
			t.Errorf("the Hub has %+v, want one dup", got)
		}
		if e.fake.MethodCount("DelCrl") != 1 {
			t.Errorf("DelCrl called %d times", e.fake.MethodCount("DelCrl"))
		}
	})
	t.Run("the outcome is read again", func(t *testing.T) {
		e, server, _, keys := crlEnv(t)
		fp := crl.FromAPI(e.fake.CRLs("HQ")[0]).Fingerprint()
		// The list before the deletion cannot be read: nothing is deleted.
		e.fake.RefuseOnce("EnumCrl", 52)
		if r := crlDelete(server, ks(keys[0]), "fp", fp, "confirm", "yes"); r.Code == http.StatusSeeOther || e.fake.MethodCount("DelCrl") != 0 {
			t.Fatalf("code %d, DelCrl %d times after a failed read", r.Code, e.fake.MethodCount("DelCrl"))
		}
		e.fake.RefuseAfter("EnumCrl", 1, 52) // the read after the deletion
		wantRedirect(t, crlDelete(server, ks(keys[0]), "fp", fp, "confirm", "yes"), withNotice(crlListURL, "hubcrl.unverified"))
		wantAudit(t, e, `"action":"crl_deleted"`, `"result":"ok"`)
		if len(e.fake.CRLs("HQ")) != 1 {
			t.Error("not deleted")
		}
	})
	t.Run("the server keeps the entry", func(t *testing.T) {
		// A server that answers OK and leaves the entry (a reply the real
		// one does not give, but the page does not trust).
		e, server, _, keys := crlEnv(t)
		fp := crl.FromAPI(e.fake.CRLs("HQ")[0]).Fingerprint()
		e.fake.ReplyOnce("DelCrl", rpcapi.Crl{})
		wantRedirect(t, crlDelete(server, ks(keys[0]), "fp", fp, "confirm", "yes"), withNotice(crlListURL, "hubcrl.not_deleted"))
		wantBody(t, server.get(withNotice(crlListURL, "hubcrl.not_deleted")), e.tr("hubcrl.not_deleted"))
		if len(e.fake.CRLs("HQ")) != 2 {
			t.Error("the fake deleted the entry")
		}
	})
}

// TestHubCRLDeleteConfirmFromGetCrl: the confirmation names the entry GetCrl
// gives, the one its fingerprint is of, even when another tool replaced the
// entry between the list read and GetCrl.
func TestHubCRLDeleteConfirmFromGetCrl(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	_, token := crlButtons(t, server, server, keys[1])
	eve := rpcapi.Crl{HubName: "HQ", Key: keys[1], CommonName: "Eve", Serial: []byte{0x0a, 0x0b}}
	e.fake.ReplyOnce("GetCrl", eve)
	r := crlDelete(server, ks(keys[1]), "token", token)
	if r.Code != http.StatusOK {
		t.Fatalf("confirmation: code %d\n%s", r.Code, r.Body.String())
	}
	entry := crl.FromAPI(eve)
	wantBody(t, r, e.tr("hubcrl.delete_head", isolate(entry.ServerText())), `name="fp" value="`+entry.Fingerprint()+`"`)
	if strings.Contains(r.Body.String(), "Trudy") {
		t.Errorf("the confirmation names the entry of the list, not the one of its fingerprint\n%s", r.Body.String())
	}
}

func TestHubCRLDeleteKeyReused(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	_, token := crlButtons(t, server, server, keys[0])
	fp := crl.FromAPI(e.fake.CRLs("HQ")[0]).Fingerprint()
	crlElsewhere(t, e, server, keys[0])
	elsewhere := e.fake.MethodCount("DelCrl") // the deletion above
	if k := e.fake.AddCRL("HQ", rpcapi.Crl{HubName: "HQ", CommonName: "Bystander"}); k != keys[0] {
		t.Fatalf("the new entry has key %d, want %d", k, keys[0])
	}
	t.Run("list button", func(t *testing.T) {
		wantRedirect(t, crlDelete(server, ks(keys[0]), "token", token), withNotice(crlListURL, "hubcrl.changed"))
		if !e.auditHas(`"msg":"CRL entry changed since the list was read"`) || e.auditHas("CRL entry not written") || e.auditHas(`"method":"DelCrl"`) {
			t.Errorf("the log of the list button\n%s", e.audit.String())
		}
	})
	t.Run("confirmation", func(t *testing.T) {
		wantRedirect(t, crlDelete(server, ks(keys[0]), "fp", fp, "confirm", "yes"), withNotice(crlListURL, "hubcrl.changed"))
		if !e.auditHas(`"msg":"CRL entry not written: the key is now another entry's"`) || !e.auditHas(`"method":"DelCrl"`) {
			t.Errorf("the log of the confirmation\n%s", e.audit.String())
		}
	})
	if n := e.fake.MethodCount("DelCrl"); n != elsewhere {
		t.Errorf("DelCrl called %d times by the panel", n-elsewhere)
	}
	if got := e.fake.CRLs("HQ"); len(got) != 2 {
		t.Errorf("the Hub has %+v", got)
	}
	if !strings.Contains(e.audit.String(), `"key":`+ks(keys[0])) || strings.Contains(e.audit.String(), "Bystander") || strings.Contains(e.audit.String(), `"action":"crl_deleted"`) {
		t.Errorf("the log of the refusal\n%s", e.audit.String())
	}
}

func TestHubCRLDeleteGone(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	_, token := crlButtons(t, server, server, keys[0])
	fp := crl.FromAPI(e.fake.CRLs("HQ")[0]).Fingerprint()
	crlElsewhere(t, e, server, keys[0])
	elsewhere := e.fake.MethodCount("DelCrl") // the deletion above
	wantRedirect(t, crlDelete(server, ks(keys[0]), "token", token), withNotice(crlListURL, "hubcrl.gone"))
	wantRedirect(t, crlDelete(server, ks(keys[0]), "fp", fp, "confirm", "yes"), withNotice(crlListURL, "hubcrl.gone"))
	wantBody(t, server.get(withNotice(crlListURL, "hubcrl.gone")), e.tr("hubcrl.gone"))
	if e.fake.MethodCount("DelCrl") != elsewhere {
		t.Error("DelCrl was called by the panel")
	}
}

func TestHubCRLDeleteBadForm(t *testing.T) {
	e, server, _, keys := crlEnv(t)
	key := ks(keys[0])
	fp := crl.FromAPI(e.fake.CRLs("HQ")[0]).Fingerprint()
	csrf := server.sessionCSRF()
	before := e.fake.Requests()
	for name, v := range map[string]url.Values{
		"key 0":            {"key": {"0"}, "token": {fp}},
		"key not a number": {"key": {"x"}, "token": {fp}},
		"key too large":    {"key": {"4294967296"}, "token": {fp}},
		"no key":           {"token": {fp}},
		"two keys":         {"key": {key, key}, "token": {fp}},
		"no token, no fp":  {"key": {key}},
		"token not hex":    {"key": {key}, "token": {strings.Repeat("g", 64)}},
		"token uppercase":  {"key": {key}, "token": {strings.ToUpper(fp)}},
		"token too short":  {"key": {key}, "token": {fp[:63]}},
		"token too long":   {"key": {key}, "token": {fp + "0"}},
		"two tokens":       {"key": {key}, "token": {fp, fp}},
		"fp not hex":       {"key": {key}, "fp": {strings.Repeat("g", 64)}, "confirm": {"yes"}},
		"fp uppercase":     {"key": {key}, "fp": {strings.ToUpper(fp)}, "confirm": {"yes"}},
		"fp too short":     {"key": {key}, "fp": {fp[:63]}, "confirm": {"yes"}},
		"two fps":          {"key": {key}, "fp": {fp, fp}, "confirm": {"yes"}},
		"fp without yes":   {"key": {key}, "fp": {fp}},
		"confirm maybe":    {"key": {key}, "fp": {fp}, "confirm": {"maybe"}},
		"two confirms":     {"key": {key}, "fp": {fp}, "confirm": {"yes", "yes"}},
		"yes without fp":   {"key": {key}, "token": {fp}, "confirm": {"yes"}},
		"token and fp":     {"key": {key}, "token": {fp}, "fp": {fp}, "confirm": {"yes"}},
	} {
		v.Set("csrf", csrf)
		v.Set("hub", "HQ")
		if r := server.post("/hub/certs/crl/delete", v); r.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d", name, r.Code)
		}
	}
	if n := e.fake.Requests() - before; n != 0 {
		t.Errorf("%d requests to the server", n)
	}
	t.Run("no CSRF token", func(t *testing.T) {
		v := url.Values{"hub": {"HQ"}, "key": {key}, "fp": {fp}, "confirm": {"yes"}}
		if r := server.post("/hub/certs/crl/delete", v); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		if e.fake.MethodCount("DelCrl") != 0 {
			t.Error("deleted")
		}
	})
}

func TestHubCRLDeleteUncertainAndRefused(t *testing.T) {
	e, server, hub, keys := crlEnv(t)
	entry := crl.FromAPI(e.fake.CRLs("HQ")[0])
	e.fake.DropAfter("DelCrl")
	r := crlDelete(server, ks(keys[0]), "fp", entry.Fingerprint(), "confirm", "yes")
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcrl.current_deleted", isolate(entry.Summary())))
	if n := e.fake.MethodCount("DelCrl"); n != 1 {
		t.Errorf("DelCrl called %d times, want 1", n)
	}
	wantAudit(t, e, `"action":"crl_deleted"`, `"method":"DelCrl"`, `"result":"uncertain"`)

	other := crl.FromAPI(e.fake.CRLs("HQ")[0])
	e.fake.RefuseAfter("DelCrl", 0, 52)
	r = crlDelete(hub, ks(keys[1]), "fp", other.Fingerprint(), "confirm", "yes")
	if r.Code != http.StatusForbidden {
		t.Errorf("hub administrator: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hub.denied_option", noChangeCRLList))
	e.fake.RefuseAfter("DelCrl", 0, 52)
	r = crlDelete(server, ks(keys[1]), "fp", other.Fingerprint(), "confirm", "yes")
	if r.Code == http.StatusSeeOther || len(e.fake.CRLs("HQ")) != 1 {
		t.Errorf("code %d for a refused write", r.Code)
	}
	wantAudit(t, e, `"action":"crl_deleted"`, `"result":"refused"`)
	e.fake.RefuseAfter("DelCrl", 0, errHubNotFound)
	if r := crlDelete(server, ks(keys[1]), "fp", other.Fingerprint(), "confirm", "yes"); r.Code != http.StatusNotFound {
		t.Errorf("hub gone: code %d", r.Code)
	}
}

// crlRows are the rows of the list of the revoked certificates of HQ that b
// sees, in order.
func crlRows(t *testing.T, b, server *browser) []string {
	t.Helper()
	body := b.get(certsPath(b, server, "/hub/certs/crl")).Body.String()
	tbody := body[strings.Index(body, "<tbody>"):strings.Index(body, "</tbody>")]
	return strings.Split(tbody, "<tr>")[1:]
}

// TestHubCRLSharedKey: the entries without a serial number share a key on the
// server, which acts on the first of them (spec 3.2 and 8). Only the first row
// of a key has Edit and Delete.
func TestHubCRLSharedKey(t *testing.T) {
	// sharedEnv has two entries without a serial number between two with one.
	sharedEnv := func(t *testing.T) (e *env, server, hub *browser, keys []uint32) {
		t.Helper()
		e, server, hub = usersEnv(t)
		for _, c := range []rpcapi.Crl{
			{CommonName: "Alice", Serial: []byte{0x01}}, {CommonName: "Bob"}, {CommonName: "Carol"}, {CommonName: "Dave", Serial: []byte{0x02}},
		} {
			keys = append(keys, e.fake.AddCRL("HQ", c))
		}
		if keys[1] != keys[2] || keys[0] == keys[1] || keys[3] == keys[1] {
			t.Fatalf("keys %v: the fake does not share the key of the entries without a serial number", keys)
		}
		return e, server, hub, keys
	}
	t.Run("list", func(t *testing.T) {
		e, server, hub, keys := sharedEnv(t)
		note := e.tr("hubcrl.ambiguous_note")
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			t.Run(name, func(t *testing.T) {
				rows := crlRows(t, b, server)
				if len(rows) != 4 {
					t.Fatalf("%d rows", len(rows))
				}
				for i, row := range rows {
					edit := slices.ContainsFunc(hrefs(row), func(h string) bool { return strings.HasPrefix(h, "/hub/certs/crl/edit?") })
					if i == 2 {
						if edit || strings.Contains(row, `action="/hub/certs/crl/delete"`) {
							t.Errorf("row %d (the second of key %d) has Edit or Delete\n%s", i, keys[i], row)
						}
						for _, w := range []string{
							`<button class="btn link sm" type="button" disabled aria-describedby="crl-ambiguous-note">` + e.tr("hubcrl.edit"),
							`<button class="btn link danger-text sm" type="button" disabled aria-describedby="crl-ambiguous-note">` + e.tr("hubcrl.delete"),
						} {
							if !strings.Contains(row, w) {
								t.Errorf("row %d lacks %q\n%s", i, w, row)
							}
						}
						continue
					}
					if !edit || !strings.Contains(row, `action="/hub/certs/crl/delete"`) || strings.Contains(row, " disabled") {
						t.Errorf("row %d: Edit and Delete not both on\n%s", i, row)
					}
				}
				body := b.get(certsPath(b, server, "/hub/certs/crl")).Body.String()
				if n := strings.Count(body, html.EscapeString(note)); n != 1 {
					t.Errorf("the note %d times, want 1\n%s", n, body)
				}
				if !strings.Contains(body, `id="crl-ambiguous-note"`) {
					t.Error("no element for aria-describedby")
				}
			})
		}
		// Under no_change_crl_list every button is off for the option, and
		// the note has nothing to explain.
		e.fake.AddHubAdminOptionRaw("HQ", noChangeCRLList, 1)
		body := hub.get("/hub/certs/crl").Body.String()
		if strings.Contains(body, html.EscapeString(note)) || strings.Contains(body, "crl-ambiguous-note") {
			t.Errorf("the note under no_change_crl_list\n%s", body)
		}
		if n := strings.Count(body, `disabled aria-describedby="certs-why"`); n != 9 {
			t.Errorf("%d buttons off for the option, want 9 (Add, and Edit and Delete of 4 rows)\n%s", n, body)
		}
	})
	t.Run("no note without a shared key", func(t *testing.T) {
		e, server, _, _ := crlEnv(t)
		if body := server.get(crlListURL).Body.String(); strings.Contains(body, html.EscapeString(e.tr("hubcrl.ambiguous_note"))) {
			t.Errorf("the note with no shared key\n%s", body)
		}
	})
	t.Run("the token of a later row", func(t *testing.T) {
		e, server, _, keys := sharedEnv(t)
		token := crlInfoToken(crl.Entry{CN: "Carol"}.Summary())
		before := e.fake.MethodCount("GetCrl")
		wantRedirect(t, server.get("/hub/certs/crl/edit?"+url.Values{"hub": {"HQ"}, "key": {ks(keys[2])}, "token": {token}}.Encode()),
			withNotice(crlListURL, "hubcrl.changed"))
		wantRedirect(t, crlDelete(server, ks(keys[2]), "token", token), withNotice(crlListURL, "hubcrl.changed"))
		if e.fake.MethodCount("GetCrl") != before || e.fake.MethodCount("SetCrl") != 0 || e.fake.MethodCount("DelCrl") != 0 {
			t.Error("the server was asked for the entry or written")
		}
		if got := e.fake.CRLs("HQ"); len(got) != 4 {
			t.Errorf("the Hub has %+v", got)
		}
	})
	t.Run("edit the first", func(t *testing.T) {
		e, server, _, keys := sharedEnv(t)
		edit, _ := crlButtons(t, server, server, keys[1])
		if !strings.Contains(server.get(edit).Body.String(), `name="cn" value="Bob"`) {
			t.Fatal("the form is not of the first entry of the key")
		}
		fp := crl.Entry{CN: "Bob"}.Fingerprint()
		wantRedirect(t, crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "Bob2"), withNotice(crlListURL, "hubcrl.saved"))
		var cns []string
		for _, c := range e.fake.CRLs("HQ") {
			cns = append(cns, c.CommonName)
		}
		if !slices.Equal(cns, []string{"Alice", "Bob2", "Carol", "Dave"}) {
			t.Errorf("entries %v", cns)
		}
	})
	t.Run("edit that changes nothing", func(t *testing.T) {
		e, server, _, keys := sharedEnv(t)
		fp := crl.Entry{CN: "Bob"}.Fingerprint()
		wantRedirect(t, crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "Bob"), withNotice(crlListURL, "hubcrl.saved"))
		if e.fake.MethodCount("SetCrl") != 1 {
			t.Errorf("SetCrl called %d times", e.fake.MethodCount("SetCrl"))
		}
		// with a serial number too: the entry gets another key
		fp = crl.Entry{CN: "Dave", Serial: []byte{0x02}}.Fingerprint()
		wantRedirect(t, crlSave(server, "key", ks(keys[3]), "fp", fp, "use_cn", "1", "cn", "Dave", "use_serial", "1", "serial", "02"),
			withNotice(crlListURL, "hubcrl.saved"))
		if k := e.fake.CRLKeys("HQ"); k[3] == keys[3] {
			t.Errorf("keys %v: the fake kept the key of the changed entry", k)
		}
	})
	t.Run("edit into an entry the list has", func(t *testing.T) {
		e, server, _, keys := sharedEnv(t)
		fp := crl.Entry{CN: "Bob"}.Fingerprint()
		wantRedirect(t, crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "Carol"), withNotice(crlListURL, "hubcrl.saved"))
		if got := e.fake.CRLs("HQ"); got[1].CommonName != "Carol" || got[2].CommonName != "Carol" {
			t.Errorf("the Hub has %+v", got)
		}
	})
	t.Run("add next to another", func(t *testing.T) {
		e, server, _, _ := sharedEnv(t)
		wantRedirect(t, crlSave(server, "use_cn", "1", "cn", "Eve"), withNotice(crlListURL, "hubcrl.added"))
		if got := e.fake.CRLs("HQ"); len(got) != 5 || got[4].CommonName != "Eve" {
			t.Errorf("the Hub has %+v", got)
		}
	})
	t.Run("the server does not change the entry", func(t *testing.T) {
		e, server, _, keys := sharedEnv(t)
		e.fake.ReplyOnce("SetCrl", rpcapi.Crl{})
		fp := crl.Entry{CN: "Bob"}.Fingerprint()
		wantRedirect(t, crlSave(server, "key", ks(keys[1]), "fp", fp, "use_cn", "1", "cn", "Bob2"), withNotice(crlListURL, "hubcrl.not_saved"))
	})
	t.Run("uncertain deletion of one of two equal entries", func(t *testing.T) {
		e, server, _ := usersEnv(t)
		k := e.fake.AddCRL("HQ", rpcapi.Crl{CommonName: "dup"})
		e.fake.AddCRL("HQ", rpcapi.Crl{CommonName: "dup"})
		entry := crl.Entry{CN: "dup"}
		e.fake.DropAfter("DelCrl")
		r := crlDelete(server, ks(k), "fp", entry.Fingerprint(), "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcrl.current_deleted", isolate(entry.Summary())))
		if got := e.fake.CRLs("HQ"); len(got) != 1 {
			t.Errorf("the Hub has %+v", got)
		}
	})
	t.Run("an entry written with spaces", func(t *testing.T) {
		// Another tool (Server Manager) stores the name as typed: the list
		// shows the server's text, and the outcome is counted by it.
		for _, tc := range []struct {
			name, notice string
			write        func(t *testing.T, server *browser, key uint32) *httptest.ResponseRecorder
		}{
			{"delete", "hubcrl.deleted", func(t *testing.T, server *browser, key uint32) *httptest.ResponseRecorder {
				_, token := crlButtons(t, server, server, key)
				r := crlDelete(server, ks(key), "token", token)
				if r.Code != http.StatusOK {
					t.Fatalf("confirmation: code %d", r.Code)
				}
				// the confirmation names the entry as the list does
				if !strings.Contains(r.Body.String(), html.EscapeString(`Subject="CN= Bob "`)) {
					t.Errorf("the confirmation does not show the server's text\n%s", r.Body.String())
				}
				return crlDelete(server, ks(key), "fp", crl.Entry{CN: "Bob"}.Fingerprint(), "confirm", "yes")
			}},
			{"edit to the trimmed name", "hubcrl.saved", func(t *testing.T, server *browser, key uint32) *httptest.ResponseRecorder {
				edit, _ := crlButtons(t, server, server, key)
				if r := server.get(edit); !strings.Contains(r.Body.String(), `name="cn" value="Bob"`) {
					t.Fatalf("form\n%s", r.Body.String())
				}
				return crlSave(server, "key", ks(key), "fp", crl.Entry{CN: "Bob"}.Fingerprint(), "use_cn", "1", "cn", "Bob")
			}},
			{"edit to another name", "hubcrl.saved", func(t *testing.T, server *browser, key uint32) *httptest.ResponseRecorder {
				return crlSave(server, "key", ks(key), "fp", crl.Entry{CN: "Bob"}.Fingerprint(), "use_cn", "1", "cn", "Bob2")
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e, server, _ := usersEnv(t)
				key := e.fake.AddCRL("HQ", rpcapi.Crl{CommonName: " Bob "})
				e.fake.AddCRL("HQ", rpcapi.Crl{CommonName: "Bob"})
				if body := server.get(crlListURL).Body.String(); !strings.Contains(body, html.EscapeString(`Subject="CN= Bob "`)) {
					t.Fatalf("the list does not show the server's text\n%s", body)
				}
				wantRedirect(t, tc.write(t, server, key), withNotice(crlListURL, tc.notice))
			})
		}
		t.Run("uncertain delete", func(t *testing.T) {
			e, server, _ := usersEnv(t)
			key := e.fake.AddCRL("HQ", rpcapi.Crl{CommonName: " Bob "})
			e.fake.DropAfter("DelCrl")
			r := crlDelete(server, ks(key), "fp", crl.Entry{CN: "Bob"}.Fingerprint(), "confirm", "yes")
			wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcrl.current_deleted", isolate(`Subject="CN= Bob "`)))
		})
	})
	t.Run("delete the first", func(t *testing.T) {
		e, server, _, keys := sharedEnv(t)
		_, token := crlButtons(t, server, server, keys[1])
		if r := crlDelete(server, ks(keys[1]), "token", token); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "Bob") {
			t.Fatalf("confirmation: code %d\n%s", r.Code, r.Body.String())
		}
		fp := crl.Entry{CN: "Bob"}.Fingerprint()
		wantRedirect(t, crlDelete(server, ks(keys[1]), "fp", fp, "confirm", "yes"), withNotice(crlListURL, "hubcrl.deleted"))
		var cns []string
		for _, c := range e.fake.CRLs("HQ") {
			cns = append(cns, c.CommonName)
		}
		if !slices.Equal(cns, []string{"Alice", "Carol", "Dave"}) {
			t.Errorf("entries %v", cns)
		}
		// Carol is the first of the key now: it has Edit and Delete.
		rows := crlRows(t, server, server)
		if len(rows) != 3 || strings.Contains(rows[1], " disabled") || !strings.Contains(rows[1], "Carol") {
			t.Errorf("rows\n%s", strings.Join(rows, "\n"))
		}
	})
}
