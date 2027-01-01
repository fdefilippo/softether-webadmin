// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

const certsHQ = "/hub/certs?hub=HQ"

// testCA is the DER of a self-signed certificate of the common name cn that
// expires at notAfter; isCA tells whether it declares itself a CA.
func testCA(t *testing.T, cn string, notAfter time.Time, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1a2b), Subject: pkix.Name{CommonName: cn},
		NotBefore: notAfter.Add(-time.Hour), NotAfter: notAfter, IsCA: isCA, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// certsEnv is usersEnv with two CAs: "Alfa Root CA", valid for years, and
// "Beta Old CA", expired, which is not a CA's certificate.
func certsEnv(t *testing.T) (e *env, server, hub *browser, alfa, beta []byte) {
	t.Helper()
	e, server, hub = usersEnv(t)
	alfa = testCA(t, "Alfa Root CA", e.clock.Now().AddDate(5, 0, 0), true)
	beta = testCA(t, "Beta Old CA", e.clock.Now().AddDate(-1, 0, 0), false)
	e.fake.AddCA("HQ", alfa)
	e.fake.AddCA("HQ", beta)
	return e, server, hub, alfa, beta
}

// certsPath is the page path for the browser b: the server administrator
// names the Hub, the Virtual Hub Administrator does not.
func certsPath(b, server *browser, path string, kv ...string) string {
	q := make([]string, 0, len(kv)/2+1)
	if b == server {
		q = append(q, "hub=HQ")
	}
	for i := 0; i < len(kv); i += 2 {
		q = append(q, kv[i]+"="+kv[i+1])
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + strings.Join(q, "&")
}

func TestHubCertsList(t *testing.T) {
	e, server, hub, alfa, beta := certsEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get(certsPath(b, server, "/hub/certs"))
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			body := r.Body.String()
			wantBody(t, r, "Alfa Root CA", "Beta Old CA", e.tr("nav.hub_certs"), e.tr("hubcerts.title"))
			if !slices.Contains(hrefs(body), hubURL("/hub/certs", "HQ")) {
				t.Error("no menu entry for /hub/certs")
			}
			for _, der := range [][]byte{alfa, beta} {
				d := hubCertsData{hubPage: hubPage{Hub: "HQ"}}
				want := d.CAURL(e.fake.CAKey("HQ", der))
				if !slices.Contains(hrefs(body), want) {
					t.Errorf("no link %s in %q", want, hrefs(body))
				}
			}
			var rows []string
			for _, row := range strings.Split(body, "<tr>") {
				if strings.Contains(row, "Alfa Root CA") || strings.Contains(row, "Beta Old CA") {
					rows = append(rows, row)
				}
			}
			if len(rows) != 2 {
				t.Fatalf("%d rows for the CAs\n%s", len(rows), body)
			}
			expired := e.tr("hubcerts.expired")
			if strings.Contains(rows[0], expired) || !strings.Contains(rows[1], expired) {
				t.Errorf("label %q: alfa %v, beta %v", expired, strings.Contains(rows[0], expired), strings.Contains(rows[1], expired))
			}
			if strings.Contains(body, "!hubcerts.") || strings.Contains(body, "!nav.hub_certs") {
				t.Error("a catalog key is missing")
			}
		})
	}
	t.Run("menu entry", func(t *testing.T) {
		if body := hub.get("/hub/status").Body.String(); !strings.Contains(body, `href="/hub/certs?hub=HQ"`) {
			t.Errorf("no menu entry\n%s", body)
		}
	})
	t.Run("empty", func(t *testing.T) {
		e, server, hub := usersEnv(t)
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			r := b.get(certsPath(b, server, "/hub/certs"))
			if r.Code != http.StatusOK {
				t.Fatalf("%s: code %d", name, r.Code)
			}
			wantBody(t, r, e.tr("hubcerts.empty"))
		}
	})
	t.Run("notice", func(t *testing.T) {
		wantBody(t, server.get(withNotice(certsHQ, "hubcerts.gone")), e.tr("hubcerts.gone"))
		if body := server.get(withNotice(certsHQ, "hubcerts.title")).Body.String(); strings.Contains(body, `class="alert`) {
			t.Error("a key outside the list was shown as a notice")
		}
	})
}

func TestHubCADetail(t *testing.T) {
	e, server, hub, alfa, beta := certsEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				der  []byte
				cn   string
				isCA bool
			}{{alfa, "Alfa Root CA", true}, {beta, "Beta Old CA", false}} {
				key := strconv.FormatUint(uint64(e.fake.CAKey("HQ", tc.der)), 10)
				r := b.get(certsPath(b, server, "/hub/certs/ca", "key", key))
				if r.Code != http.StatusOK {
					t.Fatalf("code %d\n%s", r.Code, r.Body.String())
				}
				sum, err := certutil.Summarize(tc.der)
				if err != nil {
					t.Fatal(err)
				}
				want := []string{tc.cn, sum.Serial, sum.NotBeforeText(), sum.NotAfterText(), sum.SHA256, sum.SHA1, e.tr("hubca.is_ca_label")}
				if tc.isCA {
					want = append(want, e.tr("hubca.is_ca"))
				} else {
					want = append(want, e.tr("hubca.not_ca"), e.tr("hubca.not_ca_note"))
				}
				wantBody(t, r, want...)
				body := r.Body.String()
				if tc.isCA && strings.Contains(body, e.tr("hubca.not_ca")) {
					t.Error("a CA shown as not a CA")
				}
				if !tc.isCA && strings.Contains(body, e.tr("hubca.is_ca")) {
					t.Error("a non-CA shown as a CA")
				}
				d := hubCAData{hubPage: hubPage{Hub: "HQ"}, Key: e.fake.CAKey("HQ", tc.der)}
				if !slices.Contains(hrefs(body), d.PEMURL()) {
					t.Errorf("no download link %s in %q", d.PEMURL(), hrefs(body))
				}
				if !strings.Contains(body, `action="/hub/certs/delete"`) || !strings.Contains(body, `name="sha256" value="`+rpc.Fingerprint(tc.der)+`"`) {
					t.Error("no form to delete the CA, or not with its fingerprint")
				}
				if strings.Contains(body, "!hubca.") {
					t.Error("a catalog key is missing")
				}
			}
		})
	}
}

func TestHubCADetailGone(t *testing.T) {
	e, server, hub, alfa, _ := certsEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{"/hub/certs/ca", "/hub/certs/ca.pem"} {
				for _, q := range [][]string{nil, {"key", ""}, {"key", "0"}, {"key", "abc"}, {"key", "99999999999"}, {"key", "-1"}, {"key", "+1"}, {"key", "1&key=2"}} {
					r := b.get(certsPath(b, server, path, q...))
					if r.Code != http.StatusBadRequest {
						t.Errorf("%s %v: code %d, want 400", path, q, r.Code)
					}
					wantBody(t, r, e.tr("error.bad_request"))
				}
				// A valid key that is not there any more.
				gone := strconv.FormatUint(uint64(e.fake.CAKey("HQ", alfa))+100, 10)
				wantRedirect(t, b.get(certsPath(b, server, path, "key", gone)), withNotice(certsHQ, "hubcerts.gone"))
			}
		})
	}
}

func TestHubCAPEM(t *testing.T) {
	e, server, hub, alfa, _ := certsEnv(t)
	key := strconv.FormatUint(uint64(e.fake.CAKey("HQ", alfa)), 10)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get(certsPath(b, server, "/hub/certs/ca.pem", "key", key))
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			for h, want := range map[string]string{
				"Content-Type":        "application/x-pem-file",
				"Content-Disposition": `attachment; filename="ca.pem"`,
				"Cache-Control":       "no-store",
			} {
				if got := r.Header().Get(h); got != want {
					t.Errorf("%s: %q, want %q", h, got, want)
				}
			}
			block, rest := pem.Decode(r.Body.Bytes())
			if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
				t.Fatalf("not one CERTIFICATE block: %q", r.Body.String())
			}
			if !slices.Equal(block.Bytes, alfa) {
				t.Error("the certificate is not the CA's")
			}
		})
	}
}

func TestCAKeyParam(t *testing.T) {
	for q, want := range map[string]struct {
		key uint32
		ok  bool
	}{
		"key=1": {1, true}, "key=4294967295": {4294967295, true}, "key=07": {7, true},
		"": {}, "key=": {}, "key=0": {}, "key=4294967296": {}, "key=1.5": {}, "key=0x10": {}, "key=1_0": {},
		"key=1&key=2": {},
	} {
		r, _ := http.NewRequest(http.MethodGet, "/hub/certs/ca?"+q, nil)
		if k, ok := caKeyParam(r); k != want.key || ok != want.ok {
			t.Errorf("%q: %d %v, want %d %v", q, k, ok, want.key, want.ok)
		}
	}
}

func TestCAFingerprints(t *testing.T) {
	e, server, _, alfa, beta := certsEnv(t)
	cred := server.session().Cred
	ctx := context.Background()
	items, err := e.srv.readCAs(ctx, cred, "HQ")
	if err != nil || len(items) != 2 {
		t.Fatalf("readCAs: %v %v", items, err)
	}
	got, err := e.srv.caFingerprints(ctx, cred, "HQ", items)
	if err != nil {
		t.Fatal(err)
	}
	for _, der := range [][]byte{alfa, beta} {
		sum, _ := certutil.Summarize(der)
		if got[e.fake.CAKey("HQ", der)] != sum.SHA256 {
			t.Errorf("fingerprint of %s: %q, want %q", sum.Subject, got[e.fake.CAKey("HQ", der)], sum.SHA256)
		}
	}
	// A CA that is gone between the two calls is left out, not an error.
	ghost := append(slices.Clone(items), rpcapi.HubEnumCAItem{Key: 999})
	got, err = e.srv.caFingerprints(ctx, cred, "HQ", ghost)
	if err != nil || len(got) != 2 {
		t.Errorf("with a vanished CA: %v, %v", got, err)
	}
	// Any other error comes up.
	if _, err := e.srv.caFingerprints(ctx, cred, "NoSuchHub", items); err == nil {
		t.Error("an error of the server was swallowed")
	}
}

// TestHubCertsHubAdminBlocked: with no_change_cert_list the Virtual Hub
// Administrator reads the list and the CA, and the page says why it cannot
// change them. Deleting joins this test with its task.
func TestHubCertsHubAdminBlocked(t *testing.T) {
	e, server, hub, alfa, _ := certsEnv(t)
	e.fake.AddHubAdminOptionRaw("HQ", noChangeCertList, 1)
	key := strconv.FormatUint(uint64(e.fake.CAKey("HQ", alfa)), 10)
	why := e.tr("hub.blocked_by", noChangeCertList)
	r := hub.get("/hub/certs")
	if r.Code != http.StatusOK {
		t.Fatalf("list: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, "Alfa Root CA", "Beta Old CA", why)
	if body := r.Body.String(); !strings.Contains(body, `<fieldset disabled>`) || !strings.Contains(body, `<button class="btn primary" disabled>`) {
		t.Errorf("the form to add is not disabled\n%s", body)
	}
	r = hub.get("/hub/certs/ca?key=" + key)
	if r.Code != http.StatusOK {
		t.Fatalf("detail: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, "Alfa Root CA", why)
	if hub.get("/hub/certs/ca.pem?key="+key).Code != http.StatusOK {
		t.Error("the download is refused")
	}
	// The server administrator is not kept by the option.
	body := server.get(certsHQ).Body.String()
	if strings.Contains(body, why) || strings.Contains(body, "<fieldset disabled>") {
		t.Error("the explanation or a disabled form shown to the server administrator")
	}
	// The write is refused before AddCa.
	extra := testCA(t, "Gamma CA", time.Now().AddDate(5, 0, 0), true)
	r = caAdd(hub, extra)
	if r.Code != http.StatusForbidden {
		t.Fatalf("add: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hub.denied_option", noChangeCertList))
	if e.fake.LastParams("AddCa") != nil || len(e.fake.CAs("HQ")) != 2 {
		t.Error("AddCa was called")
	}
	// The buttons to delete are disabled, with the explanation; the server
	// administrator's are not. The write is refused before DeleteCa.
	list := hub.get("/hub/certs").Body.String()
	if n := strings.Count(list, `<button class="btn link danger-text sm" disabled aria-describedby="certs-why">`); n != 2 {
		t.Errorf("%d disabled delete buttons in the list, want 2\n%s", n, list)
	}
	if body := server.get(certsHQ).Body.String(); strings.Contains(body, `danger-text sm" disabled`) {
		t.Error("a delete button is disabled for the server administrator")
	}
	detail := hub.get("/hub/certs/ca?key=" + key).Body.String()
	if !strings.Contains(detail, `id="ca-delete" disabled aria-describedby="ca-why"`) || strings.Count(detail, why) != 1 {
		t.Errorf("the delete button is not disabled, or the explanation is not shown once\n%s", detail)
	}
	k, _ := strconv.ParseUint(key, 10, 32)
	for _, confirm := range []string{"", "yes"} {
		r = caDelete(hub, uint32(k), rpc.Fingerprint(alfa), "confirm", confirm)
		if r.Code != http.StatusForbidden {
			t.Fatalf("delete: code %d\n%s", r.Code, r.Body.String())
		}
		wantBody(t, r, e.tr("hub.denied_option", noChangeCertList))
	}
	if e.fake.LastParams("DeleteCa") != nil || len(e.fake.CAs("HQ")) != 2 {
		t.Error("DeleteCa was called")
	}
}

// caAddRequest is the form of an addition as a browser sends it: multipart,
// with the file input "cert", for the Hub HQ.
func caAddRequest(b *browser, file []byte, kv ...string) *http.Request {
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
	p, _ := mw.CreateFormFile("cert", "ca.pem")
	_, _ = p.Write(file)
	_ = mw.Close()
	r := httptest.NewRequest("POST", "https://web.test/hub/certs/add", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	return r
}

func caAdd(b *browser, file []byte, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	rec := httptest.NewRecorder()
	b.e.srv.ServeHTTP(rec, caAddRequest(b, file, kv...))
	return rec
}

// pemOf is the PEM of the certificates, one CERTIFICATE block each.
func pemOf(ders ...[]byte) []byte {
	var out []byte
	for _, der := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out
}

func newCA(t *testing.T, cn string) []byte {
	t.Helper()
	return testCA(t, cn, time.Now().AddDate(5, 0, 0), true)
}

func TestHubCAAdd(t *testing.T) {
	for _, who := range []string{"server", "hub"} {
		t.Run(who, func(t *testing.T) {
			e, server, hub := usersEnv(t)
			b := map[string]*browser{"server": server, "hub": hub}[who]
			one, two := newCA(t, "Uno Root CA"), newCA(t, "Due Root CA")
			r := caAdd(b, pemOf(one, two))
			wantRedirect(t, r, caAddURL("HQ", caAddResult{Added: 2}))
			if got := e.fake.CAs("HQ"); len(got) != 2 || !slices.Equal(got[0], one) || !slices.Equal(got[1], two) {
				t.Fatalf("the Hub has %d CAs", len(got))
			}
			page := b.get(r.Header().Get("Location"))
			wantBody(t, page, e.tr("hubcerts.added", 2), "Uno Root CA", "Due Root CA")
			if body := page.Body.String(); strings.Contains(body, e.tr("hubcerts.present", 1)) || strings.Contains(body, `class="alert warn"`) {
				t.Errorf("a line of a count that is 0\n%s", body)
			}
			for _, der := range [][]byte{one, two} {
				sum, _ := certutil.Summarize(der)
				wantAudit(t, e, `"action":"ca_added"`, `"hub":"HQ"`, `"object":"`+sum.Subject+`"`, `"detail":"`+sum.SHA256+`"`, `"method":"AddCa"`, `"result":"ok"`)
			}
			if n := strings.Count(e.audit.String(), `"action":"ca_added"`); n != 2 {
				t.Errorf("%d audit entries, want 2", n)
			}
		})
	}
}

func TestHubCAAddDER(t *testing.T) {
	e, server, _ := usersEnv(t)
	der := newCA(t, "Der Root CA")
	wantRedirect(t, caAdd(server, der), caAddURL("HQ", caAddResult{Added: 1}))
	if got := e.fake.CAs("HQ"); len(got) != 1 || !slices.Equal(got[0], der) {
		t.Errorf("the Hub has %d CAs", len(got))
	}
}

func TestHubCAAddDuplicate(t *testing.T) {
	e, server, _, alfa, _ := certsEnv(t)
	fresh := newCA(t, "Nuova Root CA")
	// One the list has, one new, and the new one again in the file.
	r := caAdd(server, pemOf(alfa, fresh, fresh))
	wantRedirect(t, r, caAddURL("HQ", caAddResult{Added: 1, Present: 2}))
	if got := caAddURL("HQ", caAddResult{Added: 1, Present: 2}); !strings.HasSuffix(got, "&added=1&present=2") {
		t.Errorf("URL %s", got)
	}
	if n := strings.Count(e.audit.String(), `"action":"ca_added"`); n != 1 {
		t.Errorf("%d AddCa calls, want 1\n%s", n, e.audit.String())
	}
	if len(e.fake.CAs("HQ")) != 3 {
		t.Errorf("the Hub has %d CAs, want 3", len(e.fake.CAs("HQ")))
	}
	wantBody(t, server.get(r.Header().Get("Location")), e.tr("hubcerts.added", 1), e.tr("hubcerts.present", 2))
	// Only what the list has: AddCa is not called at all.
	before := e.audit.String()
	wantRedirect(t, caAdd(server, pemOf(alfa)), caAddURL("HQ", caAddResult{Present: 1}))
	if e.audit.String() != before {
		t.Error("an audit entry for an addition that wrote nothing")
	}
}

func TestHubCAAddFull(t *testing.T) {
	e, server, _, _, _ := certsEnv(t)
	e.fake.SetCALimit(2)
	extra := newCA(t, "Piena Root CA")
	r := caAdd(server, pemOf(extra))
	wantRedirect(t, r, caAddURL("HQ", caAddResult{Missed: 1}))
	if len(e.fake.CAs("HQ")) != 2 {
		t.Fatal("a CA went into a full list")
	}
	page := server.get(r.Header().Get("Location"))
	wantBody(t, page, e.tr("hubcerts.missed", 1))
	body := page.Body.String()
	if !strings.Contains(body, `class="alert warn"`) || strings.Contains(body, e.tr("hubcerts.added", 0)) {
		t.Errorf("the miss is not a warning\n%s", body)
	}
}

func TestHubCAAddNotCA(t *testing.T) {
	e, server, _ := usersEnv(t)
	leaf := testCA(t, "Foglia", time.Now().AddDate(5, 0, 0), false)
	r := caAdd(server, pemOf(leaf, newCA(t, "Vera Root CA")))
	wantRedirect(t, r, caAddURL("HQ", caAddResult{Added: 2, NotCA: 1}))
	if len(e.fake.CAs("HQ")) != 2 {
		t.Error("the leaf was not added")
	}
	page := server.get(r.Header().Get("Location"))
	wantBody(t, page, e.tr("hubcerts.added", 2), e.tr("hubcerts.not_ca", 1))
	// One that is not added is not counted as not a CA's.
	wantRedirect(t, caAdd(server, pemOf(leaf)), caAddURL("HQ", caAddResult{Present: 1}))
}

// TestHubCAAddIgnoresPrivateKey: a private key in the file is neither used,
// shown, logged nor audited.
func TestHubCAAddIgnoresPrivateKey(t *testing.T) {
	e, server, _ := usersEnv(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	der := newCA(t, "Con Chiave Root CA")
	file := append(pemOf(der), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	secret := base64.StdEncoding.EncodeToString(keyDER)
	r := caAdd(server, file)
	wantRedirect(t, r, caAddURL("HQ", caAddResult{Added: 1}))
	if got := e.fake.CAs("HQ"); len(got) != 1 || !slices.Equal(got[0], der) {
		t.Fatalf("the Hub has %d CAs", len(got))
	}
	if strings.Contains(string(e.fake.LastParams("AddCa")), base64.StdEncoding.EncodeToString(keyDER[:24])) {
		t.Error("the key went to the server")
	}
	// A file of a key alone is no certificate, and the answer does not show it.
	bad := caAdd(server, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if bad.Code != http.StatusBadRequest {
		t.Errorf("key alone: code %d", bad.Code)
	}
	for what, text := range map[string]string{
		"redirect": r.Header().Get("Location") + r.Body.String(), "page": server.get(r.Header().Get("Location")).Body.String(),
		"bad answer": bad.Body.String(), "audit and log": e.audit.String(),
	} {
		if strings.Contains(text, secret) || strings.Contains(text, secret[:32]) || strings.Contains(text, "PRIVATE KEY") {
			t.Errorf("%s holds the private key", what)
		}
	}
}

func TestHubCAAddBadFile(t *testing.T) {
	e, server, hub := usersEnv(t)
	other := newCA(t, "Altra Root CA")
	e.fake.AddCA("HQ", other)
	for _, b := range []*browser{server, hub} {
		for name, tc := range map[string]struct {
			file []byte
			key  string
		}{
			"empty":    {nil, "hubcerts.no_cert"},
			"text":     {[]byte("this is not a certificate"), "hubcerts.invalid_cert"},
			"bad PEM":  {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), "hubcerts.invalid_cert"},
			"no block": {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")}), "hubcerts.no_cert"},
		} {
			r := caAdd(b, tc.file)
			if r.Code != http.StatusBadRequest {
				t.Errorf("%s: code %d, want 400", name, r.Code)
				continue
			}
			wantFieldError(t, r, "cert", e.tr(tc.key))
			wantBody(t, r, "Altra Root CA", `action="/hub/certs/add"`)
		}
	}
	if e.fake.LastParams("AddCa") != nil {
		t.Error("AddCa was called")
	}
	big := caAdd(server, bytes.Repeat([]byte("A"), certificateFileLimit+1))
	if big.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: code %d", big.Code)
	}
	wantBody(t, big, e.tr("cert.too_large"))
	// Not a form, a field that is not one, a file twice: 400, no server call.
	// The CA form's own text, not the PEM and private key one.
	raw := func(contentType string, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://web.test/hub/certs/add", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		for n, v := range server.cookies {
			r.AddCookie(&http.Cookie{Name: n, Value: v})
		}
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, r)
		return rec
	}
	file := func(name string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"; filename=\"a.pem\"\r\n\r\nx\r\n"
	}
	if r := raw("text/plain", "cert=x"); r.Code != http.StatusBadRequest {
		t.Errorf("not a form: code %d", r.Code)
	} else {
		wantBody(t, r, e.tr("hubcerts.invalid_cert"))
	}
	if r := raw("multipart/form-data; boundary=b", file("cert")+file("cert")+"--b--\r\n"); r.Code != http.StatusBadRequest {
		t.Errorf("a file twice: code %d", r.Code)
	}
	if r := raw("multipart/form-data; boundary=b", file("other")+"--b--\r\n"); r.Code != http.StatusBadRequest {
		t.Errorf("a file that is not the form's: code %d", r.Code)
	}
	if r := caAdd(server, pemOf(other), "note", "x"); r.Code != http.StatusBadRequest {
		t.Errorf("extra field: code %d", r.Code)
	}
	if e.fake.LastParams("AddCa") != nil {
		t.Error("AddCa was called")
	}
}

// TestHubCAAddUncertain: the reply to AddCa is lost. The page says the
// outcome is uncertain and, from a fresh read, that the certificate is in the
// list now; the panel sends nothing again, not that certificate and not the
// ones after it.
func TestHubCAAddUncertain(t *testing.T) {
	e, server, _ := usersEnv(t)
	one, two := newCA(t, "Uno Root CA"), newCA(t, "Due Root CA")
	e.fake.DropAfter("AddCa")
	r := caAdd(server, pemOf(one, two))
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcerts.current_present", isolate("CN=Uno Root CA")))
	if got := e.fake.CAs("HQ"); len(got) != 1 || !slices.Equal(got[0], one) {
		t.Errorf("the Hub has %d CAs, want the first only", len(got))
	}
	if n := e.fake.MethodCount("AddCa"); n != 1 {
		t.Errorf("AddCa called %d times, want 1", n)
	}
	if n := strings.Count(e.audit.String(), `"action":"ca_added"`); n != 1 {
		t.Errorf("%d AddCa calls audited, want 1\n%s", n, e.audit.String())
	}
	wantAudit(t, e, `"action":"ca_added"`, `"method":"AddCa"`, `"result":"uncertain"`)
}

// TestHubCAAddReadFailureMethod: when the read of the list before an addition
// fails in GetCa, the failure is logged for GetCa, not for EnumCa.
func TestHubCAAddReadFailureMethod(t *testing.T) {
	e, server, _, _, _ := certsEnv(t)
	e.fake.RefuseOnce("GetCa", 52)
	caAdd(server, pemOf(newCA(t, "Uno Root CA")))
	wantAudit(t, e, `"rpc call failed"`, `"method":"GetCa"`)
	if strings.Contains(e.audit.String(), `"method":"EnumCa"`) {
		t.Errorf("the failure is logged for EnumCa\n%s", e.audit.String())
	}
	if e.fake.MethodCount("AddCa") != 0 {
		t.Error("AddCa was called after a failed read")
	}
}

// TestHubCAAddRefusedMidway: the server refuses the second of three
// certificates. The first is in; the page says so and that the other two were
// not added, and the audit has the refusal. A refusal with nothing added
// before it stays the error page.
func TestHubCAAddRefusedMidway(t *testing.T) {
	e, server, _ := usersEnv(t)
	one, two, three := newCA(t, "Uno Root CA"), newCA(t, "Due Root CA"), newCA(t, "Tre Root CA")
	e.fake.RefuseAfter("AddCa", 1, 52)
	r := caAdd(server, pemOf(one, two, three))
	wantRedirect(t, r, caAddURL("HQ", caAddResult{Added: 1, Refused: 2}))
	if got := r.Header().Get("Location"); !strings.HasSuffix(got, "&added=1&refused=2") {
		t.Errorf("URL %s", got)
	}
	if got := e.fake.CAs("HQ"); len(got) != 1 || !slices.Equal(got[0], one) {
		t.Fatalf("the Hub has %d CAs, want the first only", len(got))
	}
	page := server.get(r.Header().Get("Location"))
	wantBody(t, page, e.tr("hubcerts.added", 1), e.tr("hubcerts.refused", 2))
	if !strings.Contains(page.Body.String(), `class="alert warn"`) {
		t.Error("the refusal is not a warning")
	}
	sum2, _ := certutil.Summarize(two)
	sum3, _ := certutil.Summarize(three)
	wantAudit(t, e, `"object":"`+sum2.Subject+`"`, `"detail":"`+sum2.SHA256+`"`, `"result":"refused"`)
	if n := strings.Count(e.audit.String(), `"action":"ca_added"`); n != 2 || strings.Contains(e.audit.String(), sum3.SHA256) {
		t.Errorf("%d audit entries, or one for the certificate never sent\n%s", n, e.audit.String())
	}
	// What the list has, and a repeat of the refused one, count as present,
	// not as refused.
	e.fake.RefuseAfter("AddCa", 1, 52)
	wantRedirect(t, caAdd(server, pemOf(two, one, three, three)), caAddURL("HQ", caAddResult{Added: 1, Present: 2, Refused: 1}))
	// Nothing in before the refusal: the error page, not the counts.
	e.fake.RefuseOnce("AddCa", 52)
	if r := caAdd(server, pemOf(newCA(t, "Quattro Root CA"))); r.Code == http.StatusSeeOther || strings.Contains(r.Header().Get("Location"), "refused") {
		t.Errorf("code %d: the first refusal was reported as counts", r.Code)
	}
}

// TestHubCAAddNoticeCounts: the page of the outcome shows one line for each
// count that is a number above 0, and ignores the others.
func TestHubCAAddNoticeCounts(t *testing.T) {
	e, server, _ := usersEnv(t)
	for _, q := range []string{"added=x", "added=-3", "added=", "present=1.5", "missed=99999999999999999999", "notca=-1", "refused=-2"} {
		page := server.get(withNotice(certsHQ, caAddNotice) + "&" + q)
		if page.Code != http.StatusOK {
			t.Fatalf("%s: code %d", q, page.Code)
		}
		if body := page.Body.String(); strings.Contains(body, `class="alert`) {
			t.Errorf("%s: a line for a bad count\n%s", q, body)
		}
	}
	page := server.get(withNotice(certsHQ, caAddNotice) + "&added=3&present=1&missed=2&notca=4&refused=5&added=9")
	wantBody(t, page, e.tr("hubcerts.added", 3), e.tr("hubcerts.present", 1), e.tr("hubcerts.missed", 2), e.tr("hubcerts.not_ca", 4), e.tr("hubcerts.refused", 5))
	// The counts are read only with the notice.
	if body := server.get(certsHQ + "&added=3").Body.String(); strings.Contains(body, `class="alert`) {
		t.Error("counts shown without the notice")
	}
}

// caDelete is the form of a deletion as a browser sends it, for the Hub HQ.
func caDelete(b *browser, key uint32, fp string, kv ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	v := url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "key": {strconv.FormatUint(uint64(key), 10)}, "sha256": {fp}}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return b.post("/hub/certs/delete", v)
}

// deleteCAElsewhere deletes the CA of key as another administrator would, not
// through the panel's delete form.
func deleteCAElsewhere(t *testing.T, e *env, b *browser, key uint32) {
	t.Helper()
	if _, err := e.srv.d.API.DeleteCa(context.Background(), b.session().Cred, rpcapi.HubDeleteCA{HubName: "HQ", Key: key}); err != nil {
		t.Fatal(err)
	}
}

func TestHubCADelete(t *testing.T) {
	e, server, _, alfa, beta := certsEnv(t)
	key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
	r := caDelete(server, key, fp)
	if r.Code != http.StatusOK {
		t.Fatalf("confirmation: code %d\n%s", r.Code, r.Body.String())
	}
	wantBody(t, r, e.tr("hubcerts.delete_head", isolate("CN=Alfa Root CA")), e.tr("hubcerts.delete_body"), e.tr("hubcerts.delete_fp", fp),
		`action="/hub/certs/delete"`, `name="key" value="`+strconv.FormatUint(uint64(key), 10)+`"`, `name="sha256" value="`+fp+`"`, `name="hub" value="HQ"`)
	if e.fake.LastParams("DeleteCa") != nil || len(e.fake.CAs("HQ")) != 2 {
		t.Fatal("deleted without the confirmation")
	}
	wantRedirect(t, caDelete(server, key, fp, "confirm", "yes"), certsHQ+"&notice=hubcerts.deleted")
	if got := e.fake.CAs("HQ"); len(got) != 1 || !bytes.Equal(got[0], beta) {
		t.Errorf("the Hub has %d CAs, or not Beta", len(got))
	}
	wantAudit(t, e, `"action":"ca_deleted"`, `"hub":"HQ"`, `"object":"CN=Alfa Root CA"`, `"detail":"`+fp+`"`, `"method":"DeleteCa"`, `"result":"ok"`)
	wantBody(t, server.get(certsHQ+"&notice=hubcerts.deleted"), e.tr("hubcerts.deleted"))

	t.Run("the outcome is read from the list", func(t *testing.T) {
		e, server, _, alfa, _ := certsEnv(t)
		key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
		e.fake.RefuseOnce("EnumCa", 52) // the read after the deletion
		wantRedirect(t, caDelete(server, key, fp, "confirm", "yes"), certsHQ+"&notice=hubcerts.unverified")
		wantBody(t, server.get(certsHQ+"&notice=hubcerts.unverified"), e.tr("hubcerts.unverified"))
		wantAudit(t, e, `"action":"ca_deleted"`, `"result":"ok"`)
		if len(e.fake.CAs("HQ")) != 1 {
			t.Error("not deleted")
		}
	})
	t.Run("the certificate is still there after the OK", func(t *testing.T) {
		e, server, _, alfa, _ := certsEnv(t)
		key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
		e.fake.ReplyOnce("DeleteCa", rpcapi.HubDeleteCA{HubName: "HQ", Key: key}) // OK, nothing done
		wantRedirect(t, caDelete(server, key, fp, "confirm", "yes"), certsHQ+"&notice=hubcerts.not_deleted")
		wantBody(t, server.get(certsHQ+"&notice=hubcerts.not_deleted"), e.tr("hubcerts.not_deleted"))
	})
	t.Run("the server refuses", func(t *testing.T) {
		e, server, _, alfa, _ := certsEnv(t)
		key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
		e.fake.RefuseOnce("DeleteCa", 52)
		r := caDelete(server, key, fp, "confirm", "yes")
		if r.Code == http.StatusSeeOther || r.Code == http.StatusOK {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
		wantAudit(t, e, `"action":"ca_deleted"`, `"result":"refused"`)
		if len(e.fake.CAs("HQ")) != 2 {
			t.Error("deleted")
		}
	})
	t.Run("the Hub is gone", func(t *testing.T) {
		e, server, _, alfa, _ := certsEnv(t)
		key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
		e.fake.RefuseOnce("DeleteCa", 8)
		if r := caDelete(server, key, fp, "confirm", "yes"); r.Code != http.StatusNotFound {
			t.Errorf("code %d\n%s", r.Code, r.Body.String())
		}
	})
	t.Run("deleted meanwhile", func(t *testing.T) {
		e, server, _, alfa, _ := certsEnv(t)
		key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
		e.fake.RefuseOnce("DeleteCa", errCANotFound)
		wantRedirect(t, caDelete(server, key, fp, "confirm", "yes"), certsHQ+"&notice=hubcerts.gone")
	})
	t.Run("uncertain", func(t *testing.T) {
		e, server, _, alfa, _ := certsEnv(t)
		key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
		e.fake.DropAfter("DeleteCa")
		r := caDelete(server, key, fp, "confirm", "yes")
		wantBody(t, r, e.tr("write.uncertain"), e.tr("hubcerts.current_absent", isolate("CN=Alfa Root CA")))
		wantAudit(t, e, `"action":"ca_deleted"`, `"result":"uncertain"`)
	})
	t.Run("the list has a delete form for each CA", func(t *testing.T) {
		e, server, hub, alfa, beta := certsEnv(t)
		for name, b := range map[string]*browser{"server": server, "hub": hub} {
			body := b.get(certsPath(b, server, "/hub/certs")).Body.String()
			if n := strings.Count(body, `action="/hub/certs/delete"`); n != 2 {
				t.Errorf("%s: %d delete forms, want 2", name, n)
			}
			for _, der := range [][]byte{alfa, beta} {
				want := `name="key" value="` + strconv.FormatUint(uint64(e.fake.CAKey("HQ", der)), 10) + `"><input type="hidden" name="sha256" value="` + rpc.Fingerprint(der) + `"`
				if !strings.Contains(body, want) {
					t.Errorf("%s: no form with %s", name, want)
				}
			}
		}
	})
	t.Run("the detail has a delete form", func(t *testing.T) {
		e, server, _, alfa, _ := certsEnv(t)
		key := e.fake.CAKey("HQ", alfa)
		body := server.get(caURL("/hub/certs/ca", "HQ", key)).Body.String()
		if !strings.Contains(body, `action="/hub/certs/delete"`) || !strings.Contains(body, `name="sha256" value="`+rpc.Fingerprint(alfa)+`"`) || strings.Contains(body, `id="ca-delete" disabled`) {
			t.Errorf("no delete form\n%s", body)
		}
	})
	t.Run("a CA that vanishes while the list is read has no button", func(t *testing.T) {
		e, server, _, _, _ := certsEnv(t)
		e.fake.RefuseAfter("GetCa", 0, errCANotFound)
		body := server.get(certsHQ).Body.String()
		if n := strings.Count(body, `action="/hub/certs/delete"`); n != 1 || !strings.Contains(body, "Alfa Root CA") {
			t.Errorf("%d delete forms, want 1\n%s", n, body)
		}
	})
}

// The key of a CA is an address in the server: after a deletion another
// certificate can get it. A form made for the one that was there must never
// delete the one that is there now.
func TestHubCADeleteKeyReused(t *testing.T) {
	e, server, _, alfa, _ := certsEnv(t)
	key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
	// The page of Alfa is open; meanwhile Alfa is deleted and Gamma added.
	deleteCAElsewhere(t, e, server, key)
	calls := e.fake.MethodCount("DeleteCa")
	gamma := newCA(t, "Gamma CA")
	if got := e.fake.AddCA("HQ", gamma); got != key {
		t.Fatalf("Gamma has the key %d, want %d: the fake does not reuse keys", got, key)
	}
	for _, confirm := range []string{"", "yes"} {
		wantRedirect(t, caDelete(server, key, fp, "confirm", confirm), certsHQ+"&notice=hubcerts.changed")
	}
	if e.fake.MethodCount("DeleteCa") != calls {
		t.Error("DeleteCa was called")
	}
	if got := e.fake.CAs("HQ"); !slices.ContainsFunc(got, func(d []byte) bool { return bytes.Equal(d, gamma) }) || len(got) != 2 {
		t.Errorf("Gamma is not there with the other: %d CAs", len(got))
	}
	wantBody(t, server.get(certsHQ+"&notice=hubcerts.changed"), e.tr("hubcerts.changed"))
	log := e.audit.String()
	if !strings.Contains(log, "CA not deleted") || !strings.Contains(log, `"key":`+strconv.FormatUint(uint64(key), 10)) || strings.Contains(log, fp) || strings.Contains(log, rpc.Fingerprint(gamma)) {
		t.Errorf("the log line is missing, or has a certificate\n%s", log)
	}
	if strings.Contains(e.audit.String(), `"action":"ca_deleted"`) {
		t.Error("an audit entry for a deletion that did not happen")
	}
}

func TestHubCADeleteGone(t *testing.T) {
	e, server, _, alfa, _ := certsEnv(t)
	key, fp := e.fake.CAKey("HQ", alfa), rpc.Fingerprint(alfa)
	deleteCAElsewhere(t, e, server, key)
	calls := e.fake.MethodCount("DeleteCa")
	for _, confirm := range []string{"", "yes"} {
		wantRedirect(t, caDelete(server, key, fp, "confirm", confirm), certsHQ+"&notice=hubcerts.gone")
	}
	if e.fake.MethodCount("DeleteCa") != calls {
		t.Error("DeleteCa was called")
	}
}

func TestHubCADeleteBadForm(t *testing.T) {
	e, server, _, alfa, _ := certsEnv(t)
	key, fp := strconv.FormatUint(uint64(e.fake.CAKey("HQ", alfa)), 10), rpc.Fingerprint(alfa)
	before := e.fake.Requests()
	csrf := server.sessionCSRF()
	for name, v := range map[string]url.Values{
		"key not a number": {"key": {"abc"}, "sha256": {fp}},
		"key 0":            {"key": {"0"}, "sha256": {fp}},
		"key too large":    {"key": {"4294967296"}, "sha256": {fp}},
		"no key":           {"sha256": {fp}},
		"two keys":         {"key": {key, key}, "sha256": {fp}},
		"no sha256":        {"key": {key}},
		"sha256 not hex":   {"key": {key}, "sha256": {strings.Repeat("g", 64)}},
		"sha256 uppercase": {"key": {key}, "sha256": {strings.ToUpper(fp)}},
		"sha256 too short": {"key": {key}, "sha256": {fp[:63]}},
		"sha256 too long":  {"key": {key}, "sha256": {fp + "0"}},
		"two sha256":       {"key": {key}, "sha256": {fp, fp}},
		"confirm maybe":    {"key": {key}, "sha256": {fp}, "confirm": {"maybe"}},
		"two confirms":     {"key": {key}, "sha256": {fp}, "confirm": {"yes", "yes"}},
	} {
		v.Set("csrf", csrf)
		v.Set("hub", "HQ")
		if r := server.post("/hub/certs/delete", v); r.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d", name, r.Code)
		}
	}
	if n := e.fake.Requests() - before; n != 0 {
		t.Errorf("%d requests to the server", n)
	}
	t.Run("no CSRF token", func(t *testing.T) {
		v := url.Values{"hub": {"HQ"}, "key": {key}, "sha256": {fp}, "confirm": {"yes"}}
		if r := server.post("/hub/certs/delete", v); r.Code != http.StatusForbidden {
			t.Errorf("code %d", r.Code)
		}
		if e.fake.LastParams("DeleteCa") != nil || len(e.fake.CAs("HQ")) != 2 {
			t.Error("deleted")
		}
	})
}
