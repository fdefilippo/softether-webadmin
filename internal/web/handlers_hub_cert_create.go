// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The Create certificate tab of the Certificates page of a Virtual Hub: a
// certificate with its RSA key, self-signed or signed by a certificate loaded
// for the one request, to download, to add to the trusted CAs of the Hub or to
// give to one of its users. The key is made here, goes into the file the
// browser downloads once (certBundleStore) and nowhere else: not on disk, not
// in a log, an audit event, an error or a page. Nor do the passwords of the
// form and the key of who signs.

// certCreatePath is the tab; its form posts to it and the download is under
// it.
const certCreatePath = "/hub/certs/create"

// certCreateLock is the lock that lets one certificate be created at a time:
// a key of 4096 bits takes seconds of CPU.
const certCreateLock = "cert-create"

// maxP12Password is the longest password of a PKCS#12, in characters.
const maxP12Password = 255

// The values of the use field: what the certificate is created for.
const (
	certUseDownload = "download"
	certUseCA       = "ca"
	certUseUser     = "user"
)

// certCreateFields are the text fields of the form (see certCreateMultipart).
var certCreateFields = []string{"csrf", "hub", "cn", "o", "ou", "l", "st", "c", "serial", "days", "bits", "kind",
	"issuer_password", "format", "p12_password", "p12_password2", "use", "user"}

// certCreateEcho are the fields the form shows again as they were sent: never
// a password.
var certCreateEcho = []string{"cn", "o", "ou", "l", "st", "c", "serial", "days", "bits", "kind", "format", "use", "user"}

// certCreateDefaults are the values of a new form.
var certCreateDefaults = map[string]string{
	"days": strconv.Itoa(certutil.DefaultDays), "bits": strconv.Itoa(certutil.DefaultBits),
	"kind": "root", "format": "zip", "use": certUseDownload,
}

// certCreateMultipart reads the form, which may upload who signs: a
// certificate and its key in PEM, or a PKCS#12 (see pemMultipart).
func (s *Server) certCreateMultipart() func(http.Handler) http.Handler {
	return s.pemMultipart(map[string]int{"issuer_cert": certificateFileLimit, "issuer_key": certificateFileLimit, "issuer_p12": certificateFileLimit},
		certCreateFields, s.certCreateInputError)
}

// certCreateInputError shows a request the form cannot have sent as such
// (malformed, too large). It runs before the CSRF check, so it must not call
// the VPN server.
func (s *Server) certCreateInputError(w http.ResponseWriter, r *http.Request, key string, status int) {
	back := "/hubs"
	if sess, ok := SessionFrom(r.Context()); ok && sess.Cred.Username != "" {
		back = certCreatePath
	}
	if key == "cert.invalid_pem" { // a body that is not a form: no file was read yet
		key = "error.bad_request"
	}
	s.errorText(w, r, status, key, back)
}

// hubCertCreateData is the model of the tab. CABlock and UserBlock are the
// Admin Options that keep the Virtual Hub Administrator from adding the
// certificate to the trusted CAs and from giving it to a user, "" when
// nothing does.
type hubCertCreateData struct {
	hubPage
	CABlock, UserBlock string
}

// Value is what the field shows: what was sent when the form is shown again
// (or what the link to the page asked for), the default otherwise.
func (d hubCertCreateData) Value(field string) string {
	if v, ok := d.Input[field]; ok {
		return v
	}
	return certCreateDefaults[field]
}

// Is reports whether the field has the value: the option the form selects.
func (d hubCertCreateData) Is(field, value string) bool { return d.Value(field) == value }

// KeyBits are the lengths of the key the form offers.
func (d hubCertCreateData) KeyBits() []string {
	out := make([]string, len(certutil.KeyBits))
	for i, b := range certutil.KeyBits {
		out[i] = strconv.Itoa(b)
	}
	return out
}

// ErrIn reports whether one of the fields has an error: its group then shows
// whatever the form selects.
func (d hubCertCreateData) ErrIn(names ...string) bool {
	for _, n := range names {
		if d.Errors[n] != "" {
			return true
		}
	}
	return false
}

// certCreateURL is the tab of the Hub asking for the use use ("" for the plain
// tab) and, for a user, the user.
func certCreateURL(hub, use, user string) string {
	q := url.Values{"hub": {hub}}
	if use != "" {
		q.Set("use", use)
	}
	if user != "" {
		q.Set("user", user)
	}
	return certCreatePath + "?" + q.Encode()
}

// CreateURL is the Create certificate tab asking for a CA, for the list of
// the trusted CAs.
func (d hubCertsData) CreateURL() string { return certCreateURL(d.Hub, certUseCA, "") }

// CertCreateURL is the Create certificate tab asking for a certificate of the
// user, for the Authentication tab.
func (d hubUserData) CertCreateURL() string { return certCreateURL(d.Hub, certUseUser, d.User.Name) }

// certBundleURL is the URL of the download of the certificate the session
// created in the Hub hub and has not downloaded yet, when show says that the
// page is one that offers it; "" when there is none.
func (s *Server) certBundleURL(sess *Session, hub string, show func(b certBundle) bool) string {
	b, ok := s.certBundles.Peek(sess.ID)
	if !ok || !asciiEqualFold(b.Hub, hub) || (show != nil && !show(b)) {
		return ""
	}
	return hubURL(certCreatePath+"/download", b.Hub)
}

// fillCertCreate puts the tabs, the Admin Options that block a use and the
// download that waits into d, whose Hub is open.
func (s *Server) fillCertCreate(sess *Session, d *hubCertCreateData) {
	d.Tabs = hubCertsTabs(d.Hub)
	if d.Opts.blocks(sess, noChangeCertList) {
		d.CABlock = noChangeCertList
	}
	if d.Opts.blocks(sess, noChangeUsers) {
		d.UserBlock = noChangeUsers
	}
	d.CertBundle = s.certBundleURL(sess, d.Hub, nil)
}

// certCreateAgain shows the form again with the errors of its fields and what
// was sent, but the passwords and the files.
func (s *Server) certCreateAgain(w http.ResponseWriter, r *http.Request, sess *Session, d *hubCertCreateData, errs map[string]string, status int) {
	s.fillCertCreate(sess, d)
	d.Errors, d.Input = errs, map[string]string{}
	for _, f := range certCreateEcho {
		if v := r.PostForm.Get(f); utf8.ValidString(v) && utf8.RuneCountInString(v) <= 2*maxUserText {
			d.Input[f] = v
		}
	}
	s.rnd.PageStatus(w, r, status, "hub_cert_create", *d)
}

// hubCertCreatePage is the tab. The links of the other pages ask for a use:
// use=ca from the list of the trusted CAs, use=user&user=NAME from the
// Authentication tab of a user, whose name is then the Common Name, as in
// the VPN Server Manager.
func (s *Server) hubCertCreatePage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	q := r.URL.Query()
	use, okUse := formValue(q, "use")
	user, okUser := formValue(q, "user")
	valid := okUse && okUser
	switch use {
	case "", certUseDownload, certUseCA:
		valid = valid && user == ""
	case certUseUser:
		valid = valid && (user == "" || softether.CheckUserSelector(user) == nil)
	default:
		valid = false
	}
	if !valid {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	var d hubCertCreateData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	s.fillCertCreate(sess, &d)
	d.Input = map[string]string{}
	switch use {
	case certUseCA:
		d.Input["use"], d.Input["kind"] = certUseCA, "root"
	case certUseUser:
		d.Input["use"], d.Input["user"] = certUseUser, user
		if cn := strings.TrimSpace(user); utf8.RuneCountInString(cn) <= maxCertCN {
			d.Input["cn"] = cn
		}
	}
	s.rnd.Page(w, r, "hub_cert_create", d)
}

// certCreateForm is the form as read: what to create, in which file, and what
// for.
type certCreateForm struct {
	req                     certutil.CreateRequest
	kind, format, use, user string
	// password is the password of the PKCS#12 to hand over.
	password string
}

// detail is what the audit says of the certificate: how it is signed, its key,
// the file and the use, never a name, a key or a password.
func (f certCreateForm) detail() string {
	return fmt.Sprintf("%s rsa%d %s use=%s", f.kind, f.req.Bits, f.format, f.use)
}

// oneOf reads the field name of form, which must be one of values (the first
// when the form leaves it out).
func oneOf(form url.Values, name string, values ...string) (string, bool) {
	v := form.Get(name)
	if v == "" {
		return values[0], true
	}
	for _, want := range values {
		if v == want {
			return v, true
		}
	}
	return "", false
}

// parseCertCreate reads the form and the files of who signs. ok is false for
// a request the form cannot have sent (a choice that is none of its options):
// a 400. errs are the problems by field, in the language of the request; with
// any, f is not to be used. The files and the passwords are read here and
// nowhere else, and no error text holds anything of them.
func (s *Server) parseCertCreate(r *http.Request, files pemFiles) (f certCreateForm, errs map[string]string, ok bool) {
	form := r.PostForm
	errs = map[string]string{}
	fail := func(field, key string, args ...any) {
		if _, dup := errs[field]; !dup {
			errs[field] = s.text(r, key, args...)
		}
	}
	var okKind, okFormat, okUse, okBits bool
	f.kind, okKind = oneOf(form, "kind", "root", "signed")
	f.format, okFormat = oneOf(form, "format", "zip", "p12")
	f.use, okUse = oneOf(form, "use", certUseDownload, certUseCA, certUseUser)
	bits, okBits := oneOf(form, "bits", (hubCertCreateData{}).KeyBits()...)
	if !okKind || !okFormat || !okUse || !okBits {
		return f, nil, false
	}
	f.req.Bits, _ = strconv.Atoi(bits)

	// The subject: the limits of RFC 5280, as for the certificate of the server.
	text := func(field string, limit int) string {
		v := strings.TrimSpace(form.Get(field))
		if !utf8.ValidString(v) || utf8.RuneCountInString(v) > limit || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			fail(field, "cert.invalid_text", limit)
			return ""
		}
		return v
	}
	sub := &f.req.Subject
	if sub.CommonName = text("cn", maxCertCN); sub.CommonName == "" {
		fail("cn", "hubcertcreate.cn_required")
	}
	sub.Organization, sub.OrganizationalUnit = text("o", certTextLimits["o"]), text("ou", certTextLimits["ou"])
	sub.Locality, sub.Province = text("l", certTextLimits["l"]), text("st", certTextLimits["st"])
	if c := strings.TrimSpace(form.Get("c")); c != "" {
		if len(c) != 2 || !isASCIILetter(c[0]) || !isASCIILetter(c[1]) {
			fail("c", "cert.invalid_country")
		}
		sub.Country = strings.ToUpper(c)
	}

	serial, err := softether.ParseSerial(strings.TrimSpace(form.Get("serial")))
	// A serial number of 20 bytes with the top bit set would take 21 as a
	// signed number, and zero is none.
	if err != nil || len(serial) > certutil.MaxSerialLen || (len(serial) > 0 && len(bytes.TrimLeft(serial, "\x00")) == 0) ||
		(len(serial) == certutil.MaxSerialLen && serial[0]&0x80 != 0) {
		fail("serial", "hubcertcreate.serial_bad", certutil.MaxSerialLen)
	}
	f.req.Serial = serial

	f.req.Days = certutil.DefaultDays
	if v := strings.TrimSpace(form.Get("days")); v != "" {
		days, err := strconv.Atoi(v)
		if err != nil || days < 1 || days > certutil.MaxDays {
			fail("days", "cert.invalid_days", certutil.MaxDays)
		}
		f.req.Days = days
	}

	if f.format == "p12" {
		f.password = form.Get("p12_password")
		switch {
		case f.password != form.Get("p12_password2"):
			fail("p12_password2", "hubuser.password_mismatch")
		case !utf8.ValidString(f.password) || utf8.RuneCountInString(f.password) > maxP12Password ||
			strings.ContainsFunc(f.password, func(c rune) bool { return c > 0xFFFF || unicode.IsControl(c) }):
			fail("p12_password", "hubcertcreate.p12_password_bad", maxP12Password)
		}
	}

	switch f.use {
	case certUseCA:
		if f.kind != "root" {
			fail("use", "hubcertcreate.ca_needs_root")
		}
	case certUseUser:
		f.user = form.Get("user")
		switch {
		case strings.Trim(f.user, " \t") == "" || softether.CheckUserSelector(f.user) != nil:
			fail("user", "hubcertcreate.user_required")
		case softether.CheckUserAuth(f.user, rpcapi.UserAuthTypeUserCert) != nil:
			fail("user", "hubuser.star_auth")
		}
	}

	if f.kind == "signed" {
		f.req.Issuer = s.certCreateIssuer(files, form.Get("issuer_password"), fail)
	}
	return f, errs, true
}

// certCreateIssuer reads who signs from the files of the form: a certificate
// and its key in PEM, or a PKCS#12 with its password. A problem goes to fail
// under the field of the file it is about, and the issuer is then nil.
func (s *Server) certCreateIssuer(files pemFiles, password string, fail func(field, key string, args ...any)) *certutil.Issuer {
	has := func(name string) bool { return len(bytes.TrimSpace(files[name])) > 0 }
	switch {
	case has("issuer_p12") && (has("issuer_cert") || has("issuer_key")):
		fail("issuer_p12", "hubcertcreate.issuer_both")
		return nil
	case has("issuer_p12"):
		iss, err := certutil.LoadIssuerPKCS12(files["issuer_p12"], password)
		switch {
		case err == nil:
			return iss
		case errors.Is(err, certutil.ErrP12Password):
			fail("issuer_password", "hubcertcreate.p12_wrong_password")
		case errors.Is(err, certutil.ErrNotRSA):
			fail("issuer_p12", "hubcertcreate.issuer_not_rsa")
		case errors.Is(err, certutil.ErrKeyMismatch):
			fail("issuer_p12", "cert.key_mismatch")
		default:
			fail("issuer_p12", "hubcertcreate.p12_invalid")
		}
		return nil
	case !has("issuer_cert") && !has("issuer_key"):
		fail("issuer_cert", "hubcertcreate.issuer_required")
		return nil
	}
	iss, err := certutil.LoadIssuerPEM(files["issuer_cert"], files["issuer_key"])
	switch {
	case err == nil:
		return iss
	case errors.Is(err, certutil.ErrNoCert):
		fail("issuer_cert", "cert.no_cert")
	case errors.Is(err, certutil.ErrNoKey):
		fail("issuer_key", "cert.no_key")
	case errors.Is(err, certutil.ErrEncryptedKey):
		fail("issuer_key", "cert.encrypted_key")
	case errors.Is(err, certutil.ErrKeyMismatch):
		fail("issuer_key", "cert.key_mismatch")
	case errors.Is(err, certutil.ErrNotRSA):
		fail("issuer_key", "hubcertcreate.issuer_not_rsa")
	default:
		fail("issuer_cert", "cert.invalid_pem")
	}
	return nil
}

// hubCertCreate creates the certificate: the form is checked, with the
// permission its use needs (the Admin Options of the upload of a CA and of
// the change of a user) and the user it names, before the key is made; then
// the certificate is created, one at a time, and for a CA or a user written to
// the server by the write of the page that uploads one. A write the server
// refuses discards the certificate; one it took, or whose outcome is not
// known, leaves the file with the key for its one download.
func (s *Server) hubCertCreate(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	files, ok := pemFilesFrom(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	var d hubCertCreateData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	f, errs, ok := s.parseCertCreate(r, files)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	// The same refusals as the pages that upload a certificate, before any
	// work: the write itself checks again, under the lock of the Hub.
	switch {
	case f.use == certUseCA && d.Opts.blocks(sess, noChangeCertList):
		s.hubDenied(w, r, noChangeCertList)
		return
	case f.use == certUseUser && d.Opts.blocks(sess, noChangeUsers):
		s.hubDenied(w, r, noChangeUsers)
		return
	}
	if f.use == certUseUser && errs["user"] == "" {
		ud := hubUserData{hubPage: d.hubPage}
		found, method, gen, err := s.readUser(r.Context(), sess, &ud, f.user)
		if s.hubReadErr(w, r, sess, method, gen, err) {
			return
		}
		if !found {
			errs["user"] = s.text(r, "hubcertcreate.user_not_found")
		} else {
			f.user = ud.User.Name // as the server spells it
		}
	}
	if len(errs) > 0 {
		s.certCreateAgain(w, r, sess, &d, errs, http.StatusBadRequest)
		return
	}

	bundle, certDER, ok := s.makeCertBundle(w, r, sess, &d, f)
	if !ok {
		return
	}
	s.audit(r, audit.Event{Action: "certificate_created", Role: roleOf(sess), Hub: d.Hub, Detail: f.detail(), Result: "ok"})
	keep := func() { s.certBundles.Put(sess.ID, bundle) }
	uncertain := func(display *WriteDisplay) *WriteDisplay {
		keep()
		return s.certBundleKept(r, display)
	}

	switch f.use {
	case certUseCA:
		unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
		defer unlock()
		var cd hubCertsData
		if !s.openCAWrite(w, r, sess, &cd) {
			return
		}
		if res, done := s.addCAs(w, r, sess, cd.Hub, [][]byte{certDER}, caAddHooks{Accepted: keep, Uncertain: uncertain}); done {
			s.redirect(w, r, caAddURL(cd.Hub, res))
		}
	case certUseUser:
		s.writeHubUser(w, r, sess, userWrite{
			Name: f.user, Detail: "auth",
			Edit: func(u *rpcapi.SetUser) map[string]string {
				// The checks of the Authentication tab (parseUserAuth).
				if softether.CheckUserAuth(u.Name, rpcapi.UserAuthTypeUserCert) != nil {
					return map[string]string{"user": s.text(r, "hubuser.star_auth")}
				}
				der, err := softether.UserCert(certDER)
				if err != nil {
					return map[string]string{"user": s.text(r, "hubuser.cert_not_rsa")}
				}
				u.AuthType, u.UserX = rpcapi.UserAuthTypeUserCert, der
				return nil
			},
			NotFound: func(hub string) { s.hubUserNotFound(w, r, hub) },
			Again: func(ud *hubUserData, errs map[string]string, status int) {
				again := hubCertCreateData{hubPage: ud.hubPage}
				s.certCreateAgain(w, r, sess, &again, errs, status)
			},
			Saved: func(hub string, want rpcapi.SetUser) {
				keep()
				s.userSavedRedirect(w, r, sess, hub, "auth", want)
			},
			Refused: func(ud *hubUserData, outcome WriteOutcome, err error) {
				// Not userWriteRefused: it shows the Authentication tab
				// again with what this form sent.
				if isUserNotFound(err) {
					s.hubUserNotFound(w, r, ud.Hub)
					return
				}
				if !s.hubGone(w, r, sess, err) {
					s.hubWriteFailed(w, r, sess, "SetUser", outcome, err, nil, noChangeUsers)
				}
			},
			Uncertain: uncertain,
		})
	default:
		keep()
		s.redirect(w, r, hubURL(certCreatePath, d.Hub))
	}
}

// makeCertBundle creates the certificate of the form and the file to download
// with its key, under the lock that lets one be created at a time. When ok is
// false it has answered the request. No error it logs or shows holds anything
// of the key or of a password.
func (s *Server) makeCertBundle(w http.ResponseWriter, r *http.Request, sess *Session, d *hubCertCreateData, f certCreateForm) (b certBundle, certDER []byte, ok bool) {
	unlock := s.objects.Lock(certCreateLock)
	defer unlock()
	if r.Context().Err() != nil { // the browser left while waiting for its turn
		return b, nil, false
	}
	certDER, key, err := certutil.Create(f.req, s.d.Now())
	if err != nil {
		// The form was checked: this is the generator or the signature.
		s.d.Audit.Slog().Error("certificate not created", "hub", d.Hub, "reason", certCreateReason(err))
		s.errorText(w, r, http.StatusInternalServerError, "hubcertcreate.failed", hubURL(certCreatePath, d.Hub))
		return b, nil, false
	}
	name := map[string]string{certUseCA: "ca", certUseUser: "user"}[f.use]
	if name == "" {
		name = "certificate"
	}
	b = certBundle{Hub: d.Hub, Use: f.use, User: f.user, Format: f.format}
	switch f.format {
	case "p12":
		b.Name, b.Type = name+".p12", "application/x-pkcs12"
		b.Data, err = certutil.BundlePKCS12(certDER, key, f.password)
		if errors.Is(err, certutil.ErrP12Encode) {
			s.certCreateAgain(w, r, sess, d, map[string]string{"p12_password": s.text(r, "hubcertcreate.p12_password_bad", maxP12Password)}, http.StatusBadRequest)
			return b, nil, false
		}
	default:
		b.Name, b.Type = name+".zip", "application/zip"
		b.Data, err = certutil.BundleZIP(name, certDER, key, s.d.Now())
	}
	if err != nil {
		s.d.Audit.Slog().Error("certificate file not written", "hub", d.Hub, "format", f.format)
		s.errorText(w, r, http.StatusInternalServerError, "hubcertcreate.failed", hubURL(certCreatePath, d.Hub))
		return b, nil, false
	}
	return b, certDER, true
}

// certCreateReason is the class of an error of certutil.Create for the log: a
// fixed word, never the text of the error, which comes from the libraries
// that handled the keys.
func certCreateReason(err error) string {
	for reason, class := range map[string]error{
		"common name": certutil.ErrNoCommonName, "serial": certutil.ErrSerial, "days": certutil.ErrDays,
		"bits": certutil.ErrBits, "issuer": certutil.ErrNoKey,
	} {
		if errors.Is(err, class) {
			return reason
		}
	}
	return "generation or signature"
}

// certBundleKept adds to the text of a write whose outcome is not known that
// the certificate with its key can still be downloaded. A nil display (the
// state could not be read) becomes the text that says so, then the note.
func (s *Server) certBundleKept(r *http.Request, display *WriteDisplay) *WriteDisplay {
	note := s.text(r, "hubcertcreate.uncertain_keep")
	if display == nil {
		return &WriteDisplay{Text: s.text(r, "write.uncertain_unreadable") + "\n" + note}
	}
	return &WriteDisplay{Text: display.Text + "\n" + note}
}

// hubCertCreateDownload hands over the certificate the session created in the
// Hub, with its key, and forgets it: the first download that goes through is
// the only one. With none (downloaded, expired, of another session or Hub) it
// is a 404 that says the key does not exist any more. A HEAD request, which
// has no body to carry the file, leaves it where it is.
func (s *Server) hubCertCreateDownload(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	hub := hubFrom(r.Context()).Name
	gone := func() { s.errorText(w, r, http.StatusNotFound, "hubcertcreate.gone", hubURL(certCreatePath, hub)) }
	head := func(b certBundle, size int) {
		w.Header().Set("Content-Type", b.Type)
		w.Header().Set("Content-Disposition", `attachment; filename="`+b.Name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(size))
	}
	if r.Method != http.MethodGet {
		b, ok := s.certBundles.Peek(sess.ID)
		if !ok || !asciiEqualFold(b.Hub, hub) {
			gone()
			return
		}
		head(b, b.Size)
		return
	}
	b, ok := s.certBundles.Take(sess.ID, hub)
	if !ok {
		gone()
		return
	}
	head(b, len(b.Data))
	if _, err := w.Write(b.Data); err != nil {
		// It did not reach the browser: it waits for another try, within
		// the time it had left.
		s.certBundles.Restore(sess.ID, b)
		return
	}
	s.audit(r, audit.Event{Action: "certificate_bundle_downloaded", Role: roleOf(sess), Hub: b.Hub, Detail: b.Format, Result: "ok"})
}
