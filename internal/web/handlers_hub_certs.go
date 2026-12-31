// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Certificates page of a Virtual Hub: the CAs it trusts (EnumCa, GetCa),
// the page of one of them and its download. A CA is known by its key, the
// number the server gives it; the key is the address of the certificate in the
// server, so one that was deleted can come back for another certificate.

// errCANotFound is the server saying that the CA of the key is not there
// (ERR_OBJECT_NOT_FOUND).
const errCANotFound = 29

// noChangeCertList is the Admin Option that keeps a Virtual Hub Administrator
// from adding and deleting trusted CAs.
const noChangeCertList = "no_change_cert_list"

// hubCertsNotices are the notices the list of the CAs shows, by catalog key;
// the value tells whether the notice warns.
var hubCertsNotices = map[string]bool{
	"hubcerts.gone":        false,
	"hubcerts.deleted":     false,
	"hubcerts.changed":     true,
	"hubcerts.not_deleted": true,
	"hubcerts.unverified":  true,
}

// caAddNotice is the notice that follows an addition. It is not in
// hubCertsNotices: it is no text of its own but a marker, and the page reads
// the counts from the query (caAddLines).
const caAddNotice = "hubcerts.add_result"

// hubCertsTabs are the tabs of the Certificates page.
func hubCertsTabs(hub string) []Tab {
	tabs := []Tab{{Path: "/hub/certs", Key: "hubcerts.tab_ca"}, {Path: "/hub/certs/crl", Key: "hubcerts.tab_crl"}, {Path: certCreatePath, Key: "hubcerts.tab_create"}}
	for i := range tabs {
		tabs[i].Href = hubURL(tabs[i].Path, hub)
	}
	return tabs
}

// caKeyParam is the key of the CA the request is about: the key query
// parameter, once, in decimal, from 1 to 2^32-1. ok is false for anything
// else: the page answers 400 before any call to the server.
func caKeyParam(r *http.Request) (uint32, bool) {
	vals := r.URL.Query()["key"]
	if len(vals) != 1 {
		return 0, false
	}
	return parseCAKey(vals[0])
}

// parseCAKey reads the key of a CA: decimal, from 1 to 2^32-1.
func parseCAKey(v string) (uint32, bool) {
	k, err := strconv.ParseUint(v, 10, 32)
	if err != nil || k == 0 {
		return 0, false
	}
	return uint32(k), true
}

// isCAGone reports whether err is the server saying that the CA is not there.
func isCAGone(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == errCANotFound
}

// readCAs reads the trusted CAs of the Hub, in the server's order.
func (s *Server) readCAs(ctx context.Context, cred rpc.Credential, hub string) ([]rpcapi.HubEnumCAItem, error) {
	got, err := s.d.API.EnumCa(ctx, cred, rpcapi.HubEnumCA{HubName: hub})
	return got.CAList, err
}

// caFingerprints is the SHA-256 of the certificate of each CA of items, by
// key, from GetCa. A CA that is gone in the meantime (the server's 29) is left
// out; any other error is returned.
func (s *Server) caFingerprints(ctx context.Context, cred rpc.Credential, hub string, items []rpcapi.HubEnumCAItem) (map[uint32]string, error) {
	out := make(map[uint32]string, len(items))
	for _, it := range items {
		got, err := s.d.API.GetCa(ctx, cred, rpcapi.HubGetCA{HubName: hub, Key: it.Key})
		if isCAGone(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		out[it.Key] = rpc.Fingerprint(got.Cert)
	}
	return out, nil
}

// readCAList reads the trusted CAs of the Hub and the fingerprint of each
// (readCAs, caFingerprints). method is the call that failed when err is not
// nil, the last one made otherwise.
func (s *Server) readCAList(ctx context.Context, cred rpc.Credential, hub string) (items []rpcapi.HubEnumCAItem, fps map[uint32]string, method string, err error) {
	method = "EnumCa"
	if items, err = s.readCAs(ctx, cred, hub); err != nil {
		return nil, nil, method, err
	}
	method = "GetCa"
	fps, err = s.caFingerprints(ctx, cred, hub, items)
	return items, fps, method, err
}

// caRow is a CA of the list.
type caRow struct {
	Key             uint32
	Subject, Issuer string
	// SHA256 is the fingerprint of the certificate, "" when the server no
	// longer has the CA: the row then has no button to delete it.
	SHA256 string
	// Expires is zero when the server has no date.
	Expires time.Time
	Expired bool
}

// certsLine is one line of the outcome of an addition.
type certsLine struct {
	Text string
	Warn bool
}

// hubCertsData is the model of the list of the CAs. Block is the Admin Option
// that keeps the Virtual Hub Administrator from changing the list, "" when
// nothing does. Results are the lines of the outcome of an addition.
type hubCertsData struct {
	hubPage
	Rows    []caRow
	Block   string
	Results []certsLine
}

// CAURL is the URL of the page of the CA.
func (d hubCertsData) CAURL(key uint32) string { return caURL("/hub/certs/ca", d.Hub, key) }

// caURL is the URL of the page at path about the CA key of the Hub hub.
func caURL(path, hub string, key uint32) string {
	return path + "?" + url.Values{"hub": {hub}, "key": {strconv.FormatUint(uint64(key), 10)}}.Encode()
}

// fillCerts puts the CAs items, with their fingerprints fps (caFingerprints),
// the tabs and the Admin Option block into d.
func (s *Server) fillCerts(sess *Session, d *hubCertsData, items []rpcapi.HubEnumCAItem, fps map[uint32]string) {
	now := s.d.Now()
	for _, it := range items {
		row := caRow{Key: it.Key, Subject: it.SubjectName, Issuer: it.IssuerName, SHA256: fps[it.Key], Expires: realTime(it.Expires)}
		row.Expired = !row.Expires.IsZero() && row.Expires.Before(now)
		d.Rows = append(d.Rows, row)
	}
	d.Tabs = hubCertsTabs(d.Hub)
	if d.Opts.blocks(sess, noChangeCertList) {
		d.Block = noChangeCertList
	}
}

// certsPage reads the CAs of the Hub of d, already opened, into d. When it
// returns false it has answered the request.
func (s *Server) certsPage(w http.ResponseWriter, r *http.Request, sess *Session, d *hubCertsData) bool {
	var items []rpcapi.HubEnumCAItem
	var fps map[uint32]string
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) (err error) {
		items, fps, method, err = s.readCAList(ctx, sess.Cred, d.Hub)
		return err
	})
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return false
	}
	s.fillCerts(sess, d, items, fps)
	return true
}

// hubCerts is the list of the trusted CAs of the Hub.
func (s *Server) hubCerts(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubCertsData
	if !s.openHubPage(w, r, sess, &d.hubPage) || !s.certsPage(w, r, sess, &d) {
		return
	}
	s.noticeIn(r, &d.hubPage, hubCertsNotices)
	if r.URL.Query().Get("notice") == caAddNotice {
		d.Results = s.caAddLines(r)
	}
	// A CA created here waits for the download of its key.
	d.CertBundle = s.certBundleURL(sess, d.Hub, func(b certBundle) bool { return b.Use == certUseCA })
	s.rnd.Page(w, r, "hub_certs", d)
}

// hubCAData is the model of the page of a CA. Sum is nil when the server's
// certificate cannot be read.
type hubCAData struct {
	hubPage
	Key uint32
	Sum *certutil.Summary
	// SHA256 is the fingerprint of the certificate the page shows: the one
	// the form to delete sends back.
	SHA256 string
	Block  string
}

// ListURL is the URL of the list of the CAs.
func (d hubCAData) ListURL() string { return hubURL("/hub/certs", d.Hub) }

// PEMURL is the URL of the download of the certificate.
func (d hubCAData) PEMURL() string { return caURL("/hub/certs/ca.pem", d.Hub, d.Key) }

// readCA reads the certificate of the CA key. When it returns false it has
// answered the request: 400 for a key that is not one, the failed read, or,
// for a CA that is not there any more, the list with the notice that says so.
func (s *Server) readCA(w http.ResponseWriter, r *http.Request, sess *Session, d *hubPage) (key uint32, der []byte, ok bool) {
	if !s.openHubPage(w, r, sess, d) {
		return 0, nil, false
	}
	key, valid := caKeyParam(r)
	if !valid {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", hubURL("/hub/certs", d.Hub))
		return 0, nil, false
	}
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetCa(ctx, sess.Cred, rpcapi.HubGetCA{HubName: d.Hub, Key: key})
		der = got.Cert
		return err
	})
	if isCAGone(err) {
		http.Redirect(w, r, withNotice(hubURL("/hub/certs", d.Hub), "hubcerts.gone"), http.StatusSeeOther)
		return 0, nil, false
	}
	if s.hubReadErr(w, r, sess, "GetCa", gen, err) {
		return 0, nil, false
	}
	return key, der, true
}

// hubCA is the page of a trusted CA.
func (s *Server) hubCA(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubCAData
	key, der, ok := s.readCA(w, r, sess, &d.hubPage)
	if !ok {
		return
	}
	d.Key, d.Sum, d.SHA256 = key, summaryOf(der), rpc.Fingerprint(der)
	if d.Opts.blocks(sess, noChangeCertList) {
		d.Block = noChangeCertList
	}
	s.rnd.Page(w, r, "hub_ca", d)
}

// hubCAPEM downloads the certificate of a CA as PEM. The file name is fixed:
// never the subject, which can hold anything.
func (s *Server) hubCAPEM(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubPage
	_, der, ok := s.readCA(w, r, sess, &d)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="ca.pem"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// caAddResult is the outcome of an addition: the certificates added, those
// the list already had (the file's repeats too), those sent that the list
// does not have afterwards (the server adds nothing, and says nothing, when
// the list is full), of those added, the ones that are not a CA's, and the
// ones not sent because the server refused one after others went in.
type caAddResult struct{ Added, Present, Missed, NotCA, Refused int }

// caAddURL is the list of the CAs with the outcome res of an addition.
func caAddURL(hub string, res caAddResult) string {
	u := withNotice(hubURL("/hub/certs", hub), caAddNotice)
	for _, c := range []struct {
		name string
		n    int
	}{{"added", res.Added}, {"present", res.Present}, {"missed", res.Missed}, {"notca", res.NotCA}, {"refused", res.Refused}} {
		if c.n > 0 {
			u += "&" + c.name + "=" + strconv.Itoa(c.n)
		}
	}
	return u
}

// caAddLines are the lines of the outcome of an addition, from the counts in
// the query: one for each that is not 0. A value that is not a number, or is
// negative, counts as 0.
func (s *Server) caAddLines(r *http.Request) []certsLine {
	count := func(name string) int {
		n, err := strconv.Atoi(r.URL.Query().Get(name))
		if err != nil || n < 0 {
			return 0
		}
		return n
	}
	var out []certsLine
	for _, l := range []struct {
		name, key string
		warn      bool
	}{
		{"added", "hubcerts.added", false}, {"present", "hubcerts.present", false},
		{"missed", "hubcerts.missed", true}, {"notca", "hubcerts.not_ca", true}, {"refused", "hubcerts.refused", true},
	} {
		if n := count(l.name); n > 0 {
			out = append(out, certsLine{Text: s.text(r, l.key, n), Warn: l.warn})
		}
	}
	return out
}

// caMultipart reads the form of an addition: the file "cert" (see
// pemMultipart).
func (s *Server) caMultipart() func(http.Handler) http.Handler {
	return s.pemMultipart(map[string]int{"cert": certificateFileLimit}, []string{"csrf", "hub"}, s.caInputError)
}

// caInputError shows a request the form of an addition cannot have sent as
// such (malformed, too large). It runs before the CSRF check, so it must not
// call the VPN server.
func (s *Server) caInputError(w http.ResponseWriter, r *http.Request, key string, status int) {
	back := "/hubs"
	if sess, ok := SessionFrom(r.Context()); ok && sess.Cred.Username != "" {
		back = "/hub/certs"
	}
	if key == "cert.invalid_pem" { // the CA form takes DER too, and no key
		key = "hubcerts.invalid_cert"
	}
	s.errorText(w, r, status, key, back)
}

// caPresent reports whether the Hub's list has the certificate of the
// fingerprint fp, from a fresh read of the list.
func (s *Server) caPresent(ctx context.Context, cred rpc.Credential, hub, fp string) (bool, error) {
	_, fps, _, err := s.readCAList(ctx, cred, hub)
	if err != nil {
		return false, err
	}
	for _, have := range fps {
		if have == fp {
			return true, nil
		}
	}
	return false, nil
}

// caCurrent is the reconciliation text of an AddCa whose outcome is not
// known: whether the Hub has the certificate of that fingerprint now. Nil
// when it could not be read.
func (s *Server) caCurrent(r *http.Request, sess *Session, hub, subject, fp string) *WriteDisplay {
	present := false
	ok := s.reconcile(r.Context(), func(ctx context.Context) (err error) {
		present, err = s.caPresent(ctx, sess.Cred, hub, fp)
		return err
	})
	switch {
	case !ok:
		return nil
	case present:
		return &WriteDisplay{Text: s.text(r, "hubcerts.current_present", isolate(subject))}
	}
	return &WriteDisplay{Text: s.text(r, "hubcerts.current_absent", isolate(subject))}
}

// sentCA is a certificate AddCa was called for.
type sentCA struct {
	fp   string
	isCA bool
}

// caAddHooks are what a caller of addCAs does besides the addition itself:
// the creation of a certificate keeps the file with its key only when the
// server may have the certificate. Both may be nil.
type caAddHooks struct {
	// Accepted is called after the server took an AddCa, before the list is
	// read again.
	Accepted func()
	// Uncertain is called for an AddCa whose outcome is not known, with the
	// text the page is about to show (nil when the list could not be read),
	// and returns the one to show.
	Uncertain func(display *WriteDisplay) *WriteDisplay
}

// openCAWrite opens the Hub of the request into d for a change of its trusted
// CAs: the Admin Option that keeps a Virtual Hub Administrator from it is a
// 403 before any write. The caller holds the lock of the Hub. When it returns
// false it has answered the request.
func (s *Server) openCAWrite(w http.ResponseWriter, r *http.Request, sess *Session, d *hubCertsData) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	if d.Opts.blocks(sess, noChangeCertList) {
		s.hubDenied(w, r, noChangeCertList)
		return false
	}
	return true
}

// hubCAAdd adds the certificates of the uploaded file to the trusted CAs
// (addCAs). The file is read for its certificates only: anything else in it, a
// private key included, is never shown, logged or audited.
func (s *Server) hubCAAdd(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	files, ok := pemFilesFrom(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubCertsData
	if !s.openCAWrite(w, r, sess, &d) {
		return
	}
	ders, err := certutil.AllCertificates(files["cert"])
	if err != nil {
		key := "hubcerts.invalid_cert"
		if errors.Is(err, certutil.ErrNoCert) {
			key = "hubcerts.no_cert"
		}
		if !s.certsPage(w, r, sess, &d) {
			return
		}
		d.Errors = map[string]string{"cert": s.text(r, key)}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "hub_certs", d)
		return
	}
	if res, done := s.addCAs(w, r, sess, d.Hub, ders, caAddHooks{}); done {
		s.redirect(w, r, caAddURL(d.Hub, res))
	}
}

// addCAs adds the certificates ders to the trusted CAs of the Hub hub, which
// the caller opened with openCAWrite under the lock of the Hub: the write of
// the upload form and of the creation of a CA. AddCa answers with no error
// when it adds nothing (a certificate the list has, a list that is full), so
// the outcome is read from the list afterwards. done is false when it has
// answered the request; otherwise the caller answers with res.
func (s *Server) addCAs(w http.ResponseWriter, r *http.Request, sess *Session, hub string, ders [][]byte, hooks caAddHooks) (res caAddResult, done bool) {
	var have map[uint32]string
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) (err error) {
		_, have, method, err = s.readCAList(ctx, sess.Cred, hub)
		return err
	})
	if s.hubReadErr(w, r, sess, method, gen, err) {
		return res, false
	}
	known := make(map[string]bool, len(have)+len(ders))
	for _, fp := range have {
		known[fp] = true
	}
	var sent []sentCA
	// After a refusal that follows earlier successes nothing more is sent:
	// the rest is counted, the list is read again and the page says what went
	// in and what did not (spec 8).
	stopped := false
	for _, der := range ders {
		sum, err := certutil.Summarize(der)
		if err != nil { // AllCertificates parsed it
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
			return res, false
		}
		if known[sum.SHA256] { // in the list, or earlier in the file
			res.Present++
			continue
		}
		known[sum.SHA256] = true
		if stopped {
			res.Refused++
			continue
		}
		outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "AddCa"}, func(ctx context.Context) error {
			_, err := s.d.API.AddCa(ctx, sess.Cred, rpcapi.HubAddCA{HubName: hub, Cert: der})
			return err
		})
		s.audit(r, audit.Event{Action: "ca_added", Role: roleOf(sess), Hub: hub, Object: sum.Subject, Detail: sum.SHA256, Method: "AddCa", Result: outcome.Result()})
		switch outcome {
		case WriteOK:
			sent = append(sent, sentCA{fp: sum.SHA256, isCA: sum.IsCA})
			if hooks.Accepted != nil {
				hooks.Accepted()
			}
			continue
		case WriteUncertain:
			display := s.caCurrent(r, sess, hub, sum.Subject, sum.SHA256)
			if hooks.Uncertain != nil {
				display = hooks.Uncertain(display)
			}
			s.renderWriteResult(w, r, sess, "AddCa", outcome, err, display)
		default:
			if len(sent) > 0 && !isHubNotFound(err) {
				stopped = true
				res.Refused++
				continue
			}
			if !s.hubGone(w, r, sess, err) {
				s.hubWriteFailed(w, r, sess, "AddCa", outcome, err, nil, noChangeCertList)
			}
		}
		return res, false
	}
	if len(sent) > 0 {
		var after map[uint32]string
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) (err error) {
			_, after, method, err = s.readCAList(ctx, sess.Cred, hub)
			return err
		})
		if s.hubReadErr(w, r, sess, method, gen, err) {
			return res, false
		}
		there := make(map[string]bool, len(after))
		for _, fp := range after {
			there[fp] = true
		}
		for _, c := range sent {
			switch {
			case !there[c.fp]:
				res.Missed++
			case !c.isCA:
				res.Added++
				res.NotCA++
			default:
				res.Added++
			}
		}
	}
	return res, true
}

// caDeleteForm reads the form of a deletion: the key, the SHA-256 of the
// certificate the page showed (64 lowercase hex digits) and the confirmation
// ("" or "yes"). ok is false for anything else.
func caDeleteForm(r *http.Request) (key uint32, fp string, confirmed, ok bool) {
	vals := [3]string{}
	for i, name := range []string{"key", "sha256", "confirm"} {
		v, single := formValue(r.PostForm, name)
		if !single {
			return 0, "", false, false
		}
		vals[i] = v
	}
	key, valid := parseCAKey(vals[0])
	if !valid || len(vals[1]) != 64 || (vals[2] != "" && vals[2] != "yes") {
		return 0, "", false, false
	}
	for _, c := range vals[1] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return 0, "", false, false
		}
	}
	return key, vals[1], vals[2] == "yes", true
}

// hubCADelete deletes a trusted CA, and only the one the form shows (spec
// 2, 4.5): the key is the address of the certificate in the server and, after
// a deletion, it can come back for another one. So, under the lock of the Hub,
// a fresh GetCa must still give the certificate of the fingerprint the form
// sends; otherwise nothing is deleted. After the server's OK the list is read
// again to see that the certificate is gone.
func (s *Server) hubCADelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	key, fp, confirmed, ok := caDeleteForm(r)
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubPage
	if !s.openHubPage(w, r, sess, &d) {
		return
	}
	if d.Opts.blocks(sess, noChangeCertList) {
		s.hubDenied(w, r, noChangeCertList)
		return
	}
	list := hubURL("/hub/certs", d.Hub)
	var der []byte
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetCa(ctx, sess.Cred, rpcapi.HubGetCA{HubName: d.Hub, Key: key})
		der = got.Cert
		return err
	})
	if isCAGone(err) {
		s.redirect(w, r, withNotice(list, "hubcerts.gone"))
		return
	}
	if s.hubReadErr(w, r, sess, "GetCa", gen, err) {
		return
	}
	if rpc.Fingerprint(der) != fp {
		s.d.Audit.Slog().Info("CA not deleted: the key is now another certificate's", "hub", d.Hub, "method", "DeleteCa", "key", key)
		s.redirect(w, r, withNotice(list, "hubcerts.changed"))
		return
	}
	subject := fp
	if sum := summaryOf(der); sum != nil {
		subject = sum.Subject
	}
	if !confirmed {
		s.confirm(w, r, ConfirmData{
			TitleKey: "hubcerts.delete_head", BodyKey: "hubcerts.delete_body", Args: []any{isolate(subject)},
			Action: "/hub/certs/delete", Fields: map[string]string{"hub": d.Hub, "key": strconv.FormatUint(uint64(key), 10), "sha256": fp},
			Back: list, Danger: true, Notes: []ConfirmNote{{Text: s.text(r, "hubcerts.delete_fp", fp)}},
		})
		return
	}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DeleteCa"}, func(ctx context.Context) error {
		_, err := s.d.API.DeleteCa(ctx, sess.Cred, rpcapi.HubDeleteCA{HubName: d.Hub, Key: key})
		return err
	})
	s.audit(r, audit.Event{Action: "ca_deleted", Role: roleOf(sess), Hub: d.Hub, Object: subject, Detail: fp, Method: "DeleteCa", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		// The outcome is what the list says: the server answers OK for a
		// certificate it did not delete (a Cluster Controller).
		stays := false
		gen, err := s.withRPC(r.Context(), func(ctx context.Context) (err error) {
			stays, err = s.caPresent(ctx, sess.Cred, d.Hub, fp)
			return err
		})
		switch {
		case err != nil:
			// The request went through, and the audit says so: a page of
			// errors would say the opposite. The list shows what there is.
			s.observe(gen, err)
			s.redirect(w, r, withNotice(list, "hubcerts.unverified"))
		case stays:
			s.redirect(w, r, withNotice(list, "hubcerts.not_deleted"))
		default:
			s.redirect(w, r, withNotice(list, "hubcerts.deleted"))
		}
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "DeleteCa", outcome, err, s.caCurrent(r, sess, d.Hub, subject, fp))
	default:
		if isCAGone(err) { // deleted meanwhile
			s.redirect(w, r, withNotice(list, "hubcerts.gone"))
			return
		}
		if s.hubGone(w, r, sess, err) {
			return
		}
		s.hubWriteFailed(w, r, sess, "DeleteCa", outcome, err, nil, noChangeCertList)
	}
}
