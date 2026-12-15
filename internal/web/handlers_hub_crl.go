// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/crl"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The "Revoked certificates" tab of the Certificates page of a Virtual Hub:
// the Hub's certificate revocation list (EnumCrl). The server knows an entry
// by its key, which does not tell the entries apart (spec 3.2): every entry
// without a serial number has the same key, and GetCrl, SetCrl and DelCrl with
// it reach the first of them in the list; the key of an entry with a serial
// number can come back for another entry once that one is gone. So the list
// offers Edit and Delete only on the first row of a key, every write checks
// that the key still has the entry the page showed, and the outcome is read
// by counting the rows of the list equal to the entry.

// errCRLNotFound is the server saying that the entry of the key is not there
// (ERR_OBJECT_NOT_FOUND).
const errCRLNotFound = 29

// noChangeCRLList is the Admin Option that keeps a Virtual Hub Administrator
// from adding, changing and deleting revoked certificates.
const noChangeCRLList = "no_change_crl_list"

// hubCRLNotices are the notices the list of the revoked certificates shows,
// by catalog key; the value tells whether the notice warns.
var hubCRLNotices = map[string]bool{
	"hubcrl.added":          false,
	"hubcrl.not_added":      true,
	"hubcrl.not_added_full": true,
	"hubcrl.saved":          false,
	"hubcrl.not_saved":      true,
	"hubcrl.deleted":        false,
	"hubcrl.not_deleted":    true,
	"hubcrl.gone":           false,
	"hubcrl.changed":        true,
	"hubcrl.unverified":     true,
}

// crlLimit is how many entries the server's list holds (MAX_HUB_CRLS): with
// that many AddCrl adds nothing and answers with no error. It is a variable
// only for a test to lower it.
var crlLimit = 4096

// The longest values of the form of an entry: a name field in characters, the
// serial number in bytes (after its leading zeros are dropped). The server
// sets no limit of its own beyond the size of the packet; these are enough
// for every real certificate.
const (
	crlNameMax   = 255
	crlSerialMax = 64
)

// readCRLs reads the entries of the Hub's revoked certificates, in the
// server's order.
func (s *Server) readCRLs(ctx context.Context, cred rpc.Credential, hub string) ([]rpcapi.EnumCrlItem, error) {
	got, err := s.d.API.EnumCrl(ctx, cred, rpcapi.EnumCrl{HubName: hub})
	return got.CRLList, err
}

// crlInfoToken is what ties a button of the list to the entry it was drawn
// for: the SHA-256 of the entry's summary (CrlInfo) as the server gave it, in
// lower-case hexadecimal. The page the button opens compares it with the
// summary of the key now.
func crlInfoToken(info string) string {
	sum := sha256.Sum256([]byte(info))
	return hex.EncodeToString(sum[:])
}

// crlRow is an entry of the list. Token is crlInfoToken(Info). First tells
// whether it is the first row of its key, the entry the server acts on when it
// is given that key: only that one can be changed or deleted.
type crlRow struct {
	Key   uint32
	Info  string
	Token string
	First bool
}

// hubCRLData is the model of the list of the revoked certificates. Block is
// the Admin Option that keeps the Virtual Hub Administrator from changing the
// list, "" when nothing does. Lines are the lines of the outcome of a write.
type hubCRLData struct {
	hubPage
	Rows  []crlRow
	Block string
	Lines []certsLine
}

// NewURL is the URL of the page to add an entry.
func (d hubCRLData) NewURL() string { return hubURL("/hub/certs/crl/new", d.Hub) }

// EditURL is the URL of the page to change the entry row.
func (d hubCRLData) EditURL(row crlRow) string {
	return "/hub/certs/crl/edit?" + url.Values{
		"hub": {d.Hub}, "key": {strconv.FormatUint(uint64(row.Key), 10)}, "token": {row.Token},
	}.Encode()
}

// AnyAmbiguous tells that some row cannot be changed or deleted because an
// earlier row has its key, which the note under the list explains. Under the
// Admin Option no row can, for that reason alone.
func (d hubCRLData) AnyAmbiguous() bool {
	return d.Block == "" && slices.ContainsFunc(d.Rows, func(row crlRow) bool { return !row.First })
}

// fillCRL puts the entries items, the tabs and the Admin Option block into d.
func (s *Server) fillCRL(sess *Session, d *hubCRLData, items []rpcapi.EnumCrlItem) {
	seen := map[uint32]bool{}
	for _, it := range items {
		d.Rows = append(d.Rows, crlRow{Key: it.Key, Info: it.CrlInfo, Token: crlInfoToken(it.CrlInfo), First: !seen[it.Key]})
		seen[it.Key] = true
	}
	d.Tabs = hubCertsTabs(d.Hub)
	if d.Opts.blocks(sess, noChangeCRLList) {
		d.Block = noChangeCRLList
	}
}

// hubCRL is the list of the revoked certificates of the Hub.
func (s *Server) hubCRL(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubCRLData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	var items []rpcapi.EnumCrlItem
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) (err error) {
		items, err = s.readCRLs(ctx, sess.Cred, d.Hub)
		return err
	})
	if s.hubReadErr(w, r, sess, "EnumCrl", gen, err) {
		return
	}
	s.fillCRL(sess, &d, items)
	s.noticeIn(r, &d.hubPage, hubCRLNotices)
	s.rnd.Page(w, r, "hub_crl", d)
}

// crlFieldKind is what a field of an entry holds.
type crlFieldKind int

const (
	crlName   crlFieldKind = iota // text, matched without regard to case
	crlSerial                     // hexadecimal, from 1 to crlSerialMax bytes
	crlDigest                     // hexadecimal, Size bytes
)

// crlFieldDef is a field of the form of an entry: Name is the name of the
// text field (the box is "use_"+Name), Label the catalog key of its label.
type crlFieldDef struct {
	Name, Label string
	Kind        crlFieldKind
	Size        int // bytes of a crlDigest
}

// crlFields are the nine fields of an entry, in the order Server Manager
// shows them.
var crlFields = []crlFieldDef{
	{"cn", "hubcrl.f_cn", crlName, 0}, {"o", "hubcrl.f_o", crlName, 0}, {"ou", "hubcrl.f_ou", crlName, 0},
	{"c", "hubcrl.f_c", crlName, 0}, {"st", "hubcrl.f_st", crlName, 0}, {"l", "hubcrl.f_l", crlName, 0},
	{"serial", "hubcrl.f_serial", crlSerial, 0},
	{"md5", "hubcrl.f_md5", crlDigest, 16}, {"sha1", "hubcrl.f_sha1", crlDigest, 20},
}

// check is the catalog key of what is wrong with the value v of a checked
// field, "" when it is fine (spec 3.5 and 8).
func (d crlFieldDef) check(v string) string {
	if strings.TrimSpace(v) == "" {
		return "hubcrl.required"
	}
	if d.Kind == crlName {
		switch key := userTextKey(strings.TrimSpace(v)); key {
		case "hubuser.text_long":
			return "hubcrl.too_long"
		default:
			return key
		}
	}
	b, err := crl.ParseHex(v)
	switch {
	case err != nil:
		return "hubcrl.bad_hex"
	case len(b) == 0: // only separators
		return "hubcrl.required"
	case d.Kind == crlSerial && len(crl.NormalizeSerial(b)) > crlSerialMax:
		return "hubcrl.too_long"
	case d.Kind == crlDigest && len(b) != d.Size:
		return "hubcrl.bad_length"
	}
	return ""
}

// crlForm is the form of an entry as posted: which fields are checked and
// what each holds (as typed, also when it is not checked), and, when an entry
// is being changed, its key and the fingerprint of the entry that was shown.
type crlForm struct {
	Use   map[string]bool
	Value map[string]string
	Key   uint32
	FP    string
}

// isFingerprint reports whether v is 64 lower-case hexadecimal digits.
func isFingerprint(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// parseCRLForm reads the form of an entry from r.PostForm. The second value
// is the catalog key of the error of each field that is checked and wrong
// (crlFieldDef.check), by field name; the names "key" and "fp" are a key or a
// fingerprint that is not one (error.bad_request): not a mistake of the user.
func parseCRLForm(r *http.Request) (crlForm, map[string]string) {
	f := crlForm{Use: map[string]bool{}, Value: map[string]string{}}
	errs := map[string]string{}
	// Each of the two is there once: a repeated one is not read as its first.
	if v, single := formValue(r.PostForm, "key"); !single {
		errs["key"] = "error.bad_request"
	} else if v != "" {
		if k, ok := parseCAKey(v); ok {
			f.Key = k
		} else {
			errs["key"] = "error.bad_request"
		}
	}
	if v, single := formValue(r.PostForm, "fp"); !single {
		errs["fp"] = "error.bad_request"
	} else if v != "" {
		if isFingerprint(v) {
			f.FP = v
		} else {
			errs["fp"] = "error.bad_request"
		}
	}
	for _, fd := range crlFields {
		f.Use[fd.Name] = r.PostForm.Get("use_"+fd.Name) == "1"
		f.Value[fd.Name] = r.PostForm.Get(fd.Name)
		if f.Use[fd.Name] {
			if key := fd.check(f.Value[fd.Name]); key != "" {
				errs[fd.Name] = key
			}
		}
	}
	return f, errs
}

// Entry is the entry the form describes: the checked fields only. A value
// that does not read (parseCRLForm reports it) counts as absent.
func (f crlForm) Entry() crl.Entry {
	var e crl.Entry
	for _, fd := range crlFields {
		if !f.Use[fd.Name] {
			continue
		}
		v := f.Value[fd.Name]
		b, _ := crl.ParseHex(v)
		switch fd.Name {
		case "cn":
			e.CN = v
		case "o":
			e.O = v
		case "ou":
			e.OU = v
		case "c":
			e.C = v
		case "st":
			e.ST = v
		case "l":
			e.L = v
		case "serial":
			e.Serial = b
		case "md5":
			e.MD5 = b
		case "sha1":
			e.SHA1 = b
		}
	}
	return e
}

// fromEntry is the form that shows e: the fields e has are checked and
// filled, the others unchecked and empty. key and fp are those of the entry
// being changed, 0 and "" for a new one.
func fromEntry(e crl.Entry, key uint32, fp string) crlForm {
	c := e.Canonical()
	f := crlForm{Use: map[string]bool{}, Value: map[string]string{}, Key: key, FP: fp}
	set := func(name, v string) {
		if v != "" {
			f.Use[name], f.Value[name] = true, v
		}
	}
	set("cn", c.CN)
	set("o", c.O)
	set("ou", c.OU)
	set("c", c.C)
	set("st", c.ST)
	set("l", c.L)
	set("serial", crl.HexText(c.Serial))
	set("md5", crl.HexText(c.MD5))
	set("sha1", crl.HexText(c.SHA1))
	return f
}

// hidden is the form as the fields a confirmation page sends back.
func (f crlForm) hidden(hub string) map[string]string {
	m := map[string]string{"hub": hub, "action": "save"}
	if f.Key != 0 {
		m["key"], m["fp"] = strconv.FormatUint(uint64(f.Key), 10), f.FP
	}
	for _, fd := range crlFields {
		if f.Use[fd.Name] {
			m["use_"+fd.Name], m[fd.Name] = "1", f.Value[fd.Name]
		}
	}
	return m
}

// crlFieldView is a row of the form as the template shows it.
type crlFieldView struct {
	Name, Label, Hint string
	Hex, Use          bool
	Value, Error      string
}

// hubCRLFormData is the model of the form of an entry. Key and FP are those
// of the entry being changed, 0 and "" when one is being added.
type hubCRLFormData struct {
	hubPage
	Key    uint32
	FP     string
	Fields []crlFieldView
}

// ListURL is the URL of the list of the revoked certificates.
func (d hubCRLFormData) ListURL() string { return hubURL("/hub/certs/crl", d.Hub) }

// crlFieldViews are the rows of the form of f, with the errors errs
// (parseCRLForm).
func (s *Server) crlFieldViews(r *http.Request, f crlForm, errs map[string]string) []crlFieldView {
	out := make([]crlFieldView, 0, len(crlFields))
	for _, fd := range crlFields {
		v := crlFieldView{Name: fd.Name, Label: s.text(r, fd.Label), Hex: fd.Kind != crlName, Use: f.Use[fd.Name], Value: f.Value[fd.Name]}
		switch fd.Kind {
		case crlSerial:
			v.Hint = s.text(r, "hubcrl.hex_hint")
		case crlDigest:
			v.Hint = s.text(r, "hubcrl.hex_hint_digest", fd.Size)
		}
		if key := errs[fd.Name]; key != "" {
			if key == "hubcrl.bad_length" {
				v.Error = s.text(r, key, fd.Size)
			} else {
				v.Error = s.text(r, key)
			}
		}
		out = append(out, v)
	}
	return out
}

// crlFormPage shows the form of d with status. f is what the fields hold,
// errs their errors, certErr the catalog key of the error of the file field
// ("" for none).
func (s *Server) crlFormPage(w http.ResponseWriter, r *http.Request, status int, d *hubCRLFormData, f crlForm, errs map[string]string, certErr string) {
	d.Key, d.FP = f.Key, f.FP
	d.Fields = s.crlFieldViews(r, f, errs)
	if certErr != "" {
		d.Errors = map[string]string{"cert": s.text(r, certErr)}
	}
	s.rnd.PageStatus(w, r, status, "hub_crl_edit", d)
}

// hubCRLNew is the form to add an entry.
func (s *Server) hubCRLNew(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubCRLFormData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	if d.Opts.blocks(sess, noChangeCRLList) {
		s.hubDenied(w, r, noChangeCRLList)
		return
	}
	s.crlFormPage(w, r, http.StatusOK, &d, crlForm{}, nil, "")
}

// crlMultipart reads the form of an entry: the file "cert" (see
// pemMultipart).
func (s *Server) crlMultipart() func(http.Handler) http.Handler {
	return s.pemMultipart(map[string]int{"cert": certificateFileLimit}, []string{
		"csrf", "hub", "key", "fp", "action", "confirm",
		"use_cn", "cn", "use_o", "o", "use_ou", "ou", "use_c", "c", "use_st", "st", "use_l", "l",
		"use_serial", "serial", "use_md5", "md5", "use_sha1", "sha1",
	}, s.crlInputError)
}

// crlInputError shows a request the form of an entry cannot have sent as such
// (malformed, too large). It runs before the CSRF check, so it must not call
// the VPN server.
func (s *Server) crlInputError(w http.ResponseWriter, r *http.Request, key string, status int) {
	back := "/hubs"
	if sess, ok := SessionFrom(r.Context()); ok && sess.Cred.Username != "" {
		back = "/hub/certs/crl"
	}
	if key == "cert.invalid_pem" { // the form takes DER too, and no key
		key = "hubcrl.invalid_cert"
	}
	s.errorText(w, r, status, key, back)
}

// hubCRLSave is the form of an entry sent: "Load" fills the form from the
// certificate of the file (it writes nothing), "Save" adds the entry, or, when
// the form carries a key, changes the entry that key had when the form was
// drawn.
func (s *Server) hubCRLSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	files, ok := pemFilesFrom(r)
	f, errs := parseCRLForm(r)
	action := r.PostForm.Get("action")
	// A key and a fingerprint come together: the form of an entry being
	// changed sends both, the form of a new one neither.
	if !ok || errs["key"] != "" || errs["fp"] != "" || (f.Key == 0) != (f.FP == "") || (action != "save" && action != "load") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubCRLFormData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	if d.Opts.blocks(sess, noChangeCRLList) {
		s.hubDenied(w, r, noChangeCRLList)
		return
	}
	switch {
	case action == "load":
		s.crlLoad(w, r, &d, f, files["cert"])
	case len(errs) > 0:
		s.crlFormPage(w, r, http.StatusBadRequest, &d, f, errs, "")
	default:
		entry := f.Entry().Canonical()
		if entry.Empty() && r.PostForm.Get("confirm") != "yes" {
			s.confirm(w, r, ConfirmData{
				TitleKey: "hubcrl.empty_head", BodyKey: "hubcrl.empty_warning",
				Action: "/hub/certs/crl/save", Fields: f.hidden(d.Hub), Back: d.ListURL(), Danger: true, Multipart: true,
			})
			return
		}
		if f.Key != 0 {
			s.crlEdit(w, r, sess, d.Hub, f.Key, f.FP, entry)
			return
		}
		s.crlAdd(w, r, sess, d.Hub, entry)
	}
}

// crlLoad shows the form filled from the first certificate of file: its
// fields checked and filled, the others not. The key and fingerprint of f
// stay. A file with no readable certificate is an error under the file field
// and the form stays as it was. Nothing is written, and nothing of the file
// but the certificate's fields is read, shown or logged: a private key in it
// is skipped.
func (s *Server) crlLoad(w http.ResponseWriter, r *http.Request, d *hubCRLFormData, f crlForm, file []byte) {
	der, err := certutil.FirstCertificate(file)
	var e crl.Entry
	if err == nil {
		e, err = crl.FromCertificate(der)
	}
	if err != nil {
		key := "hubcrl.invalid_cert"
		if errors.Is(err, certutil.ErrNoCert) {
			key = "hubcrl.no_cert"
		}
		s.crlFormPage(w, r, http.StatusBadRequest, d, f, nil, key)
		return
	}
	s.crlFormPage(w, r, http.StatusOK, d, fromEntry(e, f.Key, f.FP), nil, "")
}

// crlFirstInfo is the summary (CrlInfo) of the first entry of items with the
// key, the entry the server acts on when it is given that key; ok is false
// when no entry has the key.
func crlFirstInfo(items []rpcapi.EnumCrlItem, key uint32) (info string, ok bool) {
	for _, it := range items {
		if it.Key == key {
			return it.CrlInfo, true
		}
	}
	return "", false
}

// crlChange is what a write does to the list: an entry of the summary Old
// fewer and one of the summary New more. An addition has no Old, a deletion
// no New (""; a summary is never empty). The list can hold equal entries, and
// the keys do not tell the entries apart, so the outcome of a write is read
// as the change of how many entries have each summary (spec 8). Old is the
// server's text of the entry (its CrlInfo before the write), which another
// tool may have stored with spaces the panel's Summary drops; New is the
// Summary of the entry the panel sends, which is the server's text of it.
type crlChange struct {
	Old, New string
}

// crlCount is how many entries of items have the summary info.
func crlCount(items []rpcapi.EnumCrlItem, info string) int {
	n := 0
	for _, it := range items {
		if it.CrlInfo == info {
			n++
		}
	}
	return n
}

// shownBy reports whether the list after shows the change c made to the list
// before. A change into the same entry leaves the count as it was.
func (c crlChange) shownBy(before, after []rpcapi.EnumCrlItem) bool {
	if c.Old == c.New {
		return crlCount(after, c.New) == crlCount(before, c.New)
	}
	if c.Old != "" && crlCount(after, c.Old) != crlCount(before, c.Old)-1 {
		return false
	}
	return c.New == "" || crlCount(after, c.New) == crlCount(before, c.New)+1
}

// crlCheck reads the list again and reports whether it shows the change c
// made to the list before, and how many entries it has.
func (s *Server) crlCheck(ctx context.Context, cred rpc.Credential, hub string, before []rpcapi.EnumCrlItem, c crlChange) (done bool, total int, err error) {
	after, err := s.readCRLs(ctx, cred, hub)
	if err != nil {
		return false, 0, err
	}
	return c.shownBy(before, after), len(after), nil
}

// crlCurrent is the reconciliation text of a write of the change c whose
// outcome is not known: whether the list shows the change now, by the same
// count as after an OK. It names the entry added or written, or the one
// deleted. Nil when the list could not be read.
func (s *Server) crlCurrent(r *http.Request, sess *Session, hub string, before []rpcapi.EnumCrlItem, c crlChange) *WriteDisplay {
	done := false
	ok := s.reconcile(r.Context(), func(ctx context.Context) (err error) {
		done, _, err = s.crlCheck(ctx, sess.Cred, hub, before, c)
		return err
	})
	switch {
	case !ok:
		return nil
	}
	yes, no, entry := "hubcrl.current_saved", "hubcrl.current_not_saved", c.New
	switch {
	case c.Old == "":
		yes, no = "hubcrl.current_added", "hubcrl.current_not_added"
	case c.New == "":
		yes, no, entry = "hubcrl.current_deleted", "hubcrl.current_kept", c.Old
	}
	if done {
		return &WriteDisplay{Text: s.text(r, yes, isolate(entry))}
	}
	return &WriteDisplay{Text: s.text(r, no, isolate(entry))}
}

// crlBefore reads the list before a write, under the lock of the Hub: what
// the outcome is measured against. ok is false when the page is answered
// instead (the read failed) and nothing must be written.
func (s *Server) crlBefore(w http.ResponseWriter, r *http.Request, sess *Session, hub string) (before []rpcapi.EnumCrlItem, ok bool) {
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) (err error) {
		before, err = s.readCRLs(ctx, sess.Cred, hub)
		return err
	})
	return before, !s.hubReadErr(w, r, sess, "EnumCrl", gen, err)
}

// crlOutcome redirects to the list after a write the server answered with OK,
// with the notice the list read again gives: yes when it shows the change c,
// unverified when it cannot be read. no is the notice otherwise; for an
// addition, not_added_full when the list is at its limit.
func (s *Server) crlOutcome(w http.ResponseWriter, r *http.Request, sess *Session, hub string, before []rpcapi.EnumCrlItem, c crlChange, yes, no string) {
	done, total := false, 0
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) (err error) {
		done, total, err = s.crlCheck(ctx, sess.Cred, hub, before, c)
		return err
	})
	notice := no
	switch {
	case err != nil:
		// The request went through, and the audit says so: a page of errors
		// would say the opposite. The list shows what there is.
		s.observe(gen, err)
		notice = "hubcrl.unverified"
	case done:
		notice = yes
	case c.Old == "" && total >= crlLimit:
		notice = "hubcrl.not_added_full"
	}
	s.redirect(w, r, withNotice(hubURL("/hub/certs/crl", hub), notice))
}

// crlAdd adds the entry e (canonical) to the Hub's list. AddCrl answers with
// no error when it adds nothing (a list that is full), so the outcome is what
// a fresh read of the list says: one entry equal to e more than before.
func (s *Server) crlAdd(w http.ResponseWriter, r *http.Request, sess *Session, hub string, e crl.Entry) {
	before, ok := s.crlBefore(w, r, sess, hub)
	if !ok {
		return
	}
	change := crlChange{New: e.Summary()}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "AddCrl"}, func(ctx context.Context) error {
		_, err := s.d.API.AddCrl(ctx, sess.Cred, e.API(hub, 0))
		return err
	})
	s.audit(r, audit.Event{Action: "crl_added", Role: roleOf(sess), Hub: hub, Object: e.Summary(), Detail: e.Fingerprint(), Method: "AddCrl", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.crlOutcome(w, r, sess, hub, before, change, "hubcrl.added", "hubcrl.not_added")
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "AddCrl", outcome, err, s.crlCurrent(r, sess, hub, before, change))
	default:
		if !s.hubGone(w, r, sess, err) {
			s.hubWriteFailed(w, r, sess, "AddCrl", outcome, err, nil, noChangeCRLList)
		}
	}
}

// isCRLGone reports whether err is the server saying that the entry is not
// there.
func isCRLGone(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && api.Code == errCRLNotFound
}

// crlFetch reads the entry of the key with GetCrl. ok is false when the page
// is answered instead: the entry is gone (a redirect to the list with the
// notice) or the read failed.
func (s *Server) crlFetch(w http.ResponseWriter, r *http.Request, sess *Session, hub string, key uint32) (e crl.Entry, ok bool) {
	var got rpcapi.Crl
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) (err error) {
		got, err = s.d.API.GetCrl(ctx, sess.Cred, rpcapi.Crl{HubName: hub, Key: key})
		return err
	})
	if isCRLGone(err) {
		s.redirect(w, r, withNotice(hubURL("/hub/certs/crl", hub), "hubcrl.gone"))
		return e, false
	}
	if s.hubReadErr(w, r, sess, "GetCrl", gen, err) {
		return e, false
	}
	return crl.FromAPI(got), true
}

// crlChanged answers a write that is not done because the key does not point
// at the entry the page showed any more: nothing is written. The log has the
// key, never the entry.
func (s *Server) crlChanged(w http.ResponseWriter, r *http.Request, hub, method string, key uint32) {
	s.d.Audit.Slog().Info("CRL entry not written: the key is now another entry's", "hub", hub, "method", method, "key", key)
	s.redirect(w, r, withNotice(hubURL("/hub/certs/crl", hub), "hubcrl.changed"))
}

// crlShown reads the entry a button of the list was drawn for: the first row
// of the key in the list, the entry the server acts on with that key, must
// have the summary the token was made from (crlInfoToken), and then GetCrl
// gives the entry. A token of a later row of the key is "changed": the
// server would reach another entry. ok is false when the page is answered instead (gone,
// changed, a read that failed); nothing is written, and the log has the key,
// never the entry.
func (s *Server) crlShown(w http.ResponseWriter, r *http.Request, sess *Session, hub string, key uint32, token string) (crl.Entry, bool) {
	var info string
	found := false
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		items, err := s.readCRLs(ctx, sess.Cred, hub)
		info, found = crlFirstInfo(items, key)
		return err
	})
	if s.hubReadErr(w, r, sess, "EnumCrl", gen, err) {
		return crl.Entry{}, false
	}
	if !found {
		s.redirect(w, r, withNotice(hubURL("/hub/certs/crl", hub), "hubcrl.gone"))
		return crl.Entry{}, false
	}
	if crlInfoToken(info) != token {
		s.d.Audit.Slog().Info("CRL entry changed since the list was read", "hub", hub, "key", key)
		s.redirect(w, r, withNotice(hubURL("/hub/certs/crl", hub), "hubcrl.changed"))
		return crl.Entry{}, false
	}
	return s.crlFetch(w, r, sess, hub, key)
}

// singleFP is the only value of a query parameter that must be a fingerprint
// (64 lower-case hexadecimal digits): ok is false for none, two or one that
// is not.
func singleFP(vals []string) (string, bool) {
	if len(vals) != 1 || !isFingerprint(vals[0]) {
		return "", false
	}
	return vals[0], true
}

// hubCRLEdit is the form to change an entry. It is opened from a button of
// the list, which carries the key and the token of the summary it was drawn
// for; the form carries the fingerprint of the entry GetCrl gives now, which
// the save checks again (spec 4.5).
func (s *Server) hubCRLEdit(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	key, okKey := caKeyParam(r)
	token, okToken := singleFP(r.URL.Query()["token"])
	if !okKey || !okToken {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	var d hubCRLFormData
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return
	}
	if d.Opts.blocks(sess, noChangeCRLList) {
		s.hubDenied(w, r, noChangeCRLList)
		return
	}
	e, ok := s.crlShown(w, r, sess, d.Hub, key, token)
	if !ok {
		return
	}
	s.crlFormPage(w, r, http.StatusOK, &d, fromEntry(e, key, e.Fingerprint()), nil, "")
}

// crlEdit changes the entry of the key to e (canonical), and only if the key
// still reaches the entry of the fingerprint fp, the one the form showed: the
// key can come back for another entry, and is shared by the entries without a
// serial number (spec 3.2). The outcome is what a fresh read of the list
// says: one entry equal to e more and one equal to the old entry fewer (as
// many as before when the two are equal).
func (s *Server) crlEdit(w http.ResponseWriter, r *http.Request, sess *Session, hub string, key uint32, fp string, e crl.Entry) {
	cur, ok := s.crlFetch(w, r, sess, hub, key)
	if !ok {
		return
	}
	if cur.Fingerprint() != fp {
		s.crlChanged(w, r, hub, "SetCrl", key)
		return
	}
	before, ok := s.crlBefore(w, r, sess, hub)
	if !ok {
		return
	}
	old, ok := crlFirstInfo(before, key)
	if !ok { // deleted by another tool since GetCrl
		s.redirect(w, r, withNotice(hubURL("/hub/certs/crl", hub), "hubcrl.gone"))
		return
	}
	change := crlChange{Old: old, New: e.Summary()}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetCrl"}, func(ctx context.Context) error {
		_, err := s.d.API.SetCrl(ctx, sess.Cred, e.API(hub, key))
		return err
	})
	s.audit(r, audit.Event{Action: "crl_changed", Role: roleOf(sess), Hub: hub, Object: e.Summary(), Detail: e.Fingerprint(), Method: "SetCrl", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.crlOutcome(w, r, sess, hub, before, change, "hubcrl.saved", "hubcrl.not_saved")
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetCrl", outcome, err, s.crlCurrent(r, sess, hub, before, change))
	default:
		if isCRLGone(err) { // deleted meanwhile
			s.redirect(w, r, withNotice(hubURL("/hub/certs/crl", hub), "hubcrl.gone"))
			return
		}
		if !s.hubGone(w, r, sess, err) {
			s.hubWriteFailed(w, r, sess, "SetCrl", outcome, err, nil, noChangeCRLList)
		}
	}
}

// crlDeleteForm reads the form of a deletion. From the list it has the key
// and the token (the confirmation page is the answer); the confirmation has
// the key, the fingerprint of the entry it showed and confirm=yes. Each is
// there once; ok is false for anything else.
func crlDeleteForm(r *http.Request) (key uint32, token, fp string, confirmed, ok bool) {
	vals := [4]string{}
	for i, name := range []string{"key", "token", "fp", "confirm"} {
		v, single := formValue(r.PostForm, name)
		if !single {
			return 0, "", "", false, false
		}
		vals[i] = v
	}
	key, valid := parseCAKey(vals[0])
	token, fp, confirmed = vals[1], vals[2], vals[3] == "yes"
	switch {
	case !valid:
		return 0, "", "", false, false
	case token != "" && isFingerprint(token) && fp == "" && vals[3] == "":
		return key, token, "", false, true
	case fp != "" && isFingerprint(fp) && token == "" && confirmed:
		return key, "", fp, true, true
	}
	return 0, "", "", false, false
}

// hubCRLDelete deletes an entry, and only the one the page showed (spec 3.2,
// 4.5). From the list it checks the token and shows the confirmation. The
// confirmation sends the fingerprint of the entry it showed: under the lock of
// the Hub a fresh GetCrl must still give an entry of that fingerprint,
// otherwise nothing is deleted. The outcome is what a fresh read of the list
// says: one entry equal to it fewer than before (two equal entries live
// together, and the other one stays).
func (s *Server) hubCRLDelete(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	key, token, fp, confirmed, ok := crlDeleteForm(r)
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
	if d.Opts.blocks(sess, noChangeCRLList) {
		s.hubDenied(w, r, noChangeCRLList)
		return
	}
	list := hubURL("/hub/certs/crl", d.Hub)
	if !confirmed {
		// The confirmation names the entry GetCrl gives, the one its
		// fingerprint is of, in the server's text: an entry another tool
		// stored with spaces keeps them, as in the list.
		e, ok := s.crlShown(w, r, sess, d.Hub, key, token)
		if !ok {
			return
		}
		s.confirm(w, r, ConfirmData{
			TitleKey: "hubcrl.delete_head", BodyKey: "hubcrl.delete_body", Args: []any{isolate(e.ServerText())},
			Action: "/hub/certs/crl/delete",
			Fields: map[string]string{"hub": d.Hub, "key": strconv.FormatUint(uint64(key), 10), "fp": e.Fingerprint()},
			Back:   list, Danger: true,
		})
		return
	}
	e, ok := s.crlFetch(w, r, sess, d.Hub, key)
	if !ok {
		return
	}
	if e.Fingerprint() != fp {
		s.crlChanged(w, r, d.Hub, "DelCrl", key)
		return
	}
	before, ok := s.crlBefore(w, r, sess, d.Hub)
	if !ok {
		return
	}
	old, ok := crlFirstInfo(before, key)
	if !ok { // deleted by another tool since GetCrl
		s.redirect(w, r, withNotice(list, "hubcrl.gone"))
		return
	}
	change := crlChange{Old: old}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "DelCrl"}, func(ctx context.Context) error {
		_, err := s.d.API.DelCrl(ctx, sess.Cred, rpcapi.Crl{HubName: d.Hub, Key: key})
		return err
	})
	s.audit(r, audit.Event{Action: "crl_deleted", Role: roleOf(sess), Hub: d.Hub, Object: e.Summary(), Detail: fp, Method: "DelCrl", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
		s.crlOutcome(w, r, sess, d.Hub, before, change, "hubcrl.deleted", "hubcrl.not_deleted")
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "DelCrl", outcome, err, s.crlCurrent(r, sess, d.Hub, before, change))
	default:
		if isCRLGone(err) { // deleted meanwhile
			s.redirect(w, r, withNotice(list, "hubcrl.gone"))
			return
		}
		if !s.hubGone(w, r, sess, err) {
			s.hubWriteFailed(w, r, sess, "DelCrl", outcome, err, nil, noChangeCRLList)
		}
	}
}
