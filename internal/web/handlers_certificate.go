// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

const certificateFileLimit = 64 << 10
const certificateBodyLimit = 256 << 10

type certificateData struct {
	Summary                                  certutil.Summary
	CN, Conflict, Result, Presented, Warning string
	// UploadError and CNError are validation errors of the upload form and of
	// the common-name field of the generate form.
	UploadError, CNError string
	// CNProposed says that CN is the name the link to the page carried
	// (proposedCN), not the host name of the server.
	CNProposed bool
	// Gen and GenErrors are the other fields of the generate form (see
	// certGenFields) as posted, and their validation errors, by field name.
	Gen, GenErrors map[string]string
	// ResultDetail is the SoftEther code and message of a refused write.
	ResultDetail string
}

// pemFilesKey is the context key of the files a pemMultipart request carried.
type pemFilesKey struct{}

// pemFiles are the files of a multipart request by form field name, as read.
// A file input the user left empty is there with no bytes.
type pemFiles map[string][]byte

// pemFieldLimit is the longest text field a pemMultipart form accepts.
const pemFieldLimit = 4096

// pemMultipart runs before CSRF's PostFormValue: the standard form parser must
// never receive a private-key upload or spill it to a temp file. Read the
// bounded body first so even trailing data counts towards the limit.
//
// files names the file fields, each with its size limit in bytes; they arrive
// through the context (pemFilesFrom). fields names the text fields, which
// become r.PostForm. A field that is neither, or that is repeated, is a 400;
// inputError shows that and the other refusals (a body or file that is too
// large, a body that is not multipart), and must not call the VPN server: it
// runs before the CSRF check.
func (s *Server) pemMultipart(files map[string]int, fields []string, inputError func(http.ResponseWriter, *http.Request, string, int)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, certificateBodyLimit))
			if err != nil {
				inputError(w, r, "cert.too_large", http.StatusRequestEntityTooLarge)
				return
			}
			typ, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || typ != "multipart/form-data" || params["boundary"] == "" {
				inputError(w, r, "cert.invalid_pem", 400)
				return
			}
			reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			form := url.Values{}
			got := pemFiles{}
			seen := map[string]bool{}
			for {
				part, err := reader.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					inputError(w, r, "cert.invalid_pem", 400)
					return
				}
				name := part.FormName()
				if seen[name] {
					inputError(w, r, "error.bad_request", 400)
					return
				}
				seen[name] = true
				limit, isFile := files[name]
				if !isFile {
					if !slices.Contains(fields, name) {
						inputError(w, r, "error.bad_request", 400)
						return
					}
					limit = pemFieldLimit
				}
				value, err := io.ReadAll(io.LimitReader(part, int64(limit+1)))
				if err != nil {
					inputError(w, r, "cert.invalid_pem", 400)
					return
				}
				if len(value) > limit {
					inputError(w, r, "cert.too_large", 413)
					return
				}
				if isFile {
					got[name] = value
				} else {
					form.Set(name, string(value))
				}
			}
			r.PostForm = form
			r.Form = form
			// The body is read: a guard that reads the form after this one
			// (requireHubAccess) sees that it was parsed.
			r.MultipartForm = &multipart.Form{Value: form}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), pemFilesKey{}, got)))
		})
	}
}

// pemFilesFrom returns the files pemMultipart read; ok is false for a request
// that did not go through it.
func pemFilesFrom(r *http.Request) (pemFiles, bool) {
	f, ok := r.Context().Value(pemFilesKey{}).(pemFiles)
	return f, ok
}

// certificateUploadMultipart is pemMultipart as the Certificate page's upload
// form needs it.
func (s *Server) certificateUploadMultipart() func(http.Handler) http.Handler {
	return s.pemMultipart(
		map[string]int{"cert": certificateFileLimit, "key": certificateFileLimit},
		[]string{"csrf", "orig_fp", "confirm"}, s.certificateInputError)
}

// certificateInputError shows a request the certificate forms cannot have
// sent as such (too large, malformed) on the error page. It runs before the
// CSRF check too, so it must not call the VPN server.
func (s *Server) certificateInputError(w http.ResponseWriter, r *http.Request, key string, status int) {
	s.errorText(w, r, status, key, "/server/certificate")
}

// certificateFormError shows the certificate page again with key as the
// error of one of its forms: "upload" (an alert in the upload card) or "cn"
// (under the common-name field, keeping what was typed). Only for requests
// that passed the CSRF check.
func (s *Server) certificateFormError(w http.ResponseWriter, r *http.Request, status int, form, key string, args ...any) {
	sess, _ := SessionFrom(r.Context())
	var d certificateData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		d, method, err = s.certificateRead(ctx, sess)
		return err
	})
	if err != nil {
		s.failRPC(w, r, sess, method, callError(gen, err))
		return
	}
	switch {
	case form == "upload":
		d.UploadError = s.text(r, key, args...)
	default: // a field of the generate form: all of them are shown again
		if cn := strings.TrimSpace(r.PostForm.Get("cn")); len(cn) <= 253 {
			d.CN = cn
		}
		d.Gen = map[string]string{}
		for _, f := range certGenFields {
			if v := strings.TrimSpace(r.PostForm.Get(f)); len(v) <= 1024 && utf8.ValidString(v) {
				d.Gen[f] = v
			}
		}
		if form == "cn" {
			d.CNError = s.text(r, key, args...)
		} else {
			d.GenErrors = map[string]string{form: s.text(r, key, args...)}
		}
	}
	s.rnd.PageStatus(w, r, status, "certificate", d)
}
func (s *Server) certificateRead(ctx context.Context, sess *Session) (certificateData, string, error) {
	pair, err := s.d.API.GetServerCert(ctx, sess.Cred)
	if err != nil {
		return certificateData{}, "GetServerCert", err
	}
	summary, err := certutil.Summarize(pair.Cert)
	if err != nil {
		return certificateData{}, "GetServerCert", err
	}
	info, err := s.d.API.GetServerInfo(ctx, sess.Cred)
	if err != nil {
		return certificateData{}, "GetServerInfo", err
	}
	return certificateData{Summary: summary, CN: info.ServerHostName}, "", nil
}
func (s *Server) certificate(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d certificateData
	var method string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		d, method, err = s.certificateRead(ctx, sess)
		return err
	})
	if err != nil {
		s.failRPC(w, r, sess, method, callError(gen, err))
		return
	}
	if cn, ok := proposedCN(r.URL.Query()); ok {
		d.CN, d.CNProposed = cn, true
	}
	s.rnd.Page(w, r, "certificate", d)
}

// proposedCN is the common name a link to the certificate page proposes for
// the "generate" form, in its cn parameter (the DDNS tab links here with the
// name of the DDNS client). The page only shows it in the field: nothing is
// generated until the form is sent and confirmed. It passes the checks of the
// field itself; ok is false for a name that does not, or given twice, which
// the page ignores.
func proposedCN(q url.Values) (cn string, ok bool) {
	if len(q["cn"]) != 1 {
		return "", false
	}
	cn = strings.TrimSpace(q["cn"][0])
	if !validCN(cn) || len(cn) > maxCertCN {
		return "", false
	}
	return cn, true
}
func (s *Server) certificateDownload(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var pair rpcapi.KeyPair
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		pair, err = s.d.API.GetServerCert(ctx, sess.Cred)
		return err
	})
	if err != nil {
		s.failRPC(w, r, sess, "GetServerCert", callError(gen, err))
		return
	}
	if _, err = certutil.Summarize(pair.Cert); err != nil {
		s.certificateInputError(w, r, "error.upstream", 502)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="server-certificate.pem"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Cert}))
}
func (s *Server) certificateUpload(w http.ResponseWriter, r *http.Request) {
	if r.PostForm.Get("confirm") != "yes" {
		s.certificateFormError(w, r, http.StatusBadRequest, "upload", "cert.confirm_required")
		return
	}
	data, ok := pemFilesFrom(r)
	if !ok {
		s.certificateInputError(w, r, "error.bad_request", 400)
		return
	}
	der, chain, err := certutil.ParsePair(data["cert"], data["key"])
	if err != nil {
		s.certificateFormError(w, r, http.StatusBadRequest, "upload", certificateErrorKey(err))
		return
	}
	key, err := certutil.KeyDER(data["key"])
	if err != nil {
		s.certificateFormError(w, r, http.StatusBadRequest, "upload", "cert.invalid_pem")
		return
	}
	s.rotateCertificate(w, r, r.PostForm.Get("orig_fp"), der, key, chain)
}
func certificateErrorKey(err error) string {
	switch {
	case errors.Is(err, certutil.ErrNoCert):
		return "cert.no_cert"
	case errors.Is(err, certutil.ErrNoKey):
		return "cert.no_key"
	case errors.Is(err, certutil.ErrEncryptedKey):
		return "cert.encrypted_key"
	case errors.Is(err, certutil.ErrKeyMismatch):
		return "cert.key_mismatch"
	default:
		return "cert.invalid_pem"
	}
}

// certGenFields are the optional fields of the generate form, besides cn.
var certGenFields = []string{"o", "ou", "l", "st", "c", "san", "days"}

// certTextLimits are the upper bounds of RFC 5280 for the subject text
// fields, in characters.
var certTextLimits = map[string]int{"o": 64, "ou": 64, "l": 128, "st": 128}

const (
	maxCertCN       = 64    // RFC 5280 ub-common-name; longer names go among the others
	maxCertAltNames = 20    // other subject alternative names
	maxCertDays     = 10950 // 30 years
)

// certFieldError is a field of the generate form that is not valid, with
// the catalog key of the message and its arguments.
type certFieldError struct {
	field, key string
	args       []any
}

// parseCertRequest validates the optional fields of the generate form and
// returns the certificate request, with the fields in canonical form (what
// the confirmation posts again).
func parseCertRequest(cn string, form url.Values) (certutil.Request, map[string]string, *certFieldError) {
	req := certutil.Request{CommonName: cn, Days: certutil.DefaultDays}
	fields := map[string]string{}
	for _, f := range []struct {
		name string
		dst  *string
	}{{"o", &req.Organization}, {"ou", &req.OrganizationalUnit}, {"l", &req.Locality}, {"st", &req.Province}} {
		v := strings.TrimSpace(form.Get(f.name))
		limit := certTextLimits[f.name]
		if !utf8.ValidString(v) || utf8.RuneCountInString(v) > limit || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return req, nil, &certFieldError{f.name, "cert.invalid_text", []any{limit}}
		}
		if v != "" {
			*f.dst, fields[f.name] = v, v
		}
	}
	if c := strings.TrimSpace(form.Get("c")); c != "" {
		if len(c) != 2 || !isASCIILetter(c[0]) || !isASCIILetter(c[1]) {
			return req, nil, &certFieldError{"c", "cert.invalid_country", nil}
		}
		req.Country = strings.ToUpper(c)
		fields["c"] = req.Country
	}
	names := strings.FieldsFunc(form.Get("san"), func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
	if len(names) > maxCertAltNames {
		return req, nil, &certFieldError{"san", "cert.invalid_san", nil}
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			req.IPs = append(req.IPs, ip)
		} else if validCN(n) {
			req.DNSNames = append(req.DNSNames, n)
		} else {
			return req, nil, &certFieldError{"san", "cert.invalid_san", nil}
		}
	}
	if len(names) > 0 {
		fields["san"] = strings.Join(names, ", ")
	}
	if v := strings.TrimSpace(form.Get("days")); v != "" {
		days, err := strconv.Atoi(v)
		if err != nil || days < 1 || days > maxCertDays {
			return req, nil, &certFieldError{"days", "cert.invalid_days", []any{maxCertDays}}
		}
		req.Days = days
	}
	fields["days"] = strconv.Itoa(req.Days)
	return req, fields, nil
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// validCN accepts an IP address or an ASCII hostname (optionally with a
// leading "*." wildcard): dot-separated labels of letters, digits and hyphens,
// 1-63 characters each, not starting or ending with a hyphen, 253 in total.
// Anything else would fail in x509 encoding or is not a name at all.
func validCN(cn string) bool {
	if net.ParseIP(cn) != nil {
		return true
	}
	if len(cn) == 0 || len(cn) > 253 {
		return false
	}
	name := strings.TrimPrefix(cn, "*.")
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (s *Server) certificateGenerate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.certificateInputError(w, r, "error.bad_request", 400)
		return
	}
	if len(r.PostForm["cn"]) != 1 || len(r.PostForm["orig_fp"]) != 1 || len(r.PostForm["confirm"]) > 1 {
		s.certificateInputError(w, r, "error.bad_request", 400)
		return
	}
	for _, f := range certGenFields {
		if len(r.PostForm[f]) > 1 {
			s.certificateInputError(w, r, "error.bad_request", 400)
			return
		}
	}
	cn := strings.TrimSpace(r.PostForm.Get("cn"))
	if !validCN(cn) {
		s.certificateFormError(w, r, http.StatusBadRequest, "cn", "cert.invalid_cn")
		return
	}
	if len(cn) > maxCertCN {
		s.certificateFormError(w, r, http.StatusBadRequest, "cn", "cert.cn_too_long", maxCertCN)
		return
	}
	req, fields, bad := parseCertRequest(cn, r.PostForm)
	if bad != nil {
		s.certificateFormError(w, r, http.StatusBadRequest, bad.field, bad.key, bad.args...)
		return
	}
	orig := r.PostForm.Get("orig_fp")
	if r.PostForm.Get("confirm") != "yes" {
		fields["cn"], fields["orig_fp"] = cn, orig
		dns, ips := req.AltNames()
		names := append([]string(nil), dns...)
		for _, ip := range ips {
			names = append(names, ip.String())
		}
		until := s.d.Now().Add(time.Duration(req.Days) * 24 * time.Hour).UTC().Format("2006-01-02")
		s.confirm(w, r, ConfirmData{TitleKey: "cert.generate_head", BodyKey: "cert.generate_effect", Args: []any{cn}, Action: "/server/certificate/generate", Fields: fields, Back: "/server/certificate", Danger: true,
			Notes: []ConfirmNote{
				{Text: s.text(r, "cert.confirm_subject", req.Subject().String())},
				{Text: s.text(r, "cert.confirm_san", strings.Join(names, ", "))},
				{Text: s.text(r, "cert.confirm_days", req.Days, until)},
			}})
		return
	}
	cert, key, err := certutil.SelfSignedRequest(req, s.d.Now())
	if err != nil {
		s.certificateInputError(w, r, "error.upstream", 500)
		return
	}
	der, _, err := certutil.ParsePair(cert, key)
	if err != nil {
		s.certificateInputError(w, r, "error.upstream", 500)
		return
	}
	keyDER, err := certutil.KeyDER(key)
	if err != nil {
		s.certificateInputError(w, r, "error.upstream", 500)
		return
	}
	s.rotateCertificate(w, r, orig, der, keyDER, false)
}

// rotateCertificate keeps the object lock and exclusive RPC gate throughout
// checking, writing once, reconciling TLS and publishing the verified state.
func (s *Server) rotateCertificate(w http.ResponseWriter, r *http.Request, orig string, cert, key []byte, chain bool) {
	sess, _ := SessionFrom(r.Context())
	unlock := s.objects.Lock("server-cert")
	defer unlock()
	var d certificateData
	var generation uint64
	var method string
	var refusedAuth error
	status := http.StatusOK
	attempted := false
	auditResult := "uncertain"
	expired := false
	err := s.exclusiveRPC(r.Context(), func(ctx context.Context) error {
		s.mu.RLock()
		generation = s.stateGen
		s.mu.RUnlock()
		var err error
		d, method, err = s.certificateRead(ctx, sess)
		if err != nil {
			return err
		}
		if orig != d.Summary.SHA256 {
			d.Conflict = s.text(r, "cert.conflict")
			status = http.StatusConflict
			return nil
		}
		if chain {
			d.Warning = s.text(r, "cert.chain_warning")
		}
		// The entire post-write workflow survives browser cancellation, bounded by
		// one deadline, so an interrupted response cannot strand the old pin.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		attempted = true
		outcome, writeErr := s.execWriteLocked(ctx, func(writeCtx context.Context) error {
			_, err := s.d.API.SetServerCert(writeCtx, sess.Cred, rpcapi.KeyPair{Cert: cert, Key: key})
			return err
		})
		d.Result = "cert.uncertain"
		if outcome == WriteRefused {
			d.Result = "cert.not_applied"
			auditResult = "refused"
			if errors.Is(writeErr, rpc.ErrUnauthorized) {
				refusedAuth = writeErr
			}
			var api *rpc.APIError
			if errors.As(writeErr, &api) {
				d.ResultDetail = strings.TrimSpace(s.text(r, "error.api", api.Code) + " " + softetherErrorText(Negotiate(r), api.Code))
			}
		} else {
			fpNew := rpc.Fingerprint(cert)
			presented, trustErr := rpc.TrustServerCert(ctx, s.d.Cfg.SoftEtherURL, s.d.Pins, fpNew)
			d.Presented = presented
			var mm *rpc.CertMismatchError
			switch {
			case trustErr == nil:
				_, testErr := s.d.API.Test(ctx, sess.Cred, rpcapi.Test{})
				if testErr == nil {
					d.Result = "cert.applied"
					auditResult = "ok"
					d.Summary, _ = certutil.Summarize(cert)
				} else if errors.Is(testErr, rpc.ErrUnauthorized) {
					s.d.Sessions.Destroy(sess.ID)
					s.pending.Drop(sess.ID)
					s.certBundles.Drop(sess.ID)
					s.clusterPending.Drop(sess.ID)
					expired = true
				}
				// Only now that the new certificate is pinned can the Flush reach
				// the server; the gate is already held exclusively.
				wr := writeReq{R: r, Cred: sess.Cred, Method: "SetServerCert"}
				if expired {
					// No credential can send a Flush now: the new certificate is
					// applied but not on disk, so say so.
					s.markUnsaved(ctx, wr)
				} else {
					s.flushConfig(ctx, wr)
				}
			case errors.As(trustErr, &mm):
				d.Presented = mm.Presented
				if mm.Presented == orig {
					d.Result = "cert.not_applied"
					auditResult = "not_applied"
				}
			}
		}
		// Direct probe is safe under the exclusive gate; ProbeOnce/publishProbe
		// would re-enter it. Publish setup/session effects before releasing it.
		st, probeErr := s.d.Prober.Probe(ctx)
		s.publishState(st, probeErr)
		if refreshErr := s.d.Setup.Refresh(ctx, st); refreshErr != nil {
			s.d.Audit.Slog().Error("setup token refresh failed", "err", refreshErr.Error())
		}
		s.sweepSessions()
		if st != softether.StatePasswordSet && d.Result == "cert.applied" {
			d.Result = "cert.uncertain"
			auditResult = "uncertain"
		}
		return nil
	})
	if err != nil {
		s.failRPC(w, r, sess, method, callError(generation, err))
		return
	}
	if attempted {
		s.audit(r, audit.Event{Action: "server_cert_changed", Role: roleServerAdmin, Method: "SetServerCert", Result: auditResult})
	}
	if expired {
		// The certificate is applied and pinned, but the session is gone:
		// rendering the page would show a dead session (nav, logout, CSRF).
		ClearSessionCookie(w)
		s.redirect(w, r, "/login?notice=cert.applied_relogin")
		return
	}
	if refusedAuth != nil {
		s.failRPC(w, r, sess, "SetServerCert", refusedAuth)
		return
	}
	s.rnd.PageStatus(w, r, status, "certificate", d)
}
