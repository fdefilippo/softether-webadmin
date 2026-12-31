// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

// The upload of a configuration to restore (spec 6b, 5.3 and 5.4): the file
// is checked, compared with the current configuration and kept as the
// session's restore awaiting confirmation, which the Backup page then shows.
// Its confirmation form posts to configRestorePath + "/apply".

const (
	// configRestorePath receives the upload form.
	configRestorePath = configPath + "/restore"
	// configFileLimit is the largest configuration file the panel takes:
	// SetConfig sends it back in its reply, in base64, which must stay within
	// the RPC client's limit of 16 MiB.
	configFileLimit = 8 << 20
	// configBodyLimit is the limit of the whole upload request, in place of
	// maxBodyBytes (limitBody): the file and the rest of the form.
	configBodyLimit = configFileLimit + 64<<10
)

// configData is the model of the Backup page.
type configData struct {
	// Tabs are the tabs of the configuration page (configTabs).
	Tabs []Tab
	// Pending is the session's restore awaiting confirmation, nil if none.
	Pending *pendingRestore
	// Refused are why the file just uploaded is not restored.
	Refused []softcfg.Refusal
	// ApplyAlert is why a confirmation was refused before anything was sent
	// to the server, and ApplyErrors the checkboxes it lacked, by field name.
	ApplyAlert  string
	ApplyErrors map[string]string
	// Result is the outcome of a restore just confirmed, nil if none.
	Result *restoreResult
}

// RefusedKeys are the catalog keys of the refusals.
func (d configData) RefusedKeys() []string {
	keys := make([]string, len(d.Refused))
	for i, r := range d.Refused {
		keys[i] = "config.refused." + string(r)
	}
	return keys
}

// SizeText is the size of the uploaded file as the other pages write sizes.
func (p *pendingRestore) SizeText() string { return byteSize(uint64(p.Size)) }

// IntegrityKey is the catalog key of the file's integrity.
func (p *pendingRestore) IntegrityKey() string { return "config.integrity." + string(p.Integrity) }

// Unverified tells whether the confirmation needs the second checkbox: the
// file is not the one the panel sealed.
func (p *pendingRestore) Unverified() bool { return p.Integrity != softcfg.Intact }

// Ports are the listeners of the file by port number.
func (p *pendingRestore) Ports() []softcfg.Listener {
	return slices.SortedFunc(slices.Values(p.File.Listeners), func(a, b softcfg.Listener) int { return cmp.Compare(a.Port, b.Port) })
}

// CertSHA256 is the fingerprint of the file's server certificate.
func (p *pendingRestore) CertSHA256() string { return p.File.CertSHA256() }

// ConfigServerType is the role in a cluster of a configuration's ServerType.
func (v View) ConfigServerType(t uint32) string {
	switch rpcapi.ServerType(t) {
	case rpcapi.ServerTypeStandalone:
		return v.T("config.server_type.standalone")
	case rpcapi.ServerTypeFarmController:
		return v.T("config.server_type.controller")
	case rpcapi.ServerTypeFarmMember:
		return v.T("config.server_type.member")
	}
	return v.T("config.server_type.other", t)
}

// BackupDone tells whether the copy of the current configuration was
// downloaded after the upload.
func (p *pendingRestore) BackupDone() bool { return !p.BackupAt.IsZero() }

// BackupTime is when the copy was downloaded, hh:mm UTC.
func (p *pendingRestore) BackupTime() string { return p.BackupAt.UTC().Format("15:04") }

// configSummary reads the Summary of the FileData of GetConfig, which may
// end in null bytes; ok is false when softcfg cannot read it.
func configSummary(fileData []byte) (softcfg.Summary, bool) {
	_, _, _, s, refusals := softcfg.Read(bytes.TrimRight(fileData, "\x00"))
	return s, len(refusals) == 0
}

// configUploadKey is the context key of the file configMultipart read.
type configUploadKey struct{}

// configUpload is the file of the upload form: its bytes and the name the
// browser gave it.
type configUpload struct {
	Data []byte
	Name string
}

// configMultipart reads the upload form, as pemMultipart does for its forms
// but with the limits of a configuration file: the standard form parser
// would spill a large file to a temporary file on disk. It runs before the
// CSRF check, which finds the token in r.PostForm, and must not call the VPN
// server. The fields are "csrf" and the file "config"; another field, or one
// repeated, is a 400.
func (s *Server) configMultipart(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bad := func() { s.errorText(w, r, http.StatusBadRequest, "error.bad_request", configPath) }
		// Read the bounded body first, so that trailing data counts towards
		// the limit too.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, configBodyLimit))
		if err != nil {
			if tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {
				s.configTooLarge(w, r)
			} else {
				bad()
			}
			return
		}
		typ, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || typ != "multipart/form-data" || params["boundary"] == "" {
			bad()
			return
		}
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		form := url.Values{}
		var up configUpload
		seen := map[string]bool{}
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				bad()
				return
			}
			name := part.FormName()
			if seen[name] || name != "config" && name != "csrf" {
				bad()
				return
			}
			seen[name] = true
			limit := pemFieldLimit
			if name == "config" {
				limit = configFileLimit
			}
			value, err := io.ReadAll(io.LimitReader(part, int64(limit)+1))
			switch {
			case err != nil:
				bad()
				return
			case len(value) > limit && name == "config":
				s.configTooLarge(w, r)
				return
			case len(value) > limit:
				bad()
				return
			case name == "config":
				up = configUpload{Data: value, Name: part.FileName()}
			default:
				form.Set(name, string(value))
			}
		}
		r.PostForm = form
		r.Form = form
		r.MultipartForm = &multipart.Form{Value: form}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), configUploadKey{}, up)))
	})
}

// configTooLarge refuses an upload over the limit. It runs before the CSRF
// check (configMultipart): it reads nothing from the VPN server and, as the
// request may be forged, leaves the restore awaiting confirmation as it is.
func (s *Server) configTooLarge(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	s.configRefuse(w, r, sess, http.StatusRequestEntityTooLarge, []softcfg.Refusal{softcfg.RefuseTooLarge})
}

// configRefuse shows the Backup page with the refusals of an uploaded file
// and records them; it does not touch the restore awaiting confirmation
// (configRefuseUpload does).
func (s *Server) configRefuse(w http.ResponseWriter, r *http.Request, sess *Session, status int, refusals []softcfg.Refusal) {
	codes := make([]string, len(refusals))
	for i, c := range refusals {
		codes[i] = string(c)
	}
	s.audit(r, audit.Event{Action: "config_restore_refused", Role: roleOf(sess), Detail: strings.Join(codes, ","), Result: "refused"})
	d := s.configPageData(sess)
	d.Refused = refusals
	s.rnd.PageStatus(w, r, status, "server_config", d)
}

// configPageData is the model of the Backup page of the session.
func (s *Server) configPageData(sess *Session) configData {
	p, _ := s.pending.Get(sess.ID)
	return configData{Tabs: configTabs(), Pending: p}
}

// configRefuseUpload refuses a file whose upload passed the CSRF check: the
// file was meant to replace the restore awaiting confirmation, which goes
// too, so that the refusal is not shown above a file the user meant to
// replace.
func (s *Server) configRefuseUpload(w http.ResponseWriter, r *http.Request, sess *Session, refusals []softcfg.Refusal) {
	s.pending.Drop(sess.ID)
	s.configRefuse(w, r, sess, http.StatusBadRequest, refusals)
}

// configRestoreUpload checks an uploaded configuration: first the file alone,
// then against the current configuration (GetConfig). A file that passes
// becomes the session's restore awaiting confirmation, in place of any other,
// and the page shows its summary; nothing is sent to the server.
func (s *Server) configRestoreUpload(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	up, _ := r.Context().Value(configUploadKey{}).(configUpload)
	d, integ, sum, file, refusals := softcfg.Read(up.Data)
	if len(refusals) > 0 {
		s.configRefuseUpload(w, r, sess, refusals)
		return
	}
	var current softcfg.Summary
	readable := false
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		got, err := s.d.API.GetConfig(ctx, sess.Cred)
		if err != nil {
			return err
		}
		current, readable = configSummary(got.FileData)
		return nil
	})
	if err != nil {
		s.readFailed(w, r, sess, "GetConfig", gen, err)
		return
	}
	if !readable {
		s.errorText(w, r, http.StatusBadGateway, "config.current_unreadable", configPath)
		return
	}
	if refusals := softcfg.Check(file, current, s.protectedPort); len(refusals) > 0 {
		s.configRefuseUpload(w, r, sess, refusals)
		return
	}
	p := &pendingRestore{
		D: d, Sum: sum, Integrity: integ, File: file, Diff: softcfg.Compare(file, current),
		Name: up.Name, Size: len(up.Data), Created: s.d.Now(),
	}
	s.pending.Put(sess.ID, p)
	s.rnd.Page(w, r, "server_config", configData{Tabs: configTabs(), Pending: p})
}

// configRestoreCancel drops the session's restore awaiting confirmation.
func (s *Server) configRestoreCancel(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	s.pending.Drop(sess.ID)
	s.redirect(w, r, configPath)
}

// The confirmation of a restore (spec 6b, 5.5): SetConfig with the file, the
// wait for the restart of the server, the check of what it came back with,
// and the end of the other sessions of the panel.

const (
	// restartWait is how long the panel waits for the server to come back
	// after SetConfig, trying every restartPoll.
	restartWait = 30 * time.Second
	restartPoll = 250 * time.Millisecond
	// restoreDeadline bounds what follows the sending of SetConfig: the
	// write, the wait, the check and the probe.
	restoreDeadline = 45 * time.Second
)

// restartTiming is the wait for the restart, restartWait and restartPoll;
// the tests shorten it.
type restartTiming struct{ wait, poll time.Duration }

// restoreOutcome is the outcome of a confirmed restore, as the audit event
// records it.
type restoreOutcome string

const (
	// restoreVerified: the server came back with the Hubs and the
	// certificate of the file.
	restoreVerified restoreOutcome = "verified"
	// restoreDifferent: it came back, with other Hubs or another certificate.
	restoreDifferent restoreOutcome = "different"
	// restoreUnverified: it did not come back in time, or it does not take
	// the password of the session any more.
	restoreUnverified restoreOutcome = "unverified"
	// restoreFailed: SetConfig was refused, nothing changed.
	restoreFailed restoreOutcome = "failed"
)

// restoreResult is the outcome of a restore as the Backup page shows it.
type restoreResult struct {
	Outcome restoreOutcome
	// HubsMissing are the Virtual Hubs of the file the server does not have,
	// HubsExtra those of the server that are not in the file.
	HubsMissing, HubsExtra []string
	// CertPresented is the fingerprint of the certificate the server
	// presents in place of the file's.
	CertPresented string
	// Detail is the SoftEther error of a refused SetConfig.
	Detail string
	// Closed is how many other sessions of the panel were closed.
	Closed int
}

// Key is the catalog key of the outcome.
func (r *restoreResult) Key() string { return "config.outcome." + string(r.Outcome) }

// Alert is the class of the alert that shows the outcome.
func (r *restoreResult) Alert() string {
	switch r.Outcome {
	case restoreVerified:
		return "ok"
	case restoreFailed:
		return "danger"
	}
	return "warn"
}

// CheckKey is the catalog key of what to check after the outcome, "" if
// nothing.
func (r *restoreResult) CheckKey() string {
	switch r.Outcome {
	case restoreDifferent:
		return "config.check_different"
	case restoreUnverified:
		return "config.check_unverified"
	}
	return ""
}

// configApplyRefused shows the Backup page again for a confirmation refused
// before anything was sent to the server: alert is the catalog key of why
// ("" if none), errs the checkboxes it lacked.
func (s *Server) configApplyRefused(w http.ResponseWriter, r *http.Request, sess *Session, status int, alert string, errs map[string]string) {
	d := s.configPageData(sess)
	if alert != "" {
		d.ApplyAlert = s.text(r, alert)
	}
	d.ApplyErrors = errs
	s.rnd.PageStatus(w, r, status, "server_config", d)
}

// configRestoreApply confirms the session's restore awaiting confirmation:
// the form carries the fingerprint of the file it showed and the
// checkboxes, the copy of the current configuration must have been
// downloaded after the upload. Then applyRestore.
func (s *Server) configRestoreApply(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", configPath)
		return
	}
	for _, f := range []string{"sum", "restart", "unverified"} {
		if len(r.PostForm[f]) > 1 {
			s.errorText(w, r, http.StatusBadRequest, "error.bad_request", configPath)
			return
		}
	}
	// The restore is read with the lock held, for the whole apply: a second
	// confirmation (double click, another tab) waits for the first, then
	// finds the restore consumed, or replaced by an upload meanwhile.
	unlock := s.objects.Lock("server-config")
	defer unlock()
	p, ok := s.pending.Get(sess.ID)
	switch {
	case !ok:
		s.configApplyRefused(w, r, sess, http.StatusConflict, "config.pending_none", nil)
		return
	case r.PostForm.Get("sum") != p.Sum:
		s.configApplyRefused(w, r, sess, http.StatusConflict, "config.pending_changed", nil)
		return
	}
	errs := map[string]string{}
	if r.PostForm.Get("restart") != "1" {
		errs["restart"] = s.text(r, "config.restart_required")
	}
	if p.Unverified() && r.PostForm.Get("unverified") != "1" {
		errs["unverified"] = s.text(r, "config.unverified_required")
	}
	if len(errs) > 0 {
		s.configApplyRefused(w, r, sess, http.StatusBadRequest, "", errs)
		return
	}
	if !p.BackupDone() {
		s.configApplyRefused(w, r, sess, http.StatusConflict, "config.need_backup", nil)
		return
	}
	s.applyRestore(w, r, sess, p)
}

// applyRestore sends the file of p to the server and follows the restart,
// with no other call to the server in flight (exclusiveRPC): a reread of the
// configuration, refused if it changed since the copy was downloaded, or if
// the checks of the upload refuse the file against it or the summary is no
// longer the one shown; the StartTime of the server; the pinned certificate;
// SetConfig with the file; waitRestart; the check
// of the Hubs and the certificate. Whatever the outcome but a refused
// SetConfig, the other sessions of the panel are closed (their Hubs and
// passwords may be gone), and the session's own too when the server no
// longer takes its password. Everything after SetConfig is detached from
// the request: a browser that goes away does not stop the wait, the check
// or the record.
//
// The caller holds the "server-config" object lock, taken before p was read.
func (s *Server) applyRestore(w http.ResponseWriter, r *http.Request, sess *Session, p *pendingRestore) {
	var (
		res        restoreResult
		generation uint64
		method     string
		attempted  bool
		stale      bool
		changed    bool
		unreadable bool
		pinErr     error // the pin store could not be read
		authLost   bool
		refused    error // SetConfig refused, not by SoftEther
		waited     time.Duration
	)
	err := s.exclusiveRPC(r.Context(), func(ctx context.Context) error {
		s.mu.RLock()
		generation = s.stateGen
		s.mu.RUnlock()
		method = "GetConfig"
		cur, err := s.d.API.GetConfig(ctx, sess.Cred)
		if err != nil {
			return err
		}
		current, ok := configSummary(cur.FileData)
		if !ok {
			unreadable = true
			return nil
		}
		if current.Revision != p.BackupRevision {
			stale = true
			return nil
		}
		// The checks and the summary were those of the upload: the server
		// may have changed since without a new ConfigRevision.
		if len(softcfg.Check(p.File, current, s.protectedPort)) > 0 || !reflect.DeepEqual(softcfg.Compare(p.File, current), p.Diff) {
			changed = true
			return nil
		}
		method = "GetServerStatus"
		before, err := s.d.API.GetServerStatus(ctx, sess.Cred)
		if err != nil {
			return err
		}
		// The certificate the panel trusts before the restart: waitRestart
		// tells the old server from the new one by it.
		oldPin, _, err := s.d.Pins.Load()
		if err != nil {
			pinErr = err
			return nil
		}

		attempted = true
		cw := s.writeConfigRestart(ctx, r, sess.Cred, p.D, before.StartTime.Time, oldPin, p.File.CertSHA256(), func(ctx context.Context, cw configWrite) {
			var mm *rpc.CertMismatchError
			switch {
			case errors.As(cw.WaitErr, &mm):
				res.Outcome, res.CertPresented = restoreDifferent, mm.Presented
			case cw.WaitErr != nil:
				s.d.Audit.Slog().Error("config restore: trust of the certificate of the file failed", "err", cw.WaitErr.Error())
				res.Outcome = restoreUnverified
			case !cw.Restarted || cw.AuthLost:
				res.Outcome, authLost = restoreUnverified, cw.AuthLost
			default:
				s.verifyRestore(ctx, sess.Cred, p.File, &res)
			}
		})
		waited = cw.Waited
		if cw.Refused {
			res.Outcome, res.Detail, refused = restoreFailed, cw.Detail, cw.Err
			return nil
		}
		res.Closed = s.d.Sessions.DestroyOthers(sess.ID)
		if authLost {
			s.d.Sessions.Destroy(sess.ID)
		}
		s.sweepSessions()
		s.pending.Drop(sess.ID)
		return nil
	})
	if err != nil {
		s.failRPC(w, r, sess, method, callError(generation, err))
		return
	}
	switch {
	case unreadable:
		s.errorText(w, r, http.StatusBadGateway, "config.current_unreadable", configPath)
		return
	case stale:
		s.configApplyRefused(w, r, sess, http.StatusConflict, "config.backup_stale", nil)
		return
	case changed:
		s.configApplyRefused(w, r, sess, http.StatusConflict, "config.summary_changed", nil)
		return
	case pinErr != nil:
		s.d.Audit.Slog().Error("config restore: pin store not read", "err", pinErr.Error())
		s.errorText(w, r, http.StatusInternalServerError, "error.internal", configPath)
		return
	}
	if attempted {
		s.audit(r, audit.Event{Action: "config_restored", Role: roleServerAdmin, Method: "SetConfig", Object: p.Sum[:configNameLen], Detail: string(p.Integrity), Result: string(res.Outcome)})
		s.d.Audit.Slog().Info("config restore", "wait_ms", waited.Milliseconds(), "outcome", string(res.Outcome), "sessions_closed", res.Closed)
	}
	if refused != nil {
		// Not sent (unreachable server, certificate) or not authorized: the
		// pages of those errors.
		s.failRPC(w, r, sess, "SetConfig", refused)
		return
	}
	if authLost {
		ClearSessionCookie(w)
		s.redirect(w, r, "/login?notice=config.restored_relogin")
		return
	}
	d := s.configPageData(sess)
	d.Result = &res
	s.rnd.Page(w, r, "server_config", d)
}

// configWrite is what writeRestart did.
type configWrite struct {
	// Refused: the write was refused, nothing changed and nothing was
	// waited for. Detail is the SoftEther error, for the page, when the
	// server refused it; Err is the error otherwise (not sent, not
	// authorized), for failRPC.
	Refused bool
	Detail  string
	Err     error
	// Restarted, AuthLost and WaitErr are waitRestart's, Waited how long it
	// took.
	Restarted, AuthLost bool
	WaitErr             error
	Waited              time.Duration
}

// writeConfigRestart sends d to the server with SetConfig, once, and follows
// the restart it causes: writeRestart, with that write.
func (s *Server) writeConfigRestart(ctx context.Context, r *http.Request, cred rpc.Credential, d []byte, before time.Time, old, certFP string, check func(context.Context, configWrite)) configWrite {
	return s.writeRestart(ctx, r, cred, before, old, certFP, func(wctx context.Context) error {
		_, err := s.d.API.SetConfig(wctx, cred, rpcapi.Config{FileData: d})
		return err
	}, check)
}

// writeRestart forgets every session's downloaded copy (the marks of
// backupMarks and pendingStore), runs write, the one call that makes the
// server restart (SetConfig, SetFarmSetting), once, and follows the restart
// it causes. The caller holds exclusiveRPC; before is the StartTime of the
// server before the write, old and certFP are waitRestart's. Everything is
// detached from the request and bounded by restoreDeadline: a browser that
// goes away does not stop the wait or the check. Unless the write was
// refused, check runs once the wait is over, in that context and with what
// the wait found; then the server is probed directly, under the exclusive
// gate as rotateCertificate does, and its state published.
func (s *Server) writeRestart(ctx context.Context, r *http.Request, cred rpc.Credential, before time.Time, old, certFP string, write func(context.Context) error, check func(context.Context, configWrite)) configWrite {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreDeadline)
	defer cancel()
	var cw configWrite
	// The restarted server keeps the ConfigRevision of the file it was
	// sent, or starts again from the one of the file it wrote: from now on
	// no downloaded copy, of any session, is known to hold the configuration
	// a later change would replace.
	s.backups.Reset()
	s.pending.ClearBackups()
	outcome, err := s.execWriteLocked(ctx, write)
	if outcome == WriteRefused {
		cw.Refused = true
		var api *rpc.APIError
		if errors.As(err, &api) {
			cw.Detail = strings.TrimSpace(s.text(r, "error.api", api.Code) + " " + softetherErrorText(Negotiate(r), api.Code))
		} else {
			cw.Err = err
		}
		return cw
	}
	// Sent, or maybe sent: the server restarts, or it does not and the wait
	// says so.
	started := time.Now()
	cw.Restarted, cw.AuthLost, cw.WaitErr = s.waitRestart(ctx, cred, before, old, certFP)
	cw.Waited = time.Since(started)
	check(ctx, cw)

	st, probeErr := s.d.Prober.Probe(ctx)
	s.publishState(st, probeErr)
	if refreshErr := s.d.Setup.Refresh(ctx, st); refreshErr != nil {
		s.d.Audit.Slog().Error("setup token refresh failed", "err", refreshErr.Error())
	}
	return cw
}

// waitRestart waits, up to restartWait, for the server to come back after
// SetConfig: until GetServerStatus with cred answers with a StartTime other
// than before, which is the one of the server that took the file (the old
// one answers for a while). old is the fingerprint the panel trusted before
// SetConfig, certFP the one of the certificate of the file: if the panel
// trusts another one, it trusts that one, and only
// that one, as soon as the server presents it (rpc.TrustServerCert); until
// then the old certificate, or no answer, means not yet.
//
// restarted is false if the server did not come back in time; authLost is
// true if it came back and refuses the password of cred (the file has
// another one). err is a *rpc.CertMismatchError when the server presents a
// certificate that is neither the old one nor the file's, which the panel
// does not trust, or why the pin of the file's could not be saved.
func (s *Server) waitRestart(ctx context.Context, cred rpc.Credential, before time.Time, old, certFP string) (restarted bool, authLost bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, s.restart.wait)
	defer cancel()
	trust := certFP != "" && certFP != old
	for {
		var mm *rpc.CertMismatchError
		if trust {
			_, err := rpc.TrustServerCert(ctx, s.d.Cfg.SoftEtherURL, s.d.Pins, certFP)
			switch {
			case err == nil:
				trust = false
			case errors.As(err, &mm) && mm.Presented != old:
				return false, false, err
			case errors.As(err, &mm), errors.Is(err, rpc.ErrUnreachable):
				// The old server, or none yet.
			default:
				return false, false, err
			}
		}
		if !trust {
			st, err := s.d.API.GetServerStatus(ctx, cred)
			switch {
			case err == nil && !st.StartTime.Time.Equal(before):
				return true, false, nil
			case errors.Is(err, rpc.ErrUnauthorized):
				return true, true, nil
			case errors.As(err, &mm):
				return false, false, err
			}
			// The old server, none yet, or a failure on the way down.
		}
		select {
		case <-ctx.Done():
			return false, false, nil
		case <-time.After(s.restart.poll):
		}
	}
}

// verifyRestore compares the server that came back with the file: its
// Virtual Hubs, whose names SoftEther compares folding the ASCII letters
// only, and the certificate the panel trusts now, which the server presented
// to the call.
func (s *Server) verifyRestore(ctx context.Context, cred rpc.Credential, file softcfg.Summary, res *restoreResult) {
	list, err := s.d.API.EnumHub(ctx, cred)
	if err != nil {
		res.Outcome = restoreUnverified
		return
	}
	hubs := make([]string, len(list.HubList))
	for i, h := range list.HubList {
		hubs[i] = h.HubName
	}
	res.HubsMissing = namesMissing(file.Hubs, hubs)
	res.HubsExtra = namesMissing(hubs, file.Hubs)
	// Without the pin the certificate cannot be compared: not "verified".
	pin, _, err := s.d.Pins.Load()
	if err != nil {
		s.d.Audit.Slog().Error("config restore: pin of the certificate unreadable", "err", err.Error())
		res.Outcome = restoreUnverified
		return
	}
	if pin != file.CertSHA256() {
		res.CertPresented = pin
	}
	res.Outcome = restoreVerified
	if len(res.HubsMissing) > 0 || len(res.HubsExtra) > 0 || res.CertPresented != "" {
		res.Outcome = restoreDifferent
	}
}

// namesMissing are the names of a that b does not have, as SoftEther
// compares them (softcfg.SameName).
func namesMissing(a, b []string) []string {
	var out []string
	for _, n := range a {
		if !slices.ContainsFunc(b, func(m string) bool { return softcfg.SameName(n, m) }) {
			out = append(out, n)
		}
	}
	return out
}
