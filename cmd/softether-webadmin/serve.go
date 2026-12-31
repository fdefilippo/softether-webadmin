// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/config"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/securefs"
	"github.com/fdefilippo/softether-webadmin/internal/setup"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/tlsself"
	"github.com/fdefilippo/softether-webadmin/internal/web"
)

const shutdownTimeout = 10 * time.Second

// syncWriter serializes writes, so that the operational and the audit logger
// can share one stream.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// serverErrorLog receives the messages of http.Server. A recovered handler
// panic (with its stack) is always written, whatever log_level, because it is
// the only record of it; the rest (mostly TLS handshake errors from scanners)
// are operational warnings.
type serverErrorLog struct{ always, ops *slog.Logger }

func (s serverErrorLog) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\n")
	if strings.Contains(msg, "http: panic serving") {
		s.always.Error(msg)
	} else {
		s.ops.Warn(msg)
	}
	return len(p), nil
}

// serve runs the web admin until ctx is done, then shuts down in an orderly
// way and returns nil. Operational and audit logs are JSON lines on logOut.
// ready, if not nil, is called with the listening address once the daemon
// accepts connections.
func serve(ctx context.Context, cfg config.Config, logOut io.Writer, ready func(net.Addr)) error {
	return serveWithRestricted(ctx, cfg, logOut, nil, ready)
}

// restrictedWarning says that securefs restricted the permissions of an
// existing directory (Windows only).
const restrictedWarning = "directory permissions restricted to SYSTEM and Administrators"

// secureMkdirAll is securefs.MkdirAll, replaced in the tests to report a
// restriction on any OS.
var secureMkdirAll = securefs.MkdirAll

// warnRestrictedDirs records that the permissions of the directories were
// restricted to SYSTEM and Administrators (Windows only).
func warnRestrictedDirs(aud *audit.Logger, dirs []string) {
	for _, p := range dirs {
		aud.Always().Warn(restrictedWarning, "path", p)
	}
}

// serveWithRestricted is serve for a caller that already created directories
// whose permissions were restricted (the log directory): they are reported
// first, then the ones created here, once the logger exists. The caller's
// slice is not modified.
func serveWithRestricted(ctx context.Context, cfg config.Config, logOut io.Writer, restrictedDirs []string, ready func(net.Addr)) error {
	if err := validateSoftEtherURL(cfg.SoftEtherURL); err != nil {
		return err
	}
	out := &syncWriter{w: logOut}
	// One stream: audit events always, operational messages from log_level up.
	aud := audit.NewWithLevel(out, cfg.Level())
	logger := aud.Slog()

	restrictedDirs = append([]string(nil), restrictedDirs...)
	for _, d := range []string{cfg.StateDir, filepath.Join(cfg.StateDir, "tls"), cfg.RuntimeDir} {
		restricted, err := secureMkdirAll(d)
		if err != nil {
			return fmt.Errorf("create directory %s: %w", d, err)
		}
		if restricted {
			restrictedDirs = append(restrictedDirs, d)
		}
	}
	warnRestrictedDirs(aud, restrictedDirs)

	cert, err := loadCertificate(cfg)
	if err != nil {
		return err
	}
	certFP := rpc.Fingerprint(cert.Certificate[0])

	// The one and only client of the process: it is shared by the prober, the
	// setup manager and the handlers, so that trust on first use cannot race.
	pins := rpc.PinStore{Path: filepath.Join(cfg.StateDir, pinFileName)}
	logAdminIPIsolation(aud.Always(), cfg.AdminIPPath)
	client := rpc.NewClient(cfg.SoftEtherURL, pins, true)
	// Nothing may write to StateDir once serve has returned. Waiting for the
	// probe loop and the handlers is not enough: the handshake of a call that
	// the shutdown cancelled goes on in the transport, and would save the pin
	// of a first connection when it completes.
	defer client.Close()
	client.SetLogger(logger)
	api := rpcapi.New(client)
	prober := softether.Prober{API: api}
	handler := web.NewServer(web.Deps{
		Cfg:      cfg,
		Client:   client,
		Pins:     pins,
		API:      api,
		Prober:   prober,
		Setup:    setup.NewManager(cfg.RuntimeDir, api, prober, aud.Always()), // the token must reach the journal and the log file; never the Windows Event Log (logsink hides it)
		Sessions: web.NewSessionStore(cfg.SessionIdle, cfg.SessionMax, time.Now),
		Audit:    aud,
	})

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	// A token left by a previous process is never valid: remove it before
	// the probe loop can make the Manager write a new one, so that
	// setup-token cannot print it. Only once the address is ours: a second
	// instance started by mistake fails on Listen above and leaves the token
	// of the running one alone.
	if err := setup.RemoveTokenFile(cfg.RuntimeDir); err != nil {
		ln.Close()
		return fmt.Errorf("remove stale setup token: %w", err)
	}
	// Plain HTTP on the HTTPS port is redirected to https; those connections
	// never reach the HTTP server, so they leave no handshake error in the log.
	ln = SniffListener(ln, redirectToHTTPS(cfg.Listen))
	srv := &http.Server{
		Handler:           handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(serverErrorLog{always: aud.Always(), ops: logger}, "", 0),
	}

	probeCtx, stopProbe := context.WithCancel(ctx)
	var probeDone sync.WaitGroup
	probeDone.Add(1)
	go func() {
		defer probeDone.Done()
		handler.RunProbeLoop(probeCtx)
	}()

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ServeTLS(ln, "", "") }()

	aud.Always().Info("listening",
		"addr", ln.Addr().String(),
		"log_level", cfg.LogLevel,
		"softether_url", cfg.SoftEtherURL,
		"cert_sha256", certFP)
	if ready != nil {
		ready(ln.Addr())
	}

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("shutting down")
		shCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		if err := srv.Shutdown(shCtx); err != nil {
			runErr = fmt.Errorf("shutdown: %w", err)
			srv.Close()
		}
		cancel()
		<-serveErr // ServeTLS returns ErrServerClosed right after Shutdown
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = fmt.Errorf("serve: %w", err)
		}
	}
	stopProbe()
	probeDone.Wait()
	return runErr
}

// logAdminIPIsolation classifies adminip.txt and writes the result to the
// journal (design 5.1): a warning, with the entries concerned, when the VPN
// server can be administered from addresses other than loopback or when the
// file cannot be read.
func logAdminIPIsolation(logger *slog.Logger, path string) {
	iso, err := softether.ClassifyAdminIP(path)
	switch {
	case err != nil:
		logger.Warn("cannot read adminip.txt: isolation of the administration unknown", "path", path, "err", err.Error())
	case iso.Missing:
		logger.Warn("adminip.txt missing: any address may administer the VPN server", "path", path, "missing", true)
	case !iso.Isolated:
		logger.Warn("adminip.txt allows administration from non-loopback addresses", "path", path, "offending", iso.Offending, "ignored", iso.Ignored)
	default:
		logger.Info("adminip.txt restricts administration to loopback", "path", path, "ignored", iso.Ignored)
	}
}

// loadCertificate returns the configured HTTPS certificate, or the
// self-signed one kept in StateDir/tls, creating it on first use.
func loadCertificate(cfg config.Config) (tls.Certificate, error) {
	certPath, keyPath := cfg.TLSCert, cfg.TLSKey
	switch {
	case certPath != "" && keyPath != "":
		// configured by the operator
	case certPath != "" || keyPath != "":
		return tls.Certificate{}, errors.New("tls_cert and tls_key must be set together")
	default:
		certPath = filepath.Join(cfg.StateDir, "tls", "cert.pem")
		keyPath = filepath.Join(cfg.StateDir, "tls", "key.pem")
		hosts, err := selfSignedHosts(cfg.Listen)
		if err != nil {
			return tls.Certificate{}, err
		}
		if _, err := tlsself.EnsureSelfSigned(certPath, keyPath, hosts, time.Now()); err != nil {
			return tls.Certificate{}, err
		}
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load HTTPS certificate: %w", err)
	}
	return cert, nil
}

// selfSignedHosts lists the names of the self-signed certificate: the host of
// listen (unless it is a wildcard), then the loopback names.
func selfSignedHosts(listen string) ([]string, error) {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("listen %q: %w", listen, err)
	}
	var hosts []string
	if ip := net.ParseIP(host); host != "" && (ip == nil || !ip.IsUnspecified()) {
		hosts = append(hosts, host)
	}
	return append(hosts, "localhost", "127.0.0.1", "::1"), nil
}
