// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Command softether-webadmin is a web administration daemon for SoftEther VPN Server.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/config"
	"github.com/fdefilippo/softether-webadmin/internal/logsink"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/securefs"
	"github.com/fdefilippo/softether-webadmin/internal/setup"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

// pinFileName is the name, inside StateDir, of the file holding the pinned
// fingerprint of the SoftEther server certificate.
const pinFileName = "server-cert.sha256"

// serviceName is the name of the Windows service and of its Event Log source.
const serviceName = "softether-webadmin"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = "usage: softether-webadmin [serve|setup-token|trust-server-cert|version] [--config path]\n"

// run dispatches the subcommand and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve", "setup-token", "trust-server-cert", "version":
	default:
		fmt.Fprintf(stderr, "softether-webadmin: unknown command %q\n%s", cmd, usageText)
		return exitUsage
	}

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultPath, "path of the configuration file")
	var fingerprint *string
	if cmd == "trust-server-cert" {
		fingerprint = fs.String("fingerprint", "", "expected SHA-256 fingerprint of the server certificate (hex, optionally colon-separated)")
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "softether-webadmin %s: unexpected argument %q\n%s", cmd, fs.Arg(0), usageText)
		return exitUsage
	}

	if cmd == "version" {
		fmt.Fprintf(stdout, "softether-webadmin %s\n", version)
		return exitOK
	}

	// Known before the configuration is read, so that a service that cannot
	// read it still reports the error where an administrator looks.
	service := cmd == "serve" && inService()

	cfg, err := config.Load(*configPath)
	if err != nil {
		err = permissionHint(err, service)
		if service {
			return serviceStartFailed(err, stderr, openEventLog, runServiceFailed)
		}
		fmt.Fprintf(stderr, "softether-webadmin %s: %v\n", cmd, err)
		return exitFail
	}
	cfg.Path = *configPath

	switch cmd {
	case "setup-token":
		return runSetupToken(cfg, stdout, stderr)
	case "trust-server-cert":
		return runTrustServerCert(cfg, *fingerprint, stdout, stderr)
	default: // serve
		if service {
			return serveAsService(cfg, stderr, openEventLog, runService, runServiceFailed)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		logOut, closeLog, restricted, err := openLogOutput(cfg, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "softether-webadmin serve: %v\n", permissionHint(err, false))
			return exitFail
		}
		defer closeLog()
		if err := serveWithRestricted(ctx, cfg, logOut, restricted, nil); err != nil {
			fmt.Fprintf(stderr, "softether-webadmin serve: %v\n", permissionHint(err, false))
			return exitFail
		}
		return exitOK
	}
}

// elevationHint is added, from a console, to the errors caused by missing
// rights on a path: the files and directories of the daemon belong to root,
// or to SYSTEM and Administrators on Windows.
const elevationHint = "run as root or from an elevated prompt"

// permissionHint returns err with a hint added if it is a permission error
// on a path (see permissionPath): from a console (service false) the
// elevationHint; in a Windows service, which already runs as LocalSystem and
// cannot be elevated, "check that SYSTEM can access <path>". Other errors,
// a network EACCES among them, are returned as they are. The error keeps
// its own text, which already names the path.
func permissionHint(err error, service bool) error {
	path, ok := permissionPath(err)
	if !ok {
		return err
	}
	if service {
		return fmt.Errorf("%w (check that SYSTEM can access %s)", err, path)
	}
	return fmt.Errorf("%w (%s)", err, elevationHint)
}

// permissionPath returns the path of the *fs.PathError, *os.LinkError (its
// new name) or *securefs.PathError found in err's chain, if that error is
// about missing rights: a permission error, or on Windows an owner that the
// process may not set.
func permissionPath(err error) (string, bool) {
	var pe *fs.PathError
	if errors.As(err, &pe) && isPermission(pe.Err) {
		return pe.Path, true
	}
	var le *os.LinkError
	if errors.As(err, &le) && isPermission(le.Err) {
		return le.New, true
	}
	var se *securefs.PathError
	if errors.As(err, &se) && isPermission(se.Err) {
		return se.Path, true
	}
	return "", false
}

// isPermission reports whether err says that rights are missing.
func isPermission(err error) bool {
	return errors.Is(err, fs.ErrPermission) || isInvalidOwner(err)
}

// warnRestrictedConsole returns the function that tells the operator, on
// stderr, that the console command cmd restricted the permissions of the
// existing directory dir (securefs, Windows only): from a console nothing
// may be restricted silently.
func warnRestrictedConsole(stderr io.Writer, cmd string) func(dir string) {
	return func(dir string) {
		fmt.Fprintf(stderr, "softether-webadmin %s: %s: %s\n", cmd, restrictedWarning, dir)
	}
}

// serviceStartFailed handles an error that stops the service before it can
// run (the configuration cannot be read): with openEL and runFailed being
// openEventLog and runServiceFailed (replaced in the tests), the error goes
// to stderr and to the Event Log, then the service reports to the service
// manager that it stopped with an error, which the manager records. If the
// Event Log cannot be opened, the error goes to stderr only and the process
// exits without talking to the service manager.
func serviceStartFailed(err error, stderr io.Writer, openEL func() (io.WriteCloser, error), runFailed func() error) int {
	var elOut io.Writer // nil without an Event Log
	if el, elErr := openEL(); elErr == nil {
		defer el.Close()
		elOut = el
	}
	return reportStartFailure(err, stderr, elOut, runFailed)
}

// reportStartFailure writes err, which stops the service before it runs, to
// stderr and, if not nil, to el, the Event Log; then, with el, it runs
// runFailed so that the service manager records the failure.
//
// Without el the error goes to stderr only, which nobody reads under the
// service manager, and the service manager is not told: this is deliberate.
// Nothing else can carry the error (there is no Event Log, and the log file
// is what failed, or the configuration naming it). The process still exits
// with code 1 before reporting Stopped, and the service manager records the
// start as failed (typically error 1067, the process terminated
// unexpectedly).
func reportStartFailure(err error, stderr io.Writer, el io.Writer, runFailed func() error) int {
	fmt.Fprintf(stderr, "softether-webadmin serve: %v\n", err)
	if el == nil {
		return exitFail
	}
	audit.New(el).Always().Error("softether-webadmin serve failed", "error", err.Error())
	if rerr := runFailed(); rerr != nil {
		fmt.Fprintf(stderr, "softether-webadmin serve: service: %v\n", rerr)
	}
	return exitFail
}

// serveAsService runs serve as a Windows service, with openEL, runSvc and
// runFailed being openEventLog, runService and runServiceFailed (replaced in
// the tests). The logs go to the Event Log and to log_file. Nobody reads
// stderr, so every failure is logged to them as well. If log_file cannot be
// opened the service does not run: the error goes to stderr and the Event
// Log, and runFailed reports it to the service manager (reportStartFailure).
// If the Event Log cannot be opened (its source is not registered after a
// manual install) the daemon goes on with log_file alone and says so in it.
func serveAsService(cfg config.Config, stderr io.Writer, openEL func() (io.WriteCloser, error), runSvc func(run func(ctx context.Context) error) error, runFailed func() error) int {
	var primary io.Writer = io.Discard
	var elOut io.Writer // nil without an Event Log
	el, elErr := openEL()
	if elErr == nil {
		defer el.Close()
		primary, elOut = el, el
	}
	logOut, closeLog, restricted, err := openLogOutput(cfg, primary)
	if err != nil {
		return reportStartFailure(permissionHint(err, true), stderr, elOut, runFailed)
	}
	defer closeLog()
	logOut = &syncWriter{w: logOut} // shared by serve's loggers and always
	always := audit.NewWithLevel(logOut, cfg.Level()).Always()
	if elErr != nil {
		// Through the audit stream, so that the line in log_file has the
		// format of all the others.
		always.Warn("Event Log not available, logging to the log file only", "error", elErr.Error())
	}
	var failed atomic.Bool
	err = runSvc(func(ctx context.Context) error {
		err := serveWithRestricted(ctx, cfg, logOut, restricted, nil)
		if err != nil {
			failed.Store(true)
			always.Error("softether-webadmin serve failed", "error", permissionHint(err, true).Error())
		}
		return err
	})
	if err != nil {
		always.Error("softether-webadmin service failed", "error", err.Error())
		return exitFail
	}
	if failed.Load() {
		return exitFail
	}
	return exitOK
}

// openLogOutput returns the writer of the operational and audit logs: primary
// alone, or, with log_file set, primary and the rotating log file together.
// closeFn closes the file (a no-op without one). The log directory is created
// closed (securefs); restrictedDirs lists it if its permissions were
// restricted, so that serve can say so once the logger exists.
func openLogOutput(cfg config.Config, primary io.Writer) (out io.Writer, closeFn func(), restrictedDirs []string, err error) {
	if cfg.LogFile == "" {
		return primary, func() {}, nil, nil
	}
	dir := filepath.Dir(cfg.LogFile)
	restricted, err := secureMkdirAll(dir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create log directory: %w", err)
	}
	if restricted {
		restrictedDirs = append(restrictedDirs, dir)
	}
	rot, err := logsink.NewRotating(cfg.LogFile, logsink.LogMaxBytes, logsink.LogFiles)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open log file: %w", err)
	}
	return logsink.Tee(primary, rot), func() { _ = rot.Close() }, restrictedDirs, nil
}

// runSetupToken prints the active setup token, and nothing else, on stdout.
func runSetupToken(cfg config.Config, stdout, stderr io.Writer) int {
	tok, err := setup.ReadTokenFile(cfg.RuntimeDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(stderr, "softether-webadmin setup-token: %v\n", permissionHint(err, false))
		return exitFail
	}
	if err != nil || tok == "" {
		fmt.Fprintln(stderr, "no active setup token (server already configured or daemon not running)")
		return exitFail
	}
	fmt.Fprintln(stdout, tok)
	return exitOK
}

// runTrustServerCert pins the certificate presented by the SoftEther server
// (TLS handshake only, no credentials are sent) and prints its fingerprint.
func runTrustServerCert(cfg config.Config, expected string, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "softether-webadmin trust-server-cert: "+format+"\n", a...)
		return exitFail
	}
	if expected != "" {
		var err error
		if expected, err = parseFingerprint(expected); err != nil {
			return fail("invalid --fingerprint: %v", err)
		}
	}
	if err := validateSoftEtherURL(cfg.SoftEtherURL); err != nil {
		return fail("%v", err)
	}
	// Saving the pin is the one place where a console command creates a
	// directory: a restriction of StateDir is told on stderr.
	pins := rpc.PinStore{
		Path:       filepath.Join(cfg.StateDir, pinFileName),
		Restricted: warnRestrictedConsole(stderr, "trust-server-cert"),
	}
	fp, err := rpc.TrustServerCert(context.Background(), cfg.SoftEtherURL, pins, expected)
	if err != nil {
		return fail("%v", permissionHint(err, false))
	}
	fmt.Fprintln(stdout, fp)
	return exitOK
}

// parseFingerprint accepts a SHA-256 fingerprint as plain hex or as printed
// by "openssl x509 -fingerprint -sha256" (colon-separated, any case) and
// returns it as lowercase plain hex.
func parseFingerprint(s string) (string, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case ':', ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	b, err := hex.DecodeString(s)
	if err != nil {
		return "", errors.New("not a hexadecimal string")
	}
	if len(b) != sha256.Size {
		return "", fmt.Errorf("want a SHA-256 fingerprint (%d hex digits), got %d", sha256.Size*2, len(s))
	}
	return strings.ToLower(s), nil
}

// validateSoftEtherURL checks that raw is an https URL with a host and no
// user information. The errors never quote a URL that may hold credentials.
func validateSoftEtherURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the URL, which may hold credentials
		}
		return fmt.Errorf("softether_url is not a valid URL: %v", err)
	}
	if u.User != nil {
		return errors.New("softether_url must not contain a user name or password: credentials are never taken from the URL")
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("softether_url %q: must be an https URL with a host, e.g. https://127.0.0.1:5555/api/", raw)
	}
	return nil
}
