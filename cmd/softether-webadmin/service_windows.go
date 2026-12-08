// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"io"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/fdefilippo/softether-webadmin/internal/logsink"
)

// serviceExitFail is the service-specific exit code reported when the daemon
// stops on its own with an error: being non-zero, it triggers the recovery
// actions configured with "sc failure".
const serviceExitFail = 1

// stopWaitHint is how long the service manager is told to wait for the stop:
// the orderly shutdown of serve, with some margin.
const stopWaitHint = shutdownTimeout + 5*time.Second

// inService reports whether the process was started by the Windows service
// manager. If that cannot be determined it behaves as from a console.
func inService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// eventLogWriter sends the JSON log lines to the Event Log, with the setup
// token hidden (logsink.NewEventWriter), and closes the Event Log handle.
type eventLogWriter struct {
	io.Writer
	l *eventlog.Log
}

func (w eventLogWriter) Close() error { return w.l.Close() }

// openEventLog opens the Event Log source of the service, registered by the
// installer.
func openEventLog() (io.WriteCloser, error) {
	l, err := eventlog.Open(serviceName)
	if err != nil {
		return nil, err
	}
	return eventLogWriter{Writer: logsink.NewEventWriter(l), l: l}, nil
}

// runService runs run as the Windows service serviceName until the service
// manager stops it (run's context is then cancelled) or run returns.
func runService(run func(ctx context.Context) error) error {
	return svc.Run(serviceName, serviceHandler{run: run})
}

// runServiceFailed runs the service serviceName only to report that it could
// not start: see failedHandler.
func runServiceFailed() error {
	return svc.Run(serviceName, failedHandler{})
}

// failedHandler is the svc.Handler of a service that could not start (its
// configuration cannot be read, or log_file cannot be opened; the error is
// already in the Event Log). It returns at once with the service-specific
// exit code serviceExitFail, which svc.Run reports with Stopped: the service
// manager records the failure, instead of a process that ended without a
// word to it (error 1067), and applies the recovery actions.
type failedHandler struct{}

func (failedHandler) Execute([]string, <-chan svc.ChangeRequest, chan<- svc.Status) (bool, uint32) {
	return true, serviceExitFail
}

// isInvalidOwner reports whether err is ERROR_INVALID_OWNER: the process may
// not make BUILTIN\Administrators the owner of a directory, which only an
// elevated administrator or SYSTEM can.
func isInvalidOwner(err error) bool {
	return errors.Is(err, windows.ERROR_INVALID_OWNER)
}

// serviceHandler is the svc.Handler of the daemon.
type serviceHandler struct {
	run func(ctx context.Context) error
}

// Execute reports StartPending, starts run and reports Running, accepting
// Stop and Shutdown. On either it reports StopPending, cancels run's context
// and waits for run. It answers Interrogate with the current status all the
// time, so that the service manager is never left blocked. Execute does not
// report Stopped: svc.Run does that, with the exit code Execute returns, once
// Execute has returned (a status reported after Stopped may never arrive,
// since the process can be ended as soon as Stopped is reported). If run
// returns an error without a stop request, the exit code is the
// service-specific serviceExitFail; otherwise 0.
func (h serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	stopping := false
	for {
		select {
		case err := <-done:
			if err != nil && !stopping {
				return true, serviceExitFail
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				if !stopping {
					stopping = true
					s <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopWaitHint / time.Millisecond)}
					cancel()
				}
			}
		}
	}
}
