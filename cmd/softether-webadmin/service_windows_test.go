// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/fdefilippo/softether-webadmin/internal/securefs"
)

// nextStatus returns the next status Execute sends, failing after a while.
func nextStatus(t *testing.T, s <-chan svc.Status) svc.Status {
	t.Helper()
	select {
	case st := <-s:
		return st
	case <-time.After(5 * time.Second):
		t.Fatal("no status from Execute")
		return svc.Status{}
	}
}

type executeResult struct {
	specific bool
	code     uint32
}

func startExecute(h serviceHandler, r <-chan svc.ChangeRequest, s chan<- svc.Status) <-chan executeResult {
	done := make(chan executeResult, 1)
	go func() {
		specific, code := h.Execute([]string{serviceName}, r, s)
		done <- executeResult{specific, code}
	}()
	return done
}

func TestServiceHandlerStop(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		sawCancel := make(chan struct{})
		h := serviceHandler{run: func(ctx context.Context) error {
			<-ctx.Done()
			close(sawCancel)
			return nil
		}}
		r := make(chan svc.ChangeRequest)
		s := make(chan svc.Status)
		done := startExecute(h, r, s)

		if st := nextStatus(t, s); st.State != svc.StartPending {
			t.Fatalf("first status = %v, want StartPending", st.State)
		}
		running := nextStatus(t, s)
		if running.State != svc.Running || running.Accepts != svc.AcceptStop|svc.AcceptShutdown {
			t.Fatalf("second status = %+v, want Running accepting Stop and Shutdown", running)
		}

		// Interrogate is answered with the current status, unchanged.
		r <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: running}
		if st := nextStatus(t, s); st != running {
			t.Errorf("Interrogate answered %+v, want %+v", st, running)
		}

		r <- svc.ChangeRequest{Cmd: cmd, CurrentStatus: running}
		if st := nextStatus(t, s); st.State != svc.StopPending {
			t.Fatalf("status after %v = %v, want StopPending", cmd, st.State)
		}
		select {
		case <-sawCancel:
		case <-time.After(5 * time.Second):
			t.Fatalf("run did not see the context cancelled after %v", cmd)
		}
		select {
		case res := <-done:
			// svc.Run reports Stopped with this exit code once Execute returns.
			if res.code != 0 {
				t.Errorf("exit code after %v = %d, want 0", cmd, res.code)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Execute did not return after %v", cmd)
		}
	}
}

func TestServiceHandlerStopIgnoresRunError(t *testing.T) {
	// An error from run after a requested stop is not a failure: the
	// restart configured with "sc failure" must not undo the stop.
	h := serviceHandler{run: func(ctx context.Context) error {
		<-ctx.Done()
		return errors.New("shutdown timed out")
	}}
	r := make(chan svc.ChangeRequest)
	s := make(chan svc.Status)
	done := startExecute(h, r, s)
	nextStatus(t, s) // StartPending
	running := nextStatus(t, s)
	r <- svc.ChangeRequest{Cmd: svc.Stop, CurrentStatus: running}
	nextStatus(t, s) // StopPending
	select {
	case res := <-done:
		if res.code != 0 {
			t.Errorf("exit code = %d, want 0", res.code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Execute did not return")
	}
}

func TestServiceHandlerRunFails(t *testing.T) {
	h := serviceHandler{run: func(context.Context) error { return errors.New("listen: address in use") }}
	r := make(chan svc.ChangeRequest)
	s := make(chan svc.Status, 10)
	select {
	case res := <-startExecute(h, r, s):
		if !res.specific || res.code != 1 {
			t.Errorf("Execute = (%v, %d), want service-specific exit code 1", res.specific, res.code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Execute did not return after run failed")
	}
	close(s)
	var states []svc.State
	for st := range s {
		states = append(states, st.State)
	}
	if len(states) == 0 || states[0] != svc.StartPending {
		t.Errorf("states = %v, want StartPending first", states)
	}
	for _, st := range states {
		if st == svc.Stopped {
			t.Errorf("states = %v: Stopped is reported by svc.Run with the exit code, not by Execute", states)
		}
	}
}

// A service that could not start reports at once the service-specific exit
// code 1, without claiming to run: svc.Run then reports Stopped with it.
func TestFailedHandler(t *testing.T) {
	r := make(chan svc.ChangeRequest)
	s := make(chan svc.Status, 10)
	done := make(chan executeResult, 1)
	go func() {
		specific, code := failedHandler{}.Execute([]string{serviceName}, r, s)
		done <- executeResult{specific, code}
	}()
	select {
	case res := <-done:
		if !res.specific || res.code != serviceExitFail {
			t.Errorf("Execute = (%v, %d), want service-specific exit code %d", res.specific, res.code, serviceExitFail)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Execute did not return")
	}
	close(s)
	for st := range s {
		if st.State == svc.Running {
			t.Errorf("status %v reported by a service that could not start", st.State)
		}
	}
}

func TestIsInvalidOwner(t *testing.T) {
	err := &securefs.PathError{Op: "restrict access to", Path: `C:\x`, Err: windows.ERROR_INVALID_OWNER}
	if !isInvalidOwner(err) {
		t.Errorf("isInvalidOwner(%v) = false", err)
	}
	if got := permissionHint(err, false).Error(); !strings.Contains(got, "run as root or from an elevated prompt") {
		t.Errorf("permissionHint = %q, want the elevation hint", got)
	}
	if got, want := permissionHint(err, true).Error(), `check that SYSTEM can access C:\x`; !strings.Contains(got, want) || strings.Contains(got, "elevated") {
		t.Errorf("service permissionHint = %q, want %q and no elevation hint", got, want)
	}
	denied := fmt.Errorf("rpc: write pin: %w", &fs.PathError{Op: "open", Path: `C:\x`, Err: windows.ERROR_ACCESS_DENIED})
	if got := permissionHint(denied, false).Error(); !strings.Contains(got, `C:\x`) || !strings.Contains(got, "run as root or from an elevated prompt") {
		t.Errorf("permissionHint = %q, want the path and the elevation hint", got)
	}
	// ERROR_ACCESS_DENIED outside a path error (a socket) gets no hint.
	sock := fmt.Errorf("listen: %w", os.NewSyscallError("bind", windows.WSAEACCES))
	if got := permissionHint(sock, false); got != sock {
		t.Errorf("permissionHint(%v) = %v, want it unchanged", sock, got)
	}
	// The error securefs gives for an entry that vanished or is pending
	// deletion (vanishedError): ERROR_ACCESS_DENIED is in its text only,
	// and it gets no rights hint.
	vanished := fmt.Errorf("create directory C:\\s: %w", &fs.PathError{Op: "open", Path: `C:\s`,
		Err: fmt.Errorf("%w (%v)", errors.New("the entry vanished or is being deleted"), windows.STATUS_DELETE_PENDING.Errno())})
	for _, service := range []bool{false, true} {
		if got := permissionHint(vanished, service); got != vanished {
			t.Errorf("permissionHint(%v, service %v) = %v, want it unchanged", vanished, service, got)
		}
	}
	if isInvalidOwner(errors.New("other")) {
		t.Error("isInvalidOwner(other) = true")
	}
}

// WaitHint and the accepted controls in the pending states: StartPending
// accepts nothing and is followed at once by Running; StopPending accepts
// nothing more and tells the service manager to wait for the orderly
// shutdown of serve, with some margin.
func TestServiceHandlerPendingStatus(t *testing.T) {
	h := serviceHandler{run: func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	}}
	r := make(chan svc.ChangeRequest)
	s := make(chan svc.Status)
	done := startExecute(h, r, s)

	start := nextStatus(t, s)
	if start.State != svc.StartPending || start.Accepts != 0 || start.WaitHint != 0 {
		t.Errorf("start status = %+v, want StartPending accepting nothing, no WaitHint (Running follows at once)", start)
	}
	running := nextStatus(t, s)
	if running.State != svc.Running || running.WaitHint != 0 {
		t.Errorf("running status = %+v, want Running without WaitHint", running)
	}
	r <- svc.ChangeRequest{Cmd: svc.Stop, CurrentStatus: running}
	stop := nextStatus(t, s)
	wantHint := uint32((shutdownTimeout + 5*time.Second) / time.Millisecond)
	if stop.State != svc.StopPending || stop.Accepts != 0 || stop.WaitHint != wantHint {
		t.Errorf("stop status = %+v, want StopPending accepting nothing, WaitHint %d ms", stop, wantHint)
	}
	if time.Duration(stop.WaitHint)*time.Millisecond <= shutdownTimeout {
		t.Errorf("WaitHint %d ms not longer than the shutdown timeout %v", stop.WaitHint, shutdownTimeout)
	}
	select {
	case res := <-done:
		if res.code != 0 {
			t.Errorf("exit code = %d, want 0", res.code)
		}
	case st := <-s:
		t.Errorf("status %+v after StopPending: Stopped is reported by svc.Run", st)
	case <-time.After(5 * time.Second):
		t.Fatal("Execute did not return")
	}
}
