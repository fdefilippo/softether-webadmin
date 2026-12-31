// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// withRPC holds the shared gate for the entire callback. Callbacks must use
// the API directly and never reenter the gate, including through read helpers.
func (s *Server) withRPC(ctx context.Context, fn func(context.Context) error) (uint64, error) {
	s.rpcGate.RLock()
	defer s.rpcGate.RUnlock()
	s.mu.RLock()
	gen := s.stateGen
	s.mu.RUnlock()
	return gen, fn(ctx)
}

// exclusiveRPC waits for in-flight calls and blocks new calls. Its callback
// must call the API or execWriteLocked directly: reentering either gate mode
// deadlocks. Lock order is rpcGate then mu. Even failed callbacks invalidate
// results from previous generations.
func (s *Server) exclusiveRPC(ctx context.Context, fn func(context.Context) error) error {
	s.rpcGate.Lock()
	defer s.rpcGate.Unlock()
	s.mu.Lock()
	s.stateGen++
	s.mu.Unlock()
	return fn(ctx)
}

// publishCurrent keeps generation validation and publication indivisible with
// respect to exclusiveRPC. The callback may use mu, but must not enter rpcGate.
func (s *Server) publishCurrent(gen uint64, publish func()) bool {
	s.rpcGate.RLock()
	defer s.rpcGate.RUnlock()
	s.mu.RLock()
	current := s.stateGen == gen
	s.mu.RUnlock()
	if !current {
		s.d.Audit.Slog().Debug("stale result discarded", "generation", gen)
	}
	if current {
		publish()
	}
	return current
}

func (s *Server) publishProbe(ctx context.Context, gen uint64, st softether.State, err error) softether.State {
	s.publishCurrent(gen, func() {
		s.publishState(st, err)
		if err := s.d.Setup.Refresh(ctx, st); err != nil {
			s.d.Audit.Slog().Error("setup token refresh failed", "err", err.Error())
		}
		s.sweepSessions()
	})
	current, _, _ := s.snapshot()
	return current
}

// sweepSessions drops the expired sessions, then the restores awaiting
// confirmation of the sessions that are not there anymore, and the expired
// ones (Ruling R9): a restore must not outlive its session. The marks of the
// downloaded copies of those sessions go too, and the certificates just
// created that wait for their download, each with a private key, and the
// changes of the clustering configuration awaiting confirmation, each with a
// password.
func (s *Server) sweepSessions() {
	s.d.Sessions.Sweep()
	s.pending.Sweep(s.d.Sessions.Live)
	s.backups.Sweep(s.d.Sessions.Live)
	s.certBundles.Sweep(s.d.Sessions.Live)
	s.clusterPending.Sweep(s.d.Sessions.Live)
}

// rpcCallError preserves both errors.Is/As and the generation of a failed call.
type rpcCallError struct {
	generation uint64
	err        error
}

func (e *rpcCallError) Error() string { return e.err.Error() }
func (e *rpcCallError) Unwrap() error { return e.err }
func callError(gen uint64, err error) error {
	if err == nil {
		return nil
	}
	return &rpcCallError{generation: gen, err: err}
}
