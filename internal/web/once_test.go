// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestOnceUsedOnce(t *testing.T) {
	o := newOnceTokens(newClock().Now)
	tok := o.Issue("S1")
	if b, err := base64.RawURLEncoding.DecodeString(tok); err != nil || len(b) != 32 {
		t.Fatalf("token %q: %d bytes, %v", tok, len(b), err)
	}
	if tok == o.Issue("S1") {
		t.Fatal("two tokens are the same")
	}
	if !o.Use("S1", tok) {
		t.Fatal("first Use = false")
	}
	if o.Use("S1", tok) {
		t.Fatal("second Use = true")
	}
	if o.Use("S1", "") {
		t.Fatal("empty token accepted")
	}
}

func TestOnceOtherSession(t *testing.T) {
	o := newOnceTokens(newClock().Now)
	tok := o.Issue("S1")
	if o.Use("S2", tok) {
		t.Fatal("a token of another session accepted")
	}
	// The failed try does not spend it for its own session.
	if !o.Use("S1", tok) {
		t.Fatal("own session refused")
	}
}

func TestOnceExpires(t *testing.T) {
	clk := newClock()
	o := newOnceTokens(clk.Now)
	early, late := o.Issue("S1"), o.Issue("S1")
	clk.Add(time.Hour - time.Second)
	if !o.Use("S1", early) {
		t.Fatal("refused before an hour")
	}
	clk.Add(time.Second)
	if o.Use("S1", late) {
		t.Fatal("accepted after an hour")
	}
}

func TestOnceAtMostTwentyPerSession(t *testing.T) {
	o := newOnceTokens(newClock().Now)
	first := o.Issue("S1")
	second := o.Issue("S1")
	other := o.Issue("S2")
	for range 19 {
		o.Issue("S1")
	}
	// 21 tokens of S1: the oldest went.
	if o.Use("S1", first) {
		t.Fatal("the oldest token survived the 21st")
	}
	if !o.Use("S1", second) {
		t.Fatal("the second token went too")
	}
	if !o.Use("S2", other) {
		t.Fatal("another session lost its token")
	}
}
