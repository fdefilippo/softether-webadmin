// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softcfg"
)

var (
	// editNattOff turns NAT traversal off.
	editNattOff = softcfg.Edit{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "DisableNatTraversal", Value: "true"}
	// editDDnsOff turns the DDNS client off.
	editDDnsOff = softcfg.Edit{Path: []string{"DDnsClient"}, Type: "bool", Name: "Disabled", Value: "true"}
)

// editEnv is a server administrator's session on the fake, and a Virtual
// Hub Administrator's browser whose session must outlive the edits.
func editEnv(t *testing.T) (e *env, sess *Session, hub *browser) {
	t.Helper()
	e, server, hub := propsEnv(t)
	sess, ok := e.srv.d.Sessions.Get(server.cookies[SessionCookie])
	if !ok {
		t.Fatal("no session")
	}
	fastRestart(e, 5*time.Second)
	return e, sess, hub
}

// runEdits calls applyConfigEdits as a handler does, with the
// "server-config" lock held.
func runEdits(e *env, sess *Session, wantRev *uint32, edits ...softcfg.Edit) (configEditResult, error) {
	r := httptest.NewRequest(http.MethodPost, "/server/internet", nil)
	unlock := e.srv.objects.Lock("server-config")
	defer unlock()
	return e.srv.applyConfigEdits(r, sess.Cred, edits, wantRev)
}

// fakeConfig is the file the fake's GetConfig returns now.
func fakeConfig(t *testing.T, e *env) []byte {
	t.Helper()
	c, err := e.srv.d.API.GetConfig(context.Background(), rpc.Credential{Password: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	return c.FileData
}

// keyPiece is a piece of the private key in the fake's file, which must
// reach no log line and no audit event.
func keyPiece(t *testing.T, e *env) string {
	t.Helper()
	m := regexp.MustCompile(`byte ServerKey (\S+)`).FindSubmatch(fakeConfig(t, e))
	if m == nil || len(m[1]) < 40 {
		t.Fatal("no ServerKey in the file of the fake")
	}
	mid := len(m[1]) / 2
	return string(m[1][mid : mid+24])
}

func noKeyInLog(t *testing.T, e *env, piece string) {
	t.Helper()
	if strings.Contains(e.audit.String(), piece) {
		t.Error("the private key of the file reached the log")
	}
}

// replaceOnceBytes replaces the one occurrence of old in d.
func replaceOnceBytes(t *testing.T, d []byte, old, new string) []byte {
	t.Helper()
	if n := bytes.Count(d, []byte(old)); n != 1 {
		t.Fatalf("%q occurs %d times, want 1", old, n)
	}
	return bytes.Replace(d, []byte(old), []byte(new), 1)
}

func revOf(rev uint32) *uint32 { return &rev }

func TestApplyConfigEdits(t *testing.T) {
	t.Run("done", func(t *testing.T) {
		e, sess, hub := editEnv(t)
		piece := keyPiece(t, e)
		old := fakeConfig(t, e)
		if !e.fake.NatTraversal() {
			t.Fatal("NAT traversal is off on a new fake")
		}
		res, err := runEdits(e, sess, revOf(e.fake.ConfigRevision()), editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != editDone || res.Stale || res.Unreadable || res.Detail != "" {
			t.Fatalf("result %+v", res)
		}
		if res.Before[editNattOff.Key()] != "false" || res.After[editNattOff.Key()] != "true" {
			t.Errorf("before %v, after %v", res.Before, res.After)
		}
		if e.fake.NatTraversal() {
			t.Error("NAT traversal is still on")
		}
		if n, rs := e.fake.MethodCount("SetConfig"), e.fake.Restarts(); n != 1 || rs != 1 {
			t.Errorf("%d SetConfig, %d restarts", n, rs)
		}
		// Only the item changed: every other byte is the file's.
		want := bytes.Replace(old, []byte("bool DisableNatTraversal false"), []byte("bool DisableNatTraversal true"), 1)
		if !bytes.Equal(e.fake.LastConfig(), want) {
			t.Error("SetConfig was not sent the file with only the item changed")
		}
		if !e.srv.d.Sessions.Live(sess.ID) || !sessionLive(e, hub) {
			t.Error("a session of the panel was closed")
		}
		if !regexp.MustCompile(`"msg":"config edit".*"wait_ms":\d+.*"outcome":"done"`).MatchString(e.audit.String()) {
			t.Errorf("no log line of the edit\n%s", e.audit.String())
		}
		noKeyInLog(t, e, piece)
	})

	t.Run("unchanged", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		on := editNattOff
		on.Value = "false"
		// An item the file lacks has SoftEther's default, false.
		absent := softcfg.Edit{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "NoSuchSwitch", Value: "false"}
		res, err := runEdits(e, sess, nil, on, absent)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != editUnchanged || res.Stale || res.Unreadable {
			t.Fatalf("result %+v", res)
		}
		if res.Before[editNattOff.Key()] != "false" || res.Before["ServerConfiguration/NoSuchSwitch"] != "false" || len(res.After) != 0 {
			t.Errorf("before %v, after %v", res.Before, res.After)
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
	})

	t.Run("absent item set", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		absent := softcfg.Edit{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "NoSuchSwitch", Value: "true"}
		res, err := runEdits(e, sess, nil, absent)
		if err != nil {
			t.Fatal(err)
		}
		// The fake does not keep an item it does not know: the server came
		// back without it.
		if res.Outcome != editNotApplied || res.Before["ServerConfiguration/NoSuchSwitch"] != "false" || res.After["ServerConfiguration/NoSuchSwitch"] != "false" {
			t.Errorf("result %+v", res)
		}
		if !bytes.Contains(e.fake.LastConfig(), []byte("\t\tbool NoSuchSwitch true\r\n\t}")) {
			t.Error("the item was not added to its folder")
		}
	})

	t.Run("stale", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		res, err := runEdits(e, sess, revOf(e.fake.ConfigRevision()+1), editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Stale || res.Unreadable || res.Outcome == editDone {
			t.Fatalf("result %+v", res)
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
		if !e.fake.NatTraversal() {
			t.Error("NAT traversal changed")
		}
	})

	t.Run("refused", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		piece := keyPiece(t, e)
		e.fake.RefuseOnce("SetConfig", 9)
		res, err := runEdits(e, sess, nil, editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != editFailed || !strings.Contains(res.Detail, e.tr("error.api", 9)) {
			t.Fatalf("result %+v", res)
		}
		if res.Before[editNattOff.Key()] != "false" || len(res.After) != 0 {
			t.Errorf("before %v, after %v", res.Before, res.After)
		}
		if e.fake.Restarts() != 0 || !e.fake.NatTraversal() {
			t.Error("the server restarted or changed")
		}
		if strings.Contains(res.Detail, piece) {
			t.Error("the detail quotes the file")
		}
		if !regexp.MustCompile(`"msg":"config edit".*"outcome":"failed"`).MatchString(e.audit.String()) {
			t.Errorf("no log line of the edit\n%s", e.audit.String())
		}
		noKeyInLog(t, e, piece)
	})

	// SetConfig refused other than by SoftEther: the password of the session
	// is no longer the server's when SetConfig is sent. The write was
	// attempted (editFailed, logged) and the error is for failRPC.
	t.Run("refused unauthorized", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		arrived, release := e.fake.HoldMethod("GetServerStatus")
		go func() {
			<-arrived
			e.fake.SetPassword("another-password")
			release()
		}()
		res, err := runEdits(e, sess, nil, editNattOff)
		if !errors.Is(err, rpc.ErrUnauthorized) {
			t.Fatalf("err %v", err)
		}
		var ce *rpcCallError
		if !errors.As(err, &ce) {
			t.Error("the error carries no generation for failRPC")
		}
		if res.Outcome != editFailed || res.Detail != "" || len(res.After) != 0 {
			t.Fatalf("result %+v", res)
		}
		if n, rs := e.fake.MethodCount("SetConfig"), e.fake.Restarts(); n != 1 || rs != 0 {
			t.Errorf("%d SetConfig, %d restarts", n, rs)
		}
		if !regexp.MustCompile(`"msg":"config edit".*"outcome":"failed"`).MatchString(e.audit.String()) {
			t.Errorf("no log line of the edit\n%s", e.audit.String())
		}
	})

	// The restarted server's configuration cannot be read: unverified, and
	// the log says why.
	t.Run("reread fails", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		e.fake.RefuseAfter("GetConfig", 1, 9)
		res, err := runEdits(e, sess, nil, editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != editUnverified || len(res.After) != 0 || e.fake.Restarts() != 1 {
			t.Fatalf("result %+v, %d restarts", res, e.fake.Restarts())
		}
		if !strings.Contains(e.audit.String(), "configuration of the restarted server not read") {
			t.Errorf("the failed reread is not logged\n%s", e.audit.String())
		}
	})

	t.Run("not applied", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		if !e.fake.DDnsEnabled() {
			t.Fatal("DDNS is off on a new fake")
		}
		// The restarted server ignores the change, as if it had been given
		// the old file.
		e.fake.OnRestart(func() { e.fake.SetDDnsEnabled(true) })
		res, err := runEdits(e, sess, nil, editDDnsOff)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != editNotApplied || res.Before[editDDnsOff.Key()] != "false" || res.After[editDDnsOff.Key()] != "false" {
			t.Fatalf("result %+v", res)
		}
		if e.fake.Restarts() != 1 {
			t.Errorf("%d restarts", e.fake.Restarts())
		}
	})

	t.Run("no restart", func(t *testing.T) {
		e, sess, hub := editEnv(t)
		fastRestart(e, 300*time.Millisecond)
		release := make(chan struct{})
		defer close(release)
		e.fake.OnRestart(func() { <-release })
		res, err := runEdits(e, sess, nil, editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != editUnverified || len(res.After) != 0 {
			t.Fatalf("result %+v", res)
		}
		if !e.srv.d.Sessions.Live(sess.ID) || !sessionLive(e, hub) {
			t.Error("a session of the panel was closed")
		}
	})

	// The old server answers for a while after SetConfig: its file is not
	// the outcome.
	t.Run("old server answers", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		e.fake.SetRestartDelay(300 * time.Millisecond)
		start := time.Now()
		res, err := runEdits(e, sess, nil, editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != editDone || res.After[editNattOff.Key()] != "true" {
			t.Fatalf("result %+v", res)
		}
		if time.Since(start) < 300*time.Millisecond || e.fake.Restarts() != 1 {
			t.Errorf("answered before the restart: %d restarts after %v", e.fake.Restarts(), time.Since(start))
		}
	})

	// Unreadable has three ways, each with its own test that checks the way
	// it names by the log line the way leaves (or by its absence): the summary
	// of the file refuses it; the summary takes it but an item of the edits
	// cannot be read; the items are read but Apply refuses the edits.
	t.Run("unreadable: the summary refuses the file", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		e.fake.ReplyOnce("GetConfig", rpcapi.Config{FileName: "$vpn_server.config", FileData: []byte("hello\r\n")})
		if _, ok := configSummary([]byte("hello\r\n")); ok {
			t.Fatal("the summary takes the file, so this test does not hit the summary")
		}
		res, err := runEdits(e, sess, nil, editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Unreadable || res.Stale || res.Outcome != "" || res.Before != nil {
			t.Fatalf("result %+v", res)
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
		// The summary refuses before the items are looked at: no line of the
		// items' own refusals.
		if strings.Contains(e.audit.String(), "config edit: items") {
			t.Errorf("the refusal came from the items, not from the summary\n%s", e.audit.String())
		}
	})

	t.Run("unreadable: an item cannot be read", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		// DisableNatTraversal with another type: the summary takes the file
		// (it does not read this item), lookupEdits does not.
		cfg := fakeConfig(t, e)
		odd := replaceOnceBytes(t, cfg, "bool DisableNatTraversal false", "uint DisableNatTraversal 0")
		if _, ok := configSummary(odd); !ok {
			t.Fatal("the summary refuses the file, so this test does not hit the items")
		}
		if _, err := lookupEdits(odd, []softcfg.Edit{editNattOff}); err == nil {
			t.Fatal("lookupEdits reads the item")
		}
		e.fake.ReplyOnce("GetConfig", rpcapi.Config{FileName: "$vpn_server.config", FileData: odd})
		res, err := runEdits(e, sess, nil, editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Unreadable || res.Outcome != "" || res.Before != nil {
			t.Fatalf("result %+v", res)
		}
		if !strings.Contains(e.audit.String(), "config edit: items not read") {
			t.Errorf("not the way of the items\n%s", e.audit.String())
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
	})

	t.Run("unreadable: the edits are refused", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		// The same item twice: both lookups succeed and the item is not at
		// the wanted value, then softcfg.Apply refuses the second edit.
		res, err := runEdits(e, sess, nil, editNattOff, editNattOff)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Unreadable || res.Outcome != "" || res.Before == nil {
			t.Fatalf("result %+v", res)
		}
		if !strings.Contains(e.audit.String(), "config edit: items not changed") {
			t.Errorf("not the way of Apply\n%s", e.audit.String())
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
	})

	t.Run("folder missing", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		piece := keyPiece(t, e)
		re := regexp.MustCompile(`\t+declare DDnsClient\r\n\t+\{\r\n(?:[^\r\n]*\r\n)*?\t+\}\r\n`)
		cfg := fakeConfig(t, e)
		noDDns := re.ReplaceAll(cfg, nil)
		if bytes.Equal(noDDns, cfg) {
			t.Fatal("no DDnsClient folder in the file")
		}
		if _, ok := configSummary(noDDns); !ok {
			t.Fatal("the summary refuses the file, so this test does not hit the folder")
		}
		e.fake.ReplyOnce("GetConfig", rpcapi.Config{FileName: "$vpn_server.config", FileData: noDDns})
		res, err := runEdits(e, sess, nil, editDDnsOff)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Unreadable || res.Outcome == editDone {
			t.Fatalf("result %+v", res)
		}
		if !strings.Contains(e.audit.String(), "config edit: items not read") {
			t.Errorf("not the way of the items\n%s", e.audit.String())
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
		noKeyInLog(t, e, piece)
	})

	// The server does not answer: nothing was attempted, and the error carries
	// the generation the call began in (exclusiveRPC moved it by one), so that
	// failRPC can tell it from a call of a later generation.
	t.Run("unreachable", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		e.fake.Stop()
		e.srv.mu.RLock()
		before := e.srv.stateGen
		e.srv.mu.RUnlock()
		res, err := runEdits(e, sess, nil, editNattOff)
		if !errors.Is(err, rpc.ErrUnreachable) {
			t.Fatalf("err %v", err)
		}
		var ce *rpcCallError
		if !errors.As(err, &ce) {
			t.Fatal("the error carries no generation for failRPC")
		}
		if ce.generation != before+1 {
			t.Errorf("generation %d, want %d (the one exclusiveRPC opened)", ce.generation, before+1)
		}
		if res.Outcome != "" || res.Method != "GetConfig" {
			t.Errorf("result %+v, want no outcome and Method GetConfig", res)
		}
	})

	t.Run("unauthorized", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		other := *sess
		other.Cred.Password = "not-the-password"
		_, err := runEdits(e, &other, nil, editNattOff)
		if !errors.Is(err, rpc.ErrUnauthorized) {
			t.Fatalf("err %v", err)
		}
		if n := e.fake.MethodCount("SetConfig"); n != 0 {
			t.Errorf("%d SetConfig", n)
		}
	})
}

// Two items with the same name in different folders are two edits: each has
// its own value before and after.
func TestApplyConfigEditsSameName(t *testing.T) {
	t.Run("lookup and hold", func(t *testing.T) {
		file := []byte("declare root\r\n{\r\n\tdeclare A\r\n\t{\r\n\t\tbool Disabled true\r\n\t}\r\n\tdeclare B\r\n\t{\r\n\t\tbool Disabled false\r\n\t}\r\n}\r\n")
		a := softcfg.Edit{Path: []string{"A"}, Type: "bool", Name: "Disabled", Value: "true"}
		b := softcfg.Edit{Path: []string{"B"}, Type: "bool", Name: "Disabled", Value: "true"}
		got, err := lookupEdits(file, []softcfg.Edit{a, b})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got["A/Disabled"] != "true" || got["B/Disabled"] != "false" {
			t.Fatalf("values %v", got)
		}
		if editsHold(got, []softcfg.Edit{a, b}) || !editsHold(got, []softcfg.Edit{a}) {
			t.Error("editsHold mixes the two items")
		}
		if names := editNames([]softcfg.Edit{a, b}); names != "A/Disabled,B/Disabled" {
			t.Errorf("names %q", names)
		}
	})

	t.Run("applied through the server", func(t *testing.T) {
		e, sess, _ := editEnv(t)
		ddns := editDDnsOff
		// An item of the same name in another folder; the fake does not keep
		// an item it does not know, so it is the one that is not applied.
		other := softcfg.Edit{Path: []string{"ServerConfiguration"}, Type: "bool", Name: "Disabled", Value: "true"}
		res, err := runEdits(e, sess, nil, ddns, other)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Before) != 2 || res.Before["DDnsClient/Disabled"] != "false" || res.Before["ServerConfiguration/Disabled"] != "false" {
			t.Errorf("before %v", res.Before)
		}
		if !bytes.Contains(e.fake.LastConfig(), []byte("\t\tbool Disabled true\r\n\t}")) {
			t.Error("the edits were not written")
		}
		if res.Outcome != editNotApplied || len(res.After) != 2 || res.After["DDnsClient/Disabled"] != "true" || res.After["ServerConfiguration/Disabled"] != "false" {
			t.Errorf("result %+v", res)
		}
	})
}
