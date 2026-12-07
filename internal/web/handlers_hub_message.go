// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The Properties of a Virtual Hub, Message tab (spec 5.7): the message the
// VPN Clients are shown when they connect. GetHubMsg and SetHubMsg carry it as
// UTF-8 bytes; the reply of GetHubMsg has no Hub name (the real server does
// not fill it), so the Hub is only ever the one loadHubPage read.

// hubMsgMax is HUB_MAXMSG_LEN: the longest message the server takes, in
// characters as hubMsgLen counts them.
const hubMsgMax = 20000

// msgDenied is the Admin Option that keeps the Virtual Hub Administrator from
// changing the message.
const msgDenied = "no_change_msg"

// hubMsgLen is how many characters the server counts in text: Utf8Len of
// Mayaqua/Internat.c, which GetUtf8Type feeds with the first byte of each
// character. It only knows three forms: a byte without bit 0x80 is a 1-byte
// character, one without bit 0x20 a 2-byte character, any other (the lead
// byte of a 4-byte character, F0..F7, among them) a 3-byte character. So a
// character outside the Basic Multilingual Plane (an emoji) counts as two,
// the second one made of its last byte: N emoji in a row count 2N-1, and 2N
// when something follows. A sequence that the end of the text cuts ends the
// count. The panel refuses what the server refuses, by counting the same way
// (the fake of the server, rpctest, has the same function).
//
// It is the right count for text of the Basic Multilingual Plane, which is
// all the panel sends (hubMessageText refuses the rest). The server also stops
// reading at the first NUL byte, which hubMessageText refuses too; the count
// itself does not look for one, so the form that shows a refused text counts
// it whole.
func hubMsgLen(text string) int {
	n := 0
	for i := 0; i < len(text); n++ {
		size := 3
		switch {
		case text[i]&0x80 == 0:
			size = 1
		case text[i]&0x20 == 0:
			size = 2
		}
		if i+size > len(text) {
			break
		}
		i += size
	}
	return n
}

// msgURL is the Message tab of the Hub hub.
func msgURL(hub string) string { return hubURL("/hub/properties/message", hub) }

// hubMessageText checks the text of a message before any call and returns the
// catalog key of what is wrong with it, "" when it is fine. A NUL byte is
// refused rather than cut: the server stops reading there, so the rest of
// what was typed would be lost without a word. Text that is not valid UTF-8
// cannot come from a browser, and the server's conversion of it is not
// something to rely on. A character above U+FFFF (an emoji) is refused too:
// the server decodes UTF-8 with the same three forms it counts with
// (Utf8ToUni, Internat.c), so a 4-byte character comes out as garbage that
// takes the next byte along, and a following "@" or similar cuts the whole
// message there.
func hubMessageText(text string) string {
	switch {
	case strings.IndexByte(text, 0) >= 0:
		return "hubmsg.nul"
	case !utf8.ValidString(text):
		return "hubmsg.utf8"
	case strings.ContainsFunc(text, func(r rune) bool { return r > 0xFFFF }):
		return "hubmsg.nonbmp"
	case hubMsgLen(text) > hubMsgMax:
		return "hubmsg.too_long"
	}
	return ""
}

// hubMsgData is the model of the Message tab. Message is what the box shows:
// the server's message, or what was typed when the form is shown again. Has
// tells whether the server has a message (there is one to remove).
type hubMsgData struct {
	hubPage
	Message  string
	Has      bool
	Editable bool
	Max      int
}

// Chars is the length of the message in the box, as the server counts it.
func (d hubMsgData) Chars() int { return hubMsgLen(d.Message) }

// readHubMsg reads the message of the Hub hub.
func (s *Server) readHubMsg(ctx context.Context, sess *Session, hub string) (string, error) {
	got, err := s.d.API.GetHubMsg(ctx, sess.Cred, rpcapi.Msg{HubName: hub})
	if err != nil {
		return "", err
	}
	return string(got.Msg), nil
}

// loadHubMessage reads the Hub of the request, its Admin Options and its
// message into d. When it returns false it has answered the request.
func (s *Server) loadHubMessage(w http.ResponseWriter, r *http.Request, sess *Session, d *hubMsgData) bool {
	if !s.openHubPage(w, r, sess, &d.hubPage) {
		return false
	}
	var msg string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		msg, err = s.readHubMsg(ctx, sess, d.Hub)
		return err
	})
	if s.hubReadErr(w, r, sess, "GetHubMsg", gen, err) {
		return false
	}
	d.Tabs = hubPropsTabs(d.Hub)
	d.Message, d.Has, d.Max = msg, msg != "", hubMsgMax
	d.Editable = !d.Opts.blocks(sess, msgDenied)
	return true
}

// hubMessage is the Message tab: a box for whoever may change the message, the
// message alone for whoever may not.
func (s *Server) hubMessage(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubMsgData
	if !s.loadHubMessage(w, r, sess, &d) {
		return
	}
	s.hubNotice(r, &d.hubPage)
	s.rnd.Page(w, r, "hub_message", d)
}

// hubMessageSave saves the message (spec 5.7): SetHubMsg under the lock of the
// Hub, then a read back. An empty text, or the button that removes the
// message, sets an empty message. A text the server would refuse, or cut, is
// an error in the form before any call. The text of the message is never in
// the audit.
func (s *Server) hubMessageSave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	text, ok1 := formValue(r.PostForm, "message")
	action, ok2 := formValue(r.PostForm, "action")
	if !ok1 || !ok2 || (action != "" && action != "clear") {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	if action == "clear" {
		text = ""
	}
	unlock := s.objects.Lock(hubLock(hubFrom(r.Context()).Name))
	defer unlock()
	var d hubMsgData
	if !s.loadHubMessage(w, r, sess, &d) {
		return
	}
	if !d.Editable {
		s.hubDenied(w, r, msgDenied)
		return
	}
	if key := hubMessageText(text); key != "" {
		d.Message = text
		msg := s.text(r, key)
		if key == "hubmsg.too_long" {
			msg = s.text(r, key, hubMsgLen(text), hubMsgMax)
		}
		d.Errors = map[string]string{"message": msg}
		s.rnd.PageStatus(w, r, http.StatusBadRequest, "hub_message", d)
		return
	}
	// SetHubMsg keeps no message made of spaces and tabs alone (UniIsEmptyStr
	// trims those two): it clears, and is sent and audited as a clear.
	if strings.Trim(text, " \t") == "" {
		text = ""
	}
	event := "hub_message_saved"
	if text == "" {
		event = "hub_message_cleared"
	}
	req := rpcapi.Msg{HubName: d.Hub, Msg: []byte(text)}
	outcome, err := s.execWrite(r.Context(), writeReq{R: r, Cred: sess.Cred, Method: "SetHubMsg"}, func(ctx context.Context) error {
		_, err := s.d.API.SetHubMsg(ctx, sess.Cred, req)
		return err
	})
	s.audit(r, audit.Event{Action: event, Role: roleOf(sess), Hub: d.Hub, Method: "SetHubMsg", Result: outcome.Result()})
	switch outcome {
	case WriteOK:
	case WriteUncertain:
		s.renderWriteResult(w, r, sess, "SetHubMsg", outcome, err, s.hubMsgCurrent(r, sess, d.Hub))
		return
	default:
		if s.hubGone(w, r, sess, err) { // deleted since the read
			return
		}
		s.hubWriteFailed(w, r, sess, "SetHubMsg", outcome, err, nil, msgDenied)
		return
	}
	var got string
	gen, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readHubMsg(ctx, sess, d.Hub)
		return err
	})
	if s.hubReadErr(w, r, sess, "GetHubMsg", gen, err) {
		return
	}
	notice := "hubmsg.saved"
	switch {
	case got != text:
		notice = "hubmsg.not_applied"
	case text == "":
		notice = "hubmsg.cleared"
	}
	s.redirect(w, r, withNotice(msgURL(d.Hub), notice))
}

// hubMsgCurrent is the reconciliation text of an uncertain save: how long the
// message of the Hub is now, not the message itself. Nil when it could not be
// read.
func (s *Server) hubMsgCurrent(r *http.Request, sess *Session, hub string) *WriteDisplay {
	var got string
	ok := s.reconcile(r.Context(), func(ctx context.Context) error {
		var err error
		got, err = s.readHubMsg(ctx, sess, hub)
		return err
	})
	switch {
	case !ok:
		return nil
	case got == "":
		return &WriteDisplay{Text: s.text(r, "hubmsg.current_none", hub)}
	}
	return &WriteDisplay{Text: s.text(r, "hubmsg.current", hub, hubMsgLen(got))}
}
