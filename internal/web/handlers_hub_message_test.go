// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const messageHQ = "/hub/properties/message?hub=HQ"

// msgForm is the form of the Message tab for the Hub HQ.
func msgForm(b *browser, text string) url.Values {
	b.e.t.Helper()
	return url.Values{"csrf": {b.sessionCSRF()}, "hub": {"HQ"}, "message": {text}}
}

// fakeMsg is the message of HQ on the fake.
func fakeMsg(t *testing.T, e *env) string {
	t.Helper()
	return fakeHub(t, e, "HQ").Msg
}

// TestHubMsgLen mirrors the cases of the fake (hubadmin_test.go): the panel
// counts as the server does, so it refuses exactly what the server refuses.
func TestHubMsgLen(t *testing.T) {
	emoji := "😀" // 4 bytes: the server reads it as a 3-byte and a 2-byte character
	for _, c := range []struct {
		name string
		text string
		want int
	}{
		{"empty", "", 0},
		{"ascii", "abc", 3},
		{"2 bytes", "èé", 2},
		{"3 bytes", "€€€", 3},
		{"one emoji", emoji, 1},                           // 2N-1: the cut last byte ends the count
		{"two emoji", emoji + emoji, 3},                   // 2N-1
		{"emoji then text", emoji + "a", 2},               // the tail byte takes the next byte along
		{"text then emoji", "ab" + emoji, 3},              // 2 + 1
		{"20000 euro", strings.Repeat("€", 20000), 20000}, // 60000 bytes, 20000 characters
		{"20001 euro", strings.Repeat("€", 20001), 20001},
		{"10000 emoji", strings.Repeat(emoji, 10000), 19999}, // 2N-1
	} {
		if got := hubMsgLen(c.text); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	over := func(text string) bool { return hubMsgLen(text) > hubMsgMax }
	for _, c := range []struct {
		name string
		text string
		over bool
	}{
		{"20000 euro", strings.Repeat("€", 20000), false},
		{"20001 euro", strings.Repeat("€", 20001), true},
		{"20000 a", strings.Repeat("a", 20000), false},
		{"20001 a", strings.Repeat("a", 20001), true},
		{"10000 emoji", strings.Repeat(emoji, 10000), false},
		{"10001 emoji", strings.Repeat(emoji, 10001), true},
	} {
		if over(c.text) != c.over {
			t.Errorf("%s: over the limit = %v, want %v", c.name, !c.over, c.over)
		}
	}
}

func TestHubMessagePage(t *testing.T) {
	e, server, hub := propsEnv(t)
	for name, b := range map[string]*browser{"server": server, "hub": hub} {
		t.Run(name, func(t *testing.T) {
			r := b.get("/hub/properties/message?hub=hq")
			if r.Code != http.StatusOK {
				t.Fatalf("code %d\n%s", r.Code, r.Body.String())
			}
			wantBody(t, r, "<h1><bdi>HQ</bdi></h1>",
				`href="/hub/properties/message?hub=HQ" aria-current="page">`+e.tr("hubprops.tab_message"),
				`<form method="post" action="/hub/properties/message">`, `name="hub" value="HQ"`, `name="csrf"`,
				`<textarea`, `name="message"`, e.tr("hubmsg.title"), e.tr("hubmsg.counter", 0, hubMsgMax))
			// Nothing to take away yet.
			if strings.Contains(r.Body.String(), `value="clear"`) {
				t.Error("a button to remove a message that is not there")
			}
		})
	}
	// Another Hub: refused before any call (Review Focus 2).
	before := e.fake.Requests()
	if r := hub.get("/hub/properties/message?hub=Branch"); r.Code != http.StatusForbidden {
		t.Fatalf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}
	if r := server.get("/hub/properties/message?hub=GHOST"); r.Code != http.StatusNotFound {
		t.Fatalf("GHOST: code %d", r.Code)
	}
	// The other tabs lead here.
	wantBody(t, server.get(adminOptsHQ), `href="/hub/properties/message?hub=HQ"`)
}

func TestHubMessageSave(t *testing.T) {
	e, server, _ := propsEnv(t)
	flushes := e.fake.MethodCount("Flush")

	// 20000 characters of 3 bytes each: saved, read back, shown with the button to remove it.
	max := strings.Repeat("€", hubMsgMax)
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, max)), messageHQ+"&notice=hubmsg.saved")
	if fakeMsg(t, e) != max {
		t.Fatalf("the server holds %d bytes", len(fakeMsg(t, e)))
	}
	if e.fake.MethodCount("Flush") != flushes+1 {
		t.Error("no Flush after the write of the server administrator")
	}
	if !auditLine(e, `"action":"hub_message_saved"`, `"role":"server_admin"`, `"hub":"HQ"`, `"method":"SetHubMsg"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	r := server.get(messageHQ + "&notice=hubmsg.saved")
	wantBody(t, r, e.tr("hubmsg.saved"), `value="clear"`, e.tr("hubmsg.counter", hubMsgMax, hubMsgMax))

	// One more is an error in the form: no call, the text stays in the box.
	n := e.fake.MethodCount("SetHubMsg")
	r = server.post("/hub/properties/message", msgForm(server, max+"€"))
	if r.Code != http.StatusBadRequest {
		t.Fatalf("20001: code %d", r.Code)
	}
	wantFieldError(t, r, "message", e.tr("hubmsg.too_long", hubMsgMax+1, hubMsgMax))
	if !strings.Contains(r.Body.String(), max+"€</textarea>") {
		t.Error("the text typed is not in the box")
	}
	if e.fake.MethodCount("SetHubMsg") != n {
		t.Error("SetHubMsg called for a message over the limit")
	}
	if fakeMsg(t, e) != max {
		t.Error("the message changed")
	}

	// A character above U+FFFF (an emoji) is refused before any call: the
	// server decodes it into garbage that takes the next byte along.
	n = e.fake.MethodCount("SetHubMsg")
	for _, text := range []string{"😀", "hi 😀", "😀@", strings.Repeat("😀", 10000)} {
		r = server.post("/hub/properties/message", msgForm(server, text))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("%.10q: code %d", text, r.Code)
		}
		wantFieldError(t, r, "message", e.tr("hubmsg.nonbmp"))
		if !strings.Contains(r.Body.String(), text+"</textarea>") {
			t.Errorf("%.10q: the text typed is not in the box", text)
		}
	}
	if e.fake.MethodCount("SetHubMsg") != n {
		t.Error("SetHubMsg called for a message with emoji")
	}
	if fakeMsg(t, e) != max {
		t.Error("the message changed")
	}

	// A NUL byte is refused (the server would cut the text there), and so is text that is not UTF-8.
	for name, text := range map[string]string{"nul": "ab\x00cd", "utf8": "ab\xffcd"} {
		r = server.post("/hub/properties/message", msgForm(server, text))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("%s: code %d", name, r.Code)
		}
		wantFieldError(t, r, "message", e.tr("hubmsg."+name))
		if e.fake.MethodCount("SetHubMsg") != n {
			t.Errorf("%s: SetHubMsg called", name)
		}
	}
	if !strings.Contains(e.tr("hubmsg.nul"), "NUL") {
		t.Error("the NUL text does not say what it is about")
	}

	// A message that is markup is text.
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "<script>alert(1)</script>\n&amp; line")), messageHQ+"&notice=hubmsg.saved")
	r = server.get(messageHQ)
	body := r.Body.String()
	if !strings.Contains(body, "\n&lt;script&gt;alert(1)&lt;/script&gt;\n&amp;amp; line</textarea>") || strings.Contains(body, "<script>alert") {
		t.Errorf("message not escaped:\n%s", body)
	}
	// A message that begins with a line break keeps it (the browser drops the first one after the tag).
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "\nsecond line")), messageHQ+"&notice=hubmsg.saved")
	if !strings.Contains(server.get(messageHQ).Body.String(), "\n\nsecond line</textarea>") {
		t.Error("a leading line break is lost")
	}

	// A line break the browser sends is CRLF: it is saved as it is, counts as two
	// characters, and reads back as saved.
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "a\r\nb")), messageHQ+"&notice=hubmsg.saved")
	if fakeMsg(t, e) != "a\r\nb" {
		t.Errorf("message %q", fakeMsg(t, e))
	}
	wantBody(t, server.get(messageHQ), e.tr("hubmsg.counter", 4, hubMsgMax))

	// The text never goes to the audit.
	if strings.Contains(e.audit.String(), "alert(1)") || strings.Contains(e.audit.String(), "second line") || strings.Contains(e.audit.String(), "€€") {
		t.Errorf("the message is in the audit:\n%s", e.audit.String())
	}
}

func TestHubMessageClear(t *testing.T) {
	e, server, _ := propsEnv(t)
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "welcome")), messageHQ+"&notice=hubmsg.saved")

	// The button: an empty message to the server, and the audit says cleared.
	f := msgForm(server, "text typed but not to be saved")
	f.Set("action", "clear")
	wantRedirect(t, server.post("/hub/properties/message", f), messageHQ+"&notice=hubmsg.cleared")
	if fakeMsg(t, e) != "" {
		t.Errorf("message %q", fakeMsg(t, e))
	}
	if !auditLine(e, `"action":"hub_message_cleared"`, `"role":"server_admin"`, `"hub":"HQ"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	r := server.get(messageHQ + "&notice=hubmsg.cleared")
	wantBody(t, r, e.tr("hubmsg.cleared"))
	if strings.Contains(r.Body.String(), `value="clear"`) {
		t.Error("a button to remove a message that is not there")
	}

	// Empty text does the same.
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "again")), messageHQ+"&notice=hubmsg.saved")
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "")), messageHQ+"&notice=hubmsg.cleared")
	if fakeMsg(t, e) != "" {
		t.Errorf("message %q", fakeMsg(t, e))
	}
	if n := strings.Count(e.audit.String(), `"action":"hub_message_cleared"`); n != 2 {
		t.Errorf("%d cleared events, want 2:\n%s", n, e.audit.String())
	}
	// The request has an empty message, not a missing one.
	if raw := string(e.fake.LastParams("SetHubMsg")); !strings.Contains(raw, `"Msg_bin":""`) || !strings.Contains(raw, `"HubName_str":"HQ"`) {
		t.Errorf("request %s", raw)
	}

	// Spaces and tabs alone are no message to the server (UniIsEmptyStr): the
	// panel clears, sends an empty message and says so, instead of a false
	// "not applied".
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "back")), messageHQ+"&notice=hubmsg.saved")
	cleared := strings.Count(e.audit.String(), `"action":"hub_message_cleared"`)
	for _, blank := range []string{" ", "\t", " \t  \t"} {
		wantRedirect(t, server.post("/hub/properties/message", msgForm(server, blank)), messageHQ+"&notice=hubmsg.cleared")
		if fakeMsg(t, e) != "" {
			t.Errorf("blank %q: message %q", blank, fakeMsg(t, e))
		}
		if raw := string(e.fake.LastParams("SetHubMsg")); !strings.Contains(raw, `"Msg_bin":""`) {
			t.Errorf("blank %q: request %s", blank, raw)
		}
		wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "back")), messageHQ+"&notice=hubmsg.saved")
	}
	if n := strings.Count(e.audit.String(), `"action":"hub_message_cleared"`); n != cleared+3 {
		t.Errorf("%d cleared events, want %d", n, cleared+3)
	}
	// A line break is text: a message of spaces and one is kept.
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, " \n ")), messageHQ+"&notice=hubmsg.saved")
	if fakeMsg(t, e) != " \n " {
		t.Errorf("message %q", fakeMsg(t, e))
	}

	// An action that is not clear is a bad form; so is a repeated field.
	n := e.fake.MethodCount("SetHubMsg")
	f = msgForm(server, "x")
	f.Set("action", "erase")
	g := msgForm(server, "x")
	g.Add("message", "y")
	for _, form := range []url.Values{f, g} {
		if r := server.post("/hub/properties/message", form); r.Code != http.StatusBadRequest {
			t.Errorf("code %d", r.Code)
		}
	}
	if e.fake.MethodCount("SetHubMsg") != n {
		t.Error("SetHubMsg called for a bad form")
	}
}

func TestHubMessageFailures(t *testing.T) {
	e, server, _ := propsEnv(t)
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "old")), messageHQ+"&notice=hubmsg.saved")

	// OK, but what is read back is another message.
	e.fake.ReplyOnce("SetHubMsg", nil)
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "new")), messageHQ+"&notice=hubmsg.not_applied")
	wantBody(t, server.get(messageHQ+"&notice=hubmsg.not_applied"), e.tr("hubmsg.not_applied"), `class="alert warn"`)
	// A notice that is not in the list is not shown.
	if r := server.get(messageHQ + "&notice=hubmsg.other"); strings.Contains(r.Body.String(), "!hubmsg") {
		t.Error("a notice outside the list")
	}

	// Uncertain: never repeated; the page says what the server has now, not the text.
	e.fake.DropAfter("SetHubMsg")
	n := e.fake.MethodCount("SetHubMsg")
	r := server.post("/hub/properties/message", msgForm(server, "secret text"))
	wantBody(t, r, e.tr("write.uncertain"), e.tr("hubmsg.current", "HQ", len("secret text")))
	if strings.Contains(r.Body.String(), "secret text") {
		t.Error("the message is on the page of an uncertain write")
	}
	if e.fake.MethodCount("SetHubMsg") != n+1 {
		t.Error("SetHubMsg retried")
	}

	// Refused: the error page leads back to the tab.
	e.fake.RefuseOnce("SetHubMsg", 58)
	wantErrorPage(t, server.post("/hub/properties/message", msgForm(server, "x")), messageHQ)
	// The server's own limit (111) is an error page, not a crash.
	e.fake.RefuseOnce("SetHubMsg", 111)
	wantErrorPage(t, server.post("/hub/properties/message", msgForm(server, "x")), "")
	// A Hub deleted meanwhile.
	e.fake.RefuseOnce("SetHubMsg", 8)
	if r := server.post("/hub/properties/message", msgForm(server, "x")); r.Code != http.StatusNotFound {
		t.Errorf("deleted Hub: code %d", r.Code)
	}
}

func TestHubMessageHubAdmin(t *testing.T) {
	e, server, hub := propsEnv(t)
	flushes := e.fake.MethodCount("Flush")
	wantRedirect(t, hub.post("/hub/properties/message", msgForm(hub, "from the hub admin")), messageHQ+"&notice=hubmsg.saved")
	if fakeMsg(t, e) != "from the hub admin" {
		t.Errorf("message %q", fakeMsg(t, e))
	}
	if e.fake.MethodCount("Flush") != flushes {
		t.Error("Flush for the Virtual Hub Administrator")
	}
	if !auditLine(e, `"action":"hub_message_saved"`, `"role":"hub_admin"`, `"hub":"HQ"`, `"result":"ok"`) {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	// Another Hub in the form: refused before any call (Review Focus 2).
	other := msgForm(hub, "x")
	other.Set("hub", "Branch")
	before := e.fake.Requests()
	if r := hub.post("/hub/properties/message", other); r.Code != http.StatusForbidden {
		t.Errorf("Branch: code %d", r.Code)
	}
	if n := e.fake.Requests(); n != before {
		t.Errorf("%d requests for another Hub", n-before)
	}

	// no_change_msg turned on by another while the page was open: the server's 52 names the option.
	e.fake.RefuseOnce("SetHubMsg", 52)
	r := hub.post("/hub/properties/message", msgForm(hub, "late"))
	if r.Code != http.StatusForbidden {
		t.Fatalf("52: code %d", r.Code)
	}
	wantErrorPage(t, r, messageHQ)
	wantBody(t, r, e.tr("hub.denied_option", "no_change_msg"))

	// With no_change_msg the Virtual Hub Administrator reads the message and has no form.
	e.fake.SetHubAdminOption("HQ", "no_change_msg", 1)
	r = hub.get(messageHQ)
	body := r.Body.String()
	wantBody(t, r, e.tr("hubmsg.readonly"), "from the hub admin")
	if strings.Contains(body, "<textarea") || strings.Contains(body, `action="/hub/properties/message"`) || strings.Contains(body, `value="clear"`) {
		t.Errorf("the page can be filled in:\n%s", body)
	}
	n := e.fake.MethodCount("SetHubMsg")
	for _, form := range []url.Values{msgForm(hub, "forced"), func() url.Values { f := msgForm(hub, ""); f.Set("action", "clear"); return f }()} {
		r = hub.post("/hub/properties/message", form)
		if r.Code != http.StatusForbidden {
			t.Fatalf("code %d\n%s", r.Code, r.Body.String())
		}
		wantErrorPage(t, r, messageHQ)
		wantBody(t, r, e.tr("hub.denied_option", "no_change_msg"))
	}
	if e.fake.MethodCount("SetHubMsg") != n {
		t.Error("SetHubMsg called against no_change_msg")
	}
	if fakeMsg(t, e) != "from the hub admin" {
		t.Errorf("message %q", fakeMsg(t, e))
	}
	// A message that is markup is text on the read-only page too.
	e.fake.SetHubAdminOption("HQ", "no_change_msg", 0)
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "<b>bold</b>")), messageHQ+"&notice=hubmsg.saved")
	e.fake.SetHubAdminOption("HQ", "no_change_msg", 1)
	if body := hub.get(messageHQ).Body.String(); !strings.Contains(body, "&lt;b&gt;bold&lt;/b&gt;") || strings.Contains(body, "<b>bold") {
		t.Errorf("read-only message not escaped:\n%s", body)
	}
	// The server administrator is not bound by the option.
	wantRedirect(t, server.post("/hub/properties/message", msgForm(server, "by the server")), messageHQ+"&notice=hubmsg.saved")
	if !strings.Contains(server.get(messageHQ).Body.String(), "<textarea") {
		t.Error("no form for the server administrator")
	}
}

func TestHubMessageCatalog(t *testing.T) {
	e, _, _ := propsEnv(t)
	for _, lang := range []string{"en", "it"} {
		for _, k := range []string{"title", "lead", "label", "readonly", "none", "clear", "counter", "too_long", "nul", "nonbmp", "utf8",
			"saved", "cleared", "not_applied", "current", "current_none"} {
			if e.cat[lang]["hubmsg."+k] == "" {
				t.Errorf("%s: no hubmsg.%s", lang, k)
			}
		}
	}
	if got := e.cat["en"]["hubmsg.counter"]; !strings.Contains(got, "%d of %d") {
		t.Errorf("counter %q", got)
	}
}
