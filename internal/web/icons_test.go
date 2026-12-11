// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// mockupIcons parses docs/icons.md: name -> inner SVG markup.
func mockupIcons(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile("../../docs/icons.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile("(?m)^- `([a-z0-9]+)`: `(.*)`$")
	out := map[string]string{}
	for _, m := range re.FindAllStringSubmatch(string(b), -1) {
		out[m[1]] = m[2]
	}
	if len(out) == 0 {
		t.Fatal("no icons found in icons.md")
	}
	return out
}

func TestIconKnown(t *testing.T) {
	got, err := iconHTML("home")
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	for _, want := range []string{`aria-hidden="true"`, `viewBox="0 0 24 24"`, `class="icon"`, mockupIcons(t)["home"]} {
		if !strings.Contains(s, want) {
			t.Errorf("iconHTML(home) = %q, missing %q", s, want)
		}
	}
}

func TestIconUnknown(t *testing.T) {
	if got, err := iconHTML("nope"); err == nil {
		t.Fatalf("iconHTML(nope) = %q, want error", got)
	}
}

func TestIconSetMatchesMockup(t *testing.T) {
	want := mockupIcons(t)
	if len(iconPaths) != len(want) {
		t.Errorf("%d icons, mockup has %d", len(iconPaths), len(want))
	}
	for name, inner := range want {
		got, ok := iconPaths[name]
		if !ok {
			t.Errorf("icon %q missing", name)
		} else if got != inner {
			t.Errorf("icon %q differs from icons.md", name)
		}
	}
	for name := range iconPaths {
		if _, ok := want[name]; !ok {
			t.Errorf("icon %q not in icons.md", name)
		}
	}
}

func TestIconInTemplate(t *testing.T) {
	tpl := fstest.MapFS{
		"layout.html": {Data: []byte(`{{template "content" .}}`)},
		"ok.html":     {Data: []byte(`{{define "content"}}{{icon "home"}}{{end}}`)},
		"bad.html":    {Data: []byte(`{{define "content"}}{{icon "nope"}}{{end}}`)},
	}
	r, err := NewRenderer(Catalog{}, tpl)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	r.Page(rec, req, "ok", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<svg class="icon"`) {
		t.Errorf("ok page: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	r.Page(rec, req, "bad", nil)
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "svg") {
		t.Errorf("bad page: %d %q", rec.Code, rec.Body.String())
	}
}

func TestAppCSSRules(t *testing.T) {
	b, err := os.ReadFile("assets/static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(b)
	for _, want := range []string{
		"--accent: #0a5aa8",
		".table-wrap { overflow-x: auto; }",
		"@media (prefers-reduced-motion: reduce)",
		"--dot-ok:", "--dot-bad:",
		"@keyframes spin",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css lacks %q", want)
		}
	}
	// The veil of an action in progress (app.js): fixed over the whole page,
	// above the masthead, with a spinning ring; hidden must win over its grid.
	for _, re := range []string{
		`\.busy-veil \{[^}]*position: fixed; inset: 0; z-index: 100;`,
		`\.busy-veil\[hidden\] \{ display: none; \}`,
		`\.spinner \{[^}]*animation: spin`,
	} {
		if !regexp.MustCompile(re).MatchString(css) {
			t.Errorf("app.css lacks a rule matching %s", re)
		}
	}
	if !regexp.MustCompile(`\.fp \{[^}]*overflow-wrap: anywhere`).MatchString(css) {
		t.Error("app.css: .fp lacks overflow-wrap: anywhere")
	}
	// Long unbreakable values must wrap instead of causing page-level scroll.
	for _, re := range []string{
		`\.stat \.value \{[^}]*overflow-wrap: anywhere`,
		`(?m)^pre \{[^}]*overflow-wrap: anywhere`,
		`(?m)^code \{[^}]*overflow-wrap: anywhere`,
	} {
		if !regexp.MustCompile(re).MatchString(css) {
			t.Errorf("app.css lacks a rule matching %s", re)
		}
	}
	// Keyboard focus (WCAG 2.4.7, 1.4.11) and the two main-page layouts.
	for _, re := range []string{
		// The hidden checkbox is not a tab stop on desktop.
		`@media \(min-width: 60\.0625rem\) \{\s*#nav-toggle \{ display: none; \}`,
		// Dark masthead: light ring, and it is not clipped by .langs.
		`\.masthead :focus-visible \{[^}]*outline-color: var\(--focus-on-dark\)`,
		`\.langs a:focus-visible \{[^}]*outline-offset: -3px`,
		// Text stats are smaller than numbers; inline forms stay on one row.
		`\.stat \.value\.text \{[^}]*font-size: 1\.125rem`,
		`\.input-inline \.field \{[^}]*flex: 0 1 14rem`,
		`\.card-foot > \.input-inline \{[^}]*flex: 1 1 auto`,
		// Inline fields line up at the bottom (a button beside them); the
		// .top ones, whose hints differ in height, line up at the top.
		`\.input-inline \{[^}]*align-items: flex-end`,
		`\.input-inline\.top \{[^}]*align-items: flex-start`,
		// A field with its button on one row, the error under the row; on a
		// phone the row fills the card foot.
		`\.input-row \{[^}]*display: flex`,
		`\.input-row > \.input \{[^}]*flex: 0 1 14rem`,
		`@media \(max-width: 40rem\) \{[^@]*\.card-foot > form \{ flex: 1 1 auto; \}\s*\.input-row > \.input \{ flex: 1 1 auto; \}`,
		// On a phone the inline form fills the card foot, field on top, button below.
		`@media \(max-width: 40rem\) \{[^@]*\.card-foot > \.input-inline \{ justify-content: flex-start; \}\s*\.input-inline \.field \{ flex-basis: 100%; \}`,
		// Fingerprint cards stack label over value (the sign-in column is 27rem wide).
		`\.compare dl\.kv, \.bare dl\.kv \{[^}]*grid-template-columns: minmax\(0, 1fr\)`,
		// The big .state icon must not leak into a button inside the state card.
		`\.state \.btn svg\.icon \{[^}]*width: 1\.1rem[^}]*color: inherit`,
		// The no-exit warning of the New WireGuard client form shows only with "All traffic".
		`fieldset:has\(#traffic-full:not\(:checked\)\) > #traffic-full-w \{ display: none; \}`,
		// Heading, intro and form of sign-in/setup do not touch each other.
		`\.bare \.card-body > \* \+ \* \{[^}]*margin-top: 1rem`,
	} {
		if !regexp.MustCompile(re).MatchString(css) {
			t.Errorf("app.css lacks a rule matching %s", re)
		}
	}
	if !regexp.MustCompile(`\.dot \{[^}]*background: var\(--dot-ok\)`).MatchString(css) ||
		!regexp.MustCompile(`\.dot\.bad \{[^}]*background: var\(--dot-bad\)`).MatchString(css) {
		t.Error("app.css: .dot / .dot.bad must use the --dot-* tokens")
	}
	// All colours live in :root, so a theme only has to swap tokens.
	rootEnd := strings.Index(css, ":root")
	rootEnd += strings.Index(css[rootEnd:], "}") + 1
	if m := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\brgba?\(`).FindString(css[rootEnd:]); m != "" {
		t.Errorf("app.css has colour literal %q outside :root", m)
	}
	for _, bad := range []string{"url(", "@import"} {
		if strings.Contains(css, bad) {
			t.Errorf("app.css contains %q", bad)
		}
	}
}
