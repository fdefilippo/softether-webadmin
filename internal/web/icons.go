// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"fmt"
	"html/template"
)

// iconPaths holds the inner SVG markup of every icon, keyed by name. The set
// and the markup mirror docs/icons.md (checked by a test). Strokes
// use currentColor through the .icon class; "logo" carries its own colours.
var iconPaths = map[string]string{
	"home":     `<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V21h14V9.5"/><path d="M10 21v-6h4v6"/>`,
	"plug":     `<path d="M9 2v5M15 2v5"/><path d="M6 7h12v4a6 6 0 0 1-12 0z"/><path d="M12 17v5"/>`,
	"cert":     `<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M7 9h6M7 12h4"/><circle cx="16.5" cy="15.5" r="2.5"/><path d="m15 17.5-1 4 2.5-1.2L19 21.5l-1-4"/>`,
	"lock":     `<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><path d="M12 14.5v2.5"/>`,
	"layers":   `<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>`,
	"hub":      `<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>`,
	"link":     `<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>`,
	"bridge":   `<path d="M2 18h20"/><path d="M4 18V9M20 18V9"/><path d="M4 9c3 4 13 4 16 0"/><path d="M9 18v-5M15 18v-5"/>`,
	"router":   `<circle cx="12" cy="12" r="9"/><path d="M7 9.5h9M13.5 7l2.5 2.5-2.5 2.5"/><path d="M17 14.5H8M10.5 12 8 14.5l2.5 2.5"/>`,
	"switch":   `<rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 12h.01M10 12h.01M14 12h.01M18 12h.01"/>`,
	"cluster":  `<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M10.8 7.2 6.2 15.8M13.2 7.2l4.6 8.6M7.5 18h9"/>`,
	"globe":    `<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>`,
	"send":     `<path d="M4 12h12"/><path d="m12 6 6 6-6 6"/><path d="M20 4v16"/>`,
	"file":     `<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>`,
	"gear":     `<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>`,
	"user":     `<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>`,
	"users":    `<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 14a6.5 6.5 0 0 1 3.5 6"/>`,
	"activity": `<path d="M3 12h4l3-8 4 16 3-8h4"/>`,
	"shield":   `<path d="M12 3 4 6v6c0 4.5 3.4 8.2 8 9 4.6-.8 8-4.5 8-9V6z"/>`,
	"list":     `<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>`,
	"nat":      `<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M8 16V8l8 8V8"/>`,
	"chart":    `<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>`,
	"menu":     `<path d="M4 6h16M4 12h16M4 18h16"/>`,
	"info":     `<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>`,
	"warn":     `<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>`,
	"check":    `<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>`,
	"x":        `<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6M15 9l-6 6"/>`,
	"help":     `<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6M12 17h.01"/>`,
	"plus":     `<path d="M12 5v14M5 12h14"/>`,
	"download": `<path d="M12 3v12M7 10l5 5 5-5M4 21h16"/>`,
	"archive":  `<path d="M3 4h18v4H3z"/><path d="M5 8v12h14V8"/><path d="M10 12h4"/>`,
	"upload":   `<path d="M12 21V9M7 14l5-5 5 5M4 3h16"/>`,
	"refresh":  `<path d="M20 11a8 8 0 0 0-14.9-3M4 13a8 8 0 0 0 14.9 3"/><path d="M4 4v4h4M20 20v-4h-4"/>`,
	"sliders":  `<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>`,
	"unplug":   `<path d="m3 3 18 18"/><path d="M9 2v4M15 2v5M18 7v4a6 6 0 0 1-.9 3.2M14.5 16.5A6 6 0 0 1 6 11V7h3"/><path d="M12 17v5"/>`,
	"logo":     `<rect x="2.5" y="2.5" width="19" height="19" rx="5" fill="#2f7fd6" stroke="none"/><path d="M7 9.5 12 7l5 2.5v3.3c0 2.6-2.1 4.4-5 5.2-2.9-.8-5-2.6-5-5.2z" stroke="#fff" stroke-width="1.6"/><path d="m9.7 12.3 1.7 1.7 3-3.2" stroke="#fff" stroke-width="1.6"/>`,
}

// iconHTML returns the inline <svg> for the named icon. An unknown name is an
// error, so a template using it fails to execute (500 plus a log line)
// instead of rendering an empty box.
func iconHTML(name string) (template.HTML, error) {
	inner, ok := iconPaths[name]
	if !ok {
		return "", fmt.Errorf("unknown icon %q", name)
	}
	// inner comes from the compile-time map above, never from user input.
	return template.HTML(`<svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">` + inner + `</svg>`), nil
}
