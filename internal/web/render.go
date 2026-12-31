// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"path"
	"runtime"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

//go:embed assets assets/templates/_*.html
var assetsFS embed.FS

// StaticFS is the embedded static asset tree (htmx, CSS), to be served under
// /static/. Templates and catalogs are not reachable through it.
func StaticFS() fs.FS {
	sub, err := fs.Sub(assetsFS, "assets/static")
	if err != nil {
		panic(err) // the path is a compile-time constant of the embed
	}
	return sub
}

// EmbeddedCatalogs loads the embedded i18n catalogs.
func EmbeddedCatalogs() (Catalog, error) {
	sub, err := fs.Sub(assetsFS, "assets/i18n")
	if err != nil {
		return nil, err
	}
	return LoadCatalogs(sub)
}

// EmbeddedTemplates is the embedded template tree: layout.html plus one file
// per page.
func EmbeddedTemplates() fs.FS {
	sub, err := fs.Sub(assetsFS, "assets/templates")
	if err != nil {
		panic(err)
	}
	return sub
}

// View is what every page template receives as ".".
type View struct {
	Path    string
	Page    string // name of the page being rendered
	Host    string // this machine's host name; empty when unknown
	Lang    string
	Session *Session // nil on pages shown without a session
	Next    string   // current request URI, used by the language selector
	Data    any      // page-specific data passed to Renderer.Page
	PreCSRF string   // pre-session CSRF token for forms outside RequireSession
	// AdminIP is the state of adminip.txt, read for every page of the server
	// administrator (design 5.1); nil on other pages.
	AdminIP *AdminIPState
	// Unsaved is true when the latest Flush failed: the global warning that
	// the server may not have saved the latest changes. Set for the pages of
	// the server administrator only: the Virtual Hub Administrator cannot act
	// on it (design 5.9).
	Unsaved bool
	// SaveBack is where the "Save now" button of that warning leads back to:
	// the page itself when it was asked for with GET, without its one-shot
	// parameters (see saveBack), otherwise (a page rendered by a POST) the
	// page the POST belongs to.
	SaveBack string
	// SaveFailed is true on the page that a failed "Save now" led back to.
	SaveFailed bool
	// Hub is the Virtual Hub the page is about (see viewHub), spelled as the
	// server spells it once the page has read it; "" on other pages.
	Hub string
	cat Catalog
}

// AdminIPState is what the pages show about adminip.txt.
type AdminIPState struct {
	softether.Isolation
	Unreadable bool // the file could not be read: its restrictions are unknown
}

// Warn reports whether the permanent warning is due: the file is missing,
// allows non-loopback hosts, or cannot be read.
func (a *AdminIPState) Warn() bool { return a.Unreadable || a.Missing || !a.Isolated }

// SetupIntroKey is the catalog key of the introduction of the setup page. On
// Windows the token goes to the log file of the service, not to a journal,
// and the program is not on the PATH: the text names its full path.
func (v View) SetupIntroKey() string {
	if runtime.GOOS == "windows" {
		return "setup.intro_windows"
	}
	return "setup.intro"
}

// T translates key into the page language (see Catalog.T).
func (v View) T(key string, args ...any) string { return v.cat.T(v.Lang, key, args...) }

// TName is the text of key with name formatted into it (its single %s),
// isolated with <bdi>: the text and the name are escaped, the markup is the
// <bdi> element alone.
func (v View) TName(key, name string) template.HTML {
	return v.tNamed(key, name, "<bdi>", "</bdi>")
}

// TCode is TName with the name in <code><bdi>: for a host name or an address
// the sentence shows as a value.
func (v View) TCode(key, name string) template.HTML {
	return v.tNamed(key, name, "<code><bdi>", "</bdi></code>")
}

// tNamed formats name into the single %s of key between the markup open and
// closing, which the caller gives and which is the only markup of the result:
// every other piece is escaped.
func (v View) tNamed(key, name, open, closing string) template.HTML {
	const mark = "\x00"
	parts := strings.SplitN(v.T(key, mark), mark, 2)
	out := template.HTMLEscapeString(parts[0])
	if len(parts) == 2 {
		out += open + template.HTMLEscapeString(name) + closing + template.HTMLEscapeString(parts[1])
	}
	return template.HTML(out) // every piece but the tags the callers pass is escaped above
}

// ServerAdmin controls the server administration menu, including for optional sessions.
func (v View) ServerAdmin() bool { return v.Session != nil && v.Session.Cred.Username == "" }

// HubAdmin reports whether the page is shown to a Virtual Hub Administrator
// (a session whose credential has a user name, see roleOf).
func (v View) HubAdmin() bool { return v.Session != nil && v.Session.Cred.Username != "" }

// CSRF is the token to put in the "csrf" field of a form: the session's, or
// on pages shown without a session the pre-session token (see preCSRF).
func (v View) CSRF() string {
	if v.Session == nil {
		return v.PreCSRF
	}
	return v.Session.CSRF
}

// HXHeaders is the JSON for the hx-headers attribute of <body>: it makes
// htmx send the CSRF token with every request. Empty without a session.
func (v View) HXHeaders() string {
	if v.Session == nil {
		return ""
	}
	b, _ := json.Marshal(map[string]string{"X-CSRF-Token": v.Session.CSRF})
	return string(b)
}

// Renderer renders pages inside the shared layout.
type Renderer struct {
	cat   Catalog
	pages map[string]*template.Template
	log   *slog.Logger
	host  string
	// adminIP classifies adminip.txt; nil disables the warning.
	adminIP func() (softether.Isolation, error)
	// unsaved reports the state of the latest Flush; nil disables the warning.
	unsaved func() bool
}

// WithUnsaved returns a Renderer that asks f, for every page of the server
// administrator, whether the global "not saved" warning is due.
func (r Renderer) WithUnsaved(f func() bool) Renderer {
	r.unsaved = f
	return r
}

// WithAdminIP returns a Renderer that reads adminip.txt through classify for
// every page shown to the server administrator.
func (r Renderer) WithAdminIP(classify func() (softether.Isolation, error)) Renderer {
	r.adminIP = classify
	return r
}

// WithHost returns a Renderer whose pages show h as the host name of the
// machine running vpnserver. An empty h hides it.
func (r Renderer) WithHost(h string) Renderer {
	r.host = h
	return r
}

// WithLogger returns a Renderer that logs template errors (page name and
// error text, never the page data) to l.
func (r Renderer) WithLogger(l *slog.Logger) Renderer {
	r.log = l
	return r
}

func (r Renderer) logger() *slog.Logger {
	if r.log == nil {
		return slog.Default()
	}
	return r.log
}

func (r Renderer) logError(page string, err error) {
	r.logger().Error("template error", "page", page, "err", err.Error())
}

// NewRenderer parses templates/: layout.html defines the page frame and calls
// {{template "content" .}}; every other *.html file defines "content" and is
// addressed by its base name without extension. A file whose name starts with
// an underscore is a partial, not a page: it defines templates (for example
// "policy_fields") that every page parses after the layout and can call.
func NewRenderer(cat Catalog, templates fs.FS) (Renderer, error) {
	layout, err := fs.ReadFile(templates, "layout.html")
	if err != nil {
		return Renderer{}, fmt.Errorf("render: %w", err)
	}
	files, err := fs.Glob(templates, "*.html")
	if err != nil {
		return Renderer{}, err
	}
	var partials, pages []string
	sources := map[string]string{}
	for _, f := range files {
		if f == "layout.html" {
			continue
		}
		src, err := fs.ReadFile(templates, f)
		if err != nil {
			return Renderer{}, err
		}
		sources[f] = string(src)
		if strings.HasPrefix(path.Base(f), "_") {
			partials = append(partials, f)
		} else {
			pages = append(pages, f)
		}
	}
	r := Renderer{cat: cat, pages: map[string]*template.Template{}}
	for _, f := range pages {
		name := strings.TrimSuffix(path.Base(f), ".html")
		funcs := template.FuncMap{"icon": iconHTML}
		maps.Copy(funcs, pickFuncs)
		t, err := template.New(name).Funcs(funcs).Parse(string(layout))
		if err != nil {
			return Renderer{}, fmt.Errorf("render: layout: %w", err)
		}
		for _, p := range partials {
			if _, err := t.Parse(sources[p]); err != nil {
				return Renderer{}, fmt.Errorf("render: %s: %w", p, err)
			}
		}
		if _, err := t.Parse(sources[f]); err != nil {
			return Renderer{}, fmt.Errorf("render: %s: %w", f, err)
		}
		r.pages[name] = t
	}
	return r, nil
}

// Page renders the named page inside the layout with status 200; see
// PageStatus.
func (r Renderer) Page(w http.ResponseWriter, req *http.Request, name string, data any) {
	r.PageStatus(w, req, http.StatusOK, name, data)
}

func (r Renderer) view(req *http.Request, page string, data any) View {
	s, _ := SessionFrom(req.Context())
	pre, _ := req.Context().Value(preCSRFKey{}).(string)
	get := req.Method == http.MethodGet || req.Method == http.MethodHead
	// The page of a POST leads back to the page the POST belongs to, for
	// "Save now" and for the language switch alike: the address of the POST
	// has lost what its form carried (the Hub, a name), and a GET of it is an
	// error page or a 405.
	back := backURL(req)
	if get {
		back = saveBack(req.URL)
	}
	return View{Path: req.URL.Path, Page: page, Host: r.host, Lang: Negotiate(req), Session: s, Next: back, SaveBack: back, SaveFailed: get && req.URL.Query().Get(saveFailedParam) == saveFailedValue, Data: data, PreCSRF: pre, Hub: viewHub(req), cat: r.cat}
}

// viewHub is the Virtual Hub the request is about: the one requireHubAccess
// or cascadeAccess let through (resolved to the server's spelling by
// loadHubPage, or by the list of Cascade Connections); "" otherwise.
func viewHub(req *http.Request) string {
	return hubFrom(req.Context()).Name
}

// saveBack is the request URI of u without its one-shot parameters: the
// page's notices (notice, l3, l3s and their counts n, l3n, l3sn) and the
// failure of a "Save now" (flush), which would otherwise show again after the
// next "Save now" or a change of language. The path keeps its escaped form
// (RawPath): rebuilt from the decoded Path alone, "/%2Fhost" would become
// "//host", a protocol-relative URL.
func saveBack(u *url.URL) string {
	v := *u
	q := v.Query()
	dropOneShot(q)
	v.RawQuery = q.Encode()
	return v.RequestURI()
}

// dropOneShot removes from q the parameters that describe the outcome of
// the previous action: notice, its count n, the notices of the Virtual Layer
// 3 Switch cleanup after a Hub deletion (l3, l3s) and their counts (l3n,
// l3sn), and flush.
func dropOneShot(q url.Values) {
	q.Del("notice")
	q.Del("n")
	q.Del("l3")
	q.Del("l3n")
	q.Del("l3s")
	q.Del("l3sn")
	q.Del(saveFailedParam)
}

// PageStatus renders the named page inside the layout. The session, if any,
// is the one RequireSession (or the optional-session wrapper) stored in the
// request context: pages with a session get hx-headers and the logout form.
// The page is rendered to a buffer first, so a template error yields a clean
// 500 (and a log line) instead of a half-written page. The language is
// always Negotiate(req).
func (r Renderer) PageStatus(w http.ResponseWriter, req *http.Request, code int, name string, data any) {
	t, ok := r.pages[name]
	if !ok {
		r.logError(name, errors.New("unknown page"))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	v := r.view(req, name, data)
	if v.ServerAdmin() && r.adminIP != nil {
		iso, err := r.adminIP()
		v.AdminIP = &AdminIPState{Isolation: iso}
		v.AdminIP.Unreadable = err != nil
	}
	if v.ServerAdmin() && r.unsaved != nil {
		v.Unsaved = r.unsaved()
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, v); err != nil {
		r.logError(name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

// Fragment renders only the "content" template of the named page, without the
// layout: the body of an htmx response.
func (r Renderer) Fragment(w http.ResponseWriter, req *http.Request, name string, data any) {
	t, ok := r.pages[name]
	if !ok {
		r.logError(name, errors.New("unknown page"))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "content", r.view(req, name, data)); err != nil {
		r.logError(name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}
