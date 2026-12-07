// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

// Tab is one tab of a page with tabs: a link to Path, labelled by the catalog
// key Key. Tabs are separate URLs rendered by the server, not a script
// widget: they work without JavaScript and can be linked to.
//
// Href is the link when the tab needs more than its path (a query string that
// names the object the page is about); empty, the link is Path. Which tab is
// current is always decided by Path.
//
// A page with tabs puts a []Tab in a Tabs field of its data and includes the
// "tabs" partial of layout.html ({{template "tabs" .}}), which reads it.
// A page that has fewer than two tabs renders no tab bar; the partial reads
// .Data.Tabs, so only pages whose data has Tabs may include it.
type Tab struct{ Path, Key, Href string }

// TabCurrent reports whether the tab at path is the one shown: the request
// is for that path. A POST that fails shows the page of its own path again,
// so the tab of its form stays current.
func (v View) TabCurrent(path string) bool { return v.Path == path }
