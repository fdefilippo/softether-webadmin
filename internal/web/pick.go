// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The choice of a user, a group or a Virtual Hub. Up to pickLimit names it is
// a menu (a select), as it always was; with more, a menu is hard to use, and
// the page shows a text field instead: app.js turns it into a combobox that,
// once pickMinRunes characters are typed, asks the panel for the matching
// names (hubPick, hubsPick) and offers them. Without the script the field is
// plain text, and the handler checks the name as it checks a menu's.

const (
	// pickLimit is the most names a menu shows; more make a search field.
	pickLimit = 20
	// pickMinRunes is the shortest text the search answers.
	pickMinRunes = 3
	// pickMax is the most names one answer gives.
	pickMax = 20
)

// pickSearch reports whether a choice among n names is a search field.
func pickSearch(n int) bool { return n > pickLimit }

// pickItem is a choice: the value the form sends, the text that shows it.
type pickItem struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// pickAnswer is what the search answers: the matching names, and whether
// there are more than it gives.
type pickAnswer struct {
	Items []pickItem `json:"items"`
	More  bool       `json:"more"`
}

// pickMatch is the answer to q among items: the items whose value holds q,
// regardless of case, those that begin with it first, each part in the
// order of the values (regardless of case). Text shorter than pickMinRunes
// (spaces around it do not count) has no answer.
func pickMatch(items []pickItem, q string) pickAnswer {
	q = strings.ToLower(strings.TrimSpace(q))
	ans := pickAnswer{Items: []pickItem{}}
	if utf8.RuneCountInString(q) < pickMinRunes {
		return ans
	}
	var first, rest []pickItem
	for _, it := range items {
		v := strings.ToLower(it.Value)
		switch {
		case strings.HasPrefix(v, q):
			first = append(first, it)
		case strings.Contains(v, q):
			rest = append(rest, it)
		}
	}
	byValue := func(a, b pickItem) int {
		if c := strings.Compare(strings.ToLower(a.Value), strings.ToLower(b.Value)); c != 0 {
			return c
		}
		return strings.Compare(a.Value, b.Value)
	}
	slices.SortFunc(first, byValue)
	slices.SortFunc(rest, byValue)
	all := append(first, rest...)
	if len(all) > pickMax {
		all, ans.More = all[:pickMax], true
	}
	ans.Items = append(ans.Items, all...)
	return ans
}

// inputOrFirst is the value a search field shows: the one sent in in under
// key, the first of list otherwise (the menu's default choice).
func inputOrFirst(in map[string]string, key string, list []string) string {
	if v, ok := in[key]; ok {
		return v
	}
	if len(list) > 0 {
		return list[0]
	}
	return ""
}

// pickField is the model of the "pick" template: the search field of a
// choice. Name is the id and the name of the field, Value what it holds,
// Source the URL of the search. Empty, the text of the empty value, is the
// placeholder; Also are choices the search does not give (a value of the form
// that is not a name), offered before its answer. Hint is the id of the
// field's own hint, Err its error; Required makes the field required, Compact
// (a field in a toolbar) keeps the hint of the search for screen readers only.
// The texts are those of the script, in the page language.
type pickField struct {
	Name, Value, Source string
	Empty               string
	Also                []pickItem
	Hint, Err           string
	Required, Compact   bool
	Help                string
	MsgNone, MsgSome    string
	MsgMore, MsgFail    string
}

// DescribedBy is the field's aria-describedby: its error alone; without one,
// its own hint and the hint of the search.
func (p *pickField) DescribedBy() string {
	switch {
	case p.Err != "":
		return p.Name + "-e"
	case p.Hint != "":
		return p.Hint + " " + p.Name + "-pick"
	}
	return p.Name + "-pick"
}

// newPick is the template function "pick": the search field name, holding
// value, that searches at source, in the language of v. opts are pairs: "empty"
// and the text of the empty value, "also" and a value then its text (three
// words), "hint" and the id of the hint, "err" and the error, "required" and
// a bool, "compact" and a bool.
func newPick(v View, name, value, source string, opts ...any) (*pickField, error) {
	p := &pickField{
		Name: name, Value: value, Source: source,
		Help: v.T("pick.hint"), MsgNone: v.T("pick.none"), MsgSome: v.T("pick.some"),
		MsgMore: v.T("pick.more"), MsgFail: v.T("pick.fail"),
	}
	str := func(i int) (string, error) {
		if i >= len(opts) {
			return "", fmt.Errorf("pick %s: option %v has no value", name, opts[i-1])
		}
		s, ok := opts[i].(string)
		if !ok {
			return "", fmt.Errorf("pick %s: option %v is not a string", name, opts[i-1])
		}
		return s, nil
	}
	for i := 0; i < len(opts); i += 2 {
		var err error
		switch opts[i] {
		case "empty":
			p.Empty, err = str(i + 1)
		case "hint":
			p.Hint, err = str(i + 1)
		case "err":
			p.Err, err = str(i + 1)
		case "required", "compact":
			if i+1 >= len(opts) {
				return nil, fmt.Errorf("pick %s: option %v has no value", name, opts[i])
			}
			b, ok := opts[i+1].(bool)
			if !ok {
				return nil, fmt.Errorf("pick %s: option %v is not a bool", name, opts[i])
			}
			if opts[i] == "required" {
				p.Required = b
			} else {
				p.Compact = b
			}
		case "also":
			var val, label string
			if val, err = str(i + 1); err == nil {
				label, err = str(i + 2)
			}
			p.Also = append(p.Also, pickItem{Value: val, Label: label})
			i++
		default:
			return nil, fmt.Errorf("pick %s: unknown option %v", name, opts[i])
		}
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// pickUsersURL, pickMembersURL, pickGroupsURL and pickHubsURL are the URLs
// of the searches: the users of the Virtual Hub hub, those who are not in
// the group (with the group they are in), its groups, the Virtual Hubs.
func pickUsersURL(hub string) string {
	return "/hub/pick?" + url.Values{"hub": {hub}, "kind": {"users"}}.Encode()
}

func pickMembersURL(hub, group string) string {
	return "/hub/pick?" + url.Values{"hub": {hub}, "kind": {"users"}, "not": {group}}.Encode()
}

func pickGroupsURL(hub string) string {
	return "/hub/pick?" + url.Values{"hub": {hub}, "kind": {"groups"}}.Encode()
}

func pickHubsURL() string { return "/server/pick" }

// pickFuncs are the template functions of the choice.
var pickFuncs = map[string]any{
	"pick":           newPick,
	"pickSearch":     pickSearch,
	"pickUsersURL":   pickUsersURL,
	"pickMembersURL": pickMembersURL,
	"pickGroupsURL":  pickGroupsURL,
	"pickHubsURL":    pickHubsURL,
}

// pickReply writes the answer, or with err the status of a search that
// failed (the Hub that is not there, 404; anything else, 502), with no names.
func pickReply(w http.ResponseWriter, ans pickAnswer, err error) {
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		status := http.StatusBadGateway
		if isHubNotFound(err) {
			status = http.StatusNotFound
		}
		http.Error(w, http.StatusText(status), status)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(ans)
}

// hubPick answers the search of the users (kind=users) or the groups
// (kind=groups) of the Virtual Hub of the request for the text q. With not,
// the users are those who are not in that group, and the text of one in
// another group names it. Text shorter than pickMinRunes asks the server
// nothing.
func (s *Server) hubPick(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	hub := hubFrom(r.Context()).Name
	query := r.URL.Query()
	kind, q := query.Get("kind"), query.Get("q")
	not, filtered := query["not"]
	if (kind != "users" && kind != "groups") || (filtered && (kind != "users" || len(not) != 1)) {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if utf8.RuneCountInString(strings.TrimSpace(q)) < pickMinRunes {
		pickReply(w, pickMatch(nil, q), nil)
		return
	}
	var items []pickItem
	_, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		if kind == "groups" {
			list, err := s.d.API.EnumGroup(ctx, sess.Cred, rpcapi.EnumGroup{HubName: hub})
			for _, g := range list.GroupList {
				items = append(items, pickItem{Value: g.Name, Label: g.Name})
			}
			return err
		}
		list, err := s.d.API.EnumUser(ctx, sess.Cred, rpcapi.EnumUser{HubName: hub})
		for _, u := range list.UserList {
			label := u.Name
			if filtered {
				if asciiEqualFold(u.GroupName, not[0]) {
					continue
				}
				if u.GroupName != "" {
					label = fmt.Sprintf("%s (%s %s)", u.Name, s.text(r, "hubgroup.add_in_group"), u.GroupName)
				}
			}
			items = append(items, pickItem{Value: u.Name, Label: label})
		}
		return err
	})
	pickReply(w, pickMatch(items, q), err)
}

// hubsPick answers the search of the Virtual Hubs for the text q.
func (s *Server) hubsPick(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	q := r.URL.Query().Get("q")
	if utf8.RuneCountInString(strings.TrimSpace(q)) < pickMinRunes {
		pickReply(w, pickMatch(nil, q), nil)
		return
	}
	var items []pickItem
	_, err := s.withRPC(r.Context(), func(ctx context.Context) error {
		list, err := s.d.API.EnumHub(ctx, sess.Cred)
		for _, h := range list.HubList {
			items = append(items, pickItem{Value: h.HubName, Label: h.HubName})
		}
		return err
	})
	pickReply(w, pickMatch(items, q), err)
}
