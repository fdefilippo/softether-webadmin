// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The Security Policy form (spec 5.7), shared by the Cascade Connections (a
// subset of 25 items), the users and the groups (the 38 items of
// softether.Policies), and the Security Policy tab of a user. The form is the
// partial "policy_fields" (_policy.html); what it shows is a policyForm.

// policyField is the form field of the policy name.
func policyField(name string) string { return "policy_" + name }

// policyItem is the item of softether.Policies of that name.
func policyItem(name string) (softether.PolicyItem, bool) {
	for _, it := range softether.Policies {
		if it.Name == name {
			return it, true
		}
	}
	return softether.PolicyItem{}, false
}

// policyGroup is a part of the form: a title (catalog key) and its policies.
type policyGroup struct {
	Title    string
	Policies []softether.PolicyItem
}

// policyGroupsOf builds the parts of a form from the names of the items in
// each, in the order given; a name that is not an item is a bug of the table.
func policyGroupsOf(parts []struct {
	title string
	names []string
}) []policyGroup {
	var groups []policyGroup
	for _, part := range parts {
		g := policyGroup{Title: part.title}
		for _, name := range part.names {
			it, ok := policyItem(name)
			if !ok {
				panic("web: unknown policy " + name)
			}
			g.Policies = append(g.Policies, it)
		}
		groups = append(groups, g)
	}
	return groups
}

// The names of the parts of the form that the Cascade Connections share.
var (
	policyFilterNames = []string{
		"DHCPFilter", "DHCPNoServer", "DHCPForce", "CheckMac", "CheckIP", "ArpDhcpOnly", "PrivacyFilter", "NoServer",
		"NoBroadcastLimiter", "FilterIPv4", "FilterNonIP"}
	policyIPv6Names = []string{
		"RSandRAFilter", "RAFilter", "DHCPv6Filter", "DHCPv6NoServer", "CheckIPv6", "NoServerV6", "FilterIPv6",
		"NoIPv6DefaultRouterInRA"}
	policyLimitNames = []string{"MaxMac", "MaxIP", "MaxIPv6", "MaxUpload", "MaxDownload", "VLanId"}
)

// userPolicyGroups are the four parts of the form of a user or a group: the 38
// items of softether.Policies, each in exactly one (a test checks).
var userPolicyGroups = policyGroupsOf([]struct {
	title string
	names []string
}{
	{"policy.group_access", []string{
		"Access", "MaxConnection", "TimeOut", "MultiLogins", "AutoDisconnect", "FixPassword", "NoSavePassword", "MonitorPort",
		"NoBridge", "NoRouting", "NoQoS"}},
	{"policy.group_filters", policyFilterNames},
	{"policy.group_ipv6", append(append([]string{}, policyIPv6Names...), "NoRoutingV6", "NoIPv6DefaultRouterInRAWhenIPv6")},
	{"policy.group_limits", policyLimitNames},
})

// policyForm is what the partial "policy_fields" shows: the parts, what each
// field holds (Input, by form field: "1" or "0" for a box, the number
// otherwise), the problem under a field (Errors), the note about an Admin
// Option that overrides an item at login (Overrides, by item name), and
// whether the fields are read only.
type policyForm struct {
	Groups        []policyGroup
	Input, Errors map[string]string
	Disabled      bool
	Overrides     map[string]string
}

// HintKey is the catalog key of what the field of a number says about its
// values.
func (policyForm) HintKey(it softether.PolicyItem) string {
	switch it.Name {
	case "VLanId":
		return "policy.hint_vlan"
	case "MaxUpload", "MaxDownload":
		return "policy.hint_bps"
	case "MaxConnection":
		return "policy.hint_connections"
	case "TimeOut":
		return "policy.hint_timeout"
	case "AutoDisconnect":
		return "policy.hint_seconds"
	}
	return "policy.hint_count"
}

// policyInputOf is what the form shows of the policy p: "1" or "0" for a box,
// the number for the others.
func policyInputOf(p softether.Policy) map[string]string {
	in := make(map[string]string, len(softether.Policies))
	for _, it := range softether.Policies {
		if it.Numeric {
			in[policyField(it.Name)] = strconv.FormatUint(uint64(p[it.Name]), 10)
		} else {
			in[policyField(it.Name)] = boolText(p[it.Name] == 1)
		}
	}
	return in
}

// policyNumberText is what is said under a number that is not valid: its
// range, and that 0 (or nothing) means no limit where it does (no VLAN tag for
// the VLAN ID).
func (s *Server) policyNumberText(r *http.Request, it softether.PolicyItem) string {
	if it.Omittable && it.Name == "VLanId" {
		return s.text(r, "policy.number_bad_vlan", it.Min, it.Max)
	}
	if it.Omittable {
		return s.text(r, "policy.number_bad_zero", it.Min, it.Max)
	}
	return s.text(r, "policy.number_bad", it.Min, it.Max)
}

// policyRangeErrors are the numbers of p that are out of their range: a
// policy the server keeps as it was saved, whatever it holds (spec 3.6), is
// shown and reported under its field.
func (s *Server) policyRangeErrors(r *http.Request, p softether.Policy) map[string]string {
	errs := map[string]string{}
	for _, it := range softether.Policies {
		if !it.Valid(p[it.Name]) {
			errs[policyField(it.Name)] = s.policyNumberText(r, it)
		}
	}
	return errs
}

// parsePolicy reads the 38 items of the form of the request (r.PostForm): a
// box that is not in the form is 0, a number is digits only and within its
// range, and left empty it is 0 where 0 is valid (no limit). A problem is
// reported under its field and the policy is then not to be used.
func (s *Server) parsePolicy(r *http.Request) (softether.Policy, map[string]string) {
	p := make(softether.Policy, len(softether.Policies))
	errs := map[string]string{}
	for _, it := range softether.Policies {
		f := policyField(it.Name)
		p[it.Name] = 0
		if !it.Numeric {
			on, ok := checkboxField(r.PostForm, f)
			if !ok {
				errs[f] = s.text(r, "error.bad_request")
			} else if on {
				p[it.Name] = 1
			}
			continue
		}
		vals := r.PostForm[f]
		if len(vals) > 1 {
			errs[f] = s.policyNumberText(r, it)
			continue
		}
		raw := ""
		if len(vals) == 1 {
			raw = strings.TrimSpace(vals[0])
		}
		if raw == "" && it.Omittable {
			continue // 0: no limit
		}
		if n, ok := digitsUint32(raw); !ok || !it.Valid(n) {
			errs[f] = s.policyNumberText(r, it)
		} else {
			p[it.Name] = n
		}
	}
	return p, errs
}

// policyOverrides are the notes of the items an Admin Option of the Hub
// overrides at login (Protocol.c, spec 3.9): the option names the item it
// forces on or caps. Every role gets them, and they block nothing: the server
// takes the value. An option that is 0 is off.
func (s *Server) policyOverrides(r *http.Request, opts hubOpts) map[string]string {
	notes := map[string]string{}
	for _, o := range softether.PolicyOverrides {
		v := opts[o.Option]
		switch {
		case v == 0:
		case o.Cap:
			notes[o.Policy] = s.text(r, "policy.override_cap", o.Option, v)
		default:
			notes[o.Policy] = s.text(r, "policy.override_force", o.Option)
		}
	}
	return notes
}

// The Security Policy tab of a user (spec 5.7): the box that gives the user a
// policy of its own, and the 38 items. The save is saveHubUser with the policy
// the form describes: no box, no policy.

// PolicyForm is the form of the Security Policy tab.
func (d hubUserData) PolicyForm() policyForm {
	return policyForm{Groups: userPolicyGroups, Input: d.Input, Errors: d.Errors, Disabled: d.ReadOnly, Overrides: d.Overrides}
}

// UsePolicy reports whether the box of the policy of its own is ticked.
func (d hubUserData) UsePolicy() bool { return d.Input["use_policy"] == "1" }

// GroupPolicyURL is the URL of the Security Policy of the user's group.
func (d hubUserData) GroupPolicyURL() string {
	return groupURL("/hub/group/policy", d.Hub, d.PolicyGroup)
}

// groupPolicyOf is the name, as the server spells it, of the group the user is
// in when that group has a policy: the one that applies to a user without a
// policy of its own. "" when the user has no group, or the group has no policy
// or is not there (deleted since the user was read).
func (s *Server) groupPolicyOf(r *http.Request, sess *Session, d *hubUserData) (name string, gen uint64, err error) {
	if d.User.GroupName == "" {
		return "", 0, nil
	}
	gen, err = s.withRPC(r.Context(), func(ctx context.Context) error {
		g, err := s.d.API.GetGroup(ctx, sess.Cred, rpcapi.SetGroup{HubName: d.Hub, Name: d.User.GroupName})
		if gone(err) {
			return nil
		} else if err != nil {
			return err
		}
		if g.UsePolicy {
			name = g.Name
			if name == "" {
				name = d.User.GroupName
			}
		}
		return nil
	})
	return name, gen, err
}

// policyGroupNote is the group of the note "the policy of the group applies"
// for the tab shown again after an error: as on a GET, "" when the user has a
// policy of its own or the group has none. A group that cannot be read is no
// note: the page is an error page already.
func (s *Server) policyGroupNote(r *http.Request, d *hubUserData) string {
	if d.User.UsePolicy {
		return ""
	}
	sess, _ := SessionFrom(r.Context())
	name, _, err := s.groupPolicyOf(r, sess, d)
	if err != nil {
		return ""
	}
	return name
}

// gone reports whether err is the server saying the user or the group is not
// there.
func gone(err error) bool {
	var api *rpc.APIError
	return errors.As(err, &api) && (api.Code == errUserNotFound || api.Code == errUserGroupGone)
}

// hubUserPolicy is the Security Policy tab: the policy of the user, or the
// default one with the box off.
func (s *Server) hubUserPolicy(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	var d hubUserData
	if !s.loadHubUser(w, r, sess, &d) {
		return
	}
	s.userNotice(r, &d)
	p, own := softether.UserPolicy(d.User)
	d.Errors = map[string]string{}
	if own {
		d.Errors = s.policyRangeErrors(r, p)
	} else {
		p = softether.DefaultPolicy()
	}
	d.Input = policyInputOf(p)
	d.Input["use_policy"] = boolText(own)
	d.Overrides = s.policyOverrides(r, d.Opts)
	if !own {
		group, gen, err := s.groupPolicyOf(r, sess, &d)
		if s.hubReadErr(w, r, sess, "GetGroup", gen, err) {
			return
		}
		d.PolicyGroup = group
	}
	s.rnd.Page(w, r, "hub_user_policy", d)
}

// hubUserPolicySave saves the Security Policy tab: with the box ticked the
// policy of the form (every item checked before any call), without it no
// policy of its own; the rest of the user goes back as read.
func (s *Server) hubUserPolicySave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	use, ok := checkboxField(r.PostForm, "use_policy")
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", backURL(r))
		return
	}
	s.saveHubUser(w, r, sess, "policy", func(u *rpcapi.SetUser) map[string]string {
		if !use {
			softether.SetUserPolicy(u, nil)
			return nil
		}
		p, errs := s.parsePolicy(r)
		if len(errs) > 0 {
			return errs
		}
		softether.SetUserPolicy(u, maps.Clone(p))
		return nil
	})
}
