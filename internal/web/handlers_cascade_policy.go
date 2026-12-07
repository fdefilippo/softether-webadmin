// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
)

// The Policy tab of a cascade: the 25 security policies of its session on the
// local Hub (softether.CascadePolicies). A save changes these and sets the
// version 3 flag, and nothing else: the policies the page does not edit
// (Access, MaxConnection, TimeOut and the others a cascade does not use) stay as
// the server has them.
//
// The server keeps any value (spec 3.24); the limits are those of policy_item
// in Account.c, which softether.CascadePolicies carries.

// policyGroups are the three parts of the form of a cascade, in the order of the
// page: the items of the shared form that a cascade uses. Every policy of
// softether.CascadePolicies is in exactly one (a test checks).
var policyGroups = policyGroupsOf([]struct {
	title string
	names []string
}{
	{"policy.group_filters", policyFilterNames},
	{"policy.group_ipv6", policyIPv6Names},
	{"policy.group_limits", policyLimitNames},
})

// PolicyForm is the form of the Policy tab: the shared policy form with the
// parts a cascade uses.
func (d cascadeData) PolicyForm() policyForm {
	return policyForm{Groups: policyGroups, Input: d.Input, Errors: d.Errors}
}

// policyFields are the fields of the form, one per policy: what a refused save
// shows again.
var policyFields = func() []string {
	var fields []string
	for _, p := range softether.CascadePolicies {
		fields = append(fields, policyField(p.Name))
	}
	return fields
}()

// policyInput is what the form of the tab shows of the cascade as it is: "1" or
// "0" for a switch, the number for the others.
func policyInput(v cascadeView) map[string]string {
	in := make(map[string]string, len(softether.CascadePolicies))
	for _, p := range softether.CascadePolicies {
		n := v.Policies[p.Name]
		if p.Numeric {
			in[policyField(p.Name)] = strconv.FormatUint(uint64(n), 10)
		} else {
			in[policyField(p.Name)] = boolText(n == 1)
		}
	}
	return in
}

// cascadePolicyPage is the Policy tab.
func (s *Server) cascadePolicyPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.cascadeLoad(w, r, false)
	if !ok {
		return
	}
	d.Input = policyInput(d.View)
	s.rnd.Page(w, r, "cascade", d)
}

// cascadePolicySave saves the policies of a cascade. A switch that is not in the
// form is off, a number left empty is 0.
func (s *Server) cascadePolicySave(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFrom(r.Context())
	hub, name, ok := s.cascadePostParams(r)
	flags := map[string]bool{}
	if ok {
		for _, p := range softether.CascadePolicies {
			f := policyField(p.Name)
			if p.Numeric {
				ok = ok && len(r.PostForm[f]) <= 1
				continue
			}
			on, ok2 := checkboxField(r.PostForm, f)
			flags[p.Name], ok = on, ok && ok2
		}
	}
	if !ok {
		s.errorText(w, r, http.StatusBadRequest, "error.bad_request", "/cascades")
		return
	}
	s.saveCascade(w, r, sess, hub, name, "policy", s.policyEdit(r, flags))
}

// policyEdit is the edit of the Policy tab. A number is digits only, empty or
// not, and within the limit of its policy; a problem is shown under its field
// and nothing is sent. Version 3 is always set: without it the server does not
// store the policies that came with version 3 (spec 3.24).
func (s *Server) policyEdit(r *http.Request, flags map[string]bool) func(l *rpcapi.CreateLink) map[string]string {
	return func(l *rpcapi.CreateLink) map[string]string {
		errs := map[string]string{}
		values := make(map[string]uint32, len(softether.CascadePolicies))
		for _, p := range softether.CascadePolicies {
			if !p.Numeric {
				if flags[p.Name] {
					values[p.Name] = 1
				}
				continue
			}
			field, raw := policyField(p.Name), r.PostForm.Get(policyField(p.Name))
			if strings.TrimSpace(raw) == "" {
				continue
			}
			if n, ok := digitsUint32(raw); !ok || n > p.Max {
				errs[field] = s.policyNumberText(r, policyItemOf(p.Name))
			} else {
				values[p.Name] = n
			}
		}
		if len(errs) > 0 {
			return errs
		}
		for _, p := range softether.CascadePolicies {
			// Within its limit by now; a refusal here would be a mistake of this page.
			if err := softether.SetPolicy(l, p.Name, values[p.Name]); err != nil {
				errs[policyField(p.Name)] = s.policyNumberText(r, policyItemOf(p.Name))
			}
		}
		if len(errs) > 0 {
			return errs
		}
		l.PolicyVer3 = true
		return nil
	}
}

// policyItemOf is the item of the shared form that the cascade policy name is.
func policyItemOf(name string) softether.PolicyItem {
	it, ok := policyItem(name)
	if !ok {
		panic("web: unknown policy " + name)
	}
	return it
}
