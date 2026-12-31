// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"slices"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The message for the administrator and the Admin Options the server knows,
// as vpnserver 5.2.5189 and 4.42 behave (Cedar/Admin.c: StGetAdminMsg,
// StGetDefaultHubAdminOptions).
//
// Neither checks who calls: the server administrator and a Virtual Hub
// Administrator get the same answer, whatever Hub name the call carries.
// GetAdminMsg answers an empty message on a server that has nothing to say
// (every server on Linux: the text is about the Windows version of the
// server). GetDefaultHubAdminOptions lists the 41 options of admin_options
// with their defaults, all 0, and the description of each; a Cluster Member
// answers 33.

// SetAdminMsg sets the message GetAdminMsg answers, "" (the default) for
// none.
func (f *FakeServer) SetAdminMsg(text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adminMsg = text
}

// SetDefaultHubAdminOptions replaces the Admin Options the server knows, in
// the order GetDefaultHubAdminOptions lists them: the name and the default
// value of each, and its description, the one of the real server when it is
// left empty. A Hub made before does not get the new ones until a
// SetHubAdminOptions (the real server adds the ones it knows when it creates
// the Hub, loads it or writes its options). No call restores the 41 of the
// real server.
func (f *FakeServer) SetDefaultHubAdminOptions(list ...rpcapi.AdminOption) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adminOptDefaults = slices.Clone(list)
	if f.adminOptDefaults == nil {
		f.adminOptDefaults = []rpcapi.AdminOption{}
	}
}

// defaultAdminOptions are the Admin Options the server knows, with their
// defaults and descriptions: the ones the test set, or the 41 of the real
// server. f.mu is held.
func (f *FakeServer) defaultAdminOptions() []rpcapi.AdminOption {
	if f.adminOptDefaults != nil {
		out := slices.Clone(f.adminOptDefaults)
		for i := range out {
			if out[i].Descrption == "" {
				out[i].Descrption = optDescription(out[i].Name)
			}
		}
		return out
	}
	out := make([]rpcapi.AdminOption, 0, len(hubAdminOptionSpecs))
	for _, o := range hubAdminOptionSpecs {
		out = append(out, rpcapi.AdminOption{Name: o.name, Value: o.def, Descrption: optDescription(o.name)})
	}
	return out
}

// adminOptionDescription is the description the server sends with the Admin
// Option name: the one of the options it knows, or the text for an option it
// has none for. f.mu is held.
func (f *FakeServer) adminOptionDescription(name string) string {
	for _, o := range f.adminOptDefaults {
		if asciiEq(o.Name, name) && o.Descrption != "" {
			return o.Descrption
		}
	}
	return optDescription(name)
}

// adminInfoCall serves GetAdminMsg and GetDefaultHubAdminOptions. f.mu is
// held.
func (f *FakeServer) adminInfoCall(req request) (any, *hubErr) {
	if req.Method == "GetAdminMsg" {
		return rpcapi.Msg{Msg: []byte(f.adminMsg)}, nil
	}
	if f.serverType == rpcapi.ServerTypeFarmMember {
		return nil, errHubNotSupported
	}
	// The reply is zeroed before it is filled: the Hub name of the call does
	// not come back.
	return rpcapi.RpcAdminOption{AdminOptionList: f.defaultAdminOptions()}, nil
}
