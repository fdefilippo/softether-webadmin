// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// The users and the groups of a Virtual Hub, as vpnserver 5.2.5189 behaves
// (Cedar/Admin.c: StCreateUser, StSetUser, StGetUser, StDeleteUser, StEnumUser
// and the group twins), read from the source and, for the main rules, tried
// live on 2026-12-07.

var (
	errUserNotFound  = &hubErr{29, "object not found"}
	errGroupMissing  = &hubErr{65, "group not found"}
	errUserExists    = &hubErr{66, "user already exists"}
	errGroupExists   = &hubErr{67, "group already exists"}
	errTooManyUsers  = &hubErr{63, "too many users"}
	errTooManyGroups = &hubErr{64, "too many groups"}
	errCertNotRSA    = &hubErr{77, "the certificate is not an RSA one of an allowed size"}
)

// maxNameLen is MAX_USERNAME_LEN: a longer name is cut in silence.
const maxNameLen = 255

// userWrites and groupWrites are the methods no_change_users and
// no_change_groups close to a Virtual Hub Administrator.
var (
	userWrites  = map[string]bool{"CreateUser": true, "SetUser": true, "DeleteUser": true}
	groupWrites = map[string]bool{"CreateGroup": true, "SetGroup": true, "DeleteGroup": true}
)

// softZero is the zero time of SoftEther, Unix 32400.
var softZero = time.Unix(32400, 0).UTC()

// softTime is a date as the server reports it: a time at or before the
// SoftEther zero is the zero, a later one is itself in UTC.
func softTime(t time.Time) time.Time {
	if t.Unix() <= 32400 {
		return softZero
	}
	return t.UTC()
}

type fakeLogin struct{ last time.Time }

// FakePasswordHash is the hash this fake keeps of a user's password:
// sha256(password + the user name in ASCII upper case)[:20]. It is
// declaredly fake: the real one is a SHA-0, and this package cannot import
// internal/softether, whose internal tests import it.
func FakePasswordHash(user, password string) []byte {
	sum := sha256.Sum256([]byte(password + asciiUpper(user)))
	return sum[:20]
}

// FakeNtHash is the hash this fake keeps for MS-CHAPv2 and NTLM:
// sha256("nt" + password)[:16], fake like FakePasswordHash.
func FakeNtHash(password string) []byte {
	sum := sha256.Sum256([]byte("nt" + password))
	return sum[:16]
}

func asciiUpper(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, s)
}

func sortUsers(l []rpcapi.SetUser) {
	slices.SortStableFunc(l, func(a, b rpcapi.SetUser) int { return strings.Compare(asciiLower(a.Name), asciiLower(b.Name)) })
}

func sortGroups(l []rpcapi.SetGroup) {
	slices.SortStableFunc(l, func(a, b rpcapi.SetGroup) int { return strings.Compare(asciiLower(a.Name), asciiLower(b.Name)) })
}

func (h *FakeHub) userIndex(name string) int {
	return slices.IndexFunc(h.Users, func(u rpcapi.SetUser) bool { return asciiEq(u.Name, name) })
}

func (h *FakeHub) groupIndex(name string) int {
	return slices.IndexFunc(h.Groups, func(g rpcapi.SetGroup) bool { return asciiEq(g.Name, name) })
}

// AddUser adds a user to the Hub, whichever way its name is spelled, as
// GetUser would return it (HubName empty), replacing one of the same name. No
// check is made, and the password is the hash already. A Hub that does not
// exist is ignored.
func (f *FakeServer) AddUser(hub string, u rpcapi.SetUser) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return
	}
	h := &f.hubs[i]
	u.HubName = ""
	if j := h.userIndex(u.Name); j >= 0 {
		h.Users = slices.Delete(h.Users, j, j+1)
	}
	h.Users = append(h.Users, u)
	sortUsers(h.Users)
}

// AddGroup adds a group to the Hub, like AddUser.
func (f *FakeServer) AddGroup(hub string, g rpcapi.SetGroup) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return
	}
	h := &f.hubs[i]
	g.HubName = ""
	if j := h.groupIndex(g.Name); j >= 0 {
		h.Groups = slices.Delete(h.Groups, j, j+1)
	}
	h.Groups = append(h.Groups, g)
	sortGroups(h.Groups)
}

// User returns a copy of the user of the Hub as the fake keeps it, and
// whether there is one.
func (f *FakeServer) User(hub, name string) (rpcapi.SetUser, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		if j := f.hubs[i].userIndex(name); j >= 0 {
			return cloneUser(f.hubs[i].Users[j]), true
		}
	}
	return rpcapi.SetUser{}, false
}

// Group returns a copy of the group of the Hub, and whether there is one.
func (f *FakeServer) Group(hub, name string) (rpcapi.SetGroup, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.hubIndex(hub); i >= 0 {
		if j := f.hubs[i].groupIndex(name); j >= 0 {
			return f.hubs[i].Groups[j], true
		}
	}
	return rpcapi.SetGroup{}, false
}

// SetUserLastLogin sets the time of the last login and the number of logins
// of a user, the two things only a session can change.
func (f *FakeServer) SetUserLastLogin(hub, name string, t time.Time, n uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.hubIndex(hub)
	if i < 0 {
		return
	}
	h := &f.hubs[i]
	j := h.userIndex(name)
	if j < 0 {
		return
	}
	h.Users[j].NumLogin = n
	if h.logins == nil {
		h.logins = map[string]fakeLogin{}
	}
	h.logins[asciiLower(h.Users[j].Name)] = fakeLogin{last: t}
}

func cloneUser(u rpcapi.SetUser) rpcapi.SetUser {
	u.HashedKey, u.NtLmSecureHash = slices.Clone(u.HashedKey), slices.Clone(u.NtLmSecureHash)
	u.UserX, u.Serial = slices.Clone(u.UserX), slices.Clone(u.Serial)
	return u
}

// cloneHubLists copies the users, the groups and the logins of a Hub so the
// copy shares nothing with the original.
func cloneHubLists(h *FakeHub) {
	h.Users = slices.Clone(h.Users)
	for i := range h.Users {
		h.Users[i] = cloneUser(h.Users[i])
	}
	h.Groups = slices.Clone(h.Groups)
	h.logins = maps.Clone(h.logins)
	cloneSessionLists(h)
	cloneAccessLists(h)
	cloneSNAT(h)
	h.cas = cloneCAs(h.cas)
	h.crls = cloneCRLs(h.crls)
}

// userCall answers the methods of the users and the groups, in the order
// Admin.c checks things: the server type, the Hub name, the Hub, the names and
// the parameters, the objects. f.mu is held.
func (f *FakeServer) userCall(req request) (any, *hubErr) {
	if f.serverType == rpcapi.ServerTypeFarmMember {
		return nil, errHubNotFarm
	}
	switch req.Method {
	case "CreateGroup", "SetGroup", "GetGroup":
		var p rpcapi.SetGroup
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		h, e := f.userHub(p.HubName)
		if e != nil {
			return nil, e
		}
		return f.groupMethod(req.Method, h, p)
	case "DeleteUser", "DeleteGroup":
		var p rpcapi.DeleteUser
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		h, e := f.userHub(p.HubName)
		if e != nil {
			return nil, e
		}
		if req.Method == "DeleteUser" {
			j := h.userIndex(p.Name)
			if j < 0 {
				return nil, errUserNotFound
			}
			delete(h.logins, asciiLower(h.Users[j].Name))
			h.Users = slices.Delete(h.Users, j, j+1)
			return p, nil
		}
		j := h.groupIndex(p.Name)
		if j < 0 {
			return nil, errUserNotFound
		}
		name := h.Groups[j].Name
		h.Groups = slices.Delete(h.Groups, j, j+1)
		for k := range h.Users { // the members stay, without a group
			if asciiEq(h.Users[k].GroupName, name) {
				h.Users[k].GroupName = ""
			}
		}
		return p, nil
	case "EnumUser", "EnumGroup":
		var p rpcapi.EnumUser
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		h, e := f.userHub(p.HubName)
		if e != nil {
			return nil, e
		}
		if req.Method == "EnumUser" {
			return enumUsers(h), nil
		}
		return enumGroups(h), nil
	default: // CreateUser, SetUser, GetUser
		var p rpcapi.SetUser
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, errHubParams
		}
		var keys map[string]json.RawMessage
		if json.Unmarshal(req.Params, &keys) != nil {
			return nil, errHubParams
		}
		h, e := f.userHub(p.HubName)
		if e != nil {
			return nil, e
		}
		return f.userMethod(req.Method, h, p, keys)
	}
}

// userHub finds the Hub a user or group call is about. f.mu is held.
func (f *FakeServer) userHub(name string) (*FakeHub, *hubErr) {
	if name == "" {
		return nil, errHubInvalid
	}
	i := f.hubIndex(name)
	if i < 0 {
		return nil, errHubNotFound
	}
	return &f.hubs[i], nil
}

func (f *FakeServer) userMethod(method string, h *FakeHub, p rpcapi.SetUser, keys map[string]json.RawMessage) (any, *hubErr) {
	if method == "GetUser" {
		j := h.userIndex(p.Name)
		if j < 0 {
			return nil, errUserNotFound
		}
		// StGetUser copies the name back as it was asked for, not as stored.
		u := h.Users[j]
		u.Name = p.Name
		return userReply(u, h.Name), nil
	}
	create := method == "CreateUser"
	name := p.Name
	if create {
		name = strings.Trim(cut(name, maxNameLen), " \t")
		if e := checkUserName(name); e != nil {
			return nil, e
		}
	}
	_, hasPassword := keys["Auth_Password_str"]
	in, e := fakeUserAuth(p, name, hasPassword)
	if e != nil {
		return nil, e
	}
	now := time.Now().UTC()
	var old *rpcapi.SetUser
	if create {
		// StCreateUser: the limit first (an existing name at the limit is
		// 63, not 66), then the name, then the group below.
		if max := f.optionOf(h, "max_users"); max != 0 && uint32(len(h.Users)) >= max {
			return nil, errTooManyUsers
		}
		if h.userIndex(name) >= 0 {
			return nil, errUserExists
		}
		in.Name, in.CreatedTime = name, rpcapi.Time{Time: now}
		in.NumLogin = 0 // a new user has no history, whatever the request says
		in.RecvBroadcastBytes, in.RecvBroadcastCount, in.RecvUnicastBytes, in.RecvUnicastCount = 0, 0, 0, 0
		in.SendBroadcastBytes, in.SendBroadcastCount, in.SendUnicastBytes, in.SendUnicastCount = 0, 0, 0, 0
	} else {
		j := h.userIndex(name)
		if j < 0 {
			return nil, errUserNotFound
		}
		old = &h.Users[j]
		in.Name, in.CreatedTime = old.Name, old.CreatedTime
		// What a session writes, and the statistics, are not the
		// administrator's to replace.
		in.NumLogin = old.NumLogin
		in.RecvBroadcastBytes, in.RecvBroadcastCount = old.RecvBroadcastBytes, old.RecvBroadcastCount
		in.RecvUnicastBytes, in.RecvUnicastCount = old.RecvUnicastBytes, old.RecvUnicastCount
		in.SendBroadcastBytes, in.SendBroadcastCount = old.SendBroadcastBytes, old.SendBroadcastCount
		in.SendUnicastBytes, in.SendUnicastCount = old.SendUnicastBytes, old.SendUnicastCount
	}
	if in.GroupName != "" {
		g := h.groupIndex(in.GroupName)
		if g < 0 {
			return nil, errGroupMissing
		}
		in.GroupName = h.Groups[g].Name // the spelling of the server
	}
	in.UpdatedTime = rpcapi.Time{Time: now}
	in.ExpireTime = rpcapi.Time{Time: softTime(in.ExpireTime.Time)}
	in.HubName = ""
	if old != nil {
		*old = in
	} else {
		h.Users = append(h.Users, in)
		sortUsers(h.Users)
	}
	return p, nil // the reply echoes the request
}

// fakeUserAuth checks the type of authentication of a user and what goes with
// it, and returns the user as stored: the data of the other types dropped, the
// policy cleared unless the user has one. name is the name the user has.
func fakeUserAuth(p rpcapi.SetUser, name string, hasPassword bool) (rpcapi.SetUser, *hubErr) {
	if p.AuthType > rpcapi.UserAuthTypeNTDomain {
		return p, errHubInvalid
	}
	if name == "*" && p.AuthType != rpcapi.UserAuthTypeRadius && p.AuthType != rpcapi.UserAuthTypeNTDomain {
		return p, errHubInvalid
	}
	out := p
	out.Auth_Password, out.HashedKey, out.NtLmSecureHash = "", nil, nil
	out.UserX, out.Serial, out.CommonName, out.RadiusUsername, out.NtUsername = nil, nil, "", "", ""
	switch p.AuthType {
	case rpcapi.UserAuthTypePassword:
		out.HashedKey, out.NtLmSecureHash = make([]byte, 20), make([]byte, 16)
		switch {
		case !allZero(p.HashedKey) || !allZero(p.NtLmSecureHash): // the hashes win
			copy(out.HashedKey, p.HashedKey)
			copy(out.NtLmSecureHash, p.NtLmSecureHash)
		case hasPassword: // the key counts, not the value: "" is a password
			out.HashedKey, out.NtLmSecureHash = FakePasswordHash(name, p.Auth_Password), FakeNtHash(p.Auth_Password)
		}
	case rpcapi.UserAuthTypeUserCert:
		if len(p.UserX) == 0 {
			return p, errHubInvalid
		}
		der, e := rsaCertDER(p.UserX)
		if e != nil {
			return p, e
		}
		out.UserX = der
	case rpcapi.UserAuthTypeRootCert:
		out.CommonName = p.CommonName
		if len(p.Serial) > 0 {
			// NewXSerial drops the leading zero bytes, keeping one.
			ser := p.Serial
			for len(ser) > 1 && ser[0] == 0 {
				ser = ser[1:]
			}
			out.Serial = slices.Clone(ser)
		}
	case rpcapi.UserAuthTypeRadius:
		out.RadiusUsername = p.RadiusUsername
	case rpcapi.UserAuthTypeNTDomain:
		out.NtUsername = p.NtUsername
	}
	normalizePolicy(&out)
	return out, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// rsaCertDER returns the DER of a certificate sent as PEM or DER, if its key
// is an RSA one of 1024, 1536, 2048, 3072 or 4096 bits: 38 for what is no
// certificate, 77 for any other key.
func rsaCertDER(data []byte) ([]byte, *hubErr) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errHubInvalid
	}
	key, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errCertNotRSA
	}
	switch key.N.BitLen() {
	case 1024, 1536, 2048, 3072, 4096:
		return slices.Clone(der), nil
	}
	return nil, errCertNotRSA
}

// normalizePolicy makes the policy of a user or a group what the server
// stores: none when the object has no policy of its own, otherwise the values
// sent, whatever they are (the server checks no range), with Ver3 true.
func normalizePolicy(v any) {
	rv := reflect.ValueOf(v).Elem()
	if rv.FieldByName("UsePolicy").Bool() {
		rv.FieldByName("PolicyVer3").SetBool(true)
		return
	}
	for i := 0; i < rv.NumField(); i++ {
		if strings.HasPrefix(rv.Type().Field(i).Tag.Get("json"), "policy:") {
			rv.Field(i).SetZero()
		}
	}
}

// policyFree is the JSON of an object without a policy of its own: the real
// server leaves out UsePolicy_bool and every policy: key.
func policyFree(v any) map[string]json.RawMessage {
	b, _ := json.Marshal(v)
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	for k := range m {
		if k == "UsePolicy_bool" || strings.HasPrefix(k, "policy:") {
			delete(m, k)
		}
	}
	return m
}

// userReply is what GetUser answers: the user as stored, the hashes of a
// password user only (zero when it has no password), the dates in the form the
// server writes them, no policy unless the user has one.
func userReply(u rpcapi.SetUser, hub string) any {
	u = cloneUser(u)
	u.HubName, u.Auth_Password = hub, ""
	if u.AuthType == rpcapi.UserAuthTypePassword {
		if len(u.HashedKey) == 0 {
			u.HashedKey = make([]byte, 20)
		}
		if len(u.NtLmSecureHash) == 0 {
			u.NtLmSecureHash = make([]byte, 16)
		}
	} else {
		u.HashedKey, u.NtLmSecureHash = nil, nil
	}
	u.CreatedTime.Time, u.UpdatedTime.Time = softTime(u.CreatedTime.Time), softTime(u.UpdatedTime.Time)
	u.ExpireTime.Time = softTime(u.ExpireTime.Time)
	if !u.UsePolicy {
		return policyFree(u)
	}
	return u
}

func (f *FakeServer) groupMethod(method string, h *FakeHub, p rpcapi.SetGroup) (any, *hubErr) {
	if method == "GetGroup" {
		j := h.groupIndex(p.Name)
		if j < 0 {
			return nil, errUserNotFound
		}
		g := h.Groups[j]
		g.HubName = h.Name
		if !g.UsePolicy {
			return policyFree(g), nil
		}
		return g, nil
	}
	in := p
	in.HubName = ""
	if method == "CreateGroup" {
		name := cut(p.Name, maxNameLen)
		if e := checkGroupName(name); e != nil {
			return nil, e
		}
		if h.groupIndex(name) >= 0 {
			return nil, errGroupExists
		}
		if max := f.optionOf(h, "max_groups"); max != 0 && uint32(len(h.Groups)) >= max {
			return nil, errTooManyGroups
		}
		in.Name = name
		normalizePolicy(&in)
		in.RecvBroadcastBytes, in.RecvBroadcastCount, in.RecvUnicastBytes, in.RecvUnicastCount = 0, 0, 0, 0
		in.SendBroadcastBytes, in.SendBroadcastCount, in.SendUnicastBytes, in.SendUnicastCount = 0, 0, 0, 0
		h.Groups = append(h.Groups, in)
		sortGroups(h.Groups)
		return p, nil
	}
	j := h.groupIndex(p.Name)
	if j < 0 {
		return nil, errUserNotFound
	}
	old := h.Groups[j]
	in.Name = old.Name
	in.RecvBroadcastBytes, in.RecvBroadcastCount, in.RecvUnicastBytes, in.RecvUnicastCount = old.RecvBroadcastBytes, old.RecvBroadcastCount, old.RecvUnicastBytes, old.RecvUnicastCount
	in.SendBroadcastBytes, in.SendBroadcastCount, in.SendUnicastBytes, in.SendUnicastCount = old.SendBroadcastBytes, old.SendBroadcastCount, old.SendUnicastBytes, old.SendUnicastCount
	normalizePolicy(&in)
	h.Groups[j] = in
	return p, nil
}

func enumUsers(h *FakeHub) any {
	list := make([]rpcapi.EnumUserItem, 0, len(h.Users))
	for _, u := range h.Users {
		list = append(list, rpcapi.EnumUserItem{
			Name: u.Name, GroupName: u.GroupName, Realname: u.Realname, Note: u.Note, AuthType: u.AuthType,
			NumLogin:        u.NumLogin,
			LastLoginTime:   rpcapi.Time{Time: softTime(h.logins[asciiLower(u.Name)].last)},
			DenyAccess:      u.UsePolicy && !u.PolicyAccess, // the policy of the user alone, not its group's
			IsTrafficFilled: true, IsExpiresFilled: true,
			Expires:              rpcapi.Time{Time: softTime(u.ExpireTime.Time)},
			ExRecvBroadcastBytes: u.RecvBroadcastBytes, ExRecvBroadcastCount: u.RecvBroadcastCount,
			ExRecvUnicastBytes: u.RecvUnicastBytes, ExRecvUnicastCount: u.RecvUnicastCount,
			ExSendBroadcastBytes: u.SendBroadcastBytes, ExSendBroadcastCount: u.SendBroadcastCount,
			ExSendUnicastBytes: u.SendUnicastBytes, ExSendUnicastCount: u.SendUnicastCount,
		})
	}
	return omitEmpty(map[string]any{"HubName_str": h.Name, "UserList": list})
}

func enumGroups(h *FakeHub) any {
	list := make([]rpcapi.EnumGroupItem, 0, len(h.Groups))
	for _, g := range h.Groups {
		n := 0
		for _, u := range h.Users {
			if asciiEq(u.GroupName, g.Name) {
				n++
			}
		}
		list = append(list, rpcapi.EnumGroupItem{
			Name: g.Name, Realname: g.Realname, Note: g.Note, NumUsers: uint32(n),
			DenyAccess: g.UsePolicy && !g.PolicyAccess,
		})
	}
	return omitEmpty(map[string]any{"HubName_str": h.Name, "GroupList": list})
}

// optionOf is the value of an Admin Option of the Hub, 0 if it has none. f.mu is held.
func (f *FakeServer) optionOf(h *FakeHub, name string) uint32 {
	if j := optIndex(h.AdminOpts, name); j >= 0 {
		return h.AdminOpts[j].Value
	}
	return 0
}

// cut keeps the first n bytes of s.
func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// The rules of a user and a group name, copied from internal/softether
// (CheckUserName, CheckGroupName), which this package cannot import.
func nameChars(name, extra string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == ' ':
		case strings.IndexByte(extra, c) >= 0:
		default:
			return false
		}
	}
	return true
}

// checkUserName is IsUserName: the name is trimmed and cut already.
func checkUserName(name string) *hubErr {
	if name == "" || (name != "*" && !nameChars(name, "()-_#%&.@")) {
		return errHubInvalid
	}
	switch lower := strings.ToLower(name); lower {
	case "link", "cascade", "securenat", "localbridge", "local bridge", "administrator":
		return errHubInvalid
	default:
		if strings.HasPrefix(lower, "l3sw_") {
			return errHubInvalid
		}
	}
	return nil
}

func checkGroupName(name string) *hubErr {
	if name == "" || !nameChars(name, "()-_#%&.") {
		return errHubInvalid
	}
	return nil
}
