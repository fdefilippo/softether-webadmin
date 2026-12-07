// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// MaxCascadeNameLen is the longest cascade connection name in characters
// (MAX_ACCOUNT_NAME_LEN). The server counts characters, not bytes: 255
// accented letters (510 bytes) are stored whole (spec 3.21).
const MaxCascadeNameLen = 255

// Reasons CheckCascadeName rejects a name.
var (
	ErrCascadeNameEmpty = errors.New("softether: cascade name is empty")
	ErrCascadeNameLong  = errors.New("softether: cascade name is longer than 255 characters")
	ErrCascadeNameChars = errors.New("softether: cascade name has a character that is not allowed")
)

// CheckCascadeName applies, in this order: a name that is empty or only
// spaces (the server answers 23 or 38), at most 255 characters (the server
// silently cuts a longer one, so the web UI refuses it instead of creating a
// cascade with another name), and no character that would corrupt or confuse
// the name: control characters (the server stores them, but they break logs and
// pages; NUL even cuts the name), the bidirectional overrides that can make a
// name read differently from how it is written, characters outside the Basic
// Multilingual Plane (the server stores them corrupted) and invalid UTF-8.
//
// Everything else is accepted, as the server accepts it: '/', backslash,
// quotes, accented letters, inner and edge spaces. Names compare without
// regard to case, for ASCII letters only, on the server.
func CheckCascadeName(name string) error {
	if strings.TrimSpace(name) == "" {
		return ErrCascadeNameEmpty
	}
	if utf8.RuneCountInString(name) > MaxCascadeNameLen {
		return ErrCascadeNameLong
	}
	if !utf8.ValidString(name) {
		return ErrCascadeNameChars
	}
	for _, c := range name {
		switch {
		case unicode.IsControl(c), c > 0xFFFF:
			return ErrCascadeNameChars
		case c == 0x200E || c == 0x200F, c >= 0x202A && c <= 0x202E, c >= 0x2066 && c <= 0x2069:
			return ErrCascadeNameChars
		}
	}
	return nil
}

// CheckExistingCascadeName is the rule for the name of a cascade that is
// already there, which a page only passes back to the server: any name the
// server can hold. It refuses a name that is blank (after TrimSpace), is not
// valid UTF-8, has a NUL (which cuts a name on the server) or is longer than
// 255 characters. Control characters, bidirectional marks and emoji are
// accepted: a cascade made by vpncmd with such a name must stay openable and
// deletable. CheckCascadeName is the stricter rule for a name being written.
func CheckExistingCascadeName(name string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return ErrCascadeNameEmpty
	case !utf8.ValidString(name), strings.IndexByte(name, 0) >= 0:
		return ErrCascadeNameChars
	case utf8.RuneCountInString(name) > MaxCascadeNameLen:
		return ErrCascadeNameLong
	}
	return nil
}

// HashCascadePassword returns the 20-byte value vpnserver stores and compares
// for password authentication: SHA-0(password || upper-case user name), both
// as bytes (HashPassword in Account.c). The upper-casing is ASCII only, like
// StrUpper. The result depends on the user name, so changing the user means
// hashing the password again.
func HashCascadePassword(username, password string) []byte {
	upper := make([]byte, len(username))
	for i := 0; i < len(username); i++ {
		c := username[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		upper[i] = c
	}
	sum := sha0(append([]byte(password), upper...))
	return sum[:]
}

// CascadeInput is what the web UI knows when it creates a cascade: the
// essential fields only. Everything else gets the defaults of NewCascade.
type CascadeInput struct {
	Hub       string // local Virtual Hub the cascade belongs to
	Name      string // name of the cascade
	Host      string // remote server
	Port      uint32
	RemoteHub string // Virtual Hub on the remote server
	Auth      rpcapi.ClientAuthType
	Username  string
	// Password is the user's password for Auth password (sent as its hash) and
	// RADIUS or NT (sent in clear, as the server stores it). Ignored otherwise.
	Password string
	// ClientCert and ClientKey are DER, for Auth certificate. The server does
	// not accept PEM here (spec 3.20).
	ClientCert, ClientKey []byte
	// Online is passed on, but vpnserver 5.2.5189 ignores it on creation: the
	// cascade is always created offline and goes online with SetLinkOnline.
	Online bool
}

// NewCascade builds the CreateLink request for in. A field the request omits
// would be stored as zero, so the defaults are sent here, the ones vpncmd
// CascadeCreate uses (spec 3.13): 8 TCP connections, encryption on, 1 second
// between connections; compression, half connection, disabling QoS or UDP
// acceleration, proxy, server certificate check and connection life all off or
// zero; every editable security policy zero and Access, MaxConnection and
// TimeOut at the values vpnserver itself gives a cascade (true, 32, 20: the
// server normalizes them on CreateLink, not on SetLink); policy version 3, so
// that the version 3 policies are stored. Only the secret that fits Auth is set: the
// hash for password authentication, never the password itself.
func NewCascade(in CascadeInput) rpcapi.CreateLink {
	l := rpcapi.CreateLink{
		HubName_Ex:                   in.Hub,
		Online:                       in.Online,
		AccountName:                  in.Name,
		Hostname:                     in.Host,
		Port:                         in.Port,
		HubName:                      in.RemoteHub,
		MaxConnection:                8,
		UseEncrypt:                   true,
		AdditionalConnectionInterval: 1,
		AuthType:                     in.Auth,
		Username:                     in.Username,
		PolicyVer3:                   true,
		// The values NormalizeLinkPolicy gives a cascade at creation. SetLink
		// does not normalize, so a later save stores what it receives; a cascade
		// built by this package starts, and stays, at the same values.
		PolicyAccess:        true,
		PolicyMaxConnection: 32,
		PolicyTimeOut:       20,
	}
	switch in.Auth {
	case rpcapi.ClientAuthTypeSHA0_Hashed_Password:
		l.HashedPassword = HashCascadePassword(in.Username, in.Password)
	case rpcapi.ClientAuthTypePlainPassword:
		l.PlainPassword = in.Password
	case rpcapi.ClientAuthTypeCert:
		l.ClientX, l.ClientK = in.ClientCert, in.ClientKey
	}
	return l
}

// CascadePolicy describes one security policy a cascade supports.
type CascadePolicy struct {
	Name    string
	Numeric bool   // a number, 0 meaning no limit; otherwise a flag, 0 or 1
	Max     uint32 // largest accepted value: 1 for a flag, 4095 for VLanId
}

// Reasons SetPolicy refuses.
var (
	ErrCascadePolicyUnknown = errors.New("softether: unknown cascade policy")
	ErrCascadePolicyRange   = errors.New("softether: cascade policy value out of range")
)

// maxCount is the largest number of addresses a policy allows (policy_item).
const maxCount = 65535

// CascadePolicies are the 25 policies of the CreateLink request, in the order
// of PolicyIdToStr. Access, NoBridge, NoRouting, MonitorPort, MaxConnection,
// TimeOut, FixPassword, MultiLogins, NoQoS, NoRoutingV6, NoSavePassword,
// AutoDisconnect and NoIPv6DefaultRouterInRAWhenIPv6 do not apply to a
// cascade (PolicyIsSupportedForCascade) and are not here.
//
// Limits follow policy_item in Account.c: 0 (no limit) to 65535 for the
// number of MAC addresses, IPv4 addresses and IPv6 addresses, 0 to 4095 for
// the VLAN id, any 32-bit value for the bandwidth. The server itself keeps any
// value it is given (spec 3.24), so these are the limits the web UI enforces.
//
// The page edits only these 25. A cascade also carries the policies Access,
// MaxConnection and TimeOut, and others that do not apply to it; they are
// fields of rpcapi.CreateLink so that a read-modify-write keeps them, and no
// page edits them.
var CascadePolicies = []CascadePolicy{
	{"DHCPFilter", false, 1}, {"DHCPNoServer", false, 1}, {"DHCPForce", false, 1},
	{"CheckMac", false, 1}, {"CheckIP", false, 1}, {"ArpDhcpOnly", false, 1},
	{"PrivacyFilter", false, 1}, {"NoServer", false, 1}, {"NoBroadcastLimiter", false, 1},
	{"MaxMac", true, maxCount}, {"MaxIP", true, maxCount},
	{"MaxUpload", true, math.MaxUint32}, {"MaxDownload", true, math.MaxUint32},
	{"RSandRAFilter", false, 1}, {"RAFilter", false, 1},
	{"DHCPv6Filter", false, 1}, {"DHCPv6NoServer", false, 1}, {"CheckIPv6", false, 1},
	{"NoServerV6", false, 1}, {"MaxIPv6", true, maxCount},
	{"FilterIPv4", false, 1}, {"FilterIPv6", false, 1}, {"FilterNonIP", false, 1},
	{"NoIPv6DefaultRouterInRA", false, 1}, {"VLanId", true, 4095},
}

// policyRef points at the field of a CreateLink that holds each policy:
// exactly one of the two pointers is set.
func policyRef(l *rpcapi.CreateLink, name string) (flag *bool, number *uint32) {
	switch name {
	case "DHCPFilter":
		return &l.PolicyDHCPFilter, nil
	case "DHCPNoServer":
		return &l.PolicyDHCPNoServer, nil
	case "DHCPForce":
		return &l.PolicyDHCPForce, nil
	case "CheckMac":
		return &l.PolicyCheckMac, nil
	case "CheckIP":
		return &l.PolicyCheckIP, nil
	case "ArpDhcpOnly":
		return &l.PolicyArpDhcpOnly, nil
	case "PrivacyFilter":
		return &l.PolicyPrivacyFilter, nil
	case "NoServer":
		return &l.PolicyNoServer, nil
	case "NoBroadcastLimiter":
		return &l.PolicyNoBroadcastLimiter, nil
	case "MaxMac":
		return nil, &l.PolicyMaxMac
	case "MaxIP":
		return nil, &l.PolicyMaxIP
	case "MaxUpload":
		return nil, &l.PolicyMaxUpload
	case "MaxDownload":
		return nil, &l.PolicyMaxDownload
	case "RSandRAFilter":
		return &l.PolicyRSandRAFilter, nil
	case "RAFilter":
		return &l.PolicyRAFilter, nil
	case "DHCPv6Filter":
		return &l.PolicyDHCPv6Filter, nil
	case "DHCPv6NoServer":
		return &l.PolicyDHCPv6NoServer, nil
	case "CheckIPv6":
		return &l.PolicyCheckIPv6, nil
	case "NoServerV6":
		return &l.PolicyNoServerV6, nil
	case "MaxIPv6":
		return nil, &l.PolicyMaxIPv6
	case "FilterIPv4":
		return &l.PolicyFilterIPv4, nil
	case "FilterIPv6":
		return &l.PolicyFilterIPv6, nil
	case "FilterNonIP":
		return &l.PolicyFilterNonIP, nil
	case "NoIPv6DefaultRouterInRA":
		return &l.PolicyNoIPv6DefaultRouterInRA, nil
	case "VLanId":
		return nil, &l.PolicyVLanId
	}
	return nil, nil
}

// PolicyValue reads the named policy of l; a flag reads 0 or 1. The second
// result is false for a name that is not in CascadePolicies.
func PolicyValue(l *rpcapi.CreateLink, name string) (uint32, bool) {
	flag, number := policyRef(l, name)
	switch {
	case flag != nil:
		if *flag {
			return 1, true
		}
		return 0, true
	case number != nil:
		return *number, true
	}
	return 0, false
}

// policyMax is the largest value the named policy accepts: 1 for a flag, the
// limit of the number otherwise. It is 0 for a name that is not in
// CascadePolicies.
func policyMax(name string) uint32 {
	for _, p := range CascadePolicies {
		if p.Name == name {
			return p.Max
		}
	}
	return 0
}

// SetPolicy writes the named policy of l: 0 or 1 for a flag, up to Max for a
// number. A name that is not in CascadePolicies or a value out of range
// returns an error and leaves l unchanged.
func SetPolicy(l *rpcapi.CreateLink, name string, v uint32) error {
	flag, number := policyRef(l, name)
	if flag == nil && number == nil {
		return fmt.Errorf("%w: %q", ErrCascadePolicyUnknown, name)
	}
	if max := policyMax(name); v > max {
		return fmt.Errorf("%w: %s is at most %d, not %d", ErrCascadePolicyRange, name, max, v)
	}
	if flag != nil {
		*flag = v == 1
	} else {
		*number = v
	}
	return nil
}
