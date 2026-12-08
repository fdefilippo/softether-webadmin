// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/fdefilippo/softether-webadmin/internal/certutil"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

// MaxUserNameLen and MaxGroupNameLen are the longest user and group names
// the server accepts (MAX_USERNAME_LEN, IsUserName and IsSafeStr).
const (
	MaxUserNameLen  = 255
	MaxGroupNameLen = 255
	// MaxSerialLen is the longest certificate serial number, in bytes.
	MaxSerialLen = 64
)

// Reasons the user and group rules reject an input.
var (
	ErrUserNameEmpty    = errors.New("softether: user name is empty")
	ErrUserNameLong     = errors.New("softether: user name is longer than 255 bytes")
	ErrUserNameChars    = errors.New("softether: user name has a character that is not allowed")
	ErrUserNameReserved = errors.New("softether: user name is reserved")
	ErrStarAuth         = errors.New("softether: the name * needs RADIUS or NT Domain authentication")
	ErrGroupNameEmpty   = errors.New("softether: group name is empty")
	ErrGroupNameLong    = errors.New("softether: group name is longer than 255 bytes")
	ErrGroupNameChars   = errors.New("softether: group name has a character that is not allowed")
	ErrCertNotRSA       = errors.New("softether: the user certificate is not an RSA certificate of 1024 to 4096 bits")
	ErrCertBad          = errors.New("softether: the user certificate cannot be read")
	ErrSerialBad        = errors.New("softether: the serial number is not valid")
)

// NoExpiry is what the server stores for a user that never expires: the
// SoftEther zero time, 1970-01-01T09:00:00Z.
var NoExpiry = time.Unix(32400, 0).UTC()

// IsNever reports whether t is the SoftEther zero time (or earlier, which
// includes Go's zero time): a date the server does not have.
func IsNever(t time.Time) bool { return t.Unix() <= 32400 }

// nameChars are the characters IsUserName accepts besides ASCII letters and
// digits, and the space.
const nameChars = "()-_#%&.@"

func nameOK(name string, extra string) bool {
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

// CheckUserName applies IsUserName and IsSafeStr of the server to a user
// name the caller has already trimmed: 1 to 255 bytes of ASCII letters,
// digits, space and ()-_#%&.@ (and the name * alone, the "any user" of RADIUS
// and NT Domain), not one of the reserved names (any case) or starting with
// l3sw_.
func CheckUserName(name string) error {
	if name == "" {
		return ErrUserNameEmpty
	}
	if len(name) > MaxUserNameLen {
		return ErrUserNameLong
	}
	if name != "*" && !nameOK(name, nameChars) {
		return ErrUserNameChars
	}
	switch lower := strings.ToLower(name); lower {
	case "link", "cascade", "securenat", "localbridge", "local bridge", "administrator":
		return ErrUserNameReserved
	default:
		if strings.HasPrefix(lower, "l3sw_") {
			return ErrUserNameReserved
		}
	}
	return nil
}

// CheckUserSelector checks the name of a user that exists, as the request
// names it, without changing it: the server validates a copy trimmed of
// spaces and tabs (IsUserName, Trim) but stores the name as it was sent, so
// " spaced " and "spaced" can be two users. The name selects the user as it
// is; only its trimmed copy must pass CheckUserName, and the whole name must
// fit the server's 255 bytes.
func CheckUserSelector(name string) error {
	trimmed := strings.Trim(name, " \t")
	if trimmed == "" {
		return ErrUserNameEmpty
	}
	if len(name) > MaxUserNameLen {
		return ErrUserNameLong
	}
	return CheckUserName(trimmed)
}

// SameSerial reports whether two certificate serials are the same number as
// the server keeps it: NewXSerial drops the leading zero bytes, keeping one
// byte at least, so 00:01 is stored and read back as 01.
func SameSerial(a, b []byte) bool {
	return bytes.Equal(serialDigits(a), serialDigits(b))
}

func serialDigits(s []byte) []byte {
	for len(s) > 1 && s[0] == 0 {
		s = s[1:]
	}
	return s
}

// CheckUserAuth refuses the name * with any authentication but RADIUS or NT
// Domain.
func CheckUserAuth(name string, auth rpcapi.UserAuthType) error {
	if name == "*" && auth != rpcapi.UserAuthTypeRadius && auth != rpcapi.UserAuthTypeNTDomain {
		return ErrStarAuth
	}
	return nil
}

// CheckGroupName applies the rules of a group name: 1 to 255 bytes of ASCII
// letters, digits, space and ()-_#%&. (no @ and no *).
func CheckGroupName(name string) error {
	if name == "" {
		return ErrGroupNameEmpty
	}
	if len(name) > MaxGroupNameLen {
		return ErrGroupNameLong
	}
	if !nameOK(name, "()-_#%&.") {
		return ErrGroupNameChars
	}
	return nil
}

// UserCert returns the DER of the first certificate of data, PEM or DER, for
// a user that signs in with it. The server stores only an RSA key of 1024,
// 1536, 2048, 3072 or 4096 bits (error 77 otherwise), so ErrCertNotRSA is the
// answer for any other key; ErrCertBad when no certificate can be read.
func UserCert(data []byte) ([]byte, error) {
	der, err := certutil.FirstCertificate(data)
	if err != nil {
		return nil, ErrCertBad
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrCertBad
	}
	key, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, ErrCertNotRSA
	}
	switch key.N.BitLen() {
	case 1024, 1536, 2048, 3072, 4096:
		return der, nil
	}
	return nil, ErrCertNotRSA
}

// ParseSerial reads a certificate serial number written in hexadecimal. With
// ":" or spaces between the groups, each group is a byte and a lone digit gets
// its zero on the left ("1:2:3" is 01:02:03); without them the digits are one
// number and an odd count gets a zero on the left. An empty text is no serial
// number (nil, nil).
func ParseSerial(s string) ([]byte, error) {
	if groups := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || unicode.IsSpace(r) }); len(groups) > 1 {
		for i, g := range groups {
			if len(g)%2 == 1 {
				groups[i] = "0" + g
			}
		}
		s = strings.Join(groups, "")
	}
	s = strings.NewReplacer(":", "", " ", "").Replace(s)
	if s == "" {
		return nil, nil
	}
	if len(s)%2 == 1 {
		s = "0" + s
	}
	if len(s)/2 > MaxSerialLen {
		return nil, ErrSerialBad
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, ErrSerialBad
	}
	return b, nil
}

// SerialText writes a serial number in upper-case hexadecimal, bytes
// separated by ":".
func SerialText(b []byte) string { return certutil.SerialText(b) }

// EmptyPasswordHashes returns the hashes the server stores for a user with an
// empty password: the SHA-0 hash for the user name and the MD4 of the empty
// string.
func EmptyPasswordHashes(user string) (hashed, ntlm []byte) {
	ntlm, _ = hex.DecodeString("31d6cfe0d16ae931b73c59d7e0c089c0")
	return HashCascadePassword(user, ""), ntlm
}
