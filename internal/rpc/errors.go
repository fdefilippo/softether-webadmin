// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpc

import (
	"errors"
	"fmt"
)

var (
	// ErrNotSent means the request was definitely not sent. Its absence does not
	// prove application: transport failures after a write remain ambiguous.
	ErrNotSent = errors.New("rpc: request not sent")

	// ErrUnauthorized is returned when the server answers HTTP 401.
	ErrUnauthorized = errors.New("rpc: unauthorized")

	// ErrUnreachable wraps network and timeout errors: the server could not be
	// contacted or did not answer in time.
	ErrUnreachable = errors.New("rpc: server unreachable")

	// ErrMalformed means the server answered but the answer is not a valid
	// JSON-RPC response: the envelope or the result does not decode, there is
	// neither a result nor an error, or the body is too large. An HTTP status
	// other than 200 and 401 is not malformed.
	ErrMalformed = errors.New("rpc: malformed response")
)

// CertMismatchError reports that the certificate presented by the server does
// not match the pinned one. Pinned is empty when no pin exists and trusting on
// first use is not allowed. No request (and so no credentials) is sent when
// this error is returned.
type CertMismatchError struct {
	Pinned    string
	Presented string
}

func (e *CertMismatchError) Error() string {
	if e.Pinned == "" {
		return fmt.Sprintf("rpc: no pinned server certificate (presented %s)", e.Presented)
	}
	return fmt.Sprintf("rpc: server certificate mismatch (pinned %s, presented %s)", e.Pinned, e.Presented)
}

// CodeNotSupported is SoftEther's ERR_NOT_SUPPORTED. Among other cases, a
// server answers it to a JSON-RPC method it does not have, such as the
// methods of the Developer Edition (5.x) on the Stable Edition (4.x).
const CodeNotSupported = 33

// IsNotSupported reports whether err is the VPN server's ERR_NOT_SUPPORTED.
func IsNotSupported(err error) bool {
	var api *APIError
	return errors.As(err, &api) && api.Code == CodeNotSupported
}

// APIError is the "error" member of a JSON-RPC response.
type APIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("rpc: API error %d: %s", e.Code, e.Message)
}
