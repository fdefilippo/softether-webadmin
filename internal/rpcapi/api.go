// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package rpcapi provides the generated, typed SoftEther JSON-RPC API.
package rpcapi

//go:generate go run ./gen -rpc ../../third_party/softether-rpc/VPNServerRpc.cs -types ../../third_party/softether-rpc/VPNServerRpcTypes.cs -extra gen/extra.json -out zz_generated.go

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
)

// API uses the shared transport, including its certificate pin and call policy.
type API struct{ c *rpc.Client }

// New wraps the shared RPC client.
func New(c *rpc.Client) API { return API{c: c} }

// Time is a SoftEther timestamp, encoded in UTC with millisecond precision.
type Time struct{ time.Time }

func (t Time) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.UTC().Format("2006-01-02T15:04:05.000Z"))
}

func (t *Time) UnmarshalJSON(b []byte) error {
	var s string
	if string(b) == "null" {
		return fmt.Errorf("rpcapi: timestamp must be a string")
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s == "" {
		t.Time = time.Time{}
		return nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000Z07:00", "2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05.000", "2006-01-02T15:04:05"} {
		if parsed, err := time.Parse(layout, s); err == nil {
			t.Time = parsed
			return nil
		}
	}
	return fmt.Errorf("rpcapi: invalid timestamp %q", s)
}
