// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package softether

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckHubName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"all allowed punctuation", "VPN-Sede_1 (prova) #%&", nil},
		{"inner dot and space", "a. b", nil},
		{"empty", "", ErrHubNameEmpty},
		{"slash", "a/b", ErrHubNameChars},
		{"non ASCII", "città", ErrHubNameChars},
		{"leading space", " A", ErrHubNameEdge},
		{"trailing space", "A ", ErrHubNameEdge},
		{"leading dot", ".A", ErrHubNameEdge},
		{"trailing dot", "A.", ErrHubNameEdge},
		{"255 bytes", strings.Repeat("H", 255), nil},
		{"256 bytes", strings.Repeat("H", 256), ErrHubNameLong},
		{"256 bytes of two-byte runes", strings.Repeat("à", 128), ErrHubNameLong},
		{"too long wins over bad chars", strings.Repeat("/", 256), ErrHubNameLong},
		{"bad chars win over edge", " /", ErrHubNameChars},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckHubName(tc.in); !errors.Is(got, tc.want) || (tc.want == nil && got != nil) {
				t.Fatalf("CheckHubName(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
