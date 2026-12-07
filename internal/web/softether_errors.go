// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"sync"
)

// softetherErrors maps language -> SoftEther error code -> the message
// SoftEther itself shows for it: the ERR_<code> entries of its string tables
// (assets/softether-errors, see SOURCE.md there).
var softetherErrors = sync.OnceValue(func() map[string]map[int]string {
	files, err := fs.Glob(assetsFS, "assets/softether-errors/*.json")
	if err != nil {
		panic("web: " + err.Error())
	}
	tables := map[string]map[int]string{}
	for _, f := range files {
		data, err := fs.ReadFile(assetsFS, f)
		if err != nil {
			panic("web: " + err.Error())
		}
		raw := map[string]string{}
		if err := json.Unmarshal(data, &raw); err != nil {
			panic("web: " + f + ": " + err.Error())
		}
		m := map[int]string{}
		for k, v := range raw {
			code, err := strconv.Atoi(k)
			if err != nil {
				panic("web: " + f + ": bad code " + k)
			}
			m[code] = v
		}
		tables[strings.TrimSuffix(path.Base(f), ".json")] = m
	}
	return tables
})

// softetherErrorText is SoftEther's own message for code in lang, English
// when lang has none, or "" for a code SoftEther does not know.
func softetherErrorText(lang string, code int) string {
	if msg, ok := softetherErrors()[lang][code]; ok {
		return msg
	}
	return softetherErrors()[DefaultLang][code]
}
