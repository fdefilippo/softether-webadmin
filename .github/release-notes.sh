#!/bin/sh
# Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
# SPDX-License-Identifier: GPL-3.0-or-later
# Prints the CHANGELOG.md section of version $1 (X.Y.Z), without its heading.
# Fails if the section is missing or empty, so a tag cannot be released without notes.
set -eu
version=${1:?usage: release-notes.sh X.Y.Z}
notes=$(awk -v v="$version" '
	/^## \[/ { if (found) exit; if (index($0, "## [" v "]") == 1) { found = 1; next } }
	found { print }
' "${2:-CHANGELOG.md}")
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
	echo "CHANGELOG.md has no section for $version" >&2
	exit 1
fi
printf '%s\n' "$notes"
