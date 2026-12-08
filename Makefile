# Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
# SPDX-License-Identifier: GPL-3.0-or-later

# Build the binary and the .deb and .rpm packages. Used identically by
# developers and by CI.
#
#   make                       binary for this machine, build/<arch>/softether-webadmin
#   make package               .deb and .rpm for amd64 and arm64, into dist/
#   make deb ARCHES=amd64      only the .deb, only for amd64 (likewise rpm)
#   make clean                 remove build/ and dist/
#
# Version (also embedded in the binary):
#   on a tag vX.Y.Z (clean tree)  -> X.Y.Z
#   otherwise                     -> <last tag or 0.0.0>~dev.<shortsha>[.dirty]
# The "~" sorts before the release in both dpkg and rpm, which is what we want
# for development builds. Override with VERSION=...

ARCHES ?= amd64 arm64
ifneq ($(filter-out amd64 arm64,$(ARCHES)),)
$(error unsupported architecture in ARCHES: $(filter-out amd64 arm64,$(ARCHES)))
endif

# Pinned nfpm release; bump deliberately.
NFPM := github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.48.0

GO ?= go
HOSTARCH := $(shell $(GO) env GOARCH)

SHA := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo unknown)
DIRTY := $(if $(shell git status --porcelain --untracked-files=no 2>/dev/null),.dirty)
TAG := $(if $(DIRTY),,$(shell git describe --tags --exact-match 2>/dev/null))
BASE := $(shell git describe --tags --abbrev=0 2>/dev/null || echo 0.0.0)
VERSION ?= $(if $(TAG),$(TAG:v%=%),$(BASE:v%=%)~dev.$(SHA)$(DIRTY))

# Reproducible mtimes in the packages.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || date +%s)
export SOURCE_DATE_EPOCH

.PHONY: build package deb rpm clean version FORCE
# Keep the binaries and configurations the pattern rules make on the way.
.SECONDARY:
.DEFAULT_GOAL := build

build: build/$(HOSTARCH)/softether-webadmin

package: deb rpm

deb: $(addprefix deb-,$(ARCHES))

rpm: $(addprefix rpm-,$(ARCHES))

version:
	@echo $(VERSION)

clean:
	rm -rf build dist

# Always handed to go build, whose cache knows when there is nothing to do.
build/%/softether-webadmin: FORCE
	CGO_ENABLED=0 GOOS=linux GOARCH=$* $(GO) build -trimpath \
		-ldflags "-s -w -X main.version=$(VERSION)" -o $@ ./cmd/softether-webadmin

# nfpm expands ${ARCH} in some fields but not in the paths of contents, so
# each architecture gets its own copy of the configuration.
build/%/nfpm.yaml: packaging/nfpm.yaml FORCE
	@mkdir -p $(@D)
	sed 's/$${ARCH}/$*/g' $< > $@

nfpm = VERSION='$(VERSION)' $(GO) run $(NFPM) package \
	--config build/$(2)/nfpm.yaml --packager $(1) --target dist/

deb-%: build/%/softether-webadmin build/%/nfpm.yaml
	@mkdir -p dist
	$(call nfpm,deb,$*)

rpm-%: build/%/softether-webadmin build/%/nfpm.yaml
	@mkdir -p dist
	$(call nfpm,rpm,$*)
