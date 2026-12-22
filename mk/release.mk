# Shared help, release and clean targets for Go applications.
#
# Set NAME, then include this file after the application's own targets:
#
#   NAME := tool
#   include ../DemiBase/mk/release.mk

VERSION         ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
CMDS            ?= $(NAME)
PLATFORMS       ?= linux/amd64 windows/amd64
TAGS            ?=
LDFLAGS         ?= -X main.version=$(VERSION)
RELEASE_LDFLAGS ?= -s -w $(LDFLAGS)
# Extra linker flags for Windows, such as -H=windowsgui.
WINDOWS_LDFLAGS ?=
# Set to _$(VERSION) to put the version in asset names.
ASSET_VERSION   ?=

.PHONY: help release clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

release: clean ## Stripped, trimpath builds and checksums -> dist/
	mkdir -p dist
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; extra=; \
		if [ $$os = windows ]; then ext=.exe; extra="$(WINDOWS_LDFLAGS)"; fi; \
		for cmd in $(CMDS); do \
			echo "  $$cmd $$os/$$arch"; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -tags "$(TAGS)" \
				-ldflags "$(RELEASE_LDFLAGS) $$extra" \
				-o dist/$${cmd}$(ASSET_VERSION)_$${os}_$${arch}$$ext ./cmd/$$cmd; \
		done; \
	done
	cd dist && sha256sum * > checksums.txt

clean: ## Remove build/ and dist/
	rm -rf build dist
