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
# Writes a CycloneDX SBOM beside each release binary.
CYCLONEDX       ?= github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0
# Command that adds what CycloneDX cannot see, such as embedded programs. It is
# run for each binary as: $(SBOM_EXTRA) <goos> <goarch> <file.cdx.json>
SBOM_EXTRA      ?=

.PHONY: help release clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

release: clean ## Stripped, trimpath builds, SBOMs and checksums -> dist/
	mkdir -p dist
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; extra=; \
		if [ $$os = windows ]; then ext=.exe; extra="$(WINDOWS_LDFLAGS)"; fi; \
		for cmd in $(CMDS); do \
			echo "  $$cmd $$os/$$arch"; \
			out=dist/$${cmd}$(ASSET_VERSION)_$${os}_$${arch}; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -tags "$(TAGS)" \
				-ldflags "$(RELEASE_LDFLAGS) $$extra" \
				-o $$out$$ext ./cmd/$$cmd; \
			go run $(CYCLONEDX) bin -json -licenses -noserial -version "$(VERSION)" \
				-output $$out.cdx.json $$out$$ext; \
			$(if $(SBOM_EXTRA),$(SBOM_EXTRA) $$os $$arch $$out.cdx.json;) \
		done; \
	done
	cd dist && sha256sum * > checksums.txt

clean: ## Remove build/ and dist/
	rm -rf build dist
