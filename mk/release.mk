# Shared help, release and clean targets for Go applications.
#
# Set NAME, then include this file after the application's own targets:
#
#   NAME := tool
#   include ../DemiBase/mk/release.mk

VERSION         ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
CMDS            ?= $(NAME)
# CMDS_<os>, such as CMDS_windows, replaces CMDS for that system.
PLATFORMS       ?= linux/amd64 windows/amd64
TAGS            ?=
LDFLAGS         ?= -X main.version=$(VERSION)
RELEASE_LDFLAGS ?= -s -w $(LDFLAGS)
# Extra linker flags for Windows, such as -H=windowsgui.
# WINDOWS_LDFLAGS_<cmd> replaces them for that command.
WINDOWS_LDFLAGS ?=
# Set to _$(VERSION) to put the version in asset names.
ASSET_VERSION   ?=
# Writes a CycloneDX SBOM beside each release binary.
CYCLONEDX       ?= github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0
# Command that adds what CycloneDX cannot see, such as embedded programs. It is
# run for each binary as: $(SBOM_EXTRA) <goos> <goarch> <file.cdx.json>
SBOM_EXTRA      ?=
# Set APP_ID, such as org.example.tool, to ship the darwin build of APP_CMD as a
# zipped .app bundle. APP_ICON is a square PNG.
APP_ID          ?=
APP_CMD         ?= $(NAME)
APP_NAME        ?= $(NAME)
APP_ICON        ?=
MACAPP          ?= github.com/DemiCloud/DemiBase/cmd/macapp@v0.13.1
# Release directory; release and clean delete it first. A DIST from the
# environment is ignored, as other tools use that name.
ifneq ($(filter undefined environment,$(origin DIST)),)
DIST := dist
endif

.PHONY: help release clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

release: clean ## Stripped, trimpath builds, SBOMs and checksums -> dist/
	mkdir -p "$(DIST)"
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; \
		if [ $$os = windows ]; then ext=.exe; fi; \
		cmds="$(CMDS)"; \
		$(foreach o,$(sort $(foreach p,$(PLATFORMS),$(firstword $(subst /, ,$(p))))),$(if $(filter-out undefined,$(origin CMDS_$(o))),if [ $$os = $(o) ]; then cmds="$(CMDS_$(o))"; fi;)) \
		for cmd in $$cmds; do \
			echo "  $$cmd $$os/$$arch"; \
			extra=; \
			if [ $$os = windows ]; then \
				extra="$(WINDOWS_LDFLAGS)"; \
				$(foreach c,$(sort $(CMDS) $(CMDS_windows)),$(if $(filter-out undefined,$(origin WINDOWS_LDFLAGS_$(c))),if [ $$cmd = $(c) ]; then extra="$(WINDOWS_LDFLAGS_$(c))"; fi;)) \
			fi; \
			out=$(DIST)/$${cmd}$(ASSET_VERSION)_$${os}_$${arch}; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -tags "$(TAGS)" \
				-ldflags "$(RELEASE_LDFLAGS) $$extra" \
				-o $$out$$ext ./cmd/$$cmd; \
			go run $(CYCLONEDX) bin -json -licenses -noserial -version "$(VERSION)" \
				-output $$out.cdx.json $$out$$ext; \
			$(if $(SBOM_EXTRA),$(SBOM_EXTRA) $$os $$arch $$out.cdx.json;) \
			$(if $(APP_ID),if [ $$os = darwin ] && [ $$cmd = "$(APP_CMD)" ]; then \
				go run $(MACAPP) -name "$(APP_NAME)" -id "$(APP_ID)" -exe $$cmd -version "$(VERSION)" \
					$(if $(APP_ICON),-icon "$(APP_ICON)") -o $$out.zip $$out; \
				rm $$out; \
			fi;) \
		done; \
	done
	cd "$(DIST)" && sha256sum * > checksums.txt

clean: ## Remove build/ and dist/
	rm -rf build "$(DIST)"
