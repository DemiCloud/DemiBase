# Shared CI target for Go applications. Include it like release.mk.
#
#   make sizecheck BASE=main

SIZECHECK      ?= github.com/DemiCloud/DemiBase/cmd/sizecheck@v0.11.2
SIZECHECK_ARGS ?=
# Git ref to compare with; empty reports sizes only.
BASE           ?=

.PHONY: sizecheck

sizecheck: ## Binary size and linked modules (BASE=ref to compare)
	go run $(SIZECHECK) $(if $(BASE),-base $(BASE)) $(SIZECHECK_ARGS)
