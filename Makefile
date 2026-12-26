SHELL := /usr/bin/env bash
GO ?= go
NPM ?= npm
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: env-check vmlinux generate build-web build build-windows android-test test clean fmt vet

env-check:
	@bash scripts/env-check.sh

vmlinux:
	@mkdir -p bpf
	@test -r /sys/kernel/btf/vmlinux || (echo "missing /sys/kernel/btf/vmlinux (CONFIG_DEBUG_INFO_BTF=y required)" >&2; exit 1)
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

generate:
	$(GO) generate ./internal/ebpf/...

build-web:
	cd web && $(NPM) ci && $(NPM) run build
	@mkdir -p internal/api/webdist
	@rm -rf internal/api/webdist/assets internal/api/webdist/index.html internal/api/webdist/manifest.json internal/api/webdist/sw.js internal/api/webdist/icons
	@cp -R web/dist/. internal/api/webdist/

build: generate build-web
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/homesnitch ./cmd/homesnitch

build-windows: build-web
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/homesnitch.exe ./cmd/homesnitch

android-test:
	cd android && ./gradlew test assembleDebug

test:
	$(GO) test -race ./...

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin internal/api/webdist/assets internal/api/webdist/index.html internal/api/webdist/manifest.json internal/api/webdist/sw.js internal/api/webdist/icons
	find internal/ebpf -maxdepth 1 -name '*.o' -delete
