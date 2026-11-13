SHELL := /bin/zsh
GO ?= go
GITHASH := $(shell git rev-parse --short=6 HEAD 2>/dev/null || echo "unknown")
LDFLAGS := -X github.com/DataDog/kangal/internal/types.Version=$(GITHASH)
PROFILE_LDFLAGS := -X github.com/DataDog/kangal/internal/types.Version=$(GITHASH)-profile

.PHONY: build build-profile build-universal build-dev test lint fmt run

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o kangal ./cmd/kangal

build-profile:
	$(GO) build -trimpath -tags profiling -ldflags "$(PROFILE_LDFLAGS)" -o kangal-profile ./cmd/kangal

build-dev:
	$(GO) build -trimpath -ldflags "-X github.com/DataDog/kangal/internal/types.Version=dev" -o kangal ./cmd/kangal

build-universal:
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o kangal-darwin-amd64 ./cmd/kangal
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o kangal-darwin-arm64 ./cmd/kangal
	lipo -create -output kangal-darwin-universal kangal-darwin-amd64 kangal-darwin-arm64
	rm kangal-darwin-amd64 kangal-darwin-arm64

test:
	$(GO) test ./...

lint:
	golangci-lint run

fmt:
	$(GO) fmt ./...

run:
	$(GO) run -ldflags "$(LDFLAGS)" ./cmd/kangal
