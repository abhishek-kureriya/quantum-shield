BINARY  := quantumshield
PKG     := ./cmd/quantumshield
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo 0.2.0)
LDFLAGS := -s -w -X main.version=$(VERSION)
PREFIX  ?= /usr/local
ADDR    ?= 127.0.0.1:8080
ARGS    ?=
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.DEFAULT_GOAL := help
.PHONY: help build install uninstall run dashboard test vet fmt check release clean

help: ## Show this help
	@awk 'BEGIN{FS=":.*## "} /^[a-zA-Z_-]+:.*## /{printf "  make %-11s %s\n",$$1,$$2}' $(MAKEFILE_LIST)

build: ## Build ./bin/quantumshield
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

install: build ## Install to $(PREFIX)/bin (override: make install PREFIX=$$HOME/.local)
	install -d $(PREFIX)/bin
	install -m 0755 bin/$(BINARY) $(PREFIX)/bin/$(BINARY)
	@echo "Installed $(PREFIX)/bin/$(BINARY) ($(VERSION))"

uninstall: ## Remove the installed binary
	rm -f $(PREFIX)/bin/$(BINARY)

run: build ## Run the CLI: make run ARGS="scan tls example.com:443"
	./bin/$(BINARY) $(ARGS)

dashboard: build ## Serve the results dashboard (ADDR=127.0.0.1:8080)
	./bin/$(BINARY) dashboard --addr $(ADDR)

test: ## Run unit tests
	go test ./...

vet: ## Static checks
	go vet ./...

fmt: ## Format code
	gofmt -w cmd internal

check: ## CI gate: formatting, vet, tests
	@test -z "$$(gofmt -l cmd internal)" || (echo "gofmt needed:"; gofmt -l cmd internal; exit 1)
	$(MAKE) vet test

release: ## Cross-compile binaries into ./dist
	@mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=""; [ $$os = windows ] && ext=.exe; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -ldflags "$(LDFLAGS)" \
			-o dist/$(BINARY)-$$os-$$arch$$ext $(PKG) || exit 1; \
	done

clean: ## Remove build output
	rm -rf bin dist
