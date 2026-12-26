# Leuchtfeuer CLI
#   make build      static binaries for linux/darwin x amd64/arm64 into dist/ (PLATFORMS="..." picks
#                   others, windows/* as .exe; the release workflow adds windows/amd64 and windows/arm64)
#   make test       unit tests
#   make lint       go vet + gofmt check
#   make smoke      build for the host and run the CLI against testdata/fixture-repo (offline)

GO        ?= go
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
COMMIT    ?= $(shell git rev-parse HEAD 2>/dev/null)
DATE      ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG       := github.com/fa-krug/leuchtfeuer/cli
LDFLAGS   := -s -w -buildid= \
             -X $(PKG)/internal/version.Version=$(VERSION) \
             -X $(PKG)/internal/version.Commit=$(COMMIT) \
             -X $(PKG)/internal/version.Date=$(DATE)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
DIST      := dist

export CGO_ENABLED = 0

.PHONY: all build build-host test lint generate smoke clean

all: lint test build

build:
	@mkdir -p $(DIST)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os != windows ] || ext=.exe; \
		out=$(DIST)/leuchtfeuer-$$os-$$arch$$ext; \
		echo "building $$out"; \
		GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $$out ./cmd/leuchtfeuer || exit 1; \
	done
	@cd $(DIST) && sha256sum leuchtfeuer-* > SHA256SUMS

build-host:
	@mkdir -p $(DIST)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/leuchtfeuer ./cmd/leuchtfeuer
	@ln -sf leuchtfeuer $(DIST)/lfr

test:
	$(GO) test ./...

lint:
	$(GO) vet ./...
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# Refresh the embedded copies of contracts/tool-catalog.json and the config schema.
generate:
	$(GO) generate ./...

smoke: build-host
	$(DIST)/leuchtfeuer version
	$(DIST)/leuchtfeuer init --detect --dir ..
	$(DIST)/lfr run --no-upload --dir testdata/fixture-repo --output-dir $(CURDIR)/$(DIST)/smoke

clean:
	go clean -cache -testcache >/dev/null 2>&1 || true
	rm -r -f -- ./$(DIST)
