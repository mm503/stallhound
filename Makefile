VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 darwin/arm64 darwin/amd64

.PHONY: build test vet dist linux
build:
	go build -ldflags "$(LDFLAGS)" -o stallhound ./cmd/stallhound

# Static binaries for every supported system in dist/.
dist:
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/stallhound-$$os-$$arch ./cmd/stallhound || exit 1; \
	done

# Kept for muscle memory: the Linux binaries only.
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/stallhound-linux-amd64 ./cmd/stallhound
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/stallhound-linux-arm64 ./cmd/stallhound

test:
	go test ./...

vet:
	go vet ./... && GOOS=linux go vet ./... && GOOS=darwin go vet ./...
