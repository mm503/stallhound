VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet linux docker
build:
	go build -ldflags "$(LDFLAGS)" -o stallhound ./cmd/stallhound

# Static Linux binaries; the agent itself only runs on Linux.
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/stallhound-linux-amd64 ./cmd/stallhound
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/stallhound-linux-arm64 ./cmd/stallhound

test:
	go test ./...

vet:
	go vet ./... && GOOS=linux go vet ./...

docker:
	docker build -t stallhound:$(VERSION) --build-arg VERSION=$(VERSION) .
