.PHONY: build test test-verbose test-race vet clean cross-compile

BINARY_NAME := aegis
BUILD_DIR   := build
GO          ?= go

build:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME) .
	@echo "Built: $(BUILD_DIR)/$(BINARY_NAME)"

vet:
	$(GO) vet ./...

test:
	CGO_ENABLED=0 $(GO) test ./cmd/... ./internal/... -count=1

test-verbose:
	CGO_ENABLED=0 $(GO) test ./cmd/... ./internal/... -v -count=1

test-race:
	$(GO) test -race ./cmd/... ./internal/... -count=1

clean:
	rm -rf $(BUILD_DIR)/$(BINARY_NAME)

cross-compile:
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 .
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 .
	@echo "Cross-compiled binaries in $(BUILD_DIR)/"
