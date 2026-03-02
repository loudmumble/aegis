.PHONY: build build-ui test test-go clean

BINARY_NAME := aegis
BUILD_DIR   := build
GO          := /usr/local/go/bin/go

build:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME) .
	@echo "Built: $(BUILD_DIR)/$(BINARY_NAME)"

build-ui:
	@mkdir -p $(BUILD_DIR)
	cd ui && CGO_ENABLED=1 $(GO) build -ldflags="-s -w" -o ../$(BUILD_DIR)/$(BINARY_NAME)-ui .
	@echo "Built: $(BUILD_DIR)/$(BINARY_NAME)-ui"

build-all: build build-ui

test:
	CGO_ENABLED=0 $(GO) test ./cmd/... ./internal/... -count=1

test-verbose:
	CGO_ENABLED=0 $(GO) test ./cmd/... ./internal/... -v -count=1

clean:
	rm -rf $(BUILD_DIR)/$(BINARY_NAME) $(BUILD_DIR)/$(BINARY_NAME)-ui

cross-compile:
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 .
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 .
	@echo "Cross-compiled binaries in $(BUILD_DIR)/"
