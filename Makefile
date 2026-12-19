.PHONY: build build-ui test test-verbose lint coverage fuzz bench eval clean cross-compile

BINARY_NAME := aegis
BUILD_DIR   := build
GO          ?= go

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
	CGO_ENABLED=0 $(GO) test ./... -count=1

lint:
	golangci-lint run ./...

coverage:
	CGO_ENABLED=0 scripts/check-coverage.sh 80

FUZZTIME ?= 30s
fuzz:
	for t in FuzzPacketSource FuzzDecode; do $(GO) test ./internal/capture -run '^$$' -fuzz "^$$t$$" -fuzztime $(FUZZTIME) || exit 1; done
	for t in FuzzParseText FuzzParseClientHello FuzzParseDNS FuzzPktSeries; do $(GO) test ./internal/ingest -run '^$$' -fuzz "^$$t$$" -fuzztime $(FUZZTIME) || exit 1; done

bench:
	CGO_ENABLED=0 $(GO) test ./internal/engine -run '^$$' -bench . -benchtime 5x

# Regenerate the CI dataset and check the gates and baselines.
EVAL_DS ?= /tmp/aegis-eval-ds
eval: build
	rm -rf $(EVAL_DS) && $(BUILD_DIR)/$(BINARY_NAME) dataset generate -o $(EVAL_DS) --seed 7 --per-class 8
	$(BUILD_DIR)/$(BINARY_NAME) eval -d $(EVAL_DS) --gates --legacy-baseline eval/baseline-legacy.json --baseline eval/baseline.json
	$(BUILD_DIR)/$(BINARY_NAME) eval -d $(EVAL_DS) --input zeek --gates --legacy-baseline eval/baseline-legacy.json --baseline eval/baseline-zeek.json

test-verbose:
	CGO_ENABLED=0 $(GO) test ./... -v -count=1

clean:
	rm -rf $(BUILD_DIR)/$(BINARY_NAME) $(BUILD_DIR)/$(BINARY_NAME)-ui

cross-compile:
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 .
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 .
	@echo "Cross-compiled binaries in $(BUILD_DIR)/"
