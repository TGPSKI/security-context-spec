SHELL := /bin/bash
.DEFAULT_GOAL := help

VALIDATOR_DIR := tools/validate
VALIDATOR_BIN := $(VALIDATOR_DIR)/security-context-validate
SCANNER_DIR   := skills/generate-security-context/scripts
SCANNER_BIN   := $(SCANNER_DIR)/security-context-scan
EXAMPLES_DIR  := examples
SPEC_DIR      := spec
VERSIONS_DIR  := $(SPEC_DIR)/versions
LATEST_LINK   := $(SPEC_DIR)/security-context-latest.md
DECISIONS_DIR := decisions
SCHEMA        := schema/security-context-v1.schema.json

# --- Build ---

.PHONY: build
build: ## Build the Go validator binary
	cd $(VALIDATOR_DIR) && go build -o security-context-validate .

.PHONY: build-scan
build-scan: ## Build the repo scanner binary
	cd $(SCANNER_DIR) && go build -o security-context-scan .

.PHONY: scan
scan: build-scan ## Scan a repo: make scan REPO=/path/to/repo
	@if [ -z "$(REPO)" ]; then echo "Usage: make scan REPO=/path/to/repo"; exit 1; fi
	./$(SCANNER_BIN) $(REPO)

.PHONY: clean
clean: ## Remove built artifacts
	rm -f $(VALIDATOR_BIN) $(SCANNER_BIN)

# --- Quality ---

.PHONY: test
test: ## Run Go tests
	cd $(VALIDATOR_DIR) && go test -v -count=1 ./...
	cd $(SCANNER_DIR) && go test -v -count=1 ./...

.PHONY: lint
lint: ## Lint Go code and validate JSON Schema syntax
	cd $(VALIDATOR_DIR) && go vet ./...
	cd $(SCANNER_DIR) && go vet ./...
	@python3 -c "import json; json.load(open('$(SCHEMA)'))" && echo "JSON Schema: valid JSON"
	@readlink $(LATEST_LINK) >/dev/null 2>&1 && echo "Symlink: OK" || (echo "Symlink: BROKEN"; exit 1)

.PHONY: fmt
fmt: ## Format Go code
	cd $(VALIDATOR_DIR) && gofmt -w .
	cd $(SCANNER_DIR) && gofmt -w .

.PHONY: fmt-check
fmt-check: ## Check Go formatting (CI)
	@cd $(VALIDATOR_DIR) && test -z "$$(gofmt -l .)" || (echo "Go files need formatting:"; gofmt -l .; exit 1)
	@cd $(SCANNER_DIR) && test -z "$$(gofmt -l .)" || (echo "Go files need formatting:"; gofmt -l .; exit 1)

.PHONY: check
check: lint fmt-check test validate ## Full CI: lint + fmt-check + test + validate

# --- Validation ---

.PHONY: validate
validate: build ## Validate all example files
	@pass=0; fail=0; \
	for f in $(EXAMPLES_DIR)/*.yaml; do \
		if ./$(VALIDATOR_BIN) "$$f" 2>/dev/null; then \
			pass=$$((pass + 1)); \
		else \
			./$(VALIDATOR_BIN) "$$f"; \
			fail=$$((fail + 1)); \
		fi; \
	done; \
	echo ""; \
	echo "$$pass passed, $$fail failed"; \
	[ $$fail -eq 0 ]

.PHONY: validate-file
validate-file: build ## Validate a single file: make validate-file FILE=path/to/file.yaml
	@if [ -z "$(FILE)" ]; then echo "Usage: make validate-file FILE=path/to/file.yaml"; exit 1; fi
	./$(VALIDATOR_BIN) $(FILE)

# --- Versioning ---

.PHONY: current
current: ## Show current spec version
	@readlink $(LATEST_LINK) 2>/dev/null || echo "No current version symlinked"

.PHONY: versions
versions: ## List all spec versions
	@ls -1 $(VERSIONS_DIR)/ 2>/dev/null || echo "No versions found"

.PHONY: release
release: validate ## Create a new spec version: make release VERSION=1.1
	@if [ -z "$(VERSION)" ]; then echo "Usage: make release VERSION=1.1"; exit 1; fi
	@target=$(VERSIONS_DIR)/security-context-v$(VERSION).md; \
	if [ -f "$$target" ]; then \
		echo "ERROR: $$target already exists"; exit 1; \
	fi; \
	current=$$(readlink $(LATEST_LINK) 2>/dev/null); \
	if [ -z "$$current" ]; then \
		echo "ERROR: no current version linked at $(LATEST_LINK)"; exit 1; \
	fi; \
	cp $(SPEC_DIR)/$$current $$target; \
	rm -f $(LATEST_LINK); \
	ln -s versions/security-context-v$(VERSION).md $(LATEST_LINK); \
	echo "Released: $$target"; \
	echo "Latest now points to: versions/security-context-v$(VERSION).md"

# --- Proposals ---

.PHONY: proposals
proposals: ## List active proposals
	@echo "=== Proposals ==="; \
	ls -1 $(DECISIONS_DIR)/proposals/*.md 2>/dev/null || echo "  (none)"; \
	echo ""; \
	echo "=== Accepted ==="; \
	ls -1 $(DECISIONS_DIR)/accepted/*.md 2>/dev/null || echo "  (none)"; \
	echo ""; \
	echo "=== Rejected ==="; \
	ls -1 $(DECISIONS_DIR)/rejected/*.md 2>/dev/null || echo "  (none)"

.PHONY: proposal
proposal: ## Create a new proposal: make proposal NAME=add-runtime-details
	@if [ -z "$(NAME)" ]; then echo "Usage: make proposal NAME=add-runtime-details"; exit 1; fi
	@target=$(DECISIONS_DIR)/proposals/$(NAME).md; \
	if [ -f "$$target" ]; then \
		echo "ERROR: $$target already exists"; exit 1; \
	fi; \
	cp $(DECISIONS_DIR)/TEMPLATE.md $$target; \
	echo "Created: $$target"

.PHONY: accept
accept: ## Accept a proposal: make accept PROPOSAL=add-runtime-details
	@if [ -z "$(PROPOSAL)" ]; then echo "Usage: make accept PROPOSAL=add-runtime-details"; exit 1; fi
	@src=$(DECISIONS_DIR)/proposals/$(PROPOSAL).md; \
	dst=$(DECISIONS_DIR)/accepted/$(PROPOSAL).md; \
	if [ ! -f "$$src" ]; then \
		echo "ERROR: $$src not found"; exit 1; \
	fi; \
	if [ -f "$$dst" ]; then \
		echo "ERROR: $$dst already exists"; exit 1; \
	fi; \
	mv $$src $$dst; \
	echo "Accepted: $$dst"

.PHONY: reject
reject: ## Reject a proposal: make reject PROPOSAL=add-runtime-details
	@if [ -z "$(PROPOSAL)" ]; then echo "Usage: make reject PROPOSAL=add-runtime-details"; exit 1; fi
	@src=$(DECISIONS_DIR)/proposals/$(PROPOSAL).md; \
	dst=$(DECISIONS_DIR)/rejected/$(PROPOSAL).md; \
	if [ ! -f "$$src" ]; then \
		echo "ERROR: $$src not found"; exit 1; \
	fi; \
	if [ -f "$$dst" ]; then \
		echo "ERROR: $$dst already exists"; exit 1; \
	fi; \
	mv $$src $$dst; \
	echo "Rejected: $$dst"

# --- Help ---

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'
