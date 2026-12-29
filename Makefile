# The test gate. One command, run identically by a human and by CI.
#
# Not a bare `go test ./...`: that reuses cached PASS results, so a stale build
# can report green for code you just changed, and it runs without the race
# detector, which is where this repo's store and session defects actually show
# up. -count=1 defeats the cache; -race is the point.

.DEFAULT_GOAL := generate

.PHONY: help run test build fmt vet generate debug debug-tools debug-attach debug-dap debug-test

GO ?= go
DLV ?= $(CURDIR)/.dev/bin/dlv
DLV_VERSION ?= latest
DEV_HTTP_PORT ?= 8000
DEV_ZAP_PORT ?= 19653
DEBUG_HTTP_PORT ?= 8000
DEBUG_ZAP_PORT ?= 19653
DEBUG_DAP_PORT ?= 38697

help: ## Show this help.
	@awk 'BEGIN{FS=":.*##";printf "\nUsage: make <target>\n\nTargets:\n"} /^[a-zA-Z_-]+:.*##/{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

run: ## Run standalone IAM locally (zero-env SQLite + auto-generated ML-DSA-65 signing key).
	$(GO) run . serve --store sqlite --db "$(CURDIR)/.dev/iam.db" --http http://127.0.0.1:$(DEV_HTTP_PORT) --zap 127.0.0.1:$(DEV_ZAP_PORT) --ops ''

# Standalone debug uses only local fixtures; never use deployed keys or stores.
debug-tools: ## Install or verify the local Delve executable.
	@mkdir -p .dev/bin
	@if ! command -v "$(DLV)" >/dev/null 2>&1; then \
	  test "$(DLV)" = "$(CURDIR)/.dev/bin/dlv" || { echo "Configured DLV executable not found: $(DLV)" >&2; exit 1; }; \
	  GOBIN="$(CURDIR)/.dev/bin" $(GO) install github.com/go-delve/delve/cmd/dlv@$(DLV_VERSION); \
	fi
	@"$(DLV)" version

debug: debug-tools ## Launch standalone IAM under Delve with an isolated local ML-DSA-65 SQLite database.
	@mkdir -p .dev
	@IAM_ISSUER= IAM_ISSUER_MAP= IAM_SIGNING_KEYS= IAM_DEV_HOST_RELATIVE= "$(DLV)" debug . -- serve --store sqlite --db "$(CURDIR)/.dev/iam-debug.db" --http http://127.0.0.1:$(DEBUG_HTTP_PORT) --zap 127.0.0.1:$(DEBUG_ZAP_PORT) --ops ''

debug-attach: debug-tools ## Attach to a local IAM process (PID required).
	@case "$(PID)" in ''|*[!0-9]*|0) echo 'Set PID to the local debug process ID' >&2; exit 1;; esac
	@"$(DLV)" attach "$(PID)"

debug-dap: debug-tools ## Serve local IDE DAP on loopback only.
	@"$(DLV)" dap --listen=127.0.0.1:$(DEBUG_DAP_PORT)

debug-test: debug-tools ## Debug tests in PKG (default current package).
	@"$(DLV)" test "$(if $(PKG),$(PKG),.)"

# Prose reaches the document ONLY through this step. Go drops comments at compile
# time, so an operation's description cannot be read off the running binary: the
# doc comment on each typed handler is lifted here into the package's
# zipdoc_gen.go, which registers it with zip.Describe at init. That file is
# COMMITTED, because a consumer building this module does not run go generate.
#
# Skipping it does not fail loudly — it publishes an operationId and silence, in
# the OpenAPI document, the MCP tool list and every generated client and CLI. So
# `test` runs zipdoc -check first: a doc comment edited without regenerating is a
# red build, not a quietly stale artifact.
# Go 1.27 export data requires a newer x/tools than the runtime graph.
# Keep the generator's module selection separate from the server's.
ZIPDOC = GOWORK=off $(GO) run -mod=readonly -modfile=tools/zipdoc.mod zap-proto.io/zip/cmd/zipdoc
generate: ## Lift every typed handler's doc comment into its zipdoc_gen.go.
	$(ZIPDOC) ./...

test: ## Run the full suite — the gate. Everything must be green to ship.
	@$(ZIPDOC) -check ./... || { echo "run: make generate"; exit 1; }
	$(GO) test ./... -race -count=1 -timeout 20m

build: ## Build every package.
	$(GO) build ./...

fmt: ## Format.
	$(GO) fmt ./...

vet: ## Vet.
	$(GO) vet ./...
