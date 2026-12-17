# Go targets. `make` builds the binary into bin/signalgate.

VERSION ?= dev
GO      ?= go
LDFLAGS := -X main.version=$(VERSION)

.PHONY: all build collector collector-clean test-collector-browser image smoke vet test test-short test-clients-t1 test-budget test-report-go test-report-clients-go test-report-clients-node test-report-clients-python test-report-clients-java clients-php-install test-report-clients-php test-report-clients-dotnet test-report-collector test-report-clients-t1 scan licenses notices check-examples root-guard dco release-check set-version previous-pin fill-previous release-asset release-packages release-packages-java release-packages-dotnet publish-guard lint-workflows lint vuln audit gitleaks ci-fmt-vet ci-budget ci-openapi ci-collector-typecheck ci-clients-go ci-clients-node-build ci-clients-python-lint ci-clients-python-sdist ci-clients-dotnet-format lint-openapi bench fmt fmt-check tidy fields-json config-vectors envelope-vectors collector-vectors clean

all: build

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/signalgate ./cmd/signalgate

# The browser collector, built into collector/browser/dist for the binary to
# embed (run it before `make build`). Needs Node 20 or later and npm.
COLLECTOR_DIR := collector/browser

collector: collector-clean
	cd $(COLLECTOR_DIR) && npm ci --no-audit --no-fund && npm run build

# Empties collector/browser/dist but for .gitkeep, and previous/ of dotfiles
# and empty directories: the binary refuses any file in previous/ that the
# release did not put there.
collector-clean:
	find $(COLLECTOR_DIR)/dist -mindepth 1 ! -path '$(COLLECTOR_DIR)/dist/.gitkeep' -delete
	find $(COLLECTOR_DIR)/previous -mindepth 1 -name '.*' ! -path '$(COLLECTOR_DIR)/previous/.gitkeep' -prune -exec rm -rf {} +
	find $(COLLECTOR_DIR)/previous -mindepth 1 -type d -empty -delete

# The built collector in a headless browser (playwright-core), which it does
# not download: the installed Chrome, SG_BROWSER_PATH or SG_BROWSER_CHANNEL.
test-collector-browser: collector
	cd $(COLLECTOR_DIR) && npm run test:browser

# The container image (Dockerfile) of this host's platform, built inside Docker
# (no local Node or Go). IMAGE_VERSION is the version its binary reports.
IMAGE_VERSION ?= 0.1.0-dev
IMAGE         ?= signalgate-local:$(IMAGE_VERSION)
DOCKER        ?= docker

image:
	$(DOCKER) build --build-arg VERSION=$(IMAGE_VERSION) -t $(IMAGE) .

# The end-to-end smoke of compose.yml on the image `make image` built (IMAGE
# names another). Needs Docker with Compose 2.23 or later; takes minutes.
smoke:
	SG_IMAGE=$(IMAGE) $(GO) test -tags smoke -count=1 -timeout 30m -v ./internal/smoke

# The last two lines vet the clients' T1 harness and the compose smoke,
# which the default build leaves out (see test-clients-t1 and smoke).
vet:
	$(GO) vet ./...
	$(GO) vet -tags clientst1 ./internal/app
	$(GO) vet -tags smoke ./internal/smoke

# The Postgres, Valkey and ClickHouse integration tests start containers and
# need Docker.
test:
	$(GO) test -race -count=1 ./...

# Unit tests only: -short skips every Docker-backed test.
test-short:
	$(GO) test -race -count=1 -short ./...

# Every client's T1 runner against a real signalgate serve (TestClients_T1,
# build tag clientst1). Needs Docker and the toolchains CONTRIBUTING.md lists.
test-clients-t1:
	cd clients/go && $(GO) vet -tags t1 ./...
	cd clients/node && npm ci --no-audit --no-fund
	cd clients/php && $(PHP_COMPOSER_INSTALL)
	$(GO) test -tags clientst1 -race -count=1 -timeout 20m -run '^TestClients_T1$$' ./internal/app

# The CI tool, internal/ci/cmd/sgci, run from source. It is a development
# tool: neither the image nor the release binaries carry it.
SGCI := $(GO) run -buildvcs=false ./internal/ci/cmd/sgci

# Every test suite, one after another, then the skip budget: each report may
# skip only what testdata/ci/skip-baseline.json names for SKIP_PLATFORM.
REPORTS       := bin/test-reports
SKIP_BASELINE := testdata/ci/skip-baseline.json
SKIP_PLATFORM ?= $(shell $(GO) env GOOS)
PYTHON        ?= python3
# --no-webstorage where node accepts it (Node 25 and later): Node's own
# localStorage would hide jsdom's in the collector's detector tests.
NODE_TEST_OPTIONS = $(shell node --no-webstorage -e '' >/dev/null 2>&1 && echo --no-webstorage)

test-budget:
	@rm -rf $(REPORTS)
	@mkdir -p $(REPORTS)
	@$(MAKE) --no-print-directory test-report-go
	@$(MAKE) --no-print-directory test-report-clients-go
	@$(MAKE) --no-print-directory test-report-clients-node
	@$(MAKE) --no-print-directory test-report-clients-python
	@$(MAKE) --no-print-directory test-report-clients-java
	@$(MAKE) --no-print-directory test-report-clients-php
	@$(MAKE) --no-print-directory test-report-clients-dotnet
	@$(MAKE) --no-print-directory test-report-collector
	@$(MAKE) --no-print-directory test-report-clients-t1
	$(SGCI) skip-budget --baseline $(SKIP_BASELINE) --platform $(SKIP_PLATFORM) \
		--report go=$(REPORTS)/go.json \
		--report clients-go=$(REPORTS)/clients-go.json \
		--report clients-node=$(REPORTS)/clients-node.xml \
		--report clients-python=$(REPORTS)/clients-python.xml \
		--report clients-java=$(JAVA_REPORTS) \
		--report clients-php=$(REPORTS)/clients-php.xml \
		--report clients-dotnet=$(REPORTS)/clients-dotnet.xml \
		--report collector=$(REPORTS)/collector.xml \
		--report clients-t1=$(REPORTS)/clients-t1.json

# The suite wrappers (each also runs alone). A Go suite's -json stream goes
# to its report only, a failed test's output with it.
test-report-go:
	@mkdir -p $(REPORTS)
	$(GO) test -race -count=1 -json ./... > $(REPORTS)/go.json

test-report-clients-go:
	@mkdir -p $(REPORTS)
	(cd clients/go && $(GO) test -race -count=1 -json ./...) > $(REPORTS)/clients-go.json

test-report-clients-node:
	@mkdir -p $(REPORTS)
	cd clients/node && npm ci --no-audit --no-fund && NODE_OPTIONS="$(NODE_TEST_OPTIONS)" npm test -- --reporter=default --reporter=junit --outputFile.junit="$(CURDIR)/$(REPORTS)/clients-node.xml"

test-report-clients-python:
	@mkdir -p $(REPORTS)
	cd clients/python && $(PYTHON) -m pytest -q -p no:cacheprovider --junitxml="$(CURDIR)/$(REPORTS)/clients-python.xml"

# The Java client's mvn verify with its own empty settings file (MAVEN_FLAGS
# adds flags); its report is this run's Surefire directory, JAVA_REPORTS.
MVN         ?= mvn
MAVEN_FLAGS ?=
JAVA_REPORTS := clients/java/target/surefire-reports

test-report-clients-java:
	rm -rf $(JAVA_REPORTS)
	cd clients/java && MAVEN_SKIP_RC=1 $(MVN) -B -s maven-settings.xml $(MAVEN_FLAGS) verify

# Composer gets an in-tree home and no COMPOSER_AUTH but PHP_COMPOSER_AUTH
# (read from the env, never printed), so it offers no credential of yours.
PHP      ?= php
COMPOSER ?= composer
COMPOSER_CACHE_DIR ?= $(if $(filter Darwin,$(shell uname -s)),$(HOME)/Library/Caches/composer,$(or $(XDG_CACHE_HOME),$(HOME)/.cache)/composer)
PHP_COMPOSER_AUTH ?=
# PHPUNIT_FLAGS adds flags to the suite's PHPUnit run.
PHPUNIT_FLAGS ?=
PHP_COMPOSER_INSTALL = COMPOSER_HOME="$(CURDIR)/clients/php/.composer" COMPOSER_CACHE_DIR="$(COMPOSER_CACHE_DIR)" COMPOSER_AUTH="$${PHP_COMPOSER_AUTH-}" $(COMPOSER) install --no-plugins --no-scripts --no-interaction --no-progress

# clients-php-install: the PHP client's test dependencies alone, which the
# suite and the T1 targets also install.
clients-php-install:
	cd clients/php && $(PHP_COMPOSER_INSTALL)

test-report-clients-php:
	@mkdir -p $(REPORTS)
	cd clients/php && $(PHP_COMPOSER_INSTALL)
	cd clients/php && $(PHP) vendor/bin/phpunit --no-progress --log-junit "$(CURDIR)/$(REPORTS)/clients-php.xml" $(PHPUNIT_FLAGS)

# The .NET client's build (every warning an error), then its tests' JUnit
# report. DOTNET_ENV: no telemetry or banner, and the output in English.
DOTNET     ?= $(or $(shell command -v dotnet 2>/dev/null),$(if $(DOTNET_ROOT),$(DOTNET_ROOT)/dotnet),$(HOME)/.dotnet/dotnet)
DOTNET_ENV  = DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 TESTINGPLATFORM_TELEMETRY_OPTOUT=1 DOTNET_CLI_UI_LANGUAGE=en

test-report-clients-dotnet:
	@mkdir -p $(REPORTS)
	rm -f $(REPORTS)/clients-dotnet.xml
	cd clients/dotnet && $(DOTNET_ENV) $(DOTNET) build -warnaserror
	cd clients/dotnet && $(DOTNET_ENV) $(DOTNET) test --no-build -- --report-xunit-junit --report-xunit-junit-filename clients-dotnet.xml --results-directory "$(CURDIR)/$(REPORTS)"

test-report-collector:
	@mkdir -p $(REPORTS)
	cd $(COLLECTOR_DIR) && npm ci --no-audit --no-fund && NODE_OPTIONS="$(NODE_TEST_OPTIONS)" npm test -- --reporter=default --reporter=junit --outputFile.junit="$(CURDIR)/$(REPORTS)/collector.xml"

test-report-clients-t1:
	@mkdir -p $(REPORTS)
	cd clients/go && $(GO) vet -tags t1 ./...
	cd clients/node && npm ci --no-audit --no-fund
	cd clients/php && $(PHP_COMPOSER_INSTALL)
	$(GO) test -tags clientst1 -race -count=1 -timeout 20m -json -run '^TestClients_T1$$' ./internal/app > $(REPORTS)/clients-t1.json

# The public disclosure scan (internal/disclosure) of what the next commit
# holds: any hit fails, masked. SCAN_ARGS adds flags, such as --base <rev>.
SCAN_ARGS ?=

scan:
	@$(SGCI) scan $(SCAN_ARGS)

# Every module the binary links on the release targets must hold only allowed
# licences: MIT, MIT-0, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC, PostgreSQL.
licenses:
	$(SGCI) licenses

# The licence check, then THIRD_PARTY_NOTICES at NOTICES (never committed):
# the licence and notice files of every linked module, Go and the collector.
NOTICES ?= bin/THIRD_PARTY_NOTICES

notices:
	$(SGCI) notices --out $(NOTICES)

# The compile-only checks of examples/ against the clients (go vet, py_compile
# and tsc). Needs Go, Python 3.10+ with requests, and Node 20+ with npm.
EXAMPLES_TSC := clients/node/node_modules/.bin/tsc

check-examples:
	cd examples/go && GOWORK=off $(GO) vet ./...
	$(PYTHON) -I -X pycache_prefix="$(CURDIR)/bin/pycache" -m py_compile examples/python/app.py
	$(PYTHON) -I examples/checks/python_api.py examples/python/app.py
	cd clients/node && npm ci --no-audit --no-fund
	$(EXAMPLES_TSC) -p examples/checks/tsconfig.node.json
	$(EXAMPLES_TSC) -p examples/checks/tsconfig.nextjs.json

# A full clone whose history has exactly one root commit, ROOT_COMMIT when
# it is given (a full commit id).
ROOT_COMMIT ?=

root-guard:
	$(SGCI) root-guard $(if $(ROOT_COMMIT),--root $(ROOT_COMMIT))

# Every commit of DCO_BASE..HEAD carries a Signed-off-by equal to its
# author. The default range is empty.
DCO_BASE ?= HEAD

dco:
	$(SGCI) dco --base $(DCO_BASE)

# The release gate: TAG (vX.Y.Z) is at HEAD, and the seventeen version
# declarations and compose.yml's image tag each equal its version.
TAG ?=

release-check:
	sh scripts/set-version.sh --check "$(TAG)"

# The release commit's version change: VERSION into the seventeen declarations,
# the compose tag, its .env.example line and the two npm lockfiles (needs npm).
set-version:
	sh scripts/set-version.sh "$(VERSION)"

# The slot collector/browser/previous: previous-pin prints previous.lock's pin,
# and fill-previous writes the pinned build from PREVIOUS_TARBALL, checked.
PREVIOUS_TARBALL ?=

previous-pin:
	@$(SGCI) fill-previous --print-pin

fill-previous:
	$(SGCI) fill-previous --version $(VERSION) $(if $(PREVIOUS_TARBALL),--tarball $(PREVIOUS_TARBALL))

# The collector release asset of VERSION, collector-X.Y.Z.js and its .sha384,
# in RELEASE_DIR, from collector/browser/dist (run make collector first).
RELEASE_DIR ?= bin/release

release-asset:
	$(SGCI) release-asset --version $(VERSION) --out $(RELEASE_DIR)

# The release's packages, in PACKAGES_DIR, built where no publish credential
# is: release.yml's binaries job hands them on. npm/ holds the two npm
# tarballs, python/ the sdist and the wheel, maven/ the Java client's files
# and nuget/ the .NET client's package (the two targets below). Each builds
# while the publish guards stand, which stop only an upload, a deploy or a
# plain dotnet pack; every publish job refuses to run while one stands.
PACKAGES_DIR ?= bin/packages

release-packages: collector
	rm -rf $(PACKAGES_DIR)
	mkdir -p $(PACKAGES_DIR)/npm $(PACKAGES_DIR)/python
	cd $(COLLECTOR_DIR) && npm pack --ignore-scripts --pack-destination "$(abspath $(PACKAGES_DIR))/npm"
	cd clients/node && npm ci --no-audit --no-fund && npm run build && npm pack --ignore-scripts --pack-destination "$(abspath $(PACKAGES_DIR))/npm"
	$(PYTHON) -m build --outdir $(PACKAGES_DIR)/python clients/python
	@$(MAKE) --no-print-directory release-packages-java release-packages-dotnet

# The Java client's jar, sources jar, javadoc jar and pom in PACKAGES_DIR/maven,
# named as Maven Central lays them out (signalgate-oss-X.Y.Z.jar, -sources.jar,
# -javadoc.jar and .pom, at the pom's version). CI ran its tests on the
# release commit, so this build skips them.
release-packages-java:
	rm -rf $(PACKAGES_DIR)/maven clients/java/target
	mkdir -p $(PACKAGES_DIR)/maven
	cd clients/java && MAVEN_SKIP_RC=1 $(MVN) -B -s maven-settings.xml $(MAVEN_FLAGS) -DskipTests package
	v=$$(sh scripts/set-version.sh --list | awk '$$1 == "clients/java/pom.xml" { print $$2 }') && \
		for f in .jar -sources.jar -javadoc.jar; do cp "clients/java/target/signalgate-oss-$$v$$f" $(PACKAGES_DIR)/maven/ || exit 1; done && \
		cp clients/java/pom.xml "$(PACKAGES_DIR)/maven/signalgate-oss-$$v.pom"

# The .NET client's package, SignalGate.Oss.X.Y.Z.nupkg, in PACKAGES_DIR/nuget.
# IsPackable=true packs even if a publish guard came back; make publish-guard
# would still stop the publish.
release-packages-dotnet:
	rm -rf $(PACKAGES_DIR)/nuget
	mkdir -p $(PACKAGES_DIR)/nuget
	cd clients/dotnet && $(DOTNET_ENV) $(DOTNET) pack src/SignalGate.Oss/SignalGate.Oss.csproj -c Release -p:IsPackable=true -o "$(abspath $(PACKAGES_DIR))/nuget"

# Fails while a package carries a publish guard; every publish job of the
# release starts with it, so nothing is published before they are removed.
publish-guard:
	$(SGCI) publish-guard

# actionlint at a pinned version (no shellcheck or pyflakes, so it reads the
# same everywhere), then internal/ci's house rules and release-config lint.
ACTIONLINT_VERSION ?= v1.7.12

lint-workflows:
	$(GO) run github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION) -shellcheck= -pyflakes=
	$(SGCI) lint-workflows

# golangci-lint v2 with .golangci.yml, run from the Go module proxy at a
# pinned version (the installed golangci-lint is not used). CI runs it.
GOLANGCI_LINT_VERSION ?= v2.5.0

lint:
	$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

# govulncheck of the module and of clients/go, blocking on any
# vulnerability that reaches the code; it queries vuln.go.dev. CI runs it.
GOVULNCHECK_VERSION ?= v1.5.0

vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	cd clients/go && $(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# CI's dependency audits: npm audit of the collector's and the Node client's
# runtime dependencies, blocking at high, and pip-audit of the Python client's.
AUDIT_DIR := bin/audit

audit:
	cd $(COLLECTOR_DIR) && npm ci --no-audit --no-fund && npm audit --omit=dev --audit-level=high
	cd clients/node && npm ci --no-audit --no-fund && npm audit --omit=dev --audit-level=high
	-cd $(COLLECTOR_DIR) && npm audit
	-cd clients/node && npm audit
	@mkdir -p $(AUDIT_DIR)
	$(PYTHON) -I -c 'import sys, tomllib; print("\n".join(tomllib.load(open(sys.argv[1], "rb"))["project"]["dependencies"]))' clients/python/pyproject.toml > $(AUDIT_DIR)/requirements.txt
	$(PYTHON) -m pip_audit --strict --progress-spinner off -r $(AUDIT_DIR)/requirements.txt

# The installed gitleaks (8.29 or later) with .gitleaks.toml over the history
# or GITLEAKS_RANGE (base..HEAD), naming each finding with its secret redacted.
GITLEAKS       ?= gitleaks
GITLEAKS_RANGE ?=

gitleaks:
	$(GITLEAKS) git --config .gitleaks.toml --redact --verbose --no-color --no-banner --exit-code 1 $(if $(GITLEAKS_RANGE),--log-opts="$(GITLEAKS_RANGE)") .

# The CI jobs' own steps (.github/workflows/ci.yml), which run here too.
# ci-fmt-vet: gofmt, the three vets, the workflow lints and go mod tidy.
ci-fmt-vet: fmt-check vet lint-workflows
	$(GO) mod tidy -diff

# ci-budget: the skip budget of the reports a job wrote, BUDGET_REPORTS
# (SUITE=PATH ...), on SKIP_PLATFORM.
BUDGET_REPORTS ?=

ci-budget:
	$(SGCI) skip-budget --baseline $(SKIP_BASELINE) --platform $(SKIP_PLATFORM) $(addprefix --report ,$(BUDGET_REPORTS))

# ci-openapi: the API document's lint (no Docker).
ci-openapi: lint-openapi

# ci-collector-typecheck: tsc over the collector's sources and its tests
# (after npm ci).
ci-collector-typecheck:
	cd $(COLLECTOR_DIR) && npx tsc --noEmit && npm run typecheck

# ci-clients-go: go vet and the tests of clients/go on the Go that runs
# make (CI runs it on Go 1.22 and on the current release).
ci-clients-go:
	cd clients/go && $(GO) vet ./...
	@$(MAKE) --no-print-directory test-report-clients-go

# ci-clients-node-build: tsc and the build of the Node client (after npm
# ci).
ci-clients-node-build:
	cd clients/node && npx tsc --noEmit && npm run build

# ci-clients-python-lint: ruff (check and format) and mypy (strict) of the
# Python client.
ci-clients-python-lint:
	cd clients/python && $(PYTHON) -m ruff check . && $(PYTHON) -m ruff format --check . && $(PYTHON) -m mypy

# ci-clients-python-sdist: the Python client's sdist ships no tests (it
# builds through PyPA build, which installs the build backend from PyPI).
SDIST_DIR := bin/sdist

ci-clients-python-sdist:
	rm -rf $(SDIST_DIR)
	$(PYTHON) -m build --sdist --outdir $(SDIST_DIR) clients/python
	@if tar -tzf $(SDIST_DIR)/*.tar.gz | grep -E '^[^/]+/tests(_t1)?/'; then echo "the sdist ships the tests"; exit 1; fi
	@echo "the sdist ships no tests"

# ci-clients-dotnet-format: the C# code style and whitespace dotnet format
# reads from .editorconfig, checked and left unchanged (the C# files alone).
ci-clients-dotnet-format:
	cd clients/dotnet && $(DOTNET_ENV) $(DOTNET) format --verify-no-changes

# The API document's lint, with no Node tool: kin-openapi's validation and
# internal/server/apitest's style rules, each proven on a broken copy.
lint-openapi:
	$(GO) test -count=1 -run '^TestOpenAPI_Lint' ./internal/server/apitest

# The check path's benchmarks, which gate nothing (no Docker): the engine,
# sgo1 open, /v1/check and uuid.NewV7. BENCHTIME=1x runs each once.
BENCHTIME ?= 1s
bench:
	$(GO) test -run '^$$' -bench . -benchmem -benchtime $(BENCHTIME) ./internal/engine ./internal/envelope ./internal/server/dataplane

GOFMT_PATHS := cmd internal migrations docs examples/go $(wildcard collector/browser/*.go)

fmt:
	gofmt -w $(GOFMT_PATHS)

fmt-check:
	@out=$$(gofmt -l $(GOFMT_PATHS)); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy:
	$(GO) mod tidy

# Rewrites internal/core/fields/testdata/fields.json, the field table's JSON
# export, after a change to the table.
fields-json:
	$(GO) test ./internal/core/fields -run TestFieldsJSON -count=1 -update

# Rewrites internal/core/collectorconfig/testdata/vectors.v1.json after a
# change to its builder, keeping its public keys (delete it for new ones).
config-vectors:
	$(GO) test ./internal/core/collectorconfig -run TestVectors -count=1 -update

# Rewrites testdata/contract/envelope/vectors.v1.json. With testdata/keys empty
# it draws a test key: then set envelope.TestOnlyKID and the scanner's key pin.
envelope-vectors:
	$(GO) test ./internal/envelope -run 'TestVectors$$' -count=1 -update

# Rewrites testdata/contract/envelope/collector.v1.json from the collector's
# suite (fresh keys each time). Needs the collector's npm dependencies.
collector-vectors:
	cd collector/browser && npm run vectors

clean:
	rm -f bin/signalgate
