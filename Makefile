.PHONY: build test test-integration test-race lint vet fmt pre-commit docker ko run clean tidy check-go patch minor major vendor-bootstrap

MODULE  := github.com/IUCLabs/autosre
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.0.0-dev")

GO_VERSION_REQUIRED := 1.25
GO_VERSION_ACTUAL := $(shell go version | sed 's/go version go\([0-9]*\.[0-9]*\).*/\1/')

check-go:
	@if [ "$$(printf '%s\n%s' "$(GO_VERSION_REQUIRED)" "$(GO_VERSION_ACTUAL)" | sort -V | head -1)" != "$(GO_VERSION_REQUIRED)" ]; then \
		echo "ERROR: Go >= $(GO_VERSION_REQUIRED) required, found $(GO_VERSION_ACTUAL)"; exit 1; \
	fi

build: check-go tidy
	go build -ldflags="-s -w -X main.version=$(VERSION)" -o bin/autosre ./cmd/autosre

# Unit tests only; container-backed integration tests skip under -short.
test: check-go
	go test -short -count=1 ./...

# Also runs the Postgres integration tests (needs Docker); CI's go test runs these.
test-integration: check-go
	go test -count=1 ./...

test-race: check-go
	go test -short -race -count=1 ./...

# CI runs golangci-lint via IUCLabs/workflows go-ci; locally it is used if installed.
lint: vet
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else echo "golangci-lint not installed; ran go vet only"; fi

vet: check-go
	go vet ./...

fmt: check-go
	gofmt -w .

pre-commit:
	pre-commit run --all-files

docker:
	docker build --build-arg VERSION=$(VERSION) -t autosre:$(VERSION) .

# Same ko build as the release image, loaded into the local Docker daemon.
ko:
	VERSION=$(VERSION) KO_DOCKER_REPO=ko.local GOTOOLCHAIN=auto go run github.com/google/ko@v0.19.1 build --bare ./cmd/autosre

run: build
	./bin/autosre serve

clean:
	rm -rf bin/

BOOTSTRAP_VERSION := 5.3.9
BOOTSTRAP_SHA256  := 06bdf78289c3c12ea99d40df84eedf6278c724c73eebf38f11f3a65b44ec8c94
NPM_REGISTRY_URL  := $(patsubst %/,%,$(or $(strip $(NPM_REGISTRY)),$(strip $(npm_config_registry)),$(strip $(NPM_CONFIG_REGISTRY)),https://registry.npmjs.org))
BOOTSTRAP_URL     ?= $(NPM_REGISTRY_URL)/bootstrap/-/bootstrap-$(BOOTSTRAP_VERSION).tgz
BOOTSTRAP_TGZ     := bin/bootstrap-$(BOOTSTRAP_VERSION).tgz
WIKI_VENDOR       := internal/wiki/static/vendor

# Refreshes the wiki's vendored Bootstrap CSS and JS bundle from the pinned npm tarball.
# The bundle embeds Popper, whose licence is not in Bootstrap's tarball: $(WIKI_VENDOR)/popper-LICENSE is
# committed as package/LICENSE.md of @popperjs/core 2.11.8 (Bootstrap 5.3.9's ^2.11.8 dependency), from
# https://registry.npmjs.org/@popperjs/core/-/core-2.11.8.tgz (sha256 8e09bdfa912035668e62cea61321bce27cbd011b85672055db25d271bd63af49).
vendor-bootstrap:
	@mkdir -p bin/bootstrap $(WIKI_VENDOR)
	curl -fsSL -o $(BOOTSTRAP_TGZ) $(BOOTSTRAP_URL)
	echo "$(BOOTSTRAP_SHA256)  $(BOOTSTRAP_TGZ)" | sha256sum -c -
	tar -xzf $(BOOTSTRAP_TGZ) -C bin/bootstrap package/dist/css/bootstrap.min.css package/dist/js/bootstrap.bundle.min.js package/LICENSE
	rm -f $(WIKI_VENDOR)/bootstrap-*.min.css $(WIKI_VENDOR)/bootstrap-*.bundle.min.js
	install -m 0644 bin/bootstrap/package/dist/css/bootstrap.min.css $(WIKI_VENDOR)/bootstrap-$(BOOTSTRAP_VERSION).min.css
	install -m 0644 bin/bootstrap/package/dist/js/bootstrap.bundle.min.js $(WIKI_VENDOR)/bootstrap-$(BOOTSTRAP_VERSION).bundle.min.js
	install -m 0644 bin/bootstrap/package/LICENSE $(WIKI_VENDOR)/bootstrap-LICENSE

tidy:
	go mod tidy

DEFAULT_BRANCH ?= main

# Publish the release with generated notes, then push the tag; the release
# workflow only pushes the image, so the release is not drafted.
patch minor major:
	@git fetch --quiet --tags origin $(DEFAULT_BRANCH)
	@test "$$(git branch --show-current)" = "$(DEFAULT_BRANCH)" || { echo "ERROR: not on $(DEFAULT_BRANCH)"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "ERROR: working tree not clean"; exit 1; }
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/$(DEFAULT_BRANCH))" || { echo "ERROR: HEAD is not origin/$(DEFAULT_BRANCH)"; exit 1; }
	@LATEST=$$(git tag --list 'v*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$$' | head -1); \
	NEW=$$(echo "$${LATEST:-v0.0.0}" | sed 's/^v//' | awk -F. -v b=$@ '{ \
		if (b == "major") print "v" ($$1+1) ".0.0"; \
		else if (b == "minor") print "v" $$1 "." ($$2+1) ".0"; \
		else print "v" $$1 "." $$2 "." ($$3+1) }'); \
	SHA=$$(git rev-parse HEAD); \
	gh release create "$$NEW" --target "$$SHA" --generate-notes --title "$$NEW" || exit 1; \
	git push origin "$$SHA:refs/tags/$$NEW" || { gh release delete "$$NEW" --yes; exit 1; }
