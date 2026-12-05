.PHONY: build dist release test bench lint check generate

# The vagus binary is an end product, named by date (gov P-5): YY.MM.DD for a
# stable release, which is the tag's own name, and YY.MM.DD-dev.<sha7> (the
# commit's date in UTC) for a build of main. The full commit is its identity.
# A local build is named after its short commit (+dirty) and is on no
# channel. The Go modules are tagged apart, vX.Y.Z and pkg/<x>/vX.Y.Z, and
# those tags build nothing.
SHORT    := $(shell git rev-parse --short=7 HEAD 2>/dev/null)
COMMIT   ?= $(shell git rev-parse HEAD 2>/dev/null)
MODIFIED ?= $(if $(shell git status --porcelain 2>/dev/null),true,)
RELEASE  ?=
CHANNEL  ?= $(if $(RELEASE),stable,dev)
DIST_VERSION = $(or $(RELEASE),$(shell TZ=UTC git show -s --date=format-local:%y.%m.%d --format=%cd HEAD)-$(CHANNEL).$(SHORT))
LDFLAGS := -X main.commit=$(COMMIT) -X main.modified=$(MODIFIED)
DIST_LDFLAGS = -s -w -X main.commit=$(COMMIT) -X main.version=$(DIST_VERSION) -X main.channel=$(CHANNEL)
DIST_PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

build:
	go build -ldflags '$(LDFLAGS)' -o vagus ./cmd/vagus

# The release archives, dist/vagus_<os>_<arch>.tar.gz, each holding one static
# binary (build/<os>/<arch>/vagus), as the workflows publish them. Refuses a
# modified tree, whose build would claim a commit it does not contain, and a
# RELEASE that is not a tag at HEAD.
dist:
	@test -z "$(MODIFIED)" || { echo "make dist: the tree has uncommitted changes" >&2; exit 1; }
	@test -z "$(RELEASE)" || test "$$(git rev-parse -q --verify 'refs/tags/$(RELEASE)^{commit}')" = "$(COMMIT)" || \
		{ echo "make dist: RELEASE=$(RELEASE) is not a tag at HEAD" >&2; exit 1; }
	rm -rf dist build/linux build/darwin
	mkdir -p dist
	@set -e; mtime="@$$(git show -s --format=%ct HEAD)"; for p in $(DIST_PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "dist/vagus_$${os}_$${arch}.tar.gz"; \
		mkdir -p build/$$os/$$arch; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags '$(DIST_LDFLAGS)' \
			-o build/$$os/$$arch/vagus ./cmd/vagus; \
		tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="$$mtime" \
			-C build/$$os/$$arch -czf dist/vagus_$${os}_$${arch}.tar.gz vagus; \
	done

# Cut a release: tag HEAD with today's date in UTC, YY.MM.DD, and push the
# tag. release.yml builds it, publishes it to the stable channel and makes the
# GitHub release and the image. HEAD must be clean, on origin/main, and not a
# release already; a day has at most one release.
release:
	@test -z "$(MODIFIED)" || { echo "make release: the tree has uncommitted changes" >&2; exit 1; }
	@git fetch -q --tags origin
	@git merge-base --is-ancestor HEAD origin/main || { echo "make release: HEAD is not on origin/main" >&2; exit 1; }
	@other=$$(git tag --points-at HEAD --list '[0-9][0-9].[0-9][0-9].[0-9][0-9]'); \
	test -z "$$other" || { echo "make release: $(SHORT) is already released as $$other" >&2; exit 1; }
	@set -e; tag=$$(date -u +%y.%m.%d); \
	if git ls-remote --exit-code --tags origin "refs/tags/$$tag" >/dev/null; then \
		echo "make release: $$tag is already released; a day has one release" >&2; exit 1; \
	fi; \
	git tag -a "$$tag" -m "vagus $$tag"; \
	git push origin "refs/tags/$$tag"; \
	echo "vagus $$tag is $(SHORT); the release workflow takes it from here"

test:
	go test -race ./...
	go -C pkg/connector test -race ./...
	go -C pkg/handoff test -race ./...
	go -C pkg/admit test -race ./...
	go -C pkg/pin test -race ./...
	cd pkg/pin && GOTOOLCHAIN=local tinygo test .
	go -C pkg/noise test -race ./...
	cd pkg/noise && GOTOOLCHAIN=local tinygo test .
	go -C pkg/session test -race ./...
	cd pkg/session && GOTOOLCHAIN=local tinygo test .
	go -C examples/chat vet ./...
	node --test pkg/browser/web/client.test.mjs

bench:
	go test -run='^$$' -bench=. -benchmem ./pkg/relay
	go -C pkg/connector test -run='^$$' -bench=. -benchmem ./...
	go -C pkg/noise test -run='^$$' -bench=. -benchmem ./...
	go -C pkg/session test -run='^$$' -bench=. -benchmem ./...

lint:
	golangci-lint run ./...
	cd pkg/connector && golangci-lint run ./...
	cd pkg/handoff && golangci-lint run ./...
	cd pkg/admit && golangci-lint run ./...
	cd pkg/pin && golangci-lint run ./...
	cd pkg/noise && golangci-lint run ./...
	cd pkg/session && golangci-lint run ./...
	cd examples/chat && golangci-lint run ./...
	cd pkg/browser && GOOS=js GOARCH=wasm golangci-lint run ./...

check: test lint browser-example

# Regenerates msgp codecs with the msgp that mise.toml pins.
generate:
	go -C pkg/connector generate ./...
	go -C pkg/pin generate ./...
	go -C pkg/session generate ./...

# A self-contained page for a WebTransport bidirectional stream echo backend.
BROWSER_OUT ?= build/browser
.PHONY: browser-example
browser-example:
	mkdir -p "$(abspath $(BROWSER_OUT))"
	cd pkg/browser && GOTOOLCHAIN=local tinygo build -target=wasm -no-debug -o "$(abspath $(BROWSER_OUT))/app.wasm" ./example
	cp pkg/browser/example/index.html pkg/browser/web/client.mjs "$$(tinygo env TINYGOROOT)/targets/wasm_exec.js" "$(abspath $(BROWSER_OUT))/"
