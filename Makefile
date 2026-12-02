.PHONY: build test bench lint check generate

build:
	go build -o vagus ./cmd/vagus

test:
	go test -race ./...
	go -C pkg/endpoint test -race ./...
	go -C pkg/handoff test -race ./...
	node --test pkg/browser/web/client.test.mjs

bench:
	go test -run='^$$' -bench=. -benchmem ./pkg/relay
	go -C pkg/endpoint test -run='^$$' -bench=. -benchmem ./...

lint:
	golangci-lint run ./...
	cd pkg/endpoint && golangci-lint run ./...
	cd pkg/handoff && golangci-lint run ./...
	cd pkg/browser && GOOS=js GOARCH=wasm golangci-lint run ./...

check: test lint browser-example

# Regenerates msgp codecs with the msgp that mise.toml pins.
generate:
	go -C pkg/endpoint generate ./...

# A self-contained page for a WebTransport bidirectional stream echo backend.
BROWSER_OUT ?= build/browser
.PHONY: browser-example
browser-example:
	mkdir -p "$(abspath $(BROWSER_OUT))"
	cd pkg/browser && GOTOOLCHAIN=local tinygo build -target=wasm -no-debug -o "$(abspath $(BROWSER_OUT))/app.wasm" ./example
	cp pkg/browser/example/index.html pkg/browser/web/client.mjs "$$(tinygo env TINYGOROOT)/targets/wasm_exec.js" "$(abspath $(BROWSER_OUT))/"
