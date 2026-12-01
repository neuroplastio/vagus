# Browser integration (TinyGo Wasm, JavaScript, and TypeScript)

`pkg/browser` provides a lightweight WebTransport client for browser applications talking to a QUIC/WebTransport backend routed through `web-derp`. It ships two layers in one standalone module (`neuroplast.io/web-derp/pkg/browser`, zero third-party Go dependencies):

- **JavaScript / TypeScript bridge** (`pkg/browser/web/client.mjs` + `client.d.mts`): Wraps the browser's native `WebTransport` API with optional SHA-256 certificate pinning and `AbortSignal` handshake cancellation. Can be used directly from JS/TS or installed as the bridge for Go/TinyGo Wasm.
- **Go / TinyGo Wasm package** (`pkg/browser`, `//go:build js && wasm`): Exposes idiomatic `Dial`, `Session`, and `Stream` (`io.ReadWriteCloser` + `CloseWrite`) over the JS bridge.

## End-to-end architecture

The browser owns the QUIC and TLS 1.3 handshake to your backend's public route (`https://<route-id>.<domain>/...`). When using TinyGo or Go Wasm, `pkg/browser` calls `globalThis.webDerpDial` (installed by `web/client.mjs`) to construct the browser's `WebTransport` session and bridges `ReadableStream` / `WritableStream` into a Go `Stream`.

```mermaid
flowchart LR
    subgraph Browser["Browser (secure context: HTTPS or localhost)"]
        wasm["Go / TinyGo Wasm<br/>pkg/browser<br/>Dial, Session, Stream"]
        bridge["web/client.mjs<br/>install() -> webDerpDial<br/>dial(url, options)"]
        wt["Native WebTransport<br/>QUIC v1/v2 + TLS 1.3"]
    end

    subgraph Network["Relay & connector"]
        relay["web-derp relay<br/>reads Initial SNI"]
        conn["web-derp connect<br/>or pkg/endpoint"]
    end

    subgraph Backend["Backend service"]
        h3["HTTP/3 + WebTransport server<br/>terminates application TLS<br/>checks Origin & URL path"]
    end

    wasm -- "syscall/js" --> bridge
    bridge -- "new WebTransport" --> wt
    wt -- "UDP (QUIC)" --> relay
    conn -- "Outbound QUIC (web-derp/1)" --> relay
    conn -- "Local UDP" --> h3
```

### Package layout

| Path | Role |
| --- | --- |
| `pkg/browser/go.mod` | Standalone Go module (`neuroplast.io/web-derp/pkg/browser`, Go 1.27.4, stdlib only) |
| `pkg/browser/client_js.go` | `Dial`, `Session` (`OpenStream`, `Close`), promise observation, `AbortController` wiring |
| `pkg/browser/stream_js.go` | `Stream` (`Read`, `Write`, `CloseWrite`, `Close`) implementing `io.ReadWriteCloser` |
| `pkg/browser/web/client.mjs` | ESM bridge exporting `dial` and `install` (`globalThis.webDerpDial`) |
| `pkg/browser/web/client.d.mts` | TypeScript declarations for `client.mjs` |
| `pkg/browser/web/client.test.mjs` | Node built-in test suite (`node --test`) for the JS bridge |
| `pkg/browser/example/main.go` | Runnable TinyGo/Go Wasm echo client opening two streams on one session |
| `pkg/browser/example/index.html` | Minimal HTML loader wiring `wasm_exec.js`, `client.mjs`, and `app.wasm` |

## End-to-end local setup

This walkthrough connects all four pieces on one machine: a WebTransport backend, `web-derp relay` + `web-derp connect`, the TinyGo Wasm example built with `client.mjs`, and Chromium.

### Prerequisites

- **Toolchain:** `mise.toml` pins **Go 1.27.4**, **TinyGo 0.44.0**, **Node 22.23.3**, and **golangci-lint 2.15.0**:

  ```sh
  mise install
  mise exec -- make check build
  ```

- **Browser:** Chromium (or another browser with [WebTransport](https://www.w3.org/TR/webtransport/) support). Pages using `WebTransport` must run in a **secure context** (`https://` or `http://localhost`).
- **Backend:** A WebTransport server listening on a local UDP port (for example `127.0.0.1:4443`) that:
  - Serves an HTTP/3 WebTransport endpoint at a path such as `/echo`
  - Accepts bidirectional streams and echoes bytes through FIN (for the bundled example)
  - Allows the page's `Origin` header (for example `http://localhost:8000`)

### 1. Start the relay and connector

Bootstrap local relay credentials and start `relay` and `connect` pointing at your local WebTransport backend on UDP `127.0.0.1:4443`:

```sh
state="$(mktemp -d)/local"
id=$(./web-derp bootstrap -dir "$state")

./web-derp relay \
  -public 127.0.0.1:19452 \
  -control 127.0.0.1:19451 \
  -domain relay.test \
  -cert "$state/control.pem" \
  -key "$state/control.key" &
relay_pid=$!

./web-derp connect \
  -relay 127.0.0.1:19451 \
  -ca "$state/control.pem" \
  -identity "$state/endpoint.pem" \
  -backend 127.0.0.1:4443 &
endpoint_pid=$!

printf 'Backend WebTransport URL: https://%s.relay.test:19452/echo\n' "$id"
```

Wait for `admitted <route-id>` on stderr. (If your backend embeds `pkg/endpoint` directly instead of using the CLI sidecar, see [Go integration](go-integration.md).)

### 2. Prepare the backend certificate (PKI or pinning)

The browser authenticates the **backend's** TLS certificate end-to-end—never `control.pem`:

- **Browser PKI (production / public CA):** Give your backend a publicly trusted certificate for `<id>.<domain>` and leave `certificateHash` unset (`nil` in Go, omitted in JS/TS).
- **Certificate hash pinning (local dev / self-signed):** WebTransport supports pinning the SHA-256 digest of the backend's DER-encoded leaf certificate via `serverCertificateHashes`, subject to [W3C WebTransport certificate constraints](https://www.w3.org/TR/webtransport/#verify-a-certificate-hash):
  - Must use a supported key algorithm (such as **ECDSA P-256**; RSA keys are rejected by Chromium for `serverCertificateHashes`).
  - Validity period must be **at most 14 days**.
  - Must be valid for the current time.

Compute the 64-character hex SHA-256 digest of your backend leaf certificate:

```sh
openssl x509 -in /path/to/backend-cert.pem -outform DER | openssl dgst -sha256
```

Deliver certificate pins out of band over a trusted channel (such as device pairing).

### 3. Build and serve the TinyGo Wasm example

Build the self-contained example bundle (`app.wasm`, `index.html`, `client.mjs`, and TinyGo's `wasm_exec.js`) into `build/browser` and serve it on `http://localhost:8000`:

```sh
mise exec -- make browser-example
python3 -m http.server 8000 --bind 127.0.0.1 --directory build/browser
```

> **Note:** Your static file server must serve `.wasm` files with MIME type `application/wasm` so `WebAssembly.instantiateStreaming` succeeds. Python 3's `http.server` sets `application/wasm` automatically.

### 4. Open in Chromium and test

Launch Chromium with a host-resolver rule mapping `*.relay.test` to loopback:

```sh
chromium --host-resolver-rules="MAP *.relay.test 127.0.0.1" http://localhost:8000
```

1. Enter `https://<id>.relay.test:19452/echo` in **Backend URL**.
2. If using a short-lived self-signed backend certificate, paste its 64-hex-digit SHA-256 digest into **Certificate SHA-256**. Leave it blank for browser PKI.
3. Click **Test echo**.

The example Wasm app opens one WebTransport session, sends `"first stream"` and `"second stream"` over two separate bidirectional streams, half-closes each write side (`CloseWrite`), reads each reply in 4-byte chunks to `io.EOF`, and displays `Echo verified on both streams.`

## Using `pkg/browser` in a TinyGo (or Go) Wasm app

### 1. Add the standalone module

For a local checkout during development, add the module requirement and replacement in your consuming Go module, add `import "neuroplast.io/web-derp/pkg/browser"`, and run `go mod tidy`:

```sh
go mod edit -require=neuroplast.io/web-derp/pkg/browser@v0.0.0
go mod edit -replace=neuroplast.io/web-derp/pkg/browser=/absolute/path/to/web-derp/pkg/browser
```

`pkg/browser` has no third-party Go dependencies and builds with `//go:build js && wasm`.

### 2. Wire the HTML / JS loader

Copy `pkg/browser/web/client.mjs` and the matching `wasm_exec.js` into your static assets, and call `install()` **before** starting the Wasm module:

```html
<script src="./wasm_exec.js"></script>
<script type="module">
  import { install } from "./client.mjs";

  install(); // defines globalThis.webDerpDial before Go/TinyGo starts
  const go = new Go();
  const { instance } = await WebAssembly.instantiateStreaming(
    fetch("./app.wasm"),
    go.importObject,
  );
  await go.run(instance);
</script>
```

**Important boot-order and toolchain rules:**

- **Call `install()` before `go.run(instance)`:** `browser.Dial` looks up `globalThis.webDerpDial` and returns an error if `install()` was not called first.
- **Match `wasm_exec.js` to your compiler:**
  - **TinyGo (recommended for size):** Copy `$(tinygo env TINYGOROOT)/targets/wasm_exec.js` and build with:

    ```sh
    GOTOOLCHAIN=local tinygo build -target=wasm -no-debug -o dist/app.wasm ./cmd/web
    ```

    Setting `GOTOOLCHAIN=local` ensures TinyGo uses the local Go toolchain version without triggering an auto-download mismatch.
  - **Standard Go (`GOOS=js GOARCH=wasm`):** `pkg/browser` also builds with standard Go (larger binary), paired with `$(go env GOROOT)/lib/wasm/wasm_exec.js`:

    ```sh
    GOOS=js GOARCH=wasm go build -o dist/app.wasm ./cmd/web
    ```

  Never mix TinyGo's `wasm_exec.js` with a standard Go `.wasm` binary (or vice versa).

### 3. Call `browser.Dial` and use streams

```go
//go:build js && wasm

package main

import (
	"context"
	"io"
	"syscall/js"
	"time"

	"neuroplast.io/web-derp/pkg/browser"
)

func sendRequest(url string, pin *[32]byte, request []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session, err := browser.Dial(ctx, url, pin)
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()

	stream, err := session.OpenStream()
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.Close() }()

	if _, err := stream.Write(request); err != nil {
		return nil, err
	}
	if err := stream.CloseWrite(); err != nil {
		return nil, err
	}
	return io.ReadAll(stream)
}

func attachButton(btn js.Value, url string, pin *[32]byte) {
	btn.Call("addEventListener", "click", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		// Always spawn a goroutine from JS callbacks so the event loop can settle Promises.
		go func() {
			_, _ = sendRequest(url, pin, []byte("hello"))
		}()
		return nil
	}))
}
```

> **Event-loop requirement:** Never block directly inside a `js.FuncOf` callback on `browser.Dial`, `OpenStream`, `Read`, `Write`, `CloseWrite`, or `Close`. Each of these awaits a JavaScript `Promise`, which can only settle after the JS callback returns to the browser's event loop. Spawn a `go func() { ... }()` inside DOM event listeners (as shown in [`pkg/browser/example/main.go`](../pkg/browser/example/main.go)).

### Go API reference (`pkg/browser`)

```go
package browser // import "neuroplast.io/web-derp/pkg/browser"

func Dial(ctx context.Context, url string, certificateHashes [][32]byte) (*Session, error)
func DialAdmitted(ctx context.Context, url string, certificateHashes [][32]byte, admissionURL string) (*Session, error)
func FetchDetails(ctx context.Context, admissionURL, routeID string) ([]byte, error)

type Session struct { /* unexported fields */ }
func (s *Session) OpenStream() (*Stream, error)
func (s *Session) Close() error
func (s *Session) Done() <-chan struct{}

type Stream struct { /* unexported fields */ }
func (s *Stream) Read(b []byte) (int, error)
func (s *Stream) Write(b []byte) (int, error)
func (s *Stream) CloseWrite() error
func (s *Stream) Close() error
```

Behavioral details:

- **`Dial(ctx, url, certificateHashes)` / `DialAdmitted(ctx, url, certificateHashes, admissionURL)`:**
  - Bounds the WebTransport handshake (and admission request/challenge, when used) with `ctx` via a JS `AbortController`. If `ctx` cancels right as `session.ready` resolves, `Dial` closes the session before returning `ctx.Err()`.
  - No `certificateHashes` uses standard browser PKI; otherwise the DER leaf's SHA-256 digest must be one of them, so a backend can rotate its certificate while a browser holds the old and new pins.
  - `DialAdmitted` requests a fresh single-use ticket from `admissionURL` before dialing (see [Browser route admission](admission.md)).
- **`Session`:**
  - Multiplexes client-opened bidirectional streams via `OpenStream()`.
  - `Done()` is closed when the session ends, closed by either side or lost.
- **`FetchDetails(ctx, admissionURL, routeID)`:** reads the details the endpoint last published at that relay (`Endpoint.Publish`), or `ErrNoDetails`. They are opaque bytes the endpoint sent: verify them before trusting them.
  - `Close()` closes the underlying `WebTransport` session, terminates all open streams, and interrupts pending stream I/O. Repeated calls are safe.
- **`Stream`:**
  - Implements `io.ReadWriteCloser`; concurrent `Read` and `Write` calls progress independently.
  - `Read` retains leftover bytes when a browser chunk is larger than `b` and returns `io.EOF` when the peer closes its write side.
  - `Write` copies `b` into a fresh `Uint8Array` before handing it to JS and waits for browser backpressure (`writer.write`).
  - `CloseWrite()` calls `writer.close()`, sending FIN after queued writes while leaving the read half open for replies.
  - `Close()` is idempotent (`sync.Once`) and calls `reader.cancel()` and `writer.abort()`, discarding unread input and aborting outstanding writes. Call `CloseWrite()` first when the backend expects a clean end-of-stream.

## Using the JavaScript and TypeScript bridge directly

If your frontend is plain JavaScript or TypeScript (no Wasm needed), copy `pkg/browser/web/client.mjs`—and `pkg/browser/web/client.d.mts` for TypeScript—into your app and import `dial` directly. No npm package or global `install()` call is required.

### TypeScript API (`client.d.mts`)

```ts
export type AdmissionOptions = {
  admissionURL?: string;
  getChallenge?: (endpoint: string, signal?: AbortSignal) => Promise<string>;
};

export function dial(url: string, options?: AdmissionOptions & {
  certificateHashes?: Uint8Array<ArrayBuffer>[];
  signal?: AbortSignal;
}): Promise<WebTransport>;

export function install(options?: AdmissionOptions): void;
```

### TypeScript / JavaScript example

```ts
import { dial } from "./client.mjs";

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error("expected 64 hex characters for SHA-256 digest");
  }
  const out = new Uint8Array(new ArrayBuffer(32));
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const controller = new AbortController();
const timer = setTimeout(() => controller.abort(), 10_000);

const session = await dial("https://<route-id>.relay.example.com/echo", {
  certificateHashes: [hexToBytes("<64-hex-char-sha256>")], // omit for browser PKI
  signal: controller.signal,
});
clearTimeout(timer);

try {
  const stream = await session.createBidirectionalStream();
  const writer = stream.writable.getWriter();
  const reader = stream.readable.getReader();

  await writer.write(new TextEncoder().encode("hello"));
  await writer.close(); // half-close (FIN)

  const chunks: Uint8Array[] = [];
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  console.log("Reply:", new TextDecoder().decode(concatBytes(chunks)));
} finally {
  session.close();
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}
```

### Using `client.mjs` with bundlers (Vite, esbuild, Webpack)

- **JS/TS only:** Import `{ dial }` from `client.mjs` normally; standard ESM tree-shaking works out of the box.
- **Bundler + TinyGo Wasm:** Call `install()` from your entry module before loading/running the Wasm module, and serve both `wasm_exec.js` and `app.wasm` as static assets (ensuring `wasm_exec.js` comes from the same TinyGo/Go version that built `app.wasm`).

### Testing the JS bridge

The bridge unit tests run directly on Node's built-in test runner with no npm dependencies:

```sh
node --test pkg/browser/web/client.test.mjs
```

## Troubleshooting

- **`browser: call install() from web/client.mjs before starting Wasm`:** Ensure `install()` runs before `go.run(instance)` (and before any Wasm code calls `browser.Dial`).
- **Wasm hangs forever on click / submit:** `browser.Dial` or a `Stream` method was called synchronously inside a `js.FuncOf` handler instead of inside `go func() { ... }()`.
- **`WebAssembly.instantiateStreaming` fails with MIME type error:** Configure your dev server or CDN to serve `.wasm` with `Content-Type: application/wasm`.
- **`Go is not defined` or runtime syscall errors on startup:** `wasm_exec.js` is missing or came from a different Go/TinyGo version than the one that compiled `app.wasm`.
- **WebTransport handshake fails with certificate error when pinning:** Verify that the backend certificate uses an ECDSA key (not RSA), has a validity period of **14 days or less**, and that the 32-byte digest matches `openssl x509 -in cert.pem -outform DER | openssl dgst -sha256`.
- **WebTransport handshake rejected by backend:** Check that the backend WebTransport handler matches the exact URL path (e.g. `/echo`) and allows the browser page's `Origin` header (e.g. `http://localhost:8000`).
- **`WebTransport is not defined`:** Open the page in a secure context (`https://` or `http://localhost`) in a browser with WebTransport support.
