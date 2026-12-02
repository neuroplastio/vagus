---
group: Guides
order: 10
nav: Browser client
description: Connect browsers over WebTransport using JavaScript, TypeScript, or TinyGo Wasm with route-ID certificate pinning
---

# Browser client

The browser client opens WebTransport sessions to a service behind a vagus relay and pins the service's leaf certificate to its route ID so the relay cannot impersonate the service. It ships in two layers:

- **`pkg/browser/web/client.mjs`** (with `client.d.mts` for TypeScript): a zero-dependency ES module wrapping `WebTransport`. Use it directly from JavaScript or TypeScript, or load it as the bridge for a Wasm module.
- **`pkg/browser`** (module `neuroplast.io/vagus/pkg/browser`, build tag `//go:build js && wasm`): provides `Dial`, `Session`, and `Stream` (`io.ReadWriteCloser` with `CloseWrite`) for TinyGo or Go Wasm. It depends only on `pkg/pin` and `msgp`.

```mermaid
flowchart LR
    subgraph Browser["Browser (HTTPS or localhost)"]
        wasm["TinyGo / Go Wasm<br/>pkg/browser"]
        bridge["web/client.mjs<br/>dial, statement"]
        wt["WebTransport<br/>pinned to route ID"]
    end
    relay["vagus relay<br/>serves statements,<br/>forwards QUIC"]
    service["QUIC service<br/>presents pinned leaf"]

    wasm -- "syscall/js" --> bridge
    bridge -- "GET /v1/statements/&lt;route-id&gt;" --> relay
    bridge --> wt
    wt -- "QUIC through relay" --> relay
    relay -. "datagrams, untouched" .-> service
```

## Pinning

A service behind vagus presents short-lived leaf certificates signed by its identity key and publishes a statement listing their hashes (see [Certificate pinning](security.md#certificate-pinning)). `dial` selects the first pinning source provided in its options:

1. **`certificateHashes`:** SHA-256 digests the page already trusts.
2. **`statement`:** Raw statement bytes delivered through an out-of-band channel (the application's own server, an invitation, or a QR code), verified against the route ID in the URL.
3. **`relayURL`:** Fetches the statement from the relay's HTTPS origin and verifies it against the route ID.

If none of these options is provided, `dial` refuses unless `trustRelayOperator: true` is set. Setting `trustRelayOperator: true` uses browser Web PKI instead of pinning, which trusts the relay operator (who controls DNS for the relay domain and can obtain CA certificates under it).

Refusals reject with a `VagusError` whose `code` identifies the cause:

| `code` | Meaning |
| --- | --- |
| `no-statement` | The relay holds no statement for the route, or no pinning source and no `trustRelayOperator` were supplied |
| `wrong-route` | The statement was not signed by the key matching the route ID |
| `no-valid-leaf` | No certificate listed in the statement is valid now (a client offline for two weeks needs a fresh statement) |
| `malformed` | The bytes are not a valid statement |
| `no-webtransport` | The browser does not implement `WebTransport` |
| `no-hash-pinning` | The browser's `WebTransport` ignores `serverCertificateHashes`, which would silently fall back to Web PKI |
| `no-ed25519` | The browser's WebCrypto API does not support Ed25519 (JavaScript verification path only) |

In TinyGo and Go Wasm, `pkg/browser` verifies statements in Go using `pkg/pin` and passes only verified hashes to `client.mjs`. It returns `pin.ErrWrongRoute`, `pin.ErrNoValidLeaf`, `browser.ErrNoStatement`, `browser.ErrNoWebTransport`, and `browser.ErrNoHashPinning`. Both the Go and JavaScript verifiers pass the same shared test vectors (`pkg/pin/testdata/vectors.json`).

**Hash-pinning probe:** Browsers silently ignore unrecognized WebIDL dictionary fields, so a browser with `WebTransport` but without `serverCertificateHashes` (such as Firefox 114 to 124, including ESR 115) would silently dial with Web PKI. Before the first pinned dial per page, `dial` probes whether `WebTransport` reads `serverCertificateHashes` and refuses with `no-hash-pinning` if not. On supported browsers, the probe opens no connection. On unsupported browsers, it briefly constructs and closes a session to `hash-pinning-probe.invalid`, which may emit a CSP violation report under strict `connect-src` rules. Expect this report from older browsers and do not allowlist that hostname.

**Minimum browser versions:**

| Verification path | Chrome / Edge | Firefox | Safari | Requirements |
| --- | --- | --- | --- | --- |
| JavaScript (`client.mjs`) | 137 | 129 | 26.4 | Pinned WebTransport and WebCrypto Ed25519 |
| TinyGo (`pkg/browser`) | 100 | 125 | 26.4 | Pinned WebTransport only |

**Content Security Policy:** Pages with a CSP must allow the relay's HTTPS origin, the service WebTransport origins, and `'unsafe-webtransport-hashes'` in `connect-src`.

**Page origin trust:** Statement verification runs inside page JavaScript or Wasm. Serve the page from an origin you trust.

## JavaScript and TypeScript

Copy `pkg/browser/web/client.mjs` (and `client.d.mts` for TypeScript) into your project. It has no external dependencies.

```ts
import { dial, VagusError } from "./client.mjs";

const controller = new AbortController();
setTimeout(() => controller.abort(), 10_000);
try {
  const session = await dial("https://<route-id>.relay.example.com/echo", {
    relayURL: "https://control.relay.example.com",
    signal: controller.signal,
  });
  const stream = await session.createBidirectionalStream();
  const writer = stream.writable.getWriter();
  await writer.write(new TextEncoder().encode("hello"));
  await writer.close();
  // read stream.readable until done, then session.close()
} catch (e) {
  if (e instanceof VagusError) console.log("refused:", e.code);
  else throw e;
}
```

To inspect the application's signed data before opening WebTransport without fetching the statement twice:

```ts
import { dial, statement } from "./client.mjs";

const st = await statement("https://control.relay.example.com", routeID);
checkMyData(st.data); // your own signed bytes, at most 2 KiB
const session = await dial(url, { statement: st.bytes });
```

### API (`client.d.mts`)

```ts
export type RefusalCode =
  | "no-statement" | "wrong-route" | "no-valid-leaf" | "malformed"
  | "no-webtransport" | "no-hash-pinning" | "no-ed25519";
export class VagusError extends Error { code: RefusalCode }
export type Statement = {
  bytes: Uint8Array; key: Uint8Array; data: Uint8Array;
  leaves: { sha256: Uint8Array; notBefore: Date; notAfter: Date }[];
};
export type DialOptions = {
  relayURL?: string;             // the relay's HTTPS origin
  admission?: boolean;           // ask relayURL for a ticket first
  getChallenge?: (route: string, signal?: AbortSignal) => Promise<string>;
  statement?: Uint8Array;        // the route's statement, checked here
  certificateHashes?: Uint8Array[]; // digests the page already trusts
  trustRelayOperator?: boolean;  // browser PKI when there is no pin
  signal?: AbortSignal;
  now?: Date;
};
export function dial(url: string, options?: DialOptions): Promise<WebTransport>;
export function fetchStatement(relayURL: string, id: string, options?: { signal?: AbortSignal }): Promise<Uint8Array | null>;
export function statement(relayURL: string, id: string, options?: { signal?: AbortSignal; now?: Date }): Promise<Statement>;
export function verifyStatement(bytes: Uint8Array, id: string, now?: Date): Promise<Statement>;
export function routeID(key: Uint8Array): Promise<string>;
export function install(options?: Omit<DialOptions, "signal" | "statement" | "certificateHashes" | "now">): void;
```

- **`dial(url, options)`:** Connects to `https://<route-id>.<domain>/...`. Pinned sessions disable connection pooling (`allowPooling: false`). `signal` bounds the statement fetch, admission request, challenge callback, and handshake. Aborting after the session connects closes it.
- **`admission`:** For relays configured with `-allow-origins`, requests a single-use ticket from `relayURL` and dials `<ticket>.<route-id>.<domain>`. See [Browser admission](admission.md).
- **`fetchStatement` / `statement` / `verifyStatement`:** `fetchStatement` returns raw statement bytes or `null`. `statement` fetches and verifies them. `verifyStatement` verifies bytes you already hold.

## TinyGo and Go Wasm

Add the module:

```sh
go get neuroplast.io/vagus/pkg/browser@latest
```

Load `client.mjs` and call `install()` before running the Wasm module:

```html
<script src="./wasm_exec.js"></script>
<script type="module">
  import { install } from "./client.mjs";
  install(); // defines vagusDial and vagusFetchStatement
  const go = new Go();
  const { instance } = await WebAssembly.instantiateStreaming(fetch("./app.wasm"), go.importObject);
  await go.run(instance);
</script>
```

Options passed to `install` (`relayURL`, `admission`, `getChallenge`, `trustRelayOperator`) act as defaults for every `browser.Dial` call and are overridden by options passed in Go.

```go
session, err := browser.Dial(ctx, "https://"+routeID+".relay.example.com/echo", browser.Options{
	RelayURL: "https://control.relay.example.com",
})
if err != nil {
	return err // pin.ErrWrongRoute, pin.ErrNoValidLeaf, browser.ErrNoStatement, ...
}
defer session.Close()
stream, err := session.OpenStream()
```

### API (`pkg/browser`)

```go
type Options struct {
	RelayURL           string     // the relay's HTTPS origin
	Admission          bool       // ask RelayURL for a ticket first
	Statement          []byte     // the route's statement, checked with pin.Verify
	CertificateHashes  [][32]byte // digests the page already trusts
	TrustRelayOperator bool       // browser PKI when there is no pin
	Now                time.Time  // zero means now
}
var ErrNoStatement, ErrNoWebTransport, ErrNoHashPinning error

func Dial(ctx context.Context, url string, opts Options) (*Session, error)
func FetchStatement(ctx context.Context, relayURL, routeID string) ([]byte, error)

func (s *Session) OpenStream() (*Stream, error)
func (s *Session) Done() <-chan struct{}
func (s *Session) Close() error

func (s *Stream) Read(b []byte) (int, error)
func (s *Stream) Write(b []byte) (int, error)
func (s *Stream) CloseWrite() error
func (s *Stream) Close() error
```

- **`Dial`:** Pins according to the [Pinning](#pinning) rules and verifies statements in Go. `ctx` bounds the statement fetch and handshake. If `ctx` cancels as the session becomes ready, `Dial` closes the session before returning.
- **`FetchStatement`:** Returns raw statement bytes or `ErrNoStatement`. Verify the bytes with `pin.Verify` to inspect `Data`, then pass the raw bytes to `Options.Statement`.
- **`Stream`:** `Read` buffers excess bytes when a browser chunk exceeds `len(b)` and returns `io.EOF` when the peer closes its write side. `Write` awaits browser backpressure. `CloseWrite` sends FIN while leaving reads open. `Close` is idempotent and discards unread input.
- **Event loop rule:** Never call `pkg/browser` methods synchronously inside a `js.FuncOf` callback. Each call awaits a JavaScript promise that cannot settle until the callback returns. Launch a goroutine instead, as in [the browser example](../pkg/browser/example/main.go).

Build with TinyGo using TinyGo's matching `wasm_exec.js`:

```sh
cp "$(tinygo env TINYGOROOT)/targets/wasm_exec.js" dist/
GOTOOLCHAIN=local tinygo build -target=wasm -no-debug -o dist/app.wasm ./cmd/web
```

Standard Go (`GOOS=js GOARCH=wasm`) works with `$(go env GOROOT)/lib/wasm/wasm_exec.js`. Do not mix `wasm_exec.js` between Go and TinyGo toolchains. In-Wasm statement verification adds about 290 KB uncompressed (110 KB gzipped) to a TinyGo binary across `msgp`, `crypto/ed25519`, and the standard library's SHA-2 FIPS 140 module. To avoid that size cost, verify statements in `client.mjs` and pass `CertificateHashes` into Wasm.

## Local test

The [chat example](../examples/chat) bundles a WebTransport service, an embedded connector, and a browser page with pinning in one binary.

To test `pkg/browser`'s echo page against your own WebTransport echo service on `127.0.0.1:4443`:

```sh
state="$(mktemp -d)/local"
id=$(./vagus bootstrap -dir "$state")
./vagus relay -public 127.0.0.1:19452 -control 127.0.0.1:19451 \
  -https 127.0.0.1:19453 -domain relay.test \
  -cert "$state/control.pem" -key "$state/control.key" &
./vagus connect -relay localhost:19451 -ca "$state/control.pem" \
  -identity "$state/endpoint.pem" -backend 127.0.0.1:4443 \
  -leaf-dir "$state/leaves" &
mise exec -- make browser-example
python3 -m http.server 8000 --bind 127.0.0.1 --directory build/browser
```

Configure your service to present `$state/leaves/cert.pem` and `$state/leaves/key.pem`. Because the local relay certificate is self-signed, pass its SPKI hash and a host resolver rule to Chromium:

```sh
spki=$(openssl x509 -in "$state/control.pem" -pubkey -noout |
  openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
chromium --user-data-dir="$(mktemp -d)" \
  --ignore-certificate-errors-spki-list="$spki" \
  --host-resolver-rules="MAP *.relay.test 127.0.0.1" http://localhost:8000
```

Enter `https://<id>.relay.test:19452/echo` and relay URL `https://localhost:19453`, then click **Test echo**. The page opens one WebTransport session, echoes two streams, and displays `Echo verified on both streams.`

## Troubleshooting

- **`call install() from web/client.mjs before starting Wasm`:** Call `install()` before `go.run(instance)`.
- **Page hangs on click:** A `pkg/browser` call ran inside a `js.FuncOf` callback rather than a goroutine.
- **`no-statement`:** The connector has not published a statement (verify `-leaf-dir` is set and `admitted` was logged) or `relayURL` points to a different relay.
- **`wrong-route`:** The URL's first hostname label does not match the identity key that signed the statement.
- **`no-valid-leaf`:** The service or browser clock is skewed, or the connector has not rotated leaves within the past two weeks.
- **Handshake fails after statement verification succeeds:** The service is presenting a leaf not listed in the statement. Confirm it serves `cert.pem` from `-leaf-dir` and reloads on file changes.
- **Handshake rejected by the service:** Verify the WebTransport URL path and that the service accepts the page's `Origin` header.
- **`WebAssembly.instantiateStreaming` fails:** Serve `.wasm` files with `Content-Type: application/wasm`.
