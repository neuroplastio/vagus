---
group: Guides
order: 10
nav: Browser client
description: JavaScript, TypeScript and TinyGo, with the route ID as the pin
---

# Browser client (JavaScript, TypeScript and TinyGo)

The browser client opens WebTransport sessions to a service behind a vagus
relay, and pins the service's certificate to its route ID, so the relay can't
answer in the service's place. It comes in two layers:

- **`pkg/browser/web/client.mjs`** (with `client.d.mts` for TypeScript): an
  ES module over the browser's `WebTransport`. Use it directly from
  JavaScript, or as the bridge a Wasm module calls.
- **`pkg/browser`** (module `neuroplast.io/vagus/pkg/browser`, built with
  `//go:build js && wasm`): `Dial`, `Session` and `Stream`
  (`io.ReadWriteCloser` with `CloseWrite`) for TinyGo or Go Wasm. It depends
  on `pkg/pin` and msgp alone.

```mermaid
flowchart LR
    subgraph Browser["Browser (HTTPS or localhost)"]
        wasm["TinyGo / Go Wasm<br/>pkg/browser"]
        bridge["web/client.mjs<br/>dial, statement"]
        wt["WebTransport<br/>pinned to the route"]
    end
    relay["vagus relay<br/>serves statements,<br/>forwards QUIC"]
    service["your service<br/>presents the pinned leaf"]

    wasm -- "syscall/js" --> bridge
    bridge -- "GET /v1/statements/&lt;route-id&gt;" --> relay
    bridge --> wt
    wt -- "QUIC through the relay" --> relay
    relay -. "datagrams, untouched" .-> service
```

## Pinning

A service behind vagus presents leaf certificates its identity key signed,
and publishes a statement listing their hashes (see
[Security](security.md#pinning-the-route-id-authenticates-the-service)).
`dial` pins in the first way the options allow:

1. **`certificateHashes`:** SHA-256 digests the page already trusts.
2. **`statement`:** the route's statement as bytes, from the page's own
   channel (its server, an invitation, a QR code). `dial` checks it against
   the route ID in the URL.
3. **`relayURL`:** `dial` fetches the statement from the relay's HTTPS
   origin and checks it the same way.

With none of them, `dial` refuses, unless the page sets
`trustRelayOperator: true`: then it dials with browser PKI, and trusts the
relay's operator, who controls DNS for the relay's domain and can get a CA
certificate for any name under it.

A refusal is a `VagusError` whose `code` says why:

| `code` | Meaning |
| --- | --- |
| `no-statement` | The relay holds no statement for the route, or there was nothing to pin and no `trustRelayOperator` |
| `wrong-route` | The statement isn't signed by the key the route ID names |
| `no-valid-leaf` | No certificate the statement lists is valid now (a page away for two weeks needs the service to have published since) |
| `malformed` | The bytes aren't a statement |
| `no-webtransport` | This browser has no WebTransport |
| `no-hash-pinning` | This browser's WebTransport ignores `serverCertificateHashes`, so a pinned dial would silently fall back to Web PKI |
| `no-ed25519` | This browser's WebCrypto can't check Ed25519 (JavaScript check only) |

In TinyGo, `pkg/browser` checks the statement in Go with `pkg/pin` and hands
`client.mjs` only the verified hashes; it returns `pin.ErrWrongRoute`,
`pin.ErrNoValidLeaf`, `browser.ErrNoStatement`, `browser.ErrNoWebTransport`
and `browser.ErrNoHashPinning` by name. Both checks run the same test
vectors.

**Hash pinning is checked, not assumed.** A browser drops the options it
doesn't know, so one with WebTransport but without `serverCertificateHashes`
(Firefox 114 to 124, ESR 115 among them) would dial with Web PKI and no
error. Before a pinned dial, `dial` checks once per page that the browser
reads the option, and refuses with `no-hash-pinning` if it doesn't.
The check opens nothing in a browser that reads the option. In one that
doesn't, it starts a session to `hash-pinning-probe.invalid` and closes it
at once, so under a strict `connect-src` that browser also logs a CSP
violation for that host. If you collect CSP reports, expect it from old
browsers, and don't allow the host: the refusal is correct either way.

**Browsers.**

| Path | Chrome, Edge | Firefox | Safari | Why |
| --- | --- | --- | --- | --- |
| JavaScript (`client.mjs` checks the statement) | 137 | 129 | 26.4 | Pinned WebTransport, and Ed25519 in WebCrypto |
| TinyGo (`pkg/browser` checks it in Go) | 100 | 125 | 26.4 | Pinned WebTransport alone |

**Content Security Policy.** A page with a CSP allows the relay's HTTPS
origin and the services' WebTransport URLs in `connect-src`, with
`'unsafe-webtransport-hashes'` for the pin.

**The page is trusted.** The check runs in the page, so serve the page from
an origin you trust.

## JavaScript and TypeScript

Copy `pkg/browser/web/client.mjs`, and `client.d.mts` for TypeScript, into
your app. It has no dependencies.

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

To read the statement's application data before dialing, and dial with the
same statement without fetching it twice:

```ts
import { dial, statement } from "./client.mjs";

const st = await statement("https://control.relay.example.com", routeID);
checkMyData(st.data); // your own signed bytes, at most 2 KiB
const session = await dial(url, { statement: st.bytes });
```

### API (`client.d.mts`)

```ts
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
export function install(options?: DialOptions): void;
```

- **`dial(url, options)`:** `url` is `https://<route-id>.<domain>/...`. A
  pinned session never pools (`allowPooling: false`). `signal` bounds the
  statement fetch, the admission request, the challenge and the handshake;
  aborting after the session is ready closes it.
- **`admission`:** for a relay run with `-allow-origins`, `dial` first asks
  `relayURL` for a single-use ticket and dials
  `<ticket>.<route-id>.<domain>`. See
  [Browser route admission](admission.md).
- **`fetchStatement`** returns the raw bytes or `null`; **`statement`**
  fetches and checks them; **`verifyStatement`** checks bytes you already
  have.

## TinyGo and Go Wasm

```sh
go get neuroplast.io/vagus/pkg/browser@latest
```

Load `client.mjs` and call `install()` before starting the module:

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

Options passed to `install` (`relayURL`, `admission`, `getChallenge`,
`trustRelayOperator`) apply to every dial, under what the Go code passes.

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
var ErrNoStatement error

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

- **`Dial`** pins as [above](#pinning), checking a statement in Go. `ctx`
  bounds the fetch and the handshake; if `ctx` ends as the session becomes
  ready, `Dial` closes it before returning.
- **`FetchStatement`** returns the raw statement, or `ErrNoStatement`. Call
  `pin.Verify` to read its data, then pass the same bytes as
  `Options.Statement`.
- **`Stream`:** `Read` keeps the rest of a browser chunk larger than `b` and
  returns `io.EOF` when the peer closes its side. `Write` waits for the
  browser's backpressure. `CloseWrite` sends FIN and leaves the read side
  open. `Close` is safe to repeat and discards unread input.
- **Never block in a `js.FuncOf` callback** on these calls: each waits for a
  JavaScript promise, which settles only after the callback returns. Start a
  goroutine instead, as [the example](../pkg/browser/example/main.go) does.

Build with TinyGo for size, with its own `wasm_exec.js`:

```sh
cp "$(tinygo env TINYGOROOT)/targets/wasm_exec.js" dist/
GOTOOLCHAIN=local tinygo build -target=wasm -no-debug -o dist/app.wasm ./cmd/web
```

Standard Go (`GOOS=js GOARCH=wasm`) works too, with
`$(go env GOROOT)/lib/wasm/wasm_exec.js`. Never mix one's `wasm_exec.js`
with the other's module. The statement check adds about 290 KB to a TinyGo
module (110 KB gzipped), spread over msgp, `crypto/ed25519`, and the FIPS
140 module the standard library's SHA-2 brings with it. A page that wants to
spare it can check statements in JavaScript and pass `CertificateHashes`.

## Try it on one machine

The [chat example](../examples/chat) is the shortest path: a WebTransport
service, the connector and a page in one process, with pinning. Its README
runs it with a local relay and Chromium.

To try `pkg/browser`'s echo page against your own WebTransport echo service
on `127.0.0.1:4443` instead:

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

Your service presents `$state/leaves/cert.pem` and `key.pem`. The relay's
local certificate comes from a CA the browser doesn't know, so tell Chromium
to accept its key, and map the relay's domain to loopback:

```sh
spki=$(openssl x509 -in "$state/control.pem" -pubkey -noout |
  openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
chromium --user-data-dir="$(mktemp -d)" \
  --ignore-certificate-errors-spki-list="$spki" \
  --host-resolver-rules="MAP *.relay.test 127.0.0.1" http://localhost:8000
```

Enter `https://<id>.relay.test:19452/echo` and the relay URL
`https://localhost:19453`, then **Test echo**. It opens one session, echoes
two streams, and says `Echo verified on both streams.`

## Troubleshooting

- **`call install() from web/client.mjs before starting Wasm`:** `install()`
  must run before `go.run(instance)`.
- **The page hangs on a click:** a `pkg/browser` call ran inside a
  `js.FuncOf` callback instead of a goroutine.
- **`no-statement`:** the connector hasn't published (is it running with
  `-leaf-dir`, and did it log `admitted`?), or `relayURL` names another relay.
- **`wrong-route`:** the URL's first label isn't the route of the key that
  signed the statement.
- **`no-valid-leaf`:** the service's clock, or the browser's, is off, or the
  connector hasn't run for two weeks.
- **The handshake fails after a good statement:** the service presents a
  leaf the statement doesn't list. Check it serves `cert.pem` from the
  connector's leaf directory and reloads it when it changes.
- **The handshake is refused by the service:** check its WebTransport path
  and that it allows the page's `Origin`.
- **`WebAssembly.instantiateStreaming` fails:** serve `.wasm` as
  `application/wasm`.
