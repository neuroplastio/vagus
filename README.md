# vagus

WebTransport QUIC relay for browsers and tailnet handoff for native peers.

vagus connects clients to a private service behind NAT in two modes:

- **In a browser:** A web app reaches the service over WebTransport through the vagus relay. The relay routes by the server name in the client's first QUIC packet and forwards encrypted datagrams without reading them. Application TLS terminates at the service, and the hostname pins the service's certificate so the relay operator cannot impersonate it.
- **Outside a browser:** Two native programs communicate over a peer-to-peer tailnet (WireGuard, direct UDP where reachable or through Tailscale's DERP relays). The tailnet is the programs' own (plx uses tailcat); vagus ships no WireGuard and only negotiates the start: [native handoff](docs/native-handoff.md) passes one peer's tailnet route to the other in a 5-minute encrypted invitation without exposing the route to the relay. Native QUIC clients can also use the relay directly, as the local walkthrough below does.

A browser reaching a tailnet must tunnel through DERP's WebSocket relay, stacking protocol layers: application TLS inside WireGuard inside WebSocket inside TLS inside TCP. Through vagus, a browser opens one QUIC connection whose only TLS terminates at the service. Native peers bypass the relay data plane and talk over their tailnet after handoff completes.

Components:

- **Relay (`vagus relay`, `pkg/relay`):** Routes QUIC v1 and v2 datagrams by server name without decrypting them, serves certificate-pinning statements, carries browsers' WebSocket sessions to connectors that accept them, and optionally serves browser admission and native handoff over HTTPS.
- **Connector (`vagus connect`, `pkg/connector`):** Runs beside your service or embeds inside a Go process. It dials the relay over an outbound control link, proves ownership of its route ID, and forwards client datagrams to a fixed local UDP backend address.
- **Browser client (`pkg/browser`, `pkg/browser/web`):** Opens WebTransport sessions from JavaScript, TypeScript, or TinyGo Wasm and pins the service's certificate against the route ID. From Wasm, a page whose network blocks UDP falls back to a WebSocket through the relay, end to end encrypted to the service.
- **Native handoff (`vagus handoff`, `pkg/handoff`):** Seals a peer's tailnet route or connection credential into a 5-minute invitation URL over HTTPS.

HTTP/3, WebTransport, and any other QUIC v1 or v2 protocol work over the relay.

```mermaid
flowchart LR
    client["QUIC client"]
    relay["vagus relay<br/>reads server name<br/>in Initial packet"]
    connector["vagus connect<br/>beside service"]
    backend["QUIC service<br/>holds leaf TLS key"]

    client -- "UDP" --> relay
    connector -- "outbound QUIC (vagus/1)" --> relay
    relay -. "client datagrams, untouched" .-> connector
    connector -- "local UDP" --> backend
```

## Trust boundaries and pinning

A QUIC client's Initial packet uses header protection and encryption keys derived from the public connection ID and a version-specific salt. The relay decrypts that Initial packet to read the TLS Server Name Indication (SNI) and select a connector. Every packet after the Initial uses application keys held only by the client and the service. The relay forwards those datagrams without decrypting them.

Encryption prevents eavesdropping, while certificate pinning prevents impersonation:

- **The route ID is a key hash.** Each service hostname has the form `<route-id>.<domain>`, where `<route-id>` is the lowercase unpadded base32 encoding of `SHA-256` over the service's Ed25519 identity key. The connector proves possession of that identity key to claim the route ID on the relay.
- **The identity key signs the service's certificates.** The connector maintains short-lived ECDSA P-256 leaf certificates signed by the identity key and publishes a signed statement listing their hashes. Browsers verify the statement against the route ID and pin the listed hashes in WebTransport. Go clients verify the identity key's signature inside the leaf certificate extension during the TLS handshake. The relay cannot forge either proof.
- **Application TLS and control TLS are separate.** Application TLS runs between the client and the service. Control TLS runs between the connector and the relay on ALPN `vagus/1` and carries forwarded datagrams. The two connections share no keys.

- **Behind a UDP block, Noise instead.** A page that can't use WebTransport can reach a connector that accepts sessions through a WebSocket to the relay. That WebSocket's TLS ends at the relay; inside it, the page runs Noise NK to a static key the signed statement lists, bound to the route ID, so the relay still can't read or answer the session.

The relay sees server names, client and connector IP addresses and ports, packet sizes, counts, direction, and timing, the `Origin` of a WebSocket session, which it reports to the connector, and the client key of a route's pass or of its own clearance, which lets it link one client's ticket requests across networks. It can drop or delay traffic. Clients that opt out of pinning trust the relay operator. If an identity key leaks, generate a new key, which produces a new route ID. See [Security and threat model](docs/security.md) for the full analysis, including host loss and relay credential leaks.

## Try it locally

Requires Go 1.27. From a repository checkout, build the CLI and the echo example:

```sh
go build -o vagus ./cmd/vagus
go build -o quic-echo ./examples/quic-echo
```

Generate local credentials. `vagus bootstrap` prints the route ID:

```sh
state="$(mktemp -d)/vagus"
id=$(./vagus bootstrap -dir "$state")
```

Start the relay, the connector, and the echo service on loopback. The connector writes the service's pinned leaf certificate and key to `$state/leaves`:

```sh
./vagus relay -public 127.0.0.1:19452 -control 127.0.0.1:19451 \
  -domain relay.test -cert "$state/control.pem" -key "$state/control.key" &
./vagus connect -relay localhost:19451 -ca "$state/control.pem" \
  -identity "$state/endpoint.pem" -backend 127.0.0.1:4443 -leaf-dir "$state/leaves" &
./quic-echo serve -listen 127.0.0.1:4443 -leaf-dir "$state/leaves" &
```

Send a message through the relay:

```sh
./quic-echo dial -via 127.0.0.1:19452 -name "$id.relay.test" hello
```

The command prints `hello`. The client verified that the echo service's leaf certificate was signed by the key matching `$id`. Stop all three processes with `kill %1 %2 %3`.

Next, see [Local setup](docs/local-setup.md) to attach your own service, or [Self-hosting](docs/self-hosting.md) to deploy a relay on a public server.

## Browser client

The [browser client](docs/browser.md) ships as a zero-dependency ES module with TypeScript types and as a TinyGo Wasm package. It fetches the route's statement from the relay's HTTPS listener, verifies the signature against the route ID, and pins the service's certificate hashes in WebTransport:

```js
import { dial } from "./client.mjs";

const session = await dial("https://<route-id>.relay.example.com/chat", {
  relayURL: "https://control.relay.example.com",
});
```

If pinning cannot succeed, `dial` rejects with a named `VagusError` code (`no-statement`, `wrong-route`, `no-valid-leaf`, and others) rather than falling back to unpinned Web PKI. See the [chat example](examples/chat) for a complete service and browser page in one binary.

## Self-hosting

A relay runs as one binary on a small VM, with no database and nothing on disk except its TLS certificate and key. The [self-hosting guide](docs/self-hosting.md) covers DNS, certificates, firewall rules, systemd units, AWS Lightsail, and unattended rebuilds:

```sh
vagus relay -public 0.0.0.0:443 -control 0.0.0.0:19451 -https 0.0.0.0:443 \
  -domain relay.example.com -cert control.pem -key control.key
vagus connect -relay control.relay.example.com:19451 \
  -identity endpoint.pem -backend 127.0.0.1:4443 -leaf-dir /var/lib/vagus
```

Give each relay its own domain and host-specific certificate, never a wildcard certificate. Run a second relay under a separate domain for failover. Signed release binaries are published on `pkg.neuroplast.io`, and the container image `ghcr.io/neuroplastio/vagus` includes build provenance attestations.

## Performance

For an established client route, the relay forwards a packet in about 150 ns on one core with zero allocations and no cryptography. A new connection takes a few microseconds once to decrypt the QUIC Initial packet and parse its SNI. See [Performance](docs/performance.md) for benchmark tables and instructions.

## Packages

| Path | Description |
| --- | --- |
| [`cmd/vagus`](docs/operations.md#cli-reference) | CLI with `relay`, `connect`, `keygen`, `bootstrap`, and `handoff` subcommands |
| [`cmd/vagus-stress`](docs/performance.md#measure-a-relay-vm) | Load test for a deployed relay: session throughput, idle sessions held, new sessions per second, and QUIC packets per second (not in releases) |
| [`pkg/connector`](docs/go-integration.md) | Embedded connector package (module `neuroplast.io/vagus/pkg/connector`) |
| [`pkg/relay`](docs/go-integration.md#pkgrelay) | Embedded relay package (module `neuroplast.io/vagus`) |
| [`pkg/browser`](docs/browser.md) | Browser client for TinyGo and Go Wasm (module `neuroplast.io/vagus/pkg/browser`) |
| [`pkg/browser/web`](docs/browser.md#javascript-and-typescript) | Browser client ES module (`client.mjs`) and TypeScript declarations (`client.d.mts`) |
| [`pkg/pin`](docs/go-integration.md#pinning-the-service-certificate) | Statement verification (`pkg/pin`) and leaf certificate rotation and Go client verification (`pkg/pin/pintls`, module `neuroplast.io/vagus/pkg/pin`) |
| [`pkg/session`](docs/protocol.md#browser-sessions-over-websocket) | Streams over one byte stream, end to end encrypted with Noise NK: browser sessions through the relay's WebSocket (module `neuroplast.io/vagus/pkg/session`) |
| [`pkg/noise`](docs/protocol.md#statements) | `Noise_NK_25519_ChaChaPoly_SHA256` handshake and transport, for TinyGo and Go (module `neuroplast.io/vagus/pkg/noise`) |
| [`pkg/handoff`](docs/native-handoff.md) | Short-lived encrypted route invitations using only the Go standard library (module `neuroplast.io/vagus/pkg/handoff`) |

## Documentation

- [Local setup](docs/local-setup.md): build verification, local credentials, attaching a service on loopback, and troubleshooting.
- [Self-hosting](docs/self-hosting.md): deploying a relay on a public server from DNS to systemd.
- [Operations](docs/operations.md): CLI reference, Docker Compose, framing modes, supervision, and resource limits.
- [Browser admission](docs/admission.md): restricting relay routes to allowed web origins with single-use tickets.
- [Browser client](docs/browser.md): JavaScript, TypeScript, and TinyGo APIs and certificate pinning.
- [Go integration](docs/go-integration.md): embedding the connector, pinning leaf certificates, and embedding the relay.
- [Native handoff](docs/native-handoff.md): passing routes between native programs via encrypted invitations.
- [Protocol](docs/protocol.md): control messages, admission, statements, SNI routing, and framing formats.
- [Security and threat model](docs/security.md): trust boundaries, keys, threats, and mitigations.
- [Performance](docs/performance.md): relay and connector per-packet costs and benchmark methodology.

## Status

vagus is pre-1.0. Before 1.0, minor versions may make breaking wire changes. Upgrade the relay and its connectors to the same version together.

## Developing

`mise.toml` pins Go, TinyGo, Node, `golangci-lint`, and `msgp`. With [mise](https://mise.jdx.dev):

```sh
mise install
mise exec -- make check
```

`make check` runs race-enabled Go tests, `pkg/pin` tests under TinyGo, browser client Node tests, `golangci-lint` across all Go modules, and a TinyGo build of the browser example.

## Security

Report vulnerabilities according to [neuroplastio's security policy](https://github.com/neuroplastio/.github/blob/main/SECURITY.md): email [security@neuroplast.io](mailto:security@neuroplast.io) instead of opening a public issue. See [Security and threat model](docs/security.md) for what vagus does and does not protect.

## License

Apache License 2.0. See [LICENSE](LICENSE).
