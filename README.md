# web-derp

Expose a QUIC service through a public relay while keeping application TLS at the backend. Embed the outbound connector in a Go service with [`pkg/endpoint`](docs/go-integration.md), or run the same connector as `web-derp connect` beside an existing UDP listener. Browser apps can import the [TinyGo client or JavaScript module](docs/browser.md). HTTP/3, WebTransport and other QUIC v1 and v2 applications can share the relay.

```mermaid
flowchart LR
    client["QUIC client"]
    relay["web-derp relay<br/>reads Initial SNI<br/>terminates control TLS"]
    connector["web-derp connect<br/>1 local UDP socket per client"]
    backend["Backend QUIC service<br/>terminates application TLS"]

    client -- "UDP (QUIC v1 or v2)" --> relay
    connector -- "Outbound QUIC (web-derp/1)<br/>control TLS" --> relay
    relay -. "Untouched client UDP datagrams" .-> connector
    connector -- "Local UDP" --> backend
```

> **Note:** `web-derp` is a standalone QUIC UDP forwarder with no external mesh dependencies. Despite the name, it does not speak the Tailscale DERP wire protocol.

## Where TLS terminates

Two independent TLS 1.3 connections keep the relay out of your application's trust boundary:

- **Application TLS (client ↔ backend)** terminates at your backend service. The relay decrypts only the QUIC Initial packet protection—using the version-specific public salt and Destination Connection ID—to inspect the cleartext `ClientHello` SNI, then forwards the original UDP datagrams untouched.
- **Control TLS (connector ↔ relay)** terminates at `web-derp relay` on its `-control` UDP port (`ALPN: web-derp/1`). `web-derp connect` verifies the relay's certificate against system trust roots or `-ca`, then proves possession of its Ed25519 identity key.

The relay sees SNI hostnames, IP addresses and ports, packet sizes, and timing. It never holds your backend TLS private key and cannot decrypt application traffic.

## Packages

| Path | Module / runtime | Purpose |
| --- | --- | --- |
| [`pkg/handoff`](docs/native-handoff.md) | `neuroplast.io/web-derp/pkg/handoff` (standalone Go module) | Issue and resolve native tailcat invitations using the standard library |
| [`pkg/endpoint`](docs/go-integration.md) | `neuroplast.io/web-derp/pkg/endpoint` (standalone Go module) | Outbound connector (`Dial`, `Endpoint.ForwardUDP`, `RouteID`) for embedding in a backend service |
| [`pkg/relay`](docs/go-integration.md#pkgrelay) | `neuroplast.io/web-derp` (root Go module) | Public QUIC v1/v2 SNI relay (`Serve`) |
| [`pkg/browser`](docs/browser.md) | `neuroplast.io/web-derp/pkg/browser` (standalone Go/TinyGo Wasm module) | Browser WebTransport client (`Dial`, `Session`, `Stream`) with zero Go dependencies |
| [`pkg/browser/web`](docs/browser.md#using-the-javascript-and-typescript-bridge-directly) | ESM JavaScript + TypeScript (`client.mjs`, `client.d.mts`) | Native `WebTransport` bridge (`dial`, `install`) for JS/TS apps and Go/TinyGo Wasm |
| [`cmd/web-derp`](docs/operations.md#cli-reference) | CLI binary (`relay`, `connect`, `keygen`, `bootstrap`, `handoff`) | Standalone relay server, connector sidecar, and credential utilities |

## Try it locally

The checkout pins Go 1.27.4, TinyGo 0.44.0, Node 22.23.3, and golangci-lint 2.15.0 in `mise.toml`. From the repository root:

```sh
mise install
mise exec -- make check build
```

`make check` runs the native race tests, JavaScript bridge tests, lint for all four Go modules, and a TinyGo build of the example page. The loopback integration test forwards real QUIC traffic through a relay to a separate echo server.

To attach your own service, run `./web-derp bootstrap -dir ./local-state` once to create the local relay certificate and endpoint identity (printing the endpoint's route ID). The [local setup guide](docs/local-setup.md) shows how to start both processes and connect a client.

For a container deployment, see the [Compose example](docker-compose.yaml) and [container setup](docs/operations.md#docker-compose).

[Browser route admission](docs/admission.md) adds relay-configured origin checks, temporary hostnames, source limits and optional Turnstile verification.

## Documentation

- [**Local setup**](docs/local-setup.md) — Testing, `web-derp bootstrap`, attaching a local QUIC or WebTransport service, and troubleshooting.
- [**Operations**](docs/operations.md) — Production deployment, DNS and UDP ports, CLI reference, framing mode selection, supervision, and limits.
- [**Protocol**](docs/protocol.md) — Ed25519 admission handshake, QUIC Initial SNI routing, wire framing, and protocol limitations.
- [**Security and threat model**](docs/security.md) — Trust boundaries, cryptographic controls, threat analysis, and operator hardening checklist.
- [**Browser integration**](docs/browser.md) — TinyGo, JavaScript and TypeScript clients, pinning and the runnable echo page.
- [**Go integration**](docs/go-integration.md) — Embedding `pkg/relay` and `pkg/endpoint` directly in Go applications.
- [**Native handoff**](docs/native-handoff.md) — Hand native peers a tailcat route on the relay’s shared HTTPS listener.

## License

Licensed under the Apache License 2.0. See [LICENSE](LICENSE).
