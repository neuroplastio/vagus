# vagus

Expose a QUIC service through a public relay while keeping application TLS at the backend. Embed the outbound connector in a Go service with [`pkg/endpoint`](docs/go-integration.md), or run the same connector as `vagus connect` beside an existing UDP listener. Browser apps can import the [TinyGo client or JavaScript module](docs/browser.md). HTTP/3, WebTransport and other QUIC v1 and v2 applications can share the relay.

```mermaid
flowchart LR
    client["QUIC client"]
    relay["vagus relay<br/>reads Initial SNI<br/>terminates control TLS"]
    connector["vagus connect<br/>1 local UDP socket per client"]
    backend["Backend QUIC service<br/>terminates application TLS"]

    client -- "UDP (QUIC v1 or v2)" --> relay
    connector -- "Outbound QUIC (vagus/1)<br/>control TLS" --> relay
    relay -. "Untouched client UDP datagrams" .-> connector
    connector -- "Local UDP" --> backend
```

## Where TLS terminates

Two independent TLS 1.3 connections keep the relay out of your application's trust boundary:

- **Application TLS (client ↔ backend)** terminates at your backend service. The relay decrypts only the QUIC Initial packet protection—using the version-specific public salt and Destination Connection ID—to inspect the cleartext `ClientHello` SNI, then forwards the original UDP datagrams untouched.
- **Control TLS (connector ↔ relay)** terminates at `vagus relay` on its `-control` UDP port (`ALPN: vagus/1`). `vagus connect` verifies the relay's certificate against system trust roots or `-ca`, then proves possession of its Ed25519 identity key.

The relay sees SNI hostnames, IP addresses and ports, packet sizes, and timing. It never holds your backend TLS private key and cannot decrypt application traffic.

## Packages

| Path | Module / runtime | Purpose |
| --- | --- | --- |
| [`pkg/handoff`](docs/native-handoff.md) | `neuroplast.io/vagus/pkg/handoff` (standalone Go module) | Pass a route between native peers through a short-lived invitation (standard library only) |
| [`pkg/endpoint`](docs/go-integration.md) | `neuroplast.io/vagus/pkg/endpoint` (standalone Go module) | Outbound connector (`Dial`, `Endpoint.ForwardUDP`, `RouteID`) for embedding in a backend service |
| [`pkg/relay`](docs/go-integration.md#pkgrelay) | `neuroplast.io/vagus` (root Go module) | Public QUIC v1/v2 SNI relay (`Serve`) |
| [`pkg/browser`](docs/browser.md) | `neuroplast.io/vagus/pkg/browser` (standalone Go/TinyGo Wasm module) | Browser WebTransport client (`Dial`, `Session`, `Stream`) with zero Go dependencies |
| [`pkg/browser/web`](docs/browser.md#using-the-javascript-and-typescript-bridge-directly) | ESM JavaScript + TypeScript (`client.mjs`, `client.d.mts`) | Native `WebTransport` bridge (`dial`, `install`) for JS/TS apps and Go/TinyGo Wasm |
| [`cmd/vagus`](docs/operations.md#cli-reference) | CLI binary (`relay`, `connect`, `keygen`, `bootstrap`, `handoff`) | Standalone relay server, connector sidecar, and credential utilities |

## Try it locally

The checkout pins Go 1.27.4, TinyGo 0.44.0, Node 22.23.3, and golangci-lint 2.15.0 in `mise.toml`. From the repository root:

```sh
mise install
mise exec -- make check build
```

`make check` runs the native race tests, JavaScript bridge tests, lint for all four Go modules, and a TinyGo build of the example page. The loopback integration test forwards real QUIC traffic through a relay to a separate echo server.

To attach your own service, run `./vagus bootstrap -dir ./local-state` once to create the local relay certificate and endpoint identity (printing the endpoint's route ID). The [local setup guide](docs/local-setup.md) shows how to start both processes and connect a client.

For a container deployment, see the [Compose example](docker-compose.yaml) and [container setup](docs/operations.md#docker-compose).

[Browser route admission](docs/admission.md) adds relay-configured origin checks, temporary hostnames, source limits and optional Turnstile verification.

## Documentation

- [**Local setup**](docs/local-setup.md) — Testing, `vagus bootstrap`, attaching a local QUIC or WebTransport service, and troubleshooting.
- [**Operations**](docs/operations.md) — Production deployment, DNS and UDP ports, CLI reference, framing mode selection, supervision, and limits.
- [**Protocol**](docs/protocol.md) — Ed25519 admission handshake, QUIC Initial SNI routing, wire framing, and protocol limitations.
- [**Security and threat model**](docs/security.md) — Trust boundaries, cryptographic controls, threat analysis, and operator hardening checklist.
- [**Browser integration**](docs/browser.md) — TinyGo, JavaScript and TypeScript clients, pinning and the runnable echo page.
- [**Go integration**](docs/go-integration.md) — Embedding `pkg/relay` and `pkg/endpoint` directly in Go applications.
- [**Native handoff**](docs/native-handoff.md) — Pass a route between two native programs through a short-lived invitation.

## License

Licensed under the Apache License 2.0. See [LICENSE](LICENSE).
