# vagus

QUIC and WebTransport relay for services behind NAT.

Reaching a private service from a browser through a tailnet DERP relay stacks TLS inside WireGuard inside WebSocket inside TLS inside TCP. vagus replaces that stack with a single QUIC or WebTransport connection through a stateless relay.

- Native QUIC v1/v2, HTTP/3, and WebTransport with low relay overhead (~150 ns/packet on established routes, zero allocations).
- End-to-end TLS between client and service when clients pin the service certificate, so the relay forwards encrypted packets without decrypting application traffic.
- Post-quantum key exchange for relayed connections, WebSocket fallback, and the control tunnel.
- Automatic end-to-end encrypted WebSocket fallback in the Wasm browser client when networks block UDP, plus short-lived encrypted invitations ([native handoff](docs/native-handoff.md)) for native peers that already have their own transport.

<!-- docs:figure text=docs/relay.ans text-narrow=docs/relay-tall.ans svg-narrow=docs/relay-tall.svg -->
![An end-to-end TLS connection runs unbroken from Client (Browser or QUIC) through vagus relay, inside an outbound QUIC tunnel (vagus/1) crossing into the private network behind NAT, through vagus connect, and terminates at Service. The relay never decrypts application traffic.](docs/relay.svg)

## Install

```sh
curl -fsSL https://vagus.neuroplast.io/install.sh | sh
```

Installs the signed `vagus` binary (Linux and macOS, `amd64` and `arm64`) to `~/.local/bin`, verified against the pinned release key. Set `VAGUS_BINDIR` to change the target directory or `VAGUS_CHANNEL=dev` for development builds, or build from source with Go 1.27+ (`go build -o vagus ./cmd/vagus`). Check what you installed with `vagus version`.

## Trust

With certificate pinning enabled (the default in vagus clients), application TLS terminates at the service. Comparing what each relay sees and can do:

| | vagus | DERP |
| --- | --- | --- |
| Application traffic | Not visible (end-to-end TLS when pinned, or end-to-end encrypted fallback) | Not visible (WireGuard inside) |
| Routing identity | Server name (`<route-id>.<domain>`) | Source and destination node public keys |
| Network metadata | Client and connector IP/ports, packet sizes, timing | Peer IP/ports, packet sizes, timing |
| Browser metadata | `Origin` header on WebSocket fallback; client key if passes or clearances are used | WebSocket upgrade headers |
| Impersonate service | No with pinning (yes if pinning is disabled) | No (WireGuard peer keys) |
| Drop or delay traffic | Yes (connectors forward only to `-backend`) | Yes |

See [Security and threat model](docs/security.md) for the full analysis.

## Documentation

- Start: [Local setup](docs/local-setup.md), [Self-hosting](docs/self-hosting.md), [AWS Lightsail](docs/aws-lightsail.md), [Examples](examples)
- Guides: [Browser client](docs/browser.md), [Browser admission](docs/admission.md), [Go integration](docs/go-integration.md), [Native handoff](docs/native-handoff.md)
- Reference: [Operations](docs/operations.md), [Protocol](docs/protocol.md), [Security](docs/security.md), [Performance](docs/performance.md)

## Status

Pre-1.0. Minor versions may break wire compatibility, so upgrade relays and connectors together. Run tests with `mise install && mise exec -- make check`. Report vulnerabilities to [security@neuroplast.io](mailto:security@neuroplast.io) ([security policy](https://github.com/neuroplastio/.github/blob/main/SECURITY.md)). Licensed under [Apache-2.0](LICENSE).
