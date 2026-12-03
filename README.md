# vagus

QUIC and WebTransport relay for services behind NAT.

Reaching a private service from a browser through a tailnet DERP relay stacks TLS inside WireGuard inside WebSocket inside TLS inside TCP. vagus replaces that stack with a single QUIC or WebTransport connection through a stateless relay.

- Native QUIC v1/v2, HTTP/3, and WebTransport with low relay overhead (~150 ns/packet on established routes, zero allocations).
- End-to-end TLS between client and service when clients pin the service certificate, so the relay forwards encrypted packets without decrypting application traffic.
- Post-quantum key exchange for relayed connections, WebSocket fallback, and the control tunnel.
- Automatic end-to-end encrypted WebSocket fallback in the Wasm browser client when networks block UDP, plus short-lived encrypted invitations ([native handoff](docs/native-handoff.md)) for native peers that already have their own transport.

```mermaid
flowchart LR
    client["Client<br/>Browser or QUIC"]

    subgraph Relay["Untrusted relay"]
        relay["vagus relay<br/>forwards by SNI"]
    end

    subgraph Tunnel["Outbound QUIC tunnel (vagus/1)"]
        packets["Unread<br/>packets"]
    end

    subgraph Private["Behind NAT"]
        conn["vagus connect<br/>local UDP"]
        svc["Service<br/>terminates TLS"]
    end

    client -- "UDP" --> relay
    relay --- packets
    packets --- conn
    conn -- "local UDP" --> svc
    client <== "end-to-end TLS (relay never decrypts)" ==> svc
```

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
