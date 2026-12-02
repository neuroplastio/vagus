---
group: Reference
order: 20
nav: Protocol
description: admission, statements, routing and framing on the wire
---

# Protocol

This document describes the `vagus/1` tunnel protocol, the QUIC Initial SNI router, and the wire formats implemented in `pkg/endpoint/protocol`, `pkg/relay`, and `pkg/endpoint`. For trust boundaries, threat analysis, and operator security guidance, see [Security and threat model](security.md).

[Browser route admission](admission.md) adds relay-configured origin checks, temporary hostnames, source limits and optional Turnstile verification.

## Endpoint identity and `RouteID`

Each endpoint is identified by an Ed25519 key pair (stored as a PKCS#8 `PRIVATE KEY` PEM with mode `0600` when created by `keygen` or `bootstrap`).

The DNS label (`RouteID`) is deterministic:

`RouteID(pubKey) = lowercase(base32_no_padding(SHA-256(raw_32_byte_ed25519_public_key)))`

- Uses standard RFC 4648 base32 without `=` padding, lowercased (52 DNS-safe characters).
- Combined with the relay's `-domain` suffix to form `<route-id>.<domain>`.
- Because the label is derived from the public key, rotating the relay or restarting `connect` with the same identity file preserves the exact same hostname.

## Control connection and admission (`vagus/1`)

The connector dials the relay's control UDP address using QUIC with:

- TLS 1.3 (`MinVersion: tls.VersionTLS13`)
- ALPN `vagus/1`
- `EnableDatagrams: true`
- `InitialPacketSize: 1452`
- `DisablePathMTUDiscovery: true`
- `KeepAlivePeriod: 10s`

### Control messages

Each control message is a MessagePack map keyed by field name. Messages follow
each other on a stream with no framing of their own: a MessagePack value
carries its own length. A stream's position says which message comes next, so
a message names no type. Unknown fields are skipped.

| Message | Sent by | Fields |
| --- | --- | --- |
| hello | connector | `mode`: `"stream"` or `"datagram"`; `key`: the 32-byte Ed25519 public key (`bin`) |
| challenge | relay | `nonce`: 32 random bytes (`bin`) |
| proof | connector | `signature`: the 64-byte Ed25519 signature (`bin`) |
| admitted | relay | none (an empty map) |
| statement | connector | `statement`: the route's signed statement, 1 to 4,096 bytes (`bin`) |
| stored | relay | none |

Admission runs on the first bidirectional stream the connector opens, under a
**10-second deadline** on both sides: hello, challenge, proof, admitted. A
reader refuses a byte field longer than its limit before it allocates it, a
map of more than 8 fields, and a string longer than 16 bytes.

### Admission handshake sequence

```mermaid
sequenceDiagram
    participant E as vagus connect
    participant R as vagus relay

    E->>R: QUIC and TLS 1.3 handshake (ALPN vagus/1)
    Note over E: Verifies relay cert (system roots or -ca)
    E->>R: hello {mode, key}
    Note over R: Generates 32-byte random nonce
    R->>E: challenge {nonce}
    Note over E,R: Both derive 32-byte TLS exporter transcript bound to nonce and mode
    E->>R: proof {signature}
    Note over R: Verifies signature, checks route ID is unused, registers route
    R->>E: admitted {}
    Note over E,R: Stream deadline cleared and packet forwarding begins
```

Details of each step:

1. **hello:** the framing mode and the connector's Ed25519 public key. The
   relay refuses `datagram` unless the connection negotiated QUIC datagrams.
2. **challenge:** 32 random bytes from `crypto/rand`.
3. **Channel binding (`ExportKeyingMaterial`):** Both sides derive a 32-byte transcript from the active TLS 1.3 session:
   - Label: `"EXPORTER-vagus-admission-stream"` or `"EXPORTER-vagus-admission-datagram"`
   - Context: the 32-byte `nonce`
   - Length: 32 bytes

   Binding the signature to the TLS exporter prevents replay and cross-connection relay attacks and commits both sides to the negotiated framing mode.
4. **proof:** The connector signs the transcript with pure Ed25519 (`crypto.Hash(0)`).
5. **admitted:** The relay verifies the signature, derives `RouteID(key)` and registers the endpoint. If another link holds that route ID, the relay moves the route to the new link and closes the older one with application error 4 (the newest link wins; error 2, which refused the new link, is retired). If the relay holds as many endpoints as it serves, it closes the new link with error 3. `endpoint.Dial` returns `ErrRelayFull` for error 3, and `Endpoint.Err` is `ErrReplaced` on a link closed with error 4.

### Statements

An admitted connector publishes its route's statement (package `pin`; see
[Security](security.md#pinning-the-route-id-authenticates-the-service)). Each
publish opens a bidirectional stream of its own, sends statement, and waits
for stored. The relay checks that the route's key signed it: if not, it
resets the stream with stream error 1 instead of storing it, and `Publish`
returns `ErrStatementRefused`. The relay keeps the latest statement until the
link ends, and serves it at `GET /v1/statements/<route-id>` on its HTTPS
listener.

A statement is a MessagePack map `{statement, signature}`: `statement` is
the encoded map `{key, leaves, data}` (`key` the 32-byte identity key,
`leaves` at most four maps `{sha256, not_before, not_after}` with MessagePack
timestamps, `data` at most 2,048 bytes), and `signature` is the identity
key's Ed25519 signature over `"vagus statement v1\x00"` followed by those
bytes. A reader checks the signature over the bytes as they came, before it
decodes them.

### Round-trip probe

`endpoint.Probe` times one exchange without claiming a route: it sends a hello
for a throwaway key on a fresh connection, waits for the challenge and closes
the connection.

When the held control connection closes, the relay deletes the endpoint registration and tears down all active routes pointing to it.

## Client SNI routing and data flow

```mermaid
sequenceDiagram
    participant C as QUIC v1 or v2 client
    participant R as vagus relay
    participant E as vagus connect
    participant B as Backend service

    C->>R: QUIC Initial UDP datagrams (at least 1200 B)
    Note over R: Decrypts Initial with version-specific salt and DCID
    Note over R: Reassembles CRYPTO frames (up to 8 pkts, 16 KiB) and reads SNI
    Note over R: Allocates 32-bit routeID and maps client address and port
    R->>E: Forward buffered original Initial datagrams tagged with routeID
    Note over E: Opens dedicated connected UDP socket for routeID
    E->>B: Write untouched client Initial datagrams
    B->>E: Backend QUIC ServerHello and Handshake UDP datagrams
    E->>R: Forward datagrams tagged with routeID
    R->>C: Write UDP datagrams to client address and port
    Note over C,B: Subsequent packets bypass Initial inspection via client address map
```

### QUIC Initial inspection

When a datagram arrives on the relay's `-public` socket from an unknown `IP:port`:

1. **Header filter.** Accept a datagram of at least 1,200 bytes when its wire version and high header nibble identify a client Initial. The accepted pairs are `0x00000001 / 0xc0` for v1 and `0x6b3343cf / 0xd0` for v2.
2. **Initial decryption.** Derive the client Initial secret from the destination connection ID and the selected version’s public salt. For v1, the key, IV and header-protection labels begin with `quic `. For v2 they begin with `quicv2 `. Both use AES-128-GCM for the Initial payload. [RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2) · [RFC 9369 §3](https://www.rfc-editor.org/rfc/rfc9369.html#section-3)
3. **CRYPTO reassembly:** Walks `PADDING` (`0`), `PING` (`1`), and `CRYPTO` (`6`) frames, copying bytes into a 16 KiB reassembly buffer and buffering up to 8 original datagrams. This accommodates multi-packet `ClientHello` flights (such as browsers sending post-quantum key shares). Any unexpected frame type aborts the pending flight.
4. **TLS ClientHello SNI parsing:** Once contiguous `CRYPTO` bytes cover the `ClientHello` handshake message (type `1`), the parser scans TLS extensions for `server_name` (extension `0`, host name type `0`).
5. **Route binding:** Lowercases the SNI, strips `.<domain>`, looks up the admitted endpoint, allocates a non-zero `uint32` return-route ID, records both `clientAddr -> route` and `routeID -> route`, and enqueues all buffered original UDP datagrams untouched onto the endpoint's 128-packet outbound channel.

### Per-client backend sockets

On receiving a forwarded packet for an unseen `routeID`, `vagus connect` dials a dedicated connected UDP socket (`net.DialUDP`) to the operator-configured `-backend`. Every client therefore appears to the backend QUIC server with its own distinct local source port, preserving QUIC connection demultiplexing and peer-address tracking at the backend.

Each route is kept alive for `2 minutes` (`RouteLifetime`) after the last packet in either direction, up to `1,024` active routes (`MaxRoutes`).

## Framing modes (`stream` vs. `datagram`)

Every forwarded inner UDP datagram is prefixed with its **4-byte big-endian `routeID`**.

### `stream` mode (default)

Forwarded packets reuse the same bidirectional QUIC stream opened during admission:

| Field | Size | Encoding |
| --- | --- | --- |
| Record length | 2 bytes | Big-endian `uint16`, equal to `4 + len(payload)` (max `65535`) |
| Route ID | 4 bytes | Big-endian non-zero `uint32` |
| Original UDP payload | 1–65,531 bytes | Untouched inner QUIC UDP datagram |

- Records are bounded to 65,535 bytes total (including the 4-byte route ID) and rejected if shorter than 5 bytes.
- Writes use a 5-second deadline; a write failure closes the held connection with application error code `1` (`"packet stream write failed"`).
- Because QUIC streams segment records across outer packets automatically, `stream` mode accommodates inner payloads up to the record limit.

### `datagram` mode (`-mode datagram`)

Forwarded packets travel in QUIC `DATAGRAM` frames (RFC 9221):

| Field | Size | Encoding |
| --- | --- | --- |
| Route ID | 4 bytes | Big-endian non-zero `uint32` |
| Original UDP payload | Variable | Untouched inner QUIC UDP datagram |

- No length prefix is needed because QUIC `DATAGRAM` preserves message boundaries.
- The outer connection uses a fixed 1,452-byte UDP payload (`DisablePathMTUDiscovery: true`), so `4 + len(payload)` must fit within the outer QUIC connection's `MaxDatagramPayloadSize`.
- If a packet exceeds capacity (`*quic.DatagramTooLargeError`), it is dropped rather than closing the link, and a warning is logged once per connection.

## Protocol limitations

- **Supported versions.** A new route can start with a QUIC v1 or v2 Initial. The client and backend negotiate the application connection. After route selection, the relay forwards UDP datagrams without inspecting the version.
- **Plaintext SNI required:** Encrypted ClientHello (ECH) hides the target hostname from the relay and cannot be routed.
- **Tuple-bound return paths:** Return routing keys off the client's UDP `IP:port`. QUIC connection migration and clients multiplexing multiple target services from a single source UDP socket are not supported.
- **No relay-side admission ACL:** Any connector proving possession of a valid Ed25519 key can register its own `RouteID` on a relay whose `-control` port it can reach. Restrict access to `-control` using a firewall or private network if you want a closed relay.
