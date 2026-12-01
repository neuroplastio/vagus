# Protocol

This document describes the `web-derp/1` tunnel protocol, the QUIC Initial SNI router, and the wire formats implemented in `pkg/endpoint/protocol`, `pkg/relay`, and `pkg/endpoint`. For trust boundaries, threat analysis, and operator security guidance, see [Security and threat model](security.md).

[Browser route admission](admission.md) adds relay-configured origin checks, temporary hostnames, source limits and optional Turnstile verification.

## Endpoint identity and `RouteID`

Each endpoint is identified by an Ed25519 key pair (stored as a PKCS#8 `PRIVATE KEY` PEM with mode `0600` when created by `keygen` or `bootstrap`).

The DNS label (`RouteID`) is deterministic:

`RouteID(pubKey) = lowercase(base32_no_padding(SHA-256(raw_32_byte_ed25519_public_key)))`

- Uses standard RFC 4648 base32 without `=` padding, lowercased (52 DNS-safe characters).
- Combined with the relay's `-domain` suffix to form `<route-id>.<domain>`.
- Because the label is derived from the public key, rotating the relay or restarting `connect` with the same identity file preserves the exact same hostname.

## Control connection and admission (`web-derp/1`)

The connector dials the relay's control UDP address using QUIC with:

- TLS 1.3 (`MinVersion: tls.VersionTLS13`)
- ALPN `web-derp/1`
- `EnableDatagrams: true`
- `InitialPacketSize: 1452`
- `DisablePathMTUDiscovery: true`
- `KeepAlivePeriod: 10s`

### Control message encoding

Admission messages are exchanged on the first bidirectional QUIC stream opened by the connector, under a **10-second deadline** on both sides.

Each control message is framed as a **2-byte big-endian unsigned length** followed by a **MessagePack 2-element array** `[verb, payload]` (maximum 512 bytes on read):

- `verb`: MessagePack string (`"hello"`, `"challenge"`, `"proof"`, `"admitted"`)
- `payload`: MessagePack `bin` byte slice (zero-length for `"admitted"`)

### Admission handshake sequence

```mermaid
sequenceDiagram
    participant E as web-derp connect
    participant R as web-derp relay

    E->>R: QUIC and TLS 1.3 handshake (ALPN web-derp/1)
    Note over E: Verifies relay cert (system roots or -ca)
    E->>R: hello (framing mode and 32-byte Ed25519 public key)
    Note over R: Generates 32-byte random nonce
    R->>E: challenge (32-byte nonce)
    Note over E,R: Both derive 32-byte TLS exporter transcript bound to nonce and mode
    E->>R: proof (Ed25519 signature over transcript)
    Note over R: Verifies signature, checks route ID is unused, registers route
    R->>E: admitted (empty payload)
    Note over E,R: Stream deadline cleared and packet forwarding begins
```

Details of each step:

1. **`hello`:** Payload is 33 bytes: `modeByte` (`0x00` for `stream`, `0x01` for `datagram`) concatenated with the 32-byte raw Ed25519 public key.
2. **`challenge`:** Relay generates 32 random bytes from `crypto/rand` and sends them as the challenge payload.
3. **Channel binding (`ExportKeyingMaterial`):** Both sides derive a 32-byte transcript from the active TLS 1.3 session:
   - Label: `"EXPORTER-web-derp-admission-stream"` or `"EXPORTER-web-derp-admission-datagram"`
   - Context: the 32-byte random `nonce`
   - Length: 32 bytes

   Binding the signature to the TLS exporter prevents replay and cross-connection relay attacks and commits both sides to the negotiated framing mode.
4. **`proof`:** Connector signs the 32-byte transcript with pure Ed25519 (`crypto.Hash(0)`) and sends the signature.
5. **`admitted`:** Relay verifies the signature, derives `RouteID(pubKey)`, rejects the connection if that route ID is already registered by another active connector, registers the endpoint, and replies with `["admitted", empty bytes]`.

When the held control connection closes, the relay deletes the endpoint registration and tears down all active routes pointing to it.

## Client SNI routing and data flow

```mermaid
sequenceDiagram
    participant C as QUIC v1 or v2 client
    participant R as web-derp relay
    participant E as web-derp connect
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

On receiving a forwarded packet for an unseen `routeID`, `web-derp connect` dials a dedicated connected UDP socket (`net.DialUDP`) to the operator-configured `-backend`. Every client therefore appears to the backend QUIC server with its own distinct local source port, preserving QUIC connection demultiplexing and peer-address tracking at the backend.

Each route is kept alive for `2 minutes` (`RouteLifetime`) after the last packet in either direction, up to `1,024` active routes (`MaxRoutes`).

## Framing modes (`stream` vs. `datagram`)

Every forwarded inner UDP datagram is prefixed with its **4-byte big-endian `routeID`**.

### `stream` mode (default, `modeByte = 0x00`)

Forwarded packets reuse the same bidirectional QUIC stream opened during admission:

| Field | Size | Encoding |
| --- | --- | --- |
| Record length | 2 bytes | Big-endian `uint16`, equal to `4 + len(payload)` (max `65535`) |
| Route ID | 4 bytes | Big-endian non-zero `uint32` |
| Original UDP payload | 1–65,531 bytes | Untouched inner QUIC UDP datagram |

- Records are bounded to 65,535 bytes total (including the 4-byte route ID) and rejected if shorter than 5 bytes.
- Writes use a 5-second deadline; a write failure closes the held connection with application error code `1` (`"packet stream write failed"`).
- Because QUIC streams segment records across outer packets automatically, `stream` mode accommodates inner payloads up to the record limit.

### `datagram` mode (`-mode datagram`, `modeByte = 0x01`)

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
