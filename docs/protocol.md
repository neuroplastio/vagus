---
group: Reference
order: 20
nav: Protocol
description: Wire specification for the vagus/1 control link, admission, statements, QUIC Initial SNI routing, and packet framing
---

# Protocol

Wire specification for the `vagus/1` control link, QUIC Initial SNI routing, statements, and packet framing implemented in `pkg/connector/protocol`, `pkg/relay`, and `pkg/connector`. For trust boundaries and threat analysis, see [Security and threat model](security.md).

For origin-restricted ticketed routing, see [Browser admission](admission.md).

## Identity key and route ID

Each connector is identified by an Ed25519 key pair (stored as PKCS#8 `PRIVATE KEY` PEM with mode `0600` when created by `vagus keygen` or `vagus bootstrap`).

The DNS route ID is deterministic:

`RouteID(pubKey) = lowercase(base32_no_padding(SHA-256(raw_32_byte_ed25519_public_key)))`

- Uses RFC 4648 base32 without `=` padding, lowercased, yielding 52 DNS-safe characters.
- Combines with the relay's `-domain` suffix to form `<route-id>.<domain>`.
- Because the label derives directly from the public key, replacing a relay or restarting `vagus connect` with the same identity key preserves the exact hostname.

## Control link and admission (`vagus/1`)

The connector dials the relay's control UDP address over QUIC with these parameters:

- TLS 1.3 (`MinVersion: tls.VersionTLS13`)
- ALPN `vagus/1`
- `EnableDatagrams: true`
- `InitialPacketSize: 1452`
- `DisablePathMTUDiscovery: true`
- `KeepAlivePeriod: 10s`

### Control messages

Each control message is a MessagePack map keyed by field name. Messages follow one another directly on a stream without outer framing because each MessagePack value encodes its own length. Message type is determined by position on the stream. Unknown map fields are skipped.

| Message | Sender | Fields |
| --- | --- | --- |
| `hello` | Connector | `mode`: `"stream"` or `"datagram"`; `key`: 32-byte Ed25519 public key (`bin`); `sessions`: whether the connector accepts browser sessions (`bool`) |
| `challenge` | Relay | `nonce`: 32 random bytes (`bin`) |
| `proof` | Connector | `signature`: 64-byte Ed25519 signature (`bin`) |
| `admitted` | Relay | Empty map `{}` |
| `statement` | Connector | `statement`: signed statement, 1 to 4,096 bytes (`bin`) |
| `stored` | Relay | Empty map `{}` |
| `session` | Relay | `origin`: the page's `Origin` header, up to 256 bytes (`str`) |

Admission runs on the first bidirectional stream opened by the connector under a 10-second deadline on both sides: `hello`, `challenge`, `proof`, `admitted`. Readers reject any byte field exceeding its limit before allocation, any map with more than 8 fields, and any string longer than 16 bytes (256 for `session`'s `origin`).

### Admission handshake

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
    Note over R: Verifies signature, registers route (a newer link takes it over)
    R->>E: admitted {}
    Note over E,R: Stream deadline cleared and packet forwarding begins
```

Step-by-step exchange:

1. **`hello`:** Sends the requested framing mode and the connector's 32-byte Ed25519 public key. The relay rejects `datagram` unless the peer negotiated QUIC datagrams.
2. **`challenge`:** Relay sends 32 random bytes from `crypto/rand`.
3. **Channel binding (`ExportKeyingMaterial`):** Both sides derive a 32-byte transcript from the active TLS 1.3 session:
   - Label: `"EXPORTER-vagus-admission-stream"` or `"EXPORTER-vagus-admission-datagram"`
   - Context: the 32-byte `nonce`
   - Length: 32 bytes

   Binding the signature to the TLS exporter prevents replay, cross-connection forwarding, and framing-mode tampering.
4. **`proof`:** Connector signs the 32-byte transcript with pure Ed25519 (`crypto.Hash(0)`).
5. **`admitted`:** Relay verifies the signature, derives `RouteID(key)`, and registers the connector. If an older control link holds that route ID, the relay moves the route to the new link and closes the older link with application error `4` (the newest link wins; application error `2` is retired). If the relay is at its connector limit (`1,024`), it closes the new link with application error `3`. `connector.Dial` returns `ErrRelayFull` for error `3`, and `Conn.Err` returns `ErrReplaced` on a link closed with error `4`.

### Statements

An admitted connector publishes its route's statement (`pkg/pin`; see [Certificate pinning](security.md#certificate-pinning)). Each publication opens a new bidirectional stream, writes `statement`, and waits for `stored`. The relay verifies that the route's identity key signed the statement. If verification fails, the relay resets the stream with stream error `1` and `Publish` returns `ErrStatementRefused`. The relay keeps the latest valid statement until the control link closes and serves it at `GET /v1/statements/<route-id>` on its HTTPS listener.

A statement is a MessagePack map `{statement, signature}`:

- `statement`: an encoded MessagePack map `{key, leaves, noise, data}` where `key` is the 32-byte Ed25519 public key, `leaves` is 1 to 4 maps `{sha256, not_before, not_after}` using MessagePack timestamps, `noise` is 0 to 4 maps `{key, not_before, not_after}` holding 32-byte X25519 static keys for `Noise_NK_25519_ChaChaPoly_SHA256` (`pkg/noise`), and `data` is up to 2,048 bytes of application data. A reader keeps a leaf or a Noise key only while it is valid and was issued for less than two weeks. A `pintls` keyring makes one Noise key per leaf, with the leaf's validity.
- `signature`: the Ed25519 signature over `"vagus statement v1\x00"` concatenated with the `statement` bytes.

A reader decodes the envelope and the statement to find `key`, checks that its route ID is the one expected, then checks the signature over the `statement` bytes as they arrived, never over a re-encoding of them. It uses no other field until both checks pass.

### Passes

A pass is a MessagePack map `{pass, signature}`, at most 256 bytes:

- `pass`: an encoded MessagePack map `{route, client, not_before, not_after}`: the route's 32-byte Ed25519 identity key, the client's 32-byte Ed25519 public key, and its validity as MessagePack timestamps.
- `signature`: the identity key's Ed25519 signature over `"vagus pass v1\x00"` concatenated with the `pass` bytes.

A request for a ticket with a pass is a `POST /v1/routes/<route-id>` with `Content-Type: application/vnd.vagus.admission+msgpack` and a body of at most 512 bytes, a MessagePack map `{pass, at, signature}`: the pass, the time as a MessagePack timestamp in whole milliseconds, and the client key's Ed25519 signature over `"vagus admission v1\x00"`, the lowercase host `<route-id>.<domain>`, a zero byte, and `at` as 8 big-endian bytes of Unix milliseconds. `pkg/pin/testdata/admissions.json` holds vectors that the Go and JavaScript clients share.

### Clearances

A clearance is a MessagePack map `{clearance, mac}`: `clearance` is an encoded MessagePack map `{client, not_before, not_after}` (the client's 32-byte Ed25519 public key and MessagePack timestamps), and `mac` is the HMAC-SHA256, under a key only the relay holds, of `"vagus clearance v1\x00"`, the page's origin, a zero byte, and the `clearance` bytes. A client sends it in a request's `pass` field; only the relay that made it can check it.

### Round-trip probe

`connector.Probe` measures one exchange without claiming a route. It opens a fresh connection, sends `hello` with a throwaway key, waits for `challenge`, and closes the connection.

When an admitted control link closes, the relay deletes the connector registration and tears down all active client routes mapped to it.

## Client SNI routing and data flow

```mermaid
sequenceDiagram
    participant C as QUIC v1 or v2 client
    participant R as vagus relay
    participant E as vagus connect
    participant B as QUIC service

    C->>R: QUIC Initial UDP datagrams (at least 1200 B)
    Note over R: Decrypts Initial with version-specific salt and DCID
    Note over R: Reassembles CRYPTO frames (up to 8 pkts, 16 KiB) and reads SNI
    Note over R: Allocates 32-bit return-route ID and maps client IP:port
    R->>E: Forward buffered original Initial datagrams tagged with return-route ID
    Note over E: Opens dedicated connected UDP socket for return-route ID
    E->>B: Write untouched client Initial datagrams
    B->>E: Service QUIC ServerHello and Handshake UDP datagrams
    E->>R: Forward datagrams tagged with return-route ID
    R->>C: Write UDP datagrams to client IP:port
    Note over C,B: Subsequent packets bypass Initial inspection via client address map
```

### QUIC Initial inspection

When a datagram arrives on the relay's `-public` UDP socket from an unknown `IP:port`:

1. **Header filter:** Accepts datagrams of at least 1,200 bytes whose wire version and high header nibble identify a client Initial: `0x00000001 / 0xc0` for QUIC v1 and `0x6b3343cf / 0xd0` for QUIC v2.
2. **Initial decryption:** Derives the client Initial secret from the destination connection ID and the version's public salt. Key, IV, and header-protection labels use prefix `quic ` for v1 and `quicv2 ` for v2. Both versions encrypt the Initial payload with AES-128-GCM ([RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2), [RFC 9369 §3](https://www.rfc-editor.org/rfc/rfc9369.html#section-3)).
3. **CRYPTO reassembly:** Walks `PADDING` (`0`), `PING` (`1`), and `CRYPTO` (`6`) frames into a 16 KiB reassembly buffer while buffering up to 8 original datagrams to support multi-packet `ClientHello` flights (such as post-quantum key shares). Any unexpected frame type aborts the pending flight.
4. **TLS `ClientHello` SNI parsing:** Once contiguous `CRYPTO` bytes cover the `ClientHello` handshake message (type `1`), scans TLS extensions for `server_name` (extension `0`, host name type `0`).
5. **Route binding:** Lowercases the SNI, strips `.<domain>`, looks up the admitted connector, allocates a non-zero `uint32` return-route ID, records `clientAddr -> route` and `returnRouteID -> route`, and enqueues all buffered original UDP datagrams untouched onto the connector's 128-packet outbound queue.

### Per-client backend sockets

When `vagus connect` receives a forwarded packet with a new return-route ID, it opens a dedicated connected UDP socket (`net.DialUDP`) to `-backend`. Each client appears to the service from a distinct local UDP port, preserving QUIC demultiplexing and peer-address tracking.

Each client route expires after `2 minutes` (`RouteLifetime`) of inactivity in both directions, up to `1,024` active routes (`MaxRoutes`).

## Framing modes

Every forwarded inner UDP datagram is prefixed with its 4-byte big-endian non-zero `uint32` return-route ID.

### Stream mode

Default mode (`-mode stream`). Forwarded packets reuse the bidirectional QUIC stream opened for admission:

| Field | Size | Encoding |
| --- | --- | --- |
| Record length | 2 bytes | Big-endian `uint16`, equal to `4 + len(payload)` (maximum `65535`) |
| Return-route ID | 4 bytes | Big-endian non-zero `uint32` |
| Original UDP payload | 1 to 65,531 bytes | Untouched inner QUIC UDP datagram |

- Records must be 5 to 65,535 bytes total (including the 4-byte return-route ID).
- Stream writes use a 5-second deadline. A write failure closes the control link with application error `1` (`"packet stream write failed"`).
- QUIC stream segmentation splits large records across outer packets automatically.

### Datagram mode

Enabled with `-mode datagram`. Forwarded packets travel inside QUIC `DATAGRAM` frames (RFC 9221):

| Field | Size | Encoding |
| --- | --- | --- |
| Return-route ID | 4 bytes | Big-endian non-zero `uint32` |
| Original UDP payload | Variable | Untouched inner QUIC UDP datagram |

- QUIC `DATAGRAM` frames preserve packet boundaries, so no length prefix is added.
- Because the control link disables Path MTU Discovery with a fixed 1,452-byte outer UDP payload, `4 + len(payload)` must fit within the connection's `MaxDatagramPayloadSize`.
- Packets exceeding capacity (`*quic.DatagramTooLargeError`) are dropped without closing the link, and a one-time warning is logged per control link.

## Browser sessions over WebSocket

A page whose network blocks UDP can't use WebTransport. It can reach a connector that accepts sessions (`hello.sessions`, `connector.WithSessions`) through a WebSocket to the relay's own HTTPS origin instead:

1. **Upgrade.** The page opens `wss://<relay-host>/v1/sessions/<ticket>` when the relay requires admission (the ticket from `POST /v1/routes/<route-id>`, consumed once, from the same IP address, with an allowed `Origin`), or `/v1/sessions/<route-id>` otherwise. The WebSocket's TLS ends at the relay.
2. **Stream to the connector.** The relay opens a bidirectional stream on the connector's control link, writes `session` with the page's `Origin`, then copies the WebSocket's binary messages to the stream and the stream's bytes to the page as binary messages, unread. Either side closing ends both: a normal WebSocket close sends the stream's FIN, anything else resets it.
3. **Noise inside.** On that byte stream, each Noise message follows its length in 2 bytes, big-endian. The page and the service run `Noise_NK_25519_ChaChaPoly_SHA256` (`pkg/noise`) to one of the Noise static keys the route's statement lists, with the prologue `"vagus session v1\x00"` followed by the route ID. The page's first payload is `{path}`, the path it asks for (starting with `/`, at most 1,024 bytes); the service answers `{}`. The connector tries each of its current Noise keys (`SetNoiseKeys`), so a key keeps working through rotation.
4. **Streams.** Every Noise message after the handshake is one frame (`pkg/session`). A data frame is the byte `0x00`, a 4-byte big-endian stream ID, and the stream's bytes. A control frame is the byte `0x01` and a MessagePack map `{kind, stream, credit, code, reason}`:

| `kind` | Meaning |
| --- | --- |
| `open` | The sender opened `stream`: odd IDs are the page's, even ones the service's, each side's in increasing order |
| `credit` | The sender may receive `credit` more bytes on `stream`, or on the whole session when `stream` is 0 |
| `fin` | The sender wrote all it will on `stream` |
| `reset` | The sender abandoned writing `stream`, with `code` |
| `stop` | The sender won't read `stream` any more, with `code`; the peer's writes to it fail |
| `close` | The sender ends the session, with `code` and `reason` (at most 256 bytes) |
| `ping` | Nothing: each side writes one when it has written nothing for 30 seconds |

Each stream starts with 256 KiB of credit and each session with 1 MiB; receiving past either ends the session. A side refuses a stream past 128 open ones or past 32 waiting to be accepted with `stop` and `reset`, code `0x52`. A service with no room for a session closes it with code `0x42`; a side that finds the protocol broken closes with code `0x01`. An unknown `kind` breaks the protocol.

## Protocol limitations

- **QUIC versions:** New routes must begin with a QUIC v1 or v2 Initial. After route binding, the relay forwards datagrams without inspecting the version.
- **Plaintext SNI required:** Encrypted ClientHello (ECH) hides the server name from the relay and cannot be routed.
- **Tuple-bound return paths:** Return routing keys off the client's UDP `IP:port`. QUIC connection migration and multiplexing multiple services over one client UDP socket are unsupported.
- **No relay-side identity ACL:** Any connector proving possession of an Ed25519 key can claim its own route ID if it can reach `-control`. Restrict `-control` with a firewall or private network for a closed relay.
