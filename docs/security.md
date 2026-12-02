# Security and threat model

This document defines the trust boundaries, cryptographic controls, threat model, and residual risks of `vagus`.

[Browser route admission](admission.md) adds relay-configured origin checks, temporary hostnames, source limits and optional Turnstile verification.

## Security goals and non-goals

`vagus` is designed to expose a private or NATed QUIC v1 or v2 service through a public UDP relay with three core properties:

1. **End-to-end application confidentiality and authenticity:** Application TLS terminates strictly at the backend service. The relay never holds the backend's TLS private key and cannot decrypt application payloads.
2. **Cryptographic route ownership:** An endpoint's public hostname (`<route-id>.<domain>`) is derived from its Ed25519 public key and claimed via a channel-bound challenge-response proof.
3. **Strict backend blast-radius isolation:** `vagus connect` forwards traffic only to a single, operator-configured UDP address (`-backend`). The relay cannot instruct a connector to reach arbitrary internal hosts or ports.

**Explicit non-goals:**

- **Metadata privacy / traffic-analysis resistance:** The relay observes SNI hostnames, IP addresses, UDP ports, packet sizes, and timing.
- **Application authorization or pairing:** Client authentication, browser pairing, URL routing, and certificate distribution or WebTransport hash pinning belong to the backend application.
- **Relay-side endpoint allowlisting:** `vagus relay` verifies that a connector owns the Ed25519 key for the route ID it claims, not whether that key is authorized to use the relay.

## Trust boundaries and TLS separation

`vagus` maintains two independent TLS 1.3 connections with separate certificates and trust roots:

```mermaid
flowchart LR
    subgraph ClientSide["Client"]
        c_app["Application TLS 1.3<br/>verifies backend cert<br/>or WebTransport hash"]
    end

    subgraph RelaySide["vagus relay"]
        r_pub["Public UDP socket<br/>reads QUIC Initial SNI<br/>(version-specific public salt)"]
        r_ctrl["Control QUIC/TLS 1.3<br/>ALPN: vagus/1<br/>terminates control TLS"]
    end

    subgraph EndpointSide["vagus connect"]
        e_ctrl["Control QUIC/TLS 1.3<br/>verifies relay cert<br/>signs Ed25519 proof"]
        e_udp["Per-client UDP sockets<br/>fixed -backend only"]
    end

    subgraph BackendSide["Backend service"]
        b_app["Application TLS 1.3<br/>holds service private key"]
    end

    c_app -- "End-to-end QUIC<br/>(untouched UDP)" --> r_pub
    r_pub -. "4-byte route ID + raw UDP" .-> r_ctrl
    r_ctrl <-->|Control TLS 1.3 tunnel| e_ctrl
    e_ctrl -. "strip route ID" .-> e_udp
    e_udp -- "Local UDP" --> b_app
```

| Property | Application TLS (client ↔ backend) | Control TLS (connector ↔ relay) |
| --- | --- | --- |
| Termination points | Client and backend QUIC service | `vagus connect` and `vagus relay` |
| Minimum TLS version | Controlled by client and backend | TLS 1.3 (`tls.VersionTLS13`) |
| ALPN | Controlled by application (e.g. `h3`) | `vagus/1` |
| Server authentication | Backend certificate or WebTransport leaf hash | Relay `-cert` / `-key`, verified via system roots or `-ca` |
| Client / endpoint authentication | Controlled by application | Ed25519 challenge-response bound to TLS exporter |

## Cryptographic controls and key material

| Key / credential | Where it lives | Protection and role |
| --- | --- | --- |
| Backend TLS private key | Backend service only | Authenticates the service to clients and protects inner QUIC payloads end-to-end. Never shared with `relay` or `connect`. |
| Endpoint Ed25519 identity (`endpoint.pem`) | Connector host (`0600` PKCS#8 PEM; `bootstrap` dir `0700`) | Derives `<route-id>` as lowercase unpadded base32 of `SHA-256(pubKey)`. Proves route ownership during admission without a central registry. |
| Relay control TLS key (`control.key` / `control.pem`) | Relay host | Authenticates `-control` to connectors over TLS 1.3 (`ALPN: vagus/1`). Connectors verify against system roots or `-ca`. |

### Channel-bound admission

During admission (`pkg/endpoint/protocol`), the relay sends a fresh 32-byte random nonce from `crypto/rand`. Both sides derive a 32-byte transcript via TLS 1.3 `ExportKeyingMaterial` with label `"EXPORTER-vagus-admission-" + mode` (`stream` or `datagram`) and context `nonce`. The connector signs this transcript with Ed25519.

Binding the proof to the active TLS session, nonce, and framing mode prevents:

- Replaying a captured proof on a new connection
- Forwarding an endpoint's proof across a MitM relay connection
- Downgrading or switching the framing mode (`stream` vs. `datagram`) in transit

See [Protocol](protocol.md#control-connection-and-admission-vagus1) for the exact handshake sequence and wire encoding.

## Threat model

### 1. Compromised or honest-but-curious relay

**Capabilities:** Full control over `vagus relay`, its control TLS key, and all UDP packets traversing `-public` and `-control`.

- **What the relay can observe:**
  - Client SNI hostnames (`<route-id>.<domain>`), because QUIC Initial packets use the public salt specified for their version.
  - Client and connector IP addresses and UDP ports.
  - Packet sizes, counts, direction, and timing (traffic analysis).
- **What the relay can disrupt:**
  - Drop, delay, reorder, duplicate, or corrupt client or backend UDP datagrams (denial of service).
  - Refuse admission or disconnect an endpoint.
  - Attempt an active MitM or send fabricated UDP packets tagged with route IDs down an admitted control link to the connector's single fixed `-backend`.
- **What the relay cannot do:**
  - Read decrypted application traffic, HTTP/3 headers, or WebTransport payloads.
  - Impersonate the backend service to clients that validate the backend certificate or WebTransport leaf hash.
  - Pivot into the connector's private network beyond the single concrete UDP `-backend` configured by the operator.
- **Residual risks:** Metadata exposure, availability dependence on the relay, and traffic amplification/flooding toward the single configured `-backend` (bounded by `MaxRoutes = 1,024` backend UDP sockets).

### 2. Passive or active network attacker

**Capabilities:** Sniffing, dropping, replaying, or modifying UDP packets on the client ↔ relay or connector ↔ relay path.

- **Client ↔ relay path:**
  - Passive observers can read the QUIC Initial SNI and traffic metadata, the same as any non-ECH QUIC connection. Inner payloads remain protected by application TLS 1.3.
  - Active attackers injecting forged packets fail inner QUIC authentication, though spoofed UDP Initial packets from many source tuples can compete for the relay's pending-flight and route tables (see DoS below).
- **Connector ↔ relay path:**
  - Protected by TLS 1.3 (`ALPN: vagus/1`). Connectors verify the relay certificate against system roots or `-ca`, blocking passive decryption and active MitM on the control tunnel.
  - Passing `-ca` replaces the system root pool for that connection with the provided PEM bundle.

### 3. Unauthorized endpoint connecting to `-control`

**Capabilities:** Network reachability to the relay's `-control` UDP port with an attacker-generated Ed25519 key.

- **Impact:** Because the relay does not enforce an endpoint allowlist, any reachable host can register its own derived `RouteID` and consume relay memory, bandwidth, and shared `MaxRoutes` capacity.
- **What it cannot do:** Claim another service's `<route-id>.<domain>` without possessing that service's Ed25519 private key (SHA-256 preimage resistance).
- **Mitigation:** If operating a private relay, restrict `-control` using host/network firewall rules or bind `-control` on a private interface/VPN.

### 4. Abusive public clients and denial of service

**Capabilities:** High-rate UDP traffic or spoofed QUIC Initial packets sent to `-public`.

Built-in bounds in `pkg/relay` and `pkg/endpoint/protocol` limit per-packet work and memory growth:

| Surface | Bound in code | Effect |
| --- | --- | --- |
| Registered endpoints | `1,024` concurrent endpoints | Caps control connections and memory on `-control` |
| Unknown-peer packet filter | Requires a datagram of at least 1,200 bytes and the Initial header for v1 (`0xc0`) or v2 (`0xd0`) | Small or non-Initial junk packets are dropped before allocation or crypto |
| Pending Initial handshakes | `128` concurrent peers (`4` per IPv4 / IPv6 `/64`), `3s` TTL | Caps memory spent reassembling incomplete flights and prevents single-IP port exhaustion |
| Per-flight CRYPTO buffer | `8` packets, `16 KiB` data; only `PADDING`, `PING`, `CRYPTO` frames; conflicting overlaps rejected | Prevents unbounded buffering and CRYPTO overlap desynchronization |
| Active routes (`MaxRoutes`) | `1,024` routes, `2m` idle expiry (`RouteLifetime`) | Caps route tables and per-client UDP sockets on `connect` |
| Relay per-endpoint outbound queue | `128` packets, drop-on-full | Prevents one stalled connector from blocking the public socket for other endpoints |
| Control messages | Per-field byte limits checked before allocation (at most 4 KiB), `10s` handshake deadline, `2` concurrent bidirectional streams, no unidirectional streams | Bounds pre-admission memory, stream count, and connection dwell time |

**Residual risk:** Because the `128`-entry pending table and `1,024`-entry active route table are shared across all endpoints on a relay, a distributed or source-spoofed QUIC Initial flood against `-public` can exhaust slots and degrade availability for legitimate clients. Operators exposing a public relay should apply standard UDP rate limiting / DDoS mitigation at the network edge.

### 5. Compromised endpoint identity key (`endpoint.pem`)

**Capabilities:** Attacker obtains the Ed25519 private key file used by `vagus connect` or `endpoint.Dial`.

- **Impact:** While the legitimate connector remains connected, the relay rejects duplicate active registrations for the same `RouteID`. Once the legitimate connector disconnects, the attacker can claim `<route-id>.<domain>` and either drop traffic or route clients to an attacker-controlled server.
- **Defense in depth:** Clients validating the backend's independent application TLS certificate (or WebTransport leaf hash) still reject an attacker's backend—preventing silent interception.
- **Recovery:** Generate a new Ed25519 identity with `vagus keygen`, update the service hostname and application certificate, and retire the compromised key.

### 6. Client source-tuple assumptions

Because return routing maps clients by UDP `IP:port`, an attacker sharing a NAT gateway cannot hijack another host's active route unless they can also receive UDP packets addressed to that exact external `IP:port`. Conversely, legitimate clients whose IP or port changes mid-connection (connection migration) lose their route until they reconnect with a new Initial handshake.

## Security checklist for operators and developers

- **Keep certificates strictly separate:** Never reuse `vagus bootstrap` certificates outside localhost development, and never configure application clients to trust the relay's `control.pem`.
- **Protect private keys:** Keep `endpoint.pem` and `control.key` readable only by their service user (`0600`). Ensure `.pem` and `.key` files are never committed to version control.
- **Restrict `-control` for private relays:** Firewall `-control` to authorized connector hosts if you do not want arbitrary Ed25519 endpoints registering routes on your relay.
- **Bind `-backend` narrowly:** Point `-backend` at loopback (`127.0.0.1:<port>`) or a tightly scoped local interface serving only the intended QUIC application.
- **Authenticate clients at the application layer:** A relay hostname (`<route-id>.<domain>`) is not a secret—it appears in plaintext SNI and DNS queries. Always enforce application-level authentication and authorization inside your backend service.
- **Validate backend identity strictly on clients:** Ensure QUIC, HTTP/3, and WebTransport clients verify the backend's certificate chain or pinned leaf hash against `<route-id>.<domain>`. When using WebTransport certificate pinning (`certificateHash` in `pkg/browser` or `web/client.mjs`), deliver the 32-byte SHA-256 leaf digest over a trusted out-of-band channel and rotate the leaf certificate within WebTransport's 14-day validity limit.

## Native handoff

The optional handoff path is a public HTTPS service. Anyone with a native
HTTP client can request an offer. The service receives the ticket on
redemption and can correlate requests by address and time. The encrypted
route stays in the invitation fragment. Anyone holding the full invitation
can recover the route before expiry. The peers authenticate each other on
their native connection. A native offer grants no browser relay bandwidth.
See [native handoff](native-handoff.md) for lifetimes and origin selection.
