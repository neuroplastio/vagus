---
group: Reference
order: 30
nav: Security and threat model
description: Trust boundaries, certificate pinning, key roles, threat scenarios, and security checklist
---

# Security and threat model

Trust boundaries, cryptographic controls, threat scenarios, and residual risks of vagus. To report a vulnerability, follow [neuroplastio's security policy](https://github.com/neuroplastio/.github/blob/main/SECURITY.md): email [security@neuroplast.io](mailto:security@neuroplast.io) instead of opening a public issue.

[Browser admission](admission.md) layers origin checks, single-use ticket hostnames, source rate limits, and optional Cloudflare Turnstile verification onto this baseline model.

## Security goals and non-goals

vagus exposes a private or NATed QUIC v1 or v2 service through a public UDP relay with four security properties:

1. **The route ID pins the service certificate.** A service hostname (`<route-id>.<domain>`) embeds the base32 SHA-256 hash of its Ed25519 identity key. That identity key signs the service's leaf certificates, allowing clients that know only the hostname to distinguish the service from any other party, including the relay operator. vagus clients enforce pinning by default.
2. **End-to-end application TLS.** Application TLS terminates at the service. The relay never holds the service's leaf keys and cannot decrypt application traffic. Against pinning clients, the relay cannot impersonate the service.
3. **Authenticated route ownership.** A connector claims a route ID only by proving possession of the corresponding identity key with a signature bound to its control TLS session.
4. **Backend isolation.** `vagus connect` forwards client traffic exclusively to the single UDP address configured in `-backend`. The relay cannot redirect it to another host or port.

Properties 1 and 2 hold only for clients that pin. Clients that opt out (see [Opting out of pinning](#opting-out-of-pinning)) trust the relay operator, as any TLS client trusts the DNS operator of a service's domain.

Non-goals:

- **Metadata privacy:** The relay observes server names, client and connector IP addresses and ports, packet sizes, counts, direction, and timing, and for a browser session over WebSocket, the page's `Origin`.
- **Application authorization:** User authentication, authorization, and device pairing belong to the service. A route ID is not a secret because it travels in plaintext SNI and DNS queries.
- **Connector allowlisting:** The relay verifies that a connector owns the key for the route ID it claims, not whether that key is authorized to use the relay.

## Certificate pinning

The service's Ed25519 identity key vouches for its TLS leaf certificates through two mechanisms (`pkg/pin` and `pkg/pin/pintls`):

- **Signed statements:** The identity key signs the SHA-256 hashes and validity windows of up to 4 current and upcoming leaf certificates, as many Noise static keys valid alongside them, and up to 2 KiB of application data. The connector publishes the statement to the relay, which serves it at `GET /v1/statements/<route-id>` on its HTTPS listener. Because statements are self-authenticating, any transport can deliver them (the relay, an application server, or an out-of-band invitation). Browsers verify the signature and key hash against the route ID and pass the hashes to WebTransport's `serverCertificateHashes`.
- **Leaf certificate extension:** Each leaf embeds the identity key's signature over the leaf's SubjectPublicKeyInfo in a non-critical X.509 extension (`pintls.ExtensionOID`, currently `2.25.1466905015`; before v0.1.0 this OID moves under neuroplastio's IANA Private Enterprise Number, which is a wire break). Go clients verify this extension during the TLS handshake via `pintls.ClientConfig(routeID, base)` without fetching a statement.

Each signature uses a distinct domain-separation context (`"vagus statement v1\x00"` and `"vagus leaf v1\x00"`), preventing cross-use between statements, leaf extensions, and control admission proofs.

Leaves are self-signed ECDSA P-256 certificates valid for 13 days, staying below the 14-day browser cap on hash-pinned certificates. The keyring (`vagus connect -leaf-dir` or `pintls.Keyring`) generates the next leaf when the newest has under 6 days left and immediately includes it in the statement. It switches to serving the next leaf when the active leaf has under 24 hours left, so each new leaf appears in statements for days before clients encounter it. A cached statement remains valid until its listed leaves expire. A browser offline for two weeks must fetch a fresh statement.

Verification refusals are reported by code:

- `no-statement`: no statement available for the route.
- `wrong-route`: statement or leaf not signed by the route ID's key.
- `no-valid-leaf`: no listed leaf is valid now, or a leaf's validity is 14 days or longer.
- `malformed`: bytes fail statement decoding.
- `no-webtransport`: browser lacks `WebTransport`.
- `no-hash-pinning`: browser's `WebTransport` ignores `serverCertificateHashes` and would fall back to Web PKI.
- `no-ed25519`: browser WebCrypto lacks Ed25519 (JavaScript verifier only).

The Go and JavaScript verifiers share the test vectors in `pkg/pin/testdata/vectors.json`.

**Statement replay:** Statements carry no built-in sequence number or replay protection. A relay can serve an older statement signed by the service. Because the relay lacks the leaf private keys, replaying an older statement causes denial of service rather than interception, unless a listed leaf's private key also leaked (in which case exposure lasts until that leaf expires). Applications requiring statement freshness can embed a sequence number or expiry inside the statement's signed `data` field.

**Page origin trust:** In browsers, pinning verification executes inside the web page. Whoever serves the page controls what code runs, so pinning protects the page from the relay, not from its own origin. Serve web pages from an origin you trust, not from an untrusted relay.

### Browser sessions over WebSocket

A page that can't use WebTransport reaches a connector that accepts sessions through a WebSocket to the relay's HTTPS origin. That WebSocket's TLS ends at the relay, so the relay pins nothing there. Inside it, the page runs Noise NK (`Noise_NK_25519_ChaChaPoly_SHA256`) to a Noise static key the route's signed statement lists, with the route ID in the handshake's prologue. The service's keyring makes one Noise key per leaf with the leaf's validity, so a replayed old statement exposes no more than a replayed leaf.

- **The relay sees** what it sees of any route (addresses, sizes, timing) and the WebSocket's `Origin` header and URL (a ticket or the route ID). It reports the `Origin` to the connector; an application uses it as it would a browser's `Origin`, to refuse other sites' pages, and not as proof of who the client is.
- **The relay cannot** read or change the session's path or streams, or answer as the service: it lacks the Noise private keys, and the statement it would need to forge is signed by the identity key.

### Opting out of pinning

A client opts out of pinning by validating the service against browser or system PKI (`trustRelayOperator: true` in the browser client, or standard CA verification in a native client for `<route-id>.<domain>`). Whoever controls DNS for the relay's domain (the relay operator) can obtain a CA-trusted certificate for any hostname under that domain and impersonate the service. Opting out is safe only when you trust or operate the relay.

## Trust boundaries and TLS separation

vagus maintains two independent TLS 1.3 connections with separate keys:

```mermaid
flowchart LR
    subgraph ClientSide["Client"]
        c_app["Application TLS 1.3<br/>pins the route's leaf"]
    end

    subgraph RelaySide["vagus relay"]
        r_pub["Public UDP socket<br/>reads QUIC Initial SNI<br/>(version-specific public salt)"]
        r_ctrl["Control QUIC/TLS 1.3<br/>ALPN: vagus/1<br/>terminates control TLS"]
    end

    subgraph EndpointSide["vagus connect"]
        e_ctrl["Control QUIC/TLS 1.3<br/>verifies relay cert<br/>signs Ed25519 proof"]
        e_udp["Per-client UDP sockets<br/>fixed -backend only"]
    end

    subgraph BackendSide["QUIC service"]
        b_app["Application TLS 1.3<br/>holds the leaf key"]
    end

    c_app -- "End-to-end QUIC<br/>(untouched UDP)" --> r_pub
    r_pub -. "4-byte return-route ID + raw UDP" .-> r_ctrl
    r_ctrl <-->|Control TLS 1.3 tunnel| e_ctrl
    e_ctrl -. "strip return-route ID" .-> e_udp
    e_udp -- "Local UDP" --> b_app
```

| Property | Application TLS (client to service) | Control TLS (connector to relay) |
| --- | --- | --- |
| Terminates at | Client and service | `vagus connect` and `vagus relay` |
| Minimum version | TLS 1.3 when pinned | TLS 1.3 |
| ALPN | Application protocol (such as `h3`) | `vagus/1` |
| Server authentication | Leaf certificate pinned to route ID | Relay certificate verified against system roots or `-ca` |
| Client authentication | Defined by application | Ed25519 signature over TLS exporter transcript |

## Keys and credentials

| Key | Location | Role |
| --- | --- | --- |
| Identity key (`endpoint.pem`) | Connector host (`0600`) | Its SHA-256 derives the route ID. Proves route ownership to the relay and signs statements and leaf certificates. |
| Leaf keys (`-leaf-dir`: `key.pem`, `keyring.msgp`) | Connector host: `keyring.msgp` `0600`; `cert.pem` and `key.pem` `0640` for a service in the connector's group; directory `0750` | ECDSA P-256 private keys for current and upcoming leaf certificates, and an X25519 Noise key beside each (`keyring.msgp` only). The service presents the active leaf; an embedded connector answers browser sessions with the Noise keys. |
| Relay TLS private key | Relay host | Authenticates `-control` to connectors and the HTTPS listener to browsers, for the relay's own hostnames only. |
| Relay ACME account key | Relay host (when using ACME) | Issues and revokes the relay certificate. |
| Turnstile secret | Relay host (when Turnstile is enabled) | Verifies browser challenge tokens with Cloudflare Siteverify. |
| Pass client key | The client (a browser's non-extractable WebCrypto key) | Signs each request for a ticket with a route's pass or a relay's clearance, so neither admits anybody alone. |
| Clearance key | Relay memory (a fresh random key each start) | Seals the clearances the relay issues after a passed challenge; a restart invalidates them. |

### Channel-bound admission

During control admission (`pkg/connector/protocol`), the relay sends a random 32-byte nonce. Both sides derive a 32-byte transcript from their control TLS 1.3 session via `ExportKeyingMaterial` with label `"EXPORTER-vagus-admission-" + mode` (`stream` or `datagram`) and the nonce as context. The connector signs that transcript with its identity key ([`link.go`](../pkg/connector/protocol/link.go): `challenge`, `Prove`, `Admit`).

Binding the proof to the TLS session, nonce, and framing mode prevents:

- Replaying a captured proof on a new connection.
- Relaying a proof from an attacker-terminated session to the real relay, since the two TLS sessions export different transcripts.
- Modifying the negotiated framing mode in transit.

See [Control link and admission (`vagus/1`)](protocol.md#control-link-and-admission-vagus1) for wire details.

## Threat model

### 1. Compromised or curious relay

**Capabilities:** Full control of `vagus relay`, its keys, and all traffic traversing `-public`, `-control`, and its HTTPS listener.

- **Sees:** Server names (`<route-id>.<domain>`), client and connector IP addresses and ports, packet sizes, counts, direction, timing, public route statements, the `Origin` and URL of browser sessions over WebSocket, and the client key of a route's pass or a relay's clearance, which stays the same across that client's requests.
- **Can do:** Drop, delay, reorder, duplicate, or corrupt datagrams; refuse admission or disconnect connectors; withhold statements or serve older signed statements; send fabricated datagrams down a connector's link to its configured `-backend`.
- **Cannot do (for pinning clients):** Decrypt application traffic, HTTP/3 headers, WebTransport payloads, or WebSocket sessions' Noise traffic; impersonate the service; forge statements; reach any host or port other than `-backend`.
- **For clients opting out of pinning:** The relay operator can impersonate the service (see [Opting out of pinning](#opting-out-of-pinning)).
- **Residual risks:** Traffic metadata, availability loss, and packet floods toward `-backend` (bounded to 1,024 active client routes per connector).

### 2. Network attacker

**Capabilities:** Passive observation and active modification, dropping, or replay of packets on the path between client and relay or between connector and relay.

- **Client to relay:** Observers see plaintext SNI and packet metadata (standard for QUIC without ECH). Forged packets fail inner QUIC authentication. Spoofed Initial packets from distributed sources can contend for relay table capacity (see threat 4).
- **Connector to relay:** Protected by TLS 1.3. The connector validates the relay certificate against system roots or exclusively against `-ca`.

### 3. Unauthorized connector

**Capabilities:** Network reachability to `-control` with an attacker-generated Ed25519 key.

- **Can do:** Claim its own route ID and consume relay connector slots, memory, and bandwidth.
- **Cannot do:** Claim another service's route ID without its identity key.
- **Mitigation:** Restrict UDP access to `-control` to authorized connector IPs on private relays.

### 4. Abusive clients and floods

Built-in bounds in `pkg/relay` and `pkg/connector/protocol`:

| Surface | Limit | Effect |
| --- | --- | --- |
| Connectors | 1,024 concurrent | Caps control connections |
| Unknown UDP peers | At least 1,200 bytes with QUIC v1 (`0xc0`) or v2 (`0xd0`) Initial header | Discards junk before allocation or cryptography |
| Pending Initials | 128 total (4 per IPv4 address or IPv6 `/64`), 3-second TTL | Caps Initial reassembly memory |
| Initial flight CRYPTO data | 8 packets, 16 KiB; `PADDING`, `PING`, and `CRYPTO` frames only; conflicting overlaps rejected | Caps per-flight buffering |
| Client routes | 1,024 total, 2-minute idle expiry | Caps relay route table and connector UDP sockets |
| Connector outbound queue | 128 packets, dropped when full | Prevents one stalled connector from blocking others |
| Control messages | Per-field limits checked before allocation (at most 4 KiB), 10-second handshake deadline, 2 concurrent streams | Bounds pre-admission memory |
| Statement reads | 120 per minute per IPv4 address or IPv6 `/64` across 4,096 buckets | Limits HTTPS statement load per source |
| Ticket requests with a pass | Body at most 512 bytes; 10 per minute per client key, 4,096 client keys and 1,024 for one route's passes or one origin's clearances; each signed time taken once, within 2 minutes | Bounds challenge-free admission per pass and replay of a captured request |

`vagus relay -disable-per-source-limits` lifts every limit in this table that applies per IPv4 address or IPv6 `/64`, and keeps the relay-wide ones. It exists for [load tests](performance.md#measure-a-relay-vm) from a few machines: a public relay never runs with it.

**Residual risk:** Pending and active route tables are shared across all routes, so distributed spoofed Initial floods can exhaust table capacity. Apply UDP rate limiting at the network edge on public relays.

### 5. Stolen identity key

**Capabilities:** Attacker possesses the service's `endpoint.pem`.

- **Impact:** The identity key defines the route. The attacker can sign valid leaf certificates and statements, take over the route from the legitimate connector at any time (since the newest link wins), and impersonate the service. Pinning cannot distinguish the attacker from the legitimate service. When displaced, the legitimate connector exits with `another connector with this route's key took the route over`. Treat an unexpected occurrence of this error as a key compromise.
- **Recovery:** Generate a new identity key with `vagus keygen`, producing a new route ID. Distribute the new hostname to clients (for example by re-pairing) and retire the compromised key.
- **Prevention:** Keep `endpoint.pem` mode `0600` on the service host and protect backups with equivalent access controls.

A stolen leaf private key alone has narrower impact: the attacker can impersonate the service only to clients holding a statement listing that leaf, and only until the leaf expires (at most 13 days).

### 6. Shared source addresses

Return routing maps clients by UDP `IP:port`. Another host behind the same NAT cannot hijack a client's route unless it can also receive UDP packets sent to that exact `IP:port`. A client whose source address changes mid-session loses its route and must open a new connection.

### 7. Lost relay host

The relay VM, disk, or state directory is destroyed.

- **No irreplaceable state:** Reinstall the binary, reissue the relay certificate from ACME or your CA, and restore any Turnstile secret from your secret store.
- **In-memory state lost:** Active routes, published statements, browser admission tickets, and pending native handoff invitations (whose wrapping key is generated per process) disappear.
- **Immediate impact:** All relayed sessions drop. Supervised `vagus connect` units restart and reconnect. An embedded connector should redial when `Conn.Done` closes, unless `Err` is `ErrReplaced`.
- **After rebuild:** Connectors reclaim the same route IDs from their own identity keys and republish statements. Hostnames, pins, and client pairings remain valid. Reissue pending handoff invitations.
- **Unaffected:** Direct peer-to-peer connections established outside the relay continue running.
- **Mitigation:** Automate rebuilds and deploy a second relay site under a separate domain (see [Recovering from a lost relay host](self-hosting.md#recovering-from-a-lost-relay-host)).

### 8. Leaked relay credentials

The relay host holds its TLS private key and certificate (for its own hostnames), its ACME account key, and any Turnstile secret. No connector identity keys, leaf keys, or user traffic live on the relay.

- **With network position or DNS control:** An attacker can impersonate the relay to connectors and browsers, gaining the capabilities of threat 1 (metadata, dropping, delaying). Connector admission proofs are channel-bound to the attacker's TLS session and cannot be replayed to the real relay.
- **Pinning clients:** Remain protected end to end because the attacker holds neither the identity key nor the leaf keys.
- **Clients opting out of pinning:** Remain protected from the leaked key alone provided the relay certificate contains no wildcard.
- **ACME account key:** Enables revoking the relay's certificate (denial of service).
- **Turnstile secret:** Allows verifying tokens as the relay, not forging valid browser tokens.
- **Recovery:** Revoke and replace the relay certificate with a new key, replace the ACME account, and rotate the Turnstile secret. Clients and connectors need no changes.
- **Prevention:** Never issue a wildcard certificate for the relay. Publish a CAA record on the relay hostname restricted to your CA and ACME `accounturi`, updating it when rotating accounts. See [Recovering from leaked relay credentials](self-hosting.md#recovering-from-leaked-relay-credentials).

### 9. Impersonated handoff service

[Native handoff](native-handoff.md) encrypts the route into the invitation's URL fragment under a key released by the handoff service upon presenting the ticket. The service sees only the ticket, never the encrypted route.

- An impostor learns no route from HTTP requests alone.
- Returning a wrong key causes AEAD decryption failure (`invalid sealed route`), so an impostor cannot substitute a different route.
- An impostor answering the original offer chooses that invitation's key. If it later obtains the full invitation URL (including the fragment), it can decrypt the route even after the 5-minute expiry.
- Native peers authenticate each other on their subsequent connection. Handoff exchanges only the initial dialing route.

## Security checklist

- **Enforce pinning:** Run connectors with `-leaf-dir` (or `pintls.Keyring`), dial from browsers with `relayURL` or `statement`, and dial from Go clients with `pintls.ClientConfig`. Opt out only when you trust the relay operator.
- **Protect private keys:** Keep `endpoint.pem` mode `0600` owned by the connector's user, give the leaf directory only to the connector's user and the service's group (`vagus connect` makes it `0750`, with `keyring.msgp` `0600` and the served leaf `0640`), and isolate the relay's TLS key to the relay user. Never commit private keys.
- **Restrict the relay certificate:** Never use a wildcard certificate on the relay. Add a CAA record bound to its ACME account.
- **Firewall `-control`:** Restrict UDP access to your connectors' IP addresses on private relays.
- **Scope `-backend` narrowly:** Bind `-backend` to loopback or a dedicated interface serving only the intended service.
- **Authorize at the application layer:** Treat route IDs as public identifiers, not secrets.
- **Serve web pages from trusted origins:** When using a Content Security Policy, include `'unsafe-webtransport-hashes'` in `connect-src`.
