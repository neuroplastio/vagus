---
group: Reference
order: 30
nav: Security and threat model
description: what each party can see and do
---

# Security and threat model

This document defines the trust boundaries, cryptographic controls, threat
model and residual risks of vagus. To report a vulnerability, follow
[neuroplastio's security policy](https://github.com/neuroplastio/.github/blob/main/SECURITY.md):
email [security@neuroplast.io](mailto:security@neuroplast.io), never a
public issue.

[Browser route admission](admission.md) adds origin checks, temporary
hostnames, source limits and optional Turnstile verification on top of what
follows.

## Security goals and non-goals

vagus exposes a private or NATed QUIC v1 or v2 service through a public UDP
relay, with four properties:

1. **The route ID is the pin.** A service's name, `<route-id>.<domain>`, is
   the hash of its Ed25519 identity key. That key signs the service's TLS
   certificates, so a client that knows only the name can tell the service
   from anyone else, the relay's operator included. vagus's clients check
   this by default.
2. **End-to-end application TLS.** Application TLS ends at the service. The
   relay never holds the service's TLS keys and can't decrypt its traffic.
   For a client that checks the pin, the relay can't pose as the service
   either.
3. **Route ownership.** A connector claims a name only by proving it holds the
   key the name derives from, in a proof bound to its own TLS session.
4. **Backend isolation.** `vagus connect` forwards traffic to one UDP address
   its operator configured (`-backend`). The relay can't make it reach any
   other host or port.

Properties 1 and 2 hold only for clients that pin. A client that opts out (see
[Opting out](#opting-out-trusting-the-relays-operator)) trusts the relay's
operator, as any client of a TLS service under someone else's domain does.

**Non-goals:**

- **Metadata privacy.** The relay sees server names, IP addresses, ports,
  packet sizes and timing.
- **Application authorization.** Who may use a service, and pairing, belong to
  the service. A route ID is not a secret: it appears in plaintext SNI and
  DNS.
- **Relay-side allowlisting.** The relay checks that a connector owns the key
  for the name it claims, not whether that key may use the relay.

## Pinning: the route ID authenticates the service

The service's identity key vouches for its TLS certificates in two ways
(package [`pin`](../pkg/pin) and [`pin/pintls`](../pkg/pin/pintls)):

- **The statement.** The identity key signs the SHA-256 hashes and validity
  windows of the service's current and next leaf certificates (at most four),
  with up to 2 KiB of the application's own data. The connector publishes it
  to the relay, which serves it at `GET /v1/statements/<route-id>` on its
  HTTPS listener. Because the statement proves itself, it doesn't matter who
  delivers it: the relay, the application's own server, or an invitation. A
  browser checks the signature and that the key hashes to the route ID, and
  then pins the hashes it lists through WebTransport's
  `serverCertificateHashes`.
- **The leaf extension.** Each leaf carries the identity key's signature over
  the leaf's public key, in a non-critical extension
  (`pintls.ExtensionOID`, today `2.25.1466905015`; before v0.1.0 it moves
  under neuroplastio's IANA Private Enterprise Number, which changes the
  wire). A native client checks it during the handshake with
  `pintls.ClientConfig(routeID, …)` and needs no statement.

Both signatures use their own context string (`vagus statement v1`,
`vagus leaf v1`), so neither can stand in for the other or for an admission
proof.

Leaves are ECDSA P-256 and self-signed, and each is valid for 13 days, under
the 14 days browsers accept for a pinned certificate. The connector's keyring
(`vagus connect -leaf-dir`, or `pintls.Keyring` in a Go service) makes the
next leaf when the newest has under 6 days left and lists it in the statement
from then on. It serves a new leaf only when the old one has under a day
left, so a statement lists a leaf for days before any client meets it. A
statement fetched once stays good until its leaves expire, so a browser that
was away for two weeks needs a fresh statement.

**What a check refuses, by name:** no statement for the route
(`no-statement`), a statement or leaf another key signed (`wrong-route`), no
leaf valid now or one valid for 14 days or more (`no-valid-leaf`), and bytes
that aren't a statement (`malformed`). The browser client also refuses when
the browser has no WebTransport (`no-webtransport`), when its WebTransport
ignores `serverCertificateHashes` and would fall back to Web PKI unnoticed
(`no-hash-pinning`), or, in JavaScript, when it has no Ed25519 in WebCrypto
(`no-ed25519`). The Go and JavaScript checks run the same
test vectors (`pkg/pin/testdata/vectors.json`).

**A statement carries no freshness of its own.** A relay can serve an older
statement the service signed. Its leaves are the service's own, and the
relay has none of their keys, so that only denies service, unless a listed
leaf's private key has leaked: then for at most that leaf's remaining
lifetime. An application that needs freshness signs a sequence or an expiry
into the statement's data.

**The page is trusted.** In a browser, the check runs in the page's own code.
Whoever serves the page decides what it checks, so pinning protects a page
from the relay, not from its own origin. Serve the page from an origin you
trust, which is not the relay unless you run the relay.

### Opting out: trusting the relay's operator

A client opts out of pinning when it checks the service against browser or
system PKI instead: `trustRelayOperator: true` in the browser client, or a
native client that verifies a CA-issued certificate for
`<route-id>.<domain>`. Whoever controls DNS for the relay's domain, which is
the relay's operator, can obtain a CA certificate for any name under it and
answer in the service's place. That is what opting out gives up. When you run
the relay yourself, the operator is you.

## Trust boundaries and TLS separation

vagus keeps two independent TLS 1.3 connections with separate keys:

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

    subgraph BackendSide["Backend service"]
        b_app["Application TLS 1.3<br/>holds the leaf's key"]
    end

    c_app -- "End-to-end QUIC<br/>(untouched UDP)" --> r_pub
    r_pub -. "4-byte route ID + raw UDP" .-> r_ctrl
    r_ctrl <-->|Control TLS 1.3 tunnel| e_ctrl
    e_ctrl -. "strip route ID" .-> e_udp
    e_udp -- "Local UDP" --> b_app
```

| Property | Application TLS (client ↔ service) | Control TLS (connector ↔ relay) |
| --- | --- | --- |
| Ends at | The client and the service | `vagus connect` and `vagus relay` |
| Minimum version | TLS 1.3 when pinned | TLS 1.3 |
| ALPN | The application's (such as `h3`) | `vagus/1` |
| Server authentication | The leaf, pinned to the route ID | The relay's certificate, against system roots or `-ca` |
| Client authentication | The application's | Ed25519 proof bound to a TLS exporter |

## Keys and credentials

| Key | Where it lives | Role |
| --- | --- | --- |
| Identity key (`endpoint.pem`) | The connector's host (`0600`) | Its SHA-256 is the route ID. It proves the route to the relay and signs the statement and every leaf. |
| Leaf keys (`-leaf-dir`: `key.pem`, `keyring.msgp`) | The connector's host (`0600`) | ECDSA P-256 keys of the service's current and next leaves. The service presents the current one. |
| The relay's TLS key | The relay's host | Authenticates `-control` to connectors and the HTTPS listener to browsers, for the relay's own hostnames only. |
| The relay's ACME account key | The relay's host, if it uses ACME | Obtains and revokes the relay's certificate. |
| Turnstile secret | The relay's host, if admission uses Turnstile | Verifies browsers' challenge tokens with Cloudflare. |

### Channel-bound admission

During admission (`pkg/endpoint/protocol`), the relay sends a fresh 32-byte
nonce. Both sides derive a 32-byte transcript from their TLS session with
`ExportKeyingMaterial`, label `"EXPORTER-vagus-admission-" + mode` (`stream`
or `datagram`) and the nonce as context, and the connector signs it with its
identity key ([`link.go`](../pkg/endpoint/protocol/link.go): `challenge`,
`Prove`, `Admit`). Binding the proof to the session, the nonce and the
framing mode prevents:

- replaying a captured proof on a new connection;
- forwarding a proof from a connection with an impostor to the real relay,
  since the two sessions export different transcripts;
- switching the framing mode in transit.

See [Protocol](protocol.md#control-connection-and-admission-vagus1) for the
exact sequence.

## Threat model

### 1. A compromised or curious relay

**Capabilities:** full control of `vagus relay`, its keys, and every packet
through `-public`, `-control` and its HTTPS listener.

- **It sees:** server names (`<route-id>.<domain>`), since a QUIC Initial is
  protected only with public keys; client and connector addresses and ports;
  packet sizes, counts, direction and timing; and each route's statement,
  which is public.
- **It can:** drop, delay, reorder, duplicate or corrupt datagrams; refuse
  admission or disconnect a connector; withhold a statement or serve an older
  one; send fabricated datagrams down a connector's link to its one
  `-backend`.
- **It can't,** for a client that pins: read application traffic, HTTP/3
  headers or WebTransport payloads; pose as the service; or forge a
  statement. It never reaches past the connector's `-backend`.
- **For a client that opts out,** the operator can pose as the service, as
  [above](#opting-out-trusting-the-relays-operator).
- **Residual risks:** metadata, availability, and floods toward the
  configured `-backend` (at most 1,024 client routes per connector).

### 2. A network attacker

**Capabilities:** reading, dropping, replaying or changing packets between a
client and the relay, or a connector and the relay.

- **Client to relay:** observers read the server name and metadata, as for
  any QUIC connection without Encrypted ClientHello. Forged packets fail the
  inner QUIC's authentication. Spoofed Initials from many sources can compete
  for the relay's tables (see 4).
- **Connector to relay:** TLS 1.3. The connector checks the relay's
  certificate against system roots, or only against `-ca` when given.

### 3. An unauthorized connector

**Capabilities:** reaching `-control` with a key of its own.

- **It can** claim its own route ID and use the relay's memory, bandwidth
  and slots.
- **It can't** claim another service's name without that service's identity
  key.
- **Mitigation:** for a private relay, allow `-control` from your connectors'
  addresses only.

### 4. Abusive clients and floods

Bounds in `pkg/relay` and `pkg/endpoint/protocol`:

| Surface | Bound | Effect |
| --- | --- | --- |
| Connectors | 1,024 at once | Caps control connections |
| Unknown peers | Only a datagram of at least 1,200 bytes with a v1 (`0xc0`) or v2 (`0xd0`) Initial header | Junk is dropped before allocation or crypto |
| Pending Initials | 128 peers (4 per IPv4 address or IPv6 /64), 3 s each | Caps reassembly memory |
| A flight's CRYPTO data | 8 packets, 16 KiB; `PADDING`, `PING` and `CRYPTO` frames only; conflicting overlaps refused | Bounds buffering |
| Client routes | 1,024, dropped after 2 minutes idle | Caps the route table and the connector's sockets |
| A connector's queue | 128 packets, dropped when full | One stalled connector can't block the others |
| Control messages | Limits on every field before allocation (at most 4 KiB), a 10 s handshake deadline, 2 streams at once | Bounds pre-admission memory |
| Statement reads | 120 a minute per IPv4 address or IPv6 /64, in a table of 4,096 sources | Bounds the HTTPS listener's work per source |

**Residual risk:** the pending and route tables are shared, so a distributed
or spoofed Initial flood can fill them. Rate-limit UDP at the network edge
for a public relay.

### 5. A stolen identity key

**Capabilities:** the attacker holds a service's `endpoint.pem`.

- **Impact:** the key is the route. The attacker can sign leaves and
  statements that every client accepts, and take the route over at any
  time, even from the running connector (the newest link to prove the key
  holds the route), then answer in the service's place. Pinning can't tell
  them apart. A connector that loses its route this way exits with
  `another connector with this route's key took the route over`: if you
  didn't start one, treat that line as this threat.
- **Recovery:** make a new identity (`vagus keygen`). It is a new route ID,
  so a new name: clients learn it the way they learned the first one, such as
  pairing again. Retire the old one.
- **Prevention:** keep the key `0600`, on the service's host, and out of
  backups you don't protect as well.

A stolen leaf key alone is worth much less: the attacker can pose as the
service only to clients holding a statement that lists that leaf, and only
until the leaf expires, in at most 13 days.

### 6. Shared source addresses

Return routing maps clients by UDP address and port. Another host behind the
same NAT can't take over a client's route unless it can also receive packets
sent to that exact address and port. A client whose address changes mid-
connection loses its route until it opens a new connection.

### 7. The relay's host is lost

Its VM, disk or state directory is gone.

- **Nothing clients depend on lives there.** The binary is fetched again, the
  certificate is issued again (by ACME, or your CA), and the Turnstile secret
  comes from wherever you keep it.
- **What lived only in memory** is gone with the process: client routes,
  statements, admission tickets, and pending native handoff invitations
  (their wrapping key is made per process).
- **At once:** every connection through the relay drops, browser sessions
  included. `vagus connect` exits when its link ends and its supervisor
  restarts it; an embedded connector reconnects when its program redials
  (`Endpoint.Done`).
- **After the rebuild:** connectors claim the same route IDs, since a route
  ID is the hash of the connector's key, and publish their statements again.
  Names, pins and pairings are unchanged, and nobody pairs again. Pending
  handoff invitations must be issued again.
- **Unaffected:** native links the peers made directly, not through the
  relay.
- **Mitigation:** a second relay on another site that connectors can move
  to, and a rebuild that runs without you (see
  [Self-hosting](self-hosting.md#when-the-relays-host-is-lost)).

### 8. The relay's credentials leak

Its TLS key and certificate (for the relay's own hostnames only), its ACME
account key and its Turnstile secret. No identity key, leaf key or user data
is on the relay.

- **With network position or control of DNS,** an attacker can pose as the
  relay, to connectors and browsers alike. That gives them the operator's
  powers in 1: metadata, dropping and delaying. A connector's admission proof
  is bound to its session with the impostor, so the impostor can't pass it on
  to the real relay to claim the connector's name there.
- **Pinning clients stay end to end:** the impostor has no identity or leaf
  key, so it can't pose as a service or forge a statement.
- **Clients that opt out stay safe from the key alone,** as long as the
  relay's certificate names only the relay's own hostnames. A wildcard for
  the relay's domain would cover every service under it.
- **The ACME account key** can revoke the relay's certificates: a denial of
  service.
- **The Turnstile secret** lets anyone verify tokens as the relay, not mint
  them.
- **Recovery:** revoke the certificate and issue a new one with a new key;
  replace the ACME account; rotate the Turnstile secret. Nothing changes for
  clients or connectors.
- **Prevention:** never a wildcard on the relay's certificate. Restrict
  issuance for the relay's hostnames with a CAA record naming your CA, with
  `accounturi` bound to the relay's ACME account, and update it when you
  replace the account. See
  [Self-hosting](self-hosting.md#when-the-relays-credentials-leak).

### 9. A fake handoff service

[Native handoff](native-handoff.md) seals a route in the invitation's
fragment, under a key the handoff service releases to whoever presents the
invitation's ticket. The service sees the ticket, never the sealed route.

- An impostor of the service learns no route from the requests it sees.
- Given a wrong key, the recipient's decryption fails (`invalid sealed
  route`), so an impostor can't substitute a route.
- An impostor that answered the issuer's offer chose that invitation's key.
  It still never sees the sealed route, but if the invitation URL later
  reaches it, it can open the route after the five-minute expiry the real
  service would have enforced.
- The peers authenticate each other on their own connection; the handoff only
  tells them where to dial.

## Checklist

- **Pin.** Run connectors with `-leaf-dir` (or a `pintls.Keyring`), dial from
  browsers with a relay URL or a statement, and from native clients with
  `pintls.ClientConfig`. Opt out only where you trust the relay's operator.
- **Protect keys.** `endpoint.pem` and the leaf directory are `0600` and
  belong to the service's user; the relay's keys to the relay's. Never commit
  them.
- **Never a wildcard on the relay's certificate,** and a CAA record bound to
  its ACME account.
- **Restrict `-control`** to your connectors for a private relay.
- **Bind `-backend` narrowly,** to loopback or an interface that serves only
  the intended service.
- **Authorize at the application.** A route ID is not a secret.
- **Pages:** serve the page from an origin you trust. A page with a
  Content-Security-Policy allows pinned WebTransport with
  `'unsafe-webtransport-hashes'` in `connect-src`.
