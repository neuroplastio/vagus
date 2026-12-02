---
group: Reference
order: 10
nav: Operations
description: the CLI reference, Docker Compose, framing modes, supervision and limits
---

# Operations

This is the reference for running `vagus relay` and `vagus connect`: topology, containers, DNS, certificates, the CLI, framing modes, supervision and limits. For a step-by-step setup on a server of your own, start with [Self-hosting](self-hosting.md).

## Deployment topology

A production deployment runs `vagus relay` on a host with a public IP address and two reachable UDP ports, while each backend host runs `vagus connect` alongside its QUIC application.

```mermaid
flowchart TB
    subgraph Internet["Public network"]
        clients["QUIC / HTTP/3 / WebTransport clients<br/>resolve *.relay.example.com"]
    end

    subgraph RelayHost["Public relay host"]
        relay["vagus relay<br/>-public 0.0.0.0:443<br/>-control 0.0.0.0:19451<br/>-domain relay.example.com"]
    end

    subgraph PrivateNet["Private / NATed host"]
        conn["vagus connect<br/>-relay control.relay.example.com:19451<br/>-backend 127.0.0.1:4443"]
        svc["Backend QUIC service<br/>127.0.0.1:4443<br/>(holds service TLS key)"]
    end

    clients -- "UDP :443" --> relay
    conn -- "Outbound UDP :19451<br/>(control TLS 1.3)" --> relay
    conn -- "Loopback UDP :4443<br/>(1 socket per client)" --> svc
```

## Docker Compose

Each release publishes a container image, `ghcr.io/neuroplastio/vagus`, for
Linux amd64 and arm64, with build provenance. It is a static binary in a
distroless image that runs as UID/GID 65532. Verify where an image came from
with the GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/neuroplastio/vagus:latest --repo neuroplastio/vagus
```

The [Compose example](../examples/compose/docker-compose.yaml) runs the relay
by default. Run it from `examples/compose`:

```sh
export RELAY_DOMAIN=relay.example.com
export CONTROL_CERT=/absolute/path/to/control-fullchain.pem
export CONTROL_KEY=/absolute/path/to/control.key
docker compose up -d relay
```

Compose pulls the published image. Set `VAGUS_IMAGE` to pin a version, or run
`docker compose build` to build the image from your checkout with the
[Dockerfile](../Dockerfile).

Issue the control certificate for the DNS name connectors dial. Grant the container UID read access to each mounted key (taking user namespace mappings into account for rootless engines). Mount the individual files read-only. For local testing, `vagus bootstrap` makes a localhost certificate.

The example maps host UDP 443 to container UDP 19452 for clients, and host UDP 19451 to container UDP 19451 for connectors. Override `PUBLIC_PORT` and `CONTROL_PORT` if needed. Host TCP 443 maps to container TCP 19453, the HTTPS listener that serves each route's statement; for [browser admission](admission.md), set `ADMISSION_ORIGINS` as well. The connector keeps the app's pinned leaf in the `leaves` volume: mount it read-only in the app's container, run the app in group 65532, and serve `cert.pem` and `key.pem` from it. A relay behind NAT needs port forwarding and wildcard DNS. A connector needs outbound UDP only.

To run the optional connector on the backend host, place its service on the same Compose network as the app, or set `BACKEND_ADDRESS` to a routable UDP address. The app must listen on that interface. The example uses the system trust store for the relay control certificate. For a private CA, mount the CA file and add `-ca=/path/to/ca.pem` to the connector command. Selecting the connector starts just that service:

```sh
export CONTROL_ADDRESS=control.relay.example.com:19451
export BACKEND_ADDRESS=app:4443
export ENDPOINT_KEY=/absolute/path/to/endpoint.pem
docker compose up -d connector
```

The relay container needs only its control key and certificate. The application TLS key stays with the backend.

[Browser route admission](admission.md) adds relay-configured origin checks, temporary hostnames, source limits and optional Turnstile verification.

## DNS and network requirements

1. **Control hostname (`A` / `AAAA`):** Create a DNS record (for example `control.relay.example.com`) pointing to the relay host. Issue the relay's `-cert` / `-key` for this hostname.
2. **Wildcard routing domain (`A` / `AAAA`):** Create a wildcard record under your `-domain` suffix (for example `*.relay.example.com`) pointing to the same relay host. Clients connect to `<route-id>.relay.example.com`.
3. **Firewall / UDP reachability:**
   - Allow inbound UDP to the relay's `-public` port (for example `443` for standard HTTP/3 and WebTransport clients, or any chosen UDP port).
   - Allow inbound UDP to the relay's `-control` port from hosts running `vagus connect`.
   - Backend hosts require **no inbound ports**—`vagus connect` initiates the outbound QUIC connection to `-relay`.
4. **Domain formatting:** `-domain` must be a DNS suffix without a port, spaces, colons, slashes, or `*` characters. Any trailing dot is stripped and the suffix is matched case-insensitively.

## Certificates and identities

Keep the two certificate roles separate (see [Security and threat model](security.md) for the full trust boundary and threat analysis):

- **Relay control certificate (`-cert`, `-key`):** Authenticates `vagus relay` to `vagus connect` over TLS 1.3 (`ALPN: vagus/1`).
  - Use a publicly trusted certificate (such as Let's Encrypt) for `control.relay.example.com` so `connect` can verify it with system roots (no `-ca` flag needed), **or** issue a certificate from a private CA and distribute the CA PEM to connectors via `-ca`.
  - Reloading a rotated certificate currently requires restarting `vagus relay`.
- **Endpoint identity (`-identity`):** An Ed25519 private key in PKCS#8 `PRIVATE KEY` PEM format generated once via `vagus keygen -out /path/to/endpoint.pem` (mode `0600`).
  - Back up this file if you need a stable `<route-id>.<domain>` hostname; the DNS label is derived directly from the public key.
  - Protect it as a secret: anyone holding the private key can claim that route ID on any relay once the legitimate connector disconnects.
- **The service's certificate (`-leaf-dir`):** `vagus connect -leaf-dir DIR` keeps the service's leaves, signed by the identity key, and writes the one to present as `DIR/cert.pem` and `DIR/key.pem` (mode `0640`, for a service in the connector's group). Clients pin it to the route ID; see [Security](security.md#pinning-the-route-id-authenticates-the-service). `DIR/keyring.msgp` (`0600`) holds every leaf's key: protect it like the identity.

## CLI reference

All subcommands accept `-h` for flag help and exit cleanly on `SIGINT` or `SIGTERM`.

### `vagus relay`

Starts the public QUIC v1/v2 SNI router and the control listener for connectors.

| Flag | Default | Description |
| --- | --- | --- |
| `-public` | `127.0.0.1:19452` | Public client UDP listen address |
| `-control` | `127.0.0.1:19451` | Endpoint control UDP listen address |
| `-domain` | *(required)* | Routing DNS suffix without a port |
| `-cert` | *(required)* | Control TLS certificate PEM (also serves `-admission` HTTPS when enabled) |
| `-key` | *(required)* | Control TLS private key PEM |
| `-https` | *(disabled)* | HTTPS TCP listener: each route's statement at `/v1/statements/<route-id>`, plus browser admission and native handoff when enabled |
| `-native-handoff` | `false` | Enable the [native handoff handler](native-handoff.md) on the HTTPS listener |
| `-admission` | *(disabled)* | HTTPS TCP listen address for browser-only route admission (requires `-allow-origins`) |
| `-allow-origins` | *(disabled)* | Comma-separated exact page origins allowed to request admission tickets |
| `-admission-rate` | `0` *(default 30)* | Admission attempts per minute per IPv4 address or IPv6 `/64` |
| `-turnstile-secret-file` | *(optional)* | Path to Cloudflare Turnstile secret file requiring challenge verification |
| `-debug` | `false` | Log at debug level: Initials dropped for want of an admission ticket (one line every ten seconds, with a count), failed connector admissions, dropped return datagrams |

With `-allow-origins`, routing is ticket-only for every client: a dial to `<route-id>.<domain>` without a ticket is dropped and times out, native clients included. See [Browser route admission](admission.md).

### `vagus connect`

Dials the relay control port (15-second dial timeout), completes Ed25519 admission, writes `admitted <route-id>` to stderr, and forwards UDP traffic to a single fixed backend address until disconnected or signaled.

| Flag | Default | Description |
| --- | --- | --- |
| `-relay` | *(required)* | Relay control `hostname:port` (or `ip:port`) |
| `-identity` | *(required)* | Path to Ed25519 PKCS#8 PEM identity file |
| `-backend` | *(required)* | Concrete local QUIC backend UDP `host:port` (non-unspecified IP and non-zero port) |
| `-ca` | *(system roots)* | Custom PEM root certificate replacing system roots for control TLS verification |
| `-mode` | `stream` | Tunnel framing mode: `stream` or `datagram` |
| `-leaf-dir` | *(none: warns)* | Keep the service's pinned TLS leaves here, write `cert.pem` and `key.pem` for the backend, rotate them hourly and publish their statement. Without it, clients can't pin the route and must trust the relay's operator |

### `vagus keygen`

Generates a new Ed25519 PKCS#8 `PRIVATE KEY` PEM file (`0600`), refuses to overwrite an existing path, and prints the route ID to stdout.

| Flag | Default | Description |
| --- | --- | --- |
| `-out` | *(required)* | Path for the new identity PEM file |

### `vagus bootstrap`

Creates a new `0700` directory (failing if it already exists), generates `endpoint.pem` (`0600`) and a 7-day self-signed `control.key` (`0600`) / `control.pem` for `localhost`, `127.0.0.1`, and `::1`, and prints the route ID to stdout. Intended for local development only.

| Flag | Default | Description |
| --- | --- | --- |
| `-dir` | *(required)* | Path to the new credential directory (must not already exist) |

## Choosing a framing mode

Select the tunnel mode on `vagus connect` with `-mode`:

| Aspect | `-mode stream` (default) | `-mode datagram` |
| --- | --- | --- |
| Outer QUIC transport | Single bidirectional QUIC stream | Unreliable QUIC `DATAGRAM` frames |
| Inner packet MTU | Splits records across outer packets; handles inner UDP payloads up to 65,531 bytes | Inner packet + 4-byte route header must fit within the outer connection's datagram capacity (fixed 1,452-byte outer UDP payload) |
| Oversized packets | Forwarded reliably | Dropped (logs a one-time warning: `packet exceeds held datagram capacity`) |
| Head-of-line behavior | Outer packet loss stalls the stream until retransmitted (TCP-over-TCP-like coupling across routes on the same endpoint) | No cross-route head-of-line blocking; inner QUIC handles its own loss recovery |
| Write stall behavior | 5-second stream write deadline closes the held link on stall | One QUIC DATAGRAM per forwarded packet |

**Recommendation:** Start with the default `-mode stream` unless you have verified that your backend and clients cap inner QUIC packet sizes below the held link's datagram payload budget (Path MTU Discovery is disabled on the outer link, which uses a fixed 1,452-byte initial/max UDP payload).

## Supervision and lifecycle

- **No built-in reconnect loop:** When the held control connection drops or encounters a fatal write error, `vagus connect` exits with a non-zero status and the relay immediately removes the endpoint and all of its active routes.
- **Supervise with a service manager:** Run both `relay` and `connect` under systemd (or another supervisor) with automatic restarts. Because `connect` reads a persistent `-identity` file, it reclaims the exact same `<route-id>.<domain>` hostname upon reconnecting.
- **Single active connector per route ID, the newest:** A connector that proves a route's key takes the route over from any link the relay holds for it, so a restarted connector is back at once rather than after its dead link times out. The older link is closed with application error 4; if it was still running, `vagus connect` there exits with status 3 (`another connector with this route's key took the route over`). Under systemd, `RestartPreventExitStatus=3` keeps it from taking the route back.
- **Graceful shutdown:** Sending `SIGINT` or `SIGTERM` cancels the root context, closes sockets cleanly, and closes active control links with `"relay stopped"`.

### systemd units

[Self-hosting](self-hosting.md#5-run-the-relay) has units for the relay and
the connector that run each as an unprivileged dynamic user.

## Built-in limits and operational constraints

### Resource bounds

These constants are compiled into `pkg/endpoint/protocol` and `pkg/relay`:

| Limit | Value | Behavior when exceeded |
| --- | --- | --- |
| Registered endpoints | `1,024` | Additional control registrations are rejected until an endpoint disconnects |
| Active routes (`MaxRoutes`) | `1,024` | New client handshakes on the relay (and new peer sockets on `connect`) are dropped until existing routes expire or disconnect |
| Idle route lifetime (`RouteLifetime`) | `2 minutes` | Inactive routes are evicted (relay sweeps every 250 ms; `connect` closes idle per-client backend sockets via read deadline) |
| Pending Initial handshakes | `128` concurrent (`4` per IPv4 / IPv6 `/64`), `3 seconds` TTL | Additional incomplete multi-packet client Initials are dropped until slots free up or expire |
| Multi-packet Initial flight | Up to `8` packets / `16 KiB` CRYPTO data | Oversized, conflicting-overlap, or malformed Initial flights are discarded |
| Per-endpoint relay outbound queue | `128` packets | Packets are dropped rather than blocking the public UDP reader for other endpoints; inner QUIC recovers from loss |
| Admission handshake timeout | `10 seconds` | Unauthenticated control connections are closed |
| Control link keepalive | `10 seconds` | Keeps NAT bindings alive and detects dead peers |
| Outer UDP payload size | `1,452 bytes` (PMTUD disabled) | Fixed outer packet size for predictable datagram capacity (requires path MTU ≥ 1,500 bytes on IPv6 / ≥ 1,480 bytes on IPv4) |

### Known routing constraints

Because the relay tracks return paths by client UDP `IP:port` and selects endpoints from the QUIC Initial `ClientHello`:

- **No QUIC connection migration:** If a client's source IP or UDP port changes mid-connection (for example across Wi-Fi/cellular handoff or aggressive NAT rebinding), packets from the new tuple are not matched to the existing route.
- **No shared client source tuple across services:** A single client UDP socket (`IP:port`) cannot simultaneously talk to two different `<route-id>.<domain>` services through the same relay.
- **No Encrypted ClientHello (ECH):** The relay requires a plaintext SNI extension in the Initial `ClientHello`.
- **Supported versions.** A new route can start with a QUIC v1 or v2 Initial. The client and backend negotiate the application connection. After route selection, the relay forwards UDP datagrams without inspecting the version.

### Logging

- `vagus connect` writes `admitted <route-id>` to stderr once admitted, and fatal errors to stderr on exit.
- Both `relay` and `connect` use Go's standard `log/slog` logger:
  - Failed endpoint admissions (`admission failed`) and dropped return UDP writes (`drop return datagram`) are logged at `DEBUG`.
  - Oversized packets in `datagram` mode log a one-time `WARN` per link (`packet exceeds held datagram capacity`).
