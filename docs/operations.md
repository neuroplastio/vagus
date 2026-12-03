---
group: Reference
order: 10
nav: Operations
description: Deployment topology, Docker Compose, DNS, certificates, CLI flags, framing modes, supervision, and limits
---

# Operations

Reference for operating `vagus relay` and `vagus connect`: topology, containers, DNS, certificates, CLI flags, framing modes, supervision, and resource limits. For a step-by-step server deployment, see [Self-hosting](self-hosting.md).

## Deployment topology

Run `vagus relay` on a host with a public IP address and two reachable UDP ports. Run `vagus connect` on each service host alongside the QUIC service.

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
        svc["QUIC service<br/>127.0.0.1:4443<br/>(holds leaf TLS key)"]
    end

    clients -- "UDP :443" --> relay
    conn -- "Outbound UDP :19451<br/>(control TLS 1.3)" --> relay
    conn -- "Loopback UDP :4443<br/>(1 socket per client)" --> svc
```

## Docker Compose

Each release publishes `ghcr.io/neuroplastio/vagus` for Linux `amd64` and `arm64` with build provenance attestations. The image contains a static binary in a distroless base running as UID/GID `65532`. Verify an image's provenance with the GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/neuroplastio/vagus:latest --repo neuroplastio/vagus
```

The [Compose example](../examples/compose/docker-compose.yaml) runs the relay service by default. Run it from `examples/compose`:

```sh
export RELAY_DOMAIN=relay.example.com
export CONTROL_CERT=/absolute/path/to/control-fullchain.pem
export CONTROL_KEY=/absolute/path/to/control.key
docker compose up -d relay
```

Compose pulls the published image. Set `VAGUS_IMAGE` to pin a version, or run `docker compose build` to build locally from the [Dockerfile](../Dockerfile).

Issue the relay certificate for the hostname connectors dial. Grant container UID `65532` read access to each mounted key file (accounting for user namespace remapping on rootless container engines) and mount individual files read-only. For local testing, `vagus bootstrap` generates a localhost certificate.

The Compose file maps host UDP `443` to container UDP `19452` for clients and host UDP `19451` to container UDP `19451` for connectors. Override `PUBLIC_PORT` and `CONTROL_PORT` as needed. Host TCP `443` maps to container TCP `19453`, the HTTPS listener that serves route statements. Set `ADMISSION_ORIGINS` to enable [browser admission](admission.md) on that listener.

The connector writes the service's pinned leaf certificate and key into the `leaves` volume. Mount that volume read-only in the service container, run the service in group `65532`, and serve `cert.pem` and `key.pem` from it. A relay behind NAT requires port forwarding and wildcard DNS. A connector requires outbound UDP only.

To run the connector container on a service host, place it on the same Compose network as the service or set `BACKEND_ADDRESS` to a routable UDP address where the service listens. The Compose example verifies the relay certificate against the container's system trust store. For a private CA, mount the CA PEM file and add `-ca=/path/to/ca.pem` to the connector command. Start only the connector service with:

```sh
export CONTROL_ADDRESS=control.relay.example.com:19451
export BACKEND_ADDRESS=app:4443
export ENDPOINT_KEY=/absolute/path/to/endpoint.pem
docker compose up -d connector
```

The relay container mounts only the relay certificate and key. Application TLS leaf keys remain on the service host.

[Browser admission](admission.md) adds origin checks, single-use ticket hostnames, source rate limits, and optional Cloudflare Turnstile verification.

## DNS and network requirements

1. **Control hostname (`A` / `AAAA`):** Point a dedicated DNS record (such as `control.relay.example.com`) to the relay host and issue the relay certificate (`-cert`, `-key`) for that hostname.
2. **Wildcard routing domain (`A` / `AAAA`):** Point `*.<domain>` (such as `*.relay.example.com`) to the same relay host. Clients dial `<route-id>.relay.example.com`.
3. **Firewall rules:**
   - Allow inbound UDP to `-public` (for example `443` for HTTP/3 and WebTransport clients).
   - Allow inbound UDP to `-control` from hosts running `vagus connect`.
   - Service hosts need no open inbound ports because `vagus connect` initiates an outbound QUIC control link to `-relay`.
4. **UDP buffers:** `vagus relay` asks for 7 MiB kernel buffers on its UDP sockets, but Linux caps them at `net.core.rmem_max` and `net.core.wmem_max`. With a smaller cap (Linux's own default is 208 KiB; some images set a few MiB), a burst of clients' first flights overflows it before the relay reads them: the drops show as `RcvbufErrors` in `/proc/net/snmp`. To give the relay the whole buffer, raise both caps, for example with `sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000` and the same lines in `/etc/sysctl.d/`.
5. **Domain formatting:** `-domain` must be a DNS suffix without a port, spaces, colons, slashes, or `*`. Trailing dots are stripped and suffix matching is case-insensitive.

## Certificates and identity keys

Keep the relay certificate, identity key, and service leaf certificates separate. See [Security and threat model](security.md) for the full trust model.

- **Relay certificate (`-cert`, `-key`):** Authenticates `vagus relay` to `vagus connect` over control TLS 1.3 (`ALPN: vagus/1`) and serves the relay's HTTPS listener when enabled. Use a publicly trusted certificate for `control.relay.example.com` so connectors verify it with system roots, or use a private CA and pass its PEM file to connectors via `-ca`. Restart `vagus relay` after renewing the certificate.
- **Identity key (`-identity`):** An Ed25519 private key in PKCS#8 `PRIVATE KEY` PEM format created with `vagus keygen -out /path/to/endpoint.pem` (mode `0600`). Back up this file to preserve `<route-id>.<domain>`, since the route ID is derived directly from its public key. Anyone holding this key can claim the route ID and sign certificates clients accept.
- **Service leaf certificates (`-leaf-dir`):** `vagus connect -leaf-dir DIR` maintains short-lived leaf certificates signed by the identity key and writes the active leaf to `DIR/cert.pem` and `DIR/key.pem` (mode `0640` for a service in the connector's group). Clients pin this leaf to the route ID (see [Certificate pinning](security.md#certificate-pinning)). `DIR/keyring.msgp` (mode `0600`) stores private keys for all retained leaves and requires the same protection as the identity key.

## CLI reference

All subcommands accept `-h` for usage help and exit on `SIGINT` or `SIGTERM`. For `vagus handoff`, see [Native handoff](native-handoff.md).

### `vagus relay`

Runs the public QUIC v1/v2 SNI router and the connector control listener.

| Flag | Default | Description |
| --- | --- | --- |
| `-public` | `127.0.0.1:19452` | Public client UDP listen address |
| `-control` | `127.0.0.1:19451` | Connector control UDP listen address |
| `-domain` | *(required)* | Routing DNS suffix without a port |
| `-cert` | *(required)* | Relay TLS certificate PEM (used for `-control`, `-https`, and `-admission`) |
| `-key` | *(required)* | Relay TLS private key PEM |
| `-https` | *(disabled)* | HTTPS TCP listen address serving statements at `/v1/statements/<route-id>`, plus browser admission and native handoff when enabled |
| `-native-handoff` | `false` | Enable [native handoff](native-handoff.md) on the HTTPS listener |
| `-admission` | *(disabled)* | HTTPS TCP listen address for browser admission (requires `-allow-origins`; cannot be combined with `-https`) |
| `-allow-origins` | *(disabled)* | Comma-separated exact page origins allowed to request admission tickets |
| `-admission-rate` | `0` *(default 30)* | Admission attempts per minute per IPv4 address or IPv6 `/64` |
| `-max-connectors` | `0` *(default 1024)* | Connectors attached at once |
| `-max-routes` | `0` *(default 1024)* | Public QUIC clients' routes at once, across connectors |
| `-max-sessions` | `0` *(default 4096)* | Browser sessions at once |
| `-disable-per-source-limits` | `false` | Lift every per-source limit (attempts per minute, waiting tickets, statement reads, sessions, pending Initials) and keep the relay-wide ones, for a [load test](performance.md#measure-a-relay-vm) from a few machines. Requires `-https` or `-admission`. Never on a public relay |
| `-turnstile-secret-file` | *(optional)* | Path to Cloudflare Turnstile secret file requiring challenge verification |
| `-debug` | `false` | Log debug events: counts of Initials dropped for missing admission tickets (at most once per 10 seconds), failed connector admissions, and dropped return datagrams |

Setting `-allow-origins` makes routing ticket-only for every client. Any dial to `<route-id>.<domain>` without a ticket, including from native clients, is dropped silently and times out. See [Browser admission](admission.md).

### `vagus connect`

Dials the relay control port (15-second timeout), completes Ed25519 admission, writes `admitted <route-id>` to stderr, and forwards UDP traffic to a fixed local backend address until disconnected or signaled.

| Flag | Default | Description |
| --- | --- | --- |
| `-relay` | *(required)* | Relay control `hostname:port` or `ip:port` |
| `-identity` | *(required)* | Path to Ed25519 PKCS#8 PEM identity key |
| `-backend` | *(required)* | Concrete local service UDP `host:port` (non-unspecified IP and non-zero port) |
| `-ca` | *(system roots)* | Custom PEM root certificate replacing system roots for control TLS verification |
| `-mode` | `stream` | Control link framing mode: `stream` or `datagram` |
| `-leaf-dir` | *(none: warns)* | Directory for pinned leaf certificates (`cert.pem`, `key.pem`, `keyring.msgp`), checked hourly for rotation, with statements published to the relay. Without it, clients cannot pin the route and must trust the relay operator |

### `vagus keygen`

Generates a new Ed25519 PKCS#8 `PRIVATE KEY` PEM file (`0600`), refuses to overwrite an existing file, and prints the route ID to stdout.

| Flag | Default | Description |
| --- | --- | --- |
| `-out` | *(required)* | Path for the new identity key PEM file |

### `vagus bootstrap`

Creates a new `0700` directory (failing if it already exists), generates `endpoint.pem` (`0600`) and a 7-day self-signed `control.key` (`0600`) and `control.pem` (`0644`) for `localhost`, `127.0.0.1`, and `::1`, and prints the route ID to stdout. For local development only.

| Flag | Default | Description |
| --- | --- | --- |
| `-dir` | *(required)* | Path for the new credential directory (must not exist) |

## Framing modes

Select the control link framing mode on `vagus connect` with `-mode`:

| Aspect | `-mode stream` (default) | `-mode datagram` |
| --- | --- | --- |
| Outer QUIC transport | Single bidirectional QUIC stream | Unreliable QUIC `DATAGRAM` frames |
| Inner packet MTU | Segments records across outer packets; supports inner UDP payloads up to 65,531 bytes | Inner packet plus 4-byte return-route ID must fit within the outer connection's datagram capacity (fixed 1,452-byte outer UDP payload) |
| Oversized packets | Forwarded reliably | Dropped with a one-time warning (`packet exceeds held datagram capacity`) |
| Head-of-line behavior | Outer packet loss stalls the stream until retransmitted, coupling routes on the same connector | No cross-route head-of-line blocking; inner QUIC handles loss recovery |
| Write stall behavior | 5-second write deadline closes the control link on stall | One QUIC `DATAGRAM` frame per forwarded packet |

Start with `-mode stream`. Switch to `-mode datagram` only after confirming that your service and clients cap inner QUIC datagram sizes below the control link's datagram payload capacity. Path MTU Discovery is disabled on the control link, which uses a fixed 1,452-byte initial and maximum UDP payload.

## Supervision and lifecycle

- **No built-in reconnect loop:** When the control link drops or hits a fatal write error, `vagus connect` exits non-zero and the relay removes the connector registration and all of its active client routes.
- **External supervision:** Run `vagus relay` and `vagus connect` under systemd or another supervisor with automatic restarts. With a persistent `-identity` file, `vagus connect` reclaims the same `<route-id>.<domain>` hostname on reconnect.
- **Newest connector wins per route ID:** When a connector proves possession of an identity key already held by an older control link, the relay moves the route to the new link and closes the older link with application error `4`. A restarted connector recovers immediately without waiting for its old link to time out. If the older `vagus connect` process is still running, it exits with status `3` (`another connector with this route's key took the route over`). Set `RestartPreventExitStatus=3` in systemd so two connectors with the same key do not repeatedly displace each other.
- **Graceful shutdown:** `SIGINT` or `SIGTERM` cancels the root context, closes sockets, and closes active control links with `"relay stopped"`.

### systemd units

See [5. Run the relay](self-hosting.md#5-run-the-relay) for hardened systemd units for both `vagus relay` and `vagus connect`.

## Limits and routing constraints

### Resource limits

`-max-connectors`, `-max-routes` and `-max-sessions` set three of these limits (`relay.Limits` in Go); the rest are compiled into `pkg/connector/protocol` and `pkg/relay`. Size the three from the relay's memory, as [Memory and capacity](#memory-and-capacity) shows.

| Limit | Value | Behavior when exceeded |
| --- | --- | --- |
| Registered connectors | `1,024`, or `-max-connectors` | Additional connector admissions are rejected (`ErrRelayFull`, application error `3`) until a slot opens |
| Active client routes, relay-wide | `1,024`, or `-max-routes` | New clients' Initials are dropped until routes expire |
| Active client routes, per connector (`MaxRoutes`) | `1,024` | New per-client sockets on `connect` are dropped until routes expire, so `-max-routes` above 1,024 helps only with several connectors |
| Idle route lifetime (`RouteLifetime`) | `2 minutes` | Idle routes are evicted (relay sweeps every 250 ms; `connect` closes idle backend sockets via read deadlines) |
| Pending Initial handshakes | `128` total (`4` per IPv4 address or IPv6 `/64`), `3 seconds` TTL | Additional incomplete multi-packet Initial flights are dropped until slots free or expire |
| Multi-packet Initial flight | `8` packets, `16 KiB` CRYPTO data | Oversized, conflicting-overlap, or malformed Initial flights are discarded |
| Per-connector outbound queue | `128` packets | Excess packets are dropped instead of blocking the public UDP reader for other connectors; inner QUIC recovers from loss |
| Control admission timeout | `10 seconds` | Unauthenticated control connections are closed |
| Control link keepalive | `10 seconds` | Maintains NAT bindings and detects dead peers |
| Browser sessions (WebSocket) | `4,096` in all (or `-max-sessions`), `16` per IPv4 address or IPv6 `/64`, `256` per connector, `60` attempts a minute per IPv4 address or IPv6 `/64`; messages up to `128 KiB`; `2 minutes` with nothing carried either way | The upgrade is refused with `429` (attempts beyond the rate get `Retry-After: 60`); a larger message closes the WebSocket with status `1009`; an idle session is closed (each end of a live one writes at least every 30 seconds) |
| Sessions waiting in an embedded connector | `16` handshaken, `16` handshaking (10-second deadline) | The session is closed with code `0x42`, or its stream refused |
| Control link UDP payload size | `1,452 bytes` (PMTUD disabled) | Fixed outer packet size for predictable datagram capacity (requires path MTU at least 1,500 bytes on IPv6 or 1,480 bytes on IPv4) |

### Memory and capacity

Memory, not the limits above, usually sets what a small relay holds. Set `GOMEMLIMIT` in the relay's environment to the memory it can really have, after the VM's other services, not to the VM's size. With it set, `vagus relay` watches what it can't free by collecting garbage, its live heap and goroutine stacks, once a second:

- At 80% of `GOMEMLIMIT` the relay is overloaded. It logs `relay overloaded` at `WARN`, and refuses new work: a connector gets `ErrRelayFull` (`relay overloaded`), a client's Initial is dropped, a ticket or session request gets `503` with `Retry-After: 60`. What it holds carries on, and a refused ticket isn't spent.
- Below 70% it logs `relay no longer overloaded` and takes new work again.
- Without `GOMEMLIMIT` it logs a warning at start and never refuses work for memory, so the kernel may kill it instead.

The refusals are a backstop. To plan, set `-max-sessions` so that the sessions you expect fit below the 80% line, from what a session costs:

```
-max-sessions = (0.8 × GOMEMLIMIT − baseline) / cost per session
```

Measured on 2026-12-03, on one relay with 20 connectors: a baseline of about 15 MB, about 45 KB for each idle session and about 65 KB for each session carrying data as fast as it can. On a 512 MB VM with `GOMEMLIMIT=160MiB`, that is (0.8 × 168 MB − 15 MB) / 45 KB, about 2,600 idle sessions. These are the relay's `memory_bytes`, not its resident memory, which runs higher: the garbage collector lets the heap grow toward `GOMEMLIMIT` before it collects.

Once a minute the relay logs `relay load` at `INFO`: `connectors`, `routes` and `sessions` held, what it refused since the last line (`refused_connectors`, `refused_routes`, `refused_sessions` at their limits; `refused_tickets`, a full ticket table; `refused_connector_sessions`, a connector carrying its 256; `refused_source`, a source past its own limits; `refused_overloaded`), whether it is `overloaded`, and `memory_bytes` against `memory_limit_bytes`. Read a relay's own baseline and cost per session from these lines.

### Routing constraints

Because the relay maps return paths by client UDP `IP:port` and routes from the QUIC Initial `ClientHello`:

- **No QUIC connection migration:** If a client's source IP or UDP port changes mid-connection (such as Wi-Fi to cellular handoff or NAT rebinding), packets from the new address do not match the existing route.
- **No shared client source tuple across services:** One client UDP socket (`IP:port`) cannot simultaneously communicate with two `<route-id>.<domain>` services through the same relay.
- **No Encrypted ClientHello (ECH):** The relay requires a plaintext SNI extension in the Initial `ClientHello`.
- **Supported QUIC versions:** New routes start with a QUIC v1 or v2 Initial. After route binding, the relay forwards datagrams without inspecting the version.

### Logging

- `vagus connect` writes `admitted <route-id>` to stderr upon admission and writes fatal errors to stderr on exit.
- Both `vagus relay` and `vagus connect` log through Go's `log/slog`:
  - The relay logs nothing about clients by default: its once-a-minute `relay load` line and its `relay overloaded` lines carry counts and bytes, never addresses ([Memory and capacity](#memory-and-capacity)). With `-debug`, it logs at `DEBUG` a count of Initials dropped for want of an admission ticket (at most every 10 seconds), failed connector admissions (`admission failed`) and return datagrams it couldn't send (`drop return datagram`), without addresses.
  - The connector logs oversized packets in `datagram` mode as a one-time `WARN` per control link (`packet exceeds held datagram capacity`).
