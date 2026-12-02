---
group: Start
order: 10
nav: Local setup
description: credentials, attaching your own service on one machine, and troubleshooting
---

# Local setup

This guide walks through verifying a checkout, generating local credentials with `vagus bootstrap`, and routing a local QUIC or WebTransport service through the relay on loopback.

## Prerequisites

- **Go 1.27.4** or newer for the CLI and relay (the connector and browser modules need Go 1.26)
- **TinyGo 0.44.0** and **Node 22.23.3** (for building the Wasm browser example and running the JS bridge tests; all four tools are pinned in `mise.toml`)

## 1. Run the integration test and build

From the repository root, install the pinned Go, TinyGo, Node, and golangci-lint versions and run:

```sh
mise install
mise exec -- make check build
```

With those tools already on `PATH`, you can run individual targets:

- `make build` — compiles the `./vagus` CLI binary
- `make test` — runs race-enabled Go tests in the root and `pkg/endpoint` modules plus `node --test pkg/browser/web/client.test.mjs`
- `make lint` — runs `golangci-lint` across the root, `pkg/endpoint`, and `pkg/browser` (`GOOS=js GOARCH=wasm`) modules
- `make browser-example` — compiles the TinyGo Wasm echo app and copies `index.html`, `client.mjs`, and `wasm_exec.js` into `build/browser` (override with `BROWSER_OUT=...`)
- `make check` — runs `test`, `lint`, and `browser-example`

If mise asks about an unfamiliar checkout, review `mise.toml` before trusting it.

`TestQUICRoundTrip` in `pkg/relay` exercises the complete stack on ephemeral loopback UDP ports:

- Starts a relay (`relay.Serve`), an outbound connector (`endpoint.Dial` + `ForwardUDP`), and an independent QUIC echo server with its own self-signed certificate.
- Connects two QUIC clients of the same version through the relay's public UDP socket, verifying that each client authenticates the backend's certificate and receives only its own echoed response.
- Runs each framing mode (`stream` and `datagram`) with v1-only peers and again with v2-only peers.

## 2. Bootstrap local credentials

Use `vagus bootstrap -dir DIR` to create a fresh private directory containing everything needed to run a local relay and connector:

```sh
state="$(mktemp -d)/local"
id=$(./vagus bootstrap -dir "$state")
printf 'Route ID: %s\n' "$id"
```

What `bootstrap` creates inside `DIR`:

| Path | Permissions | Purpose |
| --- | --- | --- |
| `DIR` | `0700` | Private credential directory (`DIR` **must not** already exist) |
| `endpoint.pem` | `0600` | Ed25519 endpoint identity (PKCS#8 `PRIVATE KEY` PEM) |
| `control.key` | Private key | EC P-256 private key for the relay's `-control` TLS listener |
| `control.pem` | Certificate | 7-day self-signed X.509 certificate for `CN=localhost` with SANs `DNS:localhost`, `IP:127.0.0.1`, `IP:::1` and `basicConstraints=critical,CA:TRUE` |

Because `control.pem` has `CA:TRUE`, it serves both as the relay's `-cert` and as the connector's `-ca` trust anchor on loopback. `bootstrap` prints the Ed25519 key's DNS route ID to stdout. If any step fails, `bootstrap` removes partial files and deletes `DIR`.

> **Tip:** To reuse the same hostname across local sessions, pick a persistent non-existent path such as `$HOME/.local/share/vagus-dev` once, then keep passing that directory's files to `relay` and `connect`. Do not reuse `bootstrap` certificates in production; see [Operations](operations.md).

## 3. Attach a local QUIC service

Assuming your QUIC service is already listening on UDP `127.0.0.1:4443`, start `relay` and `connect` using the bootstrapped directory. The connector keeps your service's pinned TLS leaf in `$state/leaves`:

```sh
./vagus relay \
  -public 127.0.0.1:19452 \
  -control 127.0.0.1:19451 \
  -https 127.0.0.1:19453 \
  -domain relay.test \
  -cert "$state/control.pem" \
  -key "$state/control.key" &
relay_pid=$!

./vagus connect \
  -relay 127.0.0.1:19451 \
  -ca "$state/control.pem" \
  -identity "$state/endpoint.pem" \
  -backend 127.0.0.1:4443 \
  -leaf-dir "$state/leaves" &
endpoint_pid=$!

printf 'Service hostname: %s.relay.test:19452\n' "$id"
```

When the connector authenticates with the relay, it writes `admitted <route-id>` to stderr. You can also connect using `localhost:19451` for `-relay` because `control.pem` includes `DNS:localhost` as well as `IP:127.0.0.1` and `IP:::1`.

```mermaid
flowchart LR
    subgraph Localhost["Loopback (127.0.0.1)"]
        client["QUIC client<br/>SNI: route-id.relay.test"]
        relay["vagus relay<br/>public :19452<br/>control :19451"]
        conn["vagus connect<br/>identity: endpoint.pem"]
        app["Your QUIC service<br/>:4443"]
    end

    client -- "UDP :19452" --> relay
    conn -- "Outbound QUIC :19451<br/>verifies control.pem" --> relay
    conn -- "Local UDP :4443" --> app
```

### Connecting a client or browser

1. **Destination and SNI:** Connect to UDP `127.0.0.1:19452` with TLS Server Name Indication (SNI) set to `<id>.relay.test`.
2. **Application TLS:** Your service presents `$state/leaves/cert.pem` and `key.pem`, and reads them again when `cert.pem` changes. Clients pin it to the route ID: Go clients with `pintls.ClientConfig(id, cfg)`, browsers with the [browser client](browser.md#pinning) and the relay URL `https://localhost:19453`. Do **not** configure clients to trust `control.pem` for application traffic: it authenticates only the relay.
3. **Browser hostname resolution:** Chromium can map the wildcard suffix to loopback without editing `/etc/hosts`:

   ```sh
   chromium --host-resolver-rules="MAP *.relay.test 127.0.0.1"
   ```

4. **Application concerns:** URL paths, browser pairing, certificate distribution, and client authorization stay inside your application. For a complete browser client walkthrough using TinyGo Wasm or the JS/TS bridge, see [Browser integration](browser.md).

### Testing datagram framing locally

By default, `connect` tunnels packets over the held QUIC stream (`-mode stream`). To exercise QUIC `DATAGRAM` forwarding instead, stop the existing connector first, then restart it with `-mode datagram`:

```sh
./vagus connect \
  -relay 127.0.0.1:19451 \
  -ca "$state/control.pem" \
  -identity "$state/endpoint.pem" \
  -backend 127.0.0.1:4443 \
  -mode datagram
```

See [Protocol](protocol.md#framing-modes-stream-vs-datagram) for the MTU trade-offs between `stream` and `datagram` mode.

## 4. Clean up

Stop both background processes (`relay` and `connect` both handle `SIGINT` and `SIGTERM`) and remove the temporary directory:

```sh
kill "$endpoint_pid" "$relay_pid"
rm -- "$state/endpoint.pem" "$state/control.key" "$state/control.pem"
rmdir -- "$state"
```

## Generating an identity without `bootstrap`

When connecting to an existing relay that already has a TLS certificate, generate only the Ed25519 identity key with `keygen`:

```sh
id=$(./vagus keygen -out ./endpoint.pem)
printf 'Route ID: %s\n' "$id"
```

`keygen` creates the file with mode `0600` and refuses to overwrite an existing file.

## Troubleshooting

- **`file exists` from `vagus bootstrap -dir`:** `DIR` must not exist beforehand. Pass a fresh path (for example `"$(mktemp -d)/local"` rather than `$(mktemp -d)` directly).
- **Client times out during QUIC handshake:**
  - Confirm `connect` printed `admitted <route-id>` on stderr.
  - Verify the client's SNI is `<route-id>.relay.test` (matching `-domain`) and that the client uses **QUIC v1 or v2** without Encrypted ClientHello (ECH).
  - Verify your backend QUIC service is listening on the exact UDP address and port given to `-backend`.
- **TLS certificate error in the client:** Check the backend service's certificate SANs or WebTransport leaf hash—not the relay's `control.pem`.
- **Packet drops in `-mode datagram`:** Check stderr/logs for `packet exceeds held datagram capacity`; either lower your inner QUIC max datagram size or switch back to the default `-mode stream`.
