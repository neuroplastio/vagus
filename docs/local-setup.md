---
group: Start
order: 10
nav: Local setup
description: Build vagus, generate local credentials, route a local QUIC service on loopback, and troubleshoot
---

# Local setup

This guide covers verifying a repository checkout, generating local credentials with `vagus bootstrap`, and routing a local QUIC or WebTransport service through the relay on loopback.

## Prerequisites

- **Go 1.27.4** or newer for the CLI and relay. The library modules (`pkg/connector`, `pkg/pin`, `pkg/handoff`, `pkg/browser`) require Go 1.26.
- **TinyGo 0.44.0** and **Node 22.23.3** for building the Wasm browser example and running the JavaScript bridge tests. These, `golangci-lint` and `msgp` are pinned in `mise.toml`.

## Build and test

From the repository root, install the pinned toolchain and run the checks and build:

```sh
mise install
mise exec -- make check build
```

With the required tools on `PATH`, you can run individual targets:

- `make build`: compiles the `./vagus` CLI binary.
- `make test`: runs race-enabled Go tests in every module (root, `pkg/connector`, `pkg/handoff`, `pkg/pin`), `pkg/pin`'s tests under TinyGo, `go vet` on `examples/chat`, and `node --test pkg/browser/web/client.test.mjs`.
- `make lint`: runs `golangci-lint` across the root, `pkg/connector`, `pkg/handoff`, `pkg/pin`, `examples/chat` and `pkg/browser` (`GOOS=js GOARCH=wasm`).
- `make browser-example`: compiles the TinyGo Wasm echo app and copies `index.html`, `client.mjs`, and `wasm_exec.js` into `build/browser` (override with `BROWSER_OUT=...`).
- `make check`: runs `test`, `lint`, and `browser-example`.

If `mise` prompts about an unfamiliar checkout, review `mise.toml` before trusting it.

`TestQUICRoundTrip` in `pkg/relay` exercises the stack on ephemeral loopback UDP ports:

- Starts a relay (`relay.Serve`), a connector (`connector.Dial` and `ForwardUDP`), and a QUIC echo service with its own self-signed certificate.
- Connects two QUIC clients of the same version through the relay's public UDP socket, verifying that each client authenticates the service's certificate and receives only its own echoed response.
- Runs both framing modes (`stream` and `datagram`) with QUIC v1-only peers and again with QUIC v2-only peers.

## Generate local credentials

Run `vagus bootstrap -dir DIR` to create a new private directory with local credentials for both the relay and the connector:

```sh
state="$(mktemp -d)/local"
id=$(./vagus bootstrap -dir "$state")
printf 'Route ID: %s\n' "$id"
```

Files created inside `DIR`:

| Path | Mode | Purpose |
| --- | --- | --- |
| `DIR` | `0700` | Private credential directory (`DIR` must not already exist) |
| `endpoint.pem` | `0600` | Ed25519 identity key (PKCS#8 `PRIVATE KEY` PEM) |
| `control.key` | `0600` | EC P-256 private key for the relay's `-control` TLS listener |
| `control.pem` | `0644` | 7-day self-signed X.509 certificate for `CN=localhost` with SANs `DNS:localhost`, `IP:127.0.0.1`, `IP:::1` and `basicConstraints=critical,CA:TRUE` |

Because `control.pem` sets `CA:TRUE`, it works both as the relay's `-cert` and as the connector's `-ca` trust anchor on loopback. `bootstrap` prints the Ed25519 key's route ID to stdout. If any step fails, `bootstrap` removes partial files and deletes `DIR`.

To keep the same hostname across local sessions, pass a persistent non-existent path such as `$HOME/.local/share/vagus-dev` once and reuse its files for `relay` and `connect`. Do not use `bootstrap` certificates in production. See [Operations](operations.md).

## Attach a local service

With your QUIC service listening on UDP `127.0.0.1:4443`, start `relay` and `connect` using the bootstrapped directory. The connector maintains your service's pinned leaf certificate in `$state/leaves`:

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

After the connector authenticates with the relay, it prints `admitted <route-id>` to stderr. You can also pass `localhost:19451` to `-relay` because `control.pem` includes `DNS:localhost`, `IP:127.0.0.1`, and `IP:::1`.

```mermaid
flowchart LR
    subgraph Localhost["Loopback (127.0.0.1)"]
        client["QUIC client<br/>SNI: route-id.relay.test"]
        relay["vagus relay<br/>public :19452<br/>control :19451"]
        conn["vagus connect<br/>identity: endpoint.pem"]
        app["QUIC service<br/>:4443"]
    end

    client -- "UDP :19452" --> relay
    conn -- "Outbound QUIC :19451<br/>verifies control.pem" --> relay
    conn -- "Local UDP :4443" --> app
```

### Connect a client or browser

1. **Destination and SNI:** Connect to UDP `127.0.0.1:19452` with TLS Server Name Indication (SNI) set to `<id>.relay.test`.
2. **Application TLS:** Configure your service to present `$state/leaves/cert.pem` and `$state/leaves/key.pem` and reload them when `cert.pem` changes. Clients pin the leaf to the route ID: Go clients use `pintls.ClientConfig(id, cfg)`, and browsers use the [browser client](browser.md#pinning) with `relayURL` set to `https://localhost:19453`. Do not configure clients to trust `control.pem` for application traffic. It authenticates only the relay.
3. **Browser hostname resolution:** Chromium maps the wildcard suffix to loopback without modifying `/etc/hosts`:

   ```sh
   chromium --host-resolver-rules="MAP *.relay.test 127.0.0.1"
   ```

4. **Application concerns:** URL paths, browser pairing, certificate distribution, and client authorization stay inside your application. For a complete browser walkthrough using JavaScript, TypeScript, or TinyGo Wasm, see [Browser client](browser.md).

### Test datagram framing

By default, `vagus connect` tunnels packets over the control link's QUIC stream (`-mode stream`). To test QUIC `DATAGRAM` forwarding instead, stop the running connector and restart it with `-mode datagram`:

```sh
./vagus connect \
  -relay 127.0.0.1:19451 \
  -ca "$state/control.pem" \
  -identity "$state/endpoint.pem" \
  -backend 127.0.0.1:4443 \
  -leaf-dir "$state/leaves" \
  -mode datagram
```

See [Protocol](protocol.md#framing-modes) for MTU trade-offs between `stream` and `datagram` modes.

## Clean up

Stop both background processes (`relay` and `connect` handle `SIGINT` and `SIGTERM`) and remove the temporary directory:

```sh
kill "$endpoint_pid" "$relay_pid"
rm -- "$state/endpoint.pem" "$state/control.key" "$state/control.pem" \
  "$state/leaves/keyring.msgp" "$state/leaves/cert.pem" "$state/leaves/key.pem"
rmdir -- "$state/leaves" "$state"
```

## Generate an identity key without bootstrap

When connecting to an existing relay that already has a TLS certificate, generate only the Ed25519 identity key with `vagus keygen`:

```sh
id=$(./vagus keygen -out ./endpoint.pem)
printf 'Route ID: %s\n' "$id"
```

`keygen` creates the file with mode `0600` and refuses to overwrite an existing file.

## Troubleshooting

- **`file exists` from `vagus bootstrap -dir`:** `DIR` must not exist beforehand. Pass a new path such as `"$(mktemp -d)/local"` instead of `$(mktemp -d)`.
- **Client times out during QUIC handshake:**
  - Confirm `vagus connect` printed `admitted <route-id>` on stderr.
  - Verify the client's SNI is `<route-id>.relay.test` (matching `-domain`) and that the client uses QUIC v1 or v2 without Encrypted ClientHello (ECH).
  - Verify your service is listening on the exact UDP address and port passed to `-backend`.
- **TLS certificate error in the client:** Check the service's leaf certificate SANs or pinned leaf hash, not the relay's `control.pem`.
- **Packet drops in `-mode datagram`:** Check stderr or logs for `packet exceeds held datagram capacity`. Lower the inner QUIC maximum datagram size or switch back to `-mode stream`.
