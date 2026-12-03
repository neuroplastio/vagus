---
group: Start
order: 10
nav: Local setup
description: Run a local vagus relay and connector with Docker and test a QUIC service on loopback
---

# Local setup

Start a local relay and connector on loopback with Docker, and verify end-to-end certificate pinning with the bundled echo service. Requires Docker (no local Go toolchain needed).

## Generate local credentials

`vagus bootstrap -dir DIR` creates a new directory (which must not exist yet) with a connector identity key and a local self-signed relay certificate, and prints the route ID:

```sh
state="$(mktemp -d)"
id=$(docker run --rm --user "$(id -u):$(id -g)" \
  -v "$state:/state" \
  ghcr.io/neuroplastio/vagus bootstrap -dir /state/local)
printf 'Route ID: %s\n' "$id"
```

Do not use `bootstrap` certificates in production. To keep the same route ID across local restarts, mount a persistent host directory instead of `mktemp -d`. When connecting to an existing relay, create just an identity key with `keygen -out /state/endpoint.pem`.

## Start relay, connector, and echo service

Start the relay and connector containers. Sharing the relay's network namespace (`--network container:vagus-relay`) lets the connector dial `127.0.0.1:19451` and match the bootstrap certificate's loopback SANs while publishing only to host loopback:

```sh
docker run -d --name vagus-relay --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:19452:19452/udp \
  -p 127.0.0.1:19451:19451/udp \
  -p 127.0.0.1:19453:19453/tcp \
  -v "$state/local:/state:ro" \
  ghcr.io/neuroplastio/vagus relay \
    -public :19452 \
    -control :19451 \
    -https :19453 \
    -domain relay.test \
    -cert /state/control.pem \
    -key /state/control.key

docker run -d --name vagus-connect --user "$(id -u):$(id -g)" \
  --network container:vagus-relay \
  -v "$state/local:/state" \
  ghcr.io/neuroplastio/vagus connect \
    -relay 127.0.0.1:19451 \
    -ca /state/control.pem \
    -identity /state/endpoint.pem \
    -backend 127.0.0.1:4443 \
    -leaf-dir /state/leaves
```

From a repository checkout, start the bundled `quic-echo` service in a `golang:1.27` container on the same network namespace:

```sh
docker run -d --name vagus-echo \
  --network container:vagus-relay \
  -v "$PWD:/src:ro" \
  -v "$state/local:/state:ro" \
  -w /src \
  golang:1.27 go run ./examples/quic-echo serve \
    -listen 127.0.0.1:4443 -leaf-dir /state/leaves
```

Wait until `docker logs vagus-connect` prints `admitted <route-id>` (writing `cert.pem` and `key.pem` into `$state/local/leaves`) and `docker logs vagus-echo` prints `echo: serving on 127.0.0.1:4443`.

## Test the connection

Dial the echo service through the relay:

```sh
docker run --rm \
  --network container:vagus-relay \
  -v "$PWD:/src:ro" \
  -w /src \
  golang:1.27 go run ./examples/quic-echo dial \
    -via 127.0.0.1:19452 -name "$id.relay.test" hello
```

The command prints `hello` after verifying that the echo service's leaf certificate was signed by the key matching `$id`.

## Attach your own service

Stop `vagus-echo` (`docker rm -f vagus-echo`), run your service container with `--network container:vagus-relay` listening on UDP `127.0.0.1:4443`, and mount `-v "$state/local/leaves:/leaves:ro"` to serve `cert.pem` and `key.pem` (reloading when `cert.pem` changes). If your service runs directly on the host instead of in a container, run `vagus-relay` and `vagus-connect` with `--network host` on Linux, or set `-backend` to `host.docker.internal:4443`. Do not configure clients to trust `control.pem` for application traffic, since it authenticates only the relay.

- Go clients use `pintls.ClientConfig(id, cfg)` from `neuroplast.io/vagus/pkg/pin/pintls` and dial UDP `127.0.0.1:19452` with SNI `<id>.relay.test`.
- For browser clients on loopback, see [Browser client](browser.md#local-test) or run [examples/chat](../examples/chat).
- For `-mode datagram` framing, native binary installs, and CLI options, see [Operations](operations.md).

## Clean up

```sh
docker rm -f vagus-echo vagus-connect vagus-relay 2>/dev/null || true
rm -rf -- "$state"
```

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `file exists` from `vagus bootstrap -dir` | The target directory must not exist yet. Mount an empty host directory at `/state` and pass `-dir /state/local`. |
| Client times out during QUIC handshake | Confirm `docker logs vagus-connect` printed `admitted <route-id>`, the client sends SNI `<route-id>.relay.test` (matching `-domain`) over QUIC v1 or v2 without ECH, and the backend listens on the exact `-backend` UDP address. |
| TLS certificate error in the client | Check the service's leaf certificate or pinned hash, not `control.pem`. |
