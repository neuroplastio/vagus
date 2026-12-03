# Chat example

A browser chat room behind a vagus relay. One Go binary embeds `pkg/connector`, serves WebTransport with leaf certificates rotated by `pkg/pin/pintls`, and serves the HTML page. The page connects through the relay with the [browser client](../../docs/browser.md) and pins the room's leaf certificate against its route ID; the Go server checks the `Origin` header on incoming WebTransport upgrades. Open the page in two tabs and talk.

## Run locally

Requires Docker and a WebTransport-capable browser such as Chromium. From the repository root, generate local credentials and start a relay container:

```sh
state="$(mktemp -d)"
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$state:/state" \
  ghcr.io/neuroplastio/vagus bootstrap -dir /state/local

docker run -d --name vagus-relay --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:19452:19452/udp \
  -p 127.0.0.1:19451:19451/udp \
  -v "$state/local:/state:ro" \
  ghcr.io/neuroplastio/vagus relay \
    -public :19452 -control :19451 \
    -domain relay.test \
    -cert /state/control.pem -key /state/control.key
```

In a second terminal from the repository root, start the chat room with the identity key created by `bootstrap` (`--network host` binds `localhost:8080` directly so the browser's `Origin` header matches; on macOS, enable host networking in Docker Desktop or run `go run .` directly with Go 1.27):

```sh
docker run --rm --network host \
  -v "$PWD:/src:ro" \
  -v "$state/local:/state:ro" \
  -w /src/examples/chat \
  golang:1.27 go run . -identity /state/endpoint.pem -ca /state/control.pem
```

It prints `admitted` along with its hostname and the local page URL. Open the page in Chromium with `*.relay.test` mapped to loopback:

```sh
chromium --host-resolver-rules="MAP *.relay.test 127.0.0.1" http://localhost:8080
```

Open a second tab at `http://localhost:8080` to chat between tabs. When done, press Ctrl-C in the chat terminal and remove the relay container and temp directory:

```sh
docker rm -f vagus-relay
rm -rf -- "$state"
```

## Against a public relay

With a deployed relay ([Self-hosting](../../docs/self-hosting.md)), pass your identity key, relay address, and domain (omit `-ca` when the relay has a publicly trusted certificate):

```sh
docker run --rm --network host \
  -v "$PWD:/src:ro" \
  -v "$PWD/endpoint.pem:/keys/endpoint.pem:ro" \
  -w /src/examples/chat \
  golang:1.27 go run . \
    -identity /keys/endpoint.pem \
    -relay control.relay.example.com:19451 \
    -domain relay.example.com -public-port 443
```

To host the HTML page on another origin, change `-http` so the room's `Origin` check matches it.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-identity` | *(required)* | Ed25519 identity key from `vagus keygen` or `vagus bootstrap` |
| `-relay` | `localhost:19451` | Relay control address |
| `-ca` | *(system roots)* | Custom CA PEM for a relay without a public certificate |
| `-domain` | `relay.test` | Relay routing domain |
| `-public-port` | `19452` | Relay public UDP port |
| `-http` | `localhost:8080` | HTTP listen address and allowed page origin |
| `-client` | `../../pkg/browser/web/client.mjs` | Path to the browser client ES module |
