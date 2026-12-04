# Chat example

A browser chat room behind a vagus relay. One Go binary embeds `pkg/connector`, serves WebTransport with leaf certificates rotated by `pkg/pin/pintls`, and serves the HTML page. The page connects through the relay with the [browser client](../../docs/browser.md) and pins the room's leaf certificate against its route ID; the Go server checks the `Origin` header on incoming WebTransport upgrades. Open the page in two tabs and talk.

## Run locally

Requires `vagus` on `PATH` (see [Install](../../README.md#install)), Go 1.27+, and a WebTransport-capable browser such as Chromium. From the repository root:

```sh
state="$(mktemp -d)"
vagus bootstrap -dir "$state/local"
vagus relay -public 127.0.0.1:19452 -control 127.0.0.1:19451 \
  -domain relay.test -cert "$state/local/control.pem" -key "$state/local/control.key" &
relay_pid=$!
```

In a second terminal, start the chat room with the identity key created by `bootstrap`:

```sh
cd examples/chat
go run . -identity "$state/local/endpoint.pem" -ca "$state/local/control.pem"
```

It prints `admitted` along with its hostname and the local page URL. Open the page in Chromium with `*.relay.test` mapped to loopback:

```sh
chromium --host-resolver-rules="MAP *.relay.test 127.0.0.1" http://localhost:8080
```

Open a second tab at `http://localhost:8080` to chat between tabs. When done, press Ctrl-C in the chat terminal and stop the relay:

```sh
kill "$relay_pid"
rm -rf -- "$state"
```

## Against a public relay

With a deployed relay ([Self-hosting](../../docs/self-hosting.md)), pass your identity key, relay address, and domain (omit `-ca` when the relay has a publicly trusted certificate):

```sh
go run . -identity endpoint.pem -relay control.relay.example.com:19451 \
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
