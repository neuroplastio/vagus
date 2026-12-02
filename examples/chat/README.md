# Chat: vagus from end to end

A chat room that browsers reach through a relay. One Go program is the
service: it embeds the connector, serves WebTransport behind it, and serves
the page. The page dials the room through the relay with the
[browser client](../../docs/browser.md). Open it in two tabs and talk.

What it shows:

- **The connector inside a service.** `connector.Dial` and `ForwardUDP` in a
  few lines, with no sidecar.
- **TLS pinned to the name.** The room's leaves come from a keyring its
  route key signs (`pkg/pin/pintls`). It publishes their statement to the
  relay and puts it in the page's config; the page checks it against the
  route ID and pins the leaf. The relay forwards the session without being
  able to read it or answer in the room's place.
- **The service decides who may use it.** The relay forwards any client that
  knows the name. The room accepts only sessions whose Origin is its own page.

## Run it

You need Go 1.27 and Chromium (or another browser with WebTransport). From
the repository root:

```sh
go build -o vagus ./cmd/vagus
state="$(mktemp -d)/vagus"
./vagus bootstrap -dir "$state"
./vagus relay -public 127.0.0.1:19452 -control 127.0.0.1:19451 \
  -domain relay.test -cert "$state/control.pem" -key "$state/control.key" &
```

In another terminal, start the room. It claims its name on the relay with the
identity `bootstrap` made:

```sh
cd examples/chat
go run . -identity "$state/endpoint.pem" -ca "$state/control.pem"
```

It prints `admitted` with its name, then the page's address. Open the page in
a browser that resolves `*.relay.test` to loopback:

```sh
chromium --host-resolver-rules="MAP *.relay.test 127.0.0.1" http://localhost:8080
```

Open a second tab at the same address, and the two can talk. Each tab is its
own client and its own route through the relay; the room's log shows each
join arriving from the connector's local socket for that route.

## Against a real relay

With a relay of your own ([Self-hosting](../../docs/self-hosting.md)), give
the room its identity and the relay's address and domain, and leave out `-ca`
when the relay has a public certificate:

```sh
go run . -identity endpoint.pem -relay control.relay.example.com:19451 \
  -domain relay.example.com -public-port 443
```

Any browser then reaches the room at its name, with no resolver rules. The
page itself is served on `localhost:8080`: put it wherever your site lives,
and change `-http` to the origin it is served from, since the room checks it.

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-identity` | (required) | The endpoint's Ed25519 key, from `vagus keygen` or `vagus bootstrap` |
| `-relay` | `localhost:19451` | The relay's control address |
| `-ca` | system roots | The relay's CA certificate, for a relay without a public certificate |
| `-domain` | `relay.test` | The relay's routing domain |
| `-public-port` | `19452` | The relay's public UDP port, as browsers dial it |
| `-http` | `localhost:8080` | Where the page is served, and the one origin the room admits |
| `-client` | `../../pkg/browser/web/client.mjs` | The browser client module the page imports |
