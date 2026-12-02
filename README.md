# vagus

vagus puts a QUIC service behind a public relay without giving the relay
your traffic. The service can sit behind NAT and accept no inbound
connections. Clients reach it at a public name, and its TLS still ends at the
service, not at the relay.

- **The relay** routes by the server name in each client's first QUIC packet
  and forwards datagrams it cannot decrypt.
- **The connector** runs beside your service, or inside it as a Go package. It
  dials the relay, proves which name it owns, and hands the client's datagrams
  to your service.
- **The browser client** opens WebTransport sessions to such a service, from
  JavaScript, TypeScript or TinyGo.

HTTP/3, WebTransport and any other QUIC v1 or v2 protocol work through it.

vagus is named after the vagus nerve, which carries signals a long way
without the brain reading them.

```mermaid
flowchart LR
    client["QUIC client"]
    relay["vagus relay<br/>reads the server name<br/>in the first packet"]
    connector["vagus connect<br/>beside your service"]
    backend["your QUIC service<br/>holds its TLS key"]

    client -- "UDP" --> relay
    connector -- "outbound QUIC (vagus/1)" --> relay
    relay -. "client datagrams, untouched" .-> connector
    connector -- "local UDP" --> backend
```

## Why the relay can't read your traffic

A QUIC client's first packet is protected only with keys anyone can derive
from the packet itself. That is how the relay reads the server name in it and
picks a connector. Everything after that is encrypted with keys only the
client and your service hold. The relay forwards those datagrams as they came.

So there are two TLS connections, and they never share a key:

- **Client to service.** It ends at your service, with your certificate. The
  relay never holds the key, so it can't decrypt the traffic or pass as your
  service to a client that checks the certificate.
- **Connector to relay.** It ends at the relay and carries the forwarded
  datagrams. The connector checks the relay's certificate, then proves with
  an Ed25519 key that it owns its name. The name is derived from that key,
  so nobody else can claim it.

What the relay does see: server names, IP addresses and ports, packet sizes
and timing. It can also drop or delay traffic. The
[threat model](docs/security.md) has the details.

## Try it in five minutes

You need Go 1.27. From a checkout, build the CLI and a small echo service:

```sh
go build -o vagus ./cmd/vagus
go build -o quic-echo ./examples/quic-echo
```

Make local credentials. `bootstrap` prints the name your service gets:

```sh
state="$(mktemp -d)/vagus"
id=$(./vagus bootstrap -dir "$state")
```

Start a relay, a connector, and the echo service behind it, each on
loopback. The connector keeps the service's TLS leaf in `$state/leaves`,
signed by the route's key:

```sh
./vagus relay -public 127.0.0.1:19452 -control 127.0.0.1:19451 \
  -domain relay.test -cert "$state/control.pem" -key "$state/control.key" &
./vagus connect -relay localhost:19451 -ca "$state/control.pem" \
  -identity "$state/endpoint.pem" -backend 127.0.0.1:4443 -leaf-dir "$state/leaves" &
./quic-echo serve -listen 127.0.0.1:4443 -leaf-dir "$state/leaves" &
```

Send a message through the relay:

```sh
./quic-echo dial -via 127.0.0.1:19452 -name "$id.relay.test" hello
```

It prints `hello`. The client knew only the name, and accepted the echo
service's certificate because the route's key signed it: the relay never had
that key, so it couldn't have answered in the service's place. Stop
everything with `kill %1 %2 %3`.

Next, the [local setup guide](docs/local-setup.md) attaches your own service,
and the [self-hosting guide](docs/self-hosting.md) runs a relay on a server.

## Packages

| Path | What it is |
| --- | --- |
| [`cmd/vagus`](docs/operations.md#cli-reference) | The CLI: `relay`, `connect`, `keygen`, `bootstrap` and `handoff` |
| [`pkg/endpoint`](docs/go-integration.md) | The connector as a Go package: embed it in your service (module `neuroplast.io/vagus/pkg/endpoint`) |
| [`pkg/relay`](docs/go-integration.md#pkgrelay) | The relay as a Go package (module `neuroplast.io/vagus`) |
| [`pkg/browser`](docs/browser.md) | The browser client for TinyGo Wasm, with no Go dependencies (module `neuroplast.io/vagus/pkg/browser`) |
| [`pkg/browser/web`](docs/browser.md#using-the-javascript-and-typescript-bridge-directly) | The browser client as an ES module with TypeScript types |
| [`pkg/handoff`](docs/native-handoff.md) | Pass a route between two programs through a short-lived invitation, standard library only (module `neuroplast.io/vagus/pkg/handoff`) |

## Documentation

- [Local setup](docs/local-setup.md): credentials, attaching your own service on one machine, and troubleshooting.
- [Self-hosting](docs/self-hosting.md): your own relay on a public server, from DNS to systemd.
- [Operations](docs/operations.md): the CLI reference, Docker Compose, framing modes, supervision and limits.
- [Browser admission](docs/admission.md): let only your own web pages open routes.
- [Browser client](docs/browser.md): JavaScript, TypeScript and TinyGo, and certificate pinning.
- [Go integration](docs/go-integration.md): embed the relay or the connector.
- [Native handoff](docs/native-handoff.md): hand a route from one program to another.
- [Protocol](docs/protocol.md): admission, routing and framing on the wire.
- [Security and threat model](docs/security.md): what each party can see and do.

## Status

vagus is young, and its versions are below 1.0. Until 1.0, a minor version
may change the wire, and a relay and its connectors then move to the same
version together.

## Developing

`mise.toml` pins Go, TinyGo, Node, golangci-lint and msgp. With
[mise](https://mise.jdx.dev):

```sh
mise install
mise exec -- make check
```

`make check` runs the race tests, the browser client's tests, lint for all
four Go modules and a TinyGo build of the browser example.

## License

Apache License 2.0. See [LICENSE](LICENSE).
