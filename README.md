# vagus

vagus puts a QUIC service behind a public relay without giving the relay
your traffic. The service can sit behind NAT and accept no inbound
connections. Clients reach it at a public name, its TLS ends at the service,
and the name itself is the pin for the service's certificate, so not even the
relay's operator can answer in its place.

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

That alone keeps the relay from reading the traffic. To keep it from
*answering* in your service's place, the client must know which certificate
is your service's, and vagus makes the name say so:

- **The name is a key.** A service's name is
  `<route-id>.relay.example.com`, and the route ID is the hash of the
  service's Ed25519 identity key. The connector proves to the relay that it
  holds that key, so nobody else can claim the name.
- **The key signs the certificates.** The connector keeps your service's TLS
  certificates, short-lived and signed by the identity key, and publishes a
  statement listing them. Browsers check the statement against the route ID
  and pin the certificates it lists; Go clients check the signature in the
  certificate itself. The relay has no way to forge either.
- **Two TLS connections that share no key.** Client to service ends at your
  service. Connector to relay ends at the relay and carries the forwarded
  datagrams.

What the relay does see: server names, IP addresses and ports, packet sizes
and timing. It can drop or delay traffic. A client that opts out of pinning
trusts the relay's operator instead. If a service's identity key is stolen,
the remedy is a new key, which is a new name. The
[threat model](docs/security.md) covers all of this, including what happens
when a relay's host is lost or its credentials leak.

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

## From a browser

The [browser client](docs/browser.md) is an ES module with TypeScript types,
or a TinyGo package. It fetches the route's statement from the relay, checks
it against the name, and pins the service's certificate:

```js
import { dial } from "./client.mjs";

const session = await dial("https://<route-id>.relay.example.com/chat", {
  relayURL: "https://control.relay.example.com",
});
```

It refuses by name (`no-statement`, `wrong-route`, `no-valid-leaf`, …) rather
than dial unpinned. The [chat example](examples/chat) is a whole service and
page in one program.

## Run your own relay

A relay is one binary on a small VM: no database, and nothing on disk but its
certificate. The [self-hosting guide](docs/self-hosting.md) goes from DNS to
systemd, with a walkthrough for AWS Lightsail and an unattended rebuild:

```sh
vagus relay -public 0.0.0.0:443 -control 0.0.0.0:19451 -https 0.0.0.0:443 \
  -domain relay.example.com -cert control.pem -key control.key
vagus connect -relay control.relay.example.com:19451 \
  -identity endpoint.pem -backend 127.0.0.1:4443 -leaf-dir /var/lib/vagus
```

Give each relay a name of its own, never a wildcard certificate, and run a
second site for failover. Builds are signed on `pkg.neuroplast.io`, and the
image `ghcr.io/neuroplastio/vagus` carries build provenance.

## Performance

Once a client's route is known, forwarding a packet costs the relay about
220 ns on one core, with no allocation and no cryptography. A new connection
costs it a few microseconds once, to decrypt the first packet and read its
name. [Performance](docs/performance.md) has the benchmarks and how to run
them.

## Packages

| Path | What it is |
| --- | --- |
| [`cmd/vagus`](docs/operations.md#cli-reference) | The CLI: `relay`, `connect`, `keygen`, `bootstrap` and `handoff` |
| [`pkg/endpoint`](docs/go-integration.md) | The connector as a Go package: embed it in your service (module `neuroplast.io/vagus/pkg/endpoint`) |
| [`pkg/relay`](docs/go-integration.md#pkgrelay) | The relay as a Go package (module `neuroplast.io/vagus`) |
| [`pkg/browser`](docs/browser.md) | The browser client for TinyGo Wasm (module `neuroplast.io/vagus/pkg/browser`) |
| [`pkg/browser/web`](docs/browser.md#javascript-and-typescript) | The browser client as an ES module with TypeScript types |
| [`pkg/pin`](docs/go-integration.md#pinning-your-services-certificate) | The statement that pins a service's certificates to its route ID, and `pintls`: the certificates, their rotation and a Go client's check (module `neuroplast.io/vagus/pkg/pin`) |
| [`pkg/handoff`](docs/native-handoff.md) | Pass a route between two programs through a short-lived invitation, standard library only (module `neuroplast.io/vagus/pkg/handoff`) |

## Documentation

- [Local setup](docs/local-setup.md): credentials, attaching your own service on one machine, and troubleshooting.
- [Self-hosting](docs/self-hosting.md): your own relay on a public server, from DNS to systemd.
- [Operations](docs/operations.md): the CLI reference, Docker Compose, framing modes, supervision and limits.
- [Browser admission](docs/admission.md): let only your own web pages open routes.
- [Browser client](docs/browser.md): JavaScript, TypeScript and TinyGo, and pinning.
- [Go integration](docs/go-integration.md): embed the relay or the connector.
- [Native handoff](docs/native-handoff.md): give another program an address or connection string through a link that expires in five minutes, without the service seeing it.
- [Protocol](docs/protocol.md): admission, routing and framing on the wire.
- [Security and threat model](docs/security.md): what each party can see and do.
- [Performance](docs/performance.md): what a packet costs the relay and the connector.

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

`make check` runs the race tests, `pkg/pin`'s tests under TinyGo, the
browser client's tests, lint for every Go module and a TinyGo build of the
browser example.

## Security

To report a vulnerability, follow
[neuroplastio's security policy](https://github.com/neuroplastio/.github/blob/main/SECURITY.md):
email [security@neuroplast.io](mailto:security@neuroplast.io), never a
public issue. The [threat model](docs/security.md) says what vagus does and
doesn't protect.

## License

Apache License 2.0. See [LICENSE](LICENSE).
