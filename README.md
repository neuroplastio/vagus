# web-derp

Expose a QUIC service through a public relay while keeping its TLS key at the service. An endpoint beside the service opens the outbound relay connection. Clients use the service's key-derived hostname and authenticate its usual certificate. WebTransport, HTTP/3 and other QUIC v1 applications can use the same relay.

```text
QUIC client  ── UDP ──►  web-derp relay  ◄── outbound QUIC ──  web-derp connect  ── UDP ──►  application
                          reads Initial SNI                    one socket per client       terminates TLS
```

This repository implements a QUIC forwarder. Tailscale DERP clients speak a different wire protocol. The binary and Go module have no plx or Tailscale dependency.

## Try it locally

With Go 1.26 or newer, run the integration test. It starts the relay, an outbound endpoint and a separate QUIC echo service. Two clients connect through the public socket and verify the backend's certificate. The test exercises stream and datagram forwarding on ephemeral loopback ports.

```sh
go test -race -v ./...
go build -o web-derp ./cmd/web-derp
```

To attach your own existing QUIC service on UDP port 4443, create an endpoint identity and a local development certificate for the **relay control connection**. Run the following in one shell, from the checkout.

```sh
state=$(mktemp -d)
id=$(./web-derp keygen -out "$state/endpoint.pem")
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
  -keyout "$state/control.key" -out "$state/control.pem" \
  -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' \
  -addext 'basicConstraints=critical,CA:TRUE'
./web-derp relay -public 127.0.0.1:19452 -control 127.0.0.1:19451 \
  -domain relay.test -cert "$state/control.pem" -key "$state/control.key" &
relay_pid=$!
./web-derp connect -relay 127.0.0.1:19451 -ca "$state/control.pem" \
  -identity "$state/endpoint.pem" -backend 127.0.0.1:4443 &
endpoint_pid=$!
printf 'Service hostname: %s.relay.test:19452\n' "$id"
```

Point the client at UDP `127.0.0.1:19452` with that hostname as its TLS server name. A browser can resolve it locally with Chromium's `--host-resolver-rules="MAP *.relay.test 127.0.0.1"`. Use the application's own URL path and certificate or WebTransport leaf hash. Browser pairing, certificate distribution and authorization belong to the application. The relay control certificate authenticates a separate TLS connection. Use `kill "$endpoint_pid" "$relay_pid"` when finished.

## How routing works

1. The endpoint connects to the control UDP address and verifies the relay's TLS certificate against system trust or the supplied CA. On the first bidirectional stream it sends its Ed25519 public key and preferred framing. A fresh 32-byte challenge and the negotiated framing bind its signature to that connection's TLS exporter. The relay registers the route after verification and releases it on disconnect.
2. The public DNS label is lowercase, unpadded base32 of SHA-256 of the raw Ed25519 public key. An endpoint uses the same key across restarts. `keygen` prints the label and writes a private PKCS#8 PEM file with mode 0600. It refuses to overwrite an existing identity.
3. The relay reads the QUIC v1 Initial and collects enough of the TLS ClientHello to select the endpoint by SNI. It forwards the original datagrams and tracks the return route by the client's UDP address and port.
4. The connector gives each route its own connected UDP socket to the single backend selected by its operator. The backend sees a distinct local peer per client. The relay sees the hostname, IP addresses, packet sizes and timing. The application and client hold the inner TLS keys.

The held connection uses ALPN `web-derp/1`. Its hello, challenge, proof and admission reply are length-prefixed MessagePack tuples. Stream mode, the default, carries a two-byte record length and four-byte return-route ID before the original UDP payload. Datagram mode (`connect -mode datagram`) puts the return-route ID and payload into one QUIC DATAGRAM. It requires the complete inner packet plus framing to fit. The held connection uses a fixed 1,452-byte UDP payload setting. Stream mode can split a record across packets.

## Using it from another application

Run the binary beside an existing QUIC listener, or embed the Go package. `Dial` accepts a relay address, TLS configuration and Ed25519 `crypto.Signer`. After admission, call `Endpoint.ForwardUDP` with a fixed UDP backend. `Serve` accepts separate public and control UDP sockets and the relay's control certificate. The application supplies its own client protocol, credentials and service TLS configuration.

For a remote installation, the control hostname and a wildcard under the routing suffix must resolve to the relay, and both UDP listeners must be reachable. For the current review, the reference setup uses loopback. Tuple-based routing expects a stable client address and visible SNI. Connection migration, clients sharing a source tuple across services, encrypted SNI, and QUIC v2 need additional routing work. A lost held connection exits the connector and releases its routes. A service manager can restart it with the same identity.

## Origin

Extracted from the QUIC forwarding experiment in plx commit `6941910d9`. The admission protocol, TLS configuration and UDP connector here are independent of its machine directory, device gate and tailnet. The original source and this extraction use the Apache License 2.0. See [LICENSE](LICENSE).
