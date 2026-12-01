# Embed the outbound connector

Applications can expose an existing QUIC listener by importing `neuroplast.io/web-derp/pkg/endpoint`. Supply a persistent Ed25519 `crypto.Signer`, the TLS trust configuration for your relay, and the UDP address of your listener. Call `endpoint.Dial`, then `ForwardUDP`. Your application owns the backend listener, its certificate and its shutdown context.

## Use the standalone Go module

The connector has its own `pkg/endpoint/go.mod` and requires Go 1.27.4 or newer. During local review, run these commands inside your consuming Go module, replacing the path with your checkout:

```sh
go mod edit -require=neuroplast.io/web-derp/pkg/endpoint@v0.0.0
go mod edit -replace=neuroplast.io/web-derp/pkg/endpoint=/absolute/path/to/web-derp/pkg/endpoint
```

Add the import to your code, then run `go mod tidy`. This works with a standalone copy of `pkg/endpoint`. Neither the relay executable nor external certificate tools are needed by the consumer.

```mermaid
flowchart LR
    app["Your Go application"] --> endpoint["pkg/endpoint"]
    cli["web-derp connect"] --> endpoint
    endpoint --> protocol["pkg/endpoint/protocol"]
    relay["pkg/relay"] --> protocol
    wasm["Browser Wasm app<br/>(TinyGo / Go)"] --> browser["pkg/browser"]
    browser -. "syscall/js" .-> bridge["pkg/browser/web/client.mjs"]
```

`pkg/relay` belongs to the root module. To embed the relay from a local checkout, also require `neuroplast.io/web-derp@v0.0.0` and replace it with the repository root. Keep the connector replacement above in your consuming module, because Go applies replacements from the main module.

For browser-side Go/TinyGo Wasm clients (`neuroplast.io/web-derp/pkg/browser`), see [Browser integration](browser.md).

For a relay built with local module replacements, also replace
`neuroplast.io/web-derp/pkg/handoff` with the checkout’s `pkg/handoff`.
`relay.ServeHTTPS` accepts a TCP listener and `relay.HTTPSOptions`.
Set `Admission` to a browser policy, `NativeHandoff` to enable native
offers, or both. See the [native client API](native-handoff.md#embed-in-a-native-client).

## API reference

### `pkg/endpoint`

```go
package endpoint // import "neuroplast.io/web-derp/pkg/endpoint"

func RouteID(key ed25519.PublicKey) string

func Dial(
    ctx context.Context,
    address string,
    config *tls.Config,
    signer crypto.Signer,
    mode string,
) (*Endpoint, error)

func Probe(ctx context.Context, address string, config *tls.Config) (time.Duration, error)

var ErrRouteHeld, ErrRelayFull error
const MaxDetails = 4096

type Endpoint struct { /* unexported fields */ }

func (e *Endpoint) ForwardUDP(ctx context.Context, backend *net.UDPAddr) error
func (e *Endpoint) Publish(ctx context.Context, details []byte) error
func (e *Endpoint) Done() <-chan struct{}
func (e *Endpoint) Err() error
func (e *Endpoint) RTT() time.Duration
func (e *Endpoint) Close() error
```

- **`RouteID`:** Returns the lowercase, unpadded base32 encoding of `SHA-256(key)`. Use this to derive your service's public `<route-id>.<domain>` hostname before issuing or requesting its application certificate.
- **`Dial`:**
  - `address`: Relay control `host:port`.
  - `config`: Non-nil `*tls.Config` used to authenticate the relay's control certificate. `Dial` clones `config` and enforces `MinVersion = tls.VersionTLS13` and `NextProtos = []string{"web-derp/1"}`.
  - `signer`: Non-nil `crypto.Signer` whose public key is an `ed25519.PublicKey` (for example an `ed25519.PrivateKey` or HSM-backed signer).
  - `mode`: `endpoint.ModeStream` or `endpoint.ModeDatagram`.
  - The caller is responsible for calling `e.Close()`.
  - Returns `ErrRouteHeld` when the relay already holds a link for this key (an earlier link, until the relay times it out), and `ErrRelayFull` when it serves no more endpoints.
- **`Probe`:** Times one admission exchange with a relay without claiming a route, for ranking sites before registering.
- **`Publish`:** Replaces the details the relay serves browsers for this route at `GET /v1/details/<route-id>` on its admission origin, at most `MaxDetails` bytes. The relay stores them as given until the link ends; sign what a browser should trust. Publish again after a reconnect.
- **`Done` / `Err` / `RTT`:** `Done` is closed when the link ends, `Err` says why, and `RTT` is the link's smoothed round-trip time.
- **`ForwardUDP`:**
  - Call **once** per `*Endpoint`.
  - `backend` must be a concrete `*net.UDPAddr` with a non-unspecified IP and non-zero port.
  - Opens one dedicated connected UDP socket per client route ID and blocks until `ctx` is canceled or the held control link disconnects.
  - On return, closes all backend peer sockets and waits for reader goroutines to exit.

## Embedding a connector beside a QUIC server

A common pattern is embedding `pkg/endpoint` in the same process as your QUIC / HTTP/3 / WebTransport server so the server exposes itself through a relay without running a separate sidecar binary:

```go
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"neuroplast.io/web-derp/pkg/endpoint"
)

func runConnector(
	ctx context.Context,
	relayAddr string,
	relayServerName string,
	relayRoots *x509.CertPool,
	identity ed25519.PrivateKey,
	backendAddr *net.UDPAddr,
) error {
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	tlsCfg := &tls.Config{
		ServerName: relayServerName,
		RootCAs:    relayRoots, // nil uses system roots
	}
	ep, err := endpoint.Dial(dialCtx, relayAddr, tlsCfg, identity, endpoint.ModeStream)
	if err != nil {
		return err
	}
	defer ep.Close()

	return ep.ForwardUDP(ctx, backendAddr)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// In production, load a persistent Ed25519 key so the hostname stays stable.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Service hostname: %s.relay.example.com\n", endpoint.RouteID(pub))

	backendAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:4443")
	if err != nil {
		panic(err)
	}

	// Reconnect on transient control-link loss.
	for ctx.Err() == nil {
		err := runConnector(ctx, "control.relay.example.com:19451", "control.relay.example.com", nil, priv, backendAddr)
		if ctx.Err() != nil {
			break
		}
		fmt.Fprintf(os.Stderr, "connector disconnected: %v; retrying\n", err)
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}
```

> **Note:** Your backend QUIC listener on `127.0.0.1:4443` manages its own application `*tls.Config`, ALPNs, client authentication, and HTTP/3 or WebTransport handlers. `pkg/endpoint` never inspects or terminates application TLS.

### `pkg/relay`

```go
package relay // import "neuroplast.io/web-derp/pkg/relay"

type Admission struct {
    Origins           []string
    AttemptsPerMinute int
    Verify            func(ctx context.Context, origin, endpoint, token string, ip netip.Addr) bool
}

func Serve(
    ctx context.Context,
    public *net.UDPConn,
    controlSocket net.PacketConn,
    domain string,
    certificate tls.Certificate,
) error

func ServeAdmitted(
    ctx context.Context,
    public *net.UDPConn,
    control net.PacketConn,
    domain string,
    cert tls.Certificate,
    https net.Listener,
    policy Admission,
) error
```

- **Socket ownership:** The caller creates and closes `public` (client-facing UDP socket) and `controlSocket` (endpoint-facing UDP socket). In `ServeAdmitted`, `https` is closed when the admission server stops.
- **`domain`:** Routing DNS suffix without a port (trailing `.` is trimmed; empty values or values containing `:`, `/`, `*`, or spaces return an error).
- **`certificate`:** TLS 1.3 certificate presented on `controlSocket` with ALPN `web-derp/1` (and on `https` in `ServeAdmitted`).
- **`Admission`:** Enables ticket-only browser admission for every attached endpoint (see [Browser route admission](admission.md)).
- **Lifecycle:** Blocks reading from `public` until `ctx` is canceled or `public` returns a read error. Canceling `ctx` triggers an immediate read deadline on `public`, closes active control connections with `"relay stopped"`, and waits for background relay goroutines to finish before returning.

## Embedding the relay

To host the relay inside your own Go daemon:

```go
package main

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"os/signal"
	"syscall"

	"neuroplast.io/web-derp/pkg/relay"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cert, err := tls.LoadX509KeyPair("/etc/web-derp/control.pem", "/etc/web-derp/control.key")
	if err != nil {
		panic(err)
	}

	pubAddr, err := net.ResolveUDPAddr("udp", "0.0.0.0:443")
	if err != nil {
		panic(err)
	}
	publicSock, err := net.ListenUDP("udp", pubAddr)
	if err != nil {
		panic(err)
	}
	defer publicSock.Close()

	controlSock, err := net.ListenPacket("udp", "0.0.0.0:19451")
	if err != nil {
		panic(err)
	}
	defer controlSock.Close()

	if err := relay.Serve(ctx, publicSock, controlSock, "relay.example.com", cert); err != nil && ctx.Err() == nil {
		panic(err)
	}
}
```

## Integration testing pattern

See [`pkg/relay/relay_test.go`](../pkg/relay/relay_test.go) for a complete in-process test harness that:

1. Allocates three ephemeral loopback UDP sockets (`public`, `control`, `backend`).
2. Issues separate self-signed certificates for the relay control connection and the backend application hostname (`endpoint.RouteID(pub) + ".relay.test"`).
3. Runs `relay.Serve`, `endpoint.Dial` + `ForwardUDP`, and a `quic.Listen` backend concurrently under a shared timeout context.
4. Dials through `public` using v1-only or v2-only peers for each framing mode and verifies end-to-end TLS authentication against the backend certificate.
