---
group: Guides
order: 30
nav: Go integration
description: Embed the connector or relay in Go programs and manage pinned leaf certificates with pkg/pin/pintls
---

# Go integration

Go services can embed the connector via `neuroplast.io/vagus/pkg/connector` to expose an existing QUIC listener without running a separate sidecar process. Supply a persistent Ed25519 `crypto.Signer`, a `*tls.Config` trusting your relay, and the backend UDP address, then call `connector.Dial` and `ForwardUDP`. Use `neuroplast.io/vagus/pkg/pin/pintls` to generate and rotate leaf certificates that clients pin to the route ID (see [Pinning the service certificate](#pinning-the-service-certificate)).

Go programs can also embed the relay via `neuroplast.io/vagus/pkg/relay`.

## Modules

Each library ships as a dedicated Go module so services pull only what they use:

```sh
go get neuroplast.io/vagus/pkg/connector@latest
```

```mermaid
flowchart LR
    app["Go application"] --> endpoint["pkg/connector"]
    cli["vagus connect"] --> endpoint
    endpoint --> protocol["pkg/connector/protocol"]
    relay["pkg/relay"] --> protocol
    wasm["Browser Wasm app<br/>(TinyGo / Go)"] --> browser["pkg/browser"]
    browser -. "syscall/js" .-> bridge["pkg/browser/web/client.mjs"]
```

`pkg/relay` lives in the root module `neuroplast.io/vagus`. For browser-side Go and TinyGo Wasm clients (`neuroplast.io/vagus/pkg/browser`), see [Browser client](browser.md). For native peer invitations (`neuroplast.io/vagus/pkg/handoff`), see [Embed the Go package](native-handoff.md#embed-the-go-package).

## Embed the connector

### `pkg/connector`

```go
package connector // import "neuroplast.io/vagus/pkg/connector"

func RouteID(key ed25519.PublicKey) string

func Dial(
    ctx context.Context,
    address string,
    config *tls.Config,
    signer crypto.Signer,
    mode string,
    opts ...Option,
) (*Conn, error)

func WithSessions() Option

func Probe(ctx context.Context, address string, config *tls.Config) (time.Duration, error)

var ErrReplaced, ErrRelayFull, ErrStatementRefused, ErrNoSessions error
const MaxStatement = 4096

type Conn struct { /* unexported fields */ }

func (c *Conn) ForwardUDP(ctx context.Context, backend *net.UDPAddr) error
func (c *Conn) SetNoiseKeys(keys []*ecdh.PrivateKey)
func (c *Conn) AcceptSession(ctx context.Context) (*Session, error)
func (c *Conn) Publish(ctx context.Context, statement []byte) error
func (c *Conn) Done() <-chan struct{}
func (c *Conn) Err() error
func (c *Conn) RTT() time.Duration
func (c *Conn) Close() error

type Session struct {
    *session.Session // Path, AcceptStream, OpenStream, CloseWithError, Done, Err
}

func (s *Session) Origin() string
```

- **`RouteID`:** Returns the 52-character lowercase unpadded base32 encoding of `SHA-256(key)`. Use it to derive `<route-id>.<domain>`.
- **`Dial`:** Connects to the relay control `host:port`. `config` must be non-nil and authenticates the relay certificate. `Dial` clones it and enforces `MinVersion = tls.VersionTLS13` and `NextProtos = []string{"vagus/1"}`. `signer` must be a non-nil `crypto.Signer` with an `ed25519.PublicKey` (such as an `ed25519.PrivateKey` or an HSM-backed signer). `mode` is `connector.ModeStream` or `connector.ModeDatagram`. The caller must call `e.Close()`. `Dial` takes over any existing control link holding the same route ID on the relay, so a restarted service recovers without waiting for idle timeout. Returns `ErrRelayFull` when the relay is at its connector limit.
- **`Probe`:** Measures one control round trip without claiming a route, useful for ranking relay sites before dialing.
- **`Publish`:** Replaces the statement served at `GET /v1/statements/<route-id>` on the relay's HTTPS listener (up to `MaxStatement` bytes, from `Keyring.Statement` in [Pinning the service certificate](#pinning-the-service-certificate)). The statement must be signed by this connector's identity key, or `Publish` returns `ErrStatementRefused` (the relay verifies this as well). Republish after every reconnect and every keyring rotation.
- **`Done` / `Err` / `RTT`:** `Done` closes when the control link ends, `Err` reports why, and `RTT` returns the link's smoothed round-trip time. `Err` returns `ErrReplaced` if a newer control link proved the same identity key and took over the route. Do not reconnect automatically on `ErrReplaced`, or two connectors with the same key will repeatedly displace each other. Stop and report the conflict.
- **`WithSessions` / `SetNoiseKeys` / `AcceptSession`:** With `WithSessions`, the relay carries a browser's WebSocket to the connector when the page can't use WebTransport (see [Browser sessions over WebSocket](protocol.md#browser-sessions-over-websocket)). Give `SetNoiseKeys` the keyring's `NoiseKeys(now)` after every rotation, as you publish its statement. `AcceptSession` returns each session once its Noise handshake is done: `Path` is the page's, end to end, and `Origin` is the relay's report of the page's `Origin` header. Check both, as an HTTP/3 server checks a WebTransport upgrade, and close a session you don't want. Streams (`*session.Stream`) are `net.Conn`s with `CloseWrite`. A `Conn` with sessions runs a goroutine for the link while it lives and one per session.
- **`ForwardUDP`:** Call once per `*Conn`. `backend` must be a concrete `*net.UDPAddr` with a non-unspecified IP and non-zero port. Opens one connected UDP socket per client return-route ID and blocks until `ctx` cancels or the control link closes. Closes all backend sockets and waits for reader goroutines before returning.

### Example: embedded connector

Run `pkg/connector` in the same process as your QUIC, HTTP/3, or WebTransport server:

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

	"neuroplast.io/vagus/pkg/connector"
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
	ep, err := connector.Dial(dialCtx, relayAddr, tlsCfg, identity, connector.ModeStream)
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
	fmt.Printf("Service hostname: %s.relay.example.com\n", connector.RouteID(pub))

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

Your backend QUIC listener on `127.0.0.1:4443` manages its own application `*tls.Config`, ALPNs, client authentication, and HTTP/3 or WebTransport handlers. `pkg/connector` never inspects or terminates application TLS.

## Pinning the service certificate

Package `neuroplast.io/vagus/pkg/pin/pintls` generates and rotates leaf certificates signed by the service's Ed25519 identity key so clients verify the service against its route ID without trusting the relay:

```go
leaves := pintls.NewKeyring(identity) // the same ed25519.PrivateKey as Dial's
if _, err := leaves.Rotate(time.Now()); err != nil {
	return err
}
serverTLS := &tls.Config{
	GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return leaves.Certificate(time.Now()), nil
	},
	NextProtos: []string{"h3"},
	MinVersion: tls.VersionTLS13,
}

// After each Dial, and whenever Rotate reports a change (call it hourly):
statement, err := leaves.Statement(nil) // or your own signed data, at most 2 KiB
if err != nil {
	return err
}
if err := ep.Publish(ctx, statement); err != nil {
	return err
}
```

- **`NewKeyring(identity)` / `Rotate(now)`:** Creates self-signed ECDSA P-256 leaf certificates valid for 13 days. `Rotate` generates the next leaf when the newest leaf has under 6 days remaining and drops expired leaves. Publish a new statement whenever `Rotate` reports a change.
- **`Certificate(now)`:** Returns the active leaf to serve. It keeps serving the current leaf until under 24 hours remain, then switches to the next leaf (which has already appeared in published statements for days).
- **`Statement(data)`:** Encodes and signs a statement covering every leaf in the keyring plus optional application data (up to 2 KiB).
- **`State()` / `Restore(identity, state)`:** Persists leaf certificates and their private keys across restarts so the service does not present an unannounced leaf after reboot. Protect serialized state like the identity key. After `Restore`, calling `Rotate` reports a change if it drops expired leaves or generates a new one.
- **`ClientConfig(routeID, base)`:** Configures a Go TLS client to require TLS 1.3 and accept only a server leaf signed by `routeID`'s identity key and valid at `base.Time` (or `time.Now()`), replacing CA chain verification:

```go
// The server name is <route-id>.<domain>: the relay routes by it.
cfg := pintls.ClientConfig(routeID, &tls.Config{NextProtos: []string{"h3"}})
conn, err := quic.DialAddr(ctx, routeID+".relay.example.com:443", cfg, nil)
```

For clients that only verify statements (including TinyGo Wasm), import `neuroplast.io/vagus/pkg/pin` directly. `pin.Verify(statement, routeID, now)` returns the currently valid leaves and application data, or `ErrWrongRoute`, `ErrNoValidLeaf`, or a malformed-statement error.

## Embed the relay

### `pkg/relay`

```go
package relay // import "neuroplast.io/vagus/pkg/relay"

type Admission struct {
    Origins           []string
    AttemptsPerMinute int
    Verify            func(ctx context.Context, origin, endpoint, token string, ip netip.Addr) bool
}

type Options struct {
    HTTPS                  net.Listener // statements and the services below; nil for QUIC alone
    Admission              *Admission   // ticket-only routing when set; needs HTTPS
    NativeHandoff          bool         // needs HTTPS
    DisablePerSourceLimits bool         // load tests only
    Limits                 Limits
    Overloaded             func() bool  // true turns new work away
    Report                 func(Load)   // once a minute, and once when Serve returns
}

type Limits struct {
    Connectors int // 0: 1,024
    Routes     int // 0: 1,024
    Sessions   int // 0: 4,096
}

type Load struct {
    Connectors, Routes, Sessions int // held at the report
    Refused                      Refused
}

type Refused struct { // since the last report
    Connectors, Routes, Sessions int // at Limits
    Tickets                      int // the ticket table was full
    ConnectorSessions            int // the connector carried protocol.MaxSessions
    Source                       int // a source past its own limits
    Overloaded                   int // while Overloaded said so
}

func Serve(
    ctx context.Context,
    public *net.UDPConn,
    controlSocket net.PacketConn,
    domain string,
    certificate tls.Certificate,
    options Options,
) error

const StatementPath = "/v1/statements/"
```

The zero `Options` runs the QUIC relay alone. To serve route statements, browser admission, native handoff, or any combination on one HTTPS listener, set `Options.HTTPS` to a TCP `net.Listener`. The relay always serves route statements there, at `/v1/statements/<route-id>`. `Serve` returns an error for `Admission` or `NativeHandoff` without `HTTPS`, and for a negative limit.

- **Socket ownership:** The caller creates and closes `public` (client-facing UDP) and `controlSocket` (connector-facing UDP). The HTTPS listener closes when the relay stops.
- **`Limits`:** The relay-wide caps on connectors, routes and browser sessions held at once; a field left at 0 takes its default. Past one, the relay refuses as it does when full: a connector gets `ErrRelayFull`, a client's Initial is dropped, a session gets `429`.
- **`Overloaded`:** Called for every new connector, route, ticket and session, from any goroutine, so it must be quick. While it returns true, the relay refuses them: a connector gets `ErrRelayFull`, an Initial is dropped, a ticket or session request gets `503` with `Retry-After: 60`. What it holds carries on, and nothing is spent: a ticket refused this way still opens a session later. `vagus relay` sets it from the memory it uses against `GOMEMLIMIT` ([operations](operations.md#memory-and-capacity)).
- **`Report`:** Called from the relay's goroutine, so it must return promptly. Each `Load` counts what the relay refused since the one before, each refusal once, under its first reason; a client's retransmitted Initials count again.
- **`domain`:** Routing DNS suffix without a port. Trailing dots are trimmed. Empty strings or strings containing `:`, `/`, `*`, or spaces return an error.
- **`certificate`:** TLS 1.3 certificate served on `controlSocket` with ALPN `vagus/1` and on `https` when enabled.
- **`Admission`:** Enables ticket-only [browser admission](admission.md) for all attached connectors.
- **Lifecycle:** Blocks reading from `public` until `ctx` cancels or `public` returns a read error. Context cancellation sets an immediate read deadline on `public`, closes active control links with `"relay stopped"`, and waits for relay goroutines to finish before returning.

### Example: embedded relay

```go
package main

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"os/signal"
	"syscall"

	"neuroplast.io/vagus/pkg/relay"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cert, err := tls.LoadX509KeyPair("/etc/vagus/control.pem", "/etc/vagus/control.key")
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

	if err := relay.Serve(ctx, publicSock, controlSock, "relay.example.com", cert, relay.Options{}); err != nil && ctx.Err() == nil {
		panic(err)
	}
}
```

## Integration testing pattern

[`pkg/relay/relay_test.go`](../pkg/relay/relay_test.go) demonstrates an in-process test harness:

1. Allocates three ephemeral loopback UDP sockets (`public`, `control`, `backend`).
2. Generates separate self-signed certificates for the relay control listener and the backend hostname (`connector.RouteID(pub) + ".relay.test"`).
3. Runs `relay.Serve`, `connector.Dial` with `ForwardUDP`, and a `quic.Listen` backend concurrently under one timeout context.
4. Dials through `public` with QUIC v1-only and v2-only peers across both framing modes, verifying end-to-end TLS authentication against the backend certificate.
