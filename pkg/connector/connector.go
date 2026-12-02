// Package connector attaches a UDP backend to a relay over an outbound QUIC
// connection: the connector's control link.
package connector

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector/protocol"
	"neuroplast.io/vagus/pkg/pin"
	"neuroplast.io/vagus/pkg/session"
)

// Framing modes accepted by Dial.
const (
	ModeStream   = protocol.ModeStream
	ModeDatagram = protocol.ModeDatagram
)

// RouteID returns the DNS label a connector claims with its identity key.
func RouteID(key ed25519.PublicKey) string { return protocol.RouteID(key) }

// ErrReplaced is Err's when a newer link proved the same route's key and the
// relay moved the route to it. The route is in other hands now: a connector
// that dials again takes it back, so it stops instead, else two connectors
// with one key would take the route from each other for ever.
var ErrReplaced = errors.New("another connector with this route's key took the route over")

// ErrRelayFull is Dial's error when the relay serves no more connectors.
var ErrRelayFull = errors.New("the relay holds as many connectors as it serves")

// MaxStatement bounds what Publish takes.
const MaxStatement = protocol.MaxStatement

// ErrStatementRefused is Publish's error when the statement isn't signed by
// this connector's identity key.
var ErrStatementRefused = protocol.ErrStatementRefused

// Conn is a connector's admitted control link to a relay. Each route is a
// separate UDP flow.
type Conn struct {
	link  *protocol.Link
	route string

	// With sessions: the handshaken sessions waiting for AcceptSession, a
	// slot for each handshake under way, and the Noise keys to answer with.
	sessions   chan *Session
	handshakes chan struct{}
	noiseKeys  atomic.Pointer[[]*ecdh.PrivateKey]
}

// Session is a browser's session through the relay's WebSocket, encrypted
// end to end with Noise: its Path is the page's, end to end, and its Origin
// is the relay's report of the page's origin.
type Session struct {
	*session.Session
	origin string
}

// Origin is the Origin header of the page's WebSocket, as the relay reports
// it.
func (s *Session) Origin() string { return s.origin }

const (
	// sessionBacklog bounds the sessions waiting for AcceptSession; past it,
	// a session is closed with session.CodeBusy.
	sessionBacklog = 16
	// maxHandshakes bounds the session handshakes under way at once.
	maxHandshakes = 16
)

// Option changes what Dial asks the relay for.
type Option func(*options)

type options struct{ sessions bool }

// WithSessions makes the connector accept browsers' sessions: the relay
// carries a WebSocket from a page that can't use WebTransport to the
// connector as a stream, and the page and the connector run Noise NK and
// streams inside it. Give the keyring's Noise keys to SetNoiseKeys, and take
// sessions with AcceptSession. A Conn that accepts sessions runs a goroutine
// for the link while it lives and one for each session.
func WithSessions() Option { return func(o *options) { o.sessions = true } }

// SetNoiseKeys sets the Noise static keys sessions are answered with: the
// keyring's NoiseKeys, set again whenever it rotates.
func (c *Conn) SetNoiseKeys(keys []*ecdh.PrivateKey) {
	keys = append([]*ecdh.PrivateKey(nil), keys...)
	c.noiseKeys.Store(&keys)
}

// ErrNoSessions is AcceptSession's error on a Conn dialed without
// WithSessions.
var ErrNoSessions = errors.New("the connector was dialed without WithSessions")

// AcceptSession waits for the next browser session, its handshake done.
func (c *Conn) AcceptSession(ctx context.Context) (*Session, error) {
	if c.sessions == nil {
		return nil, ErrNoSessions
	}
	select {
	case s := <-c.sessions:
		return s, nil
	case <-c.Done():
		return nil, c.Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// sessionStream is a session's byte stream: the stream the relay opened, read
// on past its header.
type sessionStream struct {
	r io.Reader
	s *quic.Stream
}

func (s sessionStream) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s sessionStream) Write(p []byte) (int, error) { return s.s.Write(p) }

// Close sends FIN after what was written; the session never calls it during a
// Write.
func (s sessionStream) Close() error {
	s.s.CancelRead(0)
	return s.s.Close()
}

// Abort resets both directions at once, unblocking a Write.
func (s sessionStream) Abort() {
	s.s.CancelRead(0)
	s.s.CancelWrite(0)
}

// serveSessions takes the relay's session streams until the link ends.
func (c *Conn) serveSessions() {
	ctx := c.link.Conn().Context()
	for {
		s, r, origin, err := protocol.AcceptSession(ctx, c.link.Conn())
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		refuse := func() {
			s.CancelRead(protocol.CodeBadSession)
			s.CancelWrite(protocol.CodeBadSession)
		}
		keys := c.noiseKeys.Load()
		if keys == nil || len(*keys) == 0 {
			refuse()
			continue
		}
		select {
		case c.handshakes <- struct{}{}:
		default:
			refuse()
			continue
		}
		go func() {
			defer func() { <-c.handshakes }()
			hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			ss, err := session.Accept(hctx, sessionStream{r: r, s: s}, c.route, *keys)
			if err != nil {
				refuse()
				return
			}
			select {
			case c.sessions <- &Session{Session: ss, origin: origin}:
			default:
				_ = ss.CloseWithError(session.CodeBusy, "busy")
			}
		}()
	}
}

// Done is closed when the link ends, by Close, the relay or the network.
func (c *Conn) Done() <-chan struct{} { return c.link.Conn().Context().Done() }

// Err is why the link ended, or nil while it holds: ErrReplaced when a
// newer link took the route over.
func (c *Conn) Err() error {
	cause := context.Cause(c.link.Conn().Context())
	if named := named(cause); named != nil {
		return named
	}
	return cause
}

// RTT is the link's smoothed round-trip time to the relay.
func (c *Conn) RTT() time.Duration { return c.link.Conn().ConnectionStats().SmoothedRTT }

// Publish replaces the statement the relay serves for this route at
// GET /v1/statements/<route ID> on its HTTPS listener: the pin a client checks
// the service's certificate against (package pin's Keyring.Statement). It
// must be signed by this connector's identity key; the relay refuses any other.
// Publish again after a reconnect, and whenever the Keyring rotates.
func (c *Conn) Publish(ctx context.Context, statement []byte) error {
	if _, err := pin.Open(statement, c.route); err != nil {
		return fmt.Errorf("%w: %w", ErrStatementRefused, err)
	}
	return c.link.Publish(ctx, statement)
}

// Probe measures the round trip to a relay's control address: a QUIC
// handshake, then one admission exchange that claims no route.
func Probe(ctx context.Context, address string, config *tls.Config) (time.Duration, error) {
	if config == nil {
		return 0, errors.New("relay TLS configuration required")
	}
	cfg := config.Clone()
	cfg.NextProtos = []string{protocol.ALPN}
	cfg.MinVersion = tls.VersionTLS13
	c, err := quic.DialAddr(ctx, address, cfg, protocol.Config())
	if err != nil {
		return 0, err
	}
	rtt, err := protocol.Ping(ctx, c)
	_ = c.CloseWithError(0, "probe")
	return rtt, err
}

// refusal is the relay's reason for closing c during admission, as err or
// the connection's end says it, if it gave one Dial names.
func refusal(c *quic.Conn, err error) error {
	if n := named(err); n != nil {
		return n
	}
	return named(context.Cause(c.Context()))
}

// named is the error Dial and Err name for the relay's close in err, if any.
func named(err error) error {
	var app *quic.ApplicationError
	if !errors.As(err, &app) || !app.Remote {
		return nil
	}
	switch app.ErrorCode {
	case protocol.CodeFull:
		return ErrRelayFull
	case protocol.CodeReplaced:
		return ErrReplaced
	}
	return nil
}

// Dial authenticates the relay with config and claims the identity of signer.
// Use ModeStream or ModeDatagram for framing. The caller closes the returned Conn.
func Dial(ctx context.Context, address string, config *tls.Config, signer crypto.Signer, mode string, opts ...Option) (*Conn, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if mode != ModeStream && mode != ModeDatagram {
		return nil, fmt.Errorf("unknown framing %q", mode)
	}
	if signer == nil || config == nil {
		return nil, errors.New("relay TLS configuration and identity key required")
	}
	key, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("identity key must be Ed25519")
	}
	cfg := config.Clone()
	cfg.NextProtos = []string{protocol.ALPN}
	cfg.MinVersion = tls.VersionTLS13
	qc := protocol.Config()
	if o.sessions {
		qc = protocol.SessionConfig()
	}
	c, err := quic.DialAddr(ctx, address, cfg, qc)
	if err != nil {
		return nil, err
	}
	l, err := protocol.Prove(ctx, c, mode, signer, key, o.sessions)
	if err != nil {
		if named := refusal(c, err); named != nil {
			return nil, named
		}
		_ = c.CloseWithError(1, "admission failed")
		return nil, err
	}
	conn := &Conn{link: l, route: protocol.RouteID(key)}
	if o.sessions {
		conn.sessions = make(chan *Session, sessionBacklog)
		conn.handshakes = make(chan struct{}, maxHandshakes)
		go conn.serveSessions()
	}
	return conn, nil
}

func (c *Conn) Close() error { return c.link.Close() }

type backendPeer struct {
	socket *net.UDPConn
	seen   atomic.Int64
}

// ForwardUDP serves the admitted link until cancellation or disconnect. A
// dedicated connected socket per client preserves peer addresses at the backend.
// Call once per Conn. The destination is fixed by the local operator.
func (c *Conn) ForwardUDP(ctx context.Context, backend *net.UDPAddr) error {
	if backend == nil || backend.Port <= 0 || backend.Port > 65535 || len(backend.IP) == 0 || backend.IP.IsUnspecified() {
		return errors.New("backend must be a concrete UDP address and port")
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	var mu sync.RWMutex
	var readers sync.WaitGroup
	peers := make(map[uint32]*backendPeer)
	defer func() {
		mu.Lock()
		for _, p := range peers {
			_ = p.socket.Close()
		}
		mu.Unlock()
		readers.Wait()
	}()
	readReplies := func(id uint32, p *backendPeer) {
		defer readers.Done()
		defer func() { _ = p.socket.Close() }()
		defer func() { mu.Lock(); delete(peers, id); mu.Unlock() }()
		b := make([]byte, 65535)
		for {
			n, err := p.socket.Read(b)
			if err != nil {
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					if rem := protocol.RouteLifetime - time.Since(time.Unix(0, p.seen.Load())); rem > 0 {
						_ = p.socket.SetReadDeadline(time.Now().Add(rem))
						continue
					}
				}
				return
			}
			if n == 0 {
				continue
			}
			p.seen.Store(time.Now().UnixNano())
			err = c.link.Send(id, b[:n])
			if err != nil {
				var large *quic.DatagramTooLargeError
				if !errors.As(err, &large) {
					_ = c.Close()
					return
				}
			}
		}
	}
	recvBuf := make([]byte, 65535)
	for {
		id, b, err := c.link.ReceiveInto(ctx, recvBuf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if n := c.Err(); errors.Is(n, ErrReplaced) {
				return n
			}
			return err
		}
		mu.RLock()
		p := peers[id]
		mu.RUnlock()
		if p == nil {
			mu.Lock()
			p = peers[id]
			if p == nil && len(peers) < protocol.MaxRoutes {
				socket, err := net.DialUDP("udp", nil, backend)
				if err != nil {
					mu.Unlock()
					slog.Debug("dial backend socket", "error", err)
					continue
				}
				now := time.Now()
				_ = socket.SetReadDeadline(now.Add(protocol.RouteLifetime))
				p = &backendPeer{socket: socket}
				p.seen.Store(now.UnixNano())
				peers[id] = p
				readers.Add(1)
				go readReplies(id, p)
			}
			mu.Unlock()
		}
		if p != nil {
			p.seen.Store(time.Now().UnixNano())
			if _, err := p.socket.Write(b); err != nil {
				_ = p.socket.Close()
			}
		}
	}
}
