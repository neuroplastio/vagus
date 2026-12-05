// Package connector attaches a UDP backend or session handler to a relay over QUIC.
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
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector/protocol"
	"neuroplast.io/vagus/pkg/pin"
	"neuroplast.io/vagus/pkg/session"
)

const (
	ModeStream   = protocol.ModeStream
	ModeDatagram = protocol.ModeDatagram
	MaxStatement = protocol.MaxStatement

	sessionBacklog = 16
	maxHandshakes  = 16
)

func RouteID(key ed25519.PublicKey) string { return protocol.RouteID(key) }

var (
	ErrReplaced         = errors.New("another connector with this route's key took the route over")
	ErrRelayFull        = errors.New("the relay holds as many connectors as it serves")
	ErrStatementRefused = protocol.ErrStatementRefused
	ErrNoSessions       = errors.New("the connector was dialed without WithSessions")
)

type Conn struct {
	link  *protocol.Link
	route string

	sessions   chan *Session
	handshakes chan struct{}
	noiseKeys  atomic.Pointer[[]*ecdh.PrivateKey]
}

type Session struct {
	*session.Session
	origin string
}

func (s *Session) Origin() string { return s.origin }

type Option func(*options)

type options struct{ sessions bool }

func WithSessions() Option { return func(o *options) { o.sessions = true } }

func (c *Conn) SetNoiseKeys(keys []*ecdh.PrivateKey) {
	cloned := slices.Clone(keys)
	c.noiseKeys.Store(&cloned)
}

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

type sessionStream struct {
	r io.Reader
	s *quic.Stream
}

func (s sessionStream) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s sessionStream) Write(p []byte) (int, error) { return s.s.Write(p) }

func (s sessionStream) Close() error {
	s.s.CancelRead(0)
	return s.s.Close()
}

func (s sessionStream) Abort() {
	s.s.CancelRead(0)
	s.s.CancelWrite(0)
}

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

func (c *Conn) Done() <-chan struct{} { return c.link.Conn().Context().Done() }

func (c *Conn) Err() error {
	cause := context.Cause(c.link.Conn().Context())
	if named := named(cause); named != nil {
		return named
	}
	return cause
}

func (c *Conn) RTT() time.Duration { return c.link.Conn().ConnectionStats().SmoothedRTT }

func (c *Conn) Publish(ctx context.Context, statement []byte) error {
	if _, err := pin.Open(statement, c.route); err != nil {
		return fmt.Errorf("%w: %w", ErrStatementRefused, err)
	}
	return c.link.Publish(ctx, statement)
}

func Probe(ctx context.Context, address string, config *tls.Config) (time.Duration, error) {
	if config == nil {
		return 0, errors.New("relay TLS configuration required")
	}
	cfg := config.Clone()
	cfg.NextProtos = []string{protocol.ALPN}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{protocol.KeyExchange}
	c, err := quic.DialAddr(ctx, address, cfg, protocol.Config())
	if err != nil {
		return 0, err
	}
	rtt, err := protocol.Ping(ctx, c)
	_ = c.CloseWithError(protocol.CodeProbe, "probe")
	return rtt, err
}

func refusal(c *quic.Conn, err error) error {
	if n := named(err); n != nil {
		return n
	}
	return named(context.Cause(c.Context()))
}

func named(err error) error {
	app, ok := errors.AsType[*quic.ApplicationError](err)
	if !ok || !app.Remote {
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
	cfg.CurvePreferences = []tls.CurveID{protocol.KeyExchange}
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

func (c *Conn) ForwardUDP(ctx context.Context, backend *net.UDPAddr) error {
	if backend == nil || backend.Port <= 0 || backend.Port > math.MaxUint16 || len(backend.IP) == 0 || backend.IP.IsUnspecified() {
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
		defer func() { _ = p.socket.Close() }()
		defer func() { mu.Lock(); delete(peers, id); mu.Unlock() }()
		b := make([]byte, math.MaxUint16)
		for {
			n, err := p.socket.Read(b)
			if err != nil {
				if timeout, ok := errors.AsType[net.Error](err); ok && timeout.Timeout() {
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
			if err = c.link.Send(id, b[:n]); err != nil {
				if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); !ok {
					_ = c.Close()
					return
				}
			}
		}
	}
	recvBuf := make([]byte, math.MaxUint16)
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
				readers.Go(func() { readReplies(id, p) })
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
