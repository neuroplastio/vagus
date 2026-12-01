// Package endpoint attaches a UDP backend to a relay over an outbound QUIC connection.
package endpoint

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/web-derp/pkg/endpoint/protocol"
)

// Framing modes accepted by Dial.
const (
	ModeStream   = protocol.ModeStream
	ModeDatagram = protocol.ModeDatagram
)

// RouteID returns the DNS label an endpoint can claim with its public key.
func RouteID(key ed25519.PublicKey) string { return protocol.RouteID(key) }

// Endpoint is an admitted outbound link. Each route is a separate UDP flow.
type Endpoint struct{ link *protocol.Link }

// Dial authenticates the relay with config and claims the identity of signer.
// Use ModeStream or ModeDatagram for framing. The caller closes the returned endpoint.
func Dial(ctx context.Context, address string, config *tls.Config, signer crypto.Signer, mode string) (*Endpoint, error) {
	if mode != ModeStream && mode != ModeDatagram {
		return nil, fmt.Errorf("unknown framing %q", mode)
	}
	if signer == nil || config == nil {
		return nil, errors.New("relay TLS configuration and endpoint signer required")
	}
	key, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("endpoint key must be Ed25519")
	}
	cfg := config.Clone()
	cfg.NextProtos = []string{protocol.ALPN}
	cfg.MinVersion = tls.VersionTLS13
	c, err := quic.DialAddr(ctx, address, cfg, protocol.Config())
	if err != nil {
		return nil, err
	}
	l, err := protocol.Prove(ctx, c, mode, signer, key)
	if err != nil {
		_ = c.CloseWithError(1, "admission failed")
		return nil, err
	}
	return &Endpoint{l}, nil
}

func (e *Endpoint) Close() error { return e.link.Close() }

type backendPeer struct {
	socket *net.UDPConn
	seen   atomic.Int64
}

// ForwardUDP serves the admitted link until cancellation or disconnect. A
// dedicated connected socket per client preserves peer addresses at the backend.
// Call once per endpoint. The destination is fixed by the local operator.
func (e *Endpoint) ForwardUDP(ctx context.Context, backend *net.UDPAddr) error {
	if backend == nil || backend.Port <= 0 || backend.Port > 65535 || len(backend.IP) == 0 || backend.IP.IsUnspecified() {
		return errors.New("backend must be a concrete UDP address and port")
	}
	stop := context.AfterFunc(ctx, func() { _ = e.Close() })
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
			err = e.link.Send(id, b[:n])
			if err != nil {
				var large *quic.DatagramTooLargeError
				if !errors.As(err, &large) {
					_ = e.Close()
					return
				}
			}
		}
	}
	recvBuf := make([]byte, 65535)
	for {
		id, b, err := e.link.ReceiveInto(ctx, recvBuf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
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
