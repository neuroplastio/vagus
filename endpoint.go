// Package webderp forwards a QUIC service through a relay using an outbound connection.
package webderp

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const routeLifetime = 2 * time.Minute
const maxRoutes = 1024

func outerConfig() *quic.Config {
	return &quic.Config{EnableDatagrams: true, InitialPacketSize: 1452,
		DisablePathMTUDiscovery: true, KeepAlivePeriod: 10 * time.Second}
}

// Endpoint is an admitted outbound link. Each route is a separate UDP flow.
type Endpoint struct{ link *link }

// Dial authenticates the relay with config and claims the identity of signer.
// Mode is "stream" or "datagram". The caller closes the returned endpoint.
func Dial(ctx context.Context, address string, config *tls.Config, signer crypto.Signer, mode string) (*Endpoint, error) {
	if mode != "stream" && mode != "datagram" {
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
	cfg.NextProtos = []string{protocol}
	cfg.MinVersion = tls.VersionTLS13
	c, err := quic.DialAddr(ctx, address, cfg, outerConfig())
	if err != nil {
		return nil, err
	}
	l, err := prove(ctx, c, mode, signer, key)
	if err != nil {
		c.CloseWithError(1, "admission failed")
		return nil, err
	}
	return &Endpoint{l}, nil
}

func (e *Endpoint) Close() error { return e.link.conn.CloseWithError(0, "") }

type backendPeer struct {
	socket *net.UDPConn
	seen   time.Time
}

// ForwardUDP serves the admitted link until cancellation or disconnect. A
// dedicated connected socket per client preserves peer addresses at the backend.
// Call once per endpoint. The destination is fixed by the local operator.
func (e *Endpoint) ForwardUDP(ctx context.Context, backend *net.UDPAddr) error {
	if backend == nil || backend.Port == 0 || backend.IP.IsUnspecified() {
		return errors.New("backend must be a concrete UDP address and port")
	}
	stop := context.AfterFunc(ctx, func() { e.Close() })
	defer stop()
	var mu sync.Mutex
	var readers sync.WaitGroup
	peers := make(map[uint32]*backendPeer)
	defer func() {
		mu.Lock()
		for _, p := range peers {
			p.socket.Close()
		}
		mu.Unlock()
		readers.Wait()
	}()
	readReplies := func(id uint32, p *backendPeer) {
		defer readers.Done()
		defer p.socket.Close()
		defer func() { mu.Lock(); delete(peers, id); mu.Unlock() }()
		b := make([]byte, 65535)
		for {
			n, err := p.socket.Read(b)
			if err != nil {
				mu.Lock()
				recent := time.Since(p.seen) < routeLifetime
				mu.Unlock()
				var timeout net.Error
				if recent && errors.As(err, &timeout) && timeout.Timeout() {
					continue
				}
				return
			}
			mu.Lock()
			p.seen = time.Now()
			p.socket.SetReadDeadline(p.seen.Add(routeLifetime))
			mu.Unlock()
			err = e.link.send(id, b[:n])
			var large *quic.DatagramTooLargeError
			if err != nil && !errors.As(err, &large) {
				return
			}
		}
	}
	for {
		id, b, err := e.link.receive(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		mu.Lock()
		p := peers[id]
		if p == nil && len(peers) < maxRoutes {
			socket, err := net.DialUDP("udp", nil, backend)
			if err != nil {
				mu.Unlock()
				return err
			}
			p = &backendPeer{socket: socket}
			peers[id] = p
			readers.Add(1)
			go readReplies(id, p)
		}
		if p != nil {
			p.seen = time.Now()
			p.socket.SetReadDeadline(p.seen.Add(routeLifetime))
		}
		mu.Unlock()
		if p != nil {
			if _, err := p.socket.Write(b); err != nil {
				p.socket.Close()
			}
		}
	}
}
