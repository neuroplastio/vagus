// Adapted from the plx QUIC forwarder (6941910d9) for standalone use.
package webderp

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

type packet struct {
	id   uint32
	data []byte
}

type route struct {
	addr     netip.AddrPort
	id       uint32
	endpoint *link
	seen     time.Time
}

type opening struct {
	flight
	since time.Time
}

type router struct {
	mu        sync.Mutex
	endpoints map[string]*link
	byPeer    map[netip.AddrPort]*route
	byID      map[uint32]*route
	pending   map[netip.AddrPort]*opening
	next      uint32
	udp       *net.UDPConn
	suffix    string
}

// Serve routes public QUIC v1 datagrams to authenticated endpoints under domain.
// The caller owns both UDP sockets and supplies the held link's TLS certificate.
func Serve(ctx context.Context, public *net.UDPConn, controlSocket net.PacketConn, domain string, certificate tls.Certificate) error {
	suffix := strings.ToLower(strings.TrimSuffix(domain, "."))
	if suffix == "" || strings.ContainsAny(suffix, ":/* ") {
		return fmt.Errorf("invalid routing domain %q", domain)
	}
	ln, err := quic.Listen(controlSocket, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13}, outerConfig())
	if err != nil {
		return err
	}
	defer ln.Close()
	r := &router{endpoints: make(map[string]*link), byPeer: make(map[netip.AddrPort]*route), byID: make(map[uint32]*route), pending: make(map[netip.AddrPort]*opening), udp: public, suffix: "." + suffix}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { public.SetReadDeadline(time.Now()); close(stopped) })
	defer func() {
		if !stop() {
			<-stopped
			public.SetReadDeadline(time.Time{})
		}
	}()
	go r.expireRoutes(ctx)
	go func() {
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go r.hold(ctx, c)
		}
	}()

	var b [65535]byte
	for {
		n, addr, err := public.ReadFromUDPAddrPort(b[:])
		if err != nil {
			return err
		}
		r.forward(addr, b[:n])
	}
}

func (r *router) hold(ctx context.Context, c *quic.Conn) {
	defer c.CloseWithError(0, "")
	stop := context.AfterFunc(ctx, func() { c.CloseWithError(0, "relay stopped") })
	defer stop()
	auth, cancel := context.WithTimeout(ctx, 10*time.Second)
	l, id, err := admit(auth, c)
	cancel()
	if err != nil {
		slog.Debug("admission failed", "error", err)
		return
	}
	r.mu.Lock()
	if r.endpoints[id] != nil {
		r.mu.Unlock()
		return
	}
	l.outbound = make(chan packet, 128)
	r.endpoints[id] = l
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.endpoints, id)
		for key, route := range r.byID {
			if route.endpoint == l {
				delete(r.byID, key)
				delete(r.byPeer, route.addr)
			}
		}
	}()
	if control(l.stream, "admitted", nil) != nil {
		return
	}
	l.stream.SetDeadline(time.Time{})
	// A stalled endpoint must not block the public socket for every other route.
	go func() {
		for {
			select {
			case <-c.Context().Done():
				return
			case p := <-l.outbound:
				l.send(p.id, p.data)
			}
		}
	}()
	for {
		id, b, err := l.receive(c.Context())
		if err != nil {
			return
		}
		r.mu.Lock()
		peer := r.byID[id]
		if peer != nil && peer.endpoint == l {
			peer.seen = time.Now()
		}
		r.mu.Unlock()
		if peer == nil || peer.endpoint != l {
			continue
		}
		r.udp.WriteToUDPAddrPort(b, peer.addr)
	}
}

func (r *router) selectRoute(addr netip.AddrPort, b []byte) (*route, [][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.byPeer[addr]; p != nil {
		p.seen = time.Now()
		return p, [][]byte{b}
	}
	if len(b) < 1200 || b[0]&0xf0 != 0xc0 {
		return nil, nil
	}
	op := r.pending[addr]
	if op == nil {
		if len(r.pending) >= 128 {
			return nil, nil
		}
		op = &opening{since: time.Now()}
		r.pending[addr] = op
	}
	host, err := op.add(b)
	if err != nil {
		delete(r.pending, addr)
		return nil, nil
	}
	if host == "" {
		return nil, nil
	}
	delete(r.pending, addr)
	id, ok := strings.CutSuffix(strings.ToLower(host), r.suffix)
	l := r.endpoints[id]
	if !ok || l == nil || len(r.byID) >= maxRoutes {
		return nil, nil
	}
	for {
		r.next++
		if r.next != 0 && r.byID[r.next] == nil {
			break
		}
	}
	p := &route{addr: addr, id: r.next, endpoint: l, seen: time.Now()}
	r.byPeer[addr] = p
	r.byID[p.id] = p

	return p, op.packets
}

func (r *router) forward(addr netip.AddrPort, b []byte) {
	peer, packets := r.selectRoute(addr, b)
	if peer == nil {
		return
	}
	for _, packet := range packets {
		enqueue(peer, packet)
	}
}

func enqueue(peer *route, data []byte) {
	select {
	case peer.endpoint.outbound <- packet{peer.id, bytes.Clone(data)}:
	default: // Drop on a full UDP queue. The inner QUIC connection handles loss.
	}
}

func (r *router) expireRoutes(ctx context.Context) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			r.mu.Lock()
			for addr, p := range r.pending {
				if now.Sub(p.since) > 3*time.Second {
					delete(r.pending, addr)
				}
			}
			for id, p := range r.byID {
				if now.Sub(p.seen) > routeLifetime {
					delete(r.byID, id)
					delete(r.byPeer, p.addr)
				}
			}
			r.mu.Unlock()
		}
	}
}
