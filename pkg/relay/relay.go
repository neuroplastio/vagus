// Package relay routes client QUIC datagrams to authenticated outbound connectors.
package relay

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector/protocol"
	"neuroplast.io/vagus/pkg/pin"
)

const (
	defaultConnectors   = 1024
	defaultRoutes       = 1024
	maxPending          = 128
	maxPendingPerSource = 4
	pooledPacketCap     = 1600
)

var packetBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, pooledPacketCap)
		return &b
	},
}

var openingPool = sync.Pool{
	New: func() any {
		return new(opening)
	},
}

type packet struct {
	id     uint32
	data   []byte
	pooled *[]byte
}

func (p packet) release() {
	if p.pooled != nil {
		packetBufPool.Put(p.pooled)
	}
}

type connector struct {
	conn     *quic.Conn
	outbound chan packet
	// sessions: the connector takes browsers' sessions; carried counts the
	// ones the relay carries to it now, under the router's mu.
	sessions bool
	carried  int
	// statement is what the endpoint last published, nil before it has.
	statement atomic.Pointer[[]byte]
}

type route struct {
	firstDCID, retryCID, serverCID cid
	addr                           netip.AddrPort
	id                             uint32
	endpoint                       *connector
	// seen is 0 when the route saw traffic since the last expireRoutes tick,
	// or the Unix nanosecond timestamp of the last tick that observed it active.
	seen atomic.Int64
}

func (p *route) touch() {
	if p.seen.Load() != 0 {
		p.seen.Store(0)
	}
}

type opening struct {
	dcid cid
	flight
	since time.Time
}

func (o *opening) release() {
	o.dcid = cid{}
	o.since = time.Time{}
	o.reset()
	openingPool.Put(o)
}

type router struct {
	limits     Limits
	overloaded func() bool
	// refused counts refusals since the last report, under mu.
	refused       Refused
	issuer        *issuer
	statementRate limiter
	sessionRate   limiter
	sessions      int
	sessionsBy    map[netip.Prefix]int
	// unlimitedSources lifts every limit on one source (an IPv4 address or
	// IPv6 /64), for a load test from a few addresses; the relay-wide
	// limits stay.
	unlimitedSources bool
	mu               sync.RWMutex
	endpoints        map[string]*connector
	byPeer           map[netip.AddrPort]*route
	byID             map[uint32]*route
	pending          map[netip.AddrPort]*opening
	pendingBySource  map[netip.Prefix]int
	next             uint32
	udp              *net.UDPConn
	suffix           string

	// unticketed counts the Initials admitted mode dropped for want of a
	// ticket since the last report; unticketedNext is when the next report
	// may be logged, in Unix nanoseconds.
	unticketed     atomic.Uint64
	unticketedNext atomic.Int64
}

// unticketedEvery spaces the debug reports of dropped Initials, so a flood
// costs a counter increment, not a log line.
const unticketedEvery = 10 * time.Second

// dropUnticketed counts an Initial admitted mode dropped because no ticket
// covers it, and logs the count at debug level at most every unticketedEvery.
// Without that line an operator sees a dial by route ID time out with
// nothing in the log.
func (r *router) dropUnticketed() {
	if n, ok := r.countUnticketed(time.Now()); ok {
		slog.Debug("dropped QUIC Initials without an admission ticket: with -allow-origins, clients must dial <ticket>.<route-id>", "count", n)
	}
}

func (r *router) countUnticketed(now time.Time) (uint64, bool) {
	r.unticketed.Add(1)
	next := r.unticketedNext.Load()
	if now.UnixNano() < next || !r.unticketedNext.CompareAndSwap(next, now.Add(unticketedEvery).UnixNano()) {
		return 0, false
	}
	return r.unticketed.Swap(0), true
}

func sourceBucket(ip netip.Addr) netip.Prefix {
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

func (r *router) deletePending(addr netip.AddrPort) {
	op, ok := r.pending[addr]
	if !ok {
		return
	}
	delete(r.pending, addr)
	op.release()
	bucket := sourceBucket(addr.Addr().Unmap())
	r.pendingBySource[bucket]--
	if r.pendingBySource[bucket] <= 0 {
		delete(r.pendingBySource, bucket)
	}
}

// Serve routes public QUIC v1 and v2 datagrams to authenticated endpoints
// under domain, with the services and limits options select. The caller
// owns both UDP sockets and supplies the held link's TLS certificate.
func Serve(ctx context.Context, public *net.UDPConn, controlSocket net.PacketConn, domain string, certificate tls.Certificate, options Options) error {
	if options.HTTPS != nil {
		defer func() { _ = options.HTTPS.Close() }()
	}
	if options.HTTPS == nil && (options.Admission != nil || options.NativeHandoff) {
		return errors.New("admission and native handoff need an HTTPS listener")
	}
	limits := options.Limits
	if limits.Connectors < 0 || limits.Routes < 0 || limits.Sessions < 0 {
		return errors.New("negative relay limit")
	}
	limits.Connectors = cmp.Or(limits.Connectors, defaultConnectors)
	limits.Routes = cmp.Or(limits.Routes, defaultRoutes)
	limits.Sessions = cmp.Or(limits.Sessions, defaultSessions)
	var admission *issuer
	if options.Admission != nil {
		var err error
		if admission, err = newIssuer(*options.Admission); err != nil {
			return err
		}
	}
	suffix := strings.ToLower(strings.TrimSuffix(domain, "."))
	if suffix == "" || strings.ContainsAny(suffix, ":/* ") {
		return fmt.Errorf("invalid routing domain %q", domain)
	}
	ln, err := quic.Listen(controlSocket, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		return err
	}
	r := &router{limits: limits, overloaded: options.Overloaded, issuer: admission, endpoints: make(map[string]*connector), byPeer: make(map[netip.AddrPort]*route), byID: make(map[uint32]*route), pending: make(map[netip.AddrPort]*opening), pendingBySource: make(map[netip.Prefix]int), udp: public, suffix: "." + suffix, statementRate: newLimiter(statementsPerMinute), sessionRate: newLimiter(sessionsPerMinute), sessionsBy: map[netip.Prefix]int{}}
	if options.DisablePerSourceLimits {
		r.unlimitedSources = true
		r.statementRate.unlimited = true
		r.sessionRate.unlimited = true
		if admission != nil {
			admission.unlimited = true
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel(nil)
		_ = ln.Close()
		wg.Wait()
	}()
	if https := options.HTTPS; https != nil {
		handler, err := httpsHandler(r, options.NativeHandoff)
		if err != nil {
			return err
		}
		server := &http.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
		done := make(chan struct{})
		go func() { defer close(done); cancel(server.ServeTLS(https, "", "")) }()
		defer func() { _ = server.Close(); <-done }()
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = public.SetReadDeadline(time.Now()); close(stopped) })
	defer func() {
		if !stop() {
			<-stopped
			_ = public.SetReadDeadline(time.Time{})
		}
	}()
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.expireRoutes(ctx, options.Report)
	}()
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn *quic.Conn) {
				defer wg.Done()
				r.hold(ctx, conn)
			}(c)
		}
	}()

	var b [65535]byte
	for {
		n, addr, err := public.ReadFromUDPAddrPort(b[:])
		if err != nil {
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			return err
		}
		if n == 0 {
			continue
		}
		r.forward(addr, b[:n])
	}
}

func (r *router) hold(ctx context.Context, c *quic.Conn) {
	var sendWG sync.WaitGroup
	defer func() {
		_ = c.CloseWithError(0, "")
		sendWG.Wait()
	}()
	stop := context.AfterFunc(ctx, func() { _ = c.CloseWithError(0, "relay stopped") })
	defer stop()
	auth, cancel := context.WithTimeout(ctx, 10*time.Second)
	l, id, err := protocol.Admit(auth, c)
	cancel()
	if err != nil {
		slog.Debug("admission failed", "error", withoutAddresses(err))
		return
	}
	// The newest link to prove a route's key holds the route: a connector
	// that restarted takes it back from its own dead link at once, instead
	// of waiting out that link's idle timeout. The older link is told why.
	r.mu.Lock()
	old := r.endpoints[id]
	if old == nil {
		why := ""
		if r.isOverloaded() {
			why = "relay overloaded"
		} else if len(r.endpoints) >= r.limits.Connectors {
			r.refused.Connectors++
			why = "relay full"
		}
		if why != "" {
			r.mu.Unlock()
			_ = c.CloseWithError(protocol.CodeFull, why)
			return
		}
	}
	attached := &connector{conn: c, outbound: make(chan packet, 128), sessions: l.Sessions()}
	if old != nil {
		// Signed by the same key, so still the route's until this link
		// publishes its own.
		attached.statement.Store(old.statement.Load())
	}
	r.endpoints[id] = attached
	r.mu.Unlock()
	if old != nil {
		_ = old.conn.CloseWithError(protocol.CodeReplaced, "route taken over")
	}
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.endpoints[id] == attached {
			delete(r.endpoints, id)
		}
		if r.issuer != nil {
			for label, t := range r.issuer.tickets {
				if t.endpoint == attached {
					r.issuer.remove(label, t)
				}
			}
		}
		for key, route := range r.byID {
			if route.endpoint == attached {
				delete(r.byID, key)
				delete(r.byPeer, route.addr)
			}
		}
	}()
	if l.Confirm() != nil {
		return
	}
	// The endpoint publishes its statement on streams of their own. The relay
	// keeps only one the route's key signed, so what it serves is the route's.
	sendWG.Add(1)
	go func() {
		defer sendWG.Done()
		keep := func(b []byte) error {
			if _, err := pin.Open(b, id); err != nil {
				return err
			}
			attached.statement.Store(&b)
			return nil
		}
		for {
			err := protocol.AcceptStatement(c.Context(), c, keep)
			if err != nil && c.Context().Err() != nil {
				return
			}
		}
	}()
	// A stalled endpoint must not block the public socket for every other route.
	sendWG.Add(1)
	go func() {
		defer sendWG.Done()
		for {
			select {
			case <-c.Context().Done():
				return
			case p := <-attached.outbound:
				err := l.Send(p.id, p.data)
				p.release()
				if err != nil {
					var oversize *quic.DatagramTooLargeError
					if !errors.As(err, &oversize) {
						_ = c.CloseWithError(1, "packet send failed")
						return
					}
				}
			}
		}
	}()
	recvBuf := make([]byte, 65535)
	for {
		id, b, err := l.ReceiveInto(c.Context(), recvBuf)
		if err != nil {
			return
		}
		r.mu.RLock()
		peer := r.byID[id]
		if peer == nil || peer.endpoint != attached {
			r.mu.RUnlock()
			continue
		}
		peer.touch()
		addr := peer.addr
		var needCIDUpdate, retry bool
		var scid cid
		if r.issuer != nil && len(b) > 0 && b[0]&0x80 != 0 {
			var ok bool
			_, scid, ok = longHeaderIDs(b)
			if ok && scid.len > 0 {
				retry = isRetryPacket(b)
				if retry {
					needCIDUpdate = peer.retryCID != scid
				} else {
					needCIDUpdate = peer.serverCID != scid
				}
			}
		}
		r.mu.RUnlock()
		if needCIDUpdate {
			r.mu.Lock()
			if cur := r.byID[id]; cur == peer {
				if retry {
					cur.retryCID = scid
				} else {
					cur.serverCID = scid
				}
			}
			r.mu.Unlock()
		}
		if _, err := r.udp.WriteToUDPAddrPort(b, addr); err != nil {
			slog.Debug("drop return datagram", "error", withoutAddresses(err))
		}
	}
}

func (r *router) selectRoute(addr netip.AddrPort, b []byte) (*route, [][]byte) {
	format := clientInitialFormat(b)
	var dcid cid
	if format != nil {
		var ok bool
		dcid, _, ok = longHeaderIDs(b)
		if !ok || dcid.len < 8 {
			return nil, nil
		}
	}
	r.mu.RLock()
	if p := r.byPeer[addr]; p != nil && (r.issuer == nil || format == nil || dcid == p.firstDCID || (p.retryCID.len > 0 && dcid == p.retryCID) || (p.serverCID.len > 0 && dcid == p.serverCID)) {
		p.touch()
		r.mu.RUnlock()
		return p, nil
	}
	ip := addr.Addr().Unmap()
	if format == nil || (r.issuer != nil && r.issuer.waiting[ip] == 0) {
		r.mu.RUnlock()
		if format != nil {
			r.dropUnticketed()
		}
		return nil, nil
	}
	r.mu.RUnlock()

	// Decrypt the QUIC Initial outside the router lock so crypto work never
	// stalls active packet forwarding or admission handlers.
	sc := initialScratchPool.Get().(*initialScratch)
	defer initialScratchPool.Put(sc)
	plain, err := format.payloadIntoScratch(b, sc)
	if err != nil {
		r.mu.Lock()
		r.deletePending(addr)
		r.mu.Unlock()
		return nil, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	previous := r.byPeer[addr]
	if p := previous; p != nil && (r.issuer == nil || dcid == p.firstDCID || (p.retryCID.len > 0 && dcid == p.retryCID) || (p.serverCID.len > 0 && dcid == p.serverCID)) {
		p.touch()
		return p, nil
	}
	if r.issuer != nil && r.issuer.waiting[ip] == 0 {
		r.dropUnticketed()
		return nil, nil
	}

	op := r.pending[addr]
	isNew := op == nil || op.format != format || op.dcid != dcid
	var host string
	var h3 bool
	var buffered [][]byte
	if isNew {
		var complete bool
		host, h3, complete, err = parseSingleInitial(plain)
		if err != nil {
			r.deletePending(addr)
			return nil, nil
		}
		if complete {
			r.deletePending(addr)
		} else if op == nil {
			active := openingPool.Get().(*opening)
			active.dcid = dcid
			active.format = format
			active.since = time.Now()
			host, err = active.addDecrypted(b, plain)
			if err != nil {
				active.release()
				return nil, nil
			}
			if host == "" {
				bucket := sourceBucket(ip)
				if len(r.pending) >= maxPending || (!r.unlimitedSources && r.pendingBySource[bucket] >= maxPendingPerSource) {
					if len(r.pending) < maxPending {
						r.refused.Source++
					}
					active.release()
					return nil, nil
				}
				r.pending[addr] = active
				r.pendingBySource[bucket]++
				return nil, nil
			}
			h3 = active.h3
			buffered = active.packets
			active.packets = nil
			active.release()
		} else {
			op.reset()
			op.dcid = dcid
			op.format = format
			host, err = op.addDecrypted(b, plain)
			if err != nil {
				r.deletePending(addr)
				return nil, nil
			}
			if host == "" {
				return nil, nil
			}
			h3 = op.h3
			buffered = op.packets
			op.packets = nil
			r.deletePending(addr)
		}
	} else {
		host, err = op.addDecrypted(b, plain)
		if err != nil {
			r.deletePending(addr)
			return nil, nil
		}
		if host == "" {
			return nil, nil
		}
		h3 = op.h3
		buffered = op.packets
		op.packets = nil
		r.deletePending(addr)
	}

	id, ok := strings.CutSuffix(strings.ToLower(host), r.suffix)
	if !ok {
		return nil, nil
	}
	if previous == nil {
		if r.isOverloaded() {
			return nil, nil
		}
		if len(r.byID) >= r.limits.Routes {
			r.refused.Routes++
			return nil, nil
		}
	}
	l := r.endpoints[id]
	if r.issuer != nil {
		label, stable, found := strings.Cut(id, ".")
		if !h3 || !found || r.endpoints[stable] == nil || r.issuer.tickets[label].endpoint != r.endpoints[stable] {
			r.dropUnticketed()
			return nil, nil
		}
		l = r.issuer.consume(label, ip, time.Now())
	}
	if l == nil {
		return nil, nil
	}
	for {
		r.next++
		if r.next != 0 && r.byID[r.next] == nil {
			break
		}
	}
	if previous != nil {
		delete(r.byID, previous.id)
	}
	p := &route{firstDCID: dcid, addr: addr, id: r.next, endpoint: l}
	r.byPeer[addr] = p
	r.byID[p.id] = p

	return p, buffered
}

func (r *router) forward(addr netip.AddrPort, b []byte) {
	peer, buffered := r.selectRoute(addr, b)
	if peer == nil {
		return
	}
	if len(buffered) == 0 {
		enqueue(peer, b)
		return
	}
	for _, pkt := range buffered {
		enqueue(peer, pkt)
	}
}

func enqueue(peer *route, data []byte) {
	var pkt packet
	if len(data) <= pooledPacketCap {
		bp := packetBufPool.Get().(*[]byte)
		buf := (*bp)[:len(data)]
		copy(buf, data)
		pkt = packet{id: peer.id, data: buf, pooled: bp}
	} else {
		pkt = packet{id: peer.id, data: bytes.Clone(data)}
	}
	select {
	case peer.endpoint.outbound <- pkt:
	default: // Drop on a full UDP queue. The inner QUIC connection handles loss.
		pkt.release()
	}
}

func (r *router) expireRoutes(ctx context.Context, report func(Load)) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	every := time.Duration(reportEvery.Load())
	nextReport := time.Now().Add(every)
	for {
		select {
		case <-ctx.Done():
			if report != nil {
				report(r.load())
			}
			return
		case now := <-ticker.C:
			if report != nil && !now.Before(nextReport) {
				nextReport = now.Add(every)
				report(r.load())
			}
			r.mu.Lock()
			r.statementRate.expire(now)
			r.sessionRate.expire(now)
			if r.issuer != nil {
				r.issuer.expire(now)
			}
			for addr, p := range r.pending {
				if now.Sub(p.since) > 3*time.Second {
					r.deletePending(addr)
				}
			}
			nowNano := now.UnixNano()
			for id, p := range r.byID {
				last := p.seen.Load()
				if last == 0 {
					p.seen.Store(nowNano)
				} else if nowNano-last > int64(protocol.RouteLifetime) {
					delete(r.byID, id)
					delete(r.byPeer, p.addr)
				}
			}
			r.mu.Unlock()
		}
	}
}

// reportEvery is how often Serve reports the relay's load, in nanoseconds.
var reportEvery atomic.Int64

func init() { reportEvery.Store(int64(time.Minute)) }

// load is what the relay holds now and what it refused since the last
// load, which it forgets.
func (r *router) load() Load {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := Load{Connectors: len(r.endpoints), Routes: len(r.byID), Sessions: r.sessions, Refused: r.refused}
	r.refused = Refused{}
	return l
}

// isOverloaded says whether options.Overloaded turns new work away, and
// counts the refusal when it does. The caller holds mu.
func (r *router) isOverloaded() bool {
	if r.overloaded == nil || !r.overloaded() {
		return false
	}
	r.refused.Overloaded++
	return true
}

// withoutAddresses is err without the addresses a *net.OpError names, so a
// log line about a client's packet never carries the client's address.
func withoutAddresses(err error) error {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err
	}
	return err
}
