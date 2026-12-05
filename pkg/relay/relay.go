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
	defaultDrainTimeout = time.Hour
	defaultDrainIdle    = 10 * time.Second
	maxPending          = 128
	maxPendingPerSource = 4
	pooledPacketCap     = 1600
)

var errDrained = errors.New("relay drained")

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
	conn      *quic.Conn
	outbound  chan packet
	sessions  bool
	carried   int
	statement atomic.Pointer[[]byte]
}

type route struct {
	firstDCID, retryCID, serverCID cid
	addr                           netip.AddrPort
	id                             uint32
	endpoint                       *connector
	seen                           atomic.Int64
}

func (p *route) touch() {
	if p.seen.Load() != 0 {
		p.seen.Store(0)
	}
}

func (p *route) matchesCID(dcid cid) bool {
	return dcid == p.firstDCID || (p.retryCID.len > 0 && dcid == p.retryCID) || (p.serverCID.len > 0 && dcid == p.serverCID)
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
	limits           Limits
	overloaded       func() bool
	refused          Refused
	issuer           *issuer
	statementRate    limiter
	sessionRate      limiter
	sessions         int
	sessionsBy       map[netip.Prefix]int
	activeSessions   map[*atomic.Int64]struct{}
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

	unticketed     atomic.Uint64
	unticketedNext atomic.Int64
}

const unticketedEvery = 10 * time.Second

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
	if options.DrainTimeout < 0 || options.DrainIdle < 0 {
		return errors.New("negative drain duration")
	}
	limits.Connectors = cmp.Or(limits.Connectors, defaultConnectors)
	limits.Routes = cmp.Or(limits.Routes, defaultRoutes)
	limits.Sessions = cmp.Or(limits.Sessions, defaultSessions)
	drainTimeout := cmp.Or(options.DrainTimeout, defaultDrainTimeout)
	drainIdle := cmp.Or(options.DrainIdle, defaultDrainIdle)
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
	ln, err := quic.Listen(controlSocket, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{protocol.KeyExchange}}, protocol.Config())
	if err != nil {
		return err
	}
	r := &router{limits: limits, overloaded: options.Overloaded, issuer: admission, endpoints: make(map[string]*connector), byPeer: make(map[netip.AddrPort]*route), byID: make(map[uint32]*route), pending: make(map[netip.AddrPort]*opening), pendingBySource: make(map[netip.Prefix]int), udp: public, suffix: "." + suffix, statementRate: newLimiter(statementsPerMinute), sessionRate: newLimiter(sessionsPerMinute), sessionsBy: map[netip.Prefix]int{}, activeSessions: map[*atomic.Int64]struct{}{}}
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
		server := &http.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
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
	wg.Go(func() {
		r.expireRoutes(ctx, cancel, options.Drain, drainTimeout, drainIdle, options.Report, options.DrainReport)
	})
	wg.Go(func() {
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			wg.Go(func() {
				r.hold(ctx, c)
			})
		}
	})

	var b [65535]byte
	for {
		n, addr, err := public.ReadFromUDPAddrPort(b[:])
		if err != nil {
			if cause := context.Cause(ctx); cause != nil {
				if errors.Is(cause, errDrained) {
					return nil
				}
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
		if app, ok := errors.AsType[*quic.ApplicationError](err); !ok || !app.Remote || app.ErrorCode != protocol.CodeProbe {
			slog.Debug("admission failed", "claimed_route", id, "error", withoutAddresses(err))
		}
		return
	}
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
	if l.Observes() {
		sendWG.Go(func() { watchAddress(c) })
	}
	sendWG.Go(func() {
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
	})
	sendWG.Go(func() {
		for {
			select {
			case <-c.Context().Done():
				return
			case p := <-attached.outbound:
				err := l.Send(p.id, p.data)
				p.release()
				if err != nil {
					if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); !ok {
						_ = c.CloseWithError(1, "packet send failed")
						return
					}
				}
			}
		}
	})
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
	if p := r.byPeer[addr]; p != nil && (r.issuer == nil || format == nil || p.matchesCID(dcid)) {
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
	if previous != nil && (r.issuer == nil || previous.matchesCID(dcid)) {
		previous.touch()
		return previous, nil
	}
	if r.issuer != nil && r.issuer.waiting[ip] == 0 {
		r.dropUnticketed()
		return nil, nil
	}

	host, h3, buffered, ok := r.reassembleInitial(addr, ip, format, dcid, b, plain)
	if !ok {
		return nil, nil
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
		t, issued := r.issuer.tickets[label]
		if !found || !issued || r.endpoints[stable] == nil || t.endpoint != r.endpoints[stable] || !h3 && !t.native {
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

func (r *router) reassembleInitial(addr netip.AddrPort, ip netip.Addr, format *initialFormat, dcid cid, b, plain []byte) (string, bool, [][]byte, bool) {
	op := r.pending[addr]
	isNew := op == nil || op.format != format || op.dcid != dcid
	if isNew {
		host, h3, complete, err := parseSingleInitial(plain)
		if err != nil {
			r.deletePending(addr)
			return "", false, nil, false
		}
		if complete {
			r.deletePending(addr)
			return host, h3, nil, true
		}
	}
	stored := op != nil
	if !stored {
		op = openingPool.Get().(*opening)
		op.since = time.Now()
	} else if isNew {
		op.reset()
	}
	if isNew {
		op.dcid = dcid
		op.format = format
	}
	host, err := op.addDecrypted(b, plain)
	if err != nil {
		if stored {
			r.deletePending(addr)
		} else {
			op.release()
		}
		return "", false, nil, false
	}
	if host == "" {
		if !stored {
			bucket := sourceBucket(ip)
			if len(r.pending) >= maxPending || (!r.unlimitedSources && r.pendingBySource[bucket] >= maxPendingPerSource) {
				if len(r.pending) < maxPending {
					r.refused.Source++
				}
				op.release()
				return "", false, nil, false
			}
			r.pending[addr] = op
			r.pendingBySource[bucket]++
		}
		return "", false, nil, false
	}
	h3, buffered := op.h3, op.packets
	op.packets = nil
	if stored {
		r.deletePending(addr)
	} else {
		op.release()
	}
	return host, h3, buffered, true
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

func (r *router) expireRoutes(ctx context.Context, cancel context.CancelCauseFunc, drain <-chan struct{}, drainTimeout, drainIdle time.Duration, report func(Load), drainReport func(DrainEvent)) {
	tick := 250 * time.Millisecond
	if drain != nil && drainIdle/4 < tick {
		tick = max(10*time.Millisecond, drainIdle/4)
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	every := time.Duration(reportEvery.Load())
	nextReport := time.Now().Add(every)
	var (
		draining   bool
		drainStart time.Time
		deadline   *time.Timer
		deadlineCh <-chan time.Time
	)
	defer func() {
		if deadline != nil {
			deadline.Stop()
		}
	}()
	finishDrain := func(reason string, now time.Time) {
		if drainReport != nil {
			drainReport(DrainEvent{Reason: reason, Elapsed: now.Sub(drainStart), Load: r.load()})
		}
		cancel(errDrained)
	}
	for {
		select {
		case <-ctx.Done():
			if draining {
				if drainReport != nil {
					drainReport(DrainEvent{Reason: "canceled", Elapsed: time.Since(drainStart), Load: r.load()})
				}
			} else if report != nil {
				report(r.load())
			}
			return
		case <-drain:
			drain = nil
			draining = true
			drainStart = time.Now()
			r.expire(drainStart)
			if drainReport != nil {
				drainReport(DrainEvent{Reason: "started", Load: r.load()})
			}
			if reason := r.drainReady(drainStart, drainIdle); reason != "" {
				finishDrain(reason, drainStart)
				return
			}
			deadline = time.NewTimer(drainTimeout)
			deadlineCh = deadline.C
		case now := <-deadlineCh:
			r.expire(now)
			if reason := r.drainReady(now, drainIdle); reason != "" {
				finishDrain(reason, now)
			} else {
				finishDrain("timeout", now)
			}
			return
		case now := <-ticker.C:
			if report != nil && !now.Before(nextReport) {
				nextReport = now.Add(every)
				report(r.load())
			}
			r.expire(now)
			if draining {
				if reason := r.drainReady(now, drainIdle); reason != "" {
					finishDrain(reason, now)
					return
				}
			}
		}
	}
}

func (r *router) expire(now time.Time) {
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

func (r *router) drainReady(now time.Time, idle time.Duration) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.byID) == 0 && len(r.pending) == 0 && r.sessions == 0 {
		return "empty"
	}
	if len(r.pending) > 0 {
		return ""
	}
	nowNano := now.UnixNano()
	idleNano := int64(idle)
	for _, p := range r.byID {
		last := p.seen.Load()
		if last == 0 || nowNano-last < idleNano {
			return ""
		}
	}
	for active := range r.activeSessions {
		if nowNano-active.Load() < idleNano {
			return ""
		}
	}
	return "idle"
}

var reportEvery atomic.Int64

func init() { reportEvery.Store(int64(time.Minute)) }

func (r *router) load() Load {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := Load{Connectors: len(r.endpoints), Routes: len(r.byID), Sessions: r.sessions, Refused: r.refused}
	r.refused = Refused{}
	return l
}

func (r *router) isOverloaded() bool {
	if r.overloaded == nil || !r.overloaded() {
		return false
	}
	r.refused.Overloaded++
	return true
}

// observePeriod is how often the relay looks for a connector that asked
// having moved: a NAT that rebinds, or a network change under the socket.
const observePeriod = 5 * time.Second

// watchAddress tells a connector its address each time the relay sees it
// at a new one.
func watchAddress(c *quic.Conn) {
	seen := c.RemoteAddr().String()
	tick := time.NewTicker(observePeriod)
	defer tick.Stop()
	for {
		select {
		case <-c.Context().Done():
			return
		case <-tick.C:
		}
		now := c.RemoteAddr().String()
		if now == seen {
			continue
		}
		ctx, cancel := context.WithTimeout(c.Context(), 10*time.Second)
		err := protocol.SendObserved(ctx, c)
		cancel()
		if err == nil {
			seen = now
		}
	}
}

func withoutAddresses(err error) error {
	if op, ok := errors.AsType[*net.OpError](err); ok && op.Err != nil {
		return op.Err
	}
	return err
}
