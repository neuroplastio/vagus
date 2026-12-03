package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// quicRoute is one client route on the QUIC path: the route's ticket in its
// SNI, a client's first flight for it, and the socket it leaves from.
type quicRoute struct {
	sni    string
	flight [][]byte
	sock   *net.UDPConn
	index  uint32
}

// quic opens QUIC routes through the relay as clients' first flights do,
// timing how fast it takes tickets and sets the routes up, then sends
// packets on them at a rising rate and counts what the connectors deliver.
// The packets after the Initials are QUIC short-header packets the relay
// forwards unread, as it does a real connection's.
func (r *rig) quic(ctx context.Context, w *watch) error {
	public, err := net.ResolveUDPAddr("udp4", r.cfg.public)
	if err != nil {
		return fmt.Errorf("-public: %w", err)
	}

	// Tickets, as many at once as -parallel allows.
	n := r.cfg.quicRoutes
	logf("asking for %d tickets", n)
	routes := make([]*quicRoute, n)
	var took latencies
	var failed reasons
	var wg sync.WaitGroup
	gate := make(chan struct{}, r.cfg.parallel)
	sp := begin()
	for i := range n {
		gate <- struct{}{}
		wg.Go(func() {
			defer func() { <-gate }()
			e := r.pick()
			start := time.Now()
			label, why, err := r.ticket(ctx, e)
			if err != nil {
				failed.add(why)
				return
			}
			took.add(time.Since(start))
			routes[i] = &quicRoute{sni: label + "." + e.route + "." + r.cfg.domain}
		})
	}
	wg.Wait()
	res := &result{Test: "quic", Load: n, Unit: "tickets", Attempts: n}
	sp.end(res, w)
	res.Reasons, res.Failures = failed.take()
	res.Rate = float64(n-res.Failures) / res.Seconds
	fill(res, "ticket", took.take())
	report(r.cfg, res)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	routes = slices.DeleteFunc(routes, func(q *quicRoute) bool { return q == nil })
	if len(routes) == 0 {
		return errors.New("no tickets")
	}

	// Each route's first flight, from quic-go, and a socket of its own. A
	// ticket lasts 30 seconds, so this must be quick.
	logf("building %d first flights", len(routes))
	errs := make([]error, len(routes))
	for i, q := range routes {
		gate <- struct{}{}
		wg.Go(func() {
			defer func() { <-gate }()
			q.index = uint32(i)
			if q.flight, errs[i] = firstFlight(ctx, q.sni, public); errs[i] != nil {
				return
			}
			q.sock, errs[i] = net.DialUDP("udp4", nil, public)
		})
	}
	wg.Wait()
	defer func() {
		for _, q := range routes {
			if q.sock != nil {
				_ = q.sock.Close()
			}
		}
	}()
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("first flights: %w", err)
	}

	// The flights, at most -parallel waiting for their route at once: how
	// fast the relay decrypts Initials, reads their SNI and binds routes.
	// All at once would measure the relay's socket buffer, not its rate.
	logf("sending %d first flights, %d at a time", len(routes), r.cfg.parallel)
	sp = begin()
	for i, q := range routes {
		r.sink.waitBelow(ctx, i-r.cfg.parallel, time.Second)
		for _, p := range q.flight {
			_, _ = q.sock.Write(p)
		}
	}
	sent := time.Since(sp.start)
	r.sink.waitRoutes(ctx, len(routes), 3*time.Second)
	res = &result{Test: "quic", Load: len(routes), Unit: "first flights", Attempts: len(routes)}
	sp.end(res, w)
	opened, last := r.sink.opened()
	res.Failures = len(routes) - opened
	if res.Failures > 0 {
		res.Reasons = map[string]int{"no route": res.Failures}
	}
	if opened > 0 {
		res.Rate = float64(opened) / last.Sub(sp.start).Seconds()
	}
	report(r.cfg, res)
	logf("  sent in %v", sent.Round(time.Millisecond))
	if opened == 0 {
		return errors.New("no route opened: is -public the relay's public QUIC address, and the relay admitting with -allow-origins?")
	}

	// Which sockets have a route: those whose marked packet arrives.
	r.sink.marking.Store(true)
	for range 3 {
		for _, q := range routes {
			_, _ = q.sock.Write(packet(q.index, 64))
		}
		if err := sleep(ctx, 200*time.Millisecond); err != nil {
			return err
		}
	}
	r.sink.marking.Store(false)
	marked := r.sink.marked()
	live := routes[:0]
	for _, q := range routes {
		if marked[q.index] {
			live = append(live, q)
		}
	}
	routes = live
	logf("%d routes carry packets", len(routes))
	if len(routes) == 0 {
		return errors.New("no route carries packets")
	}

	var echoed atomic.Int64
	if r.cfg.echo {
		for _, q := range routes {
			go func() {
				b := make([]byte, 2048)
				for {
					if _, err := q.sock.Read(b); err != nil {
						if errors.Is(err, net.ErrClosed) {
							return
						}
						continue
					}
					echoed.Add(1)
				}
			}()
		}
	}

	for _, pps := range r.cfg.steps {
		step, stop := context.WithCancel(ctx)
		var sentN, sendErrs atomic.Int64
		send(step, routes, pps, r.cfg.size, &sentN, &sendErrs)
		if err := sleep(ctx, r.cfg.warmup); err != nil {
			stop()
			return err
		}
		s0, d0, b0, e0, x0 := sentN.Load(), r.sink.short.Load(), r.sink.bytes.Load(), echoed.Load(), sendErrs.Load()
		sp := begin()
		err := sleep(ctx, r.cfg.hold)
		s1, d1, b1, e1, x1 := sentN.Load(), r.sink.short.Load(), r.sink.bytes.Load(), echoed.Load(), sendErrs.Load()
		res := &result{Test: "quic", Load: pps, Unit: "packets per second"}
		sp.end(res, w)
		stop()
		if err != nil {
			return err
		}
		res.Sent = float64(s1-s0) / res.Seconds
		res.Rate = float64(d1-d0) / res.Seconds
		res.MBps = float64(b1-b0) / res.Seconds / 1e6
		if s1 > s0 {
			res.Lost = max(0, 1-float64(d1-d0)/float64(s1-s0))
			if r.cfg.echo {
				res.Echoed = float64(e1-e0) / float64(s1-s0)
			}
		}
		if x := x1 - x0; x > 0 {
			res.Reasons = map[string]int{"send errors here": int(x)}
		}
		switch {
		case res.Lost > r.cfg.stopAt:
			res.Stopped = fmt.Sprintf("%.1f%% of packets lost", 100*res.Lost)
		case r.cfg.echo && res.Echoed < 1-r.cfg.stopAt:
			res.Stopped = fmt.Sprintf("only %.1f%% of packets came back", 100*res.Echoed)
		case res.Sent < 0.9*float64(pps):
			res.Stopped = fmt.Sprintf("this box sent only %.0f of %d packets a second: it, not the relay, is the limit", res.Sent, pps)
		}
		report(r.cfg, res)
		if res.Stopped != "" {
			return nil
		}
		// Let the last step's packets drain before the next one counts.
		if err := sleep(ctx, time.Second); err != nil {
			return err
		}
	}
	return nil
}

// packet is a QUIC short-header packet of size bytes carrying a route's
// index, which the sink reads while it marks routes.
func packet(index uint32, size int) []byte {
	b := make([]byte, size)
	_, _ = rand.Read(b)
	b[0] = 0x40 | b[0]&0x3f
	binary.BigEndian.PutUint32(b[1:5], index)
	return b
}

// send writes packets on the routes at pps in all until ctx ends, from a
// worker per core.
func send(ctx context.Context, routes []*quicRoute, pps, size int, sent, errs *atomic.Int64) {
	workers := min(runtime.NumCPU(), len(routes))
	for w := range workers {
		var mine []*quicRoute
		for i := w; i < len(routes); i += workers {
			mine = append(mine, routes[i])
		}
		rate := float64(pps) / float64(workers)
		go func() {
			packets := make([][]byte, len(mine))
			for i, q := range mine {
				packets[i] = packet(q.index, size)
			}
			start := time.Now()
			done, next := 0, 0
			for ctx.Err() == nil {
				due := int(rate*time.Since(start).Seconds()) - done
				if due <= 0 {
					time.Sleep(time.Millisecond)
					continue
				}
				var ok, failed int64
				for range due {
					if _, err := mine[next].sock.Write(packets[next]); err != nil {
						failed++
					} else {
						ok++
					}
					next = (next + 1) % len(mine)
				}
				done += due
				sent.Add(ok)
				errs.Add(failed)
			}
		}()
	}
}

// waitRoutes waits until want routes have brought an Initial, or for quiet
// without a new one.
func (k *sink) waitRoutes(ctx context.Context, want int, quiet time.Duration) {
	lastCount, lastChange := -1, time.Now()
	for ctx.Err() == nil {
		n, _ := k.opened()
		if n >= want {
			return
		}
		if n != lastCount {
			lastCount, lastChange = n, time.Now()
		} else if time.Since(lastChange) > quiet {
			return
		}
		_ = sleep(ctx, 10*time.Millisecond)
	}
}

// waitBelow waits until more than n routes have brought an Initial, or for
// quiet without a new one.
func (k *sink) waitBelow(ctx context.Context, n int, quiet time.Duration) {
	lastCount, lastChange := -1, time.Now()
	for ctx.Err() == nil {
		got, _ := k.opened()
		if got > n {
			return
		}
		if got != lastCount {
			lastCount, lastChange = got, time.Now()
		} else if time.Since(lastChange) > quiet {
			return
		}
		_ = sleep(ctx, 200*time.Microsecond)
	}
}

// opened is how many routes have brought an Initial, and when the last did.
func (k *sink) opened() (int, time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var last time.Time
	for _, at := range k.routes {
		if at.After(last) {
			last = at
		}
	}
	return len(k.routes), last
}

func (k *sink) marked() map[uint32]bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return maps.Clone(k.marks)
}

// firstFlight is the datagrams a quic-go client sends first to sni: its
// Initials, captured, not sent.
func firstFlight(ctx context.Context, sni string, to net.Addr) ([][]byte, error) {
	c := &flightConn{wrote: make(chan struct{}), closed: make(chan struct{})}
	tr := &quic.Transport{Conn: c}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		// The handshake never goes past this flight, so there is no
		// certificate to verify.
		config := &tls.Config{ServerName: sni, NextProtos: []string{"h3"}, InsecureSkipVerify: true} //nolint:gosec
		_, _ = tr.Dial(ctx, to, config, &quic.Config{})
	}()
	var err error
	select {
	case <-c.wrote:
		// The rest of the flight follows at once.
		err = sleep(ctx, 30*time.Millisecond)
	case <-time.After(5 * time.Second):
		err = errors.New("quic-go wrote no Initial")
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	_ = c.Close()
	_ = tr.Close()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var flight [][]byte
	for _, p := range c.packets {
		if len(p) >= 1200 && p[0]&0xf0 == 0xc0 {
			flight = append(flight, p)
		}
	}
	if len(flight) == 0 {
		return nil, errors.New("quic-go's first flight held no Initial")
	}
	return flight, nil
}

// flightConn is a net.PacketConn that keeps what is written to it and
// delivers nothing.
type flightConn struct {
	mu        sync.Mutex
	packets   [][]byte
	wrote     chan struct{}
	wroteOnce sync.Once
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *flightConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	c.packets = append(c.packets, slices.Clone(b))
	c.mu.Unlock()
	c.wroteOnce.Do(func() { close(c.wrote) })
	return len(b), nil
}

func (c *flightConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *flightConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *flightConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9} }
func (c *flightConn) SetDeadline(time.Time) error      { return nil }
func (c *flightConn) SetReadDeadline(time.Time) error  { return nil }
func (c *flightConn) SetWriteDeadline(time.Time) error { return nil }
func (c *flightConn) SetReadBuffer(int) error          { return nil }
func (c *flightConn) SetWriteBuffer(int) error         { return nil }
