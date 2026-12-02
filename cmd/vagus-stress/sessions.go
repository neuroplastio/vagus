package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"neuroplast.io/vagus/pkg/session"
)

// throughput raises the number of sessions, each echoing a stream as fast as
// it goes, and measures the bytes the relay carries each way.
func (r *rig) throughput(ctx context.Context, w *watch) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var rtt latencies
	var probeFailed reasons
	go r.probe(ctx, &rtt, &probeFailed)
	var received, died atomic.Int64
	var all []*session.Session
	defer func() {
		for _, s := range all {
			_ = s.Close()
		}
	}()
	for _, n := range r.cfg.steps {
		var took latencies
		var failed reasons
		want := n - len(all)
		if want > 0 {
			logf("opening %d sessions", want)
			opened := r.openMany(ctx, want, &took, &failed)
			for _, s := range opened {
				go pump(ctx, s, r.cfg.size, &received, &died)
			}
			all = append(all, opened...)
		}
		if err := sleep(ctx, r.cfg.warmup); err != nil {
			return err
		}
		openFailed, openFailures := failed.take()
		rtt.take()
		probeFailed.take()
		diedBefore := died.Load()
		got := received.Load()
		sp := begin()
		if err := sleep(ctx, r.cfg.hold); err != nil {
			return err
		}
		res := &result{Test: r.cfg.test, Load: n, Unit: "sessions", Attempts: max(want, 0), Failures: openFailures, Reasons: openFailed}
		sp.end(res, w)
		res.MBps = float64(received.Load()-got) / res.Seconds / 1e6
		res.Held = len(all) - int(died.Load())
		fill(res, "open", took.take())
		fillRTT(res, rtt.take())
		if pf, _ := probeFailed.take(); len(pf) > 0 {
			res.Reasons = merge(res.Reasons, pf)
		}
		if d := died.Load() - diedBefore; d > 0 {
			res.Reasons = merge(res.Reasons, map[string]int{"streams ended": int(d)})
		}
		stop := ""
		if want > 0 && float64(openFailures) > r.cfg.stopAt*float64(want) {
			stop = fmt.Sprintf("%d of %d sessions failed to open", openFailures, want)
		} else if lost := died.Load(); float64(lost) > r.cfg.stopAt*float64(len(all)) {
			stop = fmt.Sprintf("%d of %d sessions' streams ended", lost, len(all))
		}
		res.Stopped = stop
		report(r.cfg, res)
		if stop != "" {
			return nil
		}
	}
	return nil
}

// pump writes size-byte chunks to a stream of s, which the connector
// echoes, and counts the bytes that come back.
func pump(ctx context.Context, s *session.Session, size int, received, died *atomic.Int64) {
	st, err := s.OpenStream(ctx)
	if err != nil {
		if ctx.Err() == nil {
			died.Add(1)
		}
		return
	}
	go func() {
		chunk := make([]byte, size)
		_, _ = rand.Read(chunk)
		for ctx.Err() == nil {
			if _, err := st.Write(chunk); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		n, err := st.Read(buf)
		received.Add(int64(n))
		if err != nil {
			if ctx.Err() == nil {
				died.Add(1)
			}
			return
		}
	}
}

// holdSessions raises the number of idle sessions held open at once.
func (r *rig) holdSessions(ctx context.Context, w *watch) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var rtt latencies
	var probeFailed reasons
	go r.probe(ctx, &rtt, &probeFailed)
	var held []*session.Session
	defer func() {
		for _, s := range held {
			_ = s.Close()
		}
	}()
	for _, n := range r.cfg.steps {
		var took latencies
		var failed reasons
		want := n - len(held)
		start := time.Now()
		if want > 0 {
			logf("opening %d sessions", want)
			held = append(held, r.openMany(ctx, want, &took, &failed)...)
		}
		opening := time.Since(start)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rtt.take()
		probeFailed.take()
		sp := begin()
		if err := sleep(ctx, r.cfg.hold); err != nil {
			return err
		}
		openFailed, openFailures := failed.take()
		res := &result{Test: r.cfg.test, Load: n, Unit: "sessions held", Attempts: max(want, 0), Failures: openFailures, Reasons: openFailed}
		sp.end(res, w)
		opened := took.take()
		if want > 0 && opening > 0 {
			res.Rate = float64(len(opened)) / opening.Seconds()
		}
		fill(res, "open", opened)
		live := held[:0]
		for _, s := range held {
			select {
			case <-s.Done():
				res.Reasons = merge(res.Reasons, map[string]int{"ended while held: " + kind(s.Err()): 1})
			default:
				live = append(live, s)
			}
		}
		dropped := len(held) - len(live)
		held = live
		res.Held = len(held)
		fillRTT(res, rtt.take())
		if pf, _ := probeFailed.take(); len(pf) > 0 {
			res.Reasons = merge(res.Reasons, pf)
		}
		stop := ""
		if want > 0 && float64(openFailures) > r.cfg.stopAt*float64(want) {
			stop = fmt.Sprintf("%d of %d sessions failed to open", openFailures, want)
		} else if float64(dropped) > r.cfg.stopAt*float64(n) {
			stop = fmt.Sprintf("%d held sessions ended", dropped)
		}
		res.Stopped = stop
		report(r.cfg, res)
		if stop != "" {
			return nil
		}
	}
	return nil
}

// connect opens new sessions at a rising rate, each echoing a byte and
// closing, and measures the rate the relay completes and how long each
// takes.
func (r *rig) connect(ctx context.Context, w *watch) error {
	const maxInFlight = 2048
	for _, rate := range r.cfg.steps {
		var took latencies
		var failed reasons
		var done atomic.Int64
		var inFlight atomic.Int64
		var wg sync.WaitGroup
		interval := time.Second / time.Duration(rate)
		start := time.Now()
		measureFrom := start.Add(r.cfg.warmup)
		end := measureFrom.Add(r.cfg.hold)
		attempts := 0
		var sp span
		measuring := false
		for i := 0; ; i++ {
			at := start.Add(time.Duration(i) * interval)
			if !at.Before(end) {
				break
			}
			if d := time.Until(at); d > 0 {
				if err := sleep(ctx, d); err != nil {
					wg.Wait()
					return err
				}
			}
			counted := !at.Before(measureFrom)
			if counted && !measuring {
				measuring = true
				sp = begin()
			}
			if counted {
				attempts++
			}
			if inFlight.Load() >= maxInFlight {
				if counted {
					failed.add("backlog here")
				}
				continue
			}
			inFlight.Add(1)
			wg.Go(func() {
				defer inFlight.Add(-1)
				began := time.Now()
				why, err := r.roundTrip(ctx)
				if !counted || ctx.Err() != nil {
					return
				}
				if err != nil {
					failed.add(why)
					return
				}
				took.add(time.Since(began))
				done.Add(1)
			})
		}
		res := &result{Test: r.cfg.test, Load: rate, Unit: "new sessions per second", Attempts: attempts}
		if !measuring {
			sp = begin()
		}
		sp.end(res, w)
		wg.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		res.Reasons, res.Failures = failed.take()
		res.Rate = float64(done.Load()) / r.cfg.hold.Seconds()
		fill(res, "session", took.take())
		if attempts > 0 && float64(res.Failures) > r.cfg.stopAt*float64(attempts) {
			res.Stopped = fmt.Sprintf("%d of %d sessions failed", res.Failures, attempts)
		}
		report(r.cfg, res)
		if res.Stopped != "" {
			return nil
		}
	}
	return nil
}

// roundTrip opens a session, echoes a byte through it and closes it.
func (r *rig) roundTrip(ctx context.Context) (string, error) {
	s, _, why, err := r.open(ctx, r.pick())
	if err != nil {
		return why, err
	}
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, err := s.OpenStream(ctx)
	if err != nil {
		return "stream: " + kind(err), err
	}
	if _, err := st.Write([]byte{1}); err != nil {
		return "echo: " + kind(err), err
	}
	if _, err := io.ReadFull(st, make([]byte, 1)); err != nil {
		return "echo: " + kind(err), err
	}
	return "", nil
}

func merge(a, b map[string]int) map[string]int {
	if len(b) == 0 {
		return a
	}
	if a == nil {
		a = map[string]int{}
	}
	for k, v := range b {
		a[k] += v
	}
	return a
}
