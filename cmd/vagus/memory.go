package main

import (
	"context"
	"log/slog"
	"math"
	"runtime/debug"
	"runtime/metrics"
	"sync/atomic"
	"time"

	"neuroplast.io/vagus/pkg/relay"
)

const (
	overloadedAt = 0.80
	recoveredAt  = 0.70
)

type memoryGuard struct {
	limit   uint64
	samples []metrics.Sample
	used    atomic.Uint64
	over    atomic.Bool
}

func newMemoryGuard() *memoryGuard {
	g := &memoryGuard{samples: []metrics.Sample{
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
	}}
	if l := debug.SetMemoryLimit(-1); l > 0 && l != math.MaxInt64 {
		g.limit = uint64(l)
	}
	return g
}

func (g *memoryGuard) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		g.sample()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (g *memoryGuard) sample() {
	metrics.Read(g.samples)
	var used uint64
	for _, s := range g.samples {
		if s.Value.Kind() == metrics.KindUint64 {
			used += s.Value.Uint64()
		}
	}
	g.used.Store(used)
	was := g.over.Load()
	now := overloaded(was, used, g.limit)
	if now == was {
		return
	}
	g.over.Store(now)
	if now {
		slog.Warn("relay overloaded", "memory_bytes", used, "memory_limit_bytes", g.limit)
	} else {
		slog.Info("relay no longer overloaded", "memory_bytes", used, "memory_limit_bytes", g.limit)
	}
}

func overloaded(was bool, used, limit uint64) bool {
	if limit == 0 {
		return false
	}
	if was {
		return float64(used) >= recoveredAt*float64(limit)
	}
	return float64(used) >= overloadedAt*float64(limit)
}

func (g *memoryGuard) overloaded() bool { return g.over.Load() }

func (g *memoryGuard) report(l relay.Load) {
	slog.Info("relay load",
		"connectors", l.Connectors,
		"routes", l.Routes,
		"sessions", l.Sessions,
		"refused_connectors", l.Refused.Connectors,
		"refused_routes", l.Refused.Routes,
		"refused_sessions", l.Refused.Sessions,
		"refused_tickets", l.Refused.Tickets,
		"refused_connector_sessions", l.Refused.ConnectorSessions,
		"refused_source", l.Refused.Source,
		"refused_overloaded", l.Refused.Overloaded,
		"overloaded", g.over.Load(),
		"memory_bytes", g.used.Load(),
		"memory_limit_bytes", g.limit,
	)
}

func (g *memoryGuard) drain(e relay.DrainEvent) {
	slog.Info("relay drain",
		"reason", e.Reason,
		"elapsed", e.Elapsed.Round(time.Millisecond),
		"connectors", e.Load.Connectors,
		"routes", e.Load.Routes,
		"sessions", e.Load.Sessions,
		"refused_connectors", e.Load.Refused.Connectors,
		"refused_routes", e.Load.Refused.Routes,
		"refused_sessions", e.Load.Refused.Sessions,
		"refused_tickets", e.Load.Refused.Tickets,
		"refused_connector_sessions", e.Load.Refused.ConnectorSessions,
		"refused_source", e.Load.Refused.Source,
		"refused_overloaded", e.Load.Refused.Overloaded,
		"overloaded", g.over.Load(),
		"memory_bytes", g.used.Load(),
		"memory_limit_bytes", g.limit,
	)
}
