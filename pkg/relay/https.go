package relay

import (
	"net"
	"net/http"
	"strings"

	"neuroplast.io/vagus/pkg/handoff"
)

// Options are a relay's services and limits. The zero Options runs the
// QUIC relay alone, with the default limits.
type Options struct {
	// HTTPS, when set, serves the routes' statements, at StatementPath,
	// and the services below on one TLS listener with the relay's
	// certificate, which must also name the listener's hostname. Serve
	// closes it when it stops.
	HTTPS net.Listener
	// Admission requires tickets for public QUIC routes and browser
	// sessions when set. It needs HTTPS.
	Admission *Admission
	// NativeHandoff serves short-lived route handoffs between native peers.
	// It needs HTTPS.
	NativeHandoff bool
	// DisablePerSourceLimits lifts the limits on what one source (an IPv4 address
	// or IPv6 /64) may ask of the relay: attempts per minute, tickets
	// waiting, statement reads, sessions and pending Initials. The relay-wide limits stay.
	// It is for a load test from a few machines, never a public relay.
	DisablePerSourceLimits bool
	// Limits caps what the relay holds at once.
	Limits Limits
	// Overloaded, when set, says whether the relay should turn new work
	// away. While it returns true the relay refuses new connectors, routes,
	// tickets and sessions; what it holds carries on. It is called for every
	// new attempt, from any goroutine, so it must be quick.
	Overloaded func() bool
	// Report, when set, gets the relay's load once a minute, and once more
	// when Serve returns. It is called from the relay's own goroutine and
	// must return promptly.
	Report func(Load)
}

// Limits are the relay-wide caps. A field left at 0 takes its default.
type Limits struct {
	// Connectors attached at once: 1,024 by default.
	Connectors int
	// Routes, public QUIC clients' routes at once across every connector:
	// 1,024 by default. Each connector still holds at most
	// protocol.MaxRoutes of them.
	Routes int
	// Sessions, browser sessions at once: 4,096 by default. Each connector
	// still carries at most protocol.MaxSessions of them.
	Sessions int
}

// Load is what a relay holds at a report, and what it refused since the
// one before.
type Load struct {
	Connectors int
	Routes     int
	Sessions   int
	Refused    Refused
}

// Refused counts the attempts a relay turned away, each once, by why.
type Refused struct {
	// Connectors, Routes and Sessions were refused at their Limits. A route
	// is a new client's attempt, so a client's retransmitted Initials count
	// again.
	Connectors int
	Routes     int
	Sessions   int
	// Tickets were refused because the relay held as many as it may.
	Tickets int
	// ConnectorSessions were refused because their connector already
	// carried protocol.MaxSessions.
	ConnectorSessions int
	// Source counts attempts from a source past one of its own limits.
	Source int
	// Overloaded counts attempts of any kind refused while Overloaded said
	// so. It comes before every other reason.
	Overloaded int
}

func httpsHandler(r *router, native bool) (http.Handler, error) {
	fallback := http.NotFoundHandler()
	if r.issuer != nil {
		fallback = r
	}
	var h http.Handler
	if native {
		var err error
		if h, err = handoff.NewServer(); err != nil {
			return nil, err
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case strings.HasPrefix(req.URL.Path, StatementPath):
			r.serveStatement(w, req)
		case strings.HasPrefix(req.URL.Path, SessionPath):
			r.serveSession(w, req)
		case h != nil && req.URL.Path == handoff.Path:
			h.ServeHTTP(w, req)
		default:
			fallback.ServeHTTP(w, req)
		}
	}), nil
}
