package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"

	"neuroplast.io/vagus/pkg/handoff"
)

// HTTPSOptions selects the services on the shared TLS listener, beside the
// routes' statements, which it always serves.
type HTTPSOptions struct {
	// Admission requires tickets for public QUIC routes when set.
	Admission *Admission
	// NativeHandoff serves short-lived route handoffs between native peers.
	NativeHandoff bool
}

// ServeHTTPS runs the QUIC relay and the selected HTTPS services with one
// certificate and lifecycle. The caller owns the listeners as for ServeAdmitted.
func ServeHTTPS(ctx context.Context, public *net.UDPConn, control net.PacketConn, domain string, cert tls.Certificate, https net.Listener, options HTTPSOptions) error {
	if https == nil {
		return errors.New("HTTPS requires a listener")
	}
	var i *issuer
	if options.Admission != nil {
		var err error
		i, err = newIssuer(*options.Admission)
		if err != nil {
			return err
		}
	}
	return serve(ctx, public, control, domain, cert, https, i, options.NativeHandoff)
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
