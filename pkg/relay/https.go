package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"

	"neuroplast.io/web-derp/pkg/handoff"
)

// HTTPSOptions selects the independent services on the shared TLS listener.
type HTTPSOptions struct {
	// Admission requires tickets for public QUIC routes when set.
	Admission *Admission
	// NativeHandoff enables short-lived tailcat offers on the native HTTPS path.
	NativeHandoff bool
}

// ServeHTTPS runs the QUIC relay and the selected HTTPS services with one
// certificate and lifecycle. The caller owns the listeners as for ServeAdmitted.
func ServeHTTPS(ctx context.Context, public *net.UDPConn, control net.PacketConn, domain string, cert tls.Certificate, https net.Listener, options HTTPSOptions) error {
	if https == nil || (options.Admission == nil && !options.NativeHandoff) {
		return errors.New("shared HTTPS requires a listener and at least one enabled service")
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
	if !native {
		return fallback, nil
	}
	h, err := handoff.NewServer()
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == handoff.Path {
			h.ServeHTTP(w, req)
			return
		}
		fallback.ServeHTTP(w, req)
	}), nil
}
