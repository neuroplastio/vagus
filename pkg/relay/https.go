package relay

import (
	"net"
	"net/http"
	"strings"

	"neuroplast.io/vagus/pkg/handoff"
)

type Options struct {
	HTTPS                  net.Listener
	Admission              *Admission
	NativeHandoff          bool
	DisablePerSourceLimits bool
	Limits                 Limits
	Overloaded             func() bool
	Report                 func(Load)
}

type Limits struct {
	Connectors int
	Routes     int
	Sessions   int
}

type Load struct {
	Connectors int
	Routes     int
	Sessions   int
	Refused    Refused
}

type Refused struct {
	Connectors        int
	Routes            int
	Sessions          int
	Tickets           int
	ConnectorSessions int
	Source            int
	Overloaded        int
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
