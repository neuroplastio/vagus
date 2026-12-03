package relay

import (
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// StatementPath is where the relay's HTTPS listener serves each route's
// statement: GET StatementPath + <route ID>.
const StatementPath = "/v1/statements/"

// statementsPerMinute is each source's allowance of statement reads. A page
// reads one per dial; the allowance covers a household behind one address.
const statementsPerMinute = 120

// serveStatement answers GET /v1/statements/<route ID> with the statement the
// route's endpoint last published. Any page may read it: a statement proves
// itself, so the relay checks no origin, and it holds nothing a route ID
// doesn't already name.
func (r *router) serveStatement(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	id := strings.TrimPrefix(req.URL.Path, StatementPath)
	if !isEndpointLabel(id) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if req.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "GET")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	addr, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	r.mu.Lock()
	allowed := r.statementRate.allowAttempt(addr.Addr().Unmap(), time.Now())
	if !allowed {
		r.refused.Source++
	}
	target := r.endpoints[id]
	r.mu.Unlock()
	if !allowed {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	var statement *[]byte
	if target != nil {
		statement = target.statement.Load()
	}
	if statement == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(*statement)
}
