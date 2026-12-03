package relay

import (
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	StatementPath       = "/v1/statements/"
	statementsPerMinute = 120
)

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
