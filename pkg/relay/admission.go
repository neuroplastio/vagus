package relay

import (
	"container/list"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Admission configures the public HTTPS route issuer. The TCP listener and the
// public UDP socket must see the same client IP. ServeAdmitted terminates HTTPS
// using the supplied relay certificate. Backend QUIC stays end to end.
type Admission struct {
	Origins           []string
	AttemptsPerMinute int // per IPv4 address or IPv6 /64; zero selects 30
	// Verify optionally requires an application-supplied challenge. It runs
	// after rate limiting and before issuance. Origin is an allowed origin.
	Verify func(ctx context.Context, origin, endpoint, token string, ip netip.Addr) bool
}

type ticket struct {
	ip       netip.Addr
	endpoint *connector
	expires  time.Time
}

type window struct {
	key   netip.Prefix
	count int
	end   time.Time
	elem  *list.Element
}

const (
	maxRateBuckets      = 4096
	maxIPv6SubnetsPer48 = 32
)

type issuer struct {
	Admission
	origins   map[string]bool
	tickets   map[string]ticket
	waiting   map[netip.Addr]int
	rates     map[netip.Prefix]*window
	rateOrder *list.List
	ipv6Alloc map[netip.Prefix]int
	checks    chan struct{}
}

func isEndpointLabel(s string) bool {
	if len(s) != 52 {
		return false
	}
	for i := range 52 {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func newIssuer(policy Admission) (*issuer, error) {
	i := &issuer{
		Admission: policy,
		origins:   map[string]bool{},
		tickets:   map[string]ticket{},
		waiting:   map[netip.Addr]int{},
		rates:     map[netip.Prefix]*window{},
		rateOrder: list.New(),
		ipv6Alloc: map[netip.Prefix]int{},
		checks:    make(chan struct{}, 32),
	}
	if len(policy.Origins) == 0 || policy.AttemptsPerMinute < 0 {
		return nil, errors.New("admission requires allowed origins and a nonnegative rate")
	}
	if i.AttemptsPerMinute == 0 {
		i.AttemptsPerMinute = 30
	}
	for _, origin := range policy.Origins {
		u, err := url.Parse(origin)
		if err != nil || u.Hostname() == "" || u.User != nil || origin != u.Scheme+"://"+u.Host || strings.ContainsAny(u.Host, "* ,") {
			return nil, errors.New("invalid admission origin: " + origin)
		}
		ip, _ := netip.ParseAddr(u.Hostname())
		localHTTP := u.Scheme == "http" && (ip.IsLoopback() || u.Hostname() == "localhost")
		if u.Scheme != "https" && !localHTTP {
			return nil, errors.New("admission origin requires HTTPS or loopback: " + origin)
		}
		i.origins[origin] = true
	}
	return i, nil
}

// ServeAdmitted enables ticket-only routing for every attached endpoint.
// The certificate must also authenticate the browser-facing HTTPS hostname.
func ServeAdmitted(ctx context.Context, public *net.UDPConn, control net.PacketConn, domain string, cert tls.Certificate, https net.Listener, policy Admission) error {
	return ServeHTTPS(ctx, public, control, domain, cert, https, HTTPSOptions{Admission: &policy})
}

func (i *issuer) deleteRate(key netip.Prefix) {
	w, ok := i.rates[key]
	if !ok {
		return
	}
	delete(i.rates, key)
	if w.elem != nil {
		i.rateOrder.Remove(w.elem)
	}
	if key.Addr().Is6() {
		p48 := netip.PrefixFrom(key.Addr(), 48).Masked()
		i.ipv6Alloc[p48]--
		if i.ipv6Alloc[p48] <= 0 {
			delete(i.ipv6Alloc, p48)
		}
	}
}

func (i *issuer) evictRate(now time.Time) {
	victim := i.rateOrder.Back()
	if victim == nil {
		return
	}
	// Prefer evicting an expired or non-saturated LRU bucket so actively
	// rate-limited sources remain tracked under distributed floods.
	chosen := victim
	for e, steps := victim, 0; e != nil && steps < 32; e, steps = e.Prev(), steps+1 {
		w := e.Value.(*window)
		if !now.Before(w.end) {
			chosen = e
			break
		}
		if w.count < i.AttemptsPerMinute {
			chosen = e
			break
		}
	}
	i.deleteRate(chosen.Value.(*window).key)
}

func (i *issuer) allowAttempt(ip netip.Addr, now time.Time) bool {
	key := sourceBucket(ip)
	if w, exists := i.rates[key]; exists {
		i.rateOrder.MoveToFront(w.elem)
		if !now.Before(w.end) {
			w.count = 0
			w.end = now.Add(time.Minute)
		}
		if w.count >= i.AttemptsPerMinute {
			return false
		}
		w.count++
		return true
	}
	if ip.Is6() {
		p48 := netip.PrefixFrom(ip, 48).Masked()
		if i.ipv6Alloc[p48] >= maxIPv6SubnetsPer48 {
			for k, v := range i.rates {
				if !now.Before(v.end) {
					i.deleteRate(k)
				}
			}
			if i.ipv6Alloc[p48] >= maxIPv6SubnetsPer48 {
				return false
			}
		}
	}
	for len(i.rates) >= maxRateBuckets {
		i.evictRate(now)
	}
	if i.AttemptsPerMinute <= 0 {
		return false
	}
	w := &window{key: key, count: 1, end: now.Add(time.Minute)}
	w.elem = i.rateOrder.PushFront(w)
	i.rates[key] = w
	if ip.Is6() {
		p48 := netip.PrefixFrom(ip, 48).Masked()
		i.ipv6Alloc[p48]++
	}
	return true
}

func (i *issuer) remove(label string, t ticket) {
	delete(i.tickets, label)
	i.waiting[t.ip]--
	if i.waiting[t.ip] == 0 {
		delete(i.waiting, t.ip)
	}
}

func (i *issuer) expire(now time.Time) {
	for k, t := range i.tickets {
		if !now.Before(t.expires) {
			i.remove(k, t)
		}
	}
	for k, w := range i.rates {
		if !now.Before(w.end) {
			i.deleteRate(k)
		}
	}
}

func (i *issuer) consume(label string, ip netip.Addr, now time.Time) *connector {
	t, ok := i.tickets[label]
	if !ok || t.ip != ip || !now.Before(t.expires) {
		return nil
	}
	i.remove(label, t)
	return t.endpoint
}

func (r *router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	i := r.issuer
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "Origin")
	origin := req.Header.Get("Origin")
	if len(req.Header.Values("Origin")) != 1 || !i.origins[origin] {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	if id, ok := strings.CutPrefix(req.URL.Path, "/v1/details/"); ok {
		r.serveDetails(w, req, id)
		return
	}
	id := strings.TrimPrefix(req.URL.Path, "/v1/routes/")
	if id == req.URL.Path || !isEndpointLabel(id) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if req.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Web-Derp-Challenge")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	addr, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil || req.Header.Get("Sec-Fetch-Mode") != "cors" || req.Header.Get("Sec-Fetch-Dest") != "empty" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ip := addr.Addr().Unmap()
	r.mu.Lock()
	allowed := i.allowAttempt(ip, time.Now())
	target := r.endpoints[id]
	r.mu.Unlock()
	if !allowed {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	var token string
	if i.Verify != nil {
		token = req.Header.Get("Web-Derp-Challenge")
		if len(token) == 0 || len(token) > 2048 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	if target == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if i.Verify != nil {
		select {
		case i.checks <- struct{}{}:
		default:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		ok := func() bool {
			defer func() { <-i.checks }()
			return i.Verify(req.Context(), origin, id, token, ip)
		}()
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var labelBuf [32]byte
	hex.Encode(labelBuf[:], nonce[:])
	label := string(labelBuf[:])
	r.mu.Lock()
	status := http.StatusCreated
	switch {
	case r.endpoints[id] != target:
		status = http.StatusNotFound
	case len(i.tickets) >= 4096 || i.waiting[ip] >= 8:
		status = http.StatusTooManyRequests
	default:
		i.tickets[label] = ticket{ip: ip, endpoint: target, expires: time.Now().Add(30 * time.Second)}
		i.waiting[ip]++
	}
	r.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(status)
	if status == http.StatusCreated {
		_, _ = w.Write(labelBuf[:])
	}
}

// serveDetails answers GET /v1/details/<route ID> with the details the
// route's endpoint last published: opaque bytes the endpoint signed, which
// a browser checks itself. The rate limit is admission's.
func (r *router) serveDetails(w http.ResponseWriter, req *http.Request, id string) {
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
	allowed := r.issuer.allowAttempt(addr.Addr().Unmap(), time.Now())
	target := r.endpoints[id]
	r.mu.Unlock()
	if !allowed {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	var details *[]byte
	if target != nil {
		details = target.details.Load()
	}
	if details == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(*details)
}
