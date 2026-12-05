package relay

import (
	"container/list"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

const (
	StatementHeader      = "Vagus-Statement"
	AdmissionContentType = "application/vnd.vagus.admission+msgpack"
	ClearanceKeyHeader   = "Vagus-Clearance-Key"
	ClearanceHeader      = "Vagus-Clearance"
)

type Admission struct {
	Origins           []string
	AttemptsPerMinute int
	Verify            func(ctx context.Context, origin, endpoint, token string, ip netip.Addr) bool
	ClearanceLifetime time.Duration
}

type ticket struct {
	ip       netip.Addr
	endpoint *connector
	expires  time.Time
	// native marks a ticket a route's pass got without an Origin: a program,
	// not a page. Its Initial may offer any ALPN; a page's must offer h3.
	native bool
}

type window struct {
	key   netip.Prefix
	count int
	end   time.Time
	elem  *list.Element
}

const (
	maxRateBuckets         = 4096
	maxIPv6SubnetsPer48    = 32
	passesPerMinute        = 10
	maxPassClients         = 4096
	maxPassClientsPerRoute = 1024
)

type passUse struct {
	share string
	count int
	end   time.Time
	seen  map[int64]time.Time
}

type issuer struct {
	Admission
	limiter
	origins    map[string]bool
	tickets    map[string]ticket
	waiting    map[netip.Addr]int
	checks     chan struct{}
	passes     map[[32]byte]*passUse
	passRoutes map[string]int
	clearer    *pin.Clearer
}

type limiter struct {
	perMinute int
	unlimited bool
	rates     map[netip.Prefix]*window
	rateOrder *list.List
	ipv6Alloc map[netip.Prefix]int
}

func newLimiter(perMinute int) limiter {
	return limiter{perMinute: perMinute, rates: map[netip.Prefix]*window{}, rateOrder: list.New(), ipv6Alloc: map[netip.Prefix]int{}}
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
	if len(policy.Origins) == 0 || policy.AttemptsPerMinute < 0 {
		return nil, errors.New("admission requires allowed origins and a nonnegative rate")
	}
	if policy.AttemptsPerMinute == 0 {
		policy.AttemptsPerMinute = 30
	}
	if policy.ClearanceLifetime == 0 {
		policy.ClearanceLifetime = 12 * time.Hour
	}
	if policy.ClearanceLifetime > pin.MaxPassLifetime {
		return nil, errors.New("a clearance lasts at most pin.MaxPassLifetime")
	}
	i := &issuer{
		Admission:  policy,
		limiter:    newLimiter(policy.AttemptsPerMinute),
		origins:    map[string]bool{},
		tickets:    map[string]ticket{},
		waiting:    map[netip.Addr]int{},
		checks:     make(chan struct{}, 32),
		passes:     map[[32]byte]*passUse{},
		passRoutes: map[string]int{},
	}
	if policy.Verify != nil && policy.ClearanceLifetime > 0 {
		var err error
		if i.clearer, err = pin.NewClearer(); err != nil {
			return nil, err
		}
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

func (i *limiter) deleteRate(key netip.Prefix) {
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

func (i *limiter) evictRate(now time.Time) {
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
		if w.count < i.perMinute {
			chosen = e
			break
		}
	}
	i.deleteRate(chosen.Value.(*window).key)
}

func (i *limiter) allowAttempt(ip netip.Addr, now time.Time) bool {
	if i.unlimited {
		return true
	}
	key := sourceBucket(ip)
	if w, exists := i.rates[key]; exists {
		i.rateOrder.MoveToFront(w.elem)
		if !now.Before(w.end) {
			w.count = 0
			w.end = now.Add(time.Minute)
		}
		if w.count >= i.perMinute {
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
	if i.perMinute <= 0 {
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
	i.limiter.expire(now)
	for k, u := range i.passes {
		u.expire(now)
		if len(u.seen) == 0 && !now.Before(u.end) {
			delete(i.passes, k)
			i.passRoutes[u.share]--
			if i.passRoutes[u.share] <= 0 {
				delete(i.passRoutes, u.share)
			}
		}
	}
}

func (u *passUse) expire(now time.Time) {
	for at, until := range u.seen {
		if !now.Before(until) {
			delete(u.seen, at)
		}
	}
}

func (i *issuer) usePass(share string, client []byte, at, now time.Time) int {
	k := [32]byte(client)
	u := i.passes[k]
	if u == nil {
		if len(i.passes) >= maxPassClients || i.passRoutes[share] >= maxPassClientsPerRoute {
			return http.StatusTooManyRequests
		}
		u = &passUse{share: share, seen: map[int64]time.Time{}}
		i.passes[k] = u
		i.passRoutes[share]++
	}
	if _, replay := u.seen[at.UnixMilli()]; replay {
		return http.StatusUnauthorized
	}
	if !now.Before(u.end) {
		u.count, u.end = 0, now.Add(time.Minute)
		u.expire(now)
	}
	if u.count >= passesPerMinute {
		return http.StatusTooManyRequests
	}
	u.count++
	u.seen[at.UnixMilli()] = at.Add(pin.AdmissionSkew + time.Millisecond)
	return http.StatusOK
}

func (i *limiter) expire(now time.Time) {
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
	// A request without an Origin comes from a program, not a page: only a
	// route's pass admits it, and its ticket may offer any ALPN.
	native := len(req.Header.Values("Origin")) == 0
	origin := req.Header.Get("Origin")
	if !native {
		if len(req.Header.Values("Origin")) != 1 || !i.origins[origin] {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
	id := strings.TrimPrefix(req.URL.Path, "/v1/routes/")
	if id == req.URL.Path || !isEndpointLabel(id) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if req.Method == http.MethodOptions && !native {
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Vagus-Challenge, Content-Type, "+ClearanceKeyHeader)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method != http.MethodPost {
		if native {
			w.Header().Set("Allow", "POST")
		} else {
			w.Header().Set("Allow", "POST, OPTIONS")
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	addr, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil || !native && (req.Header.Get("Sec-Fetch-Mode") != "cors" || req.Header.Get("Sec-Fetch-Dest") != "empty") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ip := addr.Addr().Unmap()
	r.mu.Lock()
	if r.isOverloaded() {
		r.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	allowed := i.allowAttempt(ip, time.Now())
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
	passed := false
	media, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if native && media != AdmissionContentType {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if media == AdmissionContentType {
		body, err := io.ReadAll(io.LimitReader(req.Body, pin.MaxAdmission+1))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(body) > pin.MaxAdmission {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if target == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		now := time.Now()
		share := "route " + id
		p, at, err := pin.VerifyAdmission(body, id+r.suffix, now)
		if err != nil && i.clearer != nil && !native {
			p, at, err = i.clearer.VerifyAdmission(body, id+r.suffix, origin, now)
			share = "origin " + origin
		}
		if err != nil {
			w.Header().Set("Access-Control-Expose-Headers", "Date")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		r.mu.Lock()
		status := i.usePass(share, p.Client, at, now)
		r.mu.Unlock()
		if status != http.StatusOK {
			if status == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "60")
			}
			w.WriteHeader(status)
			return
		}
		passed = true
	}
	var clearFor []byte
	if h := req.Header.Get(ClearanceKeyHeader); h != "" && !passed && i.clearer != nil {
		k, err := base64.StdEncoding.DecodeString(h)
		if err != nil || len(k) != ed25519.PublicKeySize {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		clearFor = k
	}
	var token string
	if i.Verify != nil && !passed {
		token = req.Header.Get("Vagus-Challenge")
		if token == "" || len(token) > 2048 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	if target == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if i.Verify != nil && !passed {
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
	case len(i.tickets) >= 4096:
		r.refused.Tickets++
		status = http.StatusTooManyRequests
	case !r.unlimitedSources && i.waiting[ip] >= 8:
		r.refused.Source++
		status = http.StatusTooManyRequests
	default:
		i.tickets[label] = ticket{ip: ip, endpoint: target, expires: time.Now().Add(30 * time.Second), native: native}
		i.waiting[ip]++
	}
	r.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	if status == http.StatusCreated {
		var exposed []string
		if st := target.statement.Load(); st != nil {
			w.Header().Set(StatementHeader, base64.StdEncoding.EncodeToString(*st))
			exposed = append(exposed, StatementHeader)
		}
		if clearFor != nil {
			now := time.Now()
			if c, err := i.clearer.Seal(origin, clearFor, now, now.Add(i.ClearanceLifetime)); err == nil {
				w.Header().Set(ClearanceHeader, base64.StdEncoding.EncodeToString(c))
				exposed = append(exposed, ClearanceHeader)
			}
		}
		if len(exposed) > 0 {
			w.Header().Set("Access-Control-Expose-Headers", strings.Join(exposed, ", "))
		}
	}
	w.WriteHeader(status)
	if status == http.StatusCreated {
		_, _ = w.Write(labelBuf[:])
	}
}
