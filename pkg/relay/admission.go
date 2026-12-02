package relay

import (
	"container/list"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

// StatementHeader carries the route's statement, in standard base64, beside
// a ticket the relay issues, when the route has published one.
const StatementHeader = "Vagus-Statement"

// AdmissionContentType is the media type of a request for a ticket with a route's
// pass: its body is pin.SignAdmission's, and the relay asks no challenge.
const AdmissionContentType = "application/vnd.vagus.admission+msgpack"

// Admission configures the public HTTPS route issuer. The TCP listener and the
// public UDP socket must see the same client IP. ServeAdmitted terminates HTTPS
// using the supplied relay certificate. Backend QUIC stays end to end.
type Admission struct {
	Origins           []string
	AttemptsPerMinute int // per IPv4 address or IPv6 /64; zero selects 30
	// Verify optionally requires an application-supplied challenge. It runs
	// after rate limiting and before issuance. Origin is an allowed origin.
	Verify func(ctx context.Context, origin, endpoint, token string, ip netip.Addr) bool
	// ClearanceLifetime is how long a clearance lasts, when Verify asks a
	// challenge: after a page passes it with a key in ClearanceKeyHeader,
	// the relay answers with a clearance for that key and origin, which
	// skips the challenge as a route's pass does, at this relay and until
	// the relay restarts. Zero selects 12 hours, a negative lifetime issues
	// none, and it may not pass pin.MaxPassLifetime.
	ClearanceLifetime time.Duration
}

// ClearanceKeyHeader carries a page's Ed25519 public key, in standard
// base64, with a challenge: the relay answers with a clearance for it in
// ClearanceHeader.
const (
	ClearanceKeyHeader = "Vagus-Clearance-Key"
	ClearanceHeader    = "Vagus-Clearance"
)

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
	// passesPerMinute is each pass client key's allowance of requests, and
	// maxPassClients the client keys the relay tracks at once, of which one
	// route's passes, or one origin's clearances, may hold
	// maxPassClientsPerRoute: whoever mints passes or clearances for
	// throwaway keys fills its own share, not the table.
	passesPerMinute        = 10
	maxPassClients         = 4096
	maxPassClientsPerRoute = 1024
)

// passUse is one pass client key's requests: those in the current minute,
// and the times it signed, each refused again until it is too old to be
// taken anyway.
type passUse struct {
	share string
	count int
	end   time.Time
	seen  map[int64]time.Time
}

type issuer struct {
	Admission
	limiter
	origins map[string]bool
	tickets map[string]ticket
	waiting map[netip.Addr]int
	checks  chan struct{}
	passes  map[[32]byte]*passUse
	// passRoutes counts the client keys in passes by share: a route's, for
	// its passes, or an origin's, for clearances.
	passRoutes map[string]int
	// clearer seals clearances, nil when the relay issues none.
	clearer *pin.Clearer
}

// limiter allows each source (an IPv4 address or IPv6 /64) perMinute
// attempts a minute, in a table of at most maxRateBuckets sources.
type limiter struct {
	perMinute int
	// unlimited allows every attempt and keeps no table.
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

// ServeAdmitted enables ticket-only routing for every attached endpoint.
// The certificate must also authenticate the browser-facing HTTPS hostname.
func ServeAdmitted(ctx context.Context, public *net.UDPConn, control net.PacketConn, domain string, cert tls.Certificate, https net.Listener, policy Admission) error {
	return ServeHTTPS(ctx, public, control, domain, cert, https, HTTPSOptions{Admission: &policy})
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
			if i.passRoutes[u.share]--; i.passRoutes[u.share] <= 0 {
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

// usePass takes a request client signed at at, counted in share:
// http.StatusOK, or StatusUnauthorized for a replay, or
// StatusTooManyRequests past the client's allowance, its share or
// the table's, until the relay's periodic expiry frees room. i is under the
// router's lock.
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
	// A request signed at at is taken through at+AdmissionSkew, so it is
	// remembered past then; the allowance bounds how many there are.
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
	origin := req.Header.Get("Origin")
	if len(req.Header.Values("Origin")) != 1 || !i.origins[origin] {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	id := strings.TrimPrefix(req.URL.Path, "/v1/routes/")
	if id == req.URL.Path || !isEndpointLabel(id) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if req.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Vagus-Challenge, Content-Type, "+ClearanceKeyHeader)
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
	// A request with a pass skips the challenge: the pass must be the
	// route's, valid, and the request signed by its client for this relay,
	// now, once. One that fails is refused, not challenged; the page asks
	// again with the challenge.
	passed := false
	if media, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type")); media == AdmissionContentType {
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
		// A route's pass counts against the route's share of the table, and
		// a clearance, which any route at this relay takes, against its
		// origin's.
		share := "route " + id
		p, at, err := pin.VerifyAdmission(body, id+r.suffix, now)
		if err != nil && i.clearer != nil {
			p, at, err = i.clearer.VerifyAdmission(body, id+r.suffix, origin, now)
			share = "origin " + origin
		}
		if err != nil {
			// The page reads the relay's Date to correct a skewed clock.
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
	// A page that passes the challenge may ask for a clearance for its key.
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
		if len(token) == 0 || len(token) > 2048 {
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
	case len(i.tickets) >= 4096 || (!r.unlimitedSources && i.waiting[ip] >= 8):
		status = http.StatusTooManyRequests
	default:
		i.tickets[label] = ticket{ip: ip, endpoint: target, expires: time.Now().Add(30 * time.Second)}
		i.waiting[ip]++
	}
	r.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	if status == http.StatusCreated {
		// The route's statement comes with its ticket, so a page needn't
		// fetch it first.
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
