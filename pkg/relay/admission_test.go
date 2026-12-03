package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestIssuer(t *testing.T) {
	const origin = "https://app.example"
	id := strings.Repeat("a", 52)
	ip := netip.MustParseAddr("192.0.2.1")
	target := new(connector)
	checked := 0
	i, err := newIssuer(Admission{Origins: []string{origin}, AttemptsPerMinute: 3, Verify: func(_ context.Context, o, e, token string, src netip.Addr) bool {
		checked++
		return o == origin && e == id && src == ip && token == "challenge"
	}})
	if err != nil {
		t.Fatal(err)
	}
	r := router{issuer: i, endpoints: map[string]*connector{id: target}}
	request := func(method, o, mode, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/v1/routes/"+id, http.NoBody)
		req.RemoteAddr = netip.AddrPortFrom(ip, 4321).String()
		req.Header.Set("Origin", o)
		req.Header.Set("Sec-Fetch-Mode", mode)
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Vagus-Challenge", token)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		return res
	}
	for _, o := range []string{"", "null", "https://app.example.evil", "https://app.example:8443"} {
		res := request("POST", o, "cors", "challenge")
		if res.Code != 403 || res.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatal(o, res.Code)
		}
	}
	if res := request("OPTIONS", origin, "cors", ""); res.Code != 204 || len(i.tickets) != 0 {
		t.Fatal("preflight", res.Code)
	}
	if res := request("POST", origin, "navigate", "challenge"); res.Code != 403 {
		t.Fatal("navigation", res.Code)
	}
	if res := request("POST", origin, "cors", ""); res.Code != 403 || checked != 0 {
		t.Fatal("missing challenge")
	}
	if res := request("POST", origin, "cors", "bad"); res.Code != 403 || checked != 1 {
		t.Fatal("invalid challenge")
	}
	statement := []byte("a statement, as the endpoint published it")
	target.statement.Store(&statement)
	res := request("POST", origin, "cors", "challenge")
	if res.Code != http.StatusCreated || res.Header().Get("Access-Control-Allow-Origin") != origin || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(res)
	}
	// The route's statement comes with the ticket, readable by the page.
	if got, err := base64.StdEncoding.DecodeString(res.Header().Get(StatementHeader)); err != nil || !bytes.Equal(got, statement) || res.Header().Get("Access-Control-Expose-Headers") != StatementHeader {
		t.Fatalf("the statement with the ticket: %q %v", got, err)
	}
	label := res.Body.String()
	now := time.Now()
	if len(label) != 32 || i.consume(label, netip.IPv6Loopback(), now) != nil || i.consume(label, ip, now) != target || i.consume(label, ip, now) != nil || len(i.waiting) != 0 {
		t.Fatal("ticket binding or reuse")
	}
	if res = request("POST", origin, "cors", "challenge"); res.Code != 429 || checked != 2 {
		t.Fatal("rate limit", res.Code, checked)
	}
}

func TestTicketExpiryAndIPv6Rate(t *testing.T) {
	i, err := newIssuer(Admission{Origins: []string{"https://app.example"}, AttemptsPerMinute: 1})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ip := netip.MustParseAddr("2001:db8::1")
	if !i.allowAttempt(ip, now) || i.allowAttempt(ip.Next(), now) {
		t.Fatal("IPv6 /64 rate limit")
	}
	i.tickets["unused"] = ticket{ip: ip, endpoint: new(connector), expires: now}
	i.waiting[ip] = 1
	if i.consume("unused", ip, now) != nil {
		t.Fatal("accepted expired ticket")
	}
	i.expire(now.Add(time.Minute))
	if len(i.tickets)+len(i.rates)+len(i.waiting) != 0 {
		t.Fatal("expired state retained")
	}
}

func TestInvalidAdmissionConfiguration(t *testing.T) {
	for _, o := range []string{"*", "null", "https://*.example", "https://app.example/path", "http://app.example", "https://user@app.example"} {
		if _, err := newIssuer(Admission{Origins: []string{o}}); err == nil {
			t.Fatal(o)
		}
	}
}

func TestVerifyPanicReleasesSemaphore(t *testing.T) {
	const origin = "https://app.example"
	id := strings.Repeat("a", 52)
	ip := netip.MustParseAddr("192.0.2.2")
	shouldPanic := true
	i, err := newIssuer(Admission{
		Origins:           []string{origin},
		AttemptsPerMinute: 100,
		Verify: func(_ context.Context, _, _, _ string, _ netip.Addr) bool {
			if shouldPanic {
				panic("boom")
			}
			return true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := router{issuer: i, endpoints: map[string]*connector{id: new(connector)}}
	call := func() (code int, panicked bool) {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		req := httptest.NewRequest(http.MethodPost, "/v1/routes/"+id, http.NoBody)
		req.RemoteAddr = netip.AddrPortFrom(ip, 5000).String()
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Vagus-Challenge", "tok")
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		return res.Code, false
	}
	for range 40 {
		if _, panicked := call(); !panicked {
			t.Fatal("expected Verify panic")
		}
	}
	shouldPanic = false
	code, panicked := call()
	if panicked || code != http.StatusCreated {
		t.Fatalf("post-panic status = %d, panicked = %v", code, panicked)
	}
}

func TestMissingChallengeDoesNotRevealEndpointPresence(t *testing.T) {
	const origin = "https://app.example"
	online := strings.Repeat("a", 52)
	offline := strings.Repeat("b", 52)
	ip := netip.MustParseAddr("192.0.2.3")
	i, err := newIssuer(Admission{
		Origins:           []string{origin},
		AttemptsPerMinute: 10,
		Verify:            func(_ context.Context, _, _, _ string, _ netip.Addr) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := router{issuer: i, endpoints: map[string]*connector{online: new(connector)}}
	for _, target := range []string{online, offline} {
		req := httptest.NewRequest(http.MethodPost, "/v1/routes/"+target, http.NoBody)
		req.RemoteAddr = netip.AddrPortFrom(ip, 5001).String()
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		if res.Code != http.StatusForbidden {
			t.Fatalf("target %s without token: got %d, want 403", target, res.Code)
		}
	}
}

func TestIPv6Per48BucketCap(t *testing.T) {
	i, err := newIssuer(Admission{Origins: []string{"https://app.example"}, AttemptsPerMinute: 5})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for subnet := range maxIPv6SubnetsPer48 + 10 {
		var b [16]byte
		b[0], b[1] = 0x20, 0x01
		b[2], b[3] = 0x0d, 0xb8
		b[6] = byte(subnet >> 8)
		b[7] = byte(subnet)
		b[15] = 1
		allowed := i.allowAttempt(netip.AddrFrom16(b), now)
		if subnet < maxIPv6SubnetsPer48 && !allowed {
			t.Fatalf("subnet %d unexpectedly denied", subnet)
		}
		if subnet >= maxIPv6SubnetsPer48 && allowed {
			t.Fatalf("subnet %d exceeded per-/48 cap", subnet)
		}
	}
	// A different /48 and IPv4 remain unaffected.
	if !i.allowAttempt(netip.MustParseAddr("2001:db9::1"), now) {
		t.Fatal("other IPv6 /48 denied")
	}
	if !i.allowAttempt(netip.MustParseAddr("192.0.2.99"), now) {
		t.Fatal("IPv4 denied")
	}
	i.expire(now.Add(time.Minute))
	if len(i.rates) != 0 || i.rateOrder.Len() != 0 || len(i.ipv6Alloc) != 0 {
		t.Fatalf("expired rate state retained: rates=%d order=%d ipv6Alloc=%d", len(i.rates), i.rateOrder.Len(), len(i.ipv6Alloc))
	}
}

func TestRateTableEvictsInsteadOfGlobalLockout(t *testing.T) {
	i, err := newIssuer(Admission{Origins: []string{"https://app.example"}, AttemptsPerMinute: 2})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// Saturate an abusive source first.
	abusive := netip.MustParseAddr("198.51.100.1")
	for range 2 {
		if !i.allowAttempt(abusive, now) {
			t.Fatal("abusive source unexpectedly denied before limit")
		}
	}
	if i.allowAttempt(abusive, now) {
		t.Fatal("abusive source not rate limited")
	}
	// Fill the entire 4,096-entry table with distinct live sources.
	for n := range maxRateBuckets + 50 {
		ip := netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
		if !i.allowAttempt(ip, now) {
			t.Fatalf("legitimate source %d denied on full table", n)
		}
	}
	if len(i.rates) != maxRateBuckets || i.rateOrder.Len() != maxRateBuckets {
		t.Fatalf("table exceeded bound: rates=%d order=%d", len(i.rates), i.rateOrder.Len())
	}
	// The saturated abusive source was not evicted by low-count churn.
	if i.allowAttempt(abusive, now) {
		t.Fatal("saturated abusive source unexpectedly allowed after table churn")
	}
	i.expire(now.Add(time.Minute))
	if len(i.rates) != 0 || i.rateOrder.Len() != 0 || len(i.ipv6Alloc) != 0 {
		t.Fatalf("expired rate state retained: rates=%d order=%d ipv6Alloc=%d", len(i.rates), i.rateOrder.Len(), len(i.ipv6Alloc))
	}
}

// A flood of unticketed Initials costs a counter: the first is reported at
// once, the rest in one line per unticketedEvery.
func TestUnticketedReports(t *testing.T) {
	var r router
	t0 := time.Unix(1_800_000_000, 0)
	if n, ok := r.countUnticketed(t0); !ok || n != 1 {
		t.Fatalf("first drop: %d, %v", n, ok)
	}
	for i := range 99 {
		if _, ok := r.countUnticketed(t0.Add(time.Duration(i) * time.Millisecond)); ok {
			t.Fatalf("drop %d reported inside the interval", i)
		}
	}
	if n, ok := r.countUnticketed(t0.Add(unticketedEvery)); !ok || n != 100 {
		t.Fatalf("after the interval: %d, %v", n, ok)
	}
}

func TestWithoutAddresses(t *testing.T) {
	client := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 5678}
	err := &net.OpError{Op: "write", Net: "udp", Addr: client, Err: errors.New("sendmsg: no buffer space available")}
	if got := withoutAddresses(err).Error(); strings.Contains(got, "198.51.100.7") || got != "sendmsg: no buffer space available" {
		t.Fatalf("got %q", got)
	}
}
