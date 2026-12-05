package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

// A route's pass skips the challenge, once per signed request, within the
// client's allowance; a bad one is refused, never challenged.
func TestPassSkipsTheChallenge(t *testing.T) {
	const origin = "https://app.example"
	routePub, routeKey, _ := ed25519.GenerateKey(rand.Reader)
	clientPub, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	id := pin.RouteID(routePub)
	ip := netip.MustParseAddr("192.0.2.1")
	challenged := 0
	i, err := newIssuer(Admission{Origins: []string{origin}, AttemptsPerMinute: 100, Verify: func(context.Context, string, string, string, netip.Addr) bool {
		challenged++
		return false
	}})
	if err != nil {
		t.Fatal(err)
	}
	r := router{issuer: i, endpoints: map[string]*connector{id: new(connector)}, suffix: ".relay.example"}
	now := time.Now()
	pass, err := pin.SignPass(routeKey, clientPub, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	body := func(pass []byte, host string, at time.Time, k ed25519.PrivateKey) []byte {
		b, err := pin.SignAdmission(pass, host, at, func(m []byte) ([]byte, error) { return ed25519.Sign(k, m), nil })
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	post := func(b []byte) int {
		req := httptest.NewRequest(http.MethodPost, "/v1/routes/"+id, bytes.NewReader(b))
		req.RemoteAddr = netip.AddrPortFrom(ip, 4321).String()
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Content-Type", AdmissionContentType)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		if res.Code == http.StatusCreated && i.consume(res.Body.String(), ip, time.Now()) == nil {
			t.Fatal("a ticket the pass got didn't admit")
		}
		return res.Code
	}
	host := id + ".relay.example"
	good := body(pass, host, now, clientKey)
	if code := post(good); code != http.StatusCreated {
		t.Fatalf("a good pass: %d", code)
	}
	if code := post(good); code != http.StatusUnauthorized {
		t.Fatalf("a replay: %d", code)
	}
	foreign, _ := pin.SignPass(otherKey, clientPub, now.Add(-time.Hour), now.Add(time.Hour))
	expired, _ := pin.SignPass(routeKey, clientPub, now.Add(-2*time.Hour), now.Add(-time.Hour))
	for name, b := range map[string][]byte{
		"another route's pass":     body(foreign, host, now.Add(time.Millisecond), clientKey),
		"an expired pass":          body(expired, host, now.Add(2*time.Millisecond), clientKey),
		"signed for another relay": body(pass, id+".other.example", now.Add(3*time.Millisecond), clientKey),
		"signed with another key":  body(pass, host, now.Add(4*time.Millisecond), otherKey),
		"signed too long ago":      body(pass, host, now.Add(-3*time.Minute), clientKey),
		"not an admission":         []byte("not msgpack"),
	} {
		if code := post(b); code != http.StatusUnauthorized {
			t.Fatalf("%s: %d", name, code)
		}
	}
	if code := post(make([]byte, pin.MaxAdmission+1)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("an oversize body: %d", code)
	}
	if u := i.passes[[32]byte(clientPub)]; u.count != 1 {
		t.Fatalf("%d requests counted", u.count)
	}
	if challenged != 0 {
		t.Fatal("a request with a pass was challenged")
	}
	// The client's allowance: one good request above, nine more.
	for n := 1; ; n++ {
		code := post(body(pass, host, now.Add(time.Duration(10+n)*time.Millisecond), clientKey))
		if code == http.StatusTooManyRequests {
			if n != passesPerMinute {
				t.Fatalf("the allowance ran out after %d", n)
			}
			break
		}
		if code != http.StatusCreated || n > passesPerMinute {
			t.Fatalf("request %d: %d", n, code)
		}
	}
	// One route's passes fill their share of the table, not the table.
	for n := range maxPassClientsPerRoute + 1 {
		var k [32]byte
		k[0], k[1], k[2] = 0xfe, byte(n>>8), byte(n)
		got := i.usePass("route other", k[:], now, now)
		if (n < maxPassClientsPerRoute) != (got == http.StatusOK) {
			t.Fatalf("client %d of one route: %d", n, got)
		}
	}
	if got := i.usePass("route "+id, make([]byte, 32), now, now); got != http.StatusOK {
		t.Fatalf("another route, with one route's share full: %d", got)
	}
	// Expiry forgets what can no longer be taken.
	i.expire(now.Add(5 * time.Minute))
	if len(i.passes) != 0 || len(i.passRoutes) != 0 {
		t.Fatalf("%d pass clients kept", len(i.passes))
	}
}

// A page that passes the challenge with a key gets a clearance, which then
// skips the challenge from that origin, for any route at this relay; a
// relay that asks no challenge issues none.
func TestClearanceAfterChallenge(t *testing.T) {
	const origin = "https://app.example"
	routePub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	clientPub, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	id, other := pin.RouteID(routePub), pin.RouteID(otherPub)
	ip := netip.MustParseAddr("192.0.2.1")
	challenges := 0
	i, err := newIssuer(Admission{Origins: []string{origin, "https://two.example"}, AttemptsPerMinute: 100, Verify: func(_ context.Context, _, _, token string, _ netip.Addr) bool {
		challenges++
		return token == "solved"
	}})
	if err != nil {
		t.Fatal(err)
	}
	r := router{issuer: i, endpoints: map[string]*connector{id: new(connector), other: new(connector)}, suffix: ".relay.example"}
	post := func(route, from string, header http.Header, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/routes/"+route, bytes.NewReader(body))
		req.RemoteAddr = netip.AddrPortFrom(ip, 4321).String()
		req.Header.Set("Origin", from)
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		maps.Copy(req.Header, header)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		if res.Code == http.StatusCreated {
			i.consume(res.Body.String(), ip, time.Now())
		}
		return res
	}
	res := post(id, origin, http.Header{"Vagus-Challenge": {"solved"}, ClearanceKeyHeader: {base64.StdEncoding.EncodeToString(clientPub)}}, nil)
	clearance, err := base64.StdEncoding.DecodeString(res.Header().Get(ClearanceHeader))
	if res.Code != http.StatusCreated || err != nil || len(clearance) == 0 || !strings.Contains(res.Header().Get("Access-Control-Expose-Headers"), ClearanceHeader) {
		t.Fatalf("a clearance after the challenge: %d %v", res.Code, err)
	}
	withClearance := func(route string, at time.Time) []byte {
		b, err := pin.SignAdmission(clearance, route+".relay.example", at, func(m []byte) ([]byte, error) { return ed25519.Sign(clientKey, m), nil })
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	asAdmission := http.Header{"Content-Type": {AdmissionContentType}}
	now := time.Now()
	if res := post(other, origin, asAdmission, withClearance(other, now)); res.Code != http.StatusCreated || challenges != 1 {
		t.Fatalf("another route with the clearance: %d, %d challenges", res.Code, challenges)
	}
	if res := post(id, "https://two.example", asAdmission, withClearance(id, now.Add(time.Millisecond))); res.Code != http.StatusUnauthorized {
		t.Fatalf("from another origin: %d", res.Code)
	}
	if res := post(id, origin, http.Header{"Vagus-Challenge": {"solved"}, ClearanceKeyHeader: {"not a key"}}, nil); res.Code != http.StatusBadRequest {
		t.Fatalf("a malformed key: %d", res.Code)
	}
	plain, err := newIssuer(Admission{Origins: []string{origin}})
	if err != nil || plain.clearer != nil {
		t.Fatal("a relay without a challenge keeps a clearance key")
	}
}

// A request with no Origin is a program's: only a route's pass admits it,
// with no Fetch metadata and no CORS answer, and its ticket is marked for
// any ALPN. A page's ticket stays h3's.
func TestProgramAdmission(t *testing.T) {
	const origin = "https://app.example"
	routePub, routeKey, _ := ed25519.GenerateKey(rand.Reader)
	clientPub, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	id := pin.RouteID(routePub)
	ip := netip.MustParseAddr("192.0.2.1")
	i, err := newIssuer(Admission{Origins: []string{origin}, AttemptsPerMinute: 100, Verify: func(context.Context, string, string, string, netip.Addr) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	r := router{issuer: i, endpoints: map[string]*connector{id: new(connector)}, suffix: ".relay.example"}
	now := time.Now()
	pass, err := pin.SignPass(routeKey, clientPub, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	at := now
	signed := func() []byte {
		at = at.Add(time.Millisecond)
		b, err := pin.SignAdmission(pass, id+".relay.example", at, func(m []byte) ([]byte, error) { return ed25519.Sign(clientKey, m), nil })
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	serve := func(method string, header http.Header, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/v1/routes/"+id, bytes.NewReader(body))
		req.RemoteAddr = netip.AddrPortFrom(ip, 4321).String()
		maps.Copy(req.Header, header)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		return res
	}
	program := http.Header{"Content-Type": {AdmissionContentType}}
	res := serve(http.MethodPost, program, signed())
	if res.Code != http.StatusCreated || res.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("a program's pass: %d, %v", res.Code, res.Header())
	}
	if tk := i.tickets[res.Body.String()]; !tk.native || tk.endpoint != r.endpoints[id] {
		t.Fatalf("ticket %+v", tk)
	}
	for name, tt := range map[string]struct {
		method string
		header http.Header
		body   []byte
		want   int
	}{
		"no pass":                    {http.MethodPost, nil, nil, http.StatusUnauthorized},
		"a challenge instead":        {http.MethodPost, http.Header{"Vagus-Challenge": {"solved"}}, nil, http.StatusUnauthorized},
		"a pass under another type":  {http.MethodPost, http.Header{"Content-Type": {"application/octet-stream"}}, signed(), http.StatusUnauthorized},
		"a bad pass":                 {http.MethodPost, program, []byte("not msgpack"), http.StatusUnauthorized},
		"a preflight":                {http.MethodOptions, nil, nil, http.StatusMethodNotAllowed},
		"an Origin it doesn't allow": {http.MethodPost, http.Header{"Origin": {"https://other.example"}, "Content-Type": {AdmissionContentType}}, signed(), http.StatusForbidden},
		"two Origins":                {http.MethodPost, http.Header{"Origin": {origin, origin}, "Content-Type": {AdmissionContentType}}, signed(), http.StatusForbidden},
	} {
		if res := serve(tt.method, tt.header, tt.body); res.Code != tt.want {
			t.Errorf("%s: %d, want %d", name, res.Code, tt.want)
		}
	}
	page := http.Header{"Origin": {origin}, "Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Dest": {"empty"}, "Vagus-Challenge": {"solved"}}
	res = serve(http.MethodPost, page, nil)
	if res.Code != http.StatusCreated || i.tickets[res.Body.String()].native {
		t.Fatalf("a page's ticket: %d, native %v", res.Code, i.tickets[res.Body.String()].native)
	}
	page = http.Header{"Origin": {origin}, "Content-Type": {AdmissionContentType}, "Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Dest": {"empty"}}
	res = serve(http.MethodPost, page, signed())
	if res.Code != http.StatusCreated || i.tickets[res.Body.String()].native {
		t.Fatalf("a page's pass: %d, native %v", res.Code, i.tickets[res.Body.String()].native)
	}
}
