package relay_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/relay"
	"neuroplast.io/vagus/pkg/session"
)

type sessionRig struct {
	ctx     context.Context
	https   string
	control string
	roots   *x509.CertPool
	route   string
	noise   *ecdh.PrivateKey
	client  *http.Client
}

// startSessions runs a relay with options and a connector for one route that
// accepts sessions and echoes every stream, with the session's Origin and
// Path reported on got.
func startSessions(t *testing.T, options relay.Options, got chan<- [2]string) *sessionRig {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	public, control := socket(t), socket(t)
	cert, roots := certificate(t, "control.test")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	options.HTTPS = ln
	go func() { _ = relay.Serve(ctx, public, control, "relay.test", cert, options) }()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	noiseKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c, err := connector.Dial(ctx, control.LocalAddr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots}, key, connector.ModeStream, connector.WithSessions())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	c.SetNoiseKeys([]*ecdh.PrivateKey{noiseKey})
	go func() {
		for {
			s, err := c.AcceptSession(ctx)
			if err != nil {
				return
			}
			got <- [2]string{s.Origin(), s.Path()}
			go func() {
				for {
					st, err := s.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						_, _ = io.Copy(st, st)
						_ = st.CloseWrite()
					}()
				}
			}()
		}
	}()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "control.test", RootCAs: roots}}}
	t.Cleanup(client.CloseIdleConnections)
	return &sessionRig{ctx: ctx, https: ln.Addr().String(), control: control.LocalAddr().String(), roots: roots, route: connector.RouteID(pub), noise: noiseKey, client: client}
}

// dial opens a WebSocket at label from origin and runs a session in it.
func (r *sessionRig) dial(label, origin string) (*session.Session, int, error) {
	ws, res, err := websocket.Dial(r.ctx, "wss://"+r.https+relay.SessionPath+label, &websocket.DialOptions{
		HTTPClient: r.client,
		HTTPHeader: http.Header{"Origin": {origin}},
	})
	if err != nil {
		status := 0
		if res != nil {
			status = res.StatusCode
		}
		return nil, status, err
	}
	s, err := session.Dial(r.ctx, websocket.NetConn(r.ctx, ws, websocket.MessageBinary), r.route, r.noise.PublicKey(), "/app")
	return s, http.StatusSwitchingProtocols, err
}

func echo(t *testing.T, s *session.Session) {
	t.Helper()
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("through the relay ", 20000)
	go func() {
		_, _ = st.Write([]byte(want))
		_ = st.CloseWrite()
	}()
	got, err := io.ReadAll(st)
	if err != nil || string(got) != want {
		t.Fatalf("echoed %d bytes of %d: %v", len(got), len(want), err)
	}
}

// A page that can't use WebTransport reaches the service through the
// relay's WebSocket: the session's path is the page's, end to end, its Origin
// is the relay's report, and streams carry more than any window.
func TestSessionThroughTheRelay(t *testing.T) {
	t.Parallel()
	got := make(chan [2]string, 4)
	r := startSessions(t, relay.Options{}, got)
	s, _, err := r.dial(r.route, "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	if g := <-got; g != [2]string{"https://app.example", "/app"} {
		t.Fatalf("the connector saw %q", g)
	}
	echo(t, s)
	_ = s.Close()
	// Another route's ID, or none, finds nothing.
	if _, status, err := r.dial(strings.Repeat("a", 52), "https://app.example"); err == nil || status != http.StatusNotFound {
		t.Fatalf("another route: %d, %v", status, err)
	}
}

// With admission, a session needs a ticket, from an allowed origin, once.
func TestSessionNeedsATicket(t *testing.T) {
	t.Parallel()
	const origin = "https://app.example"
	got := make(chan [2]string, 4)
	r := startSessions(t, relay.Options{Admission: &relay.Admission{Origins: []string{origin}}}, got)
	ticket := func() string {
		req, _ := http.NewRequestWithContext(r.ctx, http.MethodPost, "https://"+r.https+"/v1/routes/"+r.route, http.NoBody)
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		res, err := r.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("ticket: %d", res.StatusCode)
		}
		return string(b)
	}
	if _, status, err := r.dial(r.route, origin); err == nil || status != http.StatusNotFound {
		t.Fatalf("by route ID: %d, %v", status, err)
	}
	label := ticket()
	// A request that isn't a WebSocket spends nothing.
	req, _ := http.NewRequestWithContext(r.ctx, http.MethodGet, "https://"+r.https+relay.SessionPath+label, http.NoBody)
	req.Header.Set("Origin", origin)
	if res, err := r.client.Do(req); err != nil || res.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("a plain GET: %v %v", res, err)
	} else {
		_ = res.Body.Close()
	}
	if _, status, err := r.dial(label, "https://other.example"); err == nil || status != http.StatusForbidden {
		t.Fatalf("from another origin: %d, %v", status, err)
	}
	s, _, err := r.dial(label, origin)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, s)
	if _, status, err := r.dial(label, origin); err == nil || status != http.StatusNotFound {
		t.Fatalf("a used ticket: %d, %v", status, err)
	}
}

// A connector that didn't ask for sessions gets none, and one with no Noise
// keys refuses them.
func TestSessionNeedsAWillingConnector(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	public, control := socket(t), socket(t)
	cert, roots := certificate(t, "control.test")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = relay.Serve(ctx, public, control, "relay.test", cert, relay.Options{HTTPS: ln}) }()
	cfg := &tls.Config{ServerName: "control.test", RootCAs: roots}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	defer client.CloseIdleConnections()
	noiseKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var willing *connector.Conn
	var willingRoute string
	for _, opts := range [][]connector.Option{nil, {connector.WithSessions()}} {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		c, err := connector.Dial(ctx, control.LocalAddr().String(), cfg, key, connector.ModeStream, opts...)
		if err != nil {
			t.Fatal(err)
		}
		route := connector.RouteID(pub)
		ws, res, err := websocket.Dial(ctx, "wss://"+ln.Addr().String()+relay.SessionPath+route, &websocket.DialOptions{HTTPClient: client})
		if opts == nil {
			if err == nil || res.StatusCode != http.StatusNotFound {
				t.Fatalf("a connector without sessions: %v", err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			if _, err := session.Dial(ctx, websocket.NetConn(ctx, ws, websocket.MessageBinary), route, noiseKey.PublicKey(), "/app"); err == nil {
				t.Fatal("a session without Noise keys")
			}
			willing, willingRoute = c, route
			continue
		}
		_ = c.Close()
	}
	// Sessions refused before the keys came take nothing from the ones
	// after: more than the handshakes the connector runs at once.
	defer func() { _ = willing.Close() }()
	for range 20 {
		ws, _, err := websocket.Dial(ctx, "wss://"+ln.Addr().String()+relay.SessionPath+willingRoute, &websocket.DialOptions{HTTPClient: client})
		if err == nil {
			_, _ = session.Dial(ctx, websocket.NetConn(ctx, ws, websocket.MessageBinary), willingRoute, noiseKey.PublicKey(), "/app")
		}
	}
	willing.SetNoiseKeys([]*ecdh.PrivateKey{noiseKey})
	go func() {
		for {
			if _, err := willing.AcceptSession(ctx); err != nil {
				return
			}
		}
	}()
	ws, _, err := websocket.Dial(ctx, "wss://"+ln.Addr().String()+relay.SessionPath+willingRoute, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Dial(ctx, websocket.NetConn(ctx, ws, websocket.MessageBinary), willingRoute, noiseKey.PublicKey(), "/app"); err != nil {
		t.Fatalf("a session once the keys are set: %v", err)
	}
}

// One source holds a bounded number of sessions, and a page's messages are
// bounded.
func TestSessionLimits(t *testing.T) {
	t.Parallel()
	got := make(chan [2]string, 64)
	r := startSessions(t, relay.Options{}, got)
	var held []*websocket.Conn
	defer func() {
		for _, ws := range held {
			_ = ws.CloseNow()
		}
	}()
	for {
		ws, res, err := websocket.Dial(r.ctx, "wss://"+r.https+relay.SessionPath+r.route, &websocket.DialOptions{HTTPClient: r.client})
		if err != nil {
			if res == nil || res.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("past the limit: %v", err)
			}
			break
		}
		held = append(held, ws)
		if len(held) > 64 {
			t.Fatal("one source held 64 sessions")
		}
	}
	if len(held) != 16 {
		t.Fatalf("one source held %d sessions", len(held))
	}
	ws := held[0]
	// The relay stops reading at its limit, unless the connector, which
	// can't make a hello of zeros, refused the session first. Either way the
	// relay may drop the connection before the whole message is written.
	if err := ws.Write(r.ctx, websocket.MessageBinary, make([]byte, 256<<10)); err != nil {
		return
	}
	if _, _, err := ws.Read(r.ctx); websocket.CloseStatus(err) != websocket.StatusMessageTooBig && websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Fatalf("an oversize message: %v", err)
	}
}

// With DisablePerSourceLimits one address may hold more sessions, and wait for
// more tickets, than any source otherwise may, in more attempts than a
// minute's allowance.
func TestDisablePerSourceLimits(t *testing.T) {
	t.Parallel()
	const origin = "https://app.example"
	got := make(chan [2]string, 128)
	r := startSessions(t, relay.Options{Admission: &relay.Admission{Origins: []string{origin}}, DisablePerSourceLimits: true}, got)
	var held []*websocket.Conn
	defer func() {
		for _, ws := range held {
			_ = ws.CloseNow()
		}
	}()
	labels := make([]string, 0, 40)
	for range 40 {
		req, _ := http.NewRequestWithContext(r.ctx, http.MethodPost, "https://"+r.https+"/v1/routes/"+r.route, http.NoBody)
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		res, err := r.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("ticket %d: %d", len(labels), res.StatusCode)
		}
		labels = append(labels, string(b))
	}
	for _, label := range labels {
		ws, res, err := websocket.Dial(r.ctx, "wss://"+r.https+relay.SessionPath+label, &websocket.DialOptions{HTTPClient: r.client, HTTPHeader: http.Header{"Origin": {origin}}})
		if err != nil {
			t.Fatalf("session %d: %v %v", len(held), res, err)
		}
		held = append(held, ws)
	}
}
