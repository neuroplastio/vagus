package relay_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/relay"
)

// loads keeps every Load a relay reports.
type loads struct {
	mu  sync.Mutex
	all []relay.Load
}

func (l *loads) report(x relay.Load) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, x)
}

// refused sums the refusals of every report so far.
func (l *loads) refused() relay.Refused {
	l.mu.Lock()
	defer l.mu.Unlock()
	var r relay.Refused
	for _, x := range l.all {
		r.Connectors += x.Refused.Connectors
		r.Routes += x.Refused.Routes
		r.Sessions += x.Refused.Sessions
		r.Tickets += x.Refused.Tickets
		r.ConnectorSessions += x.Refused.ConnectorSessions
		r.Source += x.Refused.Source
		r.Overloaded += x.Refused.Overloaded
	}
	return r
}

// next waits for a report after the ones seen so far.
func (l *loads) next(t *testing.T) relay.Load {
	t.Helper()
	l.mu.Lock()
	seen := len(l.all)
	l.mu.Unlock()
	for range 200 {
		time.Sleep(10 * time.Millisecond)
		l.mu.Lock()
		if len(l.all) > seen {
			x := l.all[len(l.all)-1]
			l.mu.Unlock()
			return x
		}
		l.mu.Unlock()
	}
	t.Fatal("no load report")
	return relay.Load{}
}

func init() { relay.ReportEvery(50 * time.Millisecond) }

func TestServeRefusesBadOptions(t *testing.T) {
	t.Parallel()
	cert, _ := certificate(t, "control.test")
	for _, o := range []relay.Options{
		{Limits: relay.Limits{Sessions: -1}},
		{DrainTimeout: -time.Second},
		{DrainIdle: -time.Second},
		{Admission: &relay.Admission{Origins: []string{"https://app.example"}}},
		{NativeHandoff: true},
	} {
		if err := relay.Serve(t.Context(), socket(t), socket(t), "relay.test", cert, o); err == nil {
			t.Errorf("Serve took %+v", o)
		}
	}
}

// At its limits the relay refuses another connector and another client's
// route, keeps what it holds, and reports both.
func TestConnectorAndRouteLimits(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	public, control, backend := socket(t), socket(t), socket(t)
	relayCert, relayRoots := certificate(t, "control.test")
	var l loads
	go func() {
		_ = relay.Serve(ctx, public, control, "relay.test", relayCert, relay.Options{Limits: relay.Limits{Connectors: 1, Routes: 1}, Report: l.report})
	}()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	name := connector.RouteID(pub) + ".relay.test"
	appCert, appRoots := certificate(t, name)
	server, err := quic.Listen(backend, &tls.Config{Certificates: []tls.Certificate{appCert}, NextProtos: []string{"test-echo"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	go func() {
		for {
			c, err := server.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				s, err := c.AcceptStream(ctx)
				if err == nil {
					_, _ = io.Copy(s, s)
				}
			}()
		}
	}()
	relayTLS := &tls.Config{ServerName: "control.test", RootCAs: relayRoots}
	endpoint, err := connector.Dial(ctx, control.LocalAddr().String(), relayTLS, key, connector.ModeStream)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = endpoint.Close() }()
	go func() { _ = endpoint.ForwardUDP(ctx, backend.LocalAddr().(*net.UDPAddr)) }()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := connector.Dial(ctx, control.LocalAddr().String(), relayTLS, other, connector.ModeStream); !errors.Is(err, connector.ErrRelayFull) {
		t.Fatalf("a second connector: %v", err)
	}
	client := &tls.Config{ServerName: name, RootCAs: appRoots, NextProtos: []string{"test-echo"}}
	held, err := quic.DialAddr(ctx, public.LocalAddr().String(), client, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.CloseWithError(0, "") }()
	wait, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if c, err := quic.DialAddr(wait, public.LocalAddr().String(), client, nil); !errors.Is(err, context.DeadlineExceeded) {
		if c != nil {
			_ = c.CloseWithError(0, "")
		}
		t.Fatalf("a second route: %v", err)
	}
	if got := l.next(t); got.Connectors != 1 || got.Routes != 1 || got.Sessions != 0 {
		t.Fatalf("load %+v", got)
	}
	if r := l.refused(); r.Connectors != 1 || r.Routes < 1 || r.Overloaded != 0 || r.Source != 0 {
		t.Fatalf("refused %+v", r)
	}
}

// While Overloaded says so, the relay refuses tickets, sessions and
// connectors with their own answers, and keeps what it holds; after, it
// takes them again.
func TestOverloaded(t *testing.T) {
	t.Parallel()
	const origin = "https://app.example"
	var over atomic.Bool
	var l loads
	got := make(chan [2]string, 8)
	r := startSessions(t, relay.Options{
		Admission:  &relay.Admission{Origins: []string{origin}},
		Limits:     relay.Limits{Sessions: 1},
		Overloaded: over.Load,
		Report:     l.report,
	}, got)
	ticket := func() (string, *http.Response) {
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
		return string(b), res
	}
	label, res := ticket()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("a ticket: %d", res.StatusCode)
	}
	s, _, err := r.dial(label, origin)
	if err != nil {
		t.Fatal(err)
	}
	<-got
	// At the session limit the next session is refused as a full relay's.
	second, res := ticket()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("a second ticket: %d", res.StatusCode)
	}
	if _, status, err := r.dial(second, origin); err == nil || status != http.StatusTooManyRequests {
		t.Fatalf("past the session limit: %d, %v", status, err)
	}

	over.Store(true)
	if _, res := ticket(); res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") != "60" {
		t.Fatalf("a ticket while overloaded: %d, Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	third, err := func() (string, error) {
		over.Store(false)
		defer over.Store(true)
		label, res := ticket()
		if res.StatusCode != http.StatusCreated {
			return "", errors.New(res.Status)
		}
		return label, nil
	}()
	if err != nil {
		t.Fatal(err)
	}
	_, wsRes, err := websocket.Dial(r.ctx, "wss://"+r.https+relay.SessionPath+third, &websocket.DialOptions{HTTPClient: r.client, HTTPHeader: http.Header{"Origin": {origin}}})
	if err == nil || wsRes == nil || wsRes.StatusCode != http.StatusServiceUnavailable || wsRes.Header.Get("Retry-After") != "60" {
		t.Fatalf("a session while overloaded: %v %v", wsRes, err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := connector.Dial(r.ctx, r.control, &tls.Config{ServerName: "control.test", RootCAs: r.roots}, key, connector.ModeStream); !errors.Is(err, connector.ErrRelayFull) {
		t.Fatalf("a connector while overloaded: %v", err)
	}
	// What the relay holds carries on.
	echo(t, s)
	if got := l.next(t); got.Connectors != 1 || got.Sessions != 1 {
		t.Fatalf("load %+v", got)
	}
	// The overloaded refusals spent nothing: the ticket still opens a
	// session once the relay has room.
	over.Store(false)
	_ = s.Close()
	waitFor(t, func() bool { return l.next(t).Sessions == 0 })
	if _, _, err := r.dial(third, origin); err != nil {
		t.Fatalf("the ticket refused while overloaded, after: %v", err)
	}
	if got := l.refused(); got.Overloaded != 3 || got.Sessions != 1 || got.Tickets != 0 || got.Source != 0 {
		t.Fatalf("refused %+v", got)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 100 {
		if ok() {
			return
		}
	}
	t.Fatal("never")
}
