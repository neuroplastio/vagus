package relay_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/relay"
	"neuroplast.io/vagus/pkg/session"
)

type drainEvents struct {
	mu  sync.Mutex
	all []relay.DrainEvent
}

func (d *drainEvents) report(e relay.DrainEvent) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.all = append(d.all, e)
}

func (d *drainEvents) snapshot() []relay.DrainEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]relay.DrainEvent, len(d.all))
	copy(out, d.all)
	return out
}

func startDrainRig(t *testing.T, drain <-chan struct{}, timeout, idle time.Duration, events *drainEvents) (context.CancelFunc, *sessionRig, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	public, control := socket(t), socket(t)
	cert, roots := certificate(t, "control.test")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- relay.Serve(ctx, public, control, "relay.test", cert, relay.Options{
			HTTPS:        ln,
			Drain:        drain,
			DrainTimeout: timeout,
			DrainIdle:    idle,
			DrainReport:  events.report,
		})
	}()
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
	return cancel, &sessionRig{ctx: ctx, https: ln.Addr().String(), control: control.LocalAddr().String(), roots: roots, route: connector.RouteID(pub), noise: noiseKey, client: client}, serveErr
}

// Attached connectors do not hold a drain open: with zero client routes and
// zero browser sessions, closing Drain stops Serve immediately with nil.
func TestDrainEmptyWithConnectors(t *testing.T) {
	t.Parallel()
	drain := make(chan struct{})
	var events drainEvents
	_, _, serveErr := startDrainRig(t, drain, time.Minute, time.Second, &events)

	close(drain)
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit immediately when empty")
	}

	got := events.snapshot()
	if len(got) != 2 || got[0].Reason != "started" || got[1].Reason != "empty" {
		t.Fatalf("drain events = %+v, want [started empty]", got)
	}
	if got[0].Load.Connectors != 1 || got[0].Load.Routes != 0 || got[0].Load.Sessions != 0 {
		t.Fatalf("start load = %+v, want 1 connector, 0 routes, 0 sessions", got[0].Load)
	}
}

// While draining, Serve keeps admitting and serving new sessions, waits while
// a session is active, and exits with "empty" once sessions close.
func TestDrainWaitsForSessionCloseAndAdmitsNew(t *testing.T) {
	t.Parallel()
	drain := make(chan struct{})
	var events drainEvents
	_, rig, serveErr := startDrainRig(t, drain, 5*time.Second, 2*time.Second, &events)

	s1, status, err := rig.dial(rig.route, "https://app.example")
	if err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("dial s1: status %d, err %v", status, err)
	}
	echo(t, s1)

	close(drain)

	// New sessions are still admitted and served during the drain.
	s2, status, err := rig.dial(rig.route, "https://app.example")
	if err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("dial s2 while draining: status %d, err %v", status, err)
	}
	echo(t, s2)

	select {
	case err := <-serveErr:
		t.Fatalf("Serve exited while sessions were active: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	_ = s1.Close()
	_ = s2.Close()

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit after sessions closed")
	}

	got := events.snapshot()
	if len(got) != 2 || got[0].Reason != "started" || got[1].Reason != "empty" {
		t.Fatalf("drain events = %+v, want [started empty]", got)
	}
	if got[0].Load.Sessions != 1 || got[1].Load.Sessions != 0 {
		t.Fatalf("session counts = start:%d end:%d, want 1 -> 0", got[0].Load.Sessions, got[1].Load.Sessions)
	}
}

// An open session left silent for DrainIdle lets the drain finish with "idle".
func TestDrainExitsWhenSessionIdle(t *testing.T) {
	t.Parallel()
	drain := make(chan struct{})
	var events drainEvents
	_, rig, serveErr := startDrainRig(t, drain, 5*time.Second, 200*time.Millisecond, &events)

	ws, _, err := websocket.Dial(rig.ctx, "wss://"+rig.https+relay.SessionPath+rig.route, &websocket.DialOptions{
		HTTPClient: rig.client,
		HTTPHeader: http.Header{"Origin": {"https://app.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.CloseNow() }()
	s, err := session.Dial(rig.ctx, websocket.NetConn(rig.ctx, ws, websocket.MessageBinary), rig.route, rig.noise.PublicKey(), "/app")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	echo(t, s)

	start := time.Now()
	close(drain)

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit after session went idle")
	}
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Fatalf("Serve exited too early (%v < idle window)", elapsed)
	}

	got := events.snapshot()
	if len(got) != 2 || got[0].Reason != "started" || got[1].Reason != "idle" {
		t.Fatalf("drain events = %+v, want [started idle]", got)
	}
	if got[1].Load.Sessions != 1 {
		t.Fatalf("end load sessions = %d, want 1", got[1].Load.Sessions)
	}
}

// An open QUIC route left silent for DrainIdle lets the drain finish with "idle".
func TestDrainExitsWhenQUICRouteIdle(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	public, control, backend := socket(t), socket(t), socket(t)
	relayCert, relayRoots := certificate(t, "control.test")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name := connector.RouteID(pub) + ".relay.test"
	appCert, appRoots := certificate(t, name)
	server, err := quic.Listen(backend, &tls.Config{Certificates: []tls.Certificate{appCert}, NextProtos: []string{"test-echo"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	go func() {
		c, err := server.Accept(ctx)
		if err != nil {
			return
		}
		s, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		_, _ = io.Copy(s, s)
		_ = s.Close()
	}()

	drain := make(chan struct{})
	var events drainEvents
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- relay.Serve(ctx, public, control, "relay.test", relayCert, relay.Options{
			Drain:        drain,
			DrainTimeout: 5 * time.Second,
			DrainIdle:    250 * time.Millisecond,
			DrainReport:  events.report,
		})
	}()

	ep, err := connector.Dial(ctx, control.LocalAddr().String(), &tls.Config{ServerName: "control.test", RootCAs: relayRoots}, key, connector.ModeStream)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ep.Close() }()
	go func() { _ = ep.ForwardUDP(ctx, backend.LocalAddr().(*net.UDPAddr)) }()

	client, err := quic.DialAddr(ctx, public.LocalAddr().String(), &tls.Config{ServerName: name, RootCAs: appRoots, NextProtos: []string{"test-echo"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.CloseWithError(0, "") }()
	st, err := client.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("ping"))
	_ = st.Close()
	reply, err := io.ReadAll(st)
	if err != nil || string(reply) != "ping" {
		t.Fatalf("reply = %q, err = %v", reply, err)
	}

	close(drain)
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit after QUIC route went idle")
	}

	got := events.snapshot()
	if len(got) != 2 || got[0].Reason != "started" || got[1].Reason != "idle" {
		t.Fatalf("drain events = %+v, want [started idle]", got)
	}
	if got[1].Load.Routes != 1 {
		t.Fatalf("end load routes = %d, want 1", got[1].Load.Routes)
	}
}

// Traffic faster than DrainIdle holds the drain until DrainTimeout elapses.
func TestDrainTimeout(t *testing.T) {
	t.Parallel()
	drain := make(chan struct{})
	var events drainEvents
	_, rig, serveErr := startDrainRig(t, drain, 400*time.Millisecond, 200*time.Millisecond, &events)

	s, _, err := rig.dial(rig.route, "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// Keep traffic flowing faster than DrainIdle.
	stopTraffic := make(chan struct{})
	trafficDone := make(chan struct{})
	go func() {
		defer close(trafficDone)
		st, err := s.OpenStream(rig.ctx)
		if err != nil {
			return
		}
		defer func() { _ = st.Close() }()
		buf := make([]byte, 4)
		tick := time.NewTicker(40 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopTraffic:
				return
			case <-tick.C:
				if _, err := st.Write([]byte("ping")); err != nil {
					return
				}
				if _, err := io.ReadFull(st, buf); err != nil {
					return
				}
			}
		}
	}()
	defer func() {
		close(stopTraffic)
		<-trafficDone
	}()

	time.Sleep(80 * time.Millisecond)
	close(drain)

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not exit at DrainTimeout")
	}

	got := events.snapshot()
	if len(got) != 2 || got[0].Reason != "started" || got[1].Reason != "timeout" {
		t.Fatalf("drain events = %+v, want [started timeout]", got)
	}
}

// Canceling ctx while draining (a second SIGINT) stops Serve immediately.
func TestDrainSecondCancelExitsImmediately(t *testing.T) {
	t.Parallel()
	drain := make(chan struct{})
	var events drainEvents
	cancel, rig, serveErr := startDrainRig(t, drain, time.Minute, time.Minute, &events)

	s, _, err := rig.dial(rig.route, "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	echo(t, s)

	close(drain)
	// Wait for the drain-started event before sending the second cancel.
	deadline := time.Now().Add(time.Second)
	for len(events.snapshot()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("drain did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-serveErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit immediately on second cancel")
	}

	got := events.snapshot()
	if len(got) != 2 || got[0].Reason != "started" || got[1].Reason != "canceled" {
		t.Fatalf("drain events = %+v, want [started canceled]", got)
	}
}
