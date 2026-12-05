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
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/connector/protocol"
	"neuroplast.io/vagus/pkg/pin"
	"neuroplast.io/vagus/pkg/relay"
)

// An endpoint's statement is served to any page on the relay's HTTPS
// listener, replaced by the next, and gone with the link. A statement another
// key signed is refused. A second link for a held route takes it over from
// the first, and a probe claims nothing.
func TestStatementsAndHeldRoutes(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	public, control := socket(t), socket(t)
	relayCert, relayRoots := certificate(t, "control.test")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = relay.Serve(ctx, public, control, "relay.test", relayCert, relay.Options{HTTPS: ln})
	}()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{ServerName: "control.test", RootCAs: relayRoots}
	if _, err := connector.Probe(ctx, control.LocalAddr().String(), cfg); err != nil {
		t.Fatalf("probe: %v", err)
	}
	e, err := connector.Dial(ctx, control.LocalAddr().String(), cfg, key, connector.ModeStream)
	if err != nil {
		t.Fatal(err)
	}
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "control.test", RootCAs: relayRoots}}}
	defer client.CloseIdleConnections()
	route := connector.RouteID(pub)
	get := func() (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ln.Addr().String()+relay.StatementPath+route, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", "https://any.example")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Fatal("statements are not open to every page")
		}
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, _ := get(); code != http.StatusNotFound {
		t.Fatalf("before publishing: %d", code)
	}
	leaf := pin.Leaf{NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	for _, d := range []string{"first", "second"} {
		st, err := pin.Sign(key, pin.Statement{Leaves: []pin.Leaf{leaf}, Data: []byte(d)})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Publish(ctx, st); err != nil {
			t.Fatal(err)
		}
		if code, body := get(); code != http.StatusOK || body != string(st) {
			t.Fatalf("published %q, served %d", d, code)
		}
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	foreign, err := pin.Sign(other, pin.Statement{Leaves: []pin.Leaf{leaf}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Publish(ctx, foreign); !errors.Is(err, connector.ErrStatementRefused) {
		t.Fatalf("another key's statement: %v", err)
	}
	if err := e.Publish(ctx, make([]byte, connector.MaxStatement+1)); err == nil {
		t.Fatal("oversize statement published")
	}
	// A newer link proving the same key takes the route over. The older
	// link is told why, and the route keeps its statement throughout.
	_, served := get()
	newer, err := connector.Dial(ctx, control.LocalAddr().String(), cfg, key, connector.ModeStream)
	if err != nil {
		t.Fatalf("a newer link: %v", err)
	}
	select {
	case <-e.Done():
	case <-ctx.Done():
		t.Fatal("the older link kept the route")
	}
	if !errors.Is(e.Err(), connector.ErrReplaced) {
		t.Fatalf("the older link ended with %v", e.Err())
	}
	// The older link's cleanup must leave the newer one's route alone.
	for range 10 {
		if code, body := get(); code != http.StatusOK || body != served {
			t.Fatalf("after the takeover: %d", code)
		}
		time.Sleep(20 * time.Millisecond)
	}
	e = newer
	if e.RTT() <= 0 {
		t.Fatal("no RTT")
	}
	_ = e.Close()
	select {
	case <-e.Done():
	case <-ctx.Done():
		t.Fatal("Done stayed open")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if code, _ := get(); code == http.StatusNotFound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the statement outlived the link")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The relay checks a statement itself, whatever the connector checked: one
// another key signed is refused on the wire and never served.
func TestRelayRefusesForeignStatement(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	public, control := socket(t), socket(t)
	relayCert, relayRoots := certificate(t, "control.test")
	go func() { _ = relay.Serve(ctx, public, control, "relay.test", relayCert, relay.Options{}) }()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := quic.DialAddr(ctx, control.LocalAddr().String(), &tls.Config{ServerName: "control.test", RootCAs: relayRoots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	l, err := protocol.Prove(ctx, c, key, protocol.Hello{Mode: protocol.ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	leaf := pin.Leaf{NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	for _, tc := range []struct {
		name      string
		statement []byte
	}{
		{"another key's", must(pin.Sign(other, pin.Statement{Leaves: []pin.Leaf{leaf}}))},
		{"not a statement", []byte("not a statement")},
	} {
		if err := l.Publish(ctx, tc.statement); !errors.Is(err, protocol.ErrStatementRefused) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	if err := l.Publish(ctx, must(pin.Sign(key, pin.Statement{Leaves: []pin.Leaf{leaf}}))); err != nil {
		t.Fatalf("its own, after refusals: %v", err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
