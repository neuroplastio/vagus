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

	"neuroplast.io/web-derp/pkg/endpoint"
	"neuroplast.io/web-derp/pkg/relay"
)

// An endpoint's published details are served at its admission origin to an
// allowed origin, replaced by the next, and gone with the link. A second
// link for a held route is refused by name, and a probe claims nothing.
func TestDetailsAndHeldRoutes(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	public, control := socket(t), socket(t)
	relayCert, relayRoots := certificate(t, "control.test")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://app.example"
	go func() {
		_ = relay.ServeAdmitted(ctx, public, control, "relay.test", relayCert, ln, relay.Admission{Origins: []string{origin}})
	}()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{ServerName: "control.test", RootCAs: relayRoots}
	if _, err := endpoint.Probe(ctx, control.LocalAddr().String(), cfg); err != nil {
		t.Fatalf("probe: %v", err)
	}
	e, err := endpoint.Dial(ctx, control.LocalAddr().String(), cfg, key, endpoint.ModeStream)
	if err != nil {
		t.Fatal(err)
	}
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "control.test", RootCAs: relayRoots}}}
	defer client.CloseIdleConnections()
	get := func(from string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ln.Addr().String()+"/v1/details/"+endpoint.RouteID(pub), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", from)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, _ := get(origin); code != http.StatusNotFound {
		t.Fatalf("before publishing: %d", code)
	}
	for _, d := range []string{"first", "second"} {
		if err := e.Publish(ctx, []byte(d)); err != nil {
			t.Fatal(err)
		}
		if code, body := get(origin); code != http.StatusOK || body != d {
			t.Fatalf("published %q, served %d %q", d, code, body)
		}
	}
	if code, _ := get("https://other.example"); code != http.StatusForbidden {
		t.Fatalf("another origin: %d", code)
	}
	if err := e.Publish(ctx, make([]byte, endpoint.MaxDetails+1)); err == nil {
		t.Fatal("oversize details published")
	}
	if _, err := endpoint.Dial(ctx, control.LocalAddr().String(), cfg, key, endpoint.ModeStream); !errors.Is(err, endpoint.ErrRouteHeld) {
		t.Fatalf("a second link: %v", err)
	}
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
		if code, _ := get(origin); code == http.StatusNotFound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("details outlived the link")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
