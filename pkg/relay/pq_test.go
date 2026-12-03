package relay_test

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector/protocol"
	"neuroplast.io/vagus/pkg/relay"
)

// The relay's control link and HTTPS listener agree only to the hybrid
// post-quantum key exchange: a client offering it gets it, and a client
// offering X25519 alone is refused.
func TestRelayRequiresPostQuantumKeyExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	public, control := socket(t), socket(t)
	cert, roots := certificate(t, "control.test")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- relay.Serve(ctx, public, control, "relay.test", cert, relay.Options{HTTPS: ln}) }()
	defer func() {
		cancel()
		<-done
	}()

	for _, c := range []struct {
		name   string
		curves []tls.CurveID
		ok     bool
	}{
		{"default", nil, true},
		{"x25519 only", []tls.CurveID{tls.X25519}, false},
	} {
		t.Run("control/"+c.name, func(t *testing.T) {
			cfg := &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13, CurvePreferences: c.curves}
			dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
			defer dcancel()
			conn, err := quic.DialAddr(dctx, control.LocalAddr().String(), cfg, protocol.Config())
			if !c.ok {
				if err == nil {
					_ = conn.CloseWithError(0, "")
					t.Fatal("the relay accepted a control link without ML-KEM")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.CloseWithError(0, "") }()
			if got := conn.ConnectionState().TLS.CurveID; got != tls.X25519MLKEM768 {
				t.Fatalf("control link key exchange %v", got)
			}
			// quic-go v0.59.0 can panic packing a close sent straight after
			// the dial returns; a round trip first keeps the close clear of it.
			if _, err := protocol.Ping(ctx, conn); err != nil {
				t.Fatal(err)
			}
		})
		t.Run("https/"+c.name, func(t *testing.T) {
			d := tls.Dialer{Config: &tls.Config{ServerName: "control.test", RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: c.curves}}
			conn, err := d.DialContext(ctx, "tcp4", ln.Addr().String())
			if !c.ok {
				if err == nil {
					_ = conn.Close()
					t.Fatal("the relay accepted HTTPS without ML-KEM")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if got := conn.(*tls.Conn).ConnectionState().CurveID; got != tls.X25519MLKEM768 {
				t.Fatalf("HTTPS key exchange %v", got)
			}
		})
	}
}
