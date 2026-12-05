package relay_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/connector/protocol"
	"neuroplast.io/vagus/pkg/relay"
)

// The control link agrees only to protocol.KeyExchange, and the HTTPS
// listener only to X25519MLKEM768.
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

	type tc struct {
		name   string
		curves []tls.CurveID
		want   tls.CurveID
	}
	for _, c := range []tc{
		{"default", nil, protocol.KeyExchange},
		{"x25519mlkem768 only", []tls.CurveID{tls.X25519MLKEM768}, 0},
		{"x25519 only", []tls.CurveID{tls.X25519}, 0},
	} {
		t.Run("control/"+c.name, func(t *testing.T) {
			cfg := &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13, CurvePreferences: c.curves}
			dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
			defer dcancel()
			conn, err := quic.DialAddr(dctx, control.LocalAddr().String(), cfg, protocol.Config())
			if c.want == 0 {
				if err == nil {
					_ = conn.CloseWithError(0, "")
					t.Fatal("the relay accepted the control link")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.CloseWithError(0, "") }()
			if got := conn.ConnectionState().TLS.CurveID; got != c.want {
				t.Fatalf("control link key exchange %v", got)
			}
			// quic-go v0.59.0 can panic closing straight after the dial.
			if _, _, err := protocol.Ping(ctx, conn); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, c := range []tc{
		{"default", nil, tls.X25519MLKEM768},
		{"x25519 only", []tls.CurveID{tls.X25519}, 0},
	} {
		t.Run("https/"+c.name, func(t *testing.T) {
			d := tls.Dialer{Config: &tls.Config{ServerName: "control.test", RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: c.curves}}
			conn, err := d.DialContext(ctx, "tcp4", ln.Addr().String())
			if c.want == 0 {
				if err == nil {
					_ = conn.Close()
					t.Fatal("the relay accepted HTTPS")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if got := conn.(*tls.Conn).ConnectionState().CurveID; got != c.want {
				t.Fatalf("HTTPS key exchange %v", got)
			}
		})
	}
}

func TestConnectorRequiresPostQuantumKeyExchange(t *testing.T) {
	cert, roots := certificate(t, "control.test")
	ln, err := quic.Listen(socket(t), &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err = connector.Probe(ctx, ln.Addr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	var te *quic.TransportError
	if !errors.As(err, &te) || !te.ErrorCode.IsCryptoError() {
		t.Fatalf("probe of a relay without %v: %v, want a TLS handshake failure", protocol.KeyExchange, err)
	}
}
