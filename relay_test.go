package webderp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	webderp "neuroplast.io/web-derp"
)

func certificate(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func socket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Each client authenticates the backend certificate and receives its own
// request. Both clients remain connected to exercise return-route separation.
func TestQUICRoundTrip(t *testing.T) {
	for _, mode := range []string{"stream", "datagram"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			public, control, backend := socket(t), socket(t), socket(t)
			relayCert, relayRoots := certificate(t, "control.test")
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			name := webderp.RouteID(pub) + ".relay.test"
			appCert, appRoots := certificate(t, name)
			server, err := quic.Listen(backend, &tls.Config{Certificates: []tls.Certificate{appCert}, NextProtos: []string{"test-echo"}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			serverErr := make(chan error, 1)
			go func() {
				for i := 0; i < 2; i++ {
					c, err := server.Accept(ctx)
					if err != nil {
						serverErr <- err
						return
					}
					s, err := c.AcceptStream(ctx)
					if err != nil {
						serverErr <- err
						return
					}
					b, err := io.ReadAll(s)
					if err != nil {
						serverErr <- err
						return
					}
					if _, err = s.Write(append([]byte("echo "), b...)); err != nil {
						serverErr <- err
						return
					}
					if err = s.Close(); err != nil {
						serverErr <- err
						return
					}
				}
				serverErr <- nil
			}()
			relayDone := make(chan error, 1)
			go func() { relayDone <- webderp.Serve(ctx, public, control, "relay.test", relayCert) }()
			endpoint, err := webderp.Dial(ctx, control.LocalAddr().String(), &tls.Config{ServerName: "control.test", RootCAs: relayRoots}, key, mode)
			if err != nil {
				t.Fatal(err)
			}
			defer endpoint.Close()
			endpointDone := make(chan error, 1)
			go func() { endpointDone <- endpoint.ForwardUDP(ctx, backend.LocalAddr().(*net.UDPAddr)) }()
			for _, msg := range []string{"one", "two"} {
				c, err := quic.DialAddr(ctx, public.LocalAddr().String(), &tls.Config{ServerName: name, RootCAs: appRoots, NextProtos: []string{"test-echo"}}, &quic.Config{Versions: []quic.Version{quic.Version1}, DisablePathMTUDiscovery: true})
				if err != nil {
					t.Fatal(err)
				}
				defer c.CloseWithError(0, "")
				s, err := c.OpenStreamSync(ctx)
				if err != nil {
					t.Fatal(err)
				}
				deadline, _ := ctx.Deadline()
				s.SetDeadline(deadline)
				if _, err = s.Write([]byte(msg)); err != nil {
					t.Fatal(err)
				}
				if err = s.Close(); err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(s)
				if err != nil || string(b) != "echo "+msg {
					t.Fatalf("reply %q, error %v", b, err)
				}
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
			cancel()
			for _, done := range []chan error{endpointDone, relayDone} {
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("shutdown timed out")
				}
			}
		})
	}
}
