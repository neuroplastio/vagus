package relay_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/relay"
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
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// Each client authenticates the backend certificate and receives its own
// request. Both clients remain connected to exercise return-route separation.
func TestQUICRoundTrip(t *testing.T) {
	for _, version := range []quic.Version{quic.Version1, quic.Version2} {
		for _, mode := range []string{connector.ModeStream, connector.ModeDatagram} {
			t.Run(version.String()+"/"+mode, func(t *testing.T) { testQUICRoundTrip(t, version, mode, false) })
		}
	}
}

func TestAdmittedQUICRoundTrip(t *testing.T) {
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		t.Run(v.String(), func(t *testing.T) { testQUICRoundTrip(t, v, connector.ModeStream, true) })
	}
}

func testQUICRoundTrip(t *testing.T, version quic.Version, mode string, protected bool) {
	t.Helper()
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
	certName := name
	alpn := "test-echo"
	if protected {
		certName = "*." + name
		alpn = "h3"
	}
	appCert, appRoots := certificate(t, certName)
	server, err := quic.Listen(backend, &tls.Config{Certificates: []tls.Certificate{appCert}, NextProtos: []string{alpn}}, &quic.Config{Versions: []quic.Version{version}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	serverErr := make(chan error, 1)
	go func() {
		for range 2 {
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
	const origin = "https://app.example"
	var issue string
	if protected {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		issue = "https://" + ln.Addr().String() + "/v1/routes/" + strings.SplitN(name, ".", 2)[0]
		go func() {
			relayDone <- relay.Serve(ctx, public, control, "relay.test", relayCert, relay.Options{HTTPS: ln, Admission: &relay.Admission{Origins: []string{origin}}})
		}()
	} else {
		go func() { relayDone <- relay.Serve(ctx, public, control, "relay.test", relayCert, relay.Options{}) }()
	}
	httpClient := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "control.test", RootCAs: relayRoots}}}
	defer httpClient.CloseIdleConnections()
	endpoint, err := connector.Dial(ctx, control.LocalAddr().String(), &tls.Config{ServerName: "control.test", RootCAs: relayRoots}, key, mode)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = endpoint.Close() }()
	endpointDone := make(chan error, 1)
	go func() { endpointDone <- endpoint.ForwardUDP(ctx, backend.LocalAddr().(*net.UDPAddr)) }()
	// A refused Initial should receive no server handshake, even when this IP
	// already has an outstanding ticket. A certificate error would mean the
	// relay let the connection reach the backend.
	expectDrop := func(host, offer string) {
		t.Helper()
		wait, stop := context.WithTimeout(ctx, 250*time.Millisecond)
		defer stop()
		c, err := quic.DialAddr(wait, public.LocalAddr().String(), &tls.Config{ServerName: host, RootCAs: appRoots, NextProtos: []string{offer}}, &quic.Config{Versions: []quic.Version{version}})
		if c != nil {
			_ = c.CloseWithError(0, "")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected silent drop; got %v", err)
		}
	}
	var spent string
	for _, msg := range []string{"one", "two"} {
		host := name
		if protected {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, issue, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Mode", "cors")
			req.Header.Set("Sec-Fetch-Dest", "empty")
			res, err := httpClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusCreated || err != nil {
				t.Fatalf("admission %d, %v", res.StatusCode, err)
			}
			host = string(b) + "." + name
			if spent == "" {
				expectDrop(name, "h3")
				expectDrop(host, "test-echo")
			} else {
				expectDrop(spent, "h3")
			}
			spent = host
		}
		c, err := quic.DialAddr(ctx, public.LocalAddr().String(), &tls.Config{ServerName: host, RootCAs: appRoots, NextProtos: []string{alpn}}, &quic.Config{Versions: []quic.Version{version}, DisablePathMTUDiscovery: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.CloseWithError(0, "") })
		if got := c.ConnectionState().Version; got != version {
			t.Fatalf("negotiated %s, want %s", got, version)
		}
		s, err := c.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		if err := s.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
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
		case err := <-done:
			if err == nil {
				t.Error("expected cancellation or a closed socket")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("shutdown timed out")
		}
	}
}

func TestEmptyUDPDatagramOnActiveRoute(t *testing.T) {
	for _, mode := range []string{connector.ModeStream, connector.ModeDatagram} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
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
				for {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					b, err := io.ReadAll(s)
					if err != nil {
						return
					}
					_, _ = s.Write(b)
					_ = s.Close()
				}
			}()
			relayDone := make(chan error, 1)
			go func() { relayDone <- relay.Serve(ctx, public, control, "relay.test", relayCert, relay.Options{}) }()
			ep, err := connector.Dial(ctx, control.LocalAddr().String(), &tls.Config{ServerName: "control.test", RootCAs: relayRoots}, key, mode)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ep.Close() }()
			epDone := make(chan error, 1)
			go func() { epDone <- ep.ForwardUDP(ctx, backend.LocalAddr().(*net.UDPAddr)) }()

			clientUDP := socket(t)
			tr := &quic.Transport{Conn: clientUDP}
			defer func() { _ = tr.Close() }()
			c, err := tr.Dial(ctx, public.LocalAddr(), &tls.Config{ServerName: name, RootCAs: appRoots, NextProtos: []string{"test-echo"}}, &quic.Config{DisablePathMTUDiscovery: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.CloseWithError(0, "") }()

			// Send a 0-byte UDP datagram from the exact active client UDP tuple.
			if _, err := clientUDP.WriteToUDP(nil, public.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}

			// Verify the connector stayed up and the existing QUIC session still echoes.
			s, err := c.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Write([]byte("still-alive")); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(s)
			if err != nil || string(got) != "still-alive" {
				t.Fatalf("reply = %q, err = %v", got, err)
			}
			select {
			case err := <-epDone:
				t.Fatalf("connector exited unexpectedly: %v", err)
			default:
			}
			cancel()
			for _, done := range []chan error{epDone, relayDone} {
				select {
				case err := <-done:
					if err == nil {
						t.Error("expected cancellation or a closed socket")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("shutdown timed out")
				}
			}
		})
	}
}
