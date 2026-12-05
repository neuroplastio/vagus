package relay_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/pin"
	"neuroplast.io/vagus/pkg/relay"
)

// At a relay that admits pages, a program with a route's pass gets a ticket
// without an Origin, and the ticket admits a QUIC connection that offers no
// h3, to that route only. The request is built by hand, as pkg/admit sends
// it, so this module needs no newer pkg/admit than the field has.
func TestProgramQUICRoundTrip(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	public, control := socket(t), socket(t)
	relayCert, relayRoots := certificate(t, "control.test")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(context.Context, string, string, string, netip.Addr) bool { return false }
	relayDone := make(chan error, 1)
	go func() {
		relayDone <- relay.Serve(ctx, public, control, "relay.test", relayCert, relay.Options{HTTPS: ln, Admission: &relay.Admission{Origins: []string{"https://app.example"}, Verify: refuse}})
	}()
	type route struct {
		id, name string
		key      ed25519.PrivateKey
		roots    *x509.CertPool
	}
	attach := func() route {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id := connector.RouteID(pub)
		rt := route{id: id, name: id + ".relay.test", key: key}
		var cert tls.Certificate
		cert, rt.roots = certificate(t, "*."+rt.name)
		backend := socket(t)
		server, err := quic.Listen(backend, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"test-echo"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		go func() {
			for {
				c, err := server.Accept(ctx)
				if err != nil {
					return
				}
				s, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				b, _ := io.ReadAll(s)
				_, _ = s.Write(append([]byte("echo "), b...))
				_ = s.Close()
			}
		}()
		endpoint, err := connector.Dial(ctx, control.LocalAddr().String(), &tls.Config{ServerName: "control.test", RootCAs: relayRoots}, key, connector.ModeStream)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = endpoint.Close() })
		go func() { _ = endpoint.ForwardUDP(ctx, backend.LocalAddr().(*net.UDPAddr)) }()
		return rt
	}
	one, other := attach(), attach()
	clientPub, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	pass, err := pin.SignPass(one.key, clientPub, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	httpClient := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "control.test", RootCAs: relayRoots}}}
	defer httpClient.CloseIdleConnections()
	ticket := func(r route, pass []byte) (int, string) {
		t.Helper()
		body, err := pin.SignAdmission(pass, r.name, time.Now(), func(m []byte) ([]byte, error) { return ed25519.Sign(clientKey, m), nil })
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ln.Addr().String()+"/v1/routes/"+r.id, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", relay.AdmissionContentType)
		res, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		return res.StatusCode, string(b)
	}
	dial := func(host string, roots *x509.CertPool, wait time.Duration) (*quic.Conn, error) {
		d, stop := context.WithTimeout(ctx, wait)
		defer stop()
		return quic.DialAddr(d, public.LocalAddr().String(), &tls.Config{ServerName: host, RootCAs: roots, NextProtos: []string{"test-echo"}}, &quic.Config{DisablePathMTUDiscovery: true})
	}
	expectDrop := func(host string, roots *x509.CertPool) {
		t.Helper()
		c, err := dial(host, roots, 250*time.Millisecond)
		if c != nil {
			_ = c.CloseWithError(0, "")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s: expected a silent drop; got %v", host, err)
		}
	}

	if code, _ := ticket(other, pass); code != http.StatusUnauthorized {
		t.Fatalf("one route's pass at another route: %d", code)
	}
	code, label := ticket(one, pass)
	if code != http.StatusCreated {
		t.Fatalf("admission: %d", code)
	}
	expectDrop(one.name, one.roots)
	expectDrop(label+"."+other.name, other.roots)
	c, err := dial(label+"."+one.name, one.roots, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseWithError(0, "") }()
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	_ = s.SetDeadline(deadline)
	if _, err := s.Write([]byte("program")); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if b, err := io.ReadAll(s); err != nil || string(b) != "echo program" {
		t.Fatalf("reply %q, error %v", b, err)
	}
	expectDrop(label+"."+one.name, one.roots)
	cancel()
	<-relayDone
}
