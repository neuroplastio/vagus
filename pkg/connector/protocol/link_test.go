package protocol_test

import (
	"context"
	"crypto"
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
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector/protocol"
)

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"control.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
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

func TestLinkSendDropsEmptyAndOversizeStreamPayload(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert, roots := testCert(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	serverLink := make(chan *protocol.Link, 1)
	serverErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			serverErr <- err
			return
		}
		l, id, err := protocol.Admit(ctx, c)
		if err != nil {
			serverErr <- err
			return
		}
		if id != protocol.RouteID(pub) {
			serverErr <- errors.New("route ID mismatch")
			return
		}
		if err := l.Confirm(); err != nil {
			serverErr <- err
			return
		}
		serverLink <- l
		serverErr <- nil
	}()

	clientConn, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientConn.CloseWithError(0, "") }()

	clientLink, err := protocol.Prove(ctx, clientConn, priv, protocol.Hello{Mode: protocol.ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	srv := <-serverLink
	defer func() { _ = srv.Close() }()

	// Empty and oversize (> 65531) payloads are silently dropped without breaking the link.
	if err := clientLink.Send(1, nil); err != nil {
		t.Fatalf("empty send: %v", err)
	}
	if err := clientLink.Send(1, make([]byte, 65532)); err != nil {
		t.Fatalf("oversize send: %v", err)
	}
	if err := clientLink.Send(7, []byte("ok")); err != nil {
		t.Fatalf("valid send: %v", err)
	}
	id, payload, err := srv.Receive(ctx)
	if err != nil || id != 7 || string(payload) != "ok" {
		t.Fatalf("receive = (%d, %q, %v), want (7, %q, nil)", id, payload, err, "ok")
	}
}

func TestAdmitRejectsDatagramModeWithoutPeerSupport(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert, roots := testCert(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	admitErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			admitErr <- err
			return
		}
		defer func() { _ = c.CloseWithError(0, "") }()
		_, _, err = protocol.Admit(ctx, c)
		admitErr <- err
	}()

	// Dial with EnableDatagrams: false and attempt ModeDatagram admission.
	c, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, &quic.Config{EnableDatagrams: false})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseWithError(0, "") }()

	if _, err := protocol.Prove(ctx, c, priv, protocol.Hello{Mode: protocol.ModeDatagram}); err == nil {
		t.Fatal("expected Prove to fail when peer disables datagrams")
	}
	if err := <-admitErr; err == nil {
		t.Fatal("expected Admit to reject datagram mode without peer datagram support")
	}
}

func TestProveHonorsContextCancellation(t *testing.T) {
	t.Parallel()
	cert, roots := testCert(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	ln, err := quic.Listen(pc, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// Accept connection and stream, then stall without sending challenge.
	accepted := make(chan struct{})
	go func() {
		c, err := ln.Accept(t.Context())
		if err != nil {
			return
		}
		defer func() { _ = c.CloseWithError(0, "") }()
		_, _ = c.AcceptStream(t.Context())
		close(accepted)
		<-t.Context().Done()
	}()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := quic.DialAddr(t.Context(), pc.LocalAddr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseWithError(0, "") }()

	proveCtx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := protocol.Prove(proveCtx, c, priv, protocol.Hello{Mode: protocol.ModeStream})
		done <- err
	}()
	<-accepted
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("Prove took too long to cancel: %v", time.Since(start))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Prove did not unblock on context cancellation")
	}
}

// A hello that claims a gigabyte key fails before the relay allocates it.
func TestAdmitRefusesOversizeHello(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert, roots := testCert(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	admitErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			admitErr <- err
			return
		}
		defer func() { _ = c.CloseWithError(0, "") }()
		_, _, err = protocol.Admit(ctx, c)
		admitErr <- err
	}()
	c, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseWithError(0, "") }()
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// {"mode": "stream", "key": bin32 of 1 GiB}, with only the header sent.
	hello := []byte{0x82, 0xa4, 'm', 'o', 'd', 'e', 0xa6, 's', 't', 'r', 'e', 'a', 'm', 0xa3, 'k', 'e', 'y', 0xc6, 0x40, 0, 0, 0}
	if _, err := s.Write(hello); err != nil {
		t.Fatal(err)
	}
	if err := <-admitErr; err == nil {
		t.Fatal("admitted an oversize hello")
	}
}

type failingSigner struct{ ed25519.PublicKey }

func (s failingSigner) Public() crypto.PublicKey { return s.PublicKey }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("no key")
}

// A connector that can't sign closes the connection after the challenge, as
// connector.Dial does. Admit names the route the hello claimed and the
// connector's reason.
func TestAdmitNamesTheClaimedRoute(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert, roots := testCert(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	type result struct {
		id  string
		err error
	}
	admitted := make(chan result, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			admitted <- result{err: err}
			return
		}
		defer func() { _ = c.CloseWithError(0, "") }()
		_, id, err := protocol.Admit(ctx, c)
		admitted <- result{id, err}
	}()
	c, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.Prove(ctx, c, failingSigner{pub}, protocol.Hello{Mode: protocol.ModeStream}); err == nil {
		t.Fatal("proved without a key")
	}
	_ = c.CloseWithError(1, "admission failed")
	got := <-admitted
	if got.id != protocol.RouteID(pub) {
		t.Fatalf("route %q, want %q", got.id, protocol.RouteID(pub))
	}
	if app, ok := errors.AsType[*quic.ApplicationError](got.err); !ok || !app.Remote || app.ErrorMessage != "admission failed" {
		t.Fatalf("got %v", got.err)
	}
}

// A probe's close reaches Admit as the probe's code, which the relay leaves
// out of its failed admissions.
func TestAdmitSeesAProbe(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert, roots := testCert(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	admitErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			admitErr <- err
			return
		}
		defer func() { _ = c.CloseWithError(0, "") }()
		_, _, err = protocol.Admit(ctx, c)
		admitErr <- err
	}()
	c, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := protocol.Ping(ctx, c); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWithError(protocol.CodeProbe, "probe")
	if app, ok := errors.AsType[*quic.ApplicationError](<-admitErr); !ok || !app.Remote || app.ErrorCode != protocol.CodeProbe {
		t.Fatal("the probe's close didn't reach Admit")
	}
}
