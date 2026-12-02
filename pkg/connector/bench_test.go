package connector_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/connector/protocol"
)

func benchCert(b *testing.B) (tls.Certificate, *x509.CertPool) {
	b.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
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
		b.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		b.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func BenchmarkForwardUDP(b *testing.B) {
	for _, mode := range []string{connector.ModeStream, connector.ModeDatagram} {
		b.Run(mode, func(b *testing.B) {
			ctx, cancel := context.WithCancel(b.Context())
			defer cancel()

			// Local UDP echo backend.
			backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = backend.Close() }()
			go func() {
				var buf [65535]byte
				for {
					n, addr, err := backend.ReadFromUDPAddrPort(buf[:])
					if err != nil {
						return
					}
					_, _ = backend.WriteToUDPAddrPort(buf[:n], addr)
				}
			}()

			cert, roots := benchCert(b)
			ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{protocol.ALPN},
				MinVersion:   tls.VersionTLS13,
			}, protocol.Config())
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = ln.Close() }()

			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				b.Fatal(err)
			}

			srvCh := make(chan *protocol.Link, 1)
			errCh := make(chan error, 1)
			go func() {
				c, err := ln.Accept(ctx)
				if err != nil {
					errCh <- err
					return
				}
				l, _, err := protocol.Admit(ctx, c)
				if err != nil {
					errCh <- err
					return
				}
				if err := l.Confirm(); err != nil {
					errCh <- err
					return
				}
				srvCh <- l
				errCh <- nil
			}()

			ep, err := connector.Dial(ctx, ln.Addr().String(), &tls.Config{ServerName: "control.test", RootCAs: roots}, priv, mode)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = ep.Close() }()
			if err := <-errCh; err != nil {
				b.Fatal(err)
			}
			srv := <-srvCh
			defer func() { _ = srv.Close() }()

			fwdDone := make(chan struct{})
			go func() {
				defer close(fwdDone)
				_ = ep.ForwardUDP(ctx, backend.LocalAddr().(*net.UDPAddr))
			}()

			payload := make([]byte, 1200)
			for i := range payload {
				payload[i] = byte(i)
			}
			// Warm up the route socket creation.
			if err := srv.Send(1, payload); err != nil {
				b.Fatal(err)
			}
			if _, _, err := srv.Receive(ctx); err != nil {
				b.Fatal(err)
			}

			recvBuf := make([]byte, 65535)
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			for range b.N {
				if err := srv.Send(1, payload); err != nil {
					b.Fatal(err)
				}
				id, got, err := srv.ReceiveInto(ctx, recvBuf)
				if err != nil {
					b.Fatal(err)
				}
				if id != 1 || len(got) != len(payload) {
					b.Fatalf("got id=%d len=%d", id, len(got))
				}
			}
			b.StopTimer()
			cancel()
			_ = ep.Close()
			_ = srv.Close()
			_ = backend.Close()
			<-fwdDone
		})
	}
}
