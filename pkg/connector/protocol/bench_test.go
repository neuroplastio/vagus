package protocol_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector/protocol"
)

func benchCert(b *testing.B) (tls.Certificate, *tls.Config) {
	b.Helper()
	t := &testing.T{}
	cert, roots := testCert(t)
	if t.Failed() {
		b.Fatal("cert generation failed")
	}
	return cert, &tls.Config{ServerName: "control.test", RootCAs: roots, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}
}

func setupLinkPair(b *testing.B, mode string) (client, server *protocol.Link, cleanup func()) {
	b.Helper()
	ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
	cert, clientTLS := benchCert(b)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol.ALPN}, MinVersion: tls.VersionTLS13}, protocol.Config())
	if err != nil {
		cancel()
		b.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = ln.Close()
		cancel()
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
		l, id, err := protocol.Admit(ctx, c)
		if err != nil {
			errCh <- err
			return
		}
		if id != protocol.RouteID(pub) {
			errCh <- errors.New("route id mismatch")
			return
		}
		if err := l.Confirm(); err != nil {
			errCh <- err
			return
		}
		srvCh <- l
		errCh <- nil
	}()
	cc, err := quic.DialAddr(ctx, ln.Addr().String(), clientTLS, protocol.Config())
	if err != nil {
		_ = ln.Close()
		cancel()
		b.Fatal(err)
	}
	cl, err := protocol.Prove(ctx, cc, priv, protocol.Hello{Mode: mode})
	if err != nil {
		_ = cc.CloseWithError(0, "")
		_ = ln.Close()
		cancel()
		b.Fatal(err)
	}
	if err := <-errCh; err != nil {
		_ = cl.Close()
		_ = ln.Close()
		cancel()
		b.Fatal(err)
	}
	sl := <-srvCh
	cancel()
	return cl, sl, func() {
		_ = cl.Close()
		_ = sl.Close()
		_ = ln.Close()
	}
}

func BenchmarkLinkSendReceive(b *testing.B) {
	for _, mode := range []string{protocol.ModeStream, protocol.ModeDatagram} {
		b.Run(mode, func(b *testing.B) {
			client, server, cleanup := setupLinkPair(b, mode)
			defer cleanup()
			ctx := b.Context()
			payload := make([]byte, 1200)
			for i := range payload {
				payload[i] = byte(i)
			}

			// Warm up connection and flow control windows.
			if err := client.Send(1, payload); err != nil {
				b.Fatal(err)
			}
			if _, _, err := server.Receive(ctx); err != nil {
				b.Fatal(err)
			}

			done := make(chan error, 1)
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			go func() {
				for range b.N {
					if err := client.Send(42, payload); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			if mode == protocol.ModeStream {
				recvBuf := make([]byte, 65535)
				for range b.N {
					id, got, err := server.ReceiveInto(ctx, recvBuf)
					if err != nil {
						b.Fatal(err)
					}
					if id != 42 || len(got) != len(payload) {
						b.Fatalf("got id=%d len=%d", id, len(got))
					}
				}
				if err := <-done; err != nil {
					b.Fatal(err)
				}
			} else {
				// Datagrams are unreliable; drain concurrently until sender finishes.
				rxCtx, rxCancel := context.WithCancel(ctx)
				rxDone := make(chan struct{})
				go func() {
					defer close(rxDone)
					for {
						if _, _, err := server.Receive(rxCtx); err != nil {
							return
						}
					}
				}()
				if err := <-done; err != nil {
					rxCancel()
					<-rxDone
					b.Fatal(err)
				}
				rxCancel()
				<-rxDone
			}
			b.StopTimer()
		})
	}
}
