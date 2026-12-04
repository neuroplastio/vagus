package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"
	"neuroplast.io/vagus/pkg/connector/protocol"
)

func benchSessionCert(b *testing.B) (tls.Certificate, *x509.CertPool) {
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

func BenchmarkSessionCarry(b *testing.B) {
	const chunkSize = 16 << 10
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()

	cert, roots := benchSessionCert(b)
	qln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{protocol.ALPN},
		MinVersion:   tls.VersionTLS13,
	}, protocol.SessionConfig())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = qln.Close() }()

	// Connector side: accept one QUIC stream and echo everything written to it.
	srvConnCh := make(chan *quic.Conn, 1)
	go func() {
		conn, err := qln.Accept(ctx)
		if err != nil {
			return
		}
		srvConnCh <- conn
		st, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		buf := make([]byte, 32<<10)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				if _, werr := st.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	link, err := quic.DialAddr(ctx, qln.Addr().String(), &tls.Config{
		ServerName: "control.test",
		RootCAs:    roots,
		NextProtos: []string{protocol.ALPN},
		MinVersion: tls.VersionTLS13,
	}, protocol.SessionConfig())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = link.CloseWithError(0, "") }()
	srvConn := <-srvConnCh
	defer func() { _ = srvConn.CloseWithError(0, "") }()

	qstream, err := link.OpenStreamSync(ctx)
	if err != nil {
		b.Fatal(err)
	}

	carryDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		ws.SetReadLimit(maxSessionMessage)
		defer close(carryDone)
		carry(req.Context(), ws, qstream, link, new(atomic.Int64))
	}))
	defer srv.Close()

	ws, _, err := websocket.Dial(ctx, "ws://"+srv.Listener.Addr().String(), nil)
	if err != nil {
		b.Fatal(err)
	}
	ws.SetReadLimit(maxSessionMessage)
	defer func() { _ = ws.CloseNow() }()

	payload := make([]byte, chunkSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	// Warm up both directions.
	if err := ws.Write(ctx, websocket.MessageBinary, payload); err != nil {
		b.Fatal(err)
	}
	readBuf := make([]byte, 32<<10)
	readAllMsg := func(want int) error {
		got := 0
		for got < want {
			_, r, err := ws.Reader(ctx)
			if err != nil {
				return err
			}
			n, err := io.CopyBuffer(io.Discard, r, readBuf)
			if err != nil {
				return err
			}
			got += int(n)
		}
		return nil
	}
	if err := readAllMsg(chunkSize); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(chunkSize * 2) // up + down through carry
	b.ResetTimer()
	for range b.N {
		if err := ws.Write(ctx, websocket.MessageBinary, payload); err != nil {
			b.Fatal(err)
		}
		if err := readAllMsg(chunkSize); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = ws.Close(websocket.StatusNormalClosure, "")
	cancel()
	<-carryDone
}
