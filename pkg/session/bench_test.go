package session_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"

	"neuroplast.io/vagus/pkg/session"
)

// memPipe is a simple buffered in-memory byte stream so throughput benchmarks
// measure session framing, Noise, and flow control rather than net.Pipe's
// unbuffered lockstep handoff.
type memPipe struct {
	r *memHalf
	w *memHalf
}

type memHalf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newMemHalf(size int) *memHalf {
	h := &memHalf{buf: make([]byte, 0, size)}
	h.cond = sync.NewCond(&h.mu)
	return h
}

func newMemPipe() (io.ReadWriteCloser, io.ReadWriteCloser) {
	ab := newMemHalf(256 << 10)
	ba := newMemHalf(256 << 10)
	return &memPipe{r: ba, w: ab}, &memPipe{r: ab, w: ba}
}

func (p *memPipe) Read(dst []byte) (int, error) {
	h := p.r
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.buf) == 0 && !h.closed {
		h.cond.Wait()
	}
	if len(h.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(dst, h.buf)
	if n == len(h.buf) {
		h.buf = h.buf[:0]
	} else {
		h.buf = h.buf[:copy(h.buf, h.buf[n:])]
	}
	h.cond.Broadcast()
	return n, nil
}

func (p *memPipe) Write(src []byte) (int, error) {
	h := p.w
	h.mu.Lock()
	defer h.mu.Unlock()
	written := 0
	for written < len(src) {
		for len(h.buf) >= cap(h.buf) && !h.closed {
			h.cond.Wait()
		}
		if h.closed {
			return written, io.ErrClosedPipe
		}
		avail := cap(h.buf) - len(h.buf)
		n := min(avail, len(src)-written)
		h.buf = append(h.buf, src[written:written+n]...)
		written += n
		h.cond.Broadcast()
	}
	return written, nil
}

func (p *memPipe) Close() error {
	p.w.mu.Lock()
	p.w.closed = true
	p.w.cond.Broadcast()
	p.w.mu.Unlock()
	return nil
}

func (p *memPipe) Abort() {
	p.r.mu.Lock()
	p.r.closed = true
	p.r.cond.Broadcast()
	p.r.mu.Unlock()
	p.w.mu.Lock()
	p.w.closed = true
	p.w.cond.Broadcast()
	p.w.mu.Unlock()
}

func benchSessionPair(b *testing.B, mkPipe func() (io.ReadWriteCloser, io.ReadWriteCloser)) (*session.Session, *session.Session) {
	b.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	a, c := mkPipe()
	ctx := b.Context()
	type res struct {
		s   *session.Session
		err error
	}
	ch := make(chan res, 1)
	go func() {
		s, err := session.Accept(ctx, c, route, []*ecdh.PrivateKey{k})
		ch <- res{s, err}
	}()
	client, err := session.Dial(ctx, a, route, k.PublicKey(), "/app")
	if err != nil {
		b.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		_ = client.Close()
		b.Fatal(r.err)
	}
	b.Cleanup(func() {
		_ = client.Close()
		_ = r.s.Close()
	})
	return client, r.s
}

func BenchmarkSessionStreamThroughput(b *testing.B) {
	client, server := benchSessionPair(b, newMemPipe)
	ctx := b.Context()
	srvCh := make(chan *session.Stream, 1)
	go func() {
		st, err := server.AcceptStream(ctx)
		if err != nil {
			return
		}
		srvCh <- st
	}()
	cst, err := client.OpenStream(ctx)
	if err != nil {
		b.Fatal(err)
	}
	sst := <-srvCh

	const chunkSize = 16 << 10
	sendBuf := make([]byte, chunkSize)
	for i := range sendBuf {
		sendBuf[i] = byte(i)
	}

	done := make(chan error, 1)
	b.ReportAllocs()
	b.SetBytes(chunkSize)
	b.ResetTimer()
	go func() {
		recvBuf := make([]byte, chunkSize)
		remaining := int64(b.N) * chunkSize
		for remaining > 0 {
			n, err := sst.Read(recvBuf)
			if err != nil {
				done <- err
				return
			}
			remaining -= int64(n)
		}
		done <- nil
	}()
	for range b.N {
		if _, err := cst.Write(sendBuf); err != nil {
			b.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		b.Fatal(err)
	}
	b.StopTimer()
}

func BenchmarkSessionStreamEcho(b *testing.B) {
	client, server := benchSessionPair(b, newMemPipe)
	ctx := b.Context()
	go func() {
		st, err := server.AcceptStream(ctx)
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		for {
			n, err := st.Read(buf)
			if err != nil {
				return
			}
			if _, err := st.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	st, err := client.OpenStream(ctx)
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 1024)
	reply := make([]byte, 1024)

	b.ReportAllocs()
	b.SetBytes(int64(len(msg)))
	b.ResetTimer()
	for range b.N {
		if _, err := st.Write(msg); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(st, reply); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

func BenchmarkSessionHandshake(b *testing.B) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	keys := []*ecdh.PrivateKey{k}
	pub := k.PublicKey()
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		a, c := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			s, err := session.Accept(ctx, c, route, keys)
			if err == nil {
				_ = s.Close()
			}
			errCh <- err
		}()
		client, err := session.Dial(ctx, a, route, pub, "/app")
		if err != nil {
			b.Fatal(err)
		}
		_ = client.Close()
		if err := <-errCh; err != nil {
			b.Fatal(err)
		}
	}
}
