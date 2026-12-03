package session

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"neuroplast.io/vagus/pkg/noise"
)

func transports(t *testing.T) (*noise.Transport, *noise.Transport) {
	t.Helper()
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ini, hello, _ := noise.Initiate(k.PublicKey(), nil, nil)
	res, _, err := noise.Respond([]*ecdh.PrivateKey{k}, nil, hello)
	if err != nil {
		t.Fatal(err)
	}
	reply, rt, _ := res.Reply(nil)
	_, it, err := ini.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	return it, rt
}

// A reader that never quite catches up holds no more than a window, however
// much passes through.
func TestReceiveBufferStaysBounded(t *testing.T) {
	a, b := net.Pipe()
	it, rt := transports(t)
	c, s := newSession(a, it, true, "/", nil), newSession(b, rt, false, "/", nil)
	defer func() { _ = c.Close(); _ = s.Close() }()
	ctx := context.Background()
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := s.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const total = 32 << 20
	go func() {
		chunk := make([]byte, 64<<10)
		for sent := 0; sent < total; sent += len(chunk) {
			if _, err := st.Write(chunk); err != nil {
				return
			}
		}
		_ = st.CloseWrite()
	}()
	small := make([]byte, 1000)
	got, peak := 0, 0
	for {
		n, err := ss.Read(small)
		got += n
		s.mu.Lock()
		peak = max(peak, cap(ss.buf))
		s.mu.Unlock()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if got != total {
		t.Fatalf("read %d of %d", got, total)
	}
	if peak > 4*StreamWindow {
		t.Fatalf("the receive buffer grew to %d bytes", peak)
	}
}

// stuck is a byte stream whose writes block until it is aborted, as a
// transport does when its peer stops reading.
type stuck struct {
	once    sync.Once
	aborted chan struct{}
}

func (s *stuck) Read([]byte) (int, error) { <-s.aborted; return 0, io.EOF }
func (s *stuck) Write([]byte) (int, error) {
	<-s.aborted
	return 0, errors.New("aborted")
}
func (s *stuck) Close() error { return nil }
func (s *stuck) Abort()       { s.once.Do(func() { close(s.aborted) }) }

// A peer that stops reading can't hold Close, a blocked Write or the read
// loop's credit for longer than the grace.
func TestCloseDoesNotWaitForAStuckPeer(t *testing.T) {
	it, _ := transports(t)
	rw := &stuck{aborted: make(chan struct{})}
	s := newSession(rw, it, true, "/", nil)
	opened := make(chan error, 1)
	go func() {
		_, err := s.OpenStream(context.Background())
		opened <- err
	}()
	time.Sleep(50 * time.Millisecond)
	// OpenStream is blocked writing its open: the read loop must still be
	// able to queue credit without waiting.
	if err := s.queueControl(msgControl{Kind: kindCredit, Credit: 1}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = s.Close()
	if d := time.Since(start); d > 3*closeGrace {
		t.Fatalf("Close took %v", d)
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("the session didn't end")
	}
	select {
	case err := <-opened:
		if err == nil {
			t.Fatal("an open written to a stuck peer succeeded")
		}
	case <-time.After(3 * closeGrace):
		t.Fatal("the blocked OpenStream never returned")
	}
}

// An OpenStream waiting behind a stuck write gives up when its context does.
func TestOpenStreamHonoursItsContext(t *testing.T) {
	it, _ := transports(t)
	rw := &stuck{aborted: make(chan struct{})}
	s := newSession(rw, it, true, "/", nil)
	defer func() { _ = s.Close() }()
	go func() { _, _ = s.OpenStream(context.Background()) }()
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.OpenStream(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("OpenStream behind a stuck write: %v", err)
	}
}
