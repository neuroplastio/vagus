package session_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"neuroplast.io/vagus/pkg/noise"
	"neuroplast.io/vagus/pkg/session"
)

const route = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func pair(t *testing.T) (client, server *session.Session) {
	t.Helper()
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	a, b := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type result struct {
		s   *session.Session
		err error
	}
	accepted := make(chan result, 1)
	go func() {
		s, err := session.Accept(ctx, b, route, []*ecdh.PrivateKey{k})
		accepted <- result{s, err}
	}()
	client, err := session.Dial(ctx, a, route, k.PublicKey(), "/app")
	if err != nil {
		t.Fatal(err)
	}
	r := <-accepted
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = r.s.Close() })
	return client, r.s
}

func TestEchoAndPath(t *testing.T) {
	c, s := pair(t)
	if s.Path() != "/app" || c.Path() != "/app" {
		t.Fatalf("paths %q, %q", c.Path(), s.Path())
	}
	ctx := context.Background()
	go func() {
		st, err := s.AcceptStream(ctx)
		if err != nil {
			return
		}
		_, _ = io.Copy(st, st)
		_ = st.CloseWrite()
	}()
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	if err != nil || string(got) != "hello" {
		t.Fatalf("echo %q, %v", got, err)
	}
	// The server opens streams too.
	go func() {
		st, err := s.OpenStream(ctx)
		if err != nil {
			return
		}
		_, _ = st.Write([]byte("from the server"))
		_ = st.Close()
	}()
	st, err = c.AcceptStream(ctx)
	if err != nil || st.ID()%2 != 0 {
		t.Fatalf("accept: %v", err)
	}
	if got, err := io.ReadAll(st); err != nil || string(got) != "from the server" {
		t.Fatalf("server stream %q, %v", got, err)
	}
}

// Streams far past every window arrive whole, concurrently.
func TestFlowControl(t *testing.T) {
	c, s := pair(t)
	ctx := context.Background()
	const streams, size = 4, 3 << 20
	go func() {
		for {
			st, err := s.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func() {
				h := sha256.New()
				_, _ = io.Copy(h, st)
				_, _ = st.Write(h.Sum(nil))
				_ = st.Close()
			}()
		}
	}()
	var wg sync.WaitGroup
	for i := range streams {
		wg.Go(func() {
			data := bytes.Repeat([]byte{byte(i)}, size)
			st, err := c.OpenStream(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := st.Write(data); err != nil {
				t.Error(err)
				return
			}
			_ = st.CloseWrite()
			got, err := io.ReadAll(st)
			want := sha256.Sum256(data)
			if err != nil || !bytes.Equal(got, want[:]) {
				t.Errorf("stream %d: digest %x, %v", i, got, err)
			}
		})
	}
	wg.Wait()
}

func TestResetStopAndDeadline(t *testing.T) {
	c, s := pair(t)
	ctx := context.Background()
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := s.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A read deadline passes.
	_ = st.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read past the deadline: %v", err)
	}
	_ = st.SetReadDeadline(time.Time{})
	// The server resets its half: the client's Read says so.
	if err := ss.Reset(7); err != nil {
		t.Fatal(err)
	}
	var se *session.StreamError
	if _, err := st.Read(make([]byte, 1)); !errors.As(err, &se) || se.Code != 7 || !se.Remote {
		t.Fatalf("read after reset: %v", err)
	}
	// The client stops reading a second stream: the server's writes fail.
	st2, _ := c.OpenStream(ctx)
	ss2, err := s.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.Stop(9)
	done := make(chan error, 1)
	go func() {
		_, err := ss2.Write(make([]byte, 4<<20))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.As(err, &se) || !se.Remote || !se.Stopped || se.Code != 9 {
			t.Fatalf("write after stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a write to a stopped stream never failed")
	}
}

// Past the backlog, the peer's stream is refused, not queued.
func TestAcceptBacklog(t *testing.T) {
	c, _ := pair(t)
	ctx := context.Background()
	var last *session.Stream
	for range session.AcceptBacklog + 1 {
		st, err := c.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		last = st
	}
	_ = last.SetReadDeadline(time.Now().Add(5 * time.Second))
	var se *session.StreamError
	if _, err := last.Read(make([]byte, 1)); !errors.As(err, &se) || se.Code != session.CodeRefused {
		t.Fatalf("the stream past the backlog: %v", err)
	}
}

func TestCloseWithError(t *testing.T) {
	c, s := pair(t)
	if err := s.CloseWithError(9, "busy"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the client never saw the close")
	}
	var e *session.Error
	if !errors.As(c.Err(), &e) || e.Code != 9 || e.Reason != "busy" || !e.Remote {
		t.Fatalf("client's error: %v", c.Err())
	}
	if _, err := c.AcceptStream(context.Background()); err == nil {
		t.Fatal("accepted on a closed session")
	}
}

// A hello for another route or another key doesn't open.
func TestHandshakeBindsRouteAndKey(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for name, tc := range map[string]struct {
		route string
		key   *ecdh.PrivateKey
	}{"route": {"b" + route[1:], k}, "key": {route, other}} {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			errc := make(chan error, 1)
			go func() {
				_, err := session.Accept(ctx, b, route, []*ecdh.PrivateKey{k})
				_ = b.Close()
				errc <- err
			}()
			if _, err := session.Dial(ctx, a, tc.route, tc.key.PublicKey(), "/app"); err == nil {
				t.Fatal("dialed")
			}
			if err := <-errc; err == nil {
				t.Fatal("accepted")
			}
		})
	}
	a, _ := net.Pipe()
	if _, err := session.Dial(context.Background(), a, route, k.PublicKey(), "no-slash"); err == nil {
		t.Fatal("dialed a path without /")
	}
}

func TestAcceptRefusesAHelloWithPayload(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_, hello, err := noise.Initiate(k.PublicKey(), nil, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := session.Accept(ctx, b, route, []*ecdh.PrivateKey{k})
		_ = b.Close()
		errc <- err
	}()
	record := append([]byte{byte(len(hello) >> 8), byte(len(hello))}, hello...)
	if _, err := a.Write(record); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err == nil {
		t.Fatal("accepted a hello with a payload")
	}
}
