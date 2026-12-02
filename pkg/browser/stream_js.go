//go:build js && wasm

package browser

import (
	"io"
	"sync"
	"syscall/js"

	"neuroplast.io/vagus/pkg/session"
)

// Stream implements io.ReadWriteCloser. A reader and a writer can make
// progress independently.
type Stream struct {
	inner          *session.Stream // a WebSocket session's stream
	reader, writer js.Value
	readMu         sync.Mutex
	pending        js.Value
	closed         bool
	closeOnce      sync.Once
	closeErr       error
}

// Read retains unread bytes when a browser chunk exceeds the caller's buffer.
func (s *Stream) Read(b []byte) (int, error) {
	if s.inner != nil {
		return s.inner.Read(b)
	}
	if len(b) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.closed {
		return 0, io.EOF
	}
	for s.pending.IsUndefined() {
		r := <-observe(s.reader.Call("read"))
		if r.err != nil {
			return 0, r.err
		}
		if r.value.Get("done").Bool() {
			return 0, io.EOF
		}
		chunk := r.value.Get("value")
		if chunk.Length() > 0 {
			s.pending = chunk
		}
	}
	n := js.CopyBytesToGo(b, s.pending)
	if n == s.pending.Length() {
		s.pending = js.Undefined()
	} else {
		s.pending = s.pending.Call("subarray", n)
	}
	return n, nil
}

// Write waits for browser backpressure and copies b before handing it to JS.
func (s *Stream) Write(b []byte) (int, error) {
	if s.inner != nil {
		return s.inner.Write(b)
	}
	if r := <-observe(s.writer.Call("write", bytesToJS(b))); r.err != nil {
		return 0, r.err
	}
	return len(b), nil
}

// CloseWrite sends FIN after queued writes. Read remains available for a reply.
func (s *Stream) CloseWrite() error {
	if s.inner != nil {
		return s.inner.CloseWrite()
	}
	return (<-observe(s.writer.Call("close"))).err
}

// Close discards unread input and aborts outstanding writes. Call CloseWrite
// first when the peer needs a graceful end-of-input.
func (s *Stream) Close() error {
	if s.inner != nil {
		return s.inner.Close()
	}
	s.closeOnce.Do(func() {
		read := observe(s.reader.Call("cancel"))
		write := observe(s.writer.Call("abort"))
		s.closeErr = (<-read).err
		if err := (<-write).err; s.closeErr == nil {
			s.closeErr = err
		}
		s.readMu.Lock()
		s.closed = true
		s.pending = js.Undefined()
		s.readMu.Unlock()
	})
	return s.closeErr
}
