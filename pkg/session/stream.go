package session

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// notify is a condition signal selectable alongside s.done and a deadline timer.
// All methods are called with s.mu held; wait releases s.mu while blocked.
// For 0 or 1 waiter (the common case), signal and wait allocate nothing; with
// multiple concurrent waiters, closing and replacing ch wakes every waiter.
type notify struct {
	ch      chan struct{}
	waiters int
}

func newNotify() notify {
	return notify{ch: make(chan struct{}, 1)}
}

func (n *notify) signal() {
	switch n.waiters {
	case 0:
		return
	case 1:
		select {
		case n.ch <- struct{}{}:
		default:
		}
	default:
		close(n.ch)
		n.ch = make(chan struct{}, 1)
	}
}

func (n *notify) wait(s *Session, by time.Time) {
	if n.waiters > 0 && len(n.ch) > 0 {
		close(n.ch)
		n.ch = make(chan struct{}, 1)
	}
	ch := n.ch
	n.waiters++
	s.mu.Unlock()
	if by.IsZero() {
		select {
		case <-ch:
		case <-s.done:
		}
	} else {
		t := time.NewTimer(time.Until(by))
		select {
		case <-ch:
		case <-s.done:
		case <-t.C:
		}
		t.Stop()
	}
	s.mu.Lock()
	n.waiters--
	if n.waiters == 0 {
		select {
		case <-n.ch:
		default:
		}
	}
}

// Stream is a bidirectional stream of a session: a net.Conn whose CloseWrite
// ends the writing half alone.
type Stream struct {
	s  *Session
	id uint32

	// writeMu orders a Write's frames before the fin or reset that ends
	// the writing half.
	writeMu sync.Mutex

	// The rest is under s.mu.
	buf        []byte
	off        int
	recvTotal  int64
	recvLimit  int64
	recvUnack  int64
	sendCredit int64
	finRecv    bool
	resetErr   error // the peer reset its writing half
	stopped    bool  // this side stopped reading
	writeErr   error // why this side can't write: ended, or the peer stopped
	finSent    bool
	resetSent  bool
	readable   notify
	readBy     time.Time
	writeBy    time.Time
}

func newStream(s *Session, id uint32) *Stream {
	return &Stream{s: s, id: id, recvLimit: StreamWindow, sendCredit: StreamWindow, readable: newNotify()}
}

// signal wakes a Read waiting on st. s.mu is held.
func (st *Stream) signal() { st.readable.signal() }

// ID is the stream's number in its session: odd for the initiator's.
func (st *Stream) ID() uint32 { return st.id }

func (st *Stream) Read(p []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	for {
		if st.off < len(st.buf) {
			n := copy(p, st.buf[st.off:])
			st.off += n
			if st.off == len(st.buf) {
				st.buf, st.off = st.buf[:0], 0
			}
			var streamCredit int64
			st.recvUnack += int64(n)
			if st.recvUnack >= StreamWindow/4 && !st.finRecv {
				streamCredit = st.recvUnack
				st.recvUnack = 0
				st.recvLimit += streamCredit
			}
			sessionCredit := s.consumed(int64(n))
			s.forget(st)
			s.mu.Unlock()
			if streamCredit > 0 {
				_ = s.queueControl(msgControl{Kind: kindCredit, Stream: st.id, Credit: uint32(streamCredit)})
			}
			if sessionCredit > 0 {
				_ = s.queueControl(msgControl{Kind: kindCredit, Credit: uint32(sessionCredit)})
			}
			return n, nil
		}
		var err error
		switch {
		case st.resetErr != nil:
			err = st.resetErr
		case st.finRecv:
			s.forget(st)
			err = io.EOF
		case st.stopped:
			err = net.ErrClosed
		case s.err != nil:
			err = s.err
		case !st.readBy.IsZero() && !time.Now().Before(st.readBy):
			err = os.ErrDeadlineExceeded
		}
		if err != nil {
			s.mu.Unlock()
			return 0, err
		}
		st.readable.wait(s, st.readBy)
	}
}

// Write waits for credit, until the write deadline. Once the session is
// writing, a peer that doesn't read can hold Write until the session ends.
func (st *Stream) Write(p []byte) (int, error) {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	s := st.s
	written := 0
	for written < len(p) {
		s.mu.Lock()
		var err error
		for {
			switch {
			case st.writeErr != nil:
				err = st.writeErr
			case s.err != nil:
				err = s.err
			case !st.writeBy.IsZero() && !time.Now().Before(st.writeBy):
				err = os.ErrDeadlineExceeded
			}
			if err != nil || (st.sendCredit > 0 && s.sendCredit > 0) {
				break
			}
			s.wake.wait(s, st.writeBy)
		}
		if err != nil {
			s.mu.Unlock()
			return written, err
		}
		n := int64(len(p) - written)
		n = min(n, maxChunk, st.sendCredit, s.sendCredit)
		st.sendCredit -= n
		s.sendCredit -= n
		s.mu.Unlock()
		if err := s.writeData(st.id, p[written:written+int(n)]); err != nil {
			return written, err
		}
		written += int(n)
	}
	return written, nil
}

// endWrite ends the writing half with err, waking a Write waiting for
// credit, and reports whether this call ended it. s.mu is held.
func (st *Stream) endWrite(err error) bool {
	if st.writeErr != nil || st.finSent || st.resetSent {
		return false
	}
	st.writeErr = err
	st.s.broadcast()
	return true
}

// CloseWrite ends the writing half: the peer reads to io.EOF after what was
// written. It waits for a Write in progress.
func (st *Stream) CloseWrite() error {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	return st.sendEnd(kindFin, 0)
}

// sendEnd ends the writing half with a fin or a reset. writeMu is held.
func (st *Stream) sendEnd(kind string, code uint32) error {
	s := st.s
	s.mu.Lock()
	if st.finSent || st.resetSent || s.err != nil || (st.writeErr != nil && st.writeErr != net.ErrClosed) {
		s.mu.Unlock()
		return nil
	}
	st.writeErr = net.ErrClosed
	if kind == kindFin {
		st.finSent = true
	} else {
		st.resetSent = true
	}
	s.forget(st)
	s.mu.Unlock()
	return s.writeControl(&msgControl{Kind: kind, Stream: st.id, Code: code})
}

// Stop tells the peer this side won't read the stream any more, with code:
// its writes fail with a StreamError carrying it. Unread bytes are dropped.
func (st *Stream) Stop(code uint32) error {
	s := st.s
	s.mu.Lock()
	if st.stopped || st.resetErr != nil || (st.finRecv && st.off == len(st.buf)) || s.err != nil {
		s.mu.Unlock()
		return nil
	}
	st.stopped = true
	credit := s.consumed(int64(len(st.buf) - st.off))
	st.buf, st.off = nil, 0
	st.signal()
	s.forget(st)
	s.mu.Unlock()
	if credit > 0 {
		_ = s.queueControl(msgControl{Kind: kindCredit, Credit: uint32(credit)})
	}
	return s.writeControl(&msgControl{Kind: kindStop, Stream: st.id, Code: code})
}

// Close ends both halves: what was written still reaches the peer, then
// io.EOF, and the peer is told this side reads no more (Stop with code 0).
// A Write waiting for credit fails at once.
func (st *Stream) Close() error {
	s := st.s
	s.mu.Lock()
	st.endWrite(net.ErrClosed)
	s.mu.Unlock()
	st.writeMu.Lock()
	err := st.sendEnd(kindFin, 0)
	st.writeMu.Unlock()
	if e := st.Stop(0); err == nil {
		err = e
	}
	return err
}

// Reset abandons the writing half with code: the peer's Read fails with a
// StreamError carrying it. A Write waiting for credit fails at once.
func (st *Stream) Reset(code uint32) error {
	s := st.s
	s.mu.Lock()
	st.endWrite(net.ErrClosed)
	s.mu.Unlock()
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	return st.sendEnd(kindReset, code)
}

type sessionAddr struct{}

func (sessionAddr) Network() string { return "vagus-session" }
func (sessionAddr) String() string  { return "session" }

func (st *Stream) LocalAddr() net.Addr  { return sessionAddr{} }
func (st *Stream) RemoteAddr() net.Addr { return sessionAddr{} }

func (st *Stream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	st.s.mu.Lock()
	st.readBy = t
	st.signal()
	st.s.mu.Unlock()
	return nil
}

func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.s.mu.Lock()
	st.writeBy = t
	st.s.broadcast()
	st.s.mu.Unlock()
	return nil
}
