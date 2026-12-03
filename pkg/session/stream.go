package session

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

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

type Stream struct {
	s       *Session
	id      uint32
	writeMu sync.Mutex

	buf        []byte
	off        int
	recvTotal  int64
	recvLimit  int64
	recvUnack  int64
	sendCredit int64
	finRecv    bool
	resetErr   error
	stopped    bool
	writeErr   error
	finSent    bool
	resetSent  bool
	readable   notify
	readBy     time.Time
	writeBy    time.Time
}

func newStream(s *Session, id uint32) *Stream {
	return &Stream{s: s, id: id, recvLimit: StreamWindow, sendCredit: StreamWindow, readable: newNotify()}
}

func (st *Stream) signal()    { st.readable.signal() }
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

func (st *Stream) endWrite(err error) {
	if st.writeErr != nil || st.finSent || st.resetSent {
		return
	}
	st.writeErr = err
	st.s.broadcast()
}

func (st *Stream) CloseWrite() error {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	return st.sendEnd(kindFin, 0)
}

func (st *Stream) peerStopped() bool {
	return st.writeErr != nil && !errors.Is(st.writeErr, net.ErrClosed)
}

func (st *Stream) sendEnd(kind string, code uint32) error {
	s := st.s
	s.mu.Lock()
	if st.finSent || st.resetSent || s.closed() || st.peerStopped() {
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

func (st *Stream) readDone() bool {
	return st.stopped || st.resetErr != nil || (st.finRecv && st.off == len(st.buf))
}

func (st *Stream) writeDone() bool {
	return st.finSent || st.resetSent || st.writeErr != nil
}

func (st *Stream) Stop(code uint32) error {
	s := st.s
	s.mu.Lock()
	if st.readDone() || s.closed() {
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
