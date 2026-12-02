// Package session runs streams over one byte stream, end to end encrypted
// with Noise NK: what a browser gets through a relay's WebSocket when it
// can't use WebTransport. A session has a path, as a WebTransport session
// has, and bidirectional streams with flow control and half-close.
//
// The byte stream carries Noise messages, each after its length in two bytes.
// The relay that carries them sees their sizes and timing, nothing else.
//
// A Session reads its byte stream on a goroutine of its own until it ends,
// and writes a keepalive when it has written nothing for 30 seconds. It
// builds with TinyGo.
package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tinylib/msgp/msgp"
	"neuroplast.io/vagus/pkg/noise"
)

const (
	// MaxStreams bounds the streams each side may have open at once.
	MaxStreams = 128
	// AcceptBacklog bounds the peer's streams waiting for AcceptStream; the
	// session refuses one past it with CodeRefused.
	AcceptBacklog = 32
	// StreamWindow is how many bytes a stream may receive ahead of its
	// reader, and SessionWindow how many all its streams may together.
	StreamWindow  = 256 << 10
	SessionWindow = 1 << 20
	// MaxPath bounds a session's path.
	MaxPath = 1024
	// MaxReason bounds the reason a session is closed with.
	MaxReason = 256

	maxChunk = 16 << 10
	// recordBufSize fits a full data frame (type + stream ID + maxChunk),
	// Noise authentication tag, and 2-byte length prefix without reallocating.
	// Incoming records larger than this grow on demand up to noise.MaxMessage.
	recordBufSize = 2 + 1 + 4 + maxChunk + noise.Overhead
	// maxPending bounds the control frames waiting while the byte stream is
	// busy: credit, refusals and keepalives the read loop can't wait to
	// write.
	maxPending = 256
	// keepAlive is how long a session goes without writing before it writes
	// a ping, so whatever carries it can tell idle from abandoned.
	keepAlive = 30 * time.Second
	// closeGrace is how long a close waits for a write in progress before it
	// aborts the byte stream.
	closeGrace = time.Second
)

// The codes a session closes, resets or stops with.
const (
	// CodeProtocol: the peer broke the protocol.
	CodeProtocol = 0x01
	// CodeBusy: the service has no room for another session.
	CodeBusy = 0x42
	// CodeRefused: the session has no room for another stream.
	CodeRefused = 0x52
)

var (
	// ErrTooManyStreams is OpenStream's error when MaxStreams are open.
	ErrTooManyStreams = errors.New("session: too many open streams")
	errProtocol       = errors.New("session: protocol violation")
)

// Error is why a session ended: its peer's close, or one of its own.
type Error struct {
	Code   uint32
	Reason string
	Remote bool
}

func (e *Error) Error() string {
	who := "local"
	if e.Remote {
		who = "peer"
	}
	return fmt.Sprintf("session: closed by %s: %d %s", who, e.Code, e.Reason)
}

// StreamError is a stream's error when its peer reset it (on Read) or
// stopped reading it (Stopped, on Write).
type StreamError struct {
	Code    uint32
	Remote  bool
	Stopped bool
}

func (e *StreamError) Error() string {
	if e.Stopped {
		return fmt.Sprintf("session: stream stopped with code %d", e.Code)
	}
	return fmt.Sprintf("session: stream reset with code %d", e.Code)
}

// An Aborter is a byte stream that can be torn down at once, even while a
// Write is blocked in it: a session that must end without waiting calls
// Abort instead of Close. Close on such a stream need not be safe
// concurrently with Write; the session never does that.
type Aborter interface {
	Abort()
}

func abort(rw io.Closer) {
	if a, ok := rw.(Aborter); ok {
		a.Abort()
		return
	}
	_ = rw.Close()
}

// Session is one end of a session.
type Session struct {
	rw     io.ReadWriteCloser
	t      *noise.Transport
	client bool
	path   string

	// wsem is held to seal, whose nonces count up, and to write. Whoever
	// releases it writes the pending control frames first.
	wsem      chan struct{}
	plain     []byte
	rec       []byte
	ctl       bytes.Buffer
	enc       *msgp.Writer
	lastWrite atomic.Int64
	keepalive *time.Timer

	mu         sync.Mutex
	pending    []msgControl
	streams    map[uint32]*Stream
	nextID     uint32 // the next ID this side opens
	lastPeerID uint32 // the highest ID the peer has opened
	ownOpen    int    // this side's streams open
	accept     chan *Stream
	sendCredit int64 // bytes this side may still send on the session
	recvTotal  int64 // bytes received on the session
	recvLimit  int64 // bytes the session may receive before more credit
	recvUnack  int64 // bytes read since the last session credit
	wake       notify
	done       chan struct{}
	err        error
}

func newSession(rw io.ReadWriteCloser, t *noise.Transport, client bool, path string) *Session {
	return newSessionWithBuf(rw, t, client, path, nil)
}

func newSessionWithBuf(rw io.ReadWriteCloser, t *noise.Transport, client bool, path string, readBuf []byte) *Session {
	if cap(readBuf) < recordBufSize {
		readBuf = make([]byte, recordBufSize)
	}
	s := &Session{
		rw:         rw,
		t:          t,
		client:     client,
		path:       path,
		wsem:       make(chan struct{}, 1),
		rec:        make([]byte, 2, recordBufSize),
		streams:    map[uint32]*Stream{},
		nextID:     2,
		accept:     make(chan *Stream, AcceptBacklog),
		sendCredit: SessionWindow,
		recvLimit:  SessionWindow,
		wake:       newNotify(),
		done:       make(chan struct{}),
	}
	if client {
		s.nextID = 1
	}
	// Each control frame is encoded whole before it is sealed, so the
	// session keeps one encoder over a buffer it reuses.
	s.enc = msgp.NewWriterSize(&s.ctl, 256)
	s.lastWrite.Store(time.Now().UnixNano())
	s.keepalive = time.AfterFunc(keepAlive, s.ping)
	go s.readLoop(readBuf)
	return s
}

// Path is the path the initiator asked for.
func (s *Session) Path() string { return s.path }

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err is why the session ended, or nil while it runs.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close ends the session with code 0.
func (s *Session) Close() error { return s.CloseWithError(0, "") }

// CloseWithError tells the peer why the session ends, then ends it: every
// stream's Read and Write fail. It waits at most a second for a write in
// progress.
func (s *Session) CloseWithError(code uint32, reason string) error {
	if len(reason) > MaxReason {
		reason = reason[:MaxReason]
	}
	s.closeWith(code, reason, &Error{Code: code, Reason: reason})
	return nil
}

// closeWith ends the session with cause, telling the peer code and reason.
func (s *Session) closeWith(code uint32, reason string, cause error) {
	if !s.markEnded(cause) {
		return
	}
	// A write blocked in the byte stream holds wsem: abort it, unless the
	// close is written first.
	timer := time.AfterFunc(closeGrace, func() { abort(s.rw) })
	s.wsem <- struct{}{}
	_ = s.controlLocked(&msgControl{Kind: kindClose, Code: code, Reason: reason}, true)
	if timer.Stop() {
		_ = s.rw.Close()
	}
	<-s.wsem
}

// end ends the session with err; the byte stream closes gracefully unless a
// write is blocked in it.
func (s *Session) end(err error) {
	if !s.markEnded(err) {
		return
	}
	t := time.NewTimer(closeGrace)
	defer t.Stop()
	select {
	case s.wsem <- struct{}{}:
		_ = s.rw.Close()
		<-s.wsem
	case <-t.C:
		abort(s.rw)
	}
}

// fail ends the session with err at once, from inside a write.
func (s *Session) fail(err error) {
	if s.markEnded(err) {
		abort(s.rw)
	}
}

// markEnded records err as why the session ended and wakes every waiter, if
// it hadn't ended.
func (s *Session) markEnded(err error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return false
	}
	s.err = err
	s.pending = nil
	close(s.done)
	s.broadcast()
	for _, st := range s.streams {
		st.signal()
	}
	s.keepalive.Stop()
	return true
}

// broadcast wakes every writer waiting for credit. s.mu is held.
func (s *Session) broadcast() { s.wake.signal() }

// OpenStream opens a stream the peer will accept.
func (s *Session) OpenStream(ctx context.Context) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The peer takes streams in order of their IDs, so a stream's ID is
	// chosen and its open written under one hold of wsem.
	select {
	case s.wsem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return nil, s.err
	}
	defer s.unlockW()
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return nil, err
	}
	if s.ownOpen >= MaxStreams || s.nextID > 1<<31 {
		s.mu.Unlock()
		return nil, ErrTooManyStreams
	}
	st := newStream(s, s.nextID)
	s.nextID += 2
	s.ownOpen++
	s.streams[st.id] = st
	s.mu.Unlock()
	if err := s.controlLocked(&msgControl{Kind: kindOpen, Stream: st.id}, false); err != nil {
		return nil, err
	}
	return st, nil
}

// AcceptStream waits for the peer's next stream.
func (s *Session) AcceptStream(ctx context.Context) (*Stream, error) {
	select {
	case st := <-s.accept:
		return st, nil
	default:
	}
	select {
	case st := <-s.accept:
		return st, nil
	case <-s.done:
		return nil, s.Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Session) lockW() { s.wsem <- struct{}{} }

func (s *Session) tryLockW() bool {
	select {
	case s.wsem <- struct{}{}:
		return true
	default:
		return false
	}
}

// unlockW writes the pending control frames and releases wsem. A frame
// queued as it releases is written by whoever holds it next, or here.
func (s *Session) unlockW() {
	for {
		s.mu.Lock()
		pending := s.pending
		s.pending = nil
		s.mu.Unlock()
		for i := range pending {
			if s.controlLocked(&pending[i], false) != nil {
				break
			}
		}
		<-s.wsem
		s.mu.Lock()
		more := len(s.pending) > 0
		s.mu.Unlock()
		if !more || !s.tryLockW() {
			return
		}
	}
}

// writeControl writes m, waiting for the byte stream.
func (s *Session) writeControl(m *msgControl) error {
	s.lockW()
	defer s.unlockW()
	return s.controlLocked(m, false)
}

// queueControl writes m now if the byte stream is free, and otherwise leaves
// it to whoever holds it, so the caller never waits on a peer that doesn't
// read.
func (s *Session) queueControl(m msgControl) error {
	if s.tryLockW() {
		err := s.controlLocked(&m, false)
		s.unlockW()
		return err
	}
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return nil
	}
	if len(s.pending) >= maxPending {
		s.mu.Unlock()
		return fmt.Errorf("%w: the peer sends but doesn't read", errProtocol)
	}
	s.pending = append(s.pending, m)
	s.mu.Unlock()
	if s.tryLockW() {
		s.unlockW()
	}
	return nil
}

// controlLocked writes m; a close goes out after the session has ended.
// wsem is held.
func (s *Session) controlLocked(m *msgControl, closing bool) error {
	s.ctl.Reset()
	if err := m.EncodeMsg(s.enc); err != nil {
		return err
	}
	if err := s.enc.Flush(); err != nil {
		return err
	}
	s.plain = append(append(s.plain[:0], frameControl), s.ctl.Bytes()...)
	return s.writeLocked(closing)
}

func (s *Session) writeData(id uint32, p []byte) error {
	s.lockW()
	defer s.unlockW()
	s.plain = binary.BigEndian.AppendUint32(append(s.plain[:0], frameData), id)
	s.plain = append(s.plain, p...)
	return s.writeLocked(false)
}

// writeLocked seals s.plain and writes it after its length. wsem is held.
func (s *Session) writeLocked(closing bool) error {
	if !closing {
		select {
		case <-s.done:
			return s.Err()
		default:
		}
	}
	rec, err := s.t.Seal(s.rec[:2], s.plain)
	if err != nil {
		s.fail(err)
		return err
	}
	binary.BigEndian.PutUint16(rec, uint16(len(rec)-2))
	s.lastWrite.Store(time.Now().UnixNano())
	if _, err := s.rw.Write(rec); err != nil {
		s.fail(err)
		return err
	}
	s.rec = rec[:2]
	return nil
}

// ping writes a keepalive when the session has written nothing for
// keepAlive.
func (s *Session) ping() {
	select {
	case <-s.done:
		return
	default:
	}
	idle := time.Since(time.Unix(0, s.lastWrite.Load()))
	if idle >= keepAlive {
		if err := s.queueControl(msgControl{Kind: kindPing}); err != nil {
			s.closeWith(CodeProtocol, err.Error(), err)
			return
		}
		idle = 0
	}
	// Under s.mu, so a session that ends meanwhile isn't kept alive.
	s.mu.Lock()
	if s.err == nil {
		s.keepalive.Reset(keepAlive - idle)
	}
	s.mu.Unlock()
}

func (s *Session) readLoop(buf []byte) {
	var br bytes.Reader
	dec := msgp.NewReaderSize(&br, 512)
	dec.SetMaxRecursionDepth(2)
	dec.SetMaxStringLength(MaxReason)
	for {
		var rec []byte
		var err error
		rec, buf, err = readRecord(s.rw, buf)
		if err == nil {
			rec, err = s.t.Open(rec[:0], rec)
		}
		if err == nil {
			err = s.dispatch(rec, &br, dec)
		}
		if err != nil {
			if errors.Is(err, errProtocol) {
				reason := err.Error()
				if len(reason) > MaxReason {
					reason = reason[:MaxReason]
				}
				s.closeWith(CodeProtocol, reason, err)
			} else {
				s.end(err)
			}
			return
		}
	}
}

// readRecord reads one length-prefixed record into buf, growing buf on demand
// up to noise.MaxMessage (the uint16 wire bound).
func readRecord(r io.Reader, buf []byte) ([]byte, []byte, error) {
	if cap(buf) < 2 {
		buf = make([]byte, 2)
	}
	hdr := buf[:2]
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, buf, err
	}
	size := int(binary.BigEndian.Uint16(hdr))
	if cap(buf) < size {
		buf = make([]byte, size)
	}
	rec := buf[:size]
	if _, err := io.ReadFull(r, rec); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, buf, err
	}
	return rec, buf, nil
}

// writeRecord writes msg after its length.
func writeRecord(w io.Writer, msg []byte) error {
	b := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(b, uint16(len(msg)))
	copy(b[2:], msg)
	_, err := w.Write(b)
	return err
}

func (s *Session) dispatch(frame []byte, br *bytes.Reader, dec *msgp.Reader) error {
	if len(frame) == 0 {
		return errProtocol
	}
	switch frame[0] {
	case frameData:
		if len(frame) < 6 {
			return errProtocol
		}
		return s.receive(binary.BigEndian.Uint32(frame[1:5]), frame[5:])
	case frameControl:
		br.Reset(frame[1:])
		dec.Reset(br)
		var m msgControl
		if err := m.DecodeMsg(dec); err != nil {
			return fmt.Errorf("%w: %w", errProtocol, err)
		}
		return s.control(&m)
	}
	return errProtocol
}

// peerOwns reports whether id is one the peer opens.
func (s *Session) peerOwns(id uint32) bool { return (id%2 == 1) != s.client }

// lookup is the stream id names, nil for one that has ended, or an error for
// one that was never opened. s.mu is held.
func (s *Session) lookup(id uint32) (*Stream, error) {
	if st := s.streams[id]; st != nil {
		return st, nil
	}
	if id == 0 || (s.peerOwns(id) && id > s.lastPeerID) || (!s.peerOwns(id) && id >= s.nextID) {
		return nil, errProtocol
	}
	return nil, nil
}

func (s *Session) receive(id uint32, p []byte) error {
	var credit int64
	s.mu.Lock()
	n := int64(len(p))
	s.recvTotal += n
	if s.recvTotal > s.recvLimit {
		s.mu.Unlock()
		return fmt.Errorf("%w: past the session's window", errProtocol)
	}
	st, err := s.lookup(id)
	switch {
	case err != nil:
		s.mu.Unlock()
		return err
	case st == nil || st.stopped || st.resetErr != nil:
		// Nobody will read it: the session's credit comes back at once.
		credit = s.consumed(n)
	default:
		if st.finRecv {
			s.mu.Unlock()
			return fmt.Errorf("%w: data after fin", errProtocol)
		}
		st.recvTotal += n
		if st.recvTotal > st.recvLimit {
			s.mu.Unlock()
			return fmt.Errorf("%w: past the stream's window", errProtocol)
		}
		// What was read is dropped before the buffer grows, so it holds
		// at most a window and a frame.
		if st.off > 0 && st.off >= len(st.buf)/2 {
			st.buf = st.buf[:copy(st.buf, st.buf[st.off:])]
			st.off = 0
		}
		st.buf = append(st.buf, p...)
		st.signal()
	}
	s.mu.Unlock()
	if credit > 0 {
		return s.queueControl(msgControl{Kind: kindCredit, Credit: uint32(credit)})
	}
	return nil
}

// consumed counts n bytes the session no longer holds, and returns the
// credit to grant the peer, if it is time to. s.mu is held.
func (s *Session) consumed(n int64) int64 {
	s.recvUnack += n
	if s.recvUnack < SessionWindow/4 {
		return 0
	}
	c := s.recvUnack
	s.recvUnack = 0
	s.recvLimit += c
	return c
}

func (s *Session) control(m *msgControl) error {
	switch m.Kind {
	case kindClose:
		s.end(&Error{Code: m.Code, Reason: m.Reason, Remote: true})
		return io.EOF
	case kindPing:
		return nil
	case kindOpen, kindCredit, kindFin, kindReset, kindStop:
	default:
		return fmt.Errorf("%w: unknown control", errProtocol)
	}
	s.mu.Lock()
	if m.Kind == kindOpen {
		err := s.opened(m.Stream)
		s.mu.Unlock()
		if errors.Is(err, errRefused) {
			if err := s.queueControl(msgControl{Kind: kindStop, Stream: m.Stream, Code: CodeRefused}); err != nil {
				return err
			}
			return s.queueControl(msgControl{Kind: kindReset, Stream: m.Stream, Code: CodeRefused})
		}
		return err
	}
	if m.Kind == kindCredit && m.Stream == 0 {
		s.sendCredit += int64(m.Credit)
		s.broadcast()
		excess := s.sendCredit > SessionWindow*4
		s.mu.Unlock()
		if excess {
			return fmt.Errorf("%w: credit past any window", errProtocol)
		}
		return nil
	}
	st, err := s.lookup(m.Stream)
	if err != nil || st == nil {
		s.mu.Unlock()
		return err
	}
	var credit int64
	switch m.Kind {
	case kindCredit:
		st.sendCredit += int64(m.Credit)
		if st.sendCredit > StreamWindow*4 {
			err = fmt.Errorf("%w: credit past any window", errProtocol)
		}
		s.broadcast()
	case kindFin:
		st.finRecv = true
		st.signal()
	case kindReset:
		st.resetErr = &StreamError{Code: m.Code, Remote: true}
		credit = s.consumed(int64(len(st.buf) - st.off))
		st.buf, st.off = nil, 0
		st.signal()
	case kindStop:
		if st.writeErr == nil {
			st.writeErr = &StreamError{Code: m.Code, Remote: true, Stopped: true}
		}
		s.broadcast()
	}
	if err == nil {
		s.forget(st)
	}
	s.mu.Unlock()
	if credit > 0 && err == nil {
		return s.queueControl(msgControl{Kind: kindCredit, Credit: uint32(credit)})
	}
	return err
}

var errRefused = errors.New("refused")

// opened takes the peer's new stream id. s.mu is held.
func (s *Session) opened(id uint32) error {
	if !s.peerOwns(id) || id <= s.lastPeerID {
		return fmt.Errorf("%w: stream %d opened out of order", errProtocol, id)
	}
	s.lastPeerID = id
	peerOpen := 0
	for sid := range s.streams {
		if s.peerOwns(sid) {
			peerOpen++
		}
	}
	if peerOpen >= MaxStreams {
		return errRefused
	}
	st := newStream(s, id)
	select {
	case s.accept <- st:
		s.streams[id] = st
		return nil
	default:
		return errRefused
	}
}

// forget drops st once neither side will send on it again. s.mu is held.
func (s *Session) forget(st *Stream) {
	writeDone := st.finSent || st.resetSent || st.writeErr != nil
	readDone := st.stopped || st.resetErr != nil || (st.finRecv && st.off == len(st.buf))
	if !writeDone || !readDone || s.streams[st.id] != st {
		return
	}
	delete(s.streams, st.id)
	if !s.peerOwns(st.id) {
		s.ownOpen--
	}
}
