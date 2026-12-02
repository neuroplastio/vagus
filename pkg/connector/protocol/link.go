// Package protocol implements the authenticated relay-to-connector link.
package protocol

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/tinylib/msgp/msgp"
)

const ALPN = "vagus/1"

// Framing modes negotiated on the relay-to-connector link.
const (
	ModeStream   = "stream"
	ModeDatagram = "datagram"
)

type Link struct {
	sessions   bool
	conn       *quic.Conn
	stream     *quic.Stream
	reader     packetReader
	mode       string
	mu         sync.Mutex
	writeBuf   []byte
	writeUntil time.Time
	oversize   sync.Once
}

var datagramBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 1600)
		return &b
	},
}

// packetReader is a stream-mode link's buffered reader: the one that decoded
// its admission, so a packet read ahead with the last control message stays.
type packetReader interface {
	io.Reader
	io.ByteReader
}

// newLink takes r from the admission. A stream-mode link reads its packets
// through r until the connection ends, so r never goes back to the pool.
func newLink(c *quic.Conn, s *quic.Stream, mode string, r *msgp.Reader) *Link {
	l := &Link{conn: c, stream: s, mode: mode}
	if mode == ModeStream {
		l.reader = r.R
	} else {
		putReader(r)
	}
	return l
}

// The pools behind every control stream. A reader's buffer is a stream-mode
// link's packet buffer, so it is sized for packets.
var (
	readers = sync.Pool{New: func() any { return msgp.NewReaderSize(nil, 32*1024) }}
	writers = sync.Pool{New: func() any { return msgp.NewWriterSize(nil, 512) }}
)

func getReader(s io.Reader) *msgp.Reader {
	r := readers.Get().(*msgp.Reader)
	r.Reset(s)
	// Every message is one flat map. Its longest string is a field name,
	// "signature", and msgp holds map keys to the same limit as values.
	r.SetMaxRecursionDepth(2)
	r.SetMaxStringLength(16)
	return r
}

func putReader(r *msgp.Reader) {
	r.Reset(nil)
	readers.Put(r)
}

// send writes m to s and flushes it.
func send(s io.Writer, m msgp.Encodable) error {
	w := writers.Get().(*msgp.Writer)
	w.Reset(s)
	err := m.EncodeMsg(w)
	if err == nil {
		err = w.Flush()
	}
	w.Reset(nil)
	writers.Put(w)
	return err
}

// RouteID returns the DNS label a connector claims with this key.
func RouteID(key ed25519.PublicKey) string {
	digest := sha256.Sum256(key)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:]))
}

func readRecordInto(r io.Reader, max int, dst []byte) ([]byte, error) {
	var n int
	if br, ok := r.(io.ByteReader); ok {
		hi, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		lo, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		n = int(hi)<<8 | int(lo)
	} else {
		var length [2]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return nil, err
		}
		n = int(binary.BigEndian.Uint16(length[:]))
	}
	if n > max {
		return nil, errors.New("oversize record")
	}
	if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	_, err := io.ReadFull(r, dst)
	return dst, err
}

// Packets travel as raw bytes, not msgpack: UDP supplies a packet's boundary
// in datagram mode, and a stream needs only a length to keep it. Four bytes
// name the return path.

func challenge(c *quic.Conn, nonce []byte, mode string) ([]byte, error) {
	state := c.ConnectionState().TLS
	return state.ExportKeyingMaterial("EXPORTER-vagus-admission-"+mode, nonce, 32)
}

func handshakeDeadline(ctx context.Context) time.Time {
	d := time.Now().Add(10 * time.Second)
	if cd, ok := ctx.Deadline(); ok && cd.Before(d) {
		return cd
	}
	return d
}

// ctxErr is ctx's error once ctx has ended, which the stream's deadline turned
// into err, and err otherwise.
func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Prove claims key's route on c. With sessions, the connector accepts the
// streams the relay opens for browsers' sessions (AcceptSession).
func Prove(ctx context.Context, c *quic.Conn, mode string, signer crypto.Signer, key ed25519.PublicKey, sessions bool) (*Link, error) {
	if mode != ModeStream && mode != ModeDatagram {
		return nil, fmt.Errorf("unknown framing %q", mode)
	}
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.SetDeadline(time.Now()) })
	defer stop()
	r := getReader(s)
	held := false
	defer func() {
		if !held {
			putReader(r)
		}
	}()
	if err := send(s, &msgHello{Mode: mode, Key: key, Sessions: sessions}); err != nil {
		return nil, ctxErr(ctx, err)
	}
	var ch msgChallenge
	if err := ch.DecodeMsg(r); err != nil || len(ch.Nonce) != 32 {
		return nil, ctxErr(ctx, errors.New("missing admission challenge"))
	}
	transcript, err := challenge(c, ch.Nonce, mode)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, transcript, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	if err := send(s, &msgProof{Signature: sig}); err != nil {
		return nil, ctxErr(ctx, err)
	}
	var ok msgAdmitted
	if err := ok.DecodeMsg(r); err != nil {
		return nil, ctxErr(ctx, err)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err := s.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	held = true
	l := newLink(c, s, mode, r)
	l.sessions = sessions
	return l, nil
}

func Admit(ctx context.Context, c *quic.Conn) (*Link, string, error) {
	s, err := c.AcceptStream(ctx)
	if err != nil {
		return nil, "", err
	}
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return nil, "", err
	}
	r := getReader(s)
	held := false
	defer func() {
		if !held {
			putReader(r)
		}
	}()
	var hello msgHello
	if err := hello.DecodeMsg(r); err != nil || len(hello.Key) != ed25519.PublicKeySize || (hello.Mode != ModeStream && hello.Mode != ModeDatagram) {
		return nil, "", errors.New("invalid hello")
	}
	if hello.Mode == ModeDatagram && !c.ConnectionState().SupportsDatagrams.Remote {
		return nil, "", errors.New("peer does not support datagrams")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, "", err
	}
	if err := send(s, &msgChallenge{Nonce: nonce[:]}); err != nil {
		return nil, "", err
	}
	var proof msgProof
	if err := proof.DecodeMsg(r); err != nil {
		return nil, "", errors.New("invalid proof")
	}
	transcript, err := challenge(c, nonce[:], hello.Mode)
	if err != nil {
		return nil, "", err
	}
	if !ed25519.Verify(hello.Key, transcript, proof.Signature) {
		return nil, "", errors.New("invalid connector signature")
	}
	held = true
	l := newLink(c, s, hello.Mode, r)
	l.sessions = hello.Sessions
	return l, RouteID(hello.Key), nil
}

// Sessions reports whether the connector accepts browsers' sessions.
func (l *Link) Sessions() bool { return l.sessions }

// OpenSession opens a stream to the connector on c for a browser's session
// and writes the Origin the browser sent; the caller then carries the
// session's bytes both ways, unread.
func OpenSession(ctx context.Context, c *quic.Conn, origin string) (*quic.Stream, error) {
	if len(origin) > MaxOrigin {
		return nil, errors.New("origin too long")
	}
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	// A connector that stops reading must not hold the relay past ctx.
	_ = s.SetWriteDeadline(handshakeDeadline(ctx))
	stop := context.AfterFunc(ctx, func() { _ = s.SetWriteDeadline(time.Now()) })
	err = send(s, &msgSession{Origin: origin})
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		s.CancelRead(0)
		s.CancelWrite(0)
		return nil, ctxErr(ctx, err)
	}
	_ = s.SetWriteDeadline(time.Time{})
	return s, nil
}

// AcceptSession waits for the relay's next session stream on c, and returns
// it with the Origin the relay reported and the reader of the session's
// bytes, which goes on from the stream past that header.
func AcceptSession(ctx context.Context, c *quic.Conn) (*quic.Stream, io.Reader, string, error) {
	s, err := c.AcceptStream(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	if err := s.SetReadDeadline(handshakeDeadline(ctx)); err != nil {
		return nil, nil, "", err
	}
	// The reader reads the session's bytes for as long as it lasts, so it
	// is the session's own, not the pool's.
	r := msgp.NewReaderSize(s, 4096)
	r.SetMaxRecursionDepth(2)
	r.SetMaxStringLength(MaxOrigin)
	var m msgSession
	if err := m.DecodeMsg(r); err != nil {
		s.CancelRead(CodeBadSession)
		s.CancelWrite(CodeBadSession)
		return nil, nil, "", errors.New("invalid session header")
	}
	if err := s.SetReadDeadline(time.Time{}); err != nil {
		return nil, nil, "", err
	}
	return s, r.R, m.Origin, nil
}

func (l *Link) Send(id uint32, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if l.mode == ModeDatagram {
		total := 4 + len(p)
		var buf []byte
		var pooled *[]byte
		if total <= 1600 {
			pooled = datagramBufPool.Get().(*[]byte)
			buf = (*pooled)[:total]
		} else {
			buf = make([]byte, total)
		}
		binary.BigEndian.PutUint32(buf, id)
		copy(buf[4:], p)
		err := l.conn.SendDatagram(buf)
		if pooled != nil {
			datagramBufPool.Put(pooled)
		}
		if err != nil {
			var large *quic.DatagramTooLargeError
			if errors.As(err, &large) {
				l.oversize.Do(func() {
					slog.Warn("packet exceeds held datagram capacity", "packet_bytes", len(p), "capacity", large.MaxDatagramPayloadSize)
				})
			}
		}
		return err
	}
	if len(p) > 65535-4 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); now.After(l.writeUntil) {
		if err := l.stream.SetWriteDeadline(now.Add(5 * time.Second)); err != nil {
			return err
		}
		l.writeUntil = now.Add(time.Second)
	}
	frameLen := 4 + len(p)
	total := 2 + frameLen
	if cap(l.writeBuf) < total {
		l.writeBuf = make([]byte, total)
	}
	buf := l.writeBuf[:total]
	binary.BigEndian.PutUint16(buf[0:2], uint16(frameLen))
	binary.BigEndian.PutUint32(buf[2:6], id)
	copy(buf[6:], p)
	_, err := l.stream.Write(buf)
	if err != nil {
		_ = l.conn.CloseWithError(1, "packet stream write failed")
	}
	return err
}

func (l *Link) Receive(ctx context.Context) (uint32, []byte, error) {
	return l.ReceiveInto(ctx, nil)
}

// ReceiveInto reads the next enveloped packet, reusing dst in stream mode when
// its capacity is sufficient. The returned slice may alias dst. In stream
// mode ctx is not consulted: a read ends when the link does.
func (l *Link) ReceiveInto(ctx context.Context, dst []byte) (uint32, []byte, error) {
	var b []byte
	var err error
	if l.mode == ModeDatagram {
		b, err = l.conn.ReceiveDatagram(ctx)
	} else {
		b, err = readRecordInto(l.reader, 65535, dst)
	}
	if err != nil {
		return 0, nil, err
	}
	if len(b) < 5 {
		return 0, nil, errors.New("short packet envelope")
	}
	return binary.BigEndian.Uint32(b), b[4:], nil
}

// Confirm completes admission after the relay reserves the route ID.
func (l *Link) Confirm() error {
	if err := send(l.stream, &msgAdmitted{}); err != nil {
		return err
	}
	return l.stream.SetDeadline(time.Time{})
}

func (l *Link) Close() error { return l.conn.CloseWithError(0, "") }

// Ping measures one round trip on c: a hello for a throwaway key, timed to
// the relay's challenge, which claims no route. The relay gives up on the
// admission once c closes. Waiting for the challenge also confirms the
// handshake before the caller closes c.
func Ping(ctx context.Context, c *quic.Conn) (time.Duration, error) {
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return 0, err
	}
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return 0, err
	}
	defer s.CancelRead(0)
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return 0, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.SetDeadline(time.Now()) })
	defer stop()
	r := getReader(s)
	defer putReader(r)
	start := time.Now()
	if err := send(s, &msgHello{Mode: ModeStream, Key: key}); err != nil {
		return 0, ctxErr(ctx, err)
	}
	var ch msgChallenge
	if err := ch.DecodeMsg(r); err != nil || len(ch.Nonce) != 32 {
		return 0, ctxErr(ctx, errors.New("missing admission challenge"))
	}
	return time.Since(start), nil
}

// Conn is the link's QUIC connection.
func (l *Link) Conn() *quic.Conn { return l.conn }

// ErrStatementRefused is Publish's error when the relay refuses the
// statement: one the route's key didn't sign.
var ErrStatementRefused = errors.New("the relay refused the statement")

// Publish replaces the statement the relay serves for this link's route, on
// a stream of its own, and waits for the relay to store it.
func (l *Link) Publish(ctx context.Context, statement []byte) error {
	if len(statement) == 0 || len(statement) > MaxStatement {
		return fmt.Errorf("a statement holds 1 to %d bytes", MaxStatement)
	}
	s, err := l.conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	defer s.CancelRead(0)
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.SetDeadline(time.Now()) })
	defer stop()
	if err := send(s, &msgStatement{Statement: statement}); err != nil {
		return ctxErr(ctx, err)
	}
	_ = s.Close()
	r := getReader(s)
	defer putReader(r)
	var stored msgStored
	if err := stored.DecodeMsg(r); err != nil {
		var refused *quic.StreamError
		if errors.As(err, &refused) && refused.Remote && refused.ErrorCode == CodeBadStatement {
			return ErrStatementRefused
		}
		return ctxErr(ctx, err)
	}
	return nil
}

// AcceptStatement waits for a connector's next published statement and
// acknowledges it once store has kept it; when store refuses it, so does the
// stream. store owns the slice.
func AcceptStatement(ctx context.Context, c *quic.Conn, store func([]byte) error) error {
	s, err := c.AcceptStream(ctx)
	if err != nil {
		return err
	}
	defer s.CancelRead(0)
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return err
	}
	r := getReader(s)
	defer putReader(r)
	var m msgStatement
	if err := m.DecodeMsg(r); err != nil || len(m.Statement) == 0 || len(m.Statement) > MaxStatement {
		s.CancelWrite(CodeBadStatement)
		return errors.New("invalid statement")
	}
	if err := store(m.Statement); err != nil {
		s.CancelWrite(CodeBadStatement)
		return err
	}
	if err := send(s, &msgStored{}); err != nil {
		return err
	}
	return s.Close()
}
