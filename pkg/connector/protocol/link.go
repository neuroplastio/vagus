// Package protocol implements the authenticated relay-to-connector link.
package protocol

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/tinylib/msgp/msgp"
	"neuroplast.io/vagus/pkg/pin"
)

const (
	ALPN         = "vagus/1"
	ModeStream   = "stream"
	ModeDatagram = "datagram"
)

var ErrStatementRefused = errors.New("the relay refused the statement")

// maxAddress bounds an address on the wire, "[IPv6%zone]:port" included,
// and the hello's mode.
const maxAddress = 64

// Hello is what a connector asks of the relay as it proves its key.
type Hello struct {
	// Mode is ModeStream or ModeDatagram.
	Mode string
	// Sessions lets the relay open sessions to the connector.
	Sessions bool
	// Observe asks the relay for the address it sees the connector at, in
	// the challenge, and again whenever it changes.
	Observe bool
}

// Observed is the address c's peer sees it at, for a relay to tell a
// connector: the unmapped form of the remote UDP address.
func observed(c *quic.Conn) string {
	if a, ok := c.RemoteAddr().(*net.UDPAddr); ok {
		ap := a.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	return ""
}

func parseAddress(s string) netip.AddrPort {
	a, err := netip.ParseAddrPort(s)
	if err != nil || !a.Addr().IsValid() || a.Port() == 0 {
		return netip.AddrPort{}
	}
	return a
}

type Link struct {
	sessions   bool
	observe    bool
	address    netip.AddrPort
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

type packetReader interface {
	io.Reader
	io.ByteReader
}

func newLink(c *quic.Conn, s *quic.Stream, mode string, r *msgp.Reader) *Link {
	l := &Link{conn: c, stream: s, mode: mode}
	if mode == ModeStream {
		l.reader = r.R
	} else {
		putReader(r)
	}
	return l
}

var (
	readers = sync.Pool{New: func() any { return msgp.NewReaderSize(nil, 32*1024) }}
	writers = sync.Pool{New: func() any { return msgp.NewWriterSize(nil, 512) }}
)

func getReader(s io.Reader) *msgp.Reader {
	r := readers.Get().(*msgp.Reader)
	r.Reset(s)
	r.SetMaxRecursionDepth(2)
	r.SetMaxStringLength(maxAddress)
	return r
}

func putReader(r *msgp.Reader) {
	r.Reset(nil)
	readers.Put(r)
}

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

func RouteID(key ed25519.PublicKey) string { return pin.RouteID(key) }

func readRecordInto(r io.Reader, maxSize int, dst []byte) ([]byte, error) {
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
	if n > maxSize {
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

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Prove admits a connector over c: it says hello, signs the challenge with
// signer, an Ed25519 key, and waits for the relay to admit it.
func Prove(ctx context.Context, c *quic.Conn, signer crypto.Signer, h Hello) (*Link, error) {
	if h.Mode != ModeStream && h.Mode != ModeDatagram {
		return nil, fmt.Errorf("unknown framing %q", h.Mode)
	}
	key, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("identity key must be Ed25519")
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
	if err := send(s, &msgHello{Mode: h.Mode, Key: key, Sessions: h.Sessions, Observe: h.Observe}); err != nil {
		return nil, ctxErr(ctx, err)
	}
	var ch msgChallenge
	if err := ch.DecodeMsg(r); err != nil || len(ch.Nonce) != 32 {
		return nil, ctxErr(ctx, errors.New("missing admission challenge"))
	}
	transcript, err := challenge(c, ch.Nonce, h.Mode)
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
	var admitted msgAdmitted
	if err := admitted.DecodeMsg(r); err != nil {
		return nil, ctxErr(ctx, err)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err := s.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	held = true
	l := newLink(c, s, h.Mode, r)
	l.sessions = h.Sessions
	l.observe = h.Observe
	if h.Observe {
		l.address = parseAddress(ch.Address)
	}
	return l, nil
}

// Admit takes a connector's hello and checks its proof of the route key. Once
// the hello is read, the route ID it returns is the hello's claim, with an
// error too, so a refusal can say whose it was.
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
	id := RouteID(hello.Key)
	if hello.Mode == ModeDatagram && !c.ConnectionState().SupportsDatagrams.Remote {
		return nil, id, errors.New("peer does not support datagrams")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, id, err
	}
	ch := msgChallenge{Nonce: nonce[:]}
	if hello.Observe {
		ch.Address = observed(c)
	}
	if err := send(s, &ch); err != nil {
		return nil, id, err
	}
	var proof msgProof
	if err := proof.DecodeMsg(r); err != nil {
		return nil, id, fmt.Errorf("invalid proof: %w", err)
	}
	transcript, err := challenge(c, nonce[:], hello.Mode)
	if err != nil {
		return nil, id, err
	}
	if !ed25519.Verify(hello.Key, transcript, proof.Signature) {
		return nil, id, errors.New("invalid connector signature")
	}
	held = true
	l := newLink(c, s, hello.Mode, r)
	l.sessions = hello.Sessions
	l.observe = hello.Observe
	return l, id, nil
}

func (l *Link) Sessions() bool { return l.sessions }

// Observes says whether the connector asked for the address the relay sees
// it at.
func (l *Link) Observes() bool { return l.observe }

// Address is the connector's address as the relay saw it at admission: zero
// unless the connector asked and the relay answered.
func (l *Link) Address() netip.AddrPort { return l.address }

func OpenSession(ctx context.Context, c *quic.Conn, origin string) (*quic.Stream, error) {
	if len(origin) > MaxOrigin {
		return nil, errors.New("origin too long")
	}
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	_ = s.SetWriteDeadline(handshakeDeadline(ctx))
	stop := context.AfterFunc(ctx, func() { _ = s.SetWriteDeadline(time.Now()) })
	err = send(s, &msgOpened{Origin: origin})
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

// SendObserved tells a connector that asked the address the relay now sees
// it at.
func SendObserved(ctx context.Context, c *quic.Conn) error {
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	defer s.CancelRead(0)
	if err := s.SetWriteDeadline(handshakeDeadline(ctx)); err != nil {
		return err
	}
	if err := send(s, &msgOpened{Observed: observed(c)}); err != nil {
		s.CancelWrite(0)
		return err
	}
	return s.Close()
}

// Opened is a stream the relay opened: a session, or the connector's new
// address.
type Opened struct {
	// Stream and Reader carry a session from Origin; nil for an address.
	Stream *quic.Stream
	Reader io.Reader
	Origin string
	// Observed is the connector's address as the relay now sees it.
	Observed netip.AddrPort
}

// Accept takes the next stream the relay opens.
func Accept(ctx context.Context, c *quic.Conn) (Opened, error) {
	s, err := c.AcceptStream(ctx)
	if err != nil {
		return Opened{}, err
	}
	if err := s.SetReadDeadline(handshakeDeadline(ctx)); err != nil {
		return Opened{}, err
	}
	r := msgp.NewReaderSize(s, 4096)
	r.SetMaxRecursionDepth(2)
	r.SetMaxStringLength(MaxOrigin)
	var m msgOpened
	if err := m.DecodeMsg(r); err != nil {
		s.CancelRead(CodeBadSession)
		s.CancelWrite(CodeBadSession)
		return Opened{}, errors.New("invalid stream header")
	}
	if m.Origin == "" && m.Observed != "" {
		s.CancelRead(0)
		s.CancelWrite(0)
		if a := parseAddress(m.Observed); a.IsValid() {
			return Opened{Observed: a}, nil
		}
		return Opened{}, errors.New("invalid address")
	}
	if err := s.SetReadDeadline(time.Time{}); err != nil {
		return Opened{}, err
	}
	return Opened{Stream: s, Reader: r.R, Origin: m.Origin}, nil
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
			if large, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
				l.oversize.Do(func() {
					slog.Warn("packet exceeds held datagram capacity", "packet_bytes", len(p), "capacity", large.MaxDatagramPayloadSize)
				})
			}
		}
		return err
	}
	if len(p) > math.MaxUint16-4 {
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

func (l *Link) ReceiveInto(ctx context.Context, dst []byte) (uint32, []byte, error) {
	var b []byte
	var err error
	if l.mode == ModeDatagram {
		b, err = l.conn.ReceiveDatagram(ctx)
	} else {
		b, err = readRecordInto(l.reader, math.MaxUint16, dst)
	}
	if err != nil {
		return 0, nil, err
	}
	if len(b) < 5 {
		return 0, nil, errors.New("short packet envelope")
	}
	return binary.BigEndian.Uint32(b), b[4:], nil
}

func (l *Link) Confirm() error {
	if err := send(l.stream, &msgAdmitted{}); err != nil {
		return err
	}
	return l.stream.SetDeadline(time.Time{})
}

func (l *Link) Close() error { return l.conn.CloseWithError(0, "") }

// Ping says hello under a throwaway key and times the challenge. It returns
// the address the relay sees c at, zero from a relay that predates it. The
// caller closes c with CodeProbe.
func Ping(ctx context.Context, c *quic.Conn) (time.Duration, netip.AddrPort, error) {
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	defer s.CancelRead(0)
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return 0, netip.AddrPort{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.SetDeadline(time.Now()) })
	defer stop()
	r := getReader(s)
	defer putReader(r)
	start := time.Now()
	if err := send(s, &msgHello{Mode: ModeStream, Key: key, Observe: true}); err != nil {
		return 0, netip.AddrPort{}, ctxErr(ctx, err)
	}
	var ch msgChallenge
	if err := ch.DecodeMsg(r); err != nil || len(ch.Nonce) != 32 {
		return 0, netip.AddrPort{}, ctxErr(ctx, errors.New("missing admission challenge"))
	}
	return time.Since(start), parseAddress(ch.Address), nil
}

func (l *Link) Conn() *quic.Conn { return l.conn }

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
		if refused, ok := errors.AsType[*quic.StreamError](err); ok && refused.Remote && refused.ErrorCode == CodeBadStatement {
			return ErrStatementRefused
		}
		return ctxErr(ctx, err)
	}
	return nil
}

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
