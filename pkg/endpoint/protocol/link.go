// Package protocol implements the authenticated relay-to-endpoint link.
package protocol

import (
	"bufio"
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

const ALPN = "web-derp/1"

// Framing modes negotiated on the relay-to-endpoint link.
const (
	ModeStream   = "stream"
	ModeDatagram = "datagram"
)

const (
	wireStream   byte = 0
	wireDatagram byte = 1

	verbHello     = "hello"
	verbChallenge = "challenge"
	verbProof     = "proof"
	verbAdmitted  = "admitted"
	verbDetails   = "details"
	verbStored    = "stored"
)

type Link struct {
	conn       *quic.Conn
	stream     *quic.Stream
	reader     *bufio.Reader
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

func newLink(c *quic.Conn, s *quic.Stream, mode string) *Link {
	l := &Link{conn: c, stream: s, mode: mode}
	if mode == ModeStream {
		l.reader = bufio.NewReaderSize(s, 32*1024)
	}
	return l
}

// RouteID returns the DNS label an endpoint can claim with this key.
func RouteID(key ed25519.PublicKey) string {
	digest := sha256.Sum256(key)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:]))
}

func writeRecord(w io.Writer, b []byte) error {
	if len(b) > 65535 {
		return errors.New("oversize record")
	}
	record := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(record, uint16(len(b)))
	copy(record[2:], b)
	_, err := w.Write(record)
	return err
}

func readRecord(r io.Reader, max int) ([]byte, error) {
	return readRecordInto(r, max, nil)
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

// Control messages are bounded MessagePack tuples. Only packet transport uses
// raw bytes: UDP already supplies the packet boundary in datagram mode, while
// a stream needs a length to preserve it. Four bytes identify the return path.
func control(w io.Writer, verb string, b []byte) error {
	m := msgp.AppendArrayHeader(nil, 2)
	m = msgp.AppendString(m, verb)
	return writeRecord(w, msgp.AppendBytes(m, b))
}

func response(r io.Reader, verb string) ([]byte, error) {
	b, err := readRecord(r, 512)
	if err != nil {
		return nil, err
	}
	count, b, err := msgp.ReadArrayHeaderBytes(b)
	if err != nil || count != 2 {
		return nil, errors.New("invalid control message")
	}
	v, b, err := msgp.ReadStringBytes(b)
	if err != nil || v != verb {
		return nil, fmt.Errorf("expected %s", verb)
	}
	payload, left, err := msgp.ReadBytesBytes(b, nil)
	if err != nil || len(left) != 0 {
		return nil, errors.New("invalid control payload")
	}
	return payload, nil
}

func challenge(c *quic.Conn, nonce []byte, mode string) ([]byte, error) {
	state := c.ConnectionState().TLS
	return state.ExportKeyingMaterial("EXPORTER-web-derp-admission-"+mode, nonce, 32)
}

func handshakeDeadline(ctx context.Context) time.Time {
	d := time.Now().Add(10 * time.Second)
	if cd, ok := ctx.Deadline(); ok && cd.Before(d) {
		return cd
	}
	return d
}

func Prove(ctx context.Context, c *quic.Conn, mode string, signer crypto.Signer, key ed25519.PublicKey) (*Link, error) {
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.SetDeadline(time.Now()) })
	defer stop()
	if err = control(s, verbHello, append([]byte{wireMode(mode)}, key...)); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	nonce, err := response(s, verbChallenge)
	if err != nil || len(nonce) != 32 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("missing admission challenge")
	}
	transcript, err := challenge(c, nonce, mode)
	if err != nil {
		return nil, err
	}
	proof, err := signer.Sign(rand.Reader, transcript, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	if err = control(s, verbProof, proof); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if _, err = response(s, verbAdmitted); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err := s.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return newLink(c, s, mode), nil
}

func Admit(ctx context.Context, c *quic.Conn) (*Link, string, error) {
	s, err := c.AcceptStream(ctx)
	if err != nil {
		return nil, "", err
	}
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return nil, "", err
	}
	hello, err := response(s, verbHello)
	if err != nil || len(hello) != 33 || (hello[0] != wireStream && hello[0] != wireDatagram) {
		return nil, "", errors.New("invalid hello")
	}
	mode := ModeStream
	if hello[0] == wireDatagram {
		if !c.ConnectionState().SupportsDatagrams.Remote {
			return nil, "", errors.New("peer does not support datagrams")
		}
		mode = ModeDatagram
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, "", err
	}
	if err = control(s, verbChallenge, nonce[:]); err != nil {
		return nil, "", err
	}
	sig, err := response(s, verbProof)
	if err != nil {
		return nil, "", err
	}
	transcript, err := challenge(c, nonce[:], mode)
	if err != nil {
		return nil, "", err
	}
	if !ed25519.Verify(hello[1:], transcript, sig) {
		return nil, "", errors.New("invalid endpoint signature")
	}
	return newLink(c, s, mode), RouteID(hello[1:]), nil
}

func wireMode(mode string) byte {
	if mode == ModeDatagram {
		return wireDatagram
	}
	return wireStream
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
// its capacity is sufficient. The returned slice may alias dst.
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
	if err := control(l.stream, verbAdmitted, nil); err != nil {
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
	start := time.Now()
	if err := control(s, verbHello, append([]byte{wireStream}, key...)); err != nil {
		return 0, err
	}
	if nonce, err := response(s, verbChallenge); err != nil || len(nonce) != 32 {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, errors.New("missing admission challenge")
	}
	return time.Since(start), nil
}

// Conn is the link's QUIC connection.
func (l *Link) Conn() *quic.Conn { return l.conn }

// Publish replaces the details the relay serves for this link's route, on a
// stream of its own, and waits for the relay to store them.
func (l *Link) Publish(ctx context.Context, details []byte) error {
	if len(details) == 0 || len(details) > MaxDetails {
		return fmt.Errorf("details must hold 1 to %d bytes", MaxDetails)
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
	if err := control(s, verbDetails, details); err != nil {
		return err
	}
	_ = s.Close()
	if _, err := response(s, verbStored); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}

// AcceptDetails waits for an endpoint's next published details and
// acknowledges them once store has kept them.
func AcceptDetails(ctx context.Context, c *quic.Conn, store func([]byte)) error {
	s, err := c.AcceptStream(ctx)
	if err != nil {
		return err
	}
	defer s.CancelRead(0)
	if err := s.SetDeadline(handshakeDeadline(ctx)); err != nil {
		return err
	}
	b, err := readRecord(s, MaxDetails+16)
	if err != nil {
		return err
	}
	count, b, err := msgp.ReadArrayHeaderBytes(b)
	if err != nil || count != 2 {
		return errors.New("invalid details message")
	}
	v, b, err := msgp.ReadStringBytes(b)
	if err != nil || v != verbDetails {
		return errors.New("expected details")
	}
	details, left, err := msgp.ReadBytesBytes(b, nil)
	if err != nil || len(left) != 0 || len(details) == 0 || len(details) > MaxDetails {
		return errors.New("invalid details payload")
	}
	store(details)
	if err := control(s, verbStored, nil); err != nil {
		return err
	}
	return s.Close()
}
