// Adapted from the plx QUIC forwarder (6941910d9) for standalone use.
package webderp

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

const protocol = "web-derp/1"

type link struct {
	conn     *quic.Conn
	stream   *quic.Stream
	mode     string
	mu       sync.Mutex
	oversize sync.Once
	outbound chan packet // relay side only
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
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(length[:]))
	if n > max {
		return nil, errors.New("oversize record")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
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

func prove(ctx context.Context, c *quic.Conn, mode string, signer crypto.Signer, key ed25519.PublicKey) (*link, error) {
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	s.SetDeadline(time.Now().Add(10 * time.Second))
	if err = control(s, "hello", append([]byte{wireMode(mode)}, key...)); err != nil {
		return nil, err
	}
	nonce, err := response(s, "challenge")
	if err != nil || len(nonce) != 32 {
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
	if err = control(s, "proof", proof); err != nil {
		return nil, err
	}
	if _, err = response(s, "admitted"); err != nil {
		return nil, err
	}
	s.SetDeadline(time.Time{})
	return &link{conn: c, stream: s, mode: mode}, nil
}

func admit(ctx context.Context, c *quic.Conn) (*link, string, error) {
	s, err := c.AcceptStream(ctx)
	if err != nil {
		return nil, "", err
	}
	s.SetDeadline(time.Now().Add(10 * time.Second))
	hello, err := response(s, "hello")
	if err != nil || len(hello) != 33 || hello[0] > 1 {
		return nil, "", errors.New("invalid hello")
	}
	mode := "stream"
	if hello[0] == 1 {
		mode = "datagram"
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, "", err
	}
	if err = control(s, "challenge", nonce[:]); err != nil {
		return nil, "", err
	}
	sig, err := response(s, "proof")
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
	return &link{conn: c, stream: s, mode: mode}, RouteID(hello[1:]), nil
}

func wireMode(mode string) byte {
	if mode == "datagram" {
		return 1
	}
	return 0
}

func (l *link) send(id uint32, p []byte) error {
	b := make([]byte, 4+len(p))
	binary.BigEndian.PutUint32(b, id)
	copy(b[4:], p)
	if l.mode == "datagram" {
		err := l.conn.SendDatagram(b)
		var large *quic.DatagramTooLargeError
		if errors.As(err, &large) {
			l.oversize.Do(func() {
				slog.Warn("packet exceeds held datagram capacity", "packet_bytes", len(p), "capacity", large.MaxDatagramPayloadSize)
			})
		}
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	err := writeRecord(l.stream, b)
	if err != nil {
		l.conn.CloseWithError(1, "packet stream write failed")
	}
	return err
}

func (l *link) receive(ctx context.Context) (uint32, []byte, error) {
	var b []byte
	var err error
	if l.mode == "datagram" {
		b, err = l.conn.ReceiveDatagram(ctx)
	} else {
		b, err = readRecord(l.stream, 65535)
	}
	if err != nil {
		return 0, nil, err
	}
	if len(b) < 5 {
		return 0, nil, errors.New("short packet envelope")
	}
	return binary.BigEndian.Uint32(b), b[4:], nil
}
