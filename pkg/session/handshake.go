package session

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/tinylib/msgp/msgp"
	"neuroplast.io/vagus/pkg/noise"
)

// prologue binds a session's handshake to its route, so a hello made for one
// route opens at no other.
func prologue(route string) []byte { return []byte("vagus session v1\x00" + route) }

var errPath = errors.New("session: a path starts with / and holds at most MaxPath bytes")

func validPath(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= MaxPath
}

// Dial runs the initiator's handshake on rw with the service of route, whose
// statement listed key, asking for path, and returns the session. When ctx
// ends before the handshake does, Dial aborts rw (see Aborter).
func Dial(ctx context.Context, rw io.ReadWriteCloser, route string, key *ecdh.PublicKey, path string) (*Session, error) {
	if !validPath(path) {
		return nil, errPath
	}
	stop := context.AfterFunc(ctx, func() { abort(rw) })
	defer stop()
	var hello bytes.Buffer
	if err := encode(&hello, &msgHello{Path: path}); err != nil {
		return nil, err
	}
	ini, msg, err := noise.Initiate(key, prologue(route), hello.Bytes())
	if err != nil {
		return nil, err
	}
	if err := writeRecord(rw, msg); err != nil {
		return nil, ctxErr(ctx, err)
	}
	buf := make([]byte, recordBufSize)
	reply, buf, err := readRecord(rw, buf)
	if err != nil {
		return nil, ctxErr(ctx, err)
	}
	payload, t, err := ini.Finish(reply)
	if err != nil {
		return nil, err
	}
	var welcome msgWelcome
	if err := decode(payload, &welcome); err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return newSessionWithBuf(rw, t, true, path, buf), nil
}

// Accept runs the responder's handshake on rw for route, with the service's
// current Noise static keys, and returns the session. When ctx ends before
// the handshake does, Accept aborts rw (see Aborter).
func Accept(ctx context.Context, rw io.ReadWriteCloser, route string, keys []*ecdh.PrivateKey) (*Session, error) {
	stop := context.AfterFunc(ctx, func() { abort(rw) })
	defer stop()
	buf := make([]byte, recordBufSize)
	msg, buf, err := readRecord(rw, buf)
	if err != nil {
		return nil, ctxErr(ctx, err)
	}
	res, payload, err := noise.Respond(keys, prologue(route), msg)
	if err != nil {
		return nil, err
	}
	var hello msgHello
	if err := decode(payload, &hello); err != nil {
		return nil, err
	}
	if !validPath(hello.Path) {
		return nil, errPath
	}
	var welcome bytes.Buffer
	if err := encode(&welcome, &msgWelcome{}); err != nil {
		return nil, err
	}
	reply, t, err := res.Reply(welcome.Bytes())
	if err != nil {
		return nil, err
	}
	if err := writeRecord(rw, reply); err != nil {
		return nil, ctxErr(ctx, err)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return newSessionWithBuf(rw, t, false, hello.Path, buf), nil
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

var (
	handshakeWriters = sync.Pool{New: func() any { return msgp.NewWriterSize(nil, 256) }}
	handshakeReaders = sync.Pool{New: func() any { return msgp.NewReaderSize(nil, 512) }}
)

// A handshake payload is sealed whole, so it is encoded whole; it runs once
// a session.
func encode(b *bytes.Buffer, m msgp.Encodable) error {
	w := handshakeWriters.Get().(*msgp.Writer)
	w.Reset(b)
	err := m.EncodeMsg(w)
	if err == nil {
		err = w.Flush()
	}
	w.Reset(nil)
	handshakeWriters.Put(w)
	return err
}

func decode(b []byte, m msgp.Decodable) error {
	var br bytes.Reader
	br.Reset(b)
	r := handshakeReaders.Get().(*msgp.Reader)
	r.Reset(&br)
	r.SetMaxRecursionDepth(2)
	r.SetMaxStringLength(MaxPath)
	err := m.DecodeMsg(r)
	r.Reset(nil)
	handshakeReaders.Put(r)
	return err
}
