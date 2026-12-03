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

func prologue(route string) []byte { return []byte("vagus session v2\x00" + route) }

var (
	errPath  = errors.New("session: a path starts with / and holds at most MaxPath bytes")
	errHello = errors.New("session: the hello carries no payload")
)

func validPath(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= MaxPath
}

// Dial runs the initiator handshake on rw for route, then sends path as the
// first transport message.
func Dial(ctx context.Context, rw io.ReadWriteCloser, route string, key *ecdh.PublicKey, path string) (*Session, error) {
	if !validPath(path) {
		return nil, errPath
	}
	stop := context.AfterFunc(ctx, func() { abort(rw) })
	defer stop()
	ini, msg, err := noise.Initiate(key, prologue(route), nil)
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
	var hello bytes.Buffer
	if err := encode(&hello, &msgHello{Path: path}); err != nil {
		return nil, err
	}
	sealed, err := t.Seal(nil, hello.Bytes())
	if err != nil {
		return nil, err
	}
	if err := writeRecord(rw, sealed); err != nil {
		return nil, ctxErr(ctx, err)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return newSession(rw, t, true, path, buf), nil
}

// Accept runs the responder handshake on rw for route using keys.
func Accept(ctx context.Context, rw io.ReadWriteCloser, route string, keys []*ecdh.PrivateKey) (*Session, error) {
	stop := context.AfterFunc(ctx, func() { abort(rw) })
	defer stop()
	buf := make([]byte, recordBufSize)
	msg, buf, err := readRecord(rw, buf)
	if err != nil {
		return nil, ctxErr(ctx, err)
	}
	if len(msg) != noise.HelloOverhead {
		return nil, errHello
	}
	res, _, err := noise.Respond(keys, prologue(route), msg)
	if err != nil {
		return nil, err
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
	msg, buf, err = readRecord(rw, buf)
	if err != nil {
		return nil, ctxErr(ctx, err)
	}
	opened, err := t.Open(msg[:0], msg)
	if err != nil {
		return nil, err
	}
	var hello msgHello
	if err := decode(opened, &hello); err != nil {
		return nil, err
	}
	if !validPath(hello.Path) {
		return nil, errPath
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return newSession(rw, t, false, hello.Path, buf), nil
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
