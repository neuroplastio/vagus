package session

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"sync"
	"testing"

	"github.com/tinylib/msgp/msgp"
	"neuroplast.io/vagus/pkg/noise"
)

// quiet is a byte stream that takes every write and reads nothing until it
// closes.
type quiet struct {
	once sync.Once
	done chan struct{}
}

func (q *quiet) Read([]byte) (int, error)    { <-q.done; return 0, io.EOF }
func (q *quiet) Write(p []byte) (int, error) { return len(p), nil }
func (q *quiet) Close() error                { q.once.Do(func() { close(q.done) }); return nil }

// Whatever frames a peer sends, the session fails cleanly or carries on.
func FuzzDispatch(f *testing.F) {
	ctl := func(m msgControl) []byte {
		var b bytes.Buffer
		b.WriteByte(frameControl)
		w := msgp.NewWriter(&b)
		_ = m.EncodeMsg(w)
		_ = w.Flush()
		return b.Bytes()
	}
	f.Add(ctl(msgControl{Kind: kindOpen, Stream: 1}), []byte{frameData, 0, 0, 0, 1, 'x'})
	f.Add(ctl(msgControl{Kind: kindCredit, Stream: 0, Credit: 1 << 30}), []byte{})
	f.Add(ctl(msgControl{Kind: kindReset, Stream: 1, Code: 3}), ctl(msgControl{Kind: kindFin, Stream: 1}))
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	f.Fuzz(func(t *testing.T, a, b []byte) {
		ini, hello, _ := noise.Initiate(k.PublicKey(), nil, nil)
		res, _, _ := noise.Respond([]*ecdh.PrivateKey{k}, nil, hello)
		reply, _, _ := res.Reply(nil)
		_, tr, _ := ini.Finish(reply)
		s := newSession(&quiet{done: make(chan struct{})}, tr, false, "/", nil)
		var br bytes.Reader
		dec := msgp.NewReader(&br)
		dec.SetMaxRecursionDepth(2)
		dec.SetMaxStringLength(MaxReason)
		for _, frame := range [][]byte{ctl(msgControl{Kind: kindOpen, Stream: 1}), a, b} {
			if s.dispatch(frame, &br, dec) != nil {
				break
			}
		}
		s.end(io.EOF)
	})
}
