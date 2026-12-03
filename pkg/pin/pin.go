// Package pin binds a route ID to its service's TLS leaves and Noise keys.
package pin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/tinylib/msgp/msgp"
)

const (
	MaxStatement = 4096
	MaxData      = 2048
	MaxLeaves    = 4
	MaxNoiseKeys = 4
	MaxLifetime  = 14 * 24 * time.Hour

	statementContext = "vagus statement v1\x00"
	noiseKeySize     = 32
)

var (
	ErrWrongRoute  = errors.New("pin: not signed by the route's key")
	ErrNoValidLeaf = errors.New("pin: no certificate valid now")
	errMalformed   = errors.New("pin: malformed statement")

	routeEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
)

type Leaf struct {
	SHA256    [32]byte
	NotBefore time.Time
	NotAfter  time.Time
}

type NoiseKey struct {
	Key       [32]byte
	NotBefore time.Time
	NotAfter  time.Time
}

type Statement struct {
	Key       ed25519.PublicKey
	Leaves    []Leaf
	NoiseKeys []NoiseKey
	Data      []byte
}

// RouteID returns the lowercase unpadded base32 SHA-256 of key.
func RouteID(key ed25519.PublicKey) string {
	digest := sha256.Sum256(key)
	return routeEncoding.EncodeToString(digest[:])
}

// Sign encodes and signs st with identity.
func Sign(identity ed25519.PrivateKey, st Statement) ([]byte, error) {
	public := identity.Public().(ed25519.PublicKey)
	if st.Key != nil && !public.Equal(st.Key) {
		return nil, errors.New("pin: the statement's key isn't the identity's")
	}
	leaves, noise, data := st.Leaves, st.NoiseKeys, st.Data
	if len(leaves) == 0 || len(leaves) > MaxLeaves {
		return nil, errors.New("pin: a statement lists 1 to 4 leaves")
	}
	if len(noise) > MaxNoiseKeys {
		return nil, errors.New("pin: a statement lists at most 4 Noise keys")
	}
	if len(data) > MaxData {
		return nil, errors.New("pin: statement data over MaxData")
	}
	msg := msgStatement{
		Key:    public,
		Data:   data,
		Leaves: make([]msgLeaf, len(leaves)),
		Noise:  make([]msgNoiseKey, len(noise)),
	}
	for i, l := range leaves {
		msg.Leaves[i] = msgLeaf{SHA256: l.SHA256[:], NotBefore: l.NotBefore.UTC(), NotAfter: l.NotAfter.UTC()}
	}
	for i, n := range noise {
		msg.Noise[i] = msgNoiseKey{Key: n.Key[:], NotBefore: n.NotBefore.UTC(), NotAfter: n.NotAfter.UTC()}
	}
	var body bytes.Buffer
	if err := encode(&body, &msg); err != nil {
		return nil, err
	}
	signed := msgSigned{
		Statement: body.Bytes(),
		Signature: ed25519.Sign(identity, slices.Concat([]byte(statementContext), body.Bytes())),
	}
	var out bytes.Buffer
	if err := encode(&out, &signed); err != nil {
		return nil, err
	}
	if out.Len() > MaxStatement {
		return nil, errors.New("pin: statement over MaxStatement")
	}
	return out.Bytes(), nil
}

var (
	writers = sync.Pool{New: func() any { return msgp.NewWriterSize(nil, 512) }}
	readers = sync.Pool{New: func() any { return msgp.NewReaderSize(nil, 512) }}
)

func encode(b *bytes.Buffer, m msgp.Encodable) error {
	w := writers.Get().(*msgp.Writer)
	w.Reset(b)
	err := m.EncodeMsg(w)
	if err == nil {
		err = w.Flush()
	}
	w.Reset(nil)
	writers.Put(w)
	return err
}

func decode(b []byte, m msgp.Decodable) error {
	var br bytes.Reader
	br.Reset(b)
	r := readers.Get().(*msgp.Reader)
	r.Reset(&br)
	r.SetMaxRecursionDepth(4)
	r.SetMaxStringLength(16)
	err := m.DecodeMsg(r)
	if err == nil && (r.Buffered() > 0 || br.Len() > 0) {
		err = errMalformed
	}
	r.Reset(nil)
	readers.Put(r)
	return err
}

// Open verifies b's signature against routeID without filtering by time.
func Open(b []byte, routeID string) (Statement, error) {
	if len(b) > MaxStatement {
		return Statement{}, errMalformed
	}
	var signed msgSigned
	if err := decode(b, &signed); err != nil || len(signed.Signature) != ed25519.SignatureSize {
		return Statement{}, errMalformed
	}
	var st msgStatement
	if err := decode(signed.Statement, &st); err != nil || len(st.Key) != ed25519.PublicKeySize || len(st.Leaves) == 0 {
		return Statement{}, errMalformed
	}
	key := ed25519.PublicKey(st.Key)
	if RouteID(key) != routeID || !ed25519.Verify(key, slices.Concat([]byte(statementContext), signed.Statement), signed.Signature) {
		return Statement{}, ErrWrongRoute
	}
	out := Statement{Key: key, Data: st.Data, Leaves: make([]Leaf, 0, len(st.Leaves))}
	for _, l := range st.Leaves {
		if len(l.SHA256) != sha256.Size {
			return Statement{}, errMalformed
		}
		out.Leaves = append(out.Leaves, Leaf{SHA256: [32]byte(l.SHA256), NotBefore: l.NotBefore, NotAfter: l.NotAfter})
	}
	for _, n := range st.Noise {
		if len(n.Key) != noiseKeySize {
			return Statement{}, errMalformed
		}
		out.NoiseKeys = append(out.NoiseKeys, NoiseKey{Key: [32]byte(n.Key), NotBefore: n.NotBefore, NotAfter: n.NotAfter})
	}
	return out, nil
}

// Verify verifies b against routeID and keeps only leaves and Noise keys valid at now.
func Verify(b []byte, routeID string, now time.Time) (Statement, error) {
	st, err := Open(b, routeID)
	if err != nil {
		return Statement{}, err
	}
	st.Leaves = slices.DeleteFunc(st.Leaves, func(l Leaf) bool {
		return !ValidAt(l.NotBefore, l.NotAfter, now)
	})
	if len(st.Leaves) == 0 {
		return Statement{}, ErrNoValidLeaf
	}
	st.NoiseKeys = slices.DeleteFunc(st.NoiseKeys, func(n NoiseKey) bool {
		return !ValidAt(n.NotBefore, n.NotAfter, now)
	})
	return st, nil
}

// ValidAt reports whether [notBefore, notAfter) contains now and is shorter than MaxLifetime.
func ValidAt(notBefore, notAfter, now time.Time) bool {
	return !now.Before(notBefore) && now.Before(notAfter) && notAfter.Sub(notBefore) < MaxLifetime
}
