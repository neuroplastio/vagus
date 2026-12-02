// Package pin makes a route's name the pin for its service's TLS.
//
// A route ID is the base32 of the SHA-256 of an Ed25519 identity key. The
// identity key vouches for the certificates the service presents, in two
// ways, so a client that knows only the route ID can tell the service from
// anyone else, the relay's operator included:
//
//   - A statement: the identity key's signature over the SHA-256 hashes and
//     validity windows of the service's current and next leaf certificates,
//     with up to MaxData bytes of the application's own. It authenticates
//     itself, so it doesn't matter who delivers it: the relay, the
//     application or an invitation. Browsers pin the hashes it lists.
//   - A leaf extension: the identity key's signature over the leaf's public
//     key, inside the leaf. A native client checks it during the handshake
//     and needs no statement.
//
// This package is the statement, with nothing from crypto/tls or
// crypto/x509, so it builds small under TinyGo for browsers. Package pintls
// is the TLS side: the leaves, their extension, a Keyring that rotates them
// and signs the statement, and ClientConfig for native clients.
package pin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/tinylib/msgp/msgp"
)

const (
	// MaxStatement bounds an encoded, signed statement.
	MaxStatement = 4096
	// MaxData bounds the application's bytes in a statement.
	MaxData = 2048
	// MaxLeaves bounds the leaves a statement lists.
	MaxLeaves = 4
	// MaxNoiseKeys bounds the Noise static keys a statement lists.
	MaxNoiseKeys = 4
	// MaxLifetime is the validity a leaf must stay under: browsers accept a
	// pinned certificate only if it is valid for less than two weeks.
	MaxLifetime = 14 * 24 * time.Hour
)

// statementContext separates a statement's signature from every other the
// identity key makes (pintls's leaf extension, admission proofs).
const statementContext = "vagus statement v1\x00"

var (
	// ErrWrongRoute: the statement or leaf is not signed by the key the route
	// ID names.
	ErrWrongRoute = errors.New("pin: not signed by the route's key")
	// ErrNoValidLeaf: no leaf the statement lists is valid now.
	ErrNoValidLeaf = errors.New("pin: no certificate valid now")
	errMalformed   = errors.New("pin: malformed statement")
)

// Leaf is a certificate as a statement lists it.
type Leaf struct {
	SHA256    [32]byte
	NotBefore time.Time
	NotAfter  time.Time
}

// NoiseKey is a Noise static key (X25519) as a statement lists it: a client
// that can't pin a certificate, such as one behind a relay's own TLS, runs
// Noise NK to the service with it instead. Of those valid, a client uses the
// one with the latest NotAfter.
type NoiseKey struct {
	Key       [32]byte
	NotBefore time.Time
	NotAfter  time.Time
}

// Statement is a verified statement.
type Statement struct {
	// Key is the identity key: its RouteID is the route's.
	Key ed25519.PublicKey
	// Leaves are the certificates the identity key vouches for. Verify keeps
	// only those valid at the time it is given.
	Leaves []Leaf
	// NoiseKeys are the Noise static keys the identity key vouches for,
	// valid as leaves are. Verify keeps only those valid at the time it is
	// given, and a statement may list none.
	NoiseKeys []NoiseKey
	// Data is the application's, signed with the rest.
	Data []byte
}

// RouteID is the DNS label of the route key owns: lowercase, unpadded base32
// of SHA-256(key).
func RouteID(key ed25519.PublicKey) string {
	digest := sha256.Sum256(key)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:]))
}

// Sign makes a statement: identity's signature over what st lists. st.Key
// may be left nil; otherwise it must be identity's public key.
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
	msg := msgStatement{Key: public, Data: data, Leaves: make([]msgLeaf, len(leaves))}
	for i, l := range leaves {
		msg.Leaves[i] = msgLeaf{SHA256: l.SHA256[:], NotBefore: l.NotBefore.UTC(), NotAfter: l.NotAfter.UTC()}
	}
	for _, n := range noise {
		msg.Noise = append(msg.Noise, msgNoiseKey{Key: n.Key[:], NotBefore: n.NotBefore.UTC(), NotAfter: n.NotAfter.UTC()})
	}
	// A statement is signed bytes, so it is encoded whole before it is
	// signed; both encodings are a few hundred bytes to a few KiB.
	var body bytes.Buffer
	if err := encode(&body, &msg); err != nil {
		return nil, err
	}
	signed := msgSigned{Statement: body.Bytes(), Signature: ed25519.Sign(identity, append([]byte(statementContext), body.Bytes()...))}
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

// decode decodes b whole into m: a byte past m's map is malformed, as
// client.mjs holds it.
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

// Open checks that b is a statement signed by the key routeID names, and
// returns all it lists, whatever the time. A relay uses it to refuse a
// statement that isn't the route's own.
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
	if RouteID(key) != routeID || !ed25519.Verify(key, append([]byte(statementContext), signed.Statement...), signed.Signature) {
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
		if len(n.Key) != 32 {
			return Statement{}, errMalformed
		}
		out.NoiseKeys = append(out.NoiseKeys, NoiseKey{Key: [32]byte(n.Key), NotBefore: n.NotBefore, NotAfter: n.NotAfter})
	}
	return out, nil
}

// Verify checks that b is a statement signed by the key routeID names, and
// keeps the leaves and Noise keys valid at now and for less than MaxLifetime.
// It returns ErrWrongRoute or ErrNoValidLeaf by name.
func Verify(b []byte, routeID string, now time.Time) (Statement, error) {
	st, err := Open(b, routeID)
	if err != nil {
		return Statement{}, err
	}
	valid := st.Leaves[:0]
	for _, l := range st.Leaves {
		if ValidAt(l.NotBefore, l.NotAfter, now) {
			valid = append(valid, l)
		}
	}
	if len(valid) == 0 {
		return Statement{}, ErrNoValidLeaf
	}
	st.Leaves = valid
	noise := st.NoiseKeys[:0]
	for _, n := range st.NoiseKeys {
		if ValidAt(n.NotBefore, n.NotAfter, now) {
			noise = append(noise, n)
		}
	}
	st.NoiseKeys = noise
	return st, nil
}

// ValidAt reports whether a certificate valid from notBefore to notAfter is
// one a pin accepts at now: valid at now, and for less than MaxLifetime.
func ValidAt(notBefore, notAfter, now time.Time) bool {
	return !now.Before(notBefore) && now.Before(notAfter) && notAfter.Sub(notBefore) < MaxLifetime
}
