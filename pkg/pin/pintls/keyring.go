package pintls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/tinylib/msgp/msgp"
	"neuroplast.io/vagus/pkg/pin"
)

// The rotation schedule.
const (
	// LeafLifetime is how long each leaf is valid: under two weeks, with a
	// day to spare for clocks.
	LeafLifetime = 13 * 24 * time.Hour
	// RenewBefore: the keyring makes the next leaf when its newest has less
	// than this left. The statement lists the next leaf from then on.
	RenewBefore = 6 * 24 * time.Hour
	// SwitchBefore: the keyring serves the next leaf once the current one has
	// less than this left, so a leaf is in the statement for days before a
	// client meets it.
	SwitchBefore = 24 * time.Hour
)

// Keyring holds a route's leaves, oldest first, and rotates them. Each leaf
// has a Noise static key beside it, valid as long, for clients that reach the
// service through the relay's own TLS. It reads no clock: every call takes
// the time. It is safe for concurrent use.
type Keyring struct {
	mu       sync.Mutex
	identity ed25519.PrivateKey
	leaves   []held
}

type held struct {
	cert  *tls.Certificate
	noise *ecdh.PrivateKey
}

// NewKeyring is an empty keyring for identity's route. Call Rotate before
// anything else.
func NewKeyring(identity ed25519.PrivateKey) *Keyring {
	return &Keyring{identity: identity}
}

// Rotate brings the keyring up to date at now: it drops expired leaves, and
// makes the next leaf when the newest has less than RenewBefore left. When it
// reports changed, publish a new Statement before serving: Certificate keeps
// serving the older leaf until it has less than SwitchBefore left.
func (k *Keyring) Rotate(now time.Time) (changed bool, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	kept := k.leaves[:0]
	for _, h := range k.leaves {
		if now.Before(h.cert.Leaf.NotAfter) {
			kept = append(kept, h)
		} else {
			changed = true
		}
	}
	k.leaves = kept
	if n := len(k.leaves); n == 0 || k.leaves[n-1].cert.Leaf.NotAfter.Sub(now) < RenewBefore {
		c, err := NewLeaf(k.identity, now, LeafLifetime)
		if err != nil {
			return changed, err
		}
		noise, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return changed, err
		}
		k.leaves = append(k.leaves, held{cert: c, noise: noise})
		changed = true
	}
	if n := len(k.leaves); n > pin.MaxLeaves {
		k.leaves = k.leaves[n-pin.MaxLeaves:]
		changed = true
	}
	return changed, nil
}

// Certificate is the leaf to serve at now: the oldest valid one with more
// than SwitchBefore left, else the newest valid one, else nil. Use it from
// tls.Config.GetCertificate.
func (k *Keyring) Certificate(now time.Time) *tls.Certificate {
	k.mu.Lock()
	defer k.mu.Unlock()
	var newest *tls.Certificate
	for _, h := range k.leaves {
		c := h.cert
		if !pin.ValidAt(c.Leaf.NotBefore, c.Leaf.NotAfter, now) {
			continue
		}
		if c.Leaf.NotAfter.Sub(now) > SwitchBefore {
			return c
		}
		newest = c
	}
	return newest
}

// NoiseKeys are the Noise static keys of the leaves not yet expired at now,
// for noise.Respond: a client may use any one of them. They include the next
// leaf's key before the leaf is valid, which a client won't use yet. A
// keyring's leaves are always issued for less than pin.MaxLifetime, so these
// are the keys pin.Verify keeps, and that next one.
func (k *Keyring) NoiseKeys(now time.Time) []*ecdh.PrivateKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	var keys []*ecdh.PrivateKey
	for _, h := range k.leaves {
		if now.Before(h.cert.Leaf.NotAfter) {
			keys = append(keys, h.noise)
		}
	}
	return keys
}

// Statement signs every leaf the keyring holds and its Noise key, with data,
// the application's own bytes (at most pin.MaxData).
func (k *Keyring) Statement(data []byte) ([]byte, error) {
	k.mu.Lock()
	leaves := make([]pin.Leaf, len(k.leaves))
	noise := make([]pin.NoiseKey, len(k.leaves))
	for i, h := range k.leaves {
		leaves[i] = LeafOf(h.cert.Leaf)
		noise[i] = pin.NoiseKey{Key: [32]byte(h.noise.PublicKey().Bytes()), NotBefore: leaves[i].NotBefore, NotAfter: leaves[i].NotAfter}
	}
	k.mu.Unlock()
	return pin.Sign(k.identity, pin.Statement{Leaves: leaves, NoiseKeys: noise, Data: data})
}

// State is the keyring's leaves with their private keys and Noise keys, for
// Restore: keep it as secret as the identity key.
func (k *Keyring) State() ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var st msgState
	for _, h := range k.leaves {
		key, err := x509.MarshalPKCS8PrivateKey(h.cert.PrivateKey)
		if err != nil {
			return nil, err
		}
		st.Leaves = append(st.Leaves, msgStateLeaf{Certificate: h.cert.Certificate[0], Key: key, Noise: h.noise.Bytes()})
	}
	var b bytes.Buffer
	w := msgp.NewWriter(&b)
	if err := st.EncodeMsg(w); err != nil {
		return nil, err
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Restore is a keyring for identity with the leaves state holds. It refuses a
// state whose leaves identity didn't sign. It drops a leaf saved without a
// Noise key, by a keyring from before them. The next Rotate drops what has
// expired, makes a leaf if none is left, and reports either as a change.
func Restore(identity ed25519.PrivateKey, state []byte) (*Keyring, error) {
	var st msgState
	r := msgp.NewReader(bytes.NewReader(state))
	r.SetMaxRecursionDepth(4)
	r.SetMaxStringLength(16)
	if err := st.DecodeMsg(r); err != nil {
		return nil, err
	}
	route := pin.RouteID(identity.Public().(ed25519.PublicKey))
	k := &Keyring{identity: identity}
	for _, l := range st.Leaves {
		if len(l.Noise) == 0 {
			continue
		}
		noise, err := ecdh.X25519().NewPrivateKey(l.Noise)
		if err != nil {
			return nil, err
		}
		leaf, err := x509.ParseCertificate(l.Certificate)
		if err != nil {
			return nil, err
		}
		key, err := x509.ParsePKCS8PrivateKey(l.Key)
		if err != nil {
			return nil, err
		}
		priv, ok := key.(*ecdsa.PrivateKey)
		if !ok || !priv.PublicKey.Equal(leaf.PublicKey) {
			return nil, errors.New("pintls: a saved leaf's key doesn't match it")
		}
		if err := verifySignature(leaf, route); err != nil {
			return nil, err
		}
		k.leaves = append(k.leaves, held{cert: &tls.Certificate{Certificate: [][]byte{l.Certificate}, PrivateKey: priv, Leaf: leaf}, noise: noise})
	}
	return k, nil
}
