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
	"slices"
	"sync"
	"time"

	"github.com/tinylib/msgp/msgp"
	"neuroplast.io/vagus/pkg/pin"
)

const (
	LeafLifetime = 13 * 24 * time.Hour
	RenewBefore  = 6 * 24 * time.Hour
	SwitchBefore = 24 * time.Hour
)

// Keyring holds and rotates a route's TLS leaves and paired Noise static keys.
type Keyring struct {
	mu       sync.Mutex
	identity ed25519.PrivateKey
	leaves   []held
}

type held struct {
	cert  *tls.Certificate
	noise *ecdh.PrivateKey
}

func NewKeyring(identity ed25519.PrivateKey) *Keyring {
	return &Keyring{identity: identity}
}

func (k *Keyring) Rotate(now time.Time) (changed bool, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	before := len(k.leaves)
	k.leaves = slices.DeleteFunc(k.leaves, func(h held) bool {
		return !now.Before(h.cert.Leaf.NotAfter)
	})
	changed = len(k.leaves) != before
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
		k.leaves = slices.Delete(k.leaves, 0, n-pin.MaxLeaves)
		changed = true
	}
	return changed, nil
}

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
		// A leaf without the extension, such as one minted under an earlier
		// OID, can't be verified by any client: drop it, and Rotate mints a
		// new one.
		if err := verifySignature(leaf, route); errors.Is(err, errNoExtension) {
			continue
		} else if err != nil {
			return nil, err
		}
		k.leaves = append(k.leaves, held{cert: &tls.Certificate{Certificate: [][]byte{l.Certificate}, PrivateKey: priv, Leaf: leaf}, noise: noise})
	}
	return k, nil
}
