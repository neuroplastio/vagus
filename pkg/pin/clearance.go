package pin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"
)

// A clearance is a relay's word that a client passed its challenge: the relay
// seals the client's Ed25519 public key, a validity window and the page's
// origin with a key of its own. The client presents it as it would a route's
// pass, for any route at that relay, from that origin, until it expires. Only
// the Clearer that sealed it can check it.

const clearanceContext = "vagus clearance v1\x00"

// ErrNotCleared: the clearance wasn't sealed by this Clearer for this origin.
var ErrNotCleared = errors.New("pin: not a clearance sealed here for this origin")

// Clearer seals and checks clearances with a key it holds in memory alone.
type Clearer struct {
	key [32]byte
}

// NewClearer makes a Clearer with a fresh random key: the clearances it seals
// end with it.
func NewClearer() (*Clearer, error) {
	c := &Clearer{}
	if _, err := rand.Read(c.key[:]); err != nil {
		return nil, err
	}
	return c, nil
}

// Seal makes a clearance for client's key, from origin, valid from notBefore
// to notAfter, at most MaxPassLifetime.
func (c *Clearer) Seal(origin string, client ed25519.PublicKey, notBefore, notAfter time.Time) ([]byte, error) {
	if len(client) != ed25519.PublicKeySize || !notBefore.Before(notAfter) || notAfter.Sub(notBefore) > MaxPassLifetime {
		return nil, errors.New("pin: a clearance needs an Ed25519 client key and a window within MaxPassLifetime")
	}
	var body bytes.Buffer
	if err := encode(&body, &msgClearance{Client: client, NotBefore: notBefore.UTC(), NotAfter: notAfter.UTC()}); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := encode(&out, &msgSealedClearance{Clearance: body.Bytes(), MAC: c.mac(origin, body.Bytes())}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (c *Clearer) mac(origin string, clearance []byte) []byte {
	m := hmac.New(sha256.New, c.key[:])
	m.Write([]byte(clearanceContext))
	m.Write([]byte(origin))
	m.Write([]byte{0})
	m.Write(clearance)
	return m.Sum(nil)
}

// Verify checks that b is a clearance c sealed for origin, valid at now, and
// returns it as a Pass with a nil Route. It returns ErrNotCleared and
// ErrPassExpired by name.
func (c *Clearer) Verify(b []byte, origin string, now time.Time) (Pass, error) {
	if len(b) > MaxPass {
		return Pass{}, errMalformedPass
	}
	var sealed msgSealedClearance
	if err := decode(b, &sealed); err != nil || len(sealed.MAC) != sha256.Size {
		return Pass{}, errMalformedPass
	}
	if !hmac.Equal(sealed.MAC, c.mac(origin, sealed.Clearance)) {
		return Pass{}, ErrNotCleared
	}
	var m msgClearance
	if err := decode(sealed.Clearance, &m); err != nil || len(m.Client) != ed25519.PublicKeySize {
		return Pass{}, errMalformedPass
	}
	if now.Before(m.NotBefore) || !now.Before(m.NotAfter) || m.NotAfter.Sub(m.NotBefore) > MaxPassLifetime {
		return Pass{}, ErrPassExpired
	}
	return Pass{Client: ed25519.PublicKey(m.Client), NotBefore: m.NotBefore, NotAfter: m.NotAfter}, nil
}

// VerifyAdmission is the package's VerifyAdmission for a request that
// carries a clearance in place of a route's pass: one c sealed for origin,
// valid now. The Pass it returns has a nil Route.
func (c *Clearer) VerifyAdmission(body []byte, host, origin string, now time.Time) (Pass, time.Time, error) {
	return verifyAdmission(body, host, now, func(b []byte) (Pass, error) { return c.Verify(b, origin, now) })
}
