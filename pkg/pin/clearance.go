package pin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"time"
)

const clearanceContext = "vagus clearance v1\x00"

var ErrNotCleared = errors.New("pin: not a clearance sealed here for this origin")

// Clearer seals and verifies relay-issued clearances using an in-memory key.
type Clearer struct {
	key [32]byte
}

func NewClearer() (*Clearer, error) {
	c := &Clearer{}
	if _, err := rand.Read(c.key[:]); err != nil {
		return nil, err
	}
	return c, nil
}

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
	_, _ = io.WriteString(m, clearanceContext)
	_, _ = io.WriteString(m, origin)
	m.Write([]byte{0})
	m.Write(clearance)
	return m.Sum(nil)
}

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

func (c *Clearer) VerifyAdmission(body []byte, host, origin string, now time.Time) (Pass, time.Time, error) {
	return verifyAdmission(body, host, now, func(b []byte) (Pass, error) { return c.Verify(b, origin, now) })
}
