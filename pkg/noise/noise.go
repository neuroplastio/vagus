// Package noise is one Noise handshake, Noise_NK_25519_ChaChaPoly_SHA256, and
// the transport it leaves: an initiator that knows the responder's static key
// in advance, as a browser knows a route's from its statement, and a
// responder that may hold several current static keys while they rotate.
//
// It follows the Noise Protocol Framework, revision 34, and is checked
// against the cacophony test vectors. It builds with TinyGo.
//
// The initiator's first payload is encrypted to the responder's static key
// but has no forward secrecy, and an attacker may replay it: put nothing
// secret in it, and nothing that acts. Each Respond costs one X25519 per
// static key it tries, before anything is authenticated. Go can't zero the
// keys it holds.
package noise

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

// Protocol is the handshake's Noise protocol name.
const Protocol = "Noise_NK_25519_ChaChaPoly_SHA256"

const (
	// PublicKeySize is the size of a static or ephemeral public key.
	PublicKeySize = 32
	// MaxMessage is the largest Noise message, handshake or transport.
	MaxMessage = 65535
	// Overhead is what sealing adds to a transport payload.
	Overhead = chacha20poly1305.Overhead
	// MaxPlaintext is the largest transport payload.
	MaxPlaintext = MaxMessage - Overhead
	// HelloOverhead and ReplyOverhead are what the handshake messages add
	// to their payloads.
	HelloOverhead = PublicKeySize + Overhead
	ReplyOverhead = PublicKeySize + Overhead
)

var (
	// ErrAuthentication is a message that fails to open: a wrong key, bytes
	// changed in flight, or a message too short to be one.
	ErrAuthentication = errors.New("noise: message authentication failed")
	// ErrTooLong is a message or payload past MaxMessage.
	ErrTooLong = errors.New("noise: message too long")
	// ErrNonceExhausted is a cipher that has sent or received 2^64-1 messages.
	ErrNonceExhausted = errors.New("noise: nonce exhausted")
	errUsed           = errors.New("noise: handshake state already used")
)

// newEphemeral makes an ephemeral key; tests replace it with the vectors'.
var newEphemeral = func() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

type cipherState struct {
	aead cipher.AEAD
	n    uint64
}

func newCipher(k []byte) cipherState {
	aead, err := chacha20poly1305.New(k)
	if err != nil {
		panic("noise: chacha20poly1305 refused a 32-byte key") // unreachable: k is always 32 bytes
	}
	return cipherState{aead: aead}
}

func (c *cipherState) nonce() (nonce [chacha20poly1305.NonceSize]byte, err error) {
	if c.n == math.MaxUint64 {
		return nonce, ErrNonceExhausted
	}
	binary.LittleEndian.PutUint64(nonce[4:], c.n)
	return nonce, nil
}

func (c *cipherState) seal(dst, ad, plaintext []byte) ([]byte, error) {
	nonce, err := c.nonce()
	if err != nil {
		return nil, err
	}
	c.n++
	return c.aead.Seal(dst, nonce[:], plaintext, ad), nil
}

func (c *cipherState) open(dst, ad, ciphertext []byte) ([]byte, error) {
	nonce, err := c.nonce()
	if err != nil {
		return nil, err
	}
	out, err := c.aead.Open(dst, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, ErrAuthentication
	}
	c.n++
	return out, nil
}

// symmetric is the Noise SymmetricState.
type symmetric struct {
	ck, h [sha256.Size]byte
	c     cipherState
}

func newSymmetric(prologue []byte, responderStatic []byte) symmetric {
	var s symmetric
	// The protocol name is exactly 32 bytes, so h is the name itself.
	copy(s.h[:], Protocol)
	s.ck = s.h
	s.mixHash(prologue)
	s.mixHash(responderStatic) // NK's pre-message: <- s
	return s
}

func (s *symmetric) mixHash(data []byte) {
	h := sha256.New()
	h.Write(s.h[:])
	h.Write(data)
	h.Sum(s.h[:0])
}

// hkdf is Noise's HKDF with two outputs.
func hkdf(ck, ikm []byte) (out1, out2 [sha256.Size]byte) {
	m := hmac.New(sha256.New, ck)
	m.Write(ikm)
	temp := m.Sum(nil)
	m = hmac.New(sha256.New, temp)
	m.Write([]byte{1})
	m.Sum(out1[:0])
	m = hmac.New(sha256.New, temp)
	m.Write(out1[:])
	m.Write([]byte{2})
	m.Sum(out2[:0])
	return out1, out2
}

func (s *symmetric) mixKey(ikm []byte) {
	ck, k := hkdf(s.ck[:], ikm)
	s.ck = ck
	s.c = newCipher(k[:])
}

func (s *symmetric) encryptAndHash(dst, plaintext []byte) ([]byte, error) {
	start := len(dst)
	out, err := s.c.seal(dst, s.h[:], plaintext)
	if err != nil {
		return nil, err
	}
	s.mixHash(out[start:])
	return out, nil
}

func (s *symmetric) decryptAndHash(ciphertext []byte) ([]byte, error) {
	out, err := s.c.open(nil, s.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	s.mixHash(ciphertext)
	return out, nil
}

func (s *symmetric) split() (initiatorToResponder, responderToInitiator cipherState) {
	k1, k2 := hkdf(s.ck[:], nil)
	return newCipher(k1[:]), newCipher(k2[:])
}

// Transport is an established session's two ciphers. It is not safe for
// concurrent use in one direction: one goroutine seals, one opens.
type Transport struct {
	send, recv cipherState
	hash       [sha256.Size]byte
}

// Seal appends plaintext's sealed message to dst. To reuse plaintext's
// storage, pass plaintext[:0] as dst; otherwise they must not overlap.
func (t *Transport) Seal(dst, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, ErrTooLong
	}
	return t.send.seal(dst, nil, plaintext)
}

// Open appends message's plaintext to dst, or fails with ErrAuthentication.
// To reuse message's storage, pass message[:0] as dst; otherwise they must
// not overlap. Messages open only in the order they were sealed, so a
// Transport suits an ordered, reliable channel, and a failed Open ends the
// session.
func (t *Transport) Open(dst, message []byte) ([]byte, error) {
	if len(message) > MaxMessage {
		return nil, ErrTooLong
	}
	if len(message) < Overhead {
		return nil, ErrAuthentication
	}
	return t.recv.open(dst, nil, message)
}

// HandshakeHash identifies the session: both sides compute the same value.
func (t *Transport) HandshakeHash() []byte { return append([]byte(nil), t.hash[:]...) }

// Initiator is the side that knows the responder's static key. Its Finish
// is called once.
type Initiator struct {
	s symmetric
	e *ecdh.PrivateKey
}

// Initiate starts a handshake with the responder whose static key is
// responder, binding prologue, which both sides must give alike, and
// returns the first message (-> e, es) carrying payload.
func Initiate(responder *ecdh.PublicKey, prologue, payload []byte) (*Initiator, []byte, error) {
	if responder.Curve() != ecdh.X25519() {
		return nil, nil, errors.New("noise: the responder's key isn't X25519")
	}
	if len(payload) > MaxMessage-HelloOverhead {
		return nil, nil, ErrTooLong
	}
	e, err := newEphemeral()
	if err != nil {
		return nil, nil, err
	}
	i := &Initiator{s: newSymmetric(prologue, responder.Bytes()), e: e}
	msg := append(make([]byte, 0, HelloOverhead+len(payload)), e.PublicKey().Bytes()...)
	i.s.mixHash(e.PublicKey().Bytes())
	es, err := e.ECDH(responder)
	if err != nil {
		return nil, nil, err
	}
	i.s.mixKey(es)
	msg, err = i.s.encryptAndHash(msg, payload)
	if err != nil {
		return nil, nil, err
	}
	return i, msg, nil
}

// Finish reads the responder's reply (<- e, ee) and returns its payload and
// the established transport. The Initiator is spent after it, whatever it
// returns.
func (i *Initiator) Finish(reply []byte) ([]byte, *Transport, error) {
	e := i.e
	if e == nil {
		return nil, nil, errUsed
	}
	i.e = nil
	if len(reply) > MaxMessage {
		return nil, nil, ErrTooLong
	}
	if len(reply) < ReplyOverhead {
		return nil, nil, ErrAuthentication
	}
	re, err := ecdh.X25519().NewPublicKey(reply[:PublicKeySize])
	if err != nil {
		return nil, nil, ErrAuthentication
	}
	i.s.mixHash(reply[:PublicKeySize])
	ee, err := e.ECDH(re)
	if err != nil {
		return nil, nil, ErrAuthentication
	}
	i.s.mixKey(ee)
	payload, err := i.s.decryptAndHash(reply[PublicKeySize:])
	if err != nil {
		return nil, nil, err
	}
	send, recv := i.s.split()
	t := &Transport{send: send, recv: recv, hash: i.s.h}
	i.s = symmetric{}
	return payload, t, nil
}

// Responder is the side whose static key the initiator knew. Its Reply is
// called once.
type Responder struct {
	s      symmetric
	re     *ecdh.PublicKey
	static int
}

// Static is the index, in the statics given to Respond, of the key the
// initiator used.
func (r *Responder) Static() int { return r.static }

// Respond reads an initiator's first message against each of statics, the
// responder's current static keys, in turn, and returns the one it was made
// for with the message's payload. prologue must be the initiator's.
func Respond(statics []*ecdh.PrivateKey, prologue, hello []byte) (*Responder, []byte, error) {
	if len(hello) > MaxMessage {
		return nil, nil, ErrTooLong
	}
	if len(hello) < HelloOverhead {
		return nil, nil, ErrAuthentication
	}
	re, err := ecdh.X25519().NewPublicKey(hello[:PublicKeySize])
	if err != nil {
		return nil, nil, ErrAuthentication
	}
	for n, static := range statics {
		s := newSymmetric(prologue, static.PublicKey().Bytes())
		s.mixHash(hello[:PublicKeySize])
		es, err := static.ECDH(re)
		if err != nil {
			return nil, nil, ErrAuthentication
		}
		s.mixKey(es)
		payload, err := s.decryptAndHash(hello[PublicKeySize:])
		if err != nil {
			continue
		}
		return &Responder{s: s, re: re, static: n}, payload, nil
	}
	return nil, nil, ErrAuthentication
}

// Reply returns the responder's message (<- e, ee) carrying payload, and the
// established transport. The Responder is spent after it, whatever it
// returns.
func (r *Responder) Reply(payload []byte) ([]byte, *Transport, error) {
	re := r.re
	if re == nil {
		return nil, nil, errUsed
	}
	r.re = nil
	if len(payload) > MaxMessage-ReplyOverhead {
		return nil, nil, ErrTooLong
	}
	e, err := newEphemeral()
	if err != nil {
		return nil, nil, err
	}
	msg := append(make([]byte, 0, ReplyOverhead+len(payload)), e.PublicKey().Bytes()...)
	r.s.mixHash(e.PublicKey().Bytes())
	ee, err := e.ECDH(re)
	if err != nil {
		return nil, nil, err
	}
	r.s.mixKey(ee)
	msg, err = r.s.encryptAndHash(msg, payload)
	if err != nil {
		return nil, nil, err
	}
	recv, send := r.s.split()
	t := &Transport{send: send, recv: recv, hash: r.s.h}
	r.s = symmetric{}
	return msg, t, nil
}
