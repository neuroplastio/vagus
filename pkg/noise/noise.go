// Package noise implements Noise_NKhfs_25519+MLKEM1024_ChaChaPoly_SHA256
// (Noise revision 34 with the hfs extension, revision 1). The initiator's
// first payload is sealed under X25519 alone.
package noise

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

const Protocol = "Noise_NKhfs_25519+MLKEM1024_ChaChaPoly_SHA256"

const (
	PublicKeySize     = 32
	KEMPublicKeySize  = mlkem.EncapsulationKeySize1024
	KEMCiphertextSize = mlkem.CiphertextSize1024
	MaxMessage        = 65535
	Overhead          = chacha20poly1305.Overhead
	MaxPlaintext      = MaxMessage - Overhead
	HelloOverhead     = helloKEMEnd + Overhead
	ReplyOverhead     = replyKEMEnd + Overhead

	helloKEMEnd = PublicKeySize + KEMPublicKeySize + Overhead
	replyKEMEnd = PublicKeySize + KEMCiphertextSize + Overhead
)

var protocolHash = sha256.Sum256([]byte(Protocol))

var (
	ErrAuthentication = errors.New("noise: message authentication failed")
	ErrTooLong        = errors.New("noise: message too long")
	ErrNonceExhausted = errors.New("noise: nonce exhausted")
	errUsed           = errors.New("noise: handshake state already used")
)

var (
	newEphemeral = func() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }
	newKEM       = mlkem.GenerateKey1024
	encapsulate  = func(ek *mlkem.EncapsulationKey1024) (sharedKey, ciphertext []byte, err error) {
		sharedKey, ciphertext = ek.Encapsulate()
		return sharedKey, ciphertext, nil
	}
)

type cipherState struct {
	aead  cipher.AEAD
	n     uint64
	nonce [chacha20poly1305.NonceSize]byte
}

func newCipher(k []byte) cipherState {
	aead, err := chacha20poly1305.New(k)
	if err != nil {
		panic("noise: chacha20poly1305 refused a 32-byte key")
	}
	return cipherState{aead: aead}
}

func (c *cipherState) setNonce() error {
	if c.n == math.MaxUint64 {
		return ErrNonceExhausted
	}
	binary.LittleEndian.PutUint64(c.nonce[4:], c.n)
	return nil
}

func (c *cipherState) seal(dst, ad, plaintext []byte) ([]byte, error) {
	if err := c.setNonce(); err != nil {
		return nil, err
	}
	c.n++
	return c.aead.Seal(dst, c.nonce[:], plaintext, ad), nil
}

func (c *cipherState) open(dst, ad, ciphertext []byte) ([]byte, error) {
	if err := c.setNonce(); err != nil {
		return nil, err
	}
	out, err := c.aead.Open(dst, c.nonce[:], ciphertext, ad)
	if err != nil {
		return nil, ErrAuthentication
	}
	c.n++
	return out, nil
}

type symmetric struct {
	ck, h [sha256.Size]byte
	c     cipherState
}

func newSymmetric(prologue, responderStatic []byte) symmetric {
	s := symmetric{ck: protocolHash, h: protocolHash}
	s.mixHash(prologue)
	s.mixHash(responderStatic)
	return s
}

func (s *symmetric) mixHash(data []byte) {
	h := sha256.New()
	h.Write(s.h[:])
	h.Write(data)
	h.Sum(s.h[:0])
}

func deriveKeys(ck, ikm []byte) (out1, out2 [sha256.Size]byte) {
	okm, err := hkdf.Key(sha256.New, ikm, ck, "", 2*sha256.Size)
	if err != nil {
		panic(err)
	}
	copy(out1[:], okm[:sha256.Size])
	copy(out2[:], okm[sha256.Size:])
	return out1, out2
}

func (s *symmetric) mixKey(ikm []byte) {
	ck, k := deriveKeys(s.ck[:], ikm)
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
	k1, k2 := deriveKeys(s.ck[:], nil)
	return newCipher(k1[:]), newCipher(k2[:])
}

// Transport holds an established session's send and receive ciphers.
type Transport struct {
	send, recv cipherState
	hash       [sha256.Size]byte
}

func (t *Transport) Seal(dst, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, ErrTooLong
	}
	return t.send.seal(dst, nil, plaintext)
}

func (t *Transport) Open(dst, message []byte) ([]byte, error) {
	if len(message) > MaxMessage {
		return nil, ErrTooLong
	}
	if len(message) < Overhead {
		return nil, ErrAuthentication
	}
	return t.recv.open(dst, nil, message)
}

func (t *Transport) HandshakeHash() []byte { return bytes.Clone(t.hash[:]) }

type Initiator struct {
	s  symmetric
	e  *ecdh.PrivateKey
	e1 *mlkem.DecapsulationKey1024
}

func Initiate(responder *ecdh.PublicKey, prologue, payload []byte) (*Initiator, []byte, error) {
	if responder == nil || responder.Curve() != ecdh.X25519() {
		return nil, nil, errors.New("noise: the responder's key isn't X25519")
	}
	if len(payload) > MaxMessage-HelloOverhead {
		return nil, nil, ErrTooLong
	}
	e, err := newEphemeral()
	if err != nil {
		return nil, nil, err
	}
	e1, err := newKEM()
	if err != nil {
		return nil, nil, err
	}
	i := &Initiator{s: newSymmetric(prologue, responder.Bytes()), e: e, e1: e1}
	msg := append(make([]byte, 0, HelloOverhead+len(payload)), e.PublicKey().Bytes()...)
	i.s.mixHash(e.PublicKey().Bytes())
	es, err := e.ECDH(responder)
	if err != nil {
		return nil, nil, err
	}
	i.s.mixKey(es)
	msg, err = i.s.encryptAndHash(msg, e1.EncapsulationKey().Bytes())
	if err != nil {
		return nil, nil, err
	}
	msg, err = i.s.encryptAndHash(msg, payload)
	if err != nil {
		return nil, nil, err
	}
	return i, msg, nil
}

func (i *Initiator) Finish(reply []byte) ([]byte, *Transport, error) {
	e, e1 := i.e, i.e1
	if e == nil {
		return nil, nil, errUsed
	}
	i.e, i.e1 = nil, nil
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
	ct, err := i.s.decryptAndHash(reply[PublicKeySize:replyKEMEnd])
	if err != nil {
		return nil, nil, err
	}
	kem, err := e1.Decapsulate(ct)
	if err != nil {
		return nil, nil, ErrAuthentication
	}
	i.s.mixKey(kem)
	payload, err := i.s.decryptAndHash(reply[replyKEMEnd:])
	if err != nil {
		return nil, nil, err
	}
	send, recv := i.s.split()
	t := &Transport{send: send, recv: recv, hash: i.s.h}
	i.s = symmetric{}
	return payload, t, nil
}

type Responder struct {
	s      symmetric
	re     *ecdh.PublicKey
	re1    *mlkem.EncapsulationKey1024
	static int
}

func (r *Responder) Static() int { return r.static }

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
	sealedKEM, sealedPayload := hello[PublicKeySize:helloKEMEnd], hello[helloKEMEnd:]
	for n, static := range statics {
		if static == nil || static.Curve() != ecdh.X25519() {
			continue
		}
		s := newSymmetric(prologue, static.PublicKey().Bytes())
		s.mixHash(hello[:PublicKeySize])
		es, err := static.ECDH(re)
		if err != nil {
			return nil, nil, ErrAuthentication
		}
		s.mixKey(es)
		ek, err := s.decryptAndHash(sealedKEM)
		if err != nil {
			continue
		}
		re1, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			return nil, nil, ErrAuthentication
		}
		payload, err := s.decryptAndHash(sealedPayload)
		if err != nil {
			return nil, nil, ErrAuthentication
		}
		return &Responder{s: s, re: re, re1: re1, static: n}, payload, nil
	}
	return nil, nil, ErrAuthentication
}

func (r *Responder) Reply(payload []byte) ([]byte, *Transport, error) {
	re, re1 := r.re, r.re1
	if re == nil {
		return nil, nil, errUsed
	}
	r.re, r.re1 = nil, nil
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
	kem, ct, err := encapsulate(re1)
	if err != nil {
		return nil, nil, err
	}
	msg, err = r.s.encryptAndHash(msg, ct)
	if err != nil {
		return nil, nil, err
	}
	r.s.mixKey(kem)
	msg, err = r.s.encryptAndHash(msg, payload)
	if err != nil {
		return nil, nil, err
	}
	recv, send := r.s.split()
	t := &Transport{send: send, recv: recv, hash: r.s.h}
	r.s = symmetric{}
	return msg, t, nil
}
