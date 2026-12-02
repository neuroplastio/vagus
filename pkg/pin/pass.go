package pin

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

// A pass is a route's word for one of its clients: the route's identity key
// signs the client's Ed25519 public key and a validity window. A relay that
// asks a challenge before it admits a page to a route lets a page with the
// route's pass skip it. The pass alone admits nobody: the page signs each
// request with the client key, which never leaves it.
//
// A pass shows the relay a key that stays the same from request to request,
// so the relay can tell one client's requests apart from another's, across
// addresses and networks.

const (
	// MaxPass bounds an encoded, signed pass.
	MaxPass = 256
	// MaxAdmission bounds the body of a request for a ticket with a pass.
	MaxAdmission = 512
	// AdmissionSkew is how far a request's time may be from the relay's.
	AdmissionSkew = 2 * time.Minute
	// MaxPassLifetime bounds a pass's validity: a relay can't revoke one,
	// so a client's pass is renewed, not issued for long.
	MaxPassLifetime = 31 * 24 * time.Hour
)

const (
	passContext      = "vagus pass v1\x00"
	admissionContext = "vagus admission v1\x00"
)

var (
	// ErrPassExpired: the pass isn't valid at the time given.
	ErrPassExpired = errors.New("pin: the pass isn't valid now")
	// ErrBadAdmission: the request isn't signed by the pass's client key
	// for this host, or not within AdmissionSkew.
	ErrBadAdmission  = errors.New("pin: the request isn't signed by the pass's client")
	errMalformedPass = errors.New("pin: malformed pass")
)

// Pass is a verified pass.
type Pass struct {
	// Route is the route's identity key, which signed the pass. It is nil
	// for a relay's clearance (Clearer), which no route signed.
	Route ed25519.PublicKey
	// Client is the client's key: it signs each request the pass is used
	// in.
	Client    ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

// SignPass makes a pass: identity's signature over client and the window.
func SignPass(identity ed25519.PrivateKey, client ed25519.PublicKey, notBefore, notAfter time.Time) ([]byte, error) {
	if len(client) != ed25519.PublicKeySize {
		return nil, errors.New("pin: a pass's client key is an Ed25519 public key")
	}
	if !notBefore.Before(notAfter) || notAfter.Sub(notBefore) > MaxPassLifetime {
		return nil, errors.New("pin: a pass ends after it begins, within MaxPassLifetime")
	}
	public := identity.Public().(ed25519.PublicKey)
	var body bytes.Buffer
	if err := encode(&body, &msgPass{Route: public, Client: client, NotBefore: notBefore.UTC(), NotAfter: notAfter.UTC()}); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	signed := msgSignedPass{Pass: body.Bytes(), Signature: ed25519.Sign(identity, append([]byte(passContext), body.Bytes()...))}
	if err := encode(&out, &signed); err != nil {
		return nil, err
	}
	if out.Len() > MaxPass {
		return nil, errors.New("pin: pass over MaxPass")
	}
	return out.Bytes(), nil
}

// VerifyPass checks that b is a pass the key routeID names signed, valid at
// now and for at most MaxPassLifetime. It returns ErrWrongRoute and ErrPassExpired by name.
func VerifyPass(b []byte, routeID string, now time.Time) (Pass, error) {
	if len(b) > MaxPass {
		return Pass{}, errMalformedPass
	}
	var signed msgSignedPass
	if err := decode(b, &signed); err != nil || len(signed.Signature) != ed25519.SignatureSize {
		return Pass{}, errMalformedPass
	}
	var p msgPass
	if err := decode(signed.Pass, &p); err != nil || len(p.Route) != ed25519.PublicKeySize || len(p.Client) != ed25519.PublicKeySize {
		return Pass{}, errMalformedPass
	}
	route := ed25519.PublicKey(p.Route)
	if RouteID(route) != routeID || !ed25519.Verify(route, append([]byte(passContext), signed.Pass...), signed.Signature) {
		return Pass{}, ErrWrongRoute
	}
	if now.Before(p.NotBefore) || !now.Before(p.NotAfter) || p.NotAfter.Sub(p.NotBefore) > MaxPassLifetime {
		return Pass{}, ErrPassExpired
	}
	return Pass{Route: route, Client: ed25519.PublicKey(p.Client), NotBefore: p.NotBefore, NotAfter: p.NotAfter}, nil
}

// admissionMessage is what a client signs with its pass's key to ask a relay
// to admit it to host, <route ID>.<relay domain>, at at: the host binds the
// request to the route and to the relay, and at to a moment, to the
// millisecond.
func admissionMessage(host string, at time.Time) []byte {
	host = strings.ToLower(host)
	m := make([]byte, 0, len(admissionContext)+len(host)+9)
	m = append(append(append(m, admissionContext...), host...), 0)
	return binary.BigEndian.AppendUint64(m, uint64(at.UnixMilli()))
}

// SignAdmission makes the body of a request for a ticket to host with pass,
// signed by sign with the pass's client key, at at. sign signs the
// message the protocol defines (docs/protocol.md, Passes).
func SignAdmission(pass []byte, host string, at time.Time, sign func(message []byte) ([]byte, error)) ([]byte, error) {
	if len(pass) > MaxPass {
		return nil, errMalformedPass
	}
	at = time.UnixMilli(at.UnixMilli()).UTC()
	sig, err := sign(admissionMessage(host, at))
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, errors.New("pin: sign returned no Ed25519 signature")
	}
	var out bytes.Buffer
	if err := encode(&out, &msgAdmission{Pass: pass, At: at, Signature: sig}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// VerifyAdmission checks the body of a request for a ticket to host,
// <route ID>.<relay domain>, at now: a pass the route signed, valid now, and
// the pass's client key's signature over the admission message, from within
// AdmissionSkew of now. It returns the pass and the request's time, which a
// relay remembers with the client key to refuse a replay.
func VerifyAdmission(body []byte, host string, now time.Time) (Pass, time.Time, error) {
	route, _, _ := strings.Cut(strings.ToLower(host), ".")
	return verifyAdmission(body, host, now, func(b []byte) (Pass, error) { return VerifyPass(b, route, now) })
}

// verifyAdmission checks the body of a request for a ticket to host at now,
// with credential checking what the request carries in its pass field.
func verifyAdmission(body []byte, host string, now time.Time, credential func([]byte) (Pass, error)) (Pass, time.Time, error) {
	if len(body) > MaxAdmission {
		return Pass{}, time.Time{}, errMalformedPass
	}
	var m msgAdmission
	// The signature covers the time to the millisecond, so a time with a
	// finer part is refused rather than taken as another request.
	if err := decode(body, &m); err != nil || len(m.Signature) != ed25519.SignatureSize || m.At.Nanosecond()%int(time.Millisecond) != 0 {
		return Pass{}, time.Time{}, errMalformedPass
	}
	p, err := credential(m.Pass)
	if err != nil {
		return Pass{}, time.Time{}, err
	}
	if d := now.Sub(m.At); d > AdmissionSkew || d < -AdmissionSkew {
		return Pass{}, time.Time{}, ErrBadAdmission
	}
	if !ed25519.Verify(p.Client, admissionMessage(host, m.At), m.Signature) {
		return Pass{}, time.Time{}, ErrBadAdmission
	}
	return p, m.At, nil
}
