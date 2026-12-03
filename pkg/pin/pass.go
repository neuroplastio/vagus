package pin

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	MaxPass         = 256
	MaxAdmission    = 512
	AdmissionSkew   = 2 * time.Minute
	MaxPassLifetime = 31 * 24 * time.Hour

	passContext      = "vagus pass v1\x00"
	admissionContext = "vagus admission v1\x00"
)

var (
	ErrPassExpired   = errors.New("pin: the pass isn't valid now")
	ErrBadAdmission  = errors.New("pin: the request isn't signed by the pass's client")
	errMalformedPass = errors.New("pin: malformed pass")
)

type Pass struct {
	Route     ed25519.PublicKey
	Client    ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

// SignPass signs a pass authorizing client for [notBefore, notAfter).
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
	signed := msgSignedPass{
		Pass:      body.Bytes(),
		Signature: ed25519.Sign(identity, slices.Concat([]byte(passContext), body.Bytes())),
	}
	if err := encode(&out, &signed); err != nil {
		return nil, err
	}
	if out.Len() > MaxPass {
		return nil, errors.New("pin: pass over MaxPass")
	}
	return out.Bytes(), nil
}

// VerifyPass verifies a pass signed by routeID and valid at now.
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
	if RouteID(route) != routeID || !ed25519.Verify(route, slices.Concat([]byte(passContext), signed.Pass), signed.Signature) {
		return Pass{}, ErrWrongRoute
	}
	if now.Before(p.NotBefore) || !now.Before(p.NotAfter) || p.NotAfter.Sub(p.NotBefore) > MaxPassLifetime {
		return Pass{}, ErrPassExpired
	}
	return Pass{Route: route, Client: ed25519.PublicKey(p.Client), NotBefore: p.NotBefore, NotAfter: p.NotAfter}, nil
}

func admissionMessage(host string, at time.Time) []byte {
	host = strings.ToLower(host)
	m := make([]byte, 0, len(admissionContext)+len(host)+9)
	m = append(m, admissionContext...)
	m = append(m, host...)
	m = append(m, 0)
	return binary.BigEndian.AppendUint64(m, uint64(at.UnixMilli()))
}

// SignAdmission builds an admission request body signed for host at at.
func SignAdmission(pass []byte, host string, at time.Time, sign func(message []byte) ([]byte, error)) ([]byte, error) {
	if len(pass) > MaxPass {
		return nil, errMalformedPass
	}
	at = at.UTC().Truncate(time.Millisecond)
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

// VerifyAdmission verifies a pass-based admission request for host at now.
func VerifyAdmission(body []byte, host string, now time.Time) (Pass, time.Time, error) {
	route, _, _ := strings.Cut(strings.ToLower(host), ".")
	return verifyAdmission(body, host, now, func(b []byte) (Pass, error) { return VerifyPass(b, route, now) })
}

func verifyAdmission(body []byte, host string, now time.Time, credential func([]byte) (Pass, error)) (Pass, time.Time, error) {
	if len(body) > MaxAdmission {
		return Pass{}, time.Time{}, errMalformedPass
	}
	var m msgAdmission
	if err := decode(body, &m); err != nil || len(m.Signature) != ed25519.SignatureSize || m.At.Nanosecond()%int(time.Millisecond) != 0 {
		return Pass{}, time.Time{}, errMalformedPass
	}
	p, err := credential(m.Pass)
	if err != nil {
		return Pass{}, time.Time{}, err
	}
	if now.Sub(m.At).Abs() > AdmissionSkew {
		return Pass{}, time.Time{}, ErrBadAdmission
	}
	if !ed25519.Verify(p.Client, admissionMessage(host, m.At), m.Signature) {
		return Pass{}, time.Time{}, ErrBadAdmission
	}
	return p, m.At, nil
}
