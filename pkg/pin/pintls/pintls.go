// Package pintls is the TLS side of package pin: leaf certificates that carry
// the identity key's signature, a Keyring that makes and rotates them and
// signs their statement, and ClientConfig, which accepts a server only if its
// leaf is pinned to a route ID.
package pintls

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

// leafContext separates the leaf extension's signature from every other the
// identity key makes.
const leafContext = "vagus leaf v1\x00"

// ExtensionOID identifies the leaf extension. It is the one place the number
// lives. Today it is an arc under 2.25, the UUID arc, small enough for Go's
// certificate parser (arcs of 31 bits at most); before v0.1.0 it moves under
// neuroplastio's IANA Private Enterprise Number.
var ExtensionOID = asn1.ObjectIdentifier{2, 25, 1466905015}

// LeafOf is cert as a statement lists it.
func LeafOf(cert *x509.Certificate) pin.Leaf {
	return pin.Leaf{SHA256: sha256.Sum256(cert.Raw), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter}
}

// extension is the leaf extension's value: the identity key, and its
// signature over leafContext and the leaf's SubjectPublicKeyInfo.
type extension struct {
	Key       []byte
	Signature []byte
}

func leafExtension(identity ed25519.PrivateKey, spki []byte) ([]byte, error) {
	return asn1.Marshal(extension{
		Key:       identity.Public().(ed25519.PublicKey),
		Signature: ed25519.Sign(identity, append([]byte(leafContext), spki...)),
	})
}

// VerifyLeaf checks that cert is a leaf the key routeID names vouches for,
// valid at now: ECDSA P-256, valid for less than pin.MaxLifetime, and carrying the
// leaf extension. The TLS handshake proves the peer holds the leaf's key.
func VerifyLeaf(cert *x509.Certificate, routeID string, now time.Time) error {
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return errors.New("pin: leaf is not ECDSA P-256")
	}
	if !pin.ValidAt(cert.NotBefore, cert.NotAfter, now) {
		return pin.ErrNoValidLeaf
	}
	return verifySignature(cert, routeID)
}

// verifySignature checks cert's leaf extension against routeID.
func verifySignature(cert *x509.Certificate, routeID string) error {
	for _, e := range cert.Extensions {
		if !e.Id.Equal(ExtensionOID) {
			continue
		}
		var ext extension
		if rest, err := asn1.Unmarshal(e.Value, &ext); err != nil || len(rest) != 0 || len(ext.Key) != ed25519.PublicKeySize {
			return errors.New("pin: malformed leaf extension")
		}
		key := ed25519.PublicKey(ext.Key)
		if pin.RouteID(key) != routeID || !ed25519.Verify(key, append([]byte(leafContext), cert.RawSubjectPublicKeyInfo...), ext.Signature) {
			return pin.ErrWrongRoute
		}
		return nil
	}
	return errors.New("pin: leaf has no route extension")
}

// ClientConfig is base, or an empty configuration, set to accept a server
// only if its leaf is pinned to routeID (VerifyLeaf), in place of checking a
// certificate chain: a CA can't vouch for a route. It requires TLS 1.3, and
// takes the time from base.Time when set.
func ClientConfig(routeID string, base *tls.Config) *tls.Config {
	cfg := &tls.Config{}
	if base != nil {
		cfg = base.Clone()
	}
	cfg.MinVersion = tls.VersionTLS13
	// The chain check is replaced, not skipped: VerifyConnection runs on
	// every handshake, resumed ones included, and refuses any leaf the
	// route's key hasn't signed.
	cfg.InsecureSkipVerify = true
	cfg.VerifyPeerCertificate = nil
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("pin: no server certificate")
		}
		now := time.Now()
		if cfg.Time != nil {
			now = cfg.Time()
		}
		return VerifyLeaf(cs.PeerCertificates[0], routeID, now)
	}
	return cfg
}

// NewLeaf makes a leaf certificate for identity's route: a fresh ECDSA P-256
// key, self-signed, valid from now for lifetime (less than pin.MaxLifetime),
// carrying the leaf extension.
func NewLeaf(identity ed25519.PrivateKey, now time.Time, lifetime time.Duration) (*tls.Certificate, error) {
	if lifetime <= 0 || lifetime >= pin.MaxLifetime {
		return nil, errors.New("pintls: a leaf's lifetime is under two weeks")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	ext, err := leafExtension(identity, spki)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	route := pin.RouteID(identity.Public().(ed25519.PublicKey))
	tmpl := &x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{CommonName: route},
		NotBefore:       now,
		NotAfter:        now.Add(lifetime),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{Id: ExtensionOID, Value: ext}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}
