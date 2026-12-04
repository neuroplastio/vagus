// Package pintls manages route-pinned TLS leaf certificates and client verification.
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
	"slices"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

const leafContext = "vagus leaf v1\x00"

// ExtensionOID is the leaf extension's OID, 1.3.6.1.4.1.67949.1.1, under
// neuroplastio's IANA Private Enterprise Number (67949) and vagus's arc (.1).
var ExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 67949, 1, 1}

var errNoExtension = errors.New("pin: leaf has no route extension")

func LeafOf(cert *x509.Certificate) pin.Leaf {
	return pin.Leaf{SHA256: sha256.Sum256(cert.Raw), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter}
}

type extension struct {
	Key       []byte
	Signature []byte
}

func leafExtension(identity ed25519.PrivateKey, spki []byte) ([]byte, error) {
	return asn1.Marshal(extension{
		Key:       identity.Public().(ed25519.PublicKey),
		Signature: ed25519.Sign(identity, slices.Concat([]byte(leafContext), spki)),
	})
}

// VerifyLeaf verifies that cert is a valid P-256 leaf signed by routeID.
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
		if pin.RouteID(key) != routeID || !ed25519.Verify(key, slices.Concat([]byte(leafContext), cert.RawSubjectPublicKeyInfo), ext.Signature) {
			return pin.ErrWrongRoute
		}
		return nil
	}
	return errNoExtension
}

// ClientConfig returns a TLS 1.3 client config pinned to routeID that
// accepts only the hybrid post-quantum key exchange, X25519MLKEM768.
func ClientConfig(routeID string, base *tls.Config) *tls.Config {
	cfg := &tls.Config{}
	if base != nil {
		cfg = base.Clone()
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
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

// NewLeaf creates a self-signed P-256 leaf certificate carrying identity's route extension.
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
	route := pin.RouteID(identity.Public().(ed25519.PublicKey))
	tmpl := &x509.Certificate{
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
