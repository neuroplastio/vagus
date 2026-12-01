package credentials

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Bootstrap creates a fresh private directory for a local relay and connector.
// The self-signed control certificate doubles as the local trust anchor.
func Bootstrap(ctx context.Context, dir string) (ed25519.PublicKey, error) {
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	complete := false
	defer func() {
		if !complete {
			for _, name := range []string{"endpoint.pem", "control.key", "control.pem"} {
				_ = os.Remove(filepath.Join(dir, name))
			}
			_ = os.Remove(dir)
		}
	}()
	key, err := GenerateIdentity(filepath.Join(dir, "endpoint.pem"))
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := writeLocalControlCert(dir); err != nil {
		return nil, err
	}
	complete = true
	return key, nil
}

func writeLocalControlCert(dir string) error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 127)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return err
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := writePEMFile(filepath.Join(dir, "control.key"), "PRIVATE KEY", keyDER, 0600); err != nil {
		return err
	}
	return writePEMFile(filepath.Join(dir, "control.pem"), "CERTIFICATE", certDER, 0644)
}

func writePEMFile(path, blockType string, der []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	err = pem.Encode(file, &pem.Block{Type: blockType, Bytes: der})
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}
