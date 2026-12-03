package credentials

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBootstrap(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	pub, err := Bootstrap(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ReadIdentity(filepath.Join(dir, "endpoint.pem"))
	if err != nil || !pub.Equal(priv.Public()) {
		t.Fatalf("identity mismatch: %v", err)
	}
	certFile := filepath.Join(dir, "control.pem")
	cert, err := tls.LoadX509KeyPair(certFile, filepath.Join(dir, "control.key"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"", "control.key", "endpoint.pem"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("private permissions for %q: %v, %v", name, info, err)
		}
	}
	if _, err = Bootstrap(t.Context(), dir); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second bootstrap: %v", err)
	}
	again, err := ReadIdentity(filepath.Join(dir, "endpoint.pem"))
	if err != nil || !bytes.Equal(again, priv) {
		t.Fatal("existing identity changed")
	}
}

func TestBootstrapRollsBackOnCanceledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := Bootstrap(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial credentials left: %v", err)
	}
}
