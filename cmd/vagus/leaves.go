package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"neuroplast.io/vagus/pkg/endpoint"
	"neuroplast.io/vagus/pkg/pin/pintls"
)

// leafDir keeps a route's pinned leaves in a directory: keyring.msgp, the
// keyring's saved state (owner only), and cert.pem and key.pem, the leaf the
// service should present now (owner and group). The service, in the
// connector's group, reads the two PEM files and reloads them when they
// change.
type leafDir struct {
	dir     string
	keyring *pintls.Keyring
	serving []byte // the DER of the leaf written to cert.pem
}

func openLeafDir(dir string, identity ed25519.PrivateKey) (*leafDir, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	d := &leafDir{dir: dir}
	state, err := os.ReadFile(filepath.Join(dir, "keyring.msgp"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		d.keyring = pintls.NewKeyring(identity)
	case err != nil:
		return nil, err
	default:
		if d.keyring, err = pintls.Restore(identity, state); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, "keyring.msgp"), err)
		}
	}
	return d, nil
}

// rotate brings the leaves up to date at now, saves them, and writes the leaf
// to serve. It reports whether the statement changed.
func (d *leafDir) rotate(now time.Time) (bool, error) {
	changed, err := d.keyring.Rotate(now)
	if err != nil {
		return false, err
	}
	if changed {
		state, err := d.keyring.State()
		if err != nil {
			return false, err
		}
		if err := writeFile(filepath.Join(d.dir, "keyring.msgp"), state, 0o600); err != nil {
			return false, err
		}
	}
	c := d.keyring.Certificate(now)
	if c == nil {
		return false, errors.New("no leaf to serve")
	}
	if !bytes.Equal(c.Certificate[0], d.serving) {
		key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
		if err != nil {
			return false, err
		}
		// The key first: a service that reloads between the two writes finds a
		// pair that doesn't match and keeps its old one.
		if err := writeFile(filepath.Join(d.dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o640); err != nil {
			return false, err
		}
		if err := writeFile(filepath.Join(d.dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o640); err != nil {
			return false, err
		}
		d.serving = c.Certificate[0]
	}
	return changed, nil
}

// keep rotates the leaves every hour and publishes each new statement, until
// ctx ends.
func (d *leafDir) keep(ctx context.Context, ep *endpoint.Endpoint) error {
	publish := func() error {
		st, err := d.keyring.Statement(nil)
		if err != nil {
			return err
		}
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return ep.Publish(c, st)
	}
	if err := publish(); err != nil {
		return fmt.Errorf("publish statement: %w", err)
	}
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-tick.C:
			changed, err := d.rotate(now)
			if err != nil {
				return err
			}
			if changed {
				if err := publish(); err != nil {
					return fmt.Errorf("publish statement: %w", err)
				}
			}
		}
	}
}

// writeFile replaces path with b, with the given mode, so a reader sees the
// old file or the new one.
func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
