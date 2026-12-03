package noise

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
)

// SetEphemerals makes the next handshakes use keys, in order, as the
// vectors fix them; it returns a function that restores random keys.
func SetEphemerals(keys ...*ecdh.PrivateKey) (restore func()) {
	old := newEphemeral
	newEphemeral = func() (*ecdh.PrivateKey, error) {
		k := keys[0]
		keys = keys[1:]
		return k, nil
	}
	return func() { newEphemeral = old }
}

// SetKEM makes the next initiator's ML-KEM key the one seed (d || z, 64
// bytes) expands to, and the next responder's encapsulation use random (32
// bytes); it returns a function that restores fresh randomness.
func SetKEM(seed, random []byte) (restore func()) {
	oldKey, oldEncap := newKEM, encapsulate
	newKEM = func() (*mlkem.DecapsulationKey1024, error) { return mlkem.NewDecapsulationKey1024(seed) }
	encapsulate = func(ek *mlkem.EncapsulationKey1024) ([]byte, []byte, error) {
		return mlkemtest.Encapsulate1024(ek, random)
	}
	return func() { newKEM, encapsulate = oldKey, oldEncap }
}
