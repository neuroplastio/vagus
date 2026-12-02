package noise

import "crypto/ecdh"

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
