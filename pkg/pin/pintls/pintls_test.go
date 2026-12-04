package pintls_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"neuroplast.io/vagus/pkg/pin"
	"neuroplast.io/vagus/pkg/pin/pintls"
)

func identity(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, pin.RouteID(k.Public().(ed25519.PublicKey))
}

// handshake runs TLS between a server presenting cert and a client using cfg.
func handshake(t *testing.T, cert *tls.Certificate, cfg *tls.Config) error {
	t.Helper()
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	server := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS13})
	go func() { _ = server.Handshake() }()
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(b, cfg).Handshake()
}

func TestClientConfigAcceptsOnlyTheRoutesLeaf(t *testing.T) {
	id, route := identity(t)
	other, otherRoute := identity(t)
	leaf, err := pintls.NewLeaf(id, time.Now().Add(-time.Minute), pintls.LeafLifetime)
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake(t, leaf, pintls.ClientConfig(route, nil)); err != nil {
		t.Fatalf("pinned leaf refused: %v", err)
	}
	if err := handshake(t, leaf, pintls.ClientConfig(otherRoute, nil)); err == nil {
		t.Fatal("accepted a leaf for another route")
	}
	impostor, err := pintls.NewLeaf(other, time.Now().Add(-time.Minute), pintls.LeafLifetime)
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake(t, impostor, pintls.ClientConfig(route, nil)); err == nil {
		t.Fatal("accepted another key's leaf")
	}
	// A certificate a CA would issue for the route's name carries no
	// extension, so it is refused whatever signed it.
	if err := handshake(t, plain(t, route), pintls.ClientConfig(route, nil)); err == nil {
		t.Fatal("accepted a leaf without the extension")
	}
	late := pintls.ClientConfig(route, &tls.Config{Time: func() time.Time { return time.Now().Add(pintls.LeafLifetime) }})
	if err := handshake(t, leaf, late); !errors.Is(err, pin.ErrNoValidLeaf) {
		t.Fatalf("an expired leaf: %v, want %v", err, pin.ErrNoValidLeaf)
	}
}

func TestClientConfigRequiresPostQuantumKeyExchange(t *testing.T) {
	id, route := identity(t)
	leaf, err := pintls.NewLeaf(id, time.Now().Add(-time.Minute), pintls.LeafLifetime)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		server []tls.CurveID
		ok     bool
	}{"default": {nil, true}, "x25519 only": {[]tls.CurveID{tls.X25519}, false}} {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = a.Close(); _ = b.Close() }()
			server := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS13, CurvePreferences: c.server})
			go func() { _ = server.Handshake() }()
			_ = b.SetDeadline(time.Now().Add(5 * time.Second))
			client := tls.Client(b, pintls.ClientConfig(route, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}))
			err := client.Handshake()
			switch {
			case c.ok && err != nil:
				t.Fatal(err)
			case c.ok && client.ConnectionState().CurveID != tls.X25519MLKEM768:
				t.Fatalf("key exchange %v", client.ConnectionState().CurveID)
			case !c.ok && err == nil:
				t.Fatal("agreed to X25519 alone")
			}
		})
	}
}

func plain(t *testing.T, name string) *tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestNewLeafStaysUnderTwoWeeks(t *testing.T) {
	id, _ := identity(t)
	if _, err := pintls.NewLeaf(id, time.Now(), pin.MaxLifetime); err == nil {
		t.Fatal("made a two-week leaf")
	}
}

func TestKeyringSchedule(t *testing.T) {
	id, route := identity(t)
	k := pintls.NewKeyring(id)
	t0 := time.Now()
	day := 24 * time.Hour
	if changed, err := k.Rotate(t0); err != nil || !changed {
		t.Fatalf("first Rotate = %v, %v", changed, err)
	}
	first := k.Certificate(t0)
	if first == nil {
		t.Fatal("nothing to serve")
	}
	if changed, _ := k.Rotate(t0.Add(day)); changed {
		t.Fatal("rotated a fresh leaf")
	}
	// With under RenewBefore left, the next leaf is made and listed, but the
	// first is still served.
	renew := t0.Add(pintls.LeafLifetime - pintls.RenewBefore + time.Minute)
	if changed, _ := k.Rotate(renew); !changed {
		t.Fatal("made no next leaf")
	}
	if k.Certificate(renew) != first {
		t.Fatal("switched before the statement had days to spread")
	}
	b, err := k.Statement([]byte("d"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := pin.Verify(b, route, renew)
	if err != nil || len(st.Leaves) != 2 {
		t.Fatalf("statement after renewal: %d leaves, %v", len(st.Leaves), err)
	}
	// With under SwitchBefore left, the next one is served.
	switchAt := t0.Add(pintls.LeafLifetime - pintls.SwitchBefore + time.Minute)
	if c := k.Certificate(switchAt); c == first || c == nil {
		t.Fatal("kept serving the old leaf")
	}
	// Saved and restored after the first expired: the restore drops it.
	state, err := k.State()
	if err != nil {
		t.Fatal(err)
	}
	r, err := pintls.Restore(id, state)
	if err != nil {
		t.Fatal(err)
	}
	after := t0.Add(pintls.LeafLifetime + time.Minute)
	if changed, _ := r.Rotate(after); !changed {
		t.Fatal("a restore that dropped a leaf reported no change")
	}
	if b, _ := r.Statement(nil); b == nil {
		t.Fatal("no statement")
	} else if st, err := pin.Verify(b, route, after); err != nil || len(st.Leaves) != 1 {
		t.Fatalf("restored statement: %v", err)
	}
	other, _ := identity(t)
	if _, err := pintls.Restore(other, state); err == nil {
		t.Fatal("restored another identity's leaves")
	}
}

// The statement lists a Noise key per leaf, the keyring answers with the
// same keys, and a restore keeps them.
func TestKeyringNoiseKeys(t *testing.T) {
	id, route := identity(t)
	k := pintls.NewKeyring(id)
	t0 := time.Now()
	renew := t0.Add(pintls.LeafLifetime - pintls.RenewBefore + time.Minute)
	for _, at := range []time.Time{t0, renew} {
		if _, err := k.Rotate(at); err != nil {
			t.Fatal(err)
		}
	}
	public := func(k *pintls.Keyring, at time.Time) (keys []string) {
		for _, n := range k.NoiseKeys(at) {
			keys = append(keys, string(n.PublicKey().Bytes()))
		}
		return keys
	}
	b, err := k.Statement(nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := pin.Verify(b, route, renew)
	if err != nil {
		t.Fatal(err)
	}
	held := public(k, renew)
	if len(st.NoiseKeys) != 2 || len(held) != 2 {
		t.Fatalf("%d Noise keys listed, %d held", len(st.NoiseKeys), len(held))
	}
	for i, n := range st.NoiseKeys {
		if string(n.Key[:]) != held[i] {
			t.Fatalf("listed key %d isn't the held one", i)
		}
		if n.NotAfter != st.Leaves[i].NotAfter {
			t.Fatalf("key %d isn't valid as its leaf is", i)
		}
	}
	state, err := k.State()
	if err != nil {
		t.Fatal(err)
	}
	r, err := pintls.Restore(id, state)
	if err != nil {
		t.Fatal(err)
	}
	if got := public(r, renew); len(got) != 2 || got[0] != held[0] || got[1] != held[1] {
		t.Fatal("a restore changed the Noise keys")
	}
	// Once the first leaf expires, so does its Noise key.
	if got := public(r, t0.Add(pintls.LeafLifetime+time.Minute)); len(got) != 1 || got[0] != held[1] {
		t.Fatal("an expired leaf's Noise key is still held")
	}
}

// A saved leaf whose extension has another OID is dropped on restore, and
// the next rotation mints one under ExtensionOID.
func TestRestoreDropsLeafWithoutExtension(t *testing.T) {
	id, route := identity(t)
	current := pintls.ExtensionOID
	pintls.ExtensionOID = asn1.ObjectIdentifier{2, 25, 1466905015}
	k := pintls.NewKeyring(id)
	t0 := time.Now()
	_, err := k.Rotate(t0)
	pintls.ExtensionOID = current
	if err != nil {
		t.Fatal(err)
	}
	if err := pintls.VerifyLeaf(k.Certificate(t0).Leaf, route, t0); err == nil {
		t.Fatal("a leaf under another OID verified")
	}
	state, err := k.State()
	if err != nil {
		t.Fatal(err)
	}
	r, err := pintls.Restore(id, state)
	if err != nil {
		t.Fatal(err)
	}
	if r.Certificate(t0) != nil {
		t.Fatal("kept a leaf under another OID")
	}
	if changed, err := r.Rotate(t0); err != nil || !changed {
		t.Fatalf("rotate after the drop: changed %v, %v", changed, err)
	}
	if err := pintls.VerifyLeaf(r.Certificate(t0).Leaf, route, t0); err != nil {
		t.Fatal(err)
	}
}
