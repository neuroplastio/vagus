package pin_test

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

// A clearance admits from its origin at the relay that sealed it, for any
// route there, until it expires; a route pass's check doesn't take it, nor
// does a clearance check take a pass.
func TestClearance(t *testing.T) {
	relayKey, _ := pin.NewClearer()
	otherKey, _ := pin.NewClearer()
	id, client := key(1), key(3)
	route := pin.RouteID(id.Public().(ed25519.PublicKey))
	host := route + ".relay.example"
	const origin = "https://app.example"
	now := time.Now()
	c, err := relayKey.Seal(origin, client.Public().(ed25519.PublicKey), now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil || len(c) > pin.MaxPass {
		t.Fatalf("seal: %d bytes, %v", len(c), err)
	}
	sign := func(m []byte) ([]byte, error) { return ed25519.Sign(client, m), nil }
	body, err := pin.SignAdmission(c, host, now, sign)
	if err != nil {
		t.Fatal(err)
	}
	if p, _, err := relayKey.VerifyAdmission(body, host, origin, now); err != nil || !p.Client.Equal(client.Public()) || p.Route != nil {
		t.Fatalf("a good clearance: %v", err)
	}
	other := pin.RouteID(key(2).Public().(ed25519.PublicKey)) + ".relay.example"
	otherBody, _ := pin.SignAdmission(c, other, now, sign)
	if _, _, err := relayKey.VerifyAdmission(otherBody, other, origin, now); err != nil {
		t.Fatalf("another route at the same relay: %v", err)
	}
	for name, err := range map[string]error{
		"another relay's key": second(otherKey.VerifyAdmission(body, host, origin, now)),
		"another origin":      second(relayKey.VerifyAdmission(body, host, "https://evil.example", now)),
		"expired":             second(relayKey.VerifyAdmission(body, host, origin, now.Add(2*time.Hour))),
		"as a route's pass":   second(pin.VerifyAdmission(body, host, now)),
	} {
		if err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, _, err := relayKey.VerifyAdmission(body, host, origin, now.Add(2*time.Hour)); !errors.Is(err, pin.ErrPassExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, _, err := otherKey.VerifyAdmission(body, host, origin, now); !errors.Is(err, pin.ErrNotCleared) {
		t.Errorf("another relay's: %v", err)
	}
	if _, err := relayKey.Seal(origin, client.Public().(ed25519.PublicKey), now, now.Add(pin.MaxPassLifetime+time.Second)); err == nil {
		t.Error("sealed a clearance past MaxPassLifetime")
	}
	pass, _ := pin.SignPass(id, client.Public().(ed25519.PublicKey), now.Add(-time.Minute), now.Add(time.Hour))
	passBody, _ := pin.SignAdmission(pass, host, now, sign)
	if _, _, err := relayKey.VerifyAdmission(passBody, host, origin, now); err == nil {
		t.Error("a route's pass taken as a clearance")
	}
}

func second(_ pin.Pass, _ time.Time, err error) error { return err }

func FuzzVerifyClearance(f *testing.F) {
	k, _ := pin.NewClearer()
	c, _ := k.Seal("https://app.example", key(3).Public().(ed25519.PublicKey), time.Unix(0, 0), time.Unix(1000, 0))
	f.Add(c)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = k.Verify(b, "https://app.example", time.Unix(500, 0))
	})
}
