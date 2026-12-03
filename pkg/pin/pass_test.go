package pin_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

// admissionVector is one case of testdata/admissions.json, which client.mjs's
// tests read too: the message and body a client makes must be the bytes the
// relay checks.
type admissionVector struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	At        string `json:"at"`  // RFC 3339, to the millisecond
	Now       string `json:"now"` // the relay's time
	Pass      string `json:"pass"`
	ClientKey string `json:"client_seed"` // hex Ed25519 seed
	Message   string `json:"message"`
	Signature string `json:"signature"`
	Body      string `json:"body"`
	Want      string `json:"want"` // ok, wrong-route, expired, bad-admission, malformed
}

func makeAdmissions(t *testing.T) []admissionVector {
	t.Helper()
	id, other, client := key(1), key(2), key(3)
	route := pin.RouteID(id.Public().(ed25519.PublicKey))
	host := route + ".relay.example"
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	pass := func(k ed25519.PrivateKey) []byte {
		b, err := pin.SignPass(k, client.Public().(ed25519.PublicKey), t0, t0.Add(30*day))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good, foreign := pass(id), pass(other)
	if long, err := pin.SignPass(id, client.Public().(ed25519.PublicKey), t0, t0.Add(pin.MaxPassLifetime+time.Second)); err == nil || long != nil {
		t.Fatal("signed a pass past MaxPassLifetime")
	}
	v := func(name string, p []byte, host string, at, now time.Time, want string) admissionVector {
		msg := pin.AdmissionMessage(host, at)
		body, err := pin.SignAdmission(p, host, at, func(m []byte) ([]byte, error) { return ed25519.Sign(client, m), nil })
		if err != nil {
			t.Fatal(err)
		}
		return admissionVector{
			Name: name, Host: host, At: at.Format(time.RFC3339Nano), Now: now.Format(time.RFC3339Nano),
			Pass: hex.EncodeToString(p), ClientKey: hex.EncodeToString(client.Seed()),
			Message: hex.EncodeToString(msg), Signature: hex.EncodeToString(ed25519.Sign(client, msg)),
			Body: hex.EncodeToString(body), Want: want,
		}
	}
	at := t0.Add(day + 1234*time.Millisecond)
	return []admissionVector{
		{},
		v("a pass, now", good, host, at, at.Add(time.Second), "ok"),
		v("a pass, two minutes late", good, host, at, at.Add(pin.AdmissionSkew), "ok"),
		v("a pass, too late", good, host, at, at.Add(pin.AdmissionSkew+time.Millisecond), "bad-admission"),
		v("a pass, from the future", good, host, at, at.Add(-pin.AdmissionSkew-time.Millisecond), "bad-admission"),
		v("an expired pass", good, host, t0.Add(31*day), t0.Add(31*day), "expired"),
		v("another route's pass", foreign, host, at, at, "wrong-route"),
	}[1:]
}

func admissionOutcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, pin.ErrWrongRoute):
		return "wrong-route"
	case errors.Is(err, pin.ErrPassExpired):
		return "expired"
	case errors.Is(err, pin.ErrBadAdmission):
		return "bad-admission"
	}
	return "malformed"
}

func TestAdmissionVectors(t *testing.T) {
	const path = "testdata/admissions.json"
	want, err := json.MarshalIndent(makeAdmissions(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(path, append(want, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(want)+"\n" {
		t.Fatal("testdata/admissions.json is stale: go test -run TestAdmissionVectors -update")
	}
	var vs []admissionVector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		body, _ := hex.DecodeString(v.Body)
		now, _ := time.Parse(time.RFC3339Nano, v.Now)
		_, _, err := pin.VerifyAdmission(body, v.Host, now)
		if got := admissionOutcome(err); got != v.Want {
			t.Errorf("%s: %s (%v), want %s", v.Name, got, err, v.Want)
		}
	}
}

// A request made for one host, or with another key, or tampered with, is
// refused; the host's case doesn't matter.
func TestVerifyAdmission(t *testing.T) {
	id, client, thief := key(1), key(3), key(4)
	route := pin.RouteID(id.Public().(ed25519.PublicKey))
	host := route + ".relay.example"
	now := time.Now()
	pass, err := pin.SignPass(id, client.Public().(ed25519.PublicKey), now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(pass) > pin.MaxPass {
		t.Fatalf("a pass of %d bytes", len(pass))
	}
	signWith := func(k ed25519.PrivateKey) func([]byte) ([]byte, error) {
		return func(m []byte) ([]byte, error) { return ed25519.Sign(k, m), nil }
	}
	body, err := pin.SignAdmission(pass, host, now, signWith(client))
	if err != nil {
		t.Fatal(err)
	}
	p, at, err := pin.VerifyAdmission(body, host, now)
	if err != nil || !p.Client.Equal(client.Public()) || at.UnixMilli() != now.UnixMilli() {
		t.Fatalf("a good request: %v", err)
	}
	if _, _, err := pin.VerifyAdmission(body, route+".RELAY.example", now); err != nil {
		t.Fatalf("the host in another case: %v", err)
	}
	if _, _, err := pin.VerifyAdmission(body, route+".other.example", now); !errors.Is(err, pin.ErrBadAdmission) {
		t.Fatalf("another relay: %v", err)
	}
	stolen, _ := pin.SignAdmission(pass, host, now, signWith(thief))
	if _, _, err := pin.VerifyAdmission(stolen, host, now); !errors.Is(err, pin.ErrBadAdmission) {
		t.Fatalf("a pass signed with another key: %v", err)
	}
	for i := range body {
		bad := append([]byte(nil), body...)
		bad[i] ^= 1
		if _, _, err := pin.VerifyAdmission(bad, host, now); err == nil {
			t.Fatalf("a body with byte %d flipped", i)
		}
	}
	if _, _, err := pin.VerifyAdmission(make([]byte, pin.MaxAdmission+1), host, now); err == nil {
		t.Fatal("an oversize body")
	}
}

func FuzzVerifyAdmission(f *testing.F) {
	id, client := key(1), key(3)
	host := pin.RouteID(id.Public().(ed25519.PublicKey)) + ".relay.example"
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	pass, _ := pin.SignPass(id, client.Public().(ed25519.PublicKey), now.Add(-time.Hour), now.Add(time.Hour))
	body, _ := pin.SignAdmission(pass, host, now, func(m []byte) ([]byte, error) { return ed25519.Sign(client, m), nil })
	f.Add(body)
	f.Add(pass)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = pin.VerifyAdmission(b, host, now)
		_, _ = pin.VerifyPass(b, host[:52], now)
	})
}
