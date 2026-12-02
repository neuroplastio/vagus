package pin_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
	"time"

	"neuroplast.io/vagus/pkg/pin"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

// vector is one case of testdata/vectors.json, which client.mjs's tests read
// too: both checks must agree on every one.
type vector struct {
	Name      string   `json:"name"`
	Statement string   `json:"statement"` // hex
	Route     string   `json:"route"`
	Now       string   `json:"now"`  // RFC 3339
	Want      string   `json:"want"` // ok, wrong-route, no-valid-leaf, malformed
	Hashes    []string `json:"hashes,omitempty"`
	Data      string   `json:"data,omitempty"` // hex
}

func key(seed byte) ed25519.PrivateKey {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return ed25519.NewKeyFromSeed(s)
}

func hash(b byte) (h [32]byte) {
	for i := range h {
		h[i] = b
	}
	return h
}

func makeVectors(t *testing.T) []vector {
	id, other := key(1), key(2)
	route := pin.RouteID(id.Public().(ed25519.PublicKey))
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	current := pin.Leaf{SHA256: hash(0xaa), NotBefore: t0, NotAfter: t0.Add(13 * day)}
	next := pin.Leaf{SHA256: hash(0xbb), NotBefore: t0.Add(7 * day), NotAfter: t0.Add(20 * day)}
	long := pin.Leaf{SHA256: hash(0xcc), NotBefore: t0, NotAfter: t0.Add(14 * day)}
	// A keyring's leaves carry nanoseconds, which msgpack writes in a
	// timestamp's longer form.
	fine := pin.Leaf{SHA256: hash(0xdd), NotBefore: t0.Add(1500 * time.Millisecond), NotAfter: t0.Add(13*day + 123456789)}
	sign := func(k ed25519.PrivateKey, data []byte, leaves ...pin.Leaf) []byte {
		b, err := pin.Sign(k, leaves, data)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := sign(id, []byte("app data"), current, next)
	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-1] ^= 1
	at := func(d time.Duration) string { return t0.Add(d).Format(time.RFC3339) }
	hx := func(hs ...[32]byte) (out []string) {
		for _, h := range hs {
			out = append(out, hex.EncodeToString(h[:]))
		}
		return out
	}
	return []vector{
		{Name: "current leaf only", Statement: hex.EncodeToString(good), Route: route, Now: at(day), Want: "ok", Hashes: hx(current.SHA256), Data: hex.EncodeToString([]byte("app data"))},
		{Name: "both leaves", Statement: hex.EncodeToString(good), Route: route, Now: at(10 * day), Want: "ok", Hashes: hx(current.SHA256, next.SHA256), Data: hex.EncodeToString([]byte("app data"))},
		{Name: "next leaf only", Statement: hex.EncodeToString(good), Route: route, Now: at(15 * day), Want: "ok", Hashes: hx(next.SHA256), Data: hex.EncodeToString([]byte("app data"))},
		{Name: "sub-second times", Statement: hex.EncodeToString(sign(id, nil, fine)), Route: route, Now: at(2 * time.Second), Want: "ok", Hashes: hx(fine.SHA256)},
		{Name: "sub-second times, a moment early", Statement: hex.EncodeToString(sign(id, nil, fine)), Route: route, Now: at(time.Second), Want: "no-valid-leaf"},
		{Name: "every leaf expired", Statement: hex.EncodeToString(good), Route: route, Now: at(21 * day), Want: "no-valid-leaf"},
		{Name: "not yet valid", Statement: hex.EncodeToString(good), Route: route, Now: at(-day), Want: "no-valid-leaf"},
		{Name: "a leaf valid for two weeks", Statement: hex.EncodeToString(sign(id, nil, long)), Route: route, Now: at(day), Want: "no-valid-leaf"},
		{Name: "another key's route", Statement: hex.EncodeToString(sign(other, nil, current)), Route: route, Now: at(day), Want: "wrong-route"},
		{Name: "a flipped signature bit", Statement: hex.EncodeToString(tampered), Route: route, Now: at(day), Want: "wrong-route"},
		{Name: "not a statement", Statement: "c0ffee", Route: route, Now: at(day), Want: "malformed"},
	}
}

func outcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, pin.ErrWrongRoute):
		return "wrong-route"
	case errors.Is(err, pin.ErrNoValidLeaf):
		return "no-valid-leaf"
	}
	return "malformed"
}

func TestVectors(t *testing.T) {
	const path = "testdata/vectors.json"
	if *update {
		b, err := json.MarshalIndent(makeVectors(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(v.Statement)
			if err != nil {
				t.Fatal(err)
			}
			now, err := time.Parse(time.RFC3339, v.Now)
			if err != nil {
				t.Fatal(err)
			}
			st, err := pin.Verify(raw, v.Route, now)
			if got := outcome(err); got != v.Want {
				t.Fatalf("Verify = %s (%v), want %s", got, err, v.Want)
			}
			if err != nil {
				return
			}
			var hashes []string
			for _, l := range st.Leaves {
				hashes = append(hashes, hex.EncodeToString(l.SHA256[:]))
			}
			if len(hashes) != len(v.Hashes) {
				t.Fatalf("hashes = %v, want %v", hashes, v.Hashes)
			}
			for i := range hashes {
				if hashes[i] != v.Hashes[i] {
					t.Fatalf("hashes = %v, want %v", hashes, v.Hashes)
				}
			}
			if hex.EncodeToString(st.Data) != v.Data {
				t.Fatalf("data = %x, want %s", st.Data, v.Data)
			}
		})
	}
}

// The vectors are what Sign makes today: a change to the encoding shows here
// first, and must be made to client.mjs too.
func TestVectorsAreCurrent(t *testing.T) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(makeVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(want)+"\n" {
		t.Fatal("testdata/vectors.json is stale: go test -run TestVectors -update")
	}
}

func TestSignBounds(t *testing.T) {
	id := key(1)
	l := pin.Leaf{NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0)}
	if _, err := pin.Sign(id, nil, nil); err == nil {
		t.Error("signed no leaves")
	}
	if _, err := pin.Sign(id, []pin.Leaf{l, l, l, l, l}, nil); err == nil {
		t.Error("signed five leaves")
	}
	if _, err := pin.Sign(id, []pin.Leaf{l}, make([]byte, pin.MaxData+1)); err == nil {
		t.Error("signed oversize data")
	}
	b, err := pin.Sign(id, []pin.Leaf{l, l, l, l}, make([]byte, pin.MaxData))
	if err != nil || len(b) > pin.MaxStatement {
		t.Fatalf("the largest statement: %d bytes, %v", len(b), err)
	}
}

func FuzzOpen(f *testing.F) {
	id := key(1)
	route := pin.RouteID(id.Public().(ed25519.PublicKey))
	good, _ := pin.Sign(id, []pin.Leaf{{NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0)}}, []byte("x"))
	f.Add(good)
	f.Add([]byte{0x82})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = pin.Open(b, route)
	})
}
