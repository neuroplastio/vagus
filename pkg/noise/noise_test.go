package noise_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strconv"
	"testing"

	"neuroplast.io/vagus/pkg/noise"
)

type vector struct {
	Protocol         string `json:"protocol_name"`
	InitPrologue     string `json:"init_prologue"`
	InitEphemeral    string `json:"init_ephemeral"`
	InitRemoteStatic string `json:"init_remote_static"`
	RespPrologue     string `json:"resp_prologue"`
	RespStatic       string `json:"resp_static"`
	RespEphemeral    string `json:"resp_ephemeral"`
	InitKEMSeed      string `json:"init_kem_seed"`
	RespKEMRandom    string `json:"resp_kem_random"`
	HandshakeHash    string `json:"handshake_hash"`
	Messages         []struct {
		Payload    string `json:"payload"`
		Ciphertext string `json:"ciphertext"`
	} `json:"messages"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func private(t *testing.T, s string) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var update = flag.Bool("update", false, "rewrite the ciphertexts and handshake hash in testdata/nkhfs.json")

// The vector's keys and payloads are cacophony's NK vector's, with an ML-KEM
// seed and encapsulation randomness added. Its ciphertexts were checked
// against a separate implementation of the hfs tokens built on a Noise core
// that reproduces cacophony's NK vector.
func TestVectors(t *testing.T) {
	const path = "testdata/nkhfs.json"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []vector `json:"vectors"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for i := range file.Vectors {
		v := &file.Vectors[i]
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			if v.Protocol != noise.Protocol {
				t.Fatalf("vector for %s", v.Protocol)
			}
			static := private(t, v.RespStatic)
			if !bytes.Equal(static.PublicKey().Bytes(), unhex(t, v.InitRemoteStatic)) {
				t.Fatal("init_remote_static isn't resp_static's public key")
			}
			t.Cleanup(noise.SetEphemerals(private(t, v.InitEphemeral), private(t, v.RespEphemeral)))
			t.Cleanup(noise.SetKEM(unhex(t, v.InitKEMSeed), unhex(t, v.RespKEMRandom)))
			ini, hello, err := noise.Initiate(static.PublicKey(), unhex(t, v.InitPrologue), unhex(t, v.Messages[0].Payload))
			if err != nil {
				t.Fatal(err)
			}
			if *update {
				v.Messages[0].Ciphertext = hex.EncodeToString(hello)
			}
			if got := hex.EncodeToString(hello); got != v.Messages[0].Ciphertext {
				t.Fatalf("hello %s, want %s", got, v.Messages[0].Ciphertext)
			}
			other, _ := ecdh.X25519().GenerateKey(rand.Reader)
			res, payload, err := noise.Respond([]*ecdh.PrivateKey{other, static}, unhex(t, v.RespPrologue), hello)
			if err != nil || res.Static() != 1 || !bytes.Equal(payload, unhex(t, v.Messages[0].Payload)) {
				t.Fatalf("respond: %v, static %v", err, res)
			}
			reply, rt, err := res.Reply(unhex(t, v.Messages[1].Payload))
			if err != nil {
				t.Fatal(err)
			}
			if *update {
				v.Messages[1].Ciphertext = hex.EncodeToString(reply)
			}
			if got := hex.EncodeToString(reply); got != v.Messages[1].Ciphertext {
				t.Fatalf("reply %s, want %s", got, v.Messages[1].Ciphertext)
			}
			payload, it, err := ini.Finish(reply)
			if err != nil || !bytes.Equal(payload, unhex(t, v.Messages[1].Payload)) {
				t.Fatalf("finish: %v", err)
			}
			if *update {
				v.HandshakeHash = hex.EncodeToString(it.HandshakeHash())
			}
			for _, tr := range []*noise.Transport{it, rt} {
				if got := hex.EncodeToString(tr.HandshakeHash()); got != v.HandshakeHash {
					t.Fatalf("handshake hash %s, want %s", got, v.HandshakeHash)
				}
			}
			// Transport messages alternate, the initiator first.
			for n, m := range v.Messages[2:] {
				send, recv := it, rt
				if n%2 == 1 {
					send, recv = rt, it
				}
				sealed, err := send.Seal(nil, unhex(t, m.Payload))
				if err != nil {
					t.Fatal(err)
				}
				if *update {
					v.Messages[n+2].Ciphertext = hex.EncodeToString(sealed)
				}
				if got := hex.EncodeToString(sealed); got != v.Messages[n+2].Ciphertext {
					t.Fatalf("message %d: %s, want %s", n+2, got, v.Messages[n+2].Ciphertext)
				}
				opened, err := recv.Open(nil, sealed)
				if err != nil || !bytes.Equal(opened, unhex(t, m.Payload)) {
					t.Fatalf("message %d opened %x, %v", n+2, opened, err)
				}
			}
		})
	}
	if *update {
		out, err := json.MarshalIndent(file, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func handshake(t *testing.T, statics []*ecdh.PrivateKey, use *ecdh.PrivateKey) (*noise.Transport, *noise.Transport, int) {
	t.Helper()
	ini, hello, err := noise.Initiate(use.PublicKey(), []byte("vagus"), []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	res, _, err := noise.Respond(statics, []byte("vagus"), hello)
	if err != nil {
		t.Fatal(err)
	}
	reply, rt, err := res.Reply(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, it, err := ini.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	return it, rt, res.Static()
}

// A responder holding rotating keys finds the one the initiator used, and
// refuses a hello made for none of them.
func TestRespondFindsTheKey(t *testing.T) {
	var statics []*ecdh.PrivateKey
	for range 4 {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		statics = append(statics, k)
	}
	for want, k := range statics {
		if _, _, got := handshake(t, statics, k); got != want {
			t.Fatalf("used key %d, responder chose %d", want, got)
		}
	}
	stranger, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_, hello, _ := noise.Initiate(stranger.PublicKey(), nil, nil)
	if _, _, err := noise.Respond(statics, nil, hello); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("a stranger's hello: %v", err)
	}
	// The prologue binds the session: another one doesn't open.
	_, hello, _ = noise.Initiate(statics[0].PublicKey(), []byte("a"), nil)
	if _, _, err := noise.Respond(statics, []byte("b"), hello); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("another prologue: %v", err)
	}
}

func TestTransportRefusesTampering(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	it, rt, _ := handshake(t, []*ecdh.PrivateKey{k}, k)
	sealed, _ := it.Seal(nil, []byte("payload"))
	bad := bytes.Clone(sealed)
	bad[0] ^= 1
	if _, err := rt.Open(nil, bad); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("tampered: %v", err)
	}
	// A failed open doesn't move the nonce: the real message still opens.
	if got, err := rt.Open(nil, sealed); err != nil || string(got) != "payload" {
		t.Fatalf("after a failed open: %q, %v", got, err)
	}
	// A replay does not open: the nonce moved on.
	if _, err := rt.Open(nil, sealed); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("replayed: %v", err)
	}
	if _, err := it.Seal(nil, make([]byte, noise.MaxMessage)); !errors.Is(err, noise.ErrTooLong) {
		t.Fatalf("oversize: %v", err)
	}
	if _, err := rt.Open(nil, make([]byte, noise.MaxMessage+1)); !errors.Is(err, noise.ErrTooLong) {
		t.Fatalf("oversize open: %v", err)
	}
}

// Whatever a peer sends, reading it fails cleanly.
func FuzzRespond(f *testing.F) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_, hello, _ := noise.Initiate(k.PublicKey(), nil, []byte("x"))
	f.Add(hello)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		res, _, err := noise.Respond([]*ecdh.PrivateKey{k}, nil, b)
		if err == nil {
			if _, _, err := res.Reply(nil); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzFinish(f *testing.F) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	f.Add(make([]byte, noise.ReplyOverhead))
	f.Fuzz(func(t *testing.T, b []byte) {
		ini, _, err := noise.Initiate(k.PublicKey(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = ini.Finish(b)
	})
}

func TestRespondRefusesTampering(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	statics := []*ecdh.PrivateKey{nil, other, k}
	_, hello, err := noise.Initiate(k.PublicKey(), nil, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if res, _, err := noise.Respond(statics, nil, hello); err != nil || res.Static() != 2 {
		t.Fatalf("respond: %v", err)
	}
	bad := bytes.Clone(hello)
	bad[len(bad)-1] ^= 1
	if _, _, err := noise.Respond(statics, nil, bad); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("a tampered payload: %v", err)
	}
	if _, _, err := noise.Respond(statics, nil, hello[:noise.HelloOverhead-1]); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("a short hello: %v", err)
	}
}

func TestFinishRefusesTampering(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for name, at := range map[string]int{"ekem1": noise.PublicKeySize + 1, "payload": -1} {
		t.Run(name, func(t *testing.T) {
			ini, hello, _ := noise.Initiate(k.PublicKey(), nil, nil)
			res, _, err := noise.Respond([]*ecdh.PrivateKey{k}, nil, hello)
			if err != nil {
				t.Fatal(err)
			}
			reply, _, err := res.Reply(nil)
			if err != nil {
				t.Fatal(err)
			}
			if at < 0 {
				at = len(reply) - 1
			}
			reply[at] ^= 1
			if _, _, err := ini.Finish(reply); !errors.Is(err, noise.ErrAuthentication) {
				t.Fatalf("finish: %v", err)
			}
		})
	}
	ini, _, _ := noise.Initiate(k.PublicKey(), nil, nil)
	if _, _, err := ini.Finish(make([]byte, noise.ReplyOverhead-1)); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("a short reply: %v", err)
	}
}

// A handshake state is spent by its one Finish or Reply, even a failed one.
func TestHandshakeIsSingleUse(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ini, hello, _ := noise.Initiate(k.PublicKey(), nil, nil)
	res, _, err := noise.Respond([]*ecdh.PrivateKey{k}, nil, hello)
	if err != nil {
		t.Fatal(err)
	}
	reply, _, err := res.Reply(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := res.Reply(nil); err == nil {
		t.Fatal("replied twice")
	}
	if _, _, err := ini.Finish(reply[:3]); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("a short reply: %v", err)
	}
	if _, _, err := ini.Finish(reply); err == nil {
		t.Fatal("finished after a failed Finish")
	}
	if _, _, err := noise.Respond([]*ecdh.PrivateKey{k}, nil, hello[:5]); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("a short hello: %v", err)
	}
}
