package noise_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"neuroplast.io/vagus/pkg/noise"
)

// ref is a Noise token interpreter sharing no code with the package: it
// checks its core on cacophony's NK vector, then the package's NKhfs vector.
type ref struct {
	ck, h, k []byte
	n        uint64
}

func newRef(protocol string, prologue []byte) *ref {
	r := &ref{}
	if len(protocol) <= sha256.Size {
		r.h = make([]byte, sha256.Size)
		copy(r.h, protocol)
	} else {
		sum := sha256.Sum256([]byte(protocol))
		r.h = sum[:]
	}
	r.ck = bytes.Clone(r.h)
	r.mixHash(prologue)
	return r
}

func refHMAC(key []byte, data ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

// refHKDF is the framework's HKDF with two outputs.
func refHKDF(ck, ikm []byte) ([]byte, []byte) {
	temp := refHMAC(ck, ikm)
	out1 := refHMAC(temp, []byte{1})
	return out1, refHMAC(temp, out1, []byte{2})
}

func (r *ref) mixHash(data []byte) {
	sum := sha256.Sum256(slices.Concat(r.h, data))
	r.h = sum[:]
}

func (r *ref) mixKey(ikm []byte) {
	r.ck, r.k = refHKDF(r.ck, ikm)
	r.n = 0
}

func refNonce(n uint64) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint64(nonce[4:], n)
	return nonce
}

func (r *ref) encryptAndHash(t *testing.T, plaintext []byte) []byte {
	t.Helper()
	if r.k == nil {
		r.mixHash(plaintext)
		return plaintext
	}
	aead, err := chacha20poly1305.New(r.k)
	if err != nil {
		t.Fatal(err)
	}
	c := aead.Seal(nil, refNonce(r.n), plaintext, r.h)
	r.n++
	r.mixHash(c)
	return c
}

func (r *ref) decryptAndHash(t *testing.T, ciphertext []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.New(r.k)
	if err != nil {
		t.Fatal(err)
	}
	p, err := aead.Open(nil, refNonce(r.n), ciphertext, r.h)
	if err != nil {
		t.Fatalf("reference: %v", err)
	}
	r.n++
	r.mixHash(ciphertext)
	return p
}

func refDH(t *testing.T, private, public []byte) []byte {
	t.Helper()
	out, err := curve25519.X25519(private, public)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func refPublic(t *testing.T, private []byte) []byte {
	t.Helper()
	return refDH(t, private, curve25519.Basepoint)
}

// refRun plays a two-message pattern from the vector's keys and returns both
// messages and the handshake hash.
func refRun(t *testing.T, v *vector, msg1, msg2 []string) (hello, reply []byte, hash string) {
	t.Helper()
	iPrologue, rPrologue := unhex(t, v.InitPrologue), unhex(t, v.RespPrologue)
	ie, re, rs := unhex(t, v.InitEphemeral), unhex(t, v.RespEphemeral), unhex(t, v.RespStatic)
	ini, res := newRef(v.Protocol, iPrologue), newRef(v.Protocol, rPrologue)
	ini.mixHash(unhex(t, v.InitRemoteStatic))
	res.mixHash(refPublic(t, rs))

	var ie1 *mlkem.DecapsulationKey1024
	var rie1 []byte
	for _, tok := range msg1 {
		switch tok {
		case "e":
			hello = append(hello, refPublic(t, ie)...)
			ini.mixHash(refPublic(t, ie))
		case "es":
			ini.mixKey(refDH(t, ie, unhex(t, v.InitRemoteStatic)))
		case "e1":
			k, err := mlkem.NewDecapsulationKey1024(unhex(t, v.InitKEMSeed))
			if err != nil {
				t.Fatal(err)
			}
			ie1 = k
			hello = append(hello, ini.encryptAndHash(t, k.EncapsulationKey().Bytes())...)
		}
	}
	hello = append(hello, ini.encryptAndHash(t, unhex(t, v.Messages[0].Payload))...)
	rest := hello
	var rie []byte
	for _, tok := range msg1 {
		switch tok {
		case "e":
			rie, rest = rest[:32], rest[32:]
			res.mixHash(rie)
		case "es":
			res.mixKey(refDH(t, rs, rie))
		case "e1":
			n := mlkem.EncapsulationKeySize1024 + chacha20poly1305.Overhead
			rie1 = res.decryptAndHash(t, rest[:n])
			rest = rest[n:]
		}
	}
	if got := hex.EncodeToString(res.decryptAndHash(t, rest)); got != v.Messages[0].Payload {
		t.Fatalf("reference read payload %s", got)
	}
	for _, tok := range msg2 {
		switch tok {
		case "e":
			reply = append(reply, refPublic(t, re)...)
			res.mixHash(refPublic(t, re))
		case "ee":
			res.mixKey(refDH(t, re, rie))
		case "ekem1":
			ek, err := mlkem.NewEncapsulationKey1024(rie1)
			if err != nil {
				t.Fatal(err)
			}
			kem, ct, err := mlkemtest.Encapsulate1024(ek, unhex(t, v.RespKEMRandom))
			if err != nil {
				t.Fatal(err)
			}
			reply = append(reply, res.encryptAndHash(t, ct)...)
			res.mixKey(kem)
		}
	}
	reply = append(reply, res.encryptAndHash(t, unhex(t, v.Messages[1].Payload))...)
	rest = reply
	var ire []byte
	for _, tok := range msg2 {
		switch tok {
		case "e":
			ire, rest = rest[:32], rest[32:]
			ini.mixHash(ire)
		case "ee":
			ini.mixKey(refDH(t, ie, ire))
		case "ekem1":
			n := mlkem.CiphertextSize1024 + chacha20poly1305.Overhead
			ct := ini.decryptAndHash(t, rest[:n])
			rest = rest[n:]
			kem, err := ie1.Decapsulate(ct)
			if err != nil {
				t.Fatal(err)
			}
			ini.mixKey(kem)
		}
	}
	if got := hex.EncodeToString(ini.decryptAndHash(t, rest)); got != v.Messages[1].Payload {
		t.Fatalf("reference read payload %s", got)
	}
	if !bytes.Equal(ini.h, res.h) {
		t.Fatal("reference: the two sides' handshake hashes differ")
	}
	return hello, reply, hex.EncodeToString(ini.h)
}

// A hello whose sealed e1 isn't a valid ML-KEM-1024 key is refused, though
// its tag checks out.
func TestRespondRefusesAnInvalidKEMKey(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	e, _ := ecdh.X25519().GenerateKey(rand.Reader)
	r := newRef(noise.Protocol, nil)
	r.mixHash(k.PublicKey().Bytes())
	hello := bytes.Clone(e.PublicKey().Bytes())
	r.mixHash(hello)
	r.mixKey(refDH(t, e.Bytes(), k.PublicKey().Bytes()))
	hello = append(hello, r.encryptAndHash(t, bytes.Repeat([]byte{0xff}, mlkem.EncapsulationKeySize1024))...)
	hello = append(hello, r.encryptAndHash(t, nil)...)
	if _, _, err := noise.Respond([]*ecdh.PrivateKey{k}, nil, hello); !errors.Is(err, noise.ErrAuthentication) {
		t.Fatalf("respond: %v", err)
	}
}

func TestReference(t *testing.T) {
	for _, c := range []struct {
		file       string
		msg1, msg2 []string
	}{
		{"testdata/cacophony-nk.json", []string{"e", "es"}, []string{"e", "ee"}},
		{"testdata/nkhfs.json", []string{"e", "es", "e1"}, []string{"e", "ee", "ekem1"}},
	} {
		b, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Vectors []vector `json:"vectors"`
		}
		if err := json.Unmarshal(b, &file); err != nil {
			t.Fatal(err)
		}
		for i := range file.Vectors {
			v := &file.Vectors[i]
			hello, reply, hash := refRun(t, v, c.msg1, c.msg2)
			if got := hex.EncodeToString(hello); got != v.Messages[0].Ciphertext {
				t.Fatalf("%s: hello %s, want %s", c.file, got, v.Messages[0].Ciphertext)
			}
			if got := hex.EncodeToString(reply); got != v.Messages[1].Ciphertext {
				t.Fatalf("%s: reply %s, want %s", c.file, got, v.Messages[1].Ciphertext)
			}
			if hash != v.HandshakeHash {
				t.Fatalf("%s: handshake hash %s, want %s", c.file, hash, v.HandshakeHash)
			}
		}
	}
}
