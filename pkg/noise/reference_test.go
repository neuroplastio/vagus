package noise_test

import (
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// ref is a second implementation of the Noise handshake, written from the
// framework's and the hfs extension's text as a token interpreter and sharing
// no code with the package. It must reproduce cacophony's NK vector, which
// checks its core, and the package's NKhfs vector, which then checks the
// package's e1 and ekem1.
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
	r.ck = append([]byte(nil), r.h...)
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
	sum := sha256.Sum256(append(append([]byte(nil), r.h...), data...))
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

// refRun plays a two-message pattern on the initiator's side, writing the
// first message and reading the second, and on the responder's side,
// reading the first and writing the second, from the vector's keys alone.
// It returns both messages and the handshake hash.
func refRun(t *testing.T, v *vector, msg1, msg2 []string) (hello, reply []byte, hash string) {
	t.Helper()
	iPrologue, rPrologue := unhex(t, v.InitPrologue), unhex(t, v.RespPrologue)
	ie, re, rs := unhex(t, v.InitEphemeral), unhex(t, v.RespEphemeral), unhex(t, v.RespStatic)
	ini, res := newRef(v.Protocol, iPrologue), newRef(v.Protocol, rPrologue)
	// <- s
	ini.mixHash(unhex(t, v.InitRemoteStatic))
	res.mixHash(refPublic(t, rs))

	var ie1 *mlkem.DecapsulationKey768
	var rie1 []byte
	// The initiator writes the first message.
	for _, tok := range msg1 {
		switch tok {
		case "e":
			hello = append(hello, refPublic(t, ie)...)
			ini.mixHash(refPublic(t, ie))
		case "es":
			ini.mixKey(refDH(t, ie, unhex(t, v.InitRemoteStatic)))
		case "e1":
			k, err := mlkem.NewDecapsulationKey768(unhex(t, v.InitKEMSeed))
			if err != nil {
				t.Fatal(err)
			}
			ie1 = k
			hello = append(hello, ini.encryptAndHash(t, k.EncapsulationKey().Bytes())...)
		}
	}
	hello = append(hello, ini.encryptAndHash(t, unhex(t, v.Messages[0].Payload))...)
	// The responder reads it.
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
			n := mlkem.EncapsulationKeySize768 + chacha20poly1305.Overhead
			rie1 = res.decryptAndHash(t, rest[:n])
			rest = rest[n:]
		}
	}
	if got := hex.EncodeToString(res.decryptAndHash(t, rest)); got != v.Messages[0].Payload {
		t.Fatalf("reference read payload %s", got)
	}
	// The responder writes the second message.
	for _, tok := range msg2 {
		switch tok {
		case "e":
			reply = append(reply, refPublic(t, re)...)
			res.mixHash(refPublic(t, re))
		case "ee":
			res.mixKey(refDH(t, re, rie))
		case "ekem1":
			ek, err := mlkem.NewEncapsulationKey768(rie1)
			if err != nil {
				t.Fatal(err)
			}
			kem, ct, err := mlkemtest.Encapsulate768(ek, unhex(t, v.RespKEMRandom))
			if err != nil {
				t.Fatal(err)
			}
			reply = append(reply, res.encryptAndHash(t, ct)...)
			res.mixKey(kem)
		}
	}
	reply = append(reply, res.encryptAndHash(t, unhex(t, v.Messages[1].Payload))...)
	// The initiator reads it.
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
			n := mlkem.CiphertextSize768 + chacha20poly1305.Overhead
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
	if hex.EncodeToString(ini.h) != hex.EncodeToString(res.h) {
		t.Fatal("reference: the two sides' handshake hashes differ")
	}
	return hello, reply, hex.EncodeToString(ini.h)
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
