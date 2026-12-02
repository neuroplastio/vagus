package noise_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"testing"

	"neuroplast.io/vagus/pkg/noise"
)

func benchTransportPair(b *testing.B) (*noise.Transport, *noise.Transport) {
	b.Helper()
	static, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	prologue := []byte("vagus session v1\x00" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	ini, hello, err := noise.Initiate(static.PublicKey(), prologue, []byte("/app"))
	if err != nil {
		b.Fatal(err)
	}
	res, _, err := noise.Respond([]*ecdh.PrivateKey{static}, prologue, hello)
	if err != nil {
		b.Fatal(err)
	}
	reply, server, err := res.Reply(nil)
	if err != nil {
		b.Fatal(err)
	}
	_, client, err := ini.Finish(reply)
	if err != nil {
		b.Fatal(err)
	}
	return client, server
}

func BenchmarkTransportSealOpen(b *testing.B) {
	for _, size := range []int{1200, 16384} {
		b.Run(fmt.Sprintf("%dB", size), func(b *testing.B) {
			client, server := benchTransportPair(b)
			plain := make([]byte, size)
			for i := range plain {
				plain[i] = byte(i)
			}
			ct := make([]byte, 0, size+noise.Overhead)
			out := make([]byte, 0, size)

			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for range b.N {
				var err error
				ct, err = client.Seal(ct[:0], plain)
				if err != nil {
					b.Fatal(err)
				}
				out, err = server.Open(out[:0], ct)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkHandshake(b *testing.B) {
	static, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	statics := []*ecdh.PrivateKey{static}
	pub := static.PublicKey()
	prologue := []byte("vagus session v1\x00" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	payload := []byte("/app")

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ini, hello, err := noise.Initiate(pub, prologue, payload)
		if err != nil {
			b.Fatal(err)
		}
		res, _, err := noise.Respond(statics, prologue, hello)
		if err != nil {
			b.Fatal(err)
		}
		reply, _, err := res.Reply(nil)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := ini.Finish(reply); err != nil {
			b.Fatal(err)
		}
	}
}
