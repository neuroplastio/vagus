// Adapted from the plx QUIC forwarder (6941910d9) for standalone use.
package webderp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/cryptobyte"
)

// A bounded first flight covers Chromium's multi-packet ClientHello. Original
// UDP datagrams stay untouched for forwarding after SNI selects an endpoint.
type flight struct {
	data       [16384]byte
	seen       [16384]bool
	contiguous int
	packets    [][]byte
}

var errInitial = errors.New("unsupported QUIC Initial")

func label(secret []byte, name string, n int) []byte {
	name = "tls13 " + name
	info := append([]byte{byte(n >> 8), byte(n), byte(len(name))}, name...)
	info = append(info, 0)
	out, _ := hkdf.Expand(sha256.New, secret, string(info), n)
	return out
}

func initialPayload(datagram []byte) ([]byte, error) {
	if len(datagram) < 1200 || datagram[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(datagram[1:5]) != 1 {
		return nil, errInitial
	}
	cur := cryptobyte.String(datagram[5:])
	var dcid, scid cryptobyte.String
	if !cur.ReadUint8LengthPrefixed(&dcid) || len(dcid) < 8 || len(dcid) > 20 || !cur.ReadUint8LengthPrefixed(&scid) || len(scid) > 20 {
		return nil, errInitial
	}
	token, n, err := quicvarint.Parse(cur)
	if err != nil || token > uint64(len(cur)-n) {
		return nil, errInitial
	}
	cur = cur[n+int(token):]
	length, n, err := quicvarint.Parse(cur)
	if err != nil || length > uint64(len(cur)-n) || length < 20 {
		return nil, errInitial
	}
	pos := len(datagram) - len(cur) + n
	packet := datagram[:pos+int(length)]
	// RFC 9001 sections 5.2 and 5.4.3. The public salt here is specific to QUIC v1.
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	initial, _ := hkdf.Extract(sha256.New, []byte(dcid), salt)
	secret := label(initial, "client in", 32)
	hp, _ := aes.NewCipher(label(secret, "quic hp", 16))
	var mask [16]byte
	hp.Encrypt(mask[:], packet[pos+4:pos+20])
	first := packet[0] ^ (mask[0] & 15)
	pnLen := int(first&3) + 1
	hdr := bytes.Clone(packet[:pos+pnLen])
	hdr[0] = first
	iv := label(secret, "quic iv", 12)
	for i := range pnLen {
		hdr[pos+i] ^= mask[1+i]
		iv[len(iv)-pnLen+i] ^= hdr[pos+i]
	}
	key, _ := aes.NewCipher(label(secret, "quic key", 16))
	aead, _ := cipher.NewGCM(key)
	return aead.Open(nil, iv, packet[len(hdr):], hdr)
}

func (f *flight) add(packet []byte) (string, error) {
	plain, err := initialPayload(packet)
	if err != nil {
		return "", err
	}
	if len(f.packets) >= 8 {
		return "", errInitial
	}
	f.packets = append(f.packets, bytes.Clone(packet))
	r := bytes.NewReader(plain)
	for r.Len() > 0 {
		t, err := quicvarint.Read(r)
		if err != nil {
			return "", err
		}
		switch t {
		case 0, 1:
			continue
		case 6:
			off, err := quicvarint.Read(r)
			if err != nil {
				return "", err
			}
			n, err := quicvarint.Read(r)
			if err != nil || off > uint64(len(f.data)) || n > uint64(len(f.data))-off || n > uint64(r.Len()) {
				return "", errInitial
			}
			if _, err = io.ReadFull(r, f.data[off:off+n]); err != nil {
				return "", err
			}
			for i := off; i < off+n; i++ {
				f.seen[i] = true
			}
		default:
			return "", errInitial
		}
	}
	for f.contiguous < len(f.data) && f.seen[f.contiguous] {
		f.contiguous++
	}
	hello := cryptobyte.String(f.data[:f.contiguous])
	var typ uint8
	var body, field, extensions cryptobyte.String
	if !hello.ReadUint8(&typ) || !hello.ReadUint24LengthPrefixed(&body) {
		return "", nil
	}
	if typ != 1 || !body.Skip(34) || !body.ReadUint8LengthPrefixed(&field) || !body.ReadUint16LengthPrefixed(&field) || !body.ReadUint8LengthPrefixed(&field) || !body.ReadUint16LengthPrefixed(&extensions) {
		return "", errInitial
	}
	for !extensions.Empty() {
		var id uint16
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&field) {
			return "", errInitial
		}
		if id != 0 {
			continue
		}
		var names, host cryptobyte.String
		if !field.ReadUint16LengthPrefixed(&names) || !names.ReadUint8(&typ) || typ != 0 || !names.ReadUint16LengthPrefixed(&host) {
			return "", errInitial
		}
		return string(host), nil
	}
	return "", errInitial
}
