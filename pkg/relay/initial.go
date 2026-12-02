package relay

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/cryptobyte"
)

const maxFlightData = 16384

// cid is a QUIC connection ID (RFC 9000 limits length to 20 bytes).
// Storing it by value avoids heap string allocations on packet headers.
type cid struct {
	len  uint8
	data [20]byte
}

// A bounded first flight covers Chromium's multi-packet ClientHello. Original
// UDP datagrams stay untouched for forwarding after SNI selects an endpoint.
type flight struct {
	h3         bool
	format     *initialFormat
	data       [maxFlightData]byte
	seen       [maxFlightData / 8]byte
	maxEnd     int
	contiguous int
	packets    [][]byte
}

func (f *flight) reset() {
	if f.maxEnd > 0 {
		clear(f.data[:f.maxEnd])
		clear(f.seen[:(f.maxEnd+7)/8])
	}
	f.h3 = false
	f.format = nil
	f.maxEnd = 0
	f.contiguous = 0
	f.packets = nil
}

var errInitial = errors.New("unsupported QUIC Initial")

func hkdfLabel1(name string, n int) []byte {
	full := "tls13 " + name
	out := make([]byte, 0, 2+1+len(full)+2)
	out = append(out, byte(n>>8), byte(n), byte(len(full)))
	out = append(out, full...)
	out = append(out, 0, 1) // empty context + HKDF-Expand block counter 1
	return out
}

func hmacPads(key []byte) (ipad, opad [64]byte) {
	setHMACPads(key, &ipad, &opad)
	return ipad, opad
}

func setHMACPads(key []byte, ipad, opad *[64]byte) {
	clear(ipad[:])
	clear(opad[:])
	copy(ipad[:], key)
	copy(opad[:], key)
	for i := range 64 {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
}

func hmacSum(h hash.Hash, ipad, opad *[64]byte, msg, inner, dst []byte) []byte {
	h.Reset()
	_, _ = h.Write(ipad[:])
	_, _ = h.Write(msg)
	h.Sum(inner[:0])
	h.Reset()
	_, _ = h.Write(opad[:])
	_, _ = h.Write(inner)
	return h.Sum(dst[:0])
}

// RFC 9001 §5.2 and RFC 9369 §3 specify the version-specific parts of an Initial.
type initialFormat struct {
	header      byte
	salt        [20]byte
	saltIpad    [64]byte
	saltOpad    [64]byte
	labelPrefix string
	keyLabel1   []byte
	ivLabel1    []byte
	hpLabel1    []byte
}

func newInitialFormat(header byte, labelPrefix string, salt [20]byte) *initialFormat {
	ipad, opad := hmacPads(salt[:])
	return &initialFormat{
		header:      header,
		salt:        salt,
		saltIpad:    ipad,
		saltOpad:    opad,
		labelPrefix: labelPrefix,
		keyLabel1:   hkdfLabel1(labelPrefix+"key", 16),
		ivLabel1:    hkdfLabel1(labelPrefix+"iv", 12),
		hpLabel1:    hkdfLabel1(labelPrefix+"hp", 16),
	}
}

var (
	clientInLabel1  = hkdfLabel1("client in", 32)
	initialFormatV1 = newInitialFormat(0xc0, "quic ", [20]byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a})
	initialFormatV2 = newInitialFormat(0xd0, "quicv2 ", [20]byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9})
	initialFormats  = map[quic.Version]*initialFormat{
		quic.Version1: initialFormatV1,
		quic.Version2: initialFormatV2,
	}
)

type initialScratch struct {
	h       hash.Hash
	ipad    [64]byte
	opad    [64]byte
	inner   [sha256.Size]byte
	initial [sha256.Size]byte
	secret  [sha256.Size]byte
	hpKey   [sha256.Size]byte
	iv      [sha256.Size]byte
	aesKey  [sha256.Size]byte
	mask    [16]byte
	hdr     [128]byte
	plain   [2048]byte
}

var initialScratchPool = sync.Pool{
	New: func() any {
		return &initialScratch{h: sha256.New()}
	},
}

// Only long headers carry both IDs. A server may select a new destination ID
// during the handshake, including through Retry.
func longHeaderIDs(b []byte) (dcid, scid cid, ok bool) {
	if len(b) < 7 {
		return cid{}, cid{}, false
	}
	dLen := int(b[5])
	if dLen > 20 || 6+dLen >= len(b) {
		return cid{}, cid{}, false
	}
	sLen := int(b[6+dLen])
	if sLen > 20 || 7+dLen+sLen > len(b) {
		return cid{}, cid{}, false
	}
	dcid.len = uint8(dLen)
	copy(dcid.data[:dLen], b[6:6+dLen])
	scid.len = uint8(sLen)
	copy(scid.data[:sLen], b[7+dLen:7+dLen+sLen])
	return dcid, scid, true
}

func isRetryPacket(b []byte) bool {
	if len(b) < 5 {
		return false
	}
	switch quic.Version(binary.BigEndian.Uint32(b[1:5])) {
	case quic.Version1:
		return b[0]&0xf0 == 0xf0
	case quic.Version2:
		return b[0]&0xf0 == 0xc0
	default:
		return false
	}
}

func clientInitialFormat(datagram []byte) *initialFormat {
	if len(datagram) < 1200 || datagram[0]&0x80 == 0 {
		return nil
	}
	switch quic.Version(binary.BigEndian.Uint32(datagram[1:5])) {
	case quic.Version1:
		if datagram[0]&0xf0 == 0xc0 {
			return initialFormatV1
		}
	case quic.Version2:
		if datagram[0]&0xf0 == 0xd0 {
			return initialFormatV2
		}
	}
	return nil
}

func (format *initialFormat) payload(datagram []byte) ([]byte, error) {
	return format.payloadInto(datagram, nil)
}

func (format *initialFormat) payloadInto(datagram, dst []byte) ([]byte, error) {
	sc := initialScratchPool.Get().(*initialScratch)
	defer initialScratchPool.Put(sc)
	return format.payloadWithScratch(datagram, dst, sc)
}

func (format *initialFormat) payloadIntoScratch(datagram []byte, sc *initialScratch) ([]byte, error) {
	return format.payloadWithScratch(datagram, sc.plain[:0], sc)
}

func (format *initialFormat) payloadWithScratch(datagram, dst []byte, sc *initialScratch) ([]byte, error) {
	if len(datagram) < 7 {
		return nil, errInitial
	}
	dLen := int(datagram[5])
	if dLen < 8 || dLen > 20 || 6+dLen >= len(datagram) {
		return nil, errInitial
	}
	dcid := datagram[6 : 6+dLen]
	sLen := int(datagram[6+dLen])
	if sLen > 20 || 7+dLen+sLen > len(datagram) {
		return nil, errInitial
	}
	cur := datagram[7+dLen+sLen:]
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

	// RFC 9001 §5.2 Initial key derivation using single-block HKDF-Expand (L <= 32).
	hmacSum(sc.h, &format.saltIpad, &format.saltOpad, dcid, sc.inner[:], sc.initial[:0])
	setHMACPads(sc.initial[:], &sc.ipad, &sc.opad)
	hmacSum(sc.h, &sc.ipad, &sc.opad, clientInLabel1, sc.inner[:], sc.secret[:0])
	setHMACPads(sc.secret[:], &sc.ipad, &sc.opad)
	hmacSum(sc.h, &sc.ipad, &sc.opad, format.hpLabel1, sc.inner[:], sc.hpKey[:0])
	hmacSum(sc.h, &sc.ipad, &sc.opad, format.ivLabel1, sc.inner[:], sc.iv[:0])
	hmacSum(sc.h, &sc.ipad, &sc.opad, format.keyLabel1, sc.inner[:], sc.aesKey[:0])

	hp, _ := aes.NewCipher(sc.hpKey[:16])
	hp.Encrypt(sc.mask[:], packet[pos+4:pos+20])
	first := packet[0] ^ (sc.mask[0] & 15)
	pnLen := int(first&3) + 1
	hdrLen := pos + pnLen
	var hdr []byte
	if hdrLen <= len(sc.hdr) {
		hdr = sc.hdr[:hdrLen]
	} else {
		hdr = make([]byte, hdrLen)
	}
	copy(hdr, packet[:hdrLen])
	hdr[0] = first
	iv := sc.iv[:12]
	for i := range pnLen {
		hdr[pos+i] ^= sc.mask[1+i]
		iv[len(iv)-pnLen+i] ^= hdr[pos+i]
	}
	key, _ := aes.NewCipher(sc.aesKey[:16])
	aead, _ := cipher.NewGCM(key)
	return aead.Open(dst[:0], iv, packet[hdrLen:], hdr)
}

func (f *flight) add(packet []byte) (string, error) {
	sc := initialScratchPool.Get().(*initialScratch)
	plain, err := f.format.payloadIntoScratch(packet, sc)
	if err != nil {
		initialScratchPool.Put(sc)
		return "", err
	}
	host, err := f.addDecrypted(packet, plain)
	initialScratchPool.Put(sc)
	return host, err
}

func skipPadding(b []byte) []byte {
	i := 0
	for len(b)-i >= 8 && binary.LittleEndian.Uint64(b[i:]) == 0 {
		i += 8
	}
	for i < len(b) && b[i] == 0 {
		i++
	}
	return b[i:]
}

// parseSingleInitial handles the common case where an entire ClientHello fits
// in one CRYPTO frame at offset 0 without allocating a 18 KB flight buffer.
// Returns complete=false when multi-packet or multi-frame reassembly is needed.
func parseSingleInitial(plain []byte) (host string, h3 bool, complete bool, err error) {
	cur := plain
	var cryptoData []byte
	seenCrypto := false
	needFlight := false
	for len(cur) > 0 {
		if cur[0] == 0 {
			cur = skipPadding(cur)
			continue
		}
		if cur[0] == 1 {
			cur = cur[1:]
			continue
		}
		t, n, parseErr := quicvarint.Parse(cur)
		if parseErr != nil {
			return "", false, false, parseErr
		}
		cur = cur[n:]
		switch t {
		case 0, 1:
			continue
		case 6:
			off, n, parseErr := quicvarint.Parse(cur)
			if parseErr != nil {
				return "", false, false, parseErr
			}
			cur = cur[n:]
			clen, n, parseErr := quicvarint.Parse(cur)
			if parseErr != nil || off > maxFlightData || clen > maxFlightData-off || clen > uint64(len(cur)-n) {
				return "", false, false, errInitial
			}
			cur = cur[n:]
			if !seenCrypto && off == 0 {
				seenCrypto = true
				cryptoData = cur[:clen]
			} else {
				needFlight = true
			}
			cur = cur[clen:]
		default:
			return "", false, false, errInitial
		}
	}
	if !seenCrypto || needFlight {
		return "", false, false, nil
	}
	return parseClientHello(cryptoData)
}

func (f *flight) addDecrypted(packet, plain []byte) (string, error) {
	if len(f.packets) >= 8 {
		return "", errInitial
	}
	f.packets = append(f.packets, bytes.Clone(packet))
	cur := plain
	for len(cur) > 0 {
		if cur[0] == 0 {
			cur = skipPadding(cur)
			continue
		}
		if cur[0] == 1 {
			cur = cur[1:]
			continue
		}
		t, n, err := quicvarint.Parse(cur)
		if err != nil {
			return "", err
		}
		cur = cur[n:]
		switch t {
		case 0, 1:
			continue
		case 6:
			off, n, err := quicvarint.Parse(cur)
			if err != nil {
				return "", err
			}
			cur = cur[n:]
			clen, n, err := quicvarint.Parse(cur)
			if err != nil || off > maxFlightData || clen > maxFlightData-off || clen > uint64(len(cur)-n) {
				return "", errInitial
			}
			cur = cur[n:]
			chunk := cur[:clen]
			cur = cur[clen:]
			base := int(off)
			end := base + int(clen)
			if base >= f.maxEnd {
				if len(chunk) > 0 {
					copy(f.data[base:end], chunk)
					startByte := base >> 3
					endByte := (end - 1) >> 3
					lowMask := byte(0xff << (base & 7))
					highMask := byte(0xff >> (7 - ((end - 1) & 7)))
					if startByte == endByte {
						f.seen[startByte] |= lowMask & highMask
					} else {
						f.seen[startByte] |= lowMask
						for j := startByte + 1; j < endByte; j++ {
							f.seen[j] = 0xff
						}
						f.seen[endByte] |= highMask
					}
				}
			} else {
				for i, v := range chunk {
					idx := base + i
					mask := byte(1 << (idx & 7))
					if f.seen[idx>>3]&mask != 0 {
						if f.data[idx] != v {
							return "", errInitial
						}
						continue
					}
					f.data[idx] = v
					f.seen[idx>>3] |= mask
				}
			}
			if end > f.maxEnd {
				f.maxEnd = end
			}
		default:
			return "", errInitial
		}
	}
	for f.contiguous < maxFlightData {
		if f.contiguous&7 == 0 && f.seen[f.contiguous>>3] == 0xff {
			f.contiguous += 8
			continue
		}
		if f.seen[f.contiguous>>3]&(1<<(f.contiguous&7)) == 0 {
			break
		}
		f.contiguous++
	}
	host, h3, complete, err := parseClientHello(f.data[:f.contiguous])
	if err != nil || !complete {
		return "", err
	}
	f.h3 = h3
	return host, nil
}

func parseClientHello(data []byte) (hostname string, h3 bool, complete bool, err error) {
	hello := cryptobyte.String(data)
	var typ uint8
	var body, field, extensions cryptobyte.String
	if !hello.ReadUint8(&typ) || !hello.ReadUint24LengthPrefixed(&body) {
		return "", false, false, nil
	}
	if typ != 1 || !body.Skip(34) || !body.ReadUint8LengthPrefixed(&field) || !body.ReadUint16LengthPrefixed(&field) || !body.ReadUint8LengthPrefixed(&field) || !body.ReadUint16LengthPrefixed(&extensions) || !body.Empty() {
		return "", false, false, errInitial
	}
	var seenSNI, seenALPN bool
	for !extensions.Empty() {
		var id uint16
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&field) {
			return "", false, false, errInitial
		}
		if id == 16 {
			if seenALPN {
				return "", false, false, errInitial
			}
			seenALPN = true
			var protocols, alpn cryptobyte.String
			if !field.ReadUint16LengthPrefixed(&protocols) || !field.Empty() {
				return "", false, false, errInitial
			}
			for !protocols.Empty() {
				if !protocols.ReadUint8LengthPrefixed(&alpn) || len(alpn) == 0 {
					return "", false, false, errInitial
				}
				if string(alpn) == "h3" {
					h3 = true
				}
			}
		}
		if id != 0 {
			continue
		}
		if seenSNI {
			return "", false, false, errInitial
		}
		seenSNI = true
		var names, host cryptobyte.String
		if !field.ReadUint16LengthPrefixed(&names) || !field.Empty() || !names.ReadUint8(&typ) || typ != 0 || !names.ReadUint16LengthPrefixed(&host) || !names.Empty() || len(host) == 0 {
			return "", false, false, errInitial
		}
		hostname = string(host)
	}
	if hostname != "" {
		return hostname, h3, true, nil
	}
	return "", false, false, errInitial
}
