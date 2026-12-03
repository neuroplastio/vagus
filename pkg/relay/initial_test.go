package relay

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/cryptobyte"
)

func buildClientHello(t *testing.T, sni string, alpns []string, duplicateSNI, duplicateALPN, trailingBody bool) []byte {
	t.Helper()
	var exts cryptobyte.Builder
	addSNI := func(host string) {
		exts.AddUint16(0)
		exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16LengthPrefixed(func(names *cryptobyte.Builder) {
				names.AddUint8(0)
				names.AddUint16LengthPrefixed(func(h *cryptobyte.Builder) {
					h.AddBytes([]byte(host))
				})
			})
		})
	}
	addALPN := func(protos []string) {
		exts.AddUint16(16)
		exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
				for _, p := range protos {
					list.AddUint8LengthPrefixed(func(item *cryptobyte.Builder) {
						item.AddBytes([]byte(p))
					})
				}
			})
		})
	}
	if sni != "" {
		addSNI(sni)
		if duplicateSNI {
			addSNI("other.example")
		}
	}
	if len(alpns) > 0 {
		addALPN(alpns)
		if duplicateALPN {
			addALPN([]string{"h3"})
		}
	}
	extBytes, err := exts.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var msg cryptobyte.Builder
	msg.AddUint8(1)
	msg.AddUint24LengthPrefixed(func(body *cryptobyte.Builder) {
		body.AddUint16(0x0303)
		body.AddBytes(make([]byte, 32))
		body.AddUint8LengthPrefixed(func(*cryptobyte.Builder) {})
		body.AddUint16LengthPrefixed(func(cs *cryptobyte.Builder) { cs.AddUint16(0x1301) })
		body.AddUint8LengthPrefixed(func(cm *cryptobyte.Builder) { cm.AddUint8(0) })
		body.AddUint16LengthPrefixed(func(e *cryptobyte.Builder) { e.AddBytes(extBytes) })
		if trailingBody {
			body.AddUint8(0xff)
		}
	})
	out, err := msg.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func testLabel(secret []byte, name string, n int) []byte {
	name = "tls13 " + name
	info := append([]byte{byte(n >> 8), byte(n), byte(len(name))}, name...)
	info = append(info, 0)
	out, _ := hkdf.Expand(sha256.New, secret, string(info), n)
	return out
}

func makeCID(s string) cid {
	var c cid
	c.len = uint8(len(s))
	copy(c.data[:], s)
	return c
}

func encryptInitial(t *testing.T, version quic.Version, dcid []byte, pn uint32, off uint64, cryptoData []byte) []byte {
	t.Helper()
	format := initialFormats[version]
	var payload []byte
	payload = quicvarint.Append(payload, 6)
	payload = quicvarint.Append(payload, off)
	payload = quicvarint.Append(payload, uint64(len(cryptoData)))
	payload = append(payload, cryptoData...)
	for len(payload) < 1200 {
		payload = append(payload, 0) // PADDING frames
	}

	var hdr []byte
	hdr = append(hdr, format.header|0x01) // 2-byte PN
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(version))
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0)            // empty SCID
	hdr = quicvarint.Append(hdr, 0) // empty token
	pnLen := 2
	hdr = quicvarint.Append(hdr, uint64(pnLen+len(payload)+16))
	pnOffset := len(hdr)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(pn))

	initial, _ := hkdf.Extract(sha256.New, dcid, format.salt[:])
	secret := testLabel(initial, "client in", 32)
	key, _ := aes.NewCipher(testLabel(secret, format.labelPrefix+"key", 16))
	aead, _ := cipher.NewGCM(key)
	iv := testLabel(secret, format.labelPrefix+"iv", 12)
	iv[len(iv)-2] ^= byte(pn >> 8)
	iv[len(iv)-1] ^= byte(pn)
	ct := aead.Seal(nil, iv, payload, hdr)

	pkt := append(bytes.Clone(hdr), ct...)
	hp, _ := aes.NewCipher(testLabel(secret, format.labelPrefix+"hp", 16))
	var mask [16]byte
	hp.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	pkt[pnOffset+1] ^= mask[2]
	return pkt
}

func TestFlightCryptoOverlapAndRetransmission(t *testing.T) {
	t.Parallel()
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ch1 := buildClientHello(t, "good.relay.test", []string{"h3"}, false, false, false)
	split := len(ch1) / 2

	// Multi-packet split with identical retransmission succeeds.
	f := &flight{format: initialFormats[quic.Version1]}
	p1 := encryptInitial(t, quic.Version1, dcid, 0, 0, ch1[:split])
	p1dup := encryptInitial(t, quic.Version1, dcid, 1, 0, ch1[:split])
	p2 := encryptInitial(t, quic.Version1, dcid, 2, uint64(split), ch1[split:])
	if host, err := f.add(p1); err != nil || host != "" {
		t.Fatalf("part 1: host=%q err=%v", host, err)
	}
	if host, err := f.add(p1dup); err != nil || host != "" {
		t.Fatalf("dup part 1: host=%q err=%v", host, err)
	}
	host, err := f.add(p2)
	if err != nil || host != "good.relay.test" || !f.h3 {
		t.Fatalf("part 2: host=%q h3=%v err=%v", host, f.h3, err)
	}

	// Conflicting CRYPTO overlap (SNI/ALPN smuggling) must be rejected.
	chSmuggled := buildClientHello(t, "evil.relay.test", []string{"bad"}, false, false, false)
	chCover := buildClientHello(t, "good.relay.test", []string{"h3"}, false, false, false)
	f2 := &flight{format: initialFormats[quic.Version1]}
	q1 := encryptInitial(t, quic.Version1, dcid, 0, 0, chSmuggled[:len(chSmuggled)-1])
	q2 := encryptInitial(t, quic.Version1, dcid, 1, 0, chCover)
	if host, err := f2.add(q1); err != nil || host != "" {
		t.Fatalf("smuggle part 1: host=%q err=%v", host, err)
	}
	if host, err := f2.add(q2); err == nil || host != "" {
		t.Fatalf("expected error on conflicting CRYPTO overlap; got host=%q err=%v", host, err)
	}
}

func TestFlightRejectsMalformedExtensions(t *testing.T) {
	t.Parallel()
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	cases := []struct {
		name string
		ch   []byte
	}{
		{"duplicate SNI", buildClientHello(t, "a.relay.test", []string{"h3"}, true, false, false)},
		{"duplicate ALPN", buildClientHello(t, "a.relay.test", []string{"h3"}, false, true, false)},
		{"trailing body", buildClientHello(t, "a.relay.test", []string{"h3"}, false, false, true)},
	}
	for _, tc := range cases {
		f := &flight{format: initialFormats[quic.Version1]}
		pkt := encryptInitial(t, quic.Version1, dcid, 0, 0, tc.ch)
		if host, err := f.add(pkt); err == nil || host != "" {
			t.Fatalf("%s: expected rejection, got host=%q err=%v", tc.name, host, err)
		}
	}
}

func TestPendingPerSourceCapAndTTLPreservation(t *testing.T) {
	t.Parallel()
	r := &router{
		endpoints:       make(map[string]*connector),
		byPeer:          make(map[netip.AddrPort]*route),
		byID:            make(map[uint32]*route),
		pending:         make(map[netip.AddrPort]*opening),
		pendingBySource: make(map[netip.Prefix]int),
		suffix:          ".relay.test",
	}
	ch := buildClientHello(t, "a.relay.test", []string{"h3"}, false, false, false)
	dcid1 := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	dcid2 := []byte{9, 9, 9, 9, 9, 9, 9, 9}
	part1 := encryptInitial(t, quic.Version1, dcid1, 0, 0, ch[:len(ch)-1])
	part1NewDCID := encryptInitial(t, quic.Version1, dcid2, 0, 0, ch[:len(ch)-1])

	ip1 := netip.MustParseAddr("192.0.2.10")
	for port := uint16(10000); port < 10010; port++ {
		r.selectRoute(netip.AddrPortFrom(ip1, port), part1)
	}
	if len(r.pending) != maxPendingPerSource {
		t.Fatalf("pending len = %d, want %d", len(r.pending), maxPendingPerSource)
	}
	// Another IP is unaffected.
	ip2 := netip.MustParseAddr("192.0.2.11")
	r.selectRoute(netip.AddrPortFrom(ip2, 20000), part1)
	if len(r.pending) != maxPendingPerSource+1 {
		t.Fatalf("second IP blocked: pending len = %d", len(r.pending))
	}
	// Rotating DCID on an existing pending tuple must preserve original since timestamp.
	firstAddr := netip.AddrPortFrom(ip1, 10000)
	origSince := time.Now().Add(-2 * time.Second)
	r.pending[firstAddr].since = origSince
	r.selectRoute(firstAddr, part1NewDCID)
	if !r.pending[firstAddr].since.Equal(origSince) {
		t.Fatalf("since reset on DCID rotation: got %v, want %v", r.pending[firstAddr].since, origSince)
	}
}

func TestRetryPacketDetectionAndCIDMatching(t *testing.T) {
	t.Parallel()
	v1Retry := binary.BigEndian.AppendUint32([]byte{0xf0}, uint32(quic.Version1))
	v2Retry := binary.BigEndian.AppendUint32([]byte{0xc0}, uint32(quic.Version2))
	v1Initial := binary.BigEndian.AppendUint32([]byte{0xc0}, uint32(quic.Version1))
	if !isRetryPacket(v1Retry) || !isRetryPacket(v2Retry) || isRetryPacket(v1Initial) {
		t.Fatal("unexpected retry detection result")
	}

	// Protected-mode route must not match a 0-length DCID Initial against empty serverCID.
	i, err := newIssuer(Admission{Origins: []string{"https://app.example"}})
	if err != nil {
		t.Fatal(err)
	}
	ep := &connector{outbound: make(chan packet, 4)}
	addr := netip.MustParseAddrPort("192.0.2.5:12345")
	active := &route{firstDCID: makeCID("12345678"), retryCID: makeCID("retrycid"), addr: addr, id: 1, endpoint: ep}
	r := &router{
		issuer:          i,
		endpoints:       make(map[string]*connector),
		byPeer:          map[netip.AddrPort]*route{addr: active},
		byID:            map[uint32]*route{1: active},
		pending:         make(map[netip.AddrPort]*opening),
		pendingBySource: make(map[netip.Prefix]int),
		suffix:          ".relay.test",
	}
	zeroDCID := make([]byte, 1200)
	zeroDCID[0] = 0xc0
	binary.BigEndian.PutUint32(zeroDCID[1:5], uint32(quic.Version1))
	zeroDCID[5] = 0 // 0-length DCID
	zeroDCID[6] = 0 // 0-length SCID
	if got, _ := r.selectRoute(addr, zeroDCID); got != nil {
		t.Fatal("0-length DCID Initial unexpectedly matched active route")
	}
	// Post-Retry Initial matching retryCID still routes even after serverCID is set.
	active.serverCID = makeCID("servercid")
	retryInit := make([]byte, 1200)
	retryInit[0] = 0xc0
	binary.BigEndian.PutUint32(retryInit[1:5], uint32(quic.Version1))
	retryInit[5] = byte(len("retrycid"))
	copy(retryInit[6:], "retrycid")
	if got, _ := r.selectRoute(addr, retryInit); got != active {
		t.Fatal("post-Retry Initial did not match retryCID")
	}
}

func TestSingleInitialFastPathEdgeCases(t *testing.T) {
	t.Parallel()
	ch := buildClientHello(t, "good.relay.test", []string{"h3"}, false, false, false)

	// Valid single CRYPTO frame at offset 0 followed by PADDING and PING.
	var payload []byte
	payload = quicvarint.Append(payload, 6)
	payload = quicvarint.Append(payload, 0)
	payload = quicvarint.Append(payload, uint64(len(ch)))
	payload = append(payload, ch...)
	payload = append(payload, 0, 0, 1, 0)
	host, h3, complete, err := parseSingleInitial(payload)
	if err != nil || !complete || !h3 || host != "good.relay.test" {
		t.Fatalf("valid single: host=%q h3=%v complete=%v err=%v", host, h3, complete, err)
	}

	// Trailing unsupported frame type (ACK = 2) must still be rejected.
	withACK := append(append([]byte(nil), payload...), 2)
	if _, _, _, err := parseSingleInitial(withACK); err == nil {
		t.Fatal("expected error for trailing unsupported frame")
	}

	// Multiple CRYPTO frames in one packet must defer to flight reassembly (complete=false, err=nil).
	split := len(ch) / 2
	var twoFrames []byte
	twoFrames = quicvarint.Append(twoFrames, 6)
	twoFrames = quicvarint.Append(twoFrames, 0)
	twoFrames = quicvarint.Append(twoFrames, uint64(split))
	twoFrames = append(twoFrames, ch[:split]...)
	twoFrames = quicvarint.Append(twoFrames, 6)
	twoFrames = quicvarint.Append(twoFrames, uint64(split))
	twoFrames = quicvarint.Append(twoFrames, uint64(len(ch)-split))
	twoFrames = append(twoFrames, ch[split:]...)
	if _, _, complete, err := parseSingleInitial(twoFrames); err != nil || complete {
		t.Fatalf("two CRYPTO frames: complete=%v err=%v, want false/nil", complete, err)
	}

	// Same-DCID pending flight must still reject a complete cover ClientHello on packet 2.
	dcid := []byte{2, 3, 4, 5, 6, 7, 8, 9}
	ep := &connector{outbound: make(chan packet, 4)}
	r := &router{
		endpoints:       map[string]*connector{"good": ep},
		byPeer:          make(map[netip.AddrPort]*route),
		byID:            make(map[uint32]*route),
		pending:         make(map[netip.AddrPort]*opening),
		pendingBySource: make(map[netip.Prefix]int),
		suffix:          ".relay.test",
	}
	chEvil := buildClientHello(t, "evil.relay.test", []string{"h3"}, false, false, false)
	q1 := encryptInitial(t, quic.Version1, dcid, 0, 0, chEvil[:len(chEvil)-1])
	q2 := encryptInitial(t, quic.Version1, dcid, 1, 0, ch)
	addr := netip.MustParseAddrPort("192.0.2.77:55555")
	if got, _ := r.selectRoute(addr, q1); got != nil {
		t.Fatal("expected pending on partial packet 1")
	}
	if got, _ := r.selectRoute(addr, q2); got != nil {
		t.Fatal("expected rejection on conflicting overlap cover ClientHello")
	}
	if len(r.pending) != 0 {
		t.Fatalf("pending not cleaned up after conflict: len=%d", len(r.pending))
	}
}
