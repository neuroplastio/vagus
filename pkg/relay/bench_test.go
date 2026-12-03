package relay

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/cryptobyte"
)

func benchBuildClientHello(b *testing.B, sni string, alpns []string, padBytes int) []byte {
	b.Helper()
	var exts cryptobyte.Builder
	exts.AddUint16(0)
	exts.AddUint16LengthPrefixed(func(ext *cryptobyte.Builder) {
		ext.AddUint16LengthPrefixed(func(names *cryptobyte.Builder) {
			names.AddUint8(0)
			names.AddUint16LengthPrefixed(func(h *cryptobyte.Builder) {
				h.AddBytes([]byte(sni))
			})
		})
	})
	if len(alpns) > 0 {
		exts.AddUint16(16)
		exts.AddUint16LengthPrefixed(func(ext *cryptobyte.Builder) {
			ext.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
				for _, p := range alpns {
					list.AddUint8LengthPrefixed(func(item *cryptobyte.Builder) {
						item.AddBytes([]byte(p))
					})
				}
			})
		})
	}
	if padBytes > 0 {
		// Extension 21 (padding) to simulate large post-quantum ClientHello.
		exts.AddUint16(21)
		exts.AddUint16LengthPrefixed(func(ext *cryptobyte.Builder) {
			ext.AddBytes(make([]byte, padBytes))
		})
	}
	extBytes, err := exts.Bytes()
	if err != nil {
		b.Fatal(err)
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
	})
	out, err := msg.Bytes()
	if err != nil {
		b.Fatal(err)
	}
	return out
}

func benchEncryptInitial(b *testing.B, version quic.Version, dcid []byte, pn uint32, off uint64, cryptoData []byte) []byte {
	b.Helper()
	format := initialFormats[version]
	var payload []byte
	payload = quicvarint.Append(payload, 6)
	payload = quicvarint.Append(payload, off)
	payload = quicvarint.Append(payload, uint64(len(cryptoData)))
	payload = append(payload, cryptoData...)
	for len(payload) < 1200 {
		payload = append(payload, 0)
	}

	var hdr []byte
	hdr = append(hdr, format.header|0x01)
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(version))
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0)
	hdr = quicvarint.Append(hdr, 0)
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

func makeShortHeaderPacket(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x43 // 1-RTT short header (MSB = 0, fixed bit = 1)
	// Include QUIC v1 bytes at 1..5 to also test worst-case accidental version match if MSB isn't checked.
	binary.BigEndian.PutUint32(p[1:5], uint32(quic.Version1))
	return p
}

func BenchmarkSelectRouteActive(b *testing.B) {
	ep := &connector{outbound: make(chan packet, 128)}
	addr := netip.MustParseAddrPort("192.0.2.10:44321")
	rt := &route{addr: addr, id: 1, endpoint: ep}
	rt.seen.Store(time.Now().UnixNano())
	r := &router{
		endpoints:       map[string]*connector{"ep": ep},
		byPeer:          map[netip.AddrPort]*route{addr: rt},
		byID:            map[uint32]*route{1: rt},
		pending:         make(map[netip.AddrPort]*opening),
		pendingBySource: make(map[netip.Prefix]int),
		suffix:          ".relay.test",
	}
	pkt := makeShortHeaderPacket(1280)

	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	for range b.N {
		p, buffered := r.selectRoute(addr, pkt)
		if p == nil || len(buffered) != 0 {
			b.Fatal("route miss")
		}
	}
}

func BenchmarkForwardActive(b *testing.B) {
	ep := &connector{outbound: make(chan packet, 128)}
	addr := netip.MustParseAddrPort("192.0.2.10:44321")
	rt := &route{addr: addr, id: 1, endpoint: ep}
	rt.seen.Store(time.Now().UnixNano())
	r := &router{
		endpoints:       map[string]*connector{"ep": ep},
		byPeer:          map[netip.AddrPort]*route{addr: rt},
		byID:            map[uint32]*route{1: rt},
		pending:         make(map[netip.AddrPort]*opening),
		pendingBySource: make(map[netip.Prefix]int),
		suffix:          ".relay.test",
	}
	pkt := makeShortHeaderPacket(1280)

	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	for range b.N {
		r.forward(addr, pkt)
		p := <-ep.outbound
		if p.id != 1 {
			b.Fatal("bad packet id")
		}
		p.release()
	}
}

func BenchmarkRouterActiveParallel(b *testing.B) {
	const numRoutes = 64
	r := &router{
		endpoints:       make(map[string]*connector),
		byPeer:          make(map[netip.AddrPort]*route, numRoutes),
		byID:            make(map[uint32]*route, numRoutes),
		pending:         make(map[netip.AddrPort]*opening),
		pendingBySource: make(map[netip.Prefix]int),
		suffix:          ".relay.test",
	}
	ep := &connector{outbound: make(chan packet, 128)}
	r.endpoints["ep"] = ep
	addrs := make([]netip.AddrPort, numRoutes)
	for i := range numRoutes {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), uint16(10000+i))
		id := uint32(i + 1)
		rt := &route{addr: addr, id: id, endpoint: ep}
		rt.seen.Store(time.Now().UnixNano())
		r.byPeer[addr] = rt
		r.byID[id] = rt
		addrs[i] = addr
	}
	pkt := makeShortHeaderPacket(1280)

	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		idx := 0
		for pb.Next() {
			if idx&1 == 0 {
				p, _ := r.selectRoute(addrs[idx%numRoutes], pkt)
				if p == nil {
					b.Error("route miss")
				}
			} else {
				id := uint32(idx%numRoutes + 1)
				r.mu.RLock()
				peer := r.byID[id]
				if peer != nil && peer.endpoint == ep {
					peer.touch()
				}
				r.mu.RUnlock()
				if peer == nil {
					b.Error("id miss")
				}
			}
			idx++
		}
	})
}

func BenchmarkLongHeaderIDs(b *testing.B) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ch := benchBuildClientHello(b, "good.relay.test", []string{"h3"}, 0)
	pkt := benchEncryptInitial(b, quic.Version1, dcid, 0, 0, ch)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		d, s, ok := longHeaderIDs(pkt)
		if !ok || d.len != 8 || s.len != 0 {
			b.Fatal("unexpected parse")
		}
	}
}

func BenchmarkInitialPayloadDecrypt(b *testing.B) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ch := benchBuildClientHello(b, strings.Repeat("a", 52)+".relay.test", []string{"h3"}, 0)
	for _, ver := range []quic.Version{quic.Version1, quic.Version2} {
		pkt := benchEncryptInitial(b, ver, dcid, 0, 0, ch)
		format := initialFormats[ver]
		dst := make([]byte, 2048)
		b.Run(ver.String(), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(pkt)))
			b.ResetTimer()
			for range b.N {
				plain, err := format.payloadInto(pkt, dst[:0])
				if err != nil || len(plain) == 0 {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFlightAddSinglePacket(b *testing.B) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ch := benchBuildClientHello(b, strings.Repeat("a", 52)+".relay.test", []string{"h3"}, 0)
	pkt := benchEncryptInitial(b, quic.Version1, dcid, 0, 0, ch)
	format := initialFormats[quic.Version1]
	plain, err := format.payload(pkt)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	for range b.N {
		f := flight{format: format}
		host, err := f.addDecrypted(pkt, plain)
		if err != nil || host == "" {
			b.Fatal(err)
		}
	}
}

func BenchmarkFlightAddMultiPacket(b *testing.B) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	// Simulate Chromium post-quantum ~1700-byte ClientHello split across 2 Initial packets.
	ch := benchBuildClientHello(b, strings.Repeat("a", 52)+".relay.test", []string{"h3"}, 1500)
	split := 1000
	format := initialFormats[quic.Version1]
	p1 := benchEncryptInitial(b, quic.Version1, dcid, 0, 0, ch[:split])
	p2 := benchEncryptInitial(b, quic.Version1, dcid, 1, uint64(split), ch[split:])
	plain1, err := format.payload(p1)
	if err != nil {
		b.Fatal(err)
	}
	plain2, err := format.payload(p2)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(p1) + len(p2)))
	b.ResetTimer()
	for range b.N {
		f := flight{format: format}
		if host, err := f.addDecrypted(p1, plain1); err != nil || host != "" {
			b.Fatalf("part1: host=%q err=%v", host, err)
		}
		if host, err := f.addDecrypted(p2, plain2); err != nil || host == "" {
			b.Fatalf("part2: host=%q err=%v", host, err)
		}
	}
}

func BenchmarkSelectRouteNewSinglePacket(b *testing.B) {
	id := strings.Repeat("a", 52)
	ep := &connector{outbound: make(chan packet, 128)}
	r := &router{
		endpoints:       map[string]*connector{id: ep},
		byPeer:          make(map[netip.AddrPort]*route),
		byID:            make(map[uint32]*route),
		pending:         make(map[netip.AddrPort]*opening),
		pendingBySource: make(map[netip.Prefix]int),
		suffix:          ".relay.test",
	}
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ch := benchBuildClientHello(b, id+".relay.test", []string{"h3"}, 0)
	pkt := benchEncryptInitial(b, quic.Version1, dcid, 0, 0, ch)
	addr := netip.MustParseAddrPort("192.0.2.50:40000")

	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	for range b.N {
		// Clear route so each iteration exercises new-connection admission.
		delete(r.byPeer, addr)
		clear(r.byID)
		p, buffered := r.selectRoute(addr, pkt)
		if p == nil || len(buffered) != 0 {
			b.Fatal("new route failed")
		}
	}
}

func BenchmarkSelectRouteNewMultiPacket(b *testing.B) {
	id := strings.Repeat("a", 52)
	ep := &connector{outbound: make(chan packet, 128)}
	r := &router{
		endpoints:       map[string]*connector{id: ep},
		byPeer:          make(map[netip.AddrPort]*route),
		byID:            make(map[uint32]*route),
		pending:         make(map[netip.AddrPort]*opening),
		pendingBySource: make(map[netip.Prefix]int),
		suffix:          ".relay.test",
	}
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ch := benchBuildClientHello(b, id+".relay.test", []string{"h3"}, 1500)
	split := 1000
	p1 := benchEncryptInitial(b, quic.Version1, dcid, 0, 0, ch[:split])
	p2 := benchEncryptInitial(b, quic.Version1, dcid, 1, uint64(split), ch[split:])
	addr := netip.MustParseAddrPort("192.0.2.51:40001")

	b.ReportAllocs()
	b.SetBytes(int64(len(p1) + len(p2)))
	b.ResetTimer()
	for range b.N {
		delete(r.byPeer, addr)
		clear(r.byID)
		if p, _ := r.selectRoute(addr, p1); p != nil {
			b.Fatal("expected pending on part1")
		}
		p, pkts := r.selectRoute(addr, p2)
		if p == nil || len(pkts) != 2 {
			b.Fatal("expected route on part2")
		}
	}
}

func BenchmarkAdmissionServeHTTP(b *testing.B) {
	const origin = "https://app.example"
	id := strings.Repeat("a", 52)
	i, err := newIssuer(Admission{Origins: []string{origin}, AttemptsPerMinute: math.MaxInt})
	if err != nil {
		b.Fatal(err)
	}
	r := &router{
		issuer:    i,
		endpoints: map[string]*connector{id: new(connector)},
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/routes/"+id, http.NoBody)
	req.RemoteAddr = "192.0.2.1:4321"
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	ip := netip.MustParseAddr("192.0.2.1")

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		if res.Code != http.StatusCreated {
			b.Fatalf("status = %d", res.Code)
		}
		i.consume(res.Body.String(), ip, time.Now())
	}
}
