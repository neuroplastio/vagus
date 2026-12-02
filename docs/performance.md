---
group: Reference
order: 40
nav: Performance
description: Relay and connector per-packet benchmark numbers, test environment, and operational takeaways
---

# Performance

Per-packet CPU and allocation costs for the relay and connector, measured with the repository's Go benchmarks. On an established client route, the relay forwards a datagram with a map lookup, a pooled buffer copy, and a channel send: zero allocations and no cryptography.

## Test environment

- Command: `go test -run='^$' -bench=. -benchmem -count=10` in `pkg/relay`, `pkg/connector`, `pkg/connector/protocol`, `pkg/noise` and `pkg/session` (`make bench` runs them once).
- Environment: Go 1.27.4, `linux/amd64`, AMD Ryzen 5 5600X (6 cores, 12 threads).
- Because the host was shared during measurement, each number below is the fastest of 10 runs (closest to code-only cost). Medians ran up to twice as long. Treat these numbers as orders of magnitude and use `benchstat` on your own hardware to evaluate changes.

## Relay benchmarks

### Established route

Packets after the Initial flight are short-header QUIC packets from a known client `IP:port`. These benchmarks use 1,280-byte packets.

| Benchmark | Time per packet | Allocations | Operation |
| --- | --- | --- | --- |
| `SelectRouteActive` | 45 ns | 0 | Look up the route for a known client address |
| `ForwardActive` | 150 ns | 0 | Look up the route, copy into a pooled buffer, and enqueue for the connector |
| `RouterActiveParallel` | 32 ns | 0 | Concurrent forward and return lookups across 64 routes on 12 threads (wall time per operation across the machine) |
| `LongHeaderIDs` | 27 ns | 0 | Parse connection IDs from a QUIC long header |

At 150 ns per packet, one core can route about 6.5 million packets per second (about 8 GB/s of 1,280-byte packets) before NIC and kernel UDP overhead, which dominate in deployment.

### New connection

A client's first packet is a QUIC Initial. The relay removes public header protection, decrypts the payload to read SNI, and binds the route. Multi-packet Initials are reassembled first.

| Benchmark | Time | Allocations | Operation |
| --- | --- | --- | --- |
| `InitialPayloadDecrypt/v1` | 2.0 µs | 3 | Decrypt a QUIC v1 Initial payload |
| `InitialPayloadDecrypt/v2` | 2.1 µs | 3 | Decrypt a QUIC v2 Initial payload |
| `SelectRouteNewSinglePacket` | 4.8 µs | 5 | Parse a single-packet `ClientHello` and select its route |
| `SelectRouteNewMultiPacket` | 10.6 µs | 12 | Reassemble a multi-packet `ClientHello` (such as post-quantum key shares) and select its route |
| `AdmissionServeHTTP` | 1.5 µs | 14 | Issue a browser admission ticket over HTTP (excluding TLS) |

Initial decryption runs once per new connection. Subsequent packets bypass it.

## Connector and control link benchmarks

Measured over loopback using 1,200-byte inner packets on the control link between relay and connector.

| Benchmark | Time per packet | Allocations | Operation |
| --- | --- | --- | --- |
| `WriteReadRecord` | 68 ns | 0 | Frame and unframe a packet in `stream` mode |
| `LinkSendReceive/stream` | 15.5 µs | 7 | Relay to connector over a `stream` control link at full speed (about 77 MB/s) |
| `LinkSendReceive/datagram` | 21.9 µs | 9 | Relay to connector over a `datagram` control link at full speed (about 55 MB/s) |
| `ForwardUDP/stream` | 102 µs | 10 | Full synchronous round trip: relay to connector to UDP echo service and back (`stream` mode) |
| `ForwardUDP/datagram` | 139 µs | 24 | Full synchronous round trip (`datagram` mode) |

The control link accounts for most of the CPU cost because each packet is encrypted twice by QUIC: once end to end between client and service, and once on the control link. A single control link sustains tens of megabytes per second on one core. `ForwardUDP` waits for each reply before sending the next packet and measures round-trip latency rather than throughput.

## Browser sessions over WebSocket

A page behind a UDP block reaches a connector through the relay's WebSocket, with Noise NK end to end. The relay copies bytes between the WebSocket and a QUIC stream of the control link without reading them; the page and the service encrypt each record with ChaCha20-Poly1305.

| Benchmark | Time | Allocations | Operation |
| --- | --- | --- | --- |
| `SessionCarry` (`pkg/relay`) | 430 µs per 32 KiB round trip | 138 | WebSocket to connector stream and back through the relay, over loopback TLS and QUIC (about 76 MB/s) |
| `TransportSealOpen/1200B` (`pkg/noise`) | 1.2 µs | 0 | Seal and open one 1,200-byte Noise transport message |
| `TransportSealOpen/16384B` (`pkg/noise`) | 14 µs | 0 | Seal and open one 16 KiB message (about 1.2 GB/s) |
| `SessionStreamThroughput` (`pkg/session`) | 24 µs per 16 KiB | 0 | One stream's data, framing and flow control over an in-memory pipe (about 680 MB/s) |
| `SessionStreamEcho` (`pkg/session`) | 6.5 µs | 0 | A 1 KiB round trip on one stream |
| `SessionHandshake` (`pkg/session`) | 560 µs | 235 | Noise NK handshake for a session pair, 90 KiB in all |

A session's cost is the handshake once, then the AEAD per record; the relay's copy allocates nothing per message beyond its WebSocket and QUIC libraries.

## Operational takeaways

- **CPU is rarely the bottleneck:** Per-packet routing is small and allocation-free. NIC throughput, kernel UDP processing, and provider transfer allowances hit limits first.
- **Memory is bounded:** The relay caps connectors at 1,024, active client routes at 1,024, and pending Initials at 128 using fixed-size buffers (see [Abusive clients and floods](security.md#4-abusive-clients-and-floods)). A small VM is sufficient.
- **Flood cost is microseconds per valid Initial:** Datagrams failing the size or header check are dropped immediately. Those passing cost about 2 µs to decrypt. Apply UDP rate limiting at the network edge on public relays.

## Run the benchmarks

```sh
mise exec -- make bench
# or, to compare a change:
go test -run='^$' -bench=. -benchmem -count=10 ./pkg/relay > old.txt
# ...change...
go test -run='^$' -bench=. -benchmem -count=10 ./pkg/relay > new.txt
benchstat old.txt new.txt
```
