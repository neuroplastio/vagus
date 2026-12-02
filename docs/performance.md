---
group: Reference
order: 40
nav: Performance
description: what a packet costs the relay and the connector
---

# Performance

What the relay and the connector cost per packet, from the repository's
benchmarks. The relay does little for each packet: once a client's route is
known, forwarding a datagram is a map lookup and a queue send, with no
allocation and no cryptography.

## How these were measured

- `go test -run='^$' -bench=. -benchmem -count=10` in `pkg/relay`,
  `pkg/endpoint` and `pkg/endpoint/protocol` (`make bench` runs them once).
- Go 1.27.4, linux/amd64, an AMD Ryzen 5 5600X (6 cores, 12 threads).
- The machine was shared and busy while they ran, so each figure is the
  **fastest of the ten runs**: the closest to the code's own cost. Medians ran
  up to twice as long. Treat the figures as orders of magnitude, and compare
  changes on your own machine with `benchstat`.

## The relay

### A packet on an established route

Every packet after a connection's first is a short-header QUIC packet from a
known client address. These use a 1,280-byte packet.

| Benchmark | Time per packet | Allocations | What it does |
| --- | --- | --- | --- |
| `SelectRouteActive` | 100 ns | 0 | Find the route for a known client address |
| `ForwardActive` | 220 ns | 0 | Find the route, copy the packet into a pooled buffer and queue it for the connector |
| `RouterActiveParallel` | 35 ns | 0 | Route lookups and return-path lookups for 64 routes, on all 12 threads at once (time per operation across the whole machine) |
| `LongHeaderIDs` | 27 ns | 0 | Read the connection IDs from a long header |

At 220 ns, one core routes about 4.5 million packets a second, some 5.8 GB/s
of 1,280-byte packets, before the network and the operating system's UDP
costs, which dominate in practice.

### A new connection

A client's first packet is a QUIC Initial. The relay removes its public
header protection and decrypts it to read the server name, then picks a
route. Initials that span several packets are reassembled first.

| Benchmark | Time | Allocations | What it does |
| --- | --- | --- | --- |
| `InitialPayloadDecrypt/v1` | 2.0 µs | 3 | Decrypt a QUIC v1 Initial's payload |
| `InitialPayloadDecrypt/v2` | 2.1 µs | 3 | The same for QUIC v2 |
| `SelectRouteNewSinglePacket` | 4.8 µs | 5 | A new client whose ClientHello fits one packet, through to its route |
| `SelectRouteNewMultiPacket` | 10.6 µs | 12 | A new client whose ClientHello spans packets (as with post-quantum key shares) |
| `AdmissionServeHTTP` | 1.5 µs | 14 | Issue a browser admission ticket over HTTP, without TLS |

A new connection costs the relay microseconds once, and nothing per packet
after.

## The connector and the link

The connector carries client packets to its backend over the QUIC link to the
relay. These measure that link over loopback with 1,200-byte packets.

| Benchmark | Time per packet | Allocations | What it does |
| --- | --- | --- | --- |
| `WriteReadRecord` | 68 ns | 0 | Frame and unframe a packet on a stream link |
| `LinkSendReceive/stream` | 15.5 µs | 7 | Relay to connector over the link, sending as fast as it accepts (about 77 MB/s) |
| `LinkSendReceive/datagram` | 21.9 µs | 9 | The same in datagram mode (about 55 MB/s) |
| `ForwardUDP/stream` | 102 µs | 10 | A whole round trip, one packet at a time: relay to connector, to a UDP echo backend, and back |
| `ForwardUDP/datagram` | 139 µs | 24 | The same in datagram mode |

The link is the costly part: each packet crosses QUIC's encryption twice,
once on the client's own connection and once on the link. One connector link
moves tens of megabytes a second on one core. `ForwardUDP` waits for each
reply before sending the next packet, so it measures latency, not
throughput.

## What this means for a relay

- **CPU is rarely the limit.** The per-packet work is small and allocation
  free; the NIC, the kernel's UDP path and the provider's bandwidth allowance
  come first.
- **Memory is bounded.** The relay holds at most 1,024 connectors, 1,024
  client routes and 128 pending Initials, each with fixed-size buffers (see
  [Security](security.md#4-abusive-clients-and-floods)). A small VM is
  enough.
- **Floods cost microseconds each.** An Initial that fails the size or header
  check costs almost nothing; one that passes costs a decryption of about
  2 µs. Rate-limit UDP at the edge for a public relay.

## Run them yourself

```sh
mise exec -- make bench
# or, to compare a change:
go test -run='^$' -bench=. -benchmem -count=10 ./pkg/relay > old.txt
# ...change...
go test -run='^$' -bench=. -benchmem -count=10 ./pkg/relay > new.txt
benchstat old.txt new.txt
```
