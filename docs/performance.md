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

## Measure a relay VM

The benchmarks above measure code. `cmd/vagus-stress` measures a deployed relay: the VM's CPU, its NIC and kernel, and its provider's limits. It attaches its own connectors to the relay, opens browser sessions and QUIC routes to them through it, and raises the load in steps. It reports each step as a line, or as JSON with `-json`.

Run it against a relay started only for the test, on a VM the size of the one you plan to run. Start the relay with browser admission, no Turnstile secret, and `-disable-per-source-limits`. Every load machine is then one source, and the relay's per-source limits would otherwise measure themselves, not the VM:

```sh
vagus relay -public 0.0.0.0:443 -control 0.0.0.0:19451 -domain stress.example.com \
  -cert cert.pem -key key.pem -https :443 -allow-origins https://stress.example \
  -disable-per-source-limits
```

Run the load from another VM in the same region with at least twice the relay's cores. The load machine runs both ends of every session and connector, so it needs more CPU than the relay. `-ssh` samples the relay VM over ssh every second: the relay's CPU, memory and open files, the VM's CPU, its network counters, and its UDP receive errors.

```sh
go build -o vagus-stress ./cmd/vagus-stress
common="-https stress.example.com -origin https://stress.example -ssh admin@stress.example.com"
./vagus-stress throughput $common   # MB/s through sessions, 1 to 1,024 sessions
./vagus-stress idle $common         # idle sessions held, 250 to 4,000
./vagus-stress open $common         # new sessions per second, 10 to 800
./vagus-stress quic $common         # tickets/s, first flights/s, then packets/s on 1,000 QUIC routes
```

| Test | Steps (`-steps`) | Each step reports |
| --- | --- | --- |
| `throughput` | Sessions, each echoing a stream as fast as it can | MB/s each way, and a probe session's 1 KiB round trip |
| `idle` | Idle sessions held at once | Sessions still held after `-measure`, open times, and the probe's round trip |
| `open` | New sessions a second, each a ticket, a WebSocket, a Noise handshake and a 1-byte echo | Sessions completed a second and how long each took |
| `quic` | Packets a second on QUIC routes, after one round of tickets and one of first flights | Packets delivered a second, loss, and with `-echo` the share that came back |

A step runs for `-warmup` (3 s), then is measured for `-measure` (20 s). The run stops after a step in which more than `-max-failure` (5%) of attempts failed or of packets was lost. Its failures are counted by reason: an HTTP status such as `ticket 429`, or a network error such as `websocket: timeout`.

Read a step's numbers with these in mind:

- **The load machine can be the limit.** Each line reports the tool's own CPU (`load box cpu`). When it nears the machine's total, or the `quic` test can't send its rate, the step measured the load machine. Add one, or run the tool from several machines at once and sum their steps.
- **The relay-wide caps still hold:** 4,096 sessions, 256 for each connector, 1,024 QUIC routes, 1,024 connectors and 128 pending Initials. The tool attaches enough connectors for its largest session step, at most 16 handshakes at a time per connector, which is the connector's own limit.
- **The `quic` test measures forwarding, not QUIC.** Its first flights are real quic-go Initials, decrypted and routed by SNI as any client's. The packets after them are short-header packets of random bytes, which the relay forwards unread as it does a real connection's. A route lasts 2 minutes without packets, and the table holds 1,024, so run `quic` once per 2 minutes.

### A 2-vCPU, 512 MB relay

These are the results on 2026-12-03 for an AWS Lightsail `nano_3_0` relay: 2 burstable vCPUs and 512 MB, with about 410 MB usable and no swap. The VM's own services take about 200 MB of that, which leaves the relay about 180 MB. It ran stock Ubuntu 24.04, `vagus` at 23363a9, `GOMEMLIMIT=250MiB`, and `net.core.rmem_max` and `wmem_max` raised to 7.5 MB, as [operations](operations.md) asks. The load came from an 8-vCPU VM in the same zone, over private addresses. The load machine never used more than 40% of its CPU, so every limit below is the relay's.

| Test | Highest clean step | Where it breaks | What gives out |
| --- | --- | --- | --- |
| `throughput` | 4 sessions: 123 MB/s each way (about 2 Gbit/s on the NIC) | 109 MB/s at 64 sessions, 80 MB/s at 512 and 66 MB/s at 1,024, with 143 MB RSS | CPU |
| `idle` | 2,500 sessions held, 154 MB RSS | Killed for lack of memory between 2,500 and 3,000 | Memory: about 60 KB a session |
| `idle`, `GOMEMLIMIT=160MiB` | 3,000 sessions held, 153 MB RSS | At 3,500 the garbage collector takes a core; killed before 4,000 | Memory |
| `open` | 1,200 new sessions a second, p99 37 ms | 1,600 a second completes only 1,323 a second | CPU |
| `quic` | 1,000 routes set up at 18,000 a second; 50,000 packets a second (60 MB/s) with no loss | 100,000 sent a second delivers 68,500 (32% lost) | CPU |

- **Memory sets the idle session count.** An idle session costs the relay about 20 KB of heap and 15 KB of goroutine stacks, and the garbage collector's headroom brings that to about 60 KB. Set `GOMEMLIMIT` to the memory the relay can really have, not the VM's size: at 250 MiB, above what this VM had free, the limit never took effect. At 160 MiB the relay held 3,000 idle sessions.
- **Before 23363a9,** each session kept two 32 KiB copy buffers for its whole life. The relay then held 2,000 idle sessions at 181 MB, and under `throughput` it fell to 11 MB/s at 768 sessions and was killed. Now a session takes a copy buffer only while bytes move.
- **The network allowance sets bursts.** The `throughput` steps exceeded the VM's inbound bandwidth allowance: `ethtool -S` counted `bw_in_allowance_exceeded`. Until the allowance recovered, the next test's handshakes were slow and some failed. Run `throughput` last, or rest the VM after it.
- **The UDP buffers set the first flights.** Before 98d5b04, the relay kept the kernel's default buffer. A burst of 1,000 first flights overflowed it, and only 79 of the 1,000 routes opened.

## Run the benchmarks

```sh
mise exec -- make bench
# or, to compare a change:
go test -run='^$' -bench=. -benchmem -count=10 ./pkg/relay > old.txt
# ...change...
go test -run='^$' -bench=. -benchmem -count=10 ./pkg/relay > new.txt
benchstat old.txt new.txt
```
