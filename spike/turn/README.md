# TURN fallback for Mesh

Two native Mesh peers can establish a tunnel over TURN, move to direct UDP,
fall back to TURN and recover direct UDP while both processes stay up.
The path selector lives in the test adapters. Production Mesh is unchanged.

## Reproduce

Run `bash spike/turn/check.sh` from the repository root on a Unix host with
Blood and its native build dependencies, Go 1.24+ with race detector support,
uv, Python 3 and patch. The first run downloads Go dependencies. All test
sockets bind to loopback. The fixture uses disposable credentials, a signed
static map and Unix datagram pairs in place of privileged TUN devices.

## What passed locally

- Pion provides a TURN server and two authenticated client allocations.
  One run uses UDP, the other uses TLS 1.3 over TCP. Both relay UDP datagrams.
- Each run starts with direct packets dropped at the receiving adapters.
  Both peers must receive fresh probes to select direct UDP. The harness
  restores, drops and restores the direct path between exchanges.
- Each of four phases per run verifies a new 1,200-byte UDP payload in each
  direction, including the complete IPv4 packet. Both receiving adapters
  count full-size encrypted transport messages only on the selected path.
  The two runs check 16 deliveries. Retries are allowed.
- The adapters remove the local Mesh routing envelope before sending and
  reconstruct it from the fixed peer mapping on receipt. Mesh handles the
  tunnel handshake and encryption. TURN sees endpoint addresses, timing,
  sizes and encrypted tunnel messages.

## Local benchmark

Run `MESH_TURN_BENCH=1 bash spike/turn/check.sh` for timing with the Go race
detector disabled. Two invocations on an Apple M4 Max gave these medians.

| Path | Runs | Payload Mbps (range) | Median RTT | Expired |
| --- | ---: | ---: | ---: | ---: |
| Direct UDP | 8 | 415 (375-437) | 121 µs | 0.07% |
| TURN/UDP | 4 | 224 (224-235) | 200 µs | 0.18% |
| TURN/TLS | 4 | 238 (229-252) | 199 µs | 0.15% |

Each phase measures 200 sequential round trips after 20 warmups, then sends
1,200-byte UDP payloads one way for 1.5 seconds with four packets in flight.
Throughput counts matching payloads received before expiry. The test expires
outstanding packets after 20 ms, so the percentage includes local queue drops
and delays. RTT is the median of per-phase medians. Both paths include the
Python driver, Unix sockets, Mesh peers and Go adapters on one host. The
window, local queues and harness constrain throughput. Internet latency,
link capacity and sustained file transfer speeds require separate tests.

## Deployment decision

Keep registration separate from data forwarding. Prefer direct UDP and support
operator-supplied TURN as a fallback. Both allocations stay warm during this
test, so direct phases still incur TURN control traffic. A relay provider
carries encrypted user traffic whenever fallback is active.

[Cloudflare Realtime terms](https://www.cloudflare.com/service-specific-terms-developer-platform/)
describe video calling. General tunnel forwarding needs explicit confirmation
before choosing that service. The test uses local Pion throughout.

## Next experiment

Use an independent TURN implementation on a public host and two devices on
different networks. Block outbound UDP on one network to exercise TURN/TLS,
then restore it. Measure recovery time, loss, path MTU and billed bytes.
Verify allocation renewal, short-lived credentials and relay-to-relay policy.
The loopback fixture exchanges addresses in memory and picks paths jointly
between bursts. Real NAT traversal, authenticated candidate exchange, ongoing
path selection under load and provider compatibility remain open.
