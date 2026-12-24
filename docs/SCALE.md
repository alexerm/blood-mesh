# Discovery benchmarks and scaling roadmap

One million devices is a design goal. The current native client uses IPv4
and the experiments below measure individual components.

## Native Blood integration, 23 December 2026

The Blood client and server use a signed v5 directory with the existing IPv4 /16,
port rules, tickets, NAT traversal and relay. The admin signs the Merkle root and
policy with Ed25519 and ML-DSA-87. Clients check proofs for their own device,
gateways and discovered peers. The coordinator sees lookups. A new signed version
clears stale peer sessions and pending traffic. Discovery rebuilds them on demand.
Direct traffic pauses ten seconds after the last coordinator report.

The server holds the full directory. A compact client keeps up to 128 discovered
approved peers plus pinned gateways and ticket members. Approved peers expire
after two idle minutes. Pending lookups hold up to eight packets for each of
128 destinations for five seconds. The ticket limit is 1,000. New ticket joins
use host numbers 57344 through 65532. Crossing host 32767 requires removing
legacy tickets first, then issuing fresh tickets after the boundary. Approved
addresses advance monotonically through host 57343, including the server.

| Local Linux test with ten active peers | 100 records | 50,000 records |
|---|---:|---:|
| Client median resident memory, seven samples | 4,888 KiB | 4,864 KiB |
| First requests answered | 10/10 | 10/10 |

All 20 first pings took 2.80 to 6.08 ms. The 24 KiB RSS difference is normal
variation. Each run used a server, a caller and ten peer containers. The other
records were synthetic. A separate three-device test produced a 4,393,762-byte
full map and a 5,485-byte client map. A ticket device joined after a policy update.

A separate native in-process test retained 50,000 tunnel pairs, rekeyed each and
verified authenticated traffic both ways in 264 seconds. Peak RSS for both ends
was 1,477,459,968 bytes. A simulated clock drove the tunnel timers. A coordinator
serving 50,000 simultaneous network clients remains unmeasured.

### Reproduce

Build the test image with `nat-test/build.sh OUT` in a fresh output directory.
Use a release Mac executable and the Linux executable from that build.

    export MESH_MAC_PATH="$PWD/mesh" MESH_LINUX_PATH="$PWD/OUT/mesh"
    bash nat-test/sparse.sh
    bash nat-test/sparse-load.sh
    bash nat-test/sparse-memory.sh
    bash nat-test/live-load.sh "$MESH_MAC_PATH" 50000

### Go prototype results, 23 December 2026

The [stage 1 implementation](../scale/USAGE.md) runs as `mesh-scale`, a separate Go program.
Its protocol and keys differ from those of the Blood executable. It uses signed membership
proofs, hashed lookups by name and IPv6, direct tunnels on first use and a two-minute idle timeout.
Each side checks the peer's key, proof and shared segment. The directory uses Ed25519 plus
ML-DSA-87. TLS 1.3 uses P-384 with ML-KEM-1024 and both identity signatures bind to the session.

One server kept 50,000 authenticated simulated devices connected for 60 seconds. The 49,999
in-process devices each completed a fresh authenticated lookup. The separate caller opened
ten tunnels, measuring from name lookup through receipt of the first IPv6 packet.

| Simulated devices | Caller live Go heap with 10 peers | Slowest first packet |
|---|---:|---:|
| 100 | 842,480 bytes | 2.86 ms |
| 50,000 | 803,032 bytes | 3.54 ms |

The heap difference is within normal runtime variation. The test allows 128 KiB growth.
Control sessions used Unix sockets and peer connections used loopback TCP on one Mac.
The heap figures exclude the OS, server and simulated clients. A separate Linux network
namespace test passed native IPv6 and translated IPv4 pings over a real TUN.

The Go prototype requires direct reachability. It supports segment membership.
Directory reload disconnects clients and drops their tunnels. Clients need a restart.
The Linux client saves its latest signed head and rejected an older signed directory on restart.
The Blood client retains tickets, port rules,
relay and NAT traversal. The million-device target still needs stage 2.

## Original v4 design estimates before on-demand discovery

| Limit | Cause | Devices |
|---|---|---|
| Ticket devices | `MAX_MEMBERS` | 1,000 |
| Signed list | at most 1 MB, ~85 bytes per device, sent whole to everyone | ~12,000 |
| Addresses | one /16, half of it for approved devices | 32,766 approved |
| Server CPU | one thread, a new post-quantum key per device every 2 minutes | ~55,000 per core |
| Server updates | every device is told about every other device, every second | grows with the square |

At 1 million devices the list would be ~85 MB, and each device would receive ~28 MB of updates per second.

## Measured

Apple M4 Max, release build, both ends in one process, 2,000 complete joins kept open:

- 4.4 ms of CPU per join for both ends together, so ~2.2 ms per end if they cost the same.
- 29.5 kB of memory per pair of tunnels, so ~15 kB per tunnel.

For 1 million devices this gives ~15 GB of memory and ~18 cores for the server side, at one post-quantum
exchange per device every 2 minutes. Relayed traffic comes on top. Not measured: the network calls, the
relay, and a server CPU, which is likely slower.

## Target design

1. **A signed head instead of a signed list.** The admin signs the version, the root of a hash tree over
   all devices, and the hash of the policy (segments, tickets, routes, servers). A device record comes with
   20 hashes (640 bytes) that prove it is in the tree. The server still cannot add or change a device.
   Hash trees are post-quantum; the head keeps its Ed25519 and ML-DSA-87 signatures.
2. **Lookups instead of lists.** A device asks for one name or address and gets the record, its proof and
   where to reach it. The other side gets the caller's record at the same moment. Both check the proof
   and the shared segment themselves.
3. **Tunnels on demand.** The first packet to a device opens the tunnel; an idle one is closed and wiped.
   A device then pays for the devices it talks to, not for the size of the network.
4. **IPv6 inside the mesh.** Each network gets a random private /48. A device's address comes from the hash
   of its keys, so nobody assigns addresses. Programs that only know IPv4 get a local stand-in address
   for each device they look up.
5. **News only where it matters.** A device reports when something changed, or every 25 s to keep its path
   open. The server tells only those with an open tunnel to it.
6. **Revocation.** A new head goes first to devices with a tunnel to a removed one, and to the rest in the
   next minutes and before every lookup. Sending ~5 kB to 1 million devices is ~5 GB, so changes that
   are not removals are collected and sent together.
7. **Several servers.** The policy names them. The hash of a device's key picks its server; servers ask each
   other for lookups and pass relayed packets on. One process serves up to ~50,000 devices per core.

## Design considerations for one million devices

- The v5 coordinator sees which devices look each other up, including peers that connect directly.
- A server that withholds a new head delays a revocation. This is the same today.
- Segments become a list of numbers per device, because 64 are too few for a large network.

## Stages

1. Head, proofs, lookups, tunnels on demand, IPv6 and hashed tables in the server. Done when 50,000
   simulated devices stay connected to one server process, a lookup plus first packet stays under 300 ms
   on a local network, and a device that talks to 10 others uses the same memory in a network of
   100 and of 50,000.
2. Several servers. Done when 1 million simulated devices stay connected, one server is stopped, and its
   devices are reachable again through the others.

Stage 1 changes the format of the list and the protocol, so it belongs before the first installation.
