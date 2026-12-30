# Outbound relay experiment

The Durable Object can relay encrypted traffic between two permanently
approved devices with the native coordinator offline. Dynamic ticket joins
still use a native coordinator behind NAT over outbound TLS WebSockets.
Both tests run on loopback with Miniflare and workerd. They require no
Cloudflare account or deployment.

## Run locally

Requires the [native build prerequisites](../../README.md), Node 26, npm, uv,
patch, OpenSSL and wasm-ld on PATH. The test uses no TUN device or sudo.

```sh
cd spike/cloudflare
npm ci
bash check.sh
npm run bench
```

The check builds a small Blood Wasm library and a temporary native Mesh copy
with only its UDP bind address changed to 127.0.0.1. It runs the native tests,
then creates a disposable network and 100 clients in batches of eight.
Set MESH_CLIENTS=2 for a faster check. The benchmark reuses the Wasm build.
The standalone npm test command expects an existing native build and defaults
to the normal native socket bindings. Prefer check.sh for loopback isolation.

## Fixed membership with the coordinator offline

The owner approves devices locally and distributes the same full signed map
and admin public key to each one. The map reserves an offline coordinator
identity. Each device also gets a separate random relay credential bound to
its assigned IPv4 address. The test supplies these bindings in memory to
`startRelay({peers})`. A duplicate connection or unknown credential is refused.

The native `up-static` command accepts a loopback adapter and a connected
packet socket. It starts peer handshakes using the signed roster. It excludes
ticket memberships, gateway routes and compact maps. The Durable Object
associates the source address with the accepted socket. The
[Blood relay code](frame/relay_core.blood) checks the frame, extracts the
destination and replaces it with the authenticated source. JavaScript sends
the resulting bytes to the socket tagged with the destination address.
Each relayed packet crosses the object once. Peers authenticate and decrypt
their own traffic. The object sees mesh addresses and packet metadata.

**This experiment works with 0.1.0-alpha.2.** It keeps a copy of that version's
IPv4 frame code. Later versions use IPv6 frames.

**Use only disposable networks.** The relay credential table is separate
from the signed map. This mode has no automatic membership updates or
revocation. Stop the experiment and reprovision all remaining peers with a
fresh map and credentials after any removal. The next step is authenticated
distribution of newer signed maps with observable adoption and revocation.
The full native coordinator remains necessary for discovery and enrollment.

## Dynamic membership with a native coordinator

1. A local adapter on the client accepts datagrams from one Mesh process.
   Its outbound WSS connection reaches a Worker that checks a temporary
   client credential. A separate credential admits one coordinator adapter.
2. One Durable Object manages the open WebSockets. JavaScript reads the
   envelope, calls Blood's Wasm export to check the packet type and length,
   and tags the frame with a random client ID. The ID comes from the
   authenticated socket. The object never receives a Mesh key or ticket file.
3. The coordinator adapter maintains a distinct loopback UDP socket per
   client. The native coordinator sees separate sources and replies through
   the same sockets. A peer data packet carried by the coordinator crosses
   the object twice. The relay can observe metadata, timing and sizes.
4. Cloudflare's [WebSocket API](https://developers.cloudflare.com/durable-objects/api/state/)
   handles connections. [WebAssembly](https://developers.cloudflare.com/workers/runtime-apis/webassembly/)
   runs the stateless header checks in the object. Native Mesh retains
   membership, signing, networking and tunnel processing. Frame validation
   is a format check. Native peers still authenticate the traffic.

The full Blood 0.0.19 coordinator build for wasm32-unknown-unknown reached
a native pthread_self dependency. The standalone frame library has zero
host imports and compiled to 5,096 bytes locally. This experiment uses the
development Wasm build because the installed LLVM 22 linker rejected the
release ThinLTO summary version. The native test engine uses release mode.

## Local observations

The native and Wasm exports matched on 129 cases covering relay decisions
and rewritten headers. The fixed-membership test started no coordinator.
Two native clients exchanged exact 1,200-byte payloads in both directions.

The dynamic test admitted 100 unique native identities in 2.89 seconds
with a shared reusable test ticket. All received distinct addresses and the
expected administrator key and map. Two native processes exchanged exact
1,200-byte application payloads in both directions through packet sockets.
Both adapters saw large relayed transport frames. Wrong roles, a duplicate
coordinator and an invalid frame were refused. Disconnecting the coordinator
closed its clients and allowed a replacement connection. This took about
10 seconds in the local runtime. One run timed out during a host clock jump.
The isolated disconnect check passed with a 40-second test budget.

A separate synthetic echo run returned 1,000 of 1,000 1,200-byte payloads to
100 clients on distinct UDP ports. Median round-trip time was 5.80 ms and
p95 was 10.83 ms. These are short local measurements. Internet latency,
sustained load, hibernation, routing through real NAT and deployed capacity
remain unmeasured.

## Cost model

For one object and 100 devices each sending one relayed peer packet per
second for 30 days, two incoming messages per packet imply 518.4 million
incoming WebSocket messages. At the [20:1 billing ratio](https://developers.cloudflare.com/durable-objects/platform/pricing/),
25.92 million requests less the included million leaves 25 chargeable
million-request units after rounding. At $0.15 per unit plus the
[$5 subscription](https://developers.cloudflare.com/workers/platform/pricing/),
the estimate is **$8.75 per month**. Even continuously active, one object uses
331,776 GB-s over 30 days at 0.128 GB, within the 400,000 included GB-s.
Assumes otherwise unused allowances, few connections, and no extra traffic
for acknowledgments, retries, keepalives or other services. Actual billing
depends on message count. The local run incurred no Cloudflare usage.

## Decision

Keep both modes experimental. In dynamic mode the coordinator observes loopback
addresses, so direct public UDP discovery needs a separate design. Model
full relayed traffic until direct paths have been proven. The local adapter
is separate from the installed CLI, Android, and the HTTPS enrollment service.
A deployment also needs per-device authorization, rate and queue limits,
connection recovery and protected credentials. The local shared client
credential is for disposable tests only. A deployment decision needs an
isolated two-network trial with observed billing, loss and tail latency.
