![Blood Mesh · Self-hosted private networking](blood-mesh.svg)

<p align="center">
  <a href="#try-a-local-network"><strong>Try the demo</strong></a> ·
  <a href="#join-a-network">Join a network</a> ·
  <a href="#start-a-network">Start a network</a> ·
  <a href="ci/action/README.md">GitHub Actions</a> ·
  <a href="SECURITY.md">Security</a>
</p>

Give your laptop access to a private dashboard. Let a GitHub Actions job reach
Postgres for 15 minutes. Keep both services off the public internet.

**Blood Mesh** connects Linux, macOS and Android devices over encrypted
peer-to-peer links. You run the coordinator and decide who can reach each
service. When a direct connection fails, your coordinator relays the encrypted packets.

> [!IMPORTANT]
> **Source alpha.** Use disposable test networks. The protocol and privileged
> helpers still need independent review. [Release notes](https://github.com/alexerm/blood-mesh/releases/tag/v0.1.0-alpha.1) · [Apache 2.0](LICENSE)

## Try a local network

Watch four jobs join at once, move from the web segment to the database
segment, then lose access when you revoke their ticket. The demo also pauses
the coordinator to check that peers enforce ticket expiry on their own.

Run on Linux or Docker Desktop with Linux containers. You'll need Git, Bash,
Docker and permission to give the test containers `NET_ADMIN` and `/dev/net/tun`.

```sh
git clone https://github.com/alexerm/blood-mesh.git
cd blood-mesh
mkdir -p .blood/demo
nat-test/build.sh .blood/demo
bash nat-test/tickets.sh rules .blood/demo/mesh
```

Look for **“approved devices are not affected”** at the end. The demo removes
its containers and network on exit. The Linux binary stays in `.blood/demo`.

## What would you like to connect?

| | How it works |
| --- | --- |
| [A phone](android/README.md) | Scan a private QR code, confirm the owner and tap **Join**. The phone generates its own keys. |
| [A fleet](ENROLLMENT.md#managed-devices) | Issue 100 individual invitations with one command. See who joined and remove a single device. |
| [A CI job](ci/broker/README.md) | Match a GitHub workflow using OIDC. Give each run a short-lived ticket scoped to a service such as `db:5432`. |
| [A single app](rootless.md) | Route selected TCP connections through a local SOCKS5 proxy. Other apps keep their usual network settings. |
| [A private subnet](OPERATIONS.md#reach-a-private-network) | Use a Linux gateway to reach machines that can't run Mesh. Both the network admin and gateway owner approve the route. |

## Install the CLI

From the repository root on Linux or macOS, you'll need [Blood 0.0.19](https://github.com/anomalyco/blood/releases/tag/v0.0.19),
Go 1.27.3, a C compiler, OpenSSL 3.5+, Bash and Python 3.10+.
The macOS build expects Homebrew under `/opt/homebrew`.

```sh
cli/install.sh
export PATH="$HOME/.local/bin:$PATH"
mesh help
```

Setting up the coordinator too? Skip this build and use [the owner install](#start-a-network) instead.

## Join a network

**On Android**, [build the app](android/README.md) and scan your invitation
on Android 10 or later. Approving the VPN prompt replaces your current VPN.

**On Linux or macOS**, [install the CLI](#install-the-cli) and use the private
file your network owner sent you. Replace `laptop.enroll` with its path.

```sh
mesh enroll laptop.enroll
mesh proxy
```

Leave the proxy running. Set your app's SOCKS5 proxy to `127.0.0.1:1080`
and enable proxy DNS. For example, if your network is called `home` and a peer
called `web` serves HTTP on port 8080, try this in another terminal.

```sh
curl --socks5-hostname 127.0.0.1:1080 http://web.home.mesh:8080/
```

Use `mesh status` to check your connection. Press Ctrl+C to stop the proxy.
On shared machines, remember that other local processes can use the listener.

## Start a network

### 1. Set up your coordinator

Use the [CLI prerequisites](#install-the-cli) plus Docker on the owner's
machine. Choose a fresh Linux server with systemd, SSH, root or passwordless
sudo, and inbound UDP **51820**. Replace `user@server` with your SSH destination.

```sh
cli/install.sh --servers
export PATH="$HOME/.local/bin:$PATH"
mesh setup --ssh user@server
```

This builds both Linux coordinator architectures and installs the matching
binary over SSH. Behind NAT, forward the UDP port and pass the reachable
IPv4 address with `--address`. For a local Linux service, run `mesh setup` on
the server instead.

Your admin key stays on the owner's machine. Back up `~/.config/blood-mesh`
securely. Use a separate absolute `MESH_HOME` per network.

### 2. Invite a device

Run both commands on the owner. Replace `192.0.2.10` with the owner's local
IPv4 address on a trusted network reachable by the device. The enrollment
service has **full admin authority**. Restrict access to TCP 8443.

```sh
mesh invite laptop --expires 10m --segment office --url https://192.0.2.10:8443
mesh enrollment serve --bind 192.0.2.10
```

Send `laptop.enroll` from the printed directory privately to the person
[joining the network](#join-a-network). They have **10 minutes to join**.
Once approved, the laptop stays enrolled until you remove it.

For a second device, keep the service running and use another terminal.
Devices in the same open segment can reach every port on each other.
Use [port rules](OPERATIONS.md#open-single-ports-only) for narrower access.

```sh
mesh invite phone --qr --expires 5m --segment office
```

QR generation requires [uv](https://docs.astral.sh/uv/). For a larger rollout,
use `mesh invite office --count 100 --expires 24h --segment office` and
[distribute one file per device](ENROLLMENT.md#managed-devices).

### 3. Manage access

| Task | Owner command |
| --- | --- |
| See enrolled devices | `mesh enrollment status --devices` |
| Export enrollment events | `mesh audit --json` |
| Stop new registrations under the office policy | `mesh enrollment close office` |
| Remove the laptop | `mesh remove laptop` |

If publication fails, retry `mesh setup publish`. The owner service also
retries pending removals. [Verify that access has ended](SECURITY.md#revocation)
before treating a removal as complete.

## How it works

The owner signs a network map containing devices, segments, routes and access
rules. Each peer verifies that signature. The coordinator distributes the map
and helps peers find each other. It sees endpoints and traffic patterns, while
the tunneled packets stay encrypted between peers.

Blood Mesh extends the WireGuard handshake with ML-KEM-1024 key exchange
and uses ML-DSA-87 device signatures. The [security model](SECURITY.md)
covers the owner key, invitation handling and relay trust.

## Limits

- The coordinator needs a reachable IPv4 endpoint. It runs outside the mesh.
- The Blood client carries IPv4. [TCP fallback](fallback.md) is available on restrictive networks.
- Gateways and exits run on Linux and require permanent membership. Local DNS can still use the LAN with an exit enabled.
- [SSO](ENROLLMENT.md#sso-and-workload-identity) checks identity at enrollment. Remove existing devices separately when someone leaves.

## Go deeper

[Operator guide](OPERATIONS.md) · [Offline approval and guests](OPERATIONS.md#manual-approval-and-guest-access) ·
[Enrollment policies](ENROLLMENT.md) · [On-demand discovery](SCALE.md) ·
[Experiments](OPERATIONS.md#experiments) · [Contributing](CONTRIBUTING.md)
