![Blood Mesh · A courier in a red scarf overlooks a network of towers above the clouds.](art/cover.webp)

## Private networking for humans, machines and AI agents

Connect your laptop, phone, servers and disposable sandboxes to a network
you own. Give each one access to the services it needs, for as long as it needs them.

**Self-hosted · Open source · Post-quantum cryptography**

[Try the demo](#try-a-local-network) · [Host a network](#start-a-network) · [Join a network](#join-a-network) · [Enroll 100 devices](ENROLLMENT.md#managed-devices)

> [!IMPORTANT]
> **Source alpha** for Linux, macOS and Android. Use disposable test networks while the protocol and privileged helpers await independent review.
> [Security model](SECURITY.md) · [Release notes](https://github.com/alexerm/blood-mesh/releases/tag/v0.1.0-alpha.1) · [Apache 2.0](LICENSE)

## Give an AI agent 15 minutes to debug a slow query

Your dashboard takes ten seconds to load. You ask a coding agent to find
the bottleneck, but the test database sits inside your private network.

With Blood Mesh, you can give the agent’s Linux sandbox a **15-minute pass
to Postgres**. The sandbox can reach the database port, while SSH and every
other service on that server stay off limits.

![Your laptop keeps database access. The AI agent’s sandbox loses database access after 15 minutes. Remote login stays blocked throughout.](access.svg)

When the ticket expires, the database server cuts off the sandbox’s connection.
Your laptop keeps working. Even if the agent crashes or the coordinator goes
offline, the server enforces the deadline on its own.

The ticket covers every process in the sandbox. Use a fresh sandbox and a
read-only Postgres account for the investigation. Your agent platform starts
the sandbox, and the shell script below connects it to Mesh.

<details>
<summary><strong>Give a Linux sandbox temporary access to Postgres</strong></summary>

On the [network owner's machine](#start-a-network), start with an enrolled
database server named `db` and a fresh segment named `query-check`. The first
two commands isolate that segment and allow TCP connections to Postgres.
The ticket's 15 minutes start when you issue it.

```sh
admin="${MESH_HOME:-$HOME/.config/blood-mesh}/admin"
mesh isolate "$admin" query-check on
mesh rule "$admin" query-check db tcp/5432
mesh ticket "$admin" diagnosis 15m 0 query-check
mesh setup publish
```

From the source checkout, use the [sandbox helper](release/sandbox.sh) to send
the binary and ticket over SSH. Replace the example coordinator IP and SSH
destination. The sandbox needs root or passwordless sudo and `/dev/net/tun`.
Use `arm64` instead of `amd64` for an ARM sandbox.

```sh
release/sandbox.sh .blood/mesh-linux-amd64 "$admin/diagnosis.ticket" \
  192.0.2.10:51820 query-agent ssh user@sandbox
```

Keep the ticket private. Anyone with a copy can join until it expires or
you revoke it. Run `mesh remove diagnosis` on the owner to end access early.
[How port rules work](OPERATIONS.md#open-single-ports-only)

</details>

## A private network you can run yourself

- **Bring your own server.** Run `mesh setup --ssh user@server` after the
  [owner install](#start-a-network). Your admin key stays with you. Devices
  connect directly when possible and use your encrypted relay otherwise.
- **Bring a whole team.** Scan a QR code on Android, sign in with
  [SSO](ENROLLMENT.md#sso-and-workload-identity) on a laptop, or issue
  [100 individual invitations](ENROLLMENT.md#managed-devices) in one command.
- **Bring your build jobs.** Every GitHub Actions run can trade a fresh
  identity token for a short-lived ticket. Keep reusable VPN keys out of
  your repository.
- **Run on small machines.** The [static Linux engine](OPERATIONS.md#linux-containers-and-ci-jobs)
  is about 5 to 6 MB on ARM64 and x86-64, including on Alpine. The full CLI
  and optional helpers ship separately.

<details>
<summary><strong>Set up temporary database access for GitHub Actions</strong></summary>

GitHub Actions starts a temporary machine called a test runner. In this example,
the tests live in `.github/workflows/tests.yml` in the
`acme/api` repository. Only runs of that workflow on the `main` branch
qualify for this policy. The enrolled server is named `db`, and Postgres
listens on TCP port 5432.

On the [network owner's machine](#start-a-network), substitute your repository,
numeric IDs, branch, workflow filename and enrollment URL. The policy allows
up to 20 concurrent tickets. Postgres still checks database credentials.

```sh
mesh enrollment ci backend-tests \
  --repository acme/api --repository-id 123456 --owner-id 98765 \
  --ref refs/heads/main --workflow tests.yml \
  --allow db:5432 --lifetime 15m --max-concurrent 20 \
  --url https://enrollment.example.com:8443
```

[Configure the owner](ci/broker/README.md) · [Add the GitHub Action](ci/action/README.md)

</details>

## Try a local network

![A scout drone connects, takes flight and loses its link as the ticket expires.](art/strip.webp)

**Watch a ticket expire with the coordinator paused.** The Docker demo uses
a 25-second ticket so you can see the cutoff. It also starts four jobs at
once, moves them between segments and revokes their access while the
approved devices keep talking. Everything runs on your machine.

Run on Linux or Docker Desktop with Linux containers. You'll need Git, Bash,
Docker and permission to give the test containers `NET_ADMIN` and `/dev/net/tun`.

```sh
git clone https://github.com/alexerm/blood-mesh.git
cd blood-mesh
mkdir -p .blood/demo
nat-test/build.sh .blood/demo
bash nat-test/tickets.sh rules .blood/demo/mesh
```

From a local run (timings vary):

```text
ok    rules: a job joins with a 25 s ticket (0.1s)
ok    rules: server stopped: laptop drops the job when the ticket ends, after 26s
ok    rules: laptop and web closed its tunnels themselves
ok    rules: the job's program ends with a message
ok    rules: the other jobs go on (0.1s)
ok    rules: ticket revoked: its jobs are cut off after 0.7s
ok    rules: nobody can join with it any more
ok    rules: approved devices are not affected (0.1s)
```

The demo removes its containers and network on exit. The Linux binary stays
in `.blood/demo`.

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

![A courier with a laptop watches red cables span two mountaintop relay stations.](art/relay.webp)

Peers connect directly whenever their networks allow it. Otherwise your
coordinator relays the encrypted traffic. You can run the whole network
on your own infrastructure.

The owner signs a network map containing devices, segments, routes and access
rules. Each peer verifies that signature. The coordinator distributes the map
and helps peers find each other. It sees endpoints and traffic patterns, while
the tunneled packets stay encrypted between peers.

Written primarily in [Blood](https://github.com/anomalyco/blood), the engine extends the WireGuard handshake with ML-KEM-1024 key exchange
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
