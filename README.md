![Blood Mesh · A courier in a red scarf overlooks a network of towers above the clouds.](art/cover.webp)

## Private networking for humans, machines and AI agents

Reach your staging app, open a production dashboard or drive a coding agent
running in a remote sandbox. Keep those services off the public internet.

**You run the network.** Devices connect directly when they can. Your own
coordinator relays encrypted traffic when they can't.

[Try the demo](#try-a-local-network) · [Host a network](#start-a-network) · [Connect a device](#join-a-network) · [Set up GitHub Actions](ci/broker/README.md)

> [!IMPORTANT]
> **Open source · Source alpha · Linux, macOS and Android.** Use disposable test networks while the protocol and privileged helpers await independent review.
> [Security model](SECURITY.md) · [Release notes](https://github.com/alexerm/blood-mesh/releases/tag/v0.1.0-alpha.1) · [Apache 2.0](LICENSE)

## Keep staging and production private

Let the whole team try a new build on staging. Give the on-call engineer
access to the production dashboard. Keep the database and SSH ports closed
to everyone else.

[Port rules](OPERATIONS.md#open-single-ports-only) let you grant access to
a single service. On your laptop, you can route just your browser through
[Mesh's local proxy](rootless.md) and leave the rest of your traffic alone.

## Run the agent in a sandbox. Drive it from your laptop.

Start a coding agent on a remote Linux machine. Open its web UI from your
laptop, give it a task, then load the app it built in your browser. The agent
and its preview server can both stay on private addresses.

**Set up the template once. Every new sandbox joins at boot.** Put the
Mesh binary in your Linux image and have the platform mount a reusable
ticket as a secret. Each sandbox generates its own keys and gets its own
private IP. Bind the agent's authenticated UI to that address.

In a [local Docker test](nat-test/sandbox-start.sh), four sandboxes started
together. **All four answered in under a second.** From each sandbox's first
boot command to a TCP reply on the laptop, it took 96 to 146 ms. The peers
shared one host, with Mesh and the ticket already in place.

<details>
<summary><strong>Set up a sandbox template or connect a running sandbox</strong></summary>

When you [invite your laptop](#2-invite-a-device), use `--segment workspace`
in place of `--segment office`. Use a separate segment and ticket for each
group of mutually trusted sandboxes. Everyone in this open segment can
reach each other's listening ports, including those on your laptop.

On the owner, issue a private ticket and publish the map. The hour starts
when you create the ticket.

```sh
admin="${MESH_HOME:-$HOME/.config/blood-mesh}/admin"
mesh ticket "$admin" workspace-pass 1h 0 workspace
mesh setup publish
```

**For a template**, mount `workspace-pass.ticket` at `/run/secrets/ticket`
when the sandbox starts. Give each instance a unique `SANDBOX_NAME` and
empty state directory. Keep tickets and device state out of snapshots.
Run this at first boot with root privileges, `NET_ADMIN` and `/dev/net/tun`.
Substitute your coordinator's address and the UID and GID of a dedicated
non-root user for `1000:1000`.

```sh
set -eu
mkdir -m 700 /var/lib/mesh
mesh join /var/lib/mesh 192.0.2.10:51820 /run/secrets/ticket "$SANDBOX_NAME"
chown -R 1000:1000 /var/lib/mesh
exec mesh up /var/lib/mesh 192.0.2.10:51820 mesh0
```

All instances share the ticket's deadline. Rotate the mounted secret for
future launches. Revoking the old ticket cuts off every sandbox using it
once you publish the change.

**For a running sandbox**, use the [SSH helper](release/sandbox.sh) from
the [owner checkout](#start-a-network). Replace the coordinator address
and SSH destination. The sandbox needs root or passwordless sudo and
`/dev/net/tun`. Use `arm64` for an ARM sandbox.

```sh
release/sandbox.sh .blood/mesh-linux-amd64 "$admin/workspace-pass.ticket" \
  192.0.2.10:51820 agent ssh user@sandbox
```

For example, if the network is named `home` and your agent listens on its mesh
IP at port 8080, open `http://agent.home.mesh:8080` in a browser configured
to use [Mesh with proxy DNS](#join-a-network). Keep the ticket private.
Anyone with a copy can join until it expires or you run `mesh remove workspace-pass`
and publish the change.

</details>

## Let GitHub Actions prove which job is asking

Give the integration tests on your main branch **15 minutes to reach staging
Postgres**. A different workflow in the same repository gets no access from
that policy. Neither does a run from a different branch.

Tell Mesh **which repository, workflow and branch** you trust and **which
ports** that workflow can reach. GitHub signs a fresh identity token for
each run. Mesh verifies it and issues a short-lived ticket. You can keep
reusable VPN keys out of your repository.

![A laptop keeps access to staging Postgres. A GitHub Actions runner gets 15 minutes of database access and no SSH access.](access.svg)

The [GitHub Action](ci/action/README.md) releases the ticket when the job
finishes. If the runner crashes, peers enforce the deadline themselves,
even when the coordinator is offline.

**Get to the first test faster.** [Build Mesh once](OPERATIONS.md#linux-containers-and-ci-jobs)
and skip compilation on every CI run. A fresh runner downloads just **5.3 MB
on ARM64** or **5.8 MB on x86-64** from your artifact store. Bake the static
Linux binary into your runner image to skip the download too.

In [one GitHub Actions run](https://github.com/alexerm/blood-mesh/actions/runs/51654215010/job/159667447016),
**four containers joined in 0.3 seconds**. The [demo](nat-test/tickets.sh)
timed container startup through address assignment on one host, with the
binary and a shared ticket ready. Download, GitHub identity verification
and the first service connection are separate steps.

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

## Choose where your traffic exits

Scan a QR code on your Android phone or [enroll your laptop](#join-a-network).
On the road, choose an approved Linux machine at home or in the office as your
[exit gateway](OPERATIONS.md#send-internet-traffic-through-a-device).
Public IPv4 traffic leaves through that machine's internet connection.

Use **Exit gateway** in the [Android app](android/README.md) or
`mesh exit DIR NAME` with the full tunnel on Linux or macOS.
The app-specific SOCKS proxy is a separate option.

## Bridge two meshes

Keep your lab and office under separate administration. When the lab needs
an office service, [connect the two meshes](OPERATIONS.md#bridge-two-networks)
through a Linux gateway approved by both owners. Reach the other side by
name, such as `db.work.mesh`, even when the networks use overlapping address
ranges. [Aliases](OPERATIONS.md#bridge-two-networks) handle the overlap.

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

Written primarily in [Blood](https://github.com/anomalyco/blood), the engine extends
the WireGuard handshake with post-quantum ML-KEM-1024 key exchange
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
