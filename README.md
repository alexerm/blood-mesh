![Blood Mesh · A courier in a red scarf overlooks a network of towers above the clouds.](art/cover.webp)

## A private network for your devices, AI sandboxes and CI jobs

Open the app your AI agent just built in a cloud sandbox. Run GitHub Actions
against your private staging database. Check production from your phone on
the train. **Keep all three services off the public internet.**

Blood Mesh is an open-source mesh VPN you host yourself. Enroll your devices
once. Let sandboxes join at boot and GitHub jobs sign in with their own
identity. Give each one access to exactly the services it needs, for as long
as it needs them.

[Try it locally with Docker](#try-a-local-network) · [Host your own mesh](#start-a-network) · [Join a mesh](#join-a-network) · [Connect GitHub Actions](ci/action/README.md) · [Access private HTTPS apps](docs/PRIVATE-APPS.md)

> [!IMPORTANT]
> **Source alpha for Linux, macOS and Android.** Use disposable test networks while the protocol and privileged helpers await independent review.
> [Security model](SECURITY.md) · [Release notes](https://github.com/alexerm/blood-mesh/releases/tag/v0.1.0-alpha.3) · [Apache 2.0](LICENSE)

## Run your AI agent in the cloud. Work with it like it’s on your laptop.

Ask the agent for a change in one window and try it in the next.
Blood Mesh connects your browser to the agent and its live preview
inside the same remote sandbox. Both stay off the public internet.

![On a laptop, the user asks the agent to add a red Buy button. The shop preview shows the new button. An encrypted Blood Mesh connection links both windows to the agent and app in a remote sandbox.](art/sandbox.svg)

**Set up the sandbox template once.** Include Mesh in the image and mount a
ticket at boot. Every new sandbox joins with its own keys, name and private
IPv6 address. Give the next agent a different name and you can try two fixes side by side.

**Four sandboxes, all reachable in under a second.** In a [local Docker test](nat-test/sandbox-start.sh),
the laptop received a TCP reply **96 to 146 ms** after each sandbox's first
boot command. All four started together on one host with Mesh and the ticket ready.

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
an empty state directory. Keep tickets and device state out of snapshots.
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

Bind the agent's authenticated dashboard and preview server to the sandbox's
mesh address (`mesh0`, IPv6). For a network named `home` and a sandbox named `agent`, open
`http://agent.home.mesh:8080` and `http://agent.home.mesh:3000` in a browser
configured to use [Mesh with proxy DNS](#join-a-network). Keep the ticket private.
Anyone with a copy can join until it expires or you run `mesh remove workspace-pass`
and publish the change.

</details>

## Give GitHub Actions 15 minutes with Postgres

Your integration tests need one port on one private database. Set a policy
once and every matching run gets **staging Postgres on port 5432**. SSH and
production stay out of reach.

GitHub signs the job's identity. Mesh checks the **repository, workflow and
branch** before issuing a short-lived ticket. The only credential your
workflow needs to join is the token GitHub creates for that run.

![A laptop keeps access to staging Postgres. A GitHub Actions runner gets 15 minutes of database access and no SSH access.](art/access.svg)

The [GitHub Action](ci/action/README.md) releases the ticket when the job
finishes. If the runner crashes, peers enforce the deadline themselves,
even when the coordinator is offline.

**Spend less of each run setting up the network.** [Build Mesh once](docs/OPERATIONS.md#linux-containers-and-ci-jobs).
Each fresh Linux runner fetches a single binary from your artifact store,
**5.3 MB on ARM64** or **5.8 MB on x86-64**. Put it in the runner image
to skip the download entirely.

In [one GitHub Actions run](https://github.com/alexerm/blood-mesh/actions/runs/51654215010/job/159667447016),
**four containers joined in 0.3 seconds**. The [test](nat-test/tickets.sh)
measured startup through address assignment on one host with a shared ticket
and binary ready. Downloads, GitHub identity checks and the first service
connection take additional time.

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

## Share staging with the team and limit production access

Let everyone try the new checkout on staging. Give the on-call engineer
access to the production dashboard from a laptop or phone. With
[port rules](docs/OPERATIONS.md#open-single-ports-only), you can share a dashboard
while keeping SSH and the database private.

![Everyone can open staging. Only the on-call engineer can open the production dashboard.](art/permissions.svg)

On a laptop, point just your browser at the [Mesh proxy](docs/rootless.md).
Your other apps keep using their usual connection.

## Take your home or office IP with you

A service only accepts connections from your office IP. You're on hotel Wi-Fi.
Pick the office Linux machine as your [exit gateway](docs/OPERATIONS.md#send-internet-traffic-through-a-device)
and your public IPv4 traffic leaves from the office. Switch to your home
gateway when you want to browse from home.

![From hotel Wi-Fi, select the office gateway so websites see your office IP, or the home gateway so they see your home IP.](art/exits.svg)

Scan an invitation on [Android](android/README.md) and tap **Exit gateway**.
On [Linux or macOS](#join-a-network), use `mesh exit DIR NAME` with the full tunnel.

## Connect two networks without renumbering

Your lab and office each have their own mesh and their own admins. Every mesh
gets its IPv6 range from its owner's key, so the two ranges stay separate.
[Enroll one Linux machine in both](docs/OPERATIONS.md#bridge-two-networks) and
have both owners approve the routes. Now you can reach `db.work.mesh` from the lab.

![The lab network has the range fdaa:bbcc:ddee::/48 and the work network fd22:3344:5566::/48. From the lab, db.lab.mesh and db.work.mesh both answer.](art/bridge.svg)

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
Use [port rules](docs/OPERATIONS.md#open-single-ports-only) for narrower access.

```sh
mesh invite phone --qr --expires 5m --segment office
```

QR generation requires [uv](https://docs.astral.sh/uv/). For a larger rollout,
use `mesh invite office --count 100 --expires 24h --segment office` and
[distribute one file per device](docs/ENROLLMENT.md#managed-devices).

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
coordinator forwards the packets. On either route, only the two peers
can read the contents.

![A laptop connects to a server directly or through your coordinator. Both routes use end-to-end encryption.](art/paths.svg)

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
- Devices have IPv6 addresses inside the mesh. The path between them and to the coordinator is IPv4. [TCP fallback](docs/fallback.md) is available on restrictive networks.
- Private networks behind a gateway and exit traffic are IPv4.
- Every device and the coordinator need the same version. Networks from alpha.2 or earlier need a new setup and new invitations.
- Gateways and exits run on Linux and require permanent membership. Local DNS can still use the LAN with an exit enabled.
- [SSO](docs/ENROLLMENT.md#sso-and-workload-identity) checks identity at enrollment. Remove existing devices separately when someone leaves.

## Go deeper

[Operator guide](docs/OPERATIONS.md) · [Offline approval and guests](docs/OPERATIONS.md#manual-approval-and-guest-access) ·
[Enrollment policies](docs/ENROLLMENT.md) · [On-demand discovery](docs/SCALE.md) ·
[Experiments](docs/OPERATIONS.md#experiments) · [Contributing](CONTRIBUTING.md)
