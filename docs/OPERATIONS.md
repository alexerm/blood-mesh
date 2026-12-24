# Blood Mesh operator guide

[Quick start](../README.md) · [Device enrollment](ENROLLMENT.md) · [Security model](../SECURITY.md)

## Manual approval and guest access

**Offline approval.** In [Android](../android/README.md) choose **Permanent
access → Save device card**. On a Mac or Linux client install with
`cli/install.sh` and run `mesh request phone.card`. Send the public card
to the owner. On the owner's machine, outside the checkout, run

```sh
mesh invite phone --card phone.card
```

Enter the code from the device over a second trusted channel. Return
`phone.bloodmesh` privately and confirm its code with the owner. On Android,
import the profile and approve the VPN prompt. On the CLI, run
`mesh connect phone.bloodmesh`, then `mesh proxy` for SOCKS5 on 127.0.0.1:1080.
Stop the proxy with Ctrl+C. Repeat with a second name and device to reach
services between peers. The coordinator itself is outside the mesh.

**Guest.** Run `mesh invite visitor --guest 1h` with uv installed. Scan
the resulting private QR on Android. Anyone with a copy can join until
expiry or revocation. Guests default to the isolated `mesh-guests` segment.
Grant a service with a rule or select an existing group with `--segment NAME`.

**Revoke.** Run `mesh remove phone` or `mesh remove visitor` on the owner.
If publishing fails, retry `mesh setup publish`. The owner service also
retries pending removals. A coordinator using an older signed map continues
to enforce its previous permissions. Check [revocation status](../SECURITY.md#revocation)
before treating access as closed.

## Manual network setup

Use `mesh add` for long-lived devices. A ticket is a reusable credential.
Its expiry or revocation ends access for every device enrolled with it.
Store private keys, maps, tickets and invitation images outside the checkout.

    mesh keygen DIR                          # on each device and the server; prints its card
    mesh init ADMIN_DIR home SERVER_CARD     # on the admin's device; picks a random 10.x.0.0/16
    mesh add ADMIN_DIR laptop CARD all       # segments: names, or all
    mesh server DIR 51820                    # on the server
    mesh up DIR SERVER:51820 mesh0           # on each device, as root (utun on macOS)

DIR must belong to an ordinary user: `mesh` needs root only to start and then runs as that user.

Copy `admin.pub` and `network.map` from ADMIN_DIR to each DIR once. After a change, copy
`network.map` to the server only; it passes the new list on.

For on-demand discovery, upgrade the server and every client before enabling v5.
Run `mesh sparse ADMIN_DIR` to opt in. Signing a map with more than 256 records
(including the server) also enables v5. Keep the full `network.map` on the server.
For a new approved client, run `mesh export ADMIN_DIR laptop`, then install
`laptop.map` as its `network.map` alongside `admin.pub`. Ticket joins receive
compact maps automatically. Existing clients receive updates from the server.

- **Names:** `laptop.home.mesh`. The client looks up uncached names through the coordinator in v5.
- **Segments:** devices sharing an open segment can reach every port on each other.
- **Rules:** `mesh rule` opens single ports across segments, see [port rules](#open-single-ports-only).
- **Tickets:** `mesh ticket` lets short-lived machines join on their own and removes them when idle.
- **Status:** `mesh status DIR` shows paths, ranges, routes and the exit.
- **At system start:** `mesh install up DIR SERVER:51820 mesh0`.

## Linux, containers and CI jobs

`release/build.sh OUTPUT_DIR [arm64|amd64]` builds one static file of about 5 MB for every Linux,
Alpine included. It needs `/dev/net/tun` and root to start, and no other program. Gateways also need
`iptables`, and `mesh install` needs systemd.

`release/sandbox.sh PROGRAM TICKET SERVER:51820 NAME SHELL...` brings a machine into the network
through any remote shell, such as `ssh user@host` or `docker exec -i CONTAINER sh -c`.

### Restricted networks and short-lived jobs

- [TCP fallback](fallback.md) carries the existing encrypted packets over raw TCP/443 when UDP is blocked.
- [Rootless access](rootless.md) provides SOCKS5 and loopback TCP forwarding using a separate Go helper.
- [GitHub Actions](../ci/action/README.md) uses a [signed CI policy](../ci/broker/README.md)
  on the same enrollment service as devices. Each job gets a short-lived ticket.
- [On-demand discovery](SCALE.md) is built into `mesh`. The IPv6 prototype in `scale/` uses a separate protocol.
  It supports signed lookups, shared segments and direct IPv6 tunnels. The Blood client handles
  tickets, port rules, NAT traversal, relays and exits. The two formats are incompatible.

## Open single ports only

For GitHub Actions, use `mesh enrollment ci` with `--allow db:5432`.
For a manually distributed guest ticket, isolate the segment first.

    mesh isolate ADMIN_DIR ci on             # devices in ci do not reach each other
    mesh rule ADMIN_DIR ci db tcp/5432       # but may open this port on db
    mesh ticket ADMIN_DIR jobs 1h 60s ci     # what each job joins with

The target is a device, or an address or range behind a gateway: `mesh rule ADMIN_DIR ci 192.168.10.5
tcp/443,udp/8000-8100`. Each `mesh rule` replaces the ports for its target, and `none` closes them.

- Both devices check incoming packets. A job accepts TCP and UDP replies matching the addresses,
  ports and protocol of an exchange it started. A new TCP connection from `db` needs its own rule.
- Each device tracks up to 4,096 exchanges across its port rules. The idle limit since its last
  outbound packet is 3 minutes for UDP and 24 hours for TCP. At capacity, a new exchange replaces
  one expired entry or the one closest to expiry. Restarting the device clears this state.
- An isolated segment also keeps out devices that are in `all` segments.
- A device can be pinged wherever a rule opens a port. Fragmented packets do not pass a rule.
- Rules do not cover exits or the names of a bridged network. Those need a shared segment.

`mesh list ADMIN_DIR` shows the rules, `mesh status DIR` the ports that a device may open.

## Several networks on one device

Run `mesh up` once per network, each with its own DIR. When a network's range is already in use on
the device, the device uses a stand-in range for it. Names give the right address, and `mesh status`
shows both ranges. The device keeps its stand-in after a restart.

## Bridge two networks

One Linux device joins both networks and becomes the gateway. Both admins approve it, each for the
other network's range:

    mesh route HOME_ADMIN gateway mesh work 10.88.0.0/16
    mesh route WORK_ADMIN gateway mesh home 10.77.0.0/16

Names of the other network work too: `db.work.mesh`. The gateway serves devices that share
an open segment with it or have a rule. Traffic crosses one gateway, never two in a row.

When both networks have the same range, choose two free ones on the gateway first, and approve those:

    mesh alias HOME_DIR 10.98.0.0            # home, as work will see it
    mesh alias WORK_DIR 10.99.0.0            # work, as home will see it

Always approve the range that `mesh status` shows on the gateway.

## Reach a private network

    mesh route ADMIN_DIR gateway lan office 192.168.10.0/24
    mesh allow DIR 192.168.10.0/24           # on the gateway: its owner agrees

A gateway opens a private network or serves as an exit only with both. So the admin of one network
cannot reach into another network, or into the gateway's home, alone. `mesh allow DIR none` ends it.

Machines there see the gateway's address and need no setup. They cannot start connections into the mesh.

## Send internet traffic through a device

    mesh route ADMIN_DIR server2 exit        # the admin allows it
    mesh allow DIR exit                      # on server2: its owner agrees
    mesh exit DIR server2                    # each device chooses it; off ends it

An exit carries public addresses only, never the exit's own private networks. While the exit cannot
be reached, internet traffic stays blocked. Public IPv6 is blocked while an exit is on.

The block also stays when `mesh` ends or crashes. `sudo mesh exit DIR off` lifts it. After a restart
of the machine, traffic is open until `mesh` has started.

## Experiments

[TURN fallback](../spike/turn/README.md) and [Cloudflare relay](../spike/cloudflare/README.md)
are local experiments. The standard installation uses the self-hosted coordinator
for relayed traffic. Plan for a reachable coordinator.

## Tests

`nat-test/build.sh OUT` checks, tests and builds on Linux in Docker. The other scripts there build
networks of containers; each one says what it covers in its first lines.