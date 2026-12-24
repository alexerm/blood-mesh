# Stage 1 mesh

Build with `go build -o mesh-scale ./cmd/mesh-scale`. The server and devices need TCP reachability to one another at the advertised listener addresses. Devices advertise the IP address observed by the server and their listening port, so this stage requires direct connectivity without NAT. Linux devices require `/dev/net/tun`, `iproute2`, and `CAP_NET_ADMIN` in their network namespace.

## Administrator

Key files are raw binary. Generate the administrator key on an administrator-controlled machine, and keep `admin.key` and `admin.json` there. Each server and device generates its own key pair; transfer public keys through an authenticated channel.

```sh
./mesh-scale keygen -type admin -private admin.key -public admin.pub
./mesh-scale init -admin-private admin.key -state admin.json -snapshot snapshot.bin -prefix fd42:1234:5678::/48
./mesh-scale add -admin-private admin.key -state admin.json -snapshot snapshot.bin -name laptop -public laptop.pub -segment 1
./mesh-scale add -admin-private admin.key -state admin.json -snapshot snapshot.bin -name desktop -public desktop.pub -segment 1
```

Omitting `-prefix` generates a random private /48. The example uses a fixed prefix for repeatable tests.
The alias range overlaps Tailscale's address space. Use an isolated network namespace for this version.

Each add prints the device's IPv6 address. Repeat `-segment` to add membership in multiple nonzero segments. Devices communicate only when they share a segment. Directory versions advance with every add or revoke. Back up `admin.json`, `admin.key` and the latest snapshot together; retain the latest version to prevent rollback. The snapshot contains public device records and signatures, and can be copied to the server.

To revoke a device, run:

```sh
./mesh-scale revoke -admin-private admin.key -state admin.json -snapshot snapshot.bin -name laptop
```

Copy the new snapshot to the server atomically and send the server process `SIGHUP` to reload it. The server disconnects stale sessions. Restart clients after a directory change. Keep the admin private key off the server and devices.

## Server

```sh
./mesh-scale keygen -private server.key -public server.pub
./mesh-scale server -private server.key -admin-public admin.pub -snapshot snapshot.bin -listen :7443
```

Distribute `server.pub` and `admin.pub` to devices through an authenticated channel. The server private key stays on the server.

## Device

Use a private, trusted directory writable by the service for each device key. The first
connection trusts the signed directory presented by the server. Subsequent starts check
the saved signed head beside the key (for example `laptop.key.head`) before accepting
peer traffic. Keep this file with the key. Deleting it or changing the key path resets
rollback protection. A device can detect older versions it has already superseded,
but the server can withhold an update that the device has never seen.

```sh
./mesh-scale keygen -private laptop.key -public laptop.pub
sudo ./mesh-scale up -name laptop -private laptop.key -server-public server.pub -admin-public admin.pub -server server.example:7443 -listen 0.0.0.0:7444 -tun mesh0 -peer desktop
```

The `up` command prints the device IPv6 address and, for each `-peer`, a device-local IPv4 alias. Aliases start at `100.64.0.2` and are assigned in flag order for this process. Use a literal peer IPv6 address for native IPv6 and the printed alias for IPv4. The interface owns `100.64.0.1/16`; the alias maps outgoing IPv4 TCP, UDP and ICMP echo to IPv6. Incoming packets from IPv6 peers are delivered as IPv6 unless they match an outgoing IPv4 flow. This is not a general IPv4 ingress gateway. Keep the process running while the interface is in use.

## Scale acceptance

Run `go run ./cmd/load` on a host with at least 100,256 available file descriptors.
Simulated devices authenticate on separate Unix sockets to one server. Ten peer tunnels use
loopback TCP. Each first-packet measurement includes lookup, tunnel setup, receipt and confirmation.
A separate caller process measures live Go heap after garbage collection with ten active tunnels.
The check allows 128 KiB of heap variation. The larger run verifies all 50,000 sessions over a minute.

## Integration test

Run `./test-tun.sh` from this directory with Go, Docker and the local `blood-mesh-build:latest` image. It cross-compiles a Linux binary in a new temporary directory and creates three isolated network namespaces in a disposable privileged container. It checks literal IPv6 and IPv4 alias ping, then restarts against an older signed snapshot and requires rejection.
