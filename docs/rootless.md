# Rootless sandbox client

`mesh-rootless` runs a userspace TCP/IP stack and starts the normal mesh process without a TUN device, root privileges, network capabilities, routes, or DNS changes. Applications opt in through SOCKS5 or a loopback TCP forward. The mesh protocol and its access rules still apply.

Build with Go:

```sh
cd rootless
go build -o mesh-rootless .
```

Prepare a device directory with `mesh keygen` and the network's `admin.pub` and `network.map`, or use an existing directory created by `mesh join`. Start the client:

```sh
mesh-rootless -mesh /path/to/mesh -dir /path/to/device -server 192.0.2.1:51820 -listen 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 http://web.home.mesh:8080/
```

Use `--socks5-hostname` so the proxy resolves the name through mesh DNS. A name in the mesh leads to the device's IPv6 address. SOCKS5 supports unauthenticated CONNECT to names, IPv6 mesh addresses and IPv4 addresses; UDP ASSOCIATE, listening inside the mesh, and arbitrary non-proxied applications are not supported. The proxy binds only to an explicit loopback IP. Any local process able to connect to the listener can use the device's mesh permissions.

For applications without SOCKS support, repeat `-forward 127.0.0.1:15432=db.home.mesh:5432` to expose individual mesh TCP ports locally. Forwards and SOCKS connections resolve names using the network's mesh DNS server. Applications continue to use normal host networking unless explicitly configured to connect through the proxy or forward.

The mesh process is started as `mesh up DIR SERVER fd:3`. File descriptor 3 is one endpoint of a connected Unix `SOCK_DGRAM` socket. Each datagram carries one raw IPv6 or IPv4 packet, in both directions. The mesh process sets its endpoint nonblocking, skips the system network helper and retains the standard control socket. The client reads its IPv6 address and IPv4 stand-in from `mesh status DIR json` and terminates the child when it exits.

Run unit tests with `cd rootless && go test -race ./...`. The integration test takes absolute paths to a Linux mesh binary, a Linux mesh-rootless binary and a new empty directory: `nat-test/rootless.sh MESH MESH_ROOTLESS WORKDIR`. It requires Docker and the existing `blood-mesh-build` image. The test starts its rootless client as uid 1000 with all capabilities dropped and no device mounts, and verifies a TCP response reached through SOCKS5 and mesh DNS. It creates temporary containers and a Docker network, then removes them; the supplied work directory remains for inspection.
