# TCP fallback

The optional proxy carries mesh datagrams over TCP when the route to the coordination server does not carry UDP. Peer-to-peer paths still use UDP. The proxy uses the existing mesh protocol and keys; it never receives decrypted tunnel traffic. WireGuard handshake packets and the mesh relay header travel alongside encrypted transport packets.

On the coordination server, run the usual `mesh server DIR 51820`, then start:

```sh
mesh fallback server 443 51820
```

TCP port 443 must be reachable on the server. The server proxy forwards each connection to the mesh server's UDP port on loopback. Binding port 443 may require the operating system's privileged-port permission. The proxy uses raw framed TCP, not TLS or HTTPS, so networks requiring a TLS handshake may reject it.

On each client, start one proxy for each running `join` or `up` process:

```sh
mesh fallback client SERVER_IPV4 443 51820 51830
mesh join DIR 127.0.0.1:51830 TICKET_FILE NAME
mesh up DIR 127.0.0.1:51830 TUN
```

The client listens only on loopback. Its final argument is the local UDP port and must be free. `SERVER_IPV4` is the server's public IPv4 address, and `51820` is its public mesh UDP port. The client sends normal server traffic over UDP when responses arrive, tests UDP periodically while using TCP, and reconnects a lost TCP connection. After a successful join, its proxy may be reused by `up` once join has exited.

The server accepts up to 64 concurrent TCP connections. Its framing and packet checks bound memory and accept mesh protocol packet shapes; mesh itself authenticates peers. The TCP listener is unauthenticated, so restrict access at the network edge where appropriate. A busy or slow connection can lose datagrams, just as UDP can. TCP adds head-of-line blocking and is a fallback for restrictive networks.

To check on Linux with Docker, pass a Linux mesh binary and an empty disposable directory:

```sh
bash nat-test/fallback.sh /absolute/path/to/mesh-linux /absolute/path/to/empty-directory
```

The test uses labelled Docker containers and applies UDP filtering only inside those containers. It retains the supplied directory.
