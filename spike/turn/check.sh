#!/usr/bin/env bash
# Build two static Mesh clients with loopback-only UDP sockets.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp ../../*.blood ../../*.c ../../*.h "$tmp/"
(
  cd "$tmp"
  patch -s node.blood <<'PATCH'
--- node.blood
+++ node.blood
@@ -131,1 +131,1 @@
-    let addr = std.sys.SocketAddr.unspecified(port)
+    let addr = std.sys.SocketAddr.v4(std.sys.Ipv4Addr.from_bits(0x7f000001), port)
PATCH
  blood check --db "$tmp/store"
  blood test --db "$tmp/store"
  blood build --db "$tmp/store" --release -o mesh-core
)
MESH_CORE="$tmp/mesh-core" go test -race -v -count=1 -timeout 65s .