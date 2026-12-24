#!/usr/bin/env bash
# Usage: rootless.sh /absolute/path/to/mesh-linux /absolute/path/to/mesh-rootless-linux /absolute/empty/workdir
# The client has no TUN device, no Linux capabilities, and runs as uid 1000.
set -euo pipefail
mesh=$1
rootless=$2
work=$3
img=blood-mesh-build
p=bmt-rootless-$BASHPID
[ -d "$work" ] && [ -z "$(ls -A "$work")" ] || { echo 'work directory must exist and be empty' >&2; exit 1; }
mkdir -p "$work"/server "$work"/client "$work"/peer
cleanup() {
  docker rm -f "$p-client" "$p-peer" "$p-server" >/dev/null 2>&1 || true
  docker volume rm "$p" >/dev/null 2>&1 || true
  docker network rm "$p" >/dev/null 2>&1 || true
}
trap cleanup EXIT
on_failure() {
  for name in client peer server; do docker logs "$p-$name" 2>&1 || true; done
}
trap on_failure ERR
docker network create "$p" >/dev/null
mesh_admin() { docker run --rm --user "$(id -u):$(id -g)" --network "$p" -v "$mesh":/mesh:ro -v "$work":/w "$img" /mesh "$@"; }
for name in server client peer; do mesh_admin keygen "/w/$name" > "$work/$name.card"; done
read -r server_card < "$work/server.card"
read -r client_card < "$work/client.card"
read -r peer_card < "$work/peer.card"
mesh_admin init /w/admin home "$server_card" 10.77.0.0 >/dev/null
mesh_admin add /w/admin client "$client_card" >/dev/null
mesh_admin add /w/admin peer "$peer_card" >/dev/null
if [ "${SPARSE:-0}" = 1 ]; then mesh_admin sparse /w/admin >/dev/null; fi
for name in server client peer; do cp "$work/admin/admin.pub" "$work/admin/network.map" "$work/$name/"; done
if [ "${SPARSE:-0}" = 1 ]; then
  for name in client peer; do
    mesh_admin export /w/admin "$name" >/dev/null
    cp "$work/admin/$name.map" "$work/$name/network.map"
  done
fi
# Use a setup container for ownership; the tested client is launched directly as uid 1000.
docker volume create "$p" >/dev/null
docker run --rm -v "$work/client":/d:ro -v "$p":/m "$img" sh -ec 'cp -R /d/. /m; chown -R 1000:1000 /m'
docker run -d --name "$p-server" --network "$p" -v "$mesh":/mesh:ro -v "$work/server":/d:ro "$img" own /mesh server /m 51820 >/dev/null
read -r server_ip < <(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$p-server")
docker run -d --name "$p-peer" --network "$p" --cap-add NET_ADMIN --device /dev/net/tun -v "$mesh":/mesh:ro -v "$work/peer":/d:ro "$img" own /mesh up /m "$server_ip:51820" mesh0 >/dev/null
# HTTP response proves the SOCKS connection reaches a process on the other mesh device.
docker exec -d "$p-peer" perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(LocalAddr=>"0.0.0.0",LocalPort=>8080,Listen=>8,ReuseAddr=>1) or die $!; while ($c=$s->accept) { $c->recv($r,4096); print $c "HTTP/1.0 200 OK\r\nContent-Length: 17\r\n\r\nmesh-rootless-ok\n"; close $c }'
docker run -d --name "$p-client" --network "$p" --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges -v "$mesh":/mesh:ro -v "$rootless":/mesh-rootless:ro -v "$p":/m "$img" /mesh-rootless -mesh /mesh -dir /m -server "$server_ip:51820" -listen 127.0.0.1:1080 >/dev/null
# Retry only while the normal mesh handshake and startup complete.
start=$SECONDS
while :; do
  if docker exec "$p-client" curl --max-time 2 --silent --show-error --noproxy '' --socks5-hostname 127.0.0.1:1080 http://peer.home.mesh:8080/ > "$work/result" 2> "$work/curl-error"; then break; fi
  if [ $((SECONDS-start)) -ge 35 ]; then cat "$work/curl-error"; exit 1; fi
  printf 'waiting for rootless TCP transfer (%ss)\n' "$((SECONDS-start))"
  sleep 1
done
read -r result < "$work/result"
[ "$result" = mesh-rootless-ok ]
[ "$(docker inspect -f '{{.Config.User}}' "$p-client")" = 1000:1000 ]
[ "$(docker inspect -f '{{len .HostConfig.Devices}}' "$p-client")" = 0 ]
echo 'ok rootless: uid 1000, no devices, SOCKS5 mesh DNS and TCP transfer'
