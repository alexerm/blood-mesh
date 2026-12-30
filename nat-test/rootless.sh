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
mesh_admin init /w/admin home "$server_card" >/dev/null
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
docker run -d --name "$p-peer" --network "$p" --cap-add NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 --device /dev/net/tun -v "$mesh":/mesh:ro -v "$work/peer":/d:ro "$img" own /mesh up /m "$server_ip:51820" mesh0 >/dev/null
# HTTP response proves the SOCKS connection reaches a process on the other mesh device.
docker exec -d "$p-peer" perl -MIO::Socket::IP -e '$s=IO::Socket::IP->new(LocalHost=>"::",V6Only=>0,LocalPort=>8080,Listen=>8,ReuseAddr=>1) or die $!; while ($c=$s->accept) { $c->recv($r,4096); $b="mesh-rootless-ok ".$c->peerhost."\n"; print $c "HTTP/1.0 200 OK\r\nContent-Length: ".length($b)."\r\n\r\n$b"; close $c }'
docker run -d --name "$p-client" --network "$p" --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges -v "$mesh":/mesh:ro -v "$rootless":/mesh-rootless:ro -v "$p":/m "$img" /mesh-rootless -mesh /mesh -dir /m -server "$server_ip:51820" -listen 127.0.0.1:1080 >/dev/null
# Retry only while the normal mesh handshake and startup complete.
start=$SECONDS
while :; do
  if docker exec "$p-client" curl --max-time 2 --silent --show-error --noproxy '' --socks5-hostname 127.0.0.1:1080 http://peer.home.mesh:8080/ > "$work/result" 2> "$work/curl-error"; then break; fi
  if [ $((SECONDS-start)) -ge 35 ]; then cat "$work/curl-error"; exit 1; fi
  printf 'waiting for rootless TCP transfer (%ss)\n' "$((SECONDS-start))"
  sleep 1
done
field() { docker exec "$1" /mesh status /m json | perl -MJSON::PP -0777 -e '$s=decode_json(<STDIN>); print $ARGV[0] eq "peer" ? (grep { $_->{name} eq "peer" } @{$s->{peers}})[0]{$ARGV[1]} : $s->{$ARGV[1]}' "$2" "$3"; }
same() { [ "$1" = "$2" ] || { echo "FAIL: expected '$2', got '$1'"; exit 1; }; }
fetch() { docker exec "$p-client" curl --max-time 5 --silent --show-error --noproxy '' "$1" 127.0.0.1:1080 "$2"; }
own=$(field "$p-client" own address6)
# By name the peer sees the client's mesh address. An IPv6 literal works, and so does the IPv4 stand-in.
same "$(< "$work/result")" "mesh-rootless-ok $own"
same "$(fetch --socks5 "http://[$(field "$p-client" peer address6)]:8080/")" "mesh-rootless-ok $own"
reply=$(fetch --socks5 "http://$(field "$p-client" peer address):8080/")
same "${reply%% *}" mesh-rootless-ok
[ "$(docker inspect -f '{{.Config.User}}' "$p-client")" = 1000:1000 ]
[ "$(docker inspect -f '{{len .HostConfig.Devices}}' "$p-client")" = 0 ]
echo 'ok rootless: uid 1000, no devices, SOCKS5 by name, IPv6 address and IPv4 stand-in'
