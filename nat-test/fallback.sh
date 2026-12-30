#!/usr/bin/env bash
# Usage: fallback.sh /absolute/path/to/linux/mesh /absolute/path/to/empty/workdir
# Creates a uniquely labelled Docker network and containers. Workdir is retained for inspection.
set -euo pipefail
bin=$(realpath "$1")
work=$(realpath "$2")
img=blood-mesh-build
p="bm-fallback-$$"
finish() {
  status=$?
  if [ "$status" != 0 ]; then
    for c in server proxy a b; do echo "--- $c"; docker logs "$p-$c" 2>&1 || true; done
  fi
  ids=$(docker ps -aq --filter "label=$p")
  if [ -n "$ids" ]; then docker rm -f $ids >/dev/null; fi
  docker network rm "$p" >/dev/null 2>&1 || true
}
trap finish EXIT
mesh() { docker run --rm --user "$(id -u):$(id -g)" --label "$p" --network "$p" -v "$bin":/mesh:ro -v "$work":/w "$img" /mesh "$@"; }
run() { docker run -d --label "$p" --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 --name "$p-$1" --network "$p" -v "$bin":/mesh:ro -v "$work/$1":/d "${@:2}" >/dev/null; }
wait_log() {
  local end=$((SECONDS + $3))
  while [ "$SECONDS" -le "$end" ]; do
    if docker logs "$p-$1" 2>&1 | grep -F "$2" >/dev/null; then return 0; fi
    sleep 0.2
  done
  echo "FAIL: $1 did not log $2" >&2; return 1
}
wait_ping() {
  local end=$((SECONDS + $3))
  while [ "$SECONDS" -le "$end" ]; do
    if docker exec "$p-$1" ping -n -c 1 -W 1 "$2" >/dev/null 2>&1; then return 0; fi
  done
  echo "FAIL: $1 cannot ping $2" >&2; return 1
}
# The mesh address of a device, from the first line of `mesh up`.
address() { docker logs "$p-$1" 2>&1 | sed -n "s/^$1 is \(fd[0-9a-f:]*\),.*/\1/p" | tail -1 | grep .; }
# stand_in FROM NAME: the IPv4 address that stands for the peer NAME on FROM.
stand_in() { docker exec "$p-$1" /mesh status /m json | perl -MJSON::PP -0777 -e '$n=shift; print map { $_->{address} } grep { $_->{name} eq $n } @{decode_json(<STDIN>)->{peers}}' "$2" | grep .; }
docker network create --label "$p" "$p" >/dev/null
mkdir "$work/server" "$work/a" "$work/b"
mesh keygen /w/server > "$work/server.card"
mesh keygen /w/a > "$work/a.card"
mesh init /w/admin home "$(cat "$work/server.card")" >/dev/null
mesh add /w/admin a "$(cat "$work/a.card")" >/dev/null
mesh ticket /w/admin test 1h 30s all >/dev/null
if [ "${SPARSE:-0}" = 1 ]; then mesh sparse /w/admin >/dev/null; fi
for d in server a; do cp "$work/admin/admin.pub" "$work/admin/network.map" "$work/$d/"; done
if [ "${SPARSE:-0}" = 1 ]; then
  mesh export /w/admin a >/dev/null
  cp "$work/admin/a.map" "$work/a/network.map"
fi
cp "$work/admin/test.ticket" "$work/b/ticket"
run server "$img" own /mesh server /m 51820
server_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$p-server")
docker run -d --label "$p" --name "$p-proxy" --network "container:$p-server" -v "$bin":/mesh:ro "$img" /mesh fallback server 443 51820 >/dev/null
wait_log proxy 'fallback server listening' 10
run a "$img" sh -ec "/mesh fallback client $server_ip 443 51820 51830 & own; exec /mesh up /m 127.0.0.1:51830 mesh0"
wait_log a 'fallback: UDP' 20
echo 'ok: client prefers UDP when available'
wait_log a 'a is ' 20
A=$(address a)
docker exec "$p-a" iptables -A OUTPUT -p udp ! -d 127.0.0.0/8 -j DROP
run b "$img" sh -ec "iptables -A OUTPUT -p udp ! -d 127.0.0.0/8 -j DROP; /mesh fallback client $server_ip 443 51820 51830 & /mesh join /d 127.0.0.1:51830 /d/ticket b | tee /d/joined; own; exec /mesh up /m 127.0.0.1:51830 mesh0"
wait_log b 'b is ' 35
wait_ping b "$A" 35
wait_log a 'fallback: TCP' 10
echo 'ok: join and encrypted mesh traffic work while UDP is blocked'
A4=$(stand_in b a)
wait_ping b "$A4" 10
echo 'ok: IPv4 programs reach the peer at its stand-in while UDP is blocked'
docker restart -t 0 "$p-proxy" >/dev/null
wait_ping b "$A" 35
echo 'ok: mesh traffic recovers after TCP proxy restart'
before=$(docker logs "$p-a" 2>&1 | grep -Fc 'fallback: UDP' || true)
docker exec "$p-a" iptables -D OUTPUT -p udp ! -d 127.0.0.0/8 -j DROP
end=$((SECONDS + 20))
while [ "$SECONDS" -le "$end" ]; do
  count=$(docker logs "$p-a" 2>&1 | grep -Fc 'fallback: UDP' || true)
  if [ "$count" -gt "$before" ]; then break; fi
  sleep 0.2
done
[ "$count" -gt "$before" ] || { echo 'FAIL: UDP was not preferred again' >&2; exit 1; }
wait_ping b "$A" 20
echo 'ok: traffic continues after UDP is restored'
