#!/usr/bin/env bash
# Joins containers of several Linux systems with sandbox.sh and pings between them. Usage: test.sh PROGRAM (of this machine's processor type)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); [ -f "$1" ] || { echo "no program $1"; exit 2; }
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1") p=bmt-release net=172.31.42 img=blood-mesh-build w=$(mktemp -d) bad=0
clean() { docker ps -aq --filter "label=$p" | xargs -r docker rm -f >/dev/null; docker network rm $p >/dev/null 2>&1 || true; }
trap 'clean; rm -rf "$w"' EXIT; clean
docker network create --label $p --subnet $net.0/24 $p >/dev/null
m() { docker run --rm --user "$(id -u):$(id -g)" --label $p -v "$bin":/mesh:ro -v "$w":/w $img /mesh "$@"; }
mkdir "$w/s"; m keygen /w/s > "$w/card"; m init /w/admin home "$(cat "$w/card")" >/dev/null; m ticket /w/admin ci 1h 30s all >/dev/null
cp "$w"/admin/{admin.pub,network.map} "$w/s/"
docker run -d --label $p --network $p --ip $net.10 -v "$bin":/mesh:ro -v "$w/s":/d $img own /mesh server /m 51820 >/dev/null
join() { # name image user preparation
  docker run -d --label $p --name $p-$1 --network $p --cap-add NET_ADMIN --device /dev/net/tun "$2" sh -c "$4; touch /ready; sleep 300" >/dev/null
  for _ in $(seq 300); do docker exec $p-$1 test -e /ready 2>/dev/null && break; sleep 0.2; done
  "$here/sandbox.sh" "$bin" "$w/admin/ci.ticket" $net.10:51820 $1 docker exec -i -u $3 $p-$1 sh -c > "$w/$1.log" 2>&1
}
sudoer='u ALL=(ALL) NOPASSWD: ALL'
names=(alpine alpine-user ubuntu-20 debian-13)
join alpine alpine:3.23 root true & pids=($!)
join alpine-user alpine:3.23 u "apk add -q sudo; adduser -D u; echo '$sudoer' > /etc/sudoers.d/u" & pids+=($!)
join ubuntu-20 ubuntu:20.04 root true & pids+=($!)
join debian-13 debian:trixie-slim root true & pids+=($!)
for i in "${!names[@]}"; do
  if wait "${pids[$i]}"; then echo "ok   ${names[$i]} joined"; else echo "FAIL ${names[$i]}"; sed 's/^/     /' "$w/${names[$i]}.log"; bad=1; fi
done
[ $bad = 0 ] || exit 1
sleep 2; docker exec $p-alpine mesh status /var/lib/mesh/sandbox
for n in "${names[@]:1}"; do
  a=$(docker exec $p-alpine mesh status /var/lib/mesh/sandbox | awk -v n=$n '$1 == n { print $2 }')
  if docker exec $p-alpine ping -c 3 -W 2 "$a" >/dev/null; then echo "ok   alpine reaches $n"; else echo "FAIL alpine reaches $n ($a)"; bad=1; fi
done
exit $bad
