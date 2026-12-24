#!/usr/bin/env bash
# Six containers join with one ticket at the same moment. Prints how long each needs until it sees the
# other five online. Usage: join.sh MESH. A device that needs 5 s or more has lost a handshake.
# KEEP=1 leaves the containers for a look at their logs (/j/log, and docker logs of the server).
set -euo pipefail
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1") p=bmt-join net=172.31.43 img=blood-mesh-build w=$(mktemp -d)
here=$(cd "$(dirname "$0")" && pwd); docker build -q -t $img "$here" >/dev/null
clean() { docker ps -aq --filter label=$p | xargs -r docker rm -f >/dev/null; docker network rm $p >/dev/null 2>&1 || true; }
clean; [ -n "${KEEP:-}" ] || trap clean EXIT
docker network create --label $p --subnet $net.0/24 $p >/dev/null
m() { docker run --rm --user "$(id -u):$(id -g)" --label $p -v "$bin":/mesh:ro -v "$w":/w $img /mesh "$@"; }
mkdir "$w/s"; m keygen /w/s > "$w/card"; m init /w/admin home "$(cat "$w/card")" >/dev/null
m ticket /w/admin ci 1h 30s all >/dev/null; cp "$w"/admin/{admin.pub,network.map} "$w/s/"
docker run -d --label $p --name $p-server --network $p --ip $net.10 -v "$bin":/mesh:ro -v "$w/s":/d $img own /mesh server /m 51820 >/dev/null
cat > "$w/go.sh" <<'G'
n=$1; mkdir -p /j; cp /w/admin/ci.ticket /j/t; /mesh join /j/d $2:51820 /j/t $n >/dev/null; chown -R 1000:1000 /j/d
/mesh up /j/d $2:51820 mesh0 > /j/log 2>&1 &
start=$(date +%s%N)
for _ in $(seq 150); do
  seen=$(/mesh status /j/d 2>/dev/null | awk '/^devices/{d=1;next} /^routes/{d=0} d&&NF{n++; if(/offline/)x=x" "$1} END{print n+0, x}')
  if [ "$seen" = "5 " ]; then echo "$n ok $(( ($(date +%s%N)-start)/1000000 )) ms"; exit; fi
  sleep 0.1
done
echo "$n FAIL: devices seen, then those offline: $seen"
G
for i in 1 2 3 4 5 6; do docker run -d --label $p --name $p-$i --network $p --cap-add NET_ADMIN --device /dev/net/tun -v "$bin":/mesh:ro -v "$w":/w:ro $img \
  sh -c "bash /w/go.sh d$i $net.10 > /out 2>&1; sleep 300" >/dev/null & done; wait
for _ in $(seq 60); do
  k=0; for i in 1 2 3 4 5 6; do if docker exec $p-$i grep -qE "ok|FAIL" /out; then k=$((k+1)); fi; done
  [ $k = 6 ] && break; sleep 0.4
done
for i in 1 2 3 4 5 6; do docker exec $p-$i cat /out; done
