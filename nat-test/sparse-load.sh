#!/usr/bin/env bash
# Real server and two Linux TUN clients against a signed 50,000-record directory.
# MESH_LINUX_PATH=/absolute/path/to/mesh bash nat-test/sparse-load.sh
set -euo pipefail

bin=$(realpath "${MESH_LINUX_PATH:?Set MESH_LINUX_PATH to the Linux mesh binary}")
img=${MESH_TEST_IMAGE:-blood-mesh-build}
work=$(mktemp -d "${TMPDIR:-/tmp}/blood-mesh-sparse.XXXXXXXX")
tag="bms-$(basename "$work" | cut -d. -f2 | tr '[:upper:]' '[:lower:]')"
failed=1
finish() {
  if [ "$failed" != 0 ]; then
    for c in server alice bob job; do docker logs "$tag-$c" 2>&1 || true; done
    echo "benchmark files retained in $work" >&2
  fi
  for c in server alice bob job; do docker rm -f "$tag-$c" >/dev/null 2>&1 || true; done
  docker network rm "$tag" >/dev/null 2>&1 || true
  if [ "$failed" = 0 ]; then rm -rf "$work"; fi
}
trap finish EXIT

echo 'Generating and verifying 50,000 signed directory records (3 real devices)...'
docker run --rm -v "$bin:/mesh:ro" -v "$work:/w" "$img" /mesh sparse-bench /w 50000
docker run --rm -v "$bin:/mesh:ro" -v "$work:/w" "$img" /mesh ticket /w/admin jobs 1h 30s all
cp "$work/admin/network.map" "$work/server/network.map"
mkdir "$work/job"
cp "$work/admin/jobs.ticket" "$work/job/ticket"
docker network create --internal "$tag" >/dev/null
run() {
  local name=$1; shift
  docker run -d --name "$tag-$name" --network "$tag" --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    -v "$bin:/mesh:ro" -v "$work/$name:/d:ro" "$img" "$@" >/dev/null
}
# status NODE EXPRESSION: a value from `mesh status json`
status() { docker exec "$tag-$1" /mesh status /m json | perl -MJSON::PP -0777 -e '$s=decode_json(<STDIN>); print eval $ARGV[0]' "$2" | grep .; }
run server own /mesh server /m 51820
server_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$tag-server")
test -n "$server_ip"
echo 'Starting Alice and Bob; timing their first successful application ping...'
run alice sh -ec "own; exec /mesh up /m $server_ip:51820 mesh0"
run bob sh -ec "own; exec /mesh up /m $server_ip:51820 mesh0"
deadline=$((SECONDS + 45))
for c in alice bob; do
  until docker exec "$tag-$c" /mesh status /m 2>/dev/null | grep -q 'version 2, server connected'; do
    echo "Waiting for $c to connect ($((deadline - SECONDS)) s remaining)"
    if [ "$SECONDS" -ge "$deadline" ] || [ "$(docker inspect -f '{{.State.Running}}' "$tag-$c")" != true ]; then exit 1; fi
    sleep 0.3
  done
done
# Time one request from a cold peer cache, including directory and hybrid handshake.
B=$(status bob '$s->{address6}')
reply=$(docker exec "$tag-alice" ping -n -c 1 -W 5 "$B")
echo "$reply"
awk -F'time=' '/bytes from/ && NF == 2 && $2+0 < 300 { ok=1 } END { exit !ok }' <<<"$reply"
# Alice's IPv4 programs reach Bob at the stand-in that her machine gave him.
B4=$(status alice '(grep { $_->{name} eq "bob" } @{$s->{peers}})[0]{address}')
docker exec "$tag-alice" ping -n -c 1 -W 5 "$B4"
run job sh -ec "own; /mesh join /m $server_ip:51820 /m/ticket job; exec /mesh up /m $server_ip:51820 mesh0"
deadline=$((SECONDS + 35))
until docker exec "$tag-job" /mesh status /m 2>/dev/null | grep -q 'version 2, server connected'; do
  echo "Waiting for ticket join ($((deadline - SECONDS)) s remaining)"
  if [ "$SECONDS" -ge "$deadline" ] || [ "$(docker inspect -f '{{.State.Running}}' "$tag-job")" != true ]; then exit 1; fi
  sleep 0.3
done
A=$(status alice '$s->{address6}')
docker exec "$tag-job" ping -n -c 1 -W 5 "$A"
echo 'Passed: two approved clients, a ticket join and a live map update with 50,000 signed records.'
failed=0
