#!/usr/bin/env bash
# Compare actual Alice process RSS with ten active peers in two directory sizes.
# MESH_LINUX_PATH is the Linux mesh. MESH_MAC_PATH, a mesh for this machine, makes the keys and lists;
# without it the Linux mesh does that in a container.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/blood-mesh-memory.XXXXXXXX")
tag="bm-memory-$(basename "$work" | tr '[:upper:]' '[:lower:]')"
label="blood-mesh-memory=$tag"
img=${MESH_TEST_IMAGE:-blood-mesh-build}
mkdir -p "$root/.blood/native"
exec > >(tee "$root/.blood/native/memory.log") 2>&1
finish() {
  local result=$? ids id
  trap - EXIT INT TERM
  set +e
  if [ "$result" -ne 0 ]; then
    echo "FAIL: exit $result; container logs follow"
    for id in $(docker ps -aq --filter "label=$label"); do
      echo "--- $(docker inspect -f '{{.Name}}' "$id")"
      docker logs --tail 40 "$id" 2>&1
    done
    echo "Artifacts retained at $work"
  fi
  ids=$(docker ps -aq --filter "label=$label")
  for id in $ids; do docker rm -f "$id" >/dev/null || result=1; done
  ids=$(docker network ls -q --filter "label=$label")
  for id in $ids; do docker network rm "$id" >/dev/null || result=1; done
  if [ "$result" -eq 0 ]; then rm -rf "$work"; fi
  exit "$result"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
fail() { echo "FAIL: $*"; exit 1; }
cp "${MESH_LINUX_PATH:-$root/.blood/native/mesh-linux-arm64}" "$work/mesh-linux"
chmod +x "$work/mesh-linux"
if [ -n "${MESH_MAC_PATH:-}" ]; then
  cp "$MESH_MAC_PATH" "$work/mesh-mac"; chmod +x "$work/mesh-mac"
  admin() { "$work/mesh-mac" "$@"; }
else
  admin() { docker run --rm --label "$label" --network none -v "$work:$work" "$img" "$work/mesh-linux" "$@"; }
fi
echo "Isolated binaries:"
shasum -a 256 "$work"/mesh-*
docker network create --internal --label "$label" "$tag" >/dev/null
run() {
  local dir=$1 node=$2; shift 2
  docker run -d --label "$label" --name "$tag-$node" --network "$tag" --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    -v "$work/mesh-linux:/mesh:ro" -v "$dir/$node:/d" "$img" "$@" >/dev/null
}
status() { docker exec "$tag-alice" /mesh status /m json; }
# address NODE: its mesh address
address() { docker exec "$tag-$1" /mesh status /m json | perl -MJSON::PP -0777 -e 'print decode_json(<STDIN>)->{address6}'; }
count_peers() { perl -MJSON::PP -0777 -e '$j=decode_json(<>); print scalar @{$j->{peers}}'; }
rss() { docker exec "$tag-alice" sh -c 'awk "/^VmRSS:/ {print \$2}" /proc/1/status'; }
case_run() {
  local base=$1 total=$2 dir="$work/$2" node ip end reply latency peers sample median bob4
  mkdir "$dir"
  echo "Generating $base records for final directory of $total"
  admin sparse-bench "$dir" "$base"
  for i in {1..9}; do
    node="peer$i"
    admin keygen "$dir/$node" > "$dir/$node.card"
    admin add "$dir/admin" "$node" "$(cat "$dir/$node.card")" all >/dev/null
  done
  for node in alice bob peer{1..9}; do
    admin export "$dir/admin" "$node"
    cp "$dir/admin/admin.pub" "$dir/$node/admin.pub"
    cp "$dir/admin/$node.map" "$dir/$node/network.map"
  done
  cp "$dir/admin/admin.pub" "$dir/admin/network.map" "$dir/server/"
  run "$dir" server own /mesh server /m 51820
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$tag-server")
  [ -n "$ip" ] || fail 'server has no Docker address'
  for node in alice bob peer{1..9}; do
    # The container shell expands its own first argument.
    # shellcheck disable=SC2016
    run "$dir" "$node" sh -ec 'own; exec /mesh up /m "$1:51820" mesh0' sh "$ip"
  done
  for node in alice bob peer{1..9}; do
    end=$((SECONDS + 60))
    until docker exec "$tag-$node" /mesh status /m json 2>/dev/null | perl -MJSON::PP -0777 -e '$j=eval {decode_json(<>)}; exit !($j && $j->{server_connected})'; do
      [ "$SECONDS" -lt "$end" ] || fail "$node did not connect"
      [ "$(docker inspect -f '{{.State.Running}}' "$tag-$node")" = true ] || fail "$node exited"
      sleep 0.3
    done
  done
  peers=$(status | count_peers)
  echo "$total cold peers: $peers"
  [ "$peers" = 0 ] || fail "expected no cold peers, got $peers"
  for i in {0..9}; do
    if [ "$i" = 0 ]; then node=bob; else node="peer$i"; fi
    ip=$(address "$node")
    [ -n "$ip" ] || fail "$node has no mesh address"
    reply=$(docker exec "$tag-alice" ping -n -c 1 -W 5 "$ip") || fail "first ping to $node ($ip) failed"
    latency=$(awk -F'time=' '/bytes from/ && NF == 2 {split($2,a," "); print a[1]}' <<< "$reply")
    echo "$total $node $ip first packet: ${latency:-missing} ms"
    awk -v ms="$latency" 'BEGIN {exit !(ms != "" && ms+0 < 300)}' || fail "$node first ping exceeded 300 ms"
  done
  peers=$(status | count_peers)
  echo "$total active peers: $peers"
  [ "$peers" = 10 ] || fail "expected ten active peers, got $peers"
  status | perl -MJSON::PP -0777 -e '$j=decode_json(<>); @got=sort map { $_->{name} } @{$j->{peers}}; @want=sort ("bob", map { "peer$_" } 1..9); die "unexpected peers: @got\n" unless "@got" eq "@want"' || fail 'active peer identities differ'
  bob4=$(status | perl -MJSON::PP -0777 -e 'print map { $_->{address} } grep { $_->{name} eq "bob" } @{decode_json(<>)->{peers}}')
  docker exec "$tag-alice" ping -n -c 1 -W 5 "$bob4" >/dev/null || fail "bob does not answer at his IPv4 stand-in ($bob4)"
  echo "$total bob answers at his IPv4 stand-in $bob4"
  echo "$total RSS samples (KiB):"
  for i in {1..7}; do sample=$(rss); [ -n "$sample" ] || fail 'missing mesh RSS'; echo "$sample" | tee -a "$dir/rss"; sleep 1; done
  median=$(sort -n "$dir/rss" | sed -n '4p')
  echo "$total median RSS: $median KiB"
  echo "$median" > "$dir/median"
  for node in server alice bob peer{1..9}; do docker rm -f "$tag-$node" >/dev/null; done
}
case_run 91 100
case_run 49991 50000
small=$(cat "$work/100/median")
large=$(cat "$work/50000/median")
growth=$((large - small))
echo "Median RSS growth: $growth KiB (100=$small, 50000=$large; limit <1024 KiB)"
[ "$growth" -lt 1024 ] || fail 'RSS growth is at least 1 MiB'
echo 'PASS: cold to ten active remotes, all first packets under 300 ms, RSS growth under 1 MiB'
