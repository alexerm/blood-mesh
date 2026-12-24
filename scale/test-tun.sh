#!/usr/bin/env bash
set -euo pipefail
# Build outside the container; each run has a distinct scratch directory.
read -r scratch < <(mktemp -d "${TMPDIR:-/tmp}/mesh-scale-tun.XXXXXXXX")
read -r arch < <(docker image inspect blood-mesh-build:latest --format '{{.Architecture}}')
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -o "$scratch/mesh-scale" ./cmd/mesh-scale
echo "Cross-compiled binary: $scratch/mesh-scale"
# A single disposable container owns all namespaces and test state.
docker run --rm -i --privileged --network none blood-mesh-build:latest sh -eu -c '
  cat > /tmp/mesh-scale
  chmod 755 /tmp/mesh-scale
  mkdir -p /tmp/mesh-scale-test
  cd /tmp/mesh-scale-test
  m=/tmp/mesh-scale
  "$m" keygen -type admin -private admin.key -public admin.pub
  "$m" keygen -private server.key -public server.pub
  "$m" keygen -private a.key -public a.pub
  "$m" keygen -private b.key -public b.pub
  "$m" init -admin-private admin.key -state admin.json -snapshot snapshot.bin -prefix fd42:1234:5678::/48
  "$m" add -admin-private admin.key -state admin.json -snapshot snapshot.bin -name a -public a.pub -segment 1 > a.ip
  cp snapshot.bin old.bin
  "$m" add -admin-private admin.key -state admin.json -snapshot snapshot.bin -name b -public b.pub -segment 1 > b.ip
  read -r b_ip < b.ip
  ip link add br0 type bridge
  ip link set br0 up
  for node in server a b; do
    ip netns add "$node"
    ip link add "v-$node" type veth peer name eth0 netns "$node"
    ip link set "v-$node" master br0
    ip link set "v-$node" up
    ip -n "$node" link set lo up
    ip -n "$node" link set eth0 up
  done
  ip -n server addr add 10.77.0.1/24 dev eth0
  ip -n a addr add 10.77.0.2/24 dev eth0
  ip -n b addr add 10.77.0.3/24 dev eth0
  ip netns exec server "$m" server -private server.key -admin-public admin.pub -snapshot snapshot.bin -listen 10.77.0.1:7443 >server.log 2>&1 &
  server_pid=$!
  i=0
  until grep -q "listening" server.log; do
    if ! kill -0 "$server_pid" 2>/dev/null || [ "$i" -ge 20 ]; then cat server.log; exit 1; fi
    i=$((i+1)); sleep 1
  done
  ip netns exec b "$m" up -name b -private b.key -admin-public admin.pub -server-public server.pub -server 10.77.0.1:7443 -listen 10.77.0.3:7444 >b.log 2>&1 &
  b_pid=$!
  i=0
  until grep -q "^up " b.log; do
    if ! kill -0 "$b_pid" 2>/dev/null || [ "$i" -ge 20 ]; then cat b.log server.log; exit 1; fi
    i=$((i+1)); sleep 1
  done
  ip netns exec a "$m" up -name a -private a.key -admin-public admin.pub -server-public server.pub -server 10.77.0.1:7443 -listen 10.77.0.2:7444 -peer b >a.log 2>&1 &
  a_pid=$!
  i=0
  until grep -q "^up " a.log; do
    if ! kill -0 "$a_pid" 2>/dev/null || [ "$i" -ge 20 ]; then cat a.log b.log server.log; exit 1; fi
    i=$((i+1)); sleep 1
  done
  ip netns exec a ping -6 -c 1 -W 5 "$b_ip"
  ip netns exec a ping -4 -c 1 -W 5 100.64.0.2
  echo "IPv6 and IPv4 alias ping passed"
  test -s a.key.head
  kill "$a_pid" "$server_pid"
  wait "$a_pid" || true
  wait "$server_pid" || true
  ip netns exec server "$m" server -private server.key -admin-public admin.pub -snapshot old.bin -listen 10.77.0.1:7443 >old.log 2>&1 &
  server_pid=$!
  i=0
  until grep -q "listening" old.log; do
    if ! kill -0 "$server_pid" 2>/dev/null || [ "$i" -ge 20 ]; then cat old.log; exit 1; fi
    i=$((i+1)); echo "Waiting for old snapshot server ($i/20)"; sleep 1
  done
  if timeout 10 ip netns exec a "$m" up -name a -private a.key -admin-public admin.pub -server-public server.pub -server 10.77.0.1:7443 -listen 10.77.0.2:7444 >restart.log 2>&1; then
    echo "Unexpected acceptance of stale directory"; exit 1
  fi
  grep -q "directory rollback" restart.log || { cat restart.log; exit 1; }
  echo "Restart rejected an older signed directory"
' < "$scratch/mesh-scale"
