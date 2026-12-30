#!/usr/bin/env bash
# Measures what Linux builds of `mesh` cost while nobody uses the network. Usage: idle.sh MESH...
# Every build runs a server and two devices with a direct path, all builds at the same time. After SETTLE
# (20) seconds it counts processor time and wakeups for SECS (60) seconds, then pings to show that the
# path still works, from a to the mesh address of b and back to the IPv4 stand-in of a.
# Prints per program: microseconds of processor time and wakeups, both per second.
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: idle.sh MESH..."; exit 2; }
if [ -z "${INSIDE:-}" ]; then
  v=(); a=(); i=0
  for m in "$@"; do i=$((i + 1)); v+=(-v "$(cd "$(dirname "$m")" && pwd)/$(basename "$m"):/m/$i-$(basename "$m"):ro"); a+=("/m/$i-$(basename "$m")"); done
  exec docker run --rm --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 -e INSIDE=1 -e SETTLE="${SETTLE:-20}" -e SECS="${SECS:-60}" "${v[@]}" \
    -v "$(cd "$(dirname "$0")" && pwd)/idle.sh:/idle.sh:ro" blood-mesh-build bash /idle.sh "${a[@]}"
fi
used() { awk '{print $1}' "/proc/$1/schedstat"; }
woken() { awk '/^voluntary_ctxt/{print $2}' "/proc/$1/status"; }
one() { # one NUMBER MESH
  local k=$1 m=$2 n d w p t0 c0 out b6 a4; n=$(basename "$m"); w=$(mktemp -d); cd "$w"
  ip link add br$k type bridge; ip link set br$k up
  for d in s a b; do
    ip netns add $d$k; ip link add v$d$k type veth peer name e netns $d$k; ip link set v$d$k master br$k up
    ip -n $d$k link set lo up; ip -n $d$k link set e up
  done
  ip -n s$k addr add 192.168.9.1/24 dev e; ip -n a$k addr add 192.168.9.2/24 dev e; ip -n b$k addr add 192.168.9.3/24 dev e
  for d in s a b; do "$m" keygen $d > $d.card; done
  "$m" init admin home "$(cat s.card)" > /dev/null; for d in a b; do "$m" add admin $d "$(cat $d.card)" > /dev/null; done
  for d in s a b; do cp admin/admin.pub admin/network.map $d/; done; chmod 755 .; chown -R 1000:1000 s a b
  ip netns exec s$k "$m" server s 51820 > s.log 2>&1 & p[0]=$!
  ip netns exec a$k "$m" up a 192.168.9.1:51820 mesh0 > a.log 2>&1 & p[1]=$!
  ip netns exec b$k "$m" up b 192.168.9.1:51820 mesh0 > b.log 2>&1 & p[2]=$!
  sleep "$SETTLE"
  for d in 0 1 2; do t0[d]=$(used ${p[d]}); c0[d]=$(woken ${p[d]}); done
  sleep "$SECS"
  out=""
  for d in 0 1 2; do
    out="$out$(awk -v t=$(($(used ${p[d]}) - t0[d])) -v c=$(($(woken ${p[d]}) - c0[d])) -v s="$SECS" 'BEGIN{printf "  %6.0f us %5.1f", t/1000/s, c/s}')"
  done
  b6=$(sed -n 's/^b is \(fd[0-9a-f:]*\),.*/\1/p' b.log)
  a4=$(ip netns exec b$k "$m" status b json | sed -n 's/.*"name":"a","address":"\([0-9.]*\)".*/\1/p')
  echo "$n: server, a, b:$out   path $(grep '^b: ' a.log | tail -1), path changes $(grep -c '^b: ' a.log), $(ip netns exec a$k ping -c 5 -i 0.2 -W 1 "$b6" | grep -o '[0-9]* received'), first over IPv4 $(ip netns exec b$k ping -c 1 "$a4" | sed -n 's/.*time=//p')"
}
k=0 pids=(); for m in "$@"; do k=$((k + 1)); one $k "$m" & pids+=($!); done
e=0; for p in "${pids[@]}"; do wait "$p" || e=1; done; exit $e
