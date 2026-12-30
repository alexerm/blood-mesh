#!/usr/bin/env bash
# Compares the speed of Linux builds of `mesh` on one machine. Usage: speed.sh MESH...
# Two devices and a server run in network namespaces of one container. Every build gets ROUNDS (3) turns,
# alternating, so that a busy moment of the machine does not favour one. Prints the median of TCP
# throughput, the processor share of the sending and receiving `mesh`, and the round trip under load, for the
# mesh address on a direct path (direct) and on the relay (relay), and for the IPv4 stand-in (direct-ipv4).
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: speed.sh MESH..."; exit 2; }
if [ -z "${INSIDE:-}" ]; then
  v=(); a=(); i=0
  for m in "$@"; do i=$((i + 1)); v+=(-v "$(cd "$(dirname "$m")" && pwd)/$(basename "$m"):/m/$i-$(basename "$m"):ro"); a+=("/m/$i-$(basename "$m")"); done
  exec docker run --rm --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 -e INSIDE=1 -e ROUNDS="${ROUNDS:-3}" -e SECS="${SECS:-4}" "${v[@]}" \
    -v "$(cd "$(dirname "$0")" && pwd)/speed.sh:/speed.sh:ro" blood-mesh-build bash /speed.sh "${a[@]}"
fi
w=$(mktemp -d); cd "$w"
ip link add br0 type bridge; ip link set br0 up
for n in s a b; do
  ip netns add $n; ip link add v$n type veth peer name e netns $n; ip link set v$n master br0 up
  ip -n $n link set lo up; ip -n $n link set e up
done
ip -n s addr add 192.168.9.1/24 dev e; ip -n a addr add 192.168.9.2/24 dev e; ip -n b addr add 192.168.9.3/24 dev e
"$1" keygen s > s.card; "$1" keygen a > a.card; "$1" keygen b > b.card
"$1" init admin home "$(cat s.card)" > /dev/null; for d in a b; do "$1" add admin $d "$(cat $d.card)" > /dev/null; done
for d in s a b; do cp admin/admin.pub admin/network.map $d/; done; chmod 755 .; chown -R 1000:1000 s a b
ticks() { awk '{print $14 + $15}' "/proc/$1/stat"; }
iperf() { ip netns exec a timeout $((SECS + 5)) iperf3 -c "$1" -t "$SECS" -O 1 -f m | awk '/receiver/{print $(NF-2)}'; }
# measure LABEL ADDRESS: one line "LABEL Mbit/s CPU_A CPU_B CPU_S PING"
measure() {
  local a0 b0 s0 r; a0=$(ticks $pa) b0=$(ticks $pb) s0=$(ticks $ps)
  ip netns exec a ping -n -q -i 0.05 -w "$SECS" "$2" > ping.log & local p=$!
  r=$(iperf "$2"); wait $p || true
  awk -v l="$1" -v r="${r:-0}" -v t=$((SECS + 1)) -v h="$(getconf CLK_TCK)" -v a=$(($(ticks $pa) - a0)) -v b=$(($(ticks $pb) - b0)) -v s=$(($(ticks $ps) - s0)) \
    -v p="$(awk -F/ '/^rtt/{print $5}' ping.log)" 'BEGIN{k=100/t/h; printf "%s %d %d %d %d %s\n", l, r, a*k, b*k, s*k, p}'
}
turn() { # turn MESH
  local n b6 b4; n=$(basename "$1")
  ip netns exec s "$1" server s 51820 > s.log 2>&1 & ps=$!
  # mesh makes the device itself. TUN_FLAGS (such as multi_queue) makes one with other flags before that.
  if [ -n "${TUN_FLAGS:-}" ]; then for d in a b; do ip netns exec $d ip tuntap add mesh0 mode tun $TUN_FLAGS; done; fi
  ip netns exec a "$1" up a 192.168.9.1:51820 mesh0 > a.log 2>&1 & pa=$!
  ip netns exec b "$1" up b 192.168.9.1:51820 mesh0 > b.log 2>&1 & pb=$!
  ip netns exec b iperf3 -s > /dev/null 2>&1 & local pi=$!
  for _ in $(seq 100); do grep -q "^b: direct" a.log && grep -q "^a: direct" b.log && break; sleep 0.1; done
  grep -q "^b: direct" a.log || { echo "$n: no direct path"; cat a.log; exit 1; }
  b6=$(sed -n 's/^b is \(fd[0-9a-f:]*\),.*/\1/p' b.log)
  # The IPv4 address that stands for b on a. This image has no JSON module.
  b4=$(ip netns exec a "$1" status a json | sed -n 's/.*"name":"b","address":"\([0-9.]*\)".*/\1/p')
  [ -n "$b6" ] && [ -n "$b4" ] || { echo "$n: b has no address ('$b6', '$b4')"; exit 1; }
  measure "$n direct" "$b6"
  measure "$n direct-ipv4" "$b4"
  ip netns exec a iptables -I OUTPUT -d 192.168.9.3 -j DROP; ip netns exec b iptables -I OUTPUT -d 192.168.9.2 -j DROP
  for _ in $(seq 100); do [ "$(grep '^b: ' a.log | tail -1)" = "b: relay" ] && [ "$(grep '^a: ' b.log | tail -1)" = "a: relay" ] && break; sleep 0.1; done
  measure "$n relay" "$b6"
  ip netns exec a iptables -F; ip netns exec b iptables -F
  kill $pa $pb $ps $pi; wait $pa $pb $ps $pi 2>/dev/null || true
  # The helper of `mesh up` cleans up after it. The next turn uses the same device name, so wait for that.
  for d in a b; do
    for _ in $(seq 50); do [ -z "$(ip netns pids $d)" ] && break; sleep 0.1; done
    [ -z "${TUN_FLAGS:-}" ] || ip -n $d link del mesh0
  done
}
for r in $(seq "$ROUNDS"); do for m in "$@"; do turn "$m" | tee -a all | sed "s/^/  round $r: /"; done; done
echo "median: build, path, Mbit/s, CPU % of sender, receiver, server, ping ms under load"
awk '{k=$1" "$2; if(!(k in n)) o[++c]=k; n[k]++; for(i=3;i<=7;i++) v[k,i,n[k]]=$i}
  END{for(j=1;j<=c;j++){k=o[j]; s=k; for(i=3;i<=7;i++){m=n[k]; for(x=1;x<=m;x++)z[x]=v[k,i,x]+0; for(x=1;x<=m;x++)for(y=x+1;y<=m;y++)if(z[y]<z[x]){q=z[x];z[x]=z[y];z[y]=q}; s=s" "z[int((m+1)/2)]} print s}}' all
