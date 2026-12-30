#!/usr/bin/env bash
# Tests two devices behind separate NATs. Usage: run.sh easy|hard path/to/linux/mesh
#   easy  ordinary home NATs: a direct path must form
#   hard  NATs that use a new random port per destination: traffic must stay on the relay
# Everything runs in local containers named bmt-MODE-*, removed at the end.
set -euo pipefail   # so no `cmd | grep -q`: it stops cmd early, which counts as a failure
mode=$1 bin=$(realpath "$2") img=blood-mesh-build
p=bmt-$mode; net=172.31.$([ "$mode" = easy ] && echo 20 || echo 21)
work=$(mktemp -d); failed=0
clean() { docker ps -aq --filter "label=$p" | xargs -r docker rm -f >/dev/null; docker network ls -q --filter "label=$p" | xargs -r docker network rm >/dev/null; }
finish() { if [ $failed != 0 ]; then for c in server a b; do echo "--- $mode $c"; docker logs --tail 25 $p-$c 2>&1; done; fi; clean; rm -rf "$work"; }
trap finish EXIT
clean
check() { if [ "$1" = 0 ]; then echo "ok    $mode: $2"; else echo "FAIL  $mode: $2"; failed=1; fi; }
now() { perl -MTime::HiRes=time -e 'printf "%.1f", time'; }
since() { perl -e 'printf "%.1f", $ARGV[0]-$ARGV[1]' "$(now)" "$1"; }
mesh() { docker run --rm --user "$(id -u):$(id -g)" -v "$bin":/mesh:ro -v "$work":/w $img /mesh "$@"; }
pings() { docker exec $p-"$1" ping -n -c "$3" -i 0.2 -W 1 "$2" 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p' || true; }
# wait_ping FROM TO up|down SECONDS: seconds until pings start or stop
wait_ping() {
  local t; t=$(now)
  for _ in $(seq $(($4 * 5))); do
    if docker exec $p-"$1" ping -n -c 1 -W 0.3 "$2" >/dev/null 2>&1; then [ "$3" = up ] && { since "$t"; return 0; }
    else [ "$3" = down ] && { since "$t"; return 0; }; fi
    sleep 0.1
  done
  echo never; return 1
}

for n in 0 1 2 3; do docker network create --label $p --subnet $net$n.0/24 $p-$n >/dev/null & done; wait   # 0 is the internet
run() { docker run -d --label $p --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 --name $p-"$1" --network $p-"$2" --ip $net$2."$3" "${@:4}"; }
nat() { # nat NAME LAN: joins LAN to the internet
  run "$1" 0 "$3" --sysctl net.ipv4.ip_forward=1 $img sleep 600 >/dev/null
  docker network connect --ip $net"$2".2 $p-"$2" $p-"$1"
  docker exec $p-"$1" sh -ec "
    wan=\$(ip -o -4 addr | awk '/$net$((0)).$3\//{print \$2}')
    iptables -P INPUT DROP; iptables -P FORWARD DROP
    # Docker routes between its networks, so keep the other private networks out of reach.
    for n in 1 2 3; do iptables -A FORWARD -o \$wan -d $net\$n.0/24 -j DROP; done
    iptables -A FORWARD ! -i \$wan -o \$wan -j ACCEPT
    iptables -A FORWARD -i \$wan -m state --state ESTABLISHED,RELATED -j ACCEPT
    iptables -t nat -A POSTROUTING -o \$wan -j MASQUERADE $([ "$mode" = hard ] && echo --random-fully || true)"
}
nat nata 1 11 & nat natb 2 12 & nat natc 3 13 & wait

mkdir "$work"/{server,a,b}
for d in server a b; do mesh keygen /w/$d > "$work/$d.card"; done
mesh init /w/admin home "$(cat "$work/server.card")" >/dev/null
mesh add /w/admin a "$(cat "$work/a.card")" >/dev/null
mesh add /w/admin b "$(cat "$work/b.card")" >/dev/null
for d in server a b; do cp "$work"/admin/{admin.pub,network.map} "$work/$d/"; done
cp "$work/admin/network.map" "$work/old.map"

run server 0 10 -v "$bin":/mesh:ro -v "$work/server":/d $img own /mesh server /m 51820 >/dev/null
device() { # device NAME LAN
  run "$1" "$2" 50 -v "$bin":/mesh:ro -v "$work/$1":/d $img sh -ec "
    ip route replace default via $net$2.2
    own; exec /mesh up /m ${net}0.10:51820 mesh0" >/dev/null
}
r=0; docker run --rm --label $p --cap-add NET_ADMIN --network $p-1 $img sh -c "ip route replace default via ${net}1.2; ping -c1 -W1 ${net}0.10 && ! ping -c1 -W1 ${net}2.2" >/dev/null || r=1
check $r "the test networks are separate"
# A copy of a's folder, because mesh keeps the stand-ins there.
cp -r "$work/a" "$work/clash"
got=$(docker run --rm --label $p --cap-add NET_ADMIN --device /dev/net/tun -v "$bin":/mesh:ro -v "$work/clash":/d $img sh -c "
  ip link add used type dummy; ip addr add 10.64.0.1/10 dev used; ip addr add 10.128.0.1/9 dev used; ip link set used up
  own; timeout 3 /mesh up /m ${net}0.10:51820 mesh0" 2>&1 | sed -n 's/^a is .* IPv4 programs \([0-9.]*\)$/\1/p' || true)
second=${got#10.}; second=${second%%.*}
[ -n "$got" ] && { [ "$second" = "$got" ] || [ "$second" -lt 64 ]; } && r=0 || r=1; check $r "the machine already uses all usual ranges: a calls itself ${got:-none}"
device a 1 & device b 2 & wait
address() { for _ in $(seq 100); do docker logs $p-"$1" 2>&1 | sed -n "s/^$1 is \(fd[0-9a-f:]*\),.*/\1/p" | tail -1 | grep . && return; sleep 0.1; done; echo none; }
A=$(address a) B=$(address b)
r=0; t=$(wait_ping a $B up 20) || r=1; check $r "first ping after ${t}s"
sleep 4
path=$(docker logs $p-a 2>&1 | grep '^b: ' | tail -1 || true)
got=$(pings a $B 20)

if [ "$mode" = easy ]; then
  [ "${path#b: direct}" != "$path" ] && r=0 || r=1; check $r "path is '$path'"
  [ "$got" = 20 ] && r=0 || r=1; check $r "$got of 20 pings"
  docker pause $p-server >/dev/null; got=$(pings a $B 10); docker unpause $p-server >/dev/null
  [ "$got" = 10 ] && r=0 || r=1; check $r "server stopped: $got of 10 pings, so the path is direct"
else
  [ "${path#b: direct}" = "$path" ] && r=0 || r=1; check $r "no direct path formed (path '${path:-relay}')"
  [ "$got" = 20 ] && r=0 || r=1; check $r "$got of 20 pings through the relay"
  docker pause $p-server >/dev/null; got=$(pings a $B 5); docker unpause $p-server >/dev/null
  [ "$got" = 0 ] && r=0 || r=1; check $r "server stopped: $got of 5 pings, so the relay carries them"
  wait_ping a $B up 10 >/dev/null || check 1 "relay did not recover"
fi

docker exec -d $p-b iperf3 -s -1; sleep 0.5
speed=$(docker exec $p-a iperf3 -c $B -t 4 -f m 2>&1 | awk '/receiver/{print $7}' || true)
[ -n "$speed" ] && r=0 || r=1; check $r "TCP throughput ${speed:-none} Mbit/s"
for c in a b server; do echo "      $mode: $c dropped $(docker exec $p-$c awk 'NR > 1 {n += $NF} END {print n + 0}' /proc/net/udp) packets in full socket buffers"; done

# Each program restarts while the others keep running. Only the restarted device sends, so its peer
# has no packet of its own that could show it the old session is dead.
for d in a b; do
  [ $d = a ] && to=$B || to=$A
  docker restart -t 0 $p-$d >/dev/null
  r=0; t=$(wait_ping $d $to up 15) || r=1; check $r "$d restarted: its pings are answered after ${t}s"
done
if [ "$mode" = hard ]; then
  docker restart -t 0 $p-server >/dev/null
  r=0; t=$(wait_ping a $B up 25) || r=1; check $r "server restarted: the relay works after ${t}s"
fi

# Device a leaves its network for another one, while a ping runs.
docker network connect --ip ${net}3.50 $p-3 $p-a
docker exec $p-a ping -n -i 0.1 -w 14 $B > "$work/switch.log" 2>&1 & pid=$!
sleep 2
docker exec $p-a sh -ec "old=\$(ip -o -4 addr | awk '/${net}1.50\//{print \$2}'); ip link set \$old down; ip route replace default via ${net}3.2"
wait $pid || true
gap=$(sed -n 's/.*icmp_seq=\([0-9]*\) .*time=.*/\1/p' "$work/switch.log" | awk 'NR>1 && $1-p>m {m=$1-p} {p=$1} END{printf "%.1f", m/10}')
last=$(sed -n 's/.*icmp_seq=\([0-9]*\) .*time=.*/\1/p' "$work/switch.log" | tail -1)
[ "${last:-0}" -gt 125 ] && r=0 || r=1; check $r "network switch: traffic back after ${gap}s"
echo "      $mode: path now '$(docker logs $p-a 2>&1 | grep '^b: ' | tail -1 || true)'"

# The admin revokes device b.
mesh revoke /w/admin b >/dev/null
cp "$work/admin/network.map" "$work/server/network.map.new"; mv "$work/server/network.map.new" "$work/server/network.map"
r=0; t=$(wait_ping a $B down 10) || r=1; check $r "revoked: b unreachable after ${t}s"
r=0; [ "$(pings b $A 5)" = 0 ] || r=1; check $r "revoked: b cannot reach a"
# A dishonest server offers the old device list again.
cp "$work/old.map" "$work/server/network.map"; t=$(date +%s); docker restart -t 0 $p-server $p-a >/dev/null; sleep 7
r=0; docker logs --since "$t" $p-server 2>&1 | grep '^a online' >/dev/null || r=1; check $r "a restarted and reconnected"
r=0; [ "$(pings a $B 5)" = 0 ] || r=1; check $r "server rolled back to the old device list: b still cut off"
exit $failed
