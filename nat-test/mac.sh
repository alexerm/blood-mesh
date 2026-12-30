#!/usr/bin/env bash
# Tests this Mac against a Linux device in a local container.
# Usage: mac.sh path/to/mac/mesh path/to/linux/mesh < file-with-sudo-password
# sudo runs once, for `mesh up`, which returns to the calling user after it has set up the tunnel device.
set -euo pipefail
mac=$(realpath "$1") linux=$(realpath "$2") img=blood-mesh-build p=bmt-mac net=172.31.230
work=$(mktemp -d); failed=0; up=""; sudo_pid=""
clean() { docker ps -aq --filter "label=$p" | xargs -r docker rm -f >/dev/null; docker network ls -q --filter "label=$p" | xargs -r docker network rm >/dev/null; }
finish() {
  if [ $failed != 0 ]; then echo "--- mac"; cat "$work/up.log"; for c in server b; do echo "--- $c"; docker logs --tail 25 $p-$c 2>&1; done; fi
  if [ -n "$up" ]; then kill "$up" 2>/dev/null || true; fi
  clean; rm -rf "$work"
}
trap finish EXIT
clean; touch "$work/up.log"
check() { if [ "$1" = 0 ]; then echo "ok    mac: $2"; else echo "FAIL  mac: $2"; failed=1; fi; }
got() { sed -n 's/.* \([0-9]*\) packets received.*/\1/p; s/.* \([0-9]*\) received.*/\1/p'; }
mping() { ping6 -n -c "$1" -i 0.2 "$B" 2>/dev/null | got || true; }
bping() { docker exec $p-b ping -n -c "$1" -i 0.2 -W 1 "$M" 2>/dev/null | got || true; }
# json FIELDS: a value from `mesh status json` on stdin, such as '$s->{address6}'
json() { perl -MJSON::PP -0777 -e '$s = decode_json(<STDIN>); sub peer { my $n = shift; (grep { $_->{name} eq $n } @{$s->{peers}})[0] || {} } print eval $ARGV[0]' "$1"; }
mstatus() { "$mac" status "$work/mac" json | json "$1"; }
bstatus() { docker exec $p-b /mesh status /m json | json "$1"; }
# routes: the routes of this Mac into the mesh, to devices and to their IPv4 stand-ins
routes() { netstat -rn -f inet6 | grep -F "$range6" || true; netstat -rn -f inet | grep "^${range4//./\\.}[./ ]" || true; }

docker network create --label $p --subnet $net.0/24 $p >/dev/null
mkdir "$work"/{server,b,mac}
for d in server b mac; do "$mac" keygen "$work/$d" > "$work/$d.card"; done
"$mac" init "$work/admin" home "$(cat "$work/server.card")" >/dev/null
for d in b mac; do "$mac" add "$work/admin" $d "$(cat "$work/$d.card")" >/dev/null; done
for d in server b mac; do cp "$work"/admin/{admin.pub,network.map} "$work/$d/"; done
run() { docker run -d --label $p --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 --name $p-"$1" --network $p --ip $net."$2" -v "$linux":/mesh:ro -v "$work/$1":/d $img "${@:3}" >/dev/null; }
run server 10 own /mesh server /m 51820
run b 50 own /mesh up /m $net.10:51820 mesh0

sudo -k -S -p '' "$mac" up "$work/mac" $net.10:51820 utun <&0 > "$work/up.log" 2>&1 & sudo_pid=$!
echo "      waiting up to 5 minutes for sudo (Touch ID or password)"
for _ in $(seq 1500); do grep -q '^mac is' "$work/up.log" && break; kill -0 $sudo_pid 2>/dev/null || ps -p $sudo_pid >/dev/null || break; sleep 0.2; done
up=$(pgrep -P $sudo_pid || true)
[ -n "$up" ] && r=0 || r=1; check $r "tunnel device opened"
[ $r = 0 ] || exit 1
[ "$(ps -o uid= -p "$up" | tr -d ' ')" = "$(id -u)" ] && r=0 || r=1; check $r "runs without root rights after setup"
M=$(mstatus '$s->{address6}') range4=$(mstatus '$s->{range}') range6=$(mstatus '$s->{mesh_range}')
range4=${range4%.0.0/16} range6=${range6%/48}
for _ in $(seq 100); do B=$(bstatus '$s->{address6}' 2>/dev/null || true); [ -n "$B" ] && break; sleep 0.1; done
[ -n "$M" ] && [ -n "$B" ] && [ -n "$range4" ] && [ -n "$range6" ] && r=0 || r=1; check $r "mesh addresses: Mac $M, Linux ${B:-none}"
[ $r = 0 ] || exit 1
[ -n "$(routes)" ] && r=0 || r=1; check $r "routes to $range6/48 and $range4.0.0/16 exist"
for _ in $(seq 20); do [ "$(mping 1)" = 1 ] && break; done
sleep 4
n=$(mping 20); [ "$n" = 20 ] && r=0 || r=1; check $r "Mac to Linux: $n of 20 pings"
n=$(bping 20); [ "$n" = 20 ] && r=0 || r=1; check $r "Linux to Mac: $n of 20 pings"
B4=$(mstatus 'peer("b")->{address}') M4=$(bstatus 'peer("mac")->{address}')
n=$(ping -n -c 5 -i 0.2 -W 1000 "$B4" 2>/dev/null | got || true); [ "$n" = 5 ] && r=0 || r=1; check $r "Mac to Linux at its IPv4 stand-in $B4: $n of 5 pings"
n=$(docker exec $p-b ping -n -c 5 -i 0.2 -W 1 "$M4" 2>/dev/null | got || true); [ "$n" = 5 ] && r=0 || r=1; check $r "Linux to Mac at its IPv4 stand-in $M4: $n of 5 pings"
path=$(grep '^b: ' "$work/up.log" | tail -1 || true)
[ "${path#b: direct}" != "$path" ] && r=0 || r=1; check $r "path is '${path:-relay}'"
docker pause $p-server >/dev/null; n=$(mping 10); docker unpause $p-server >/dev/null
[ "$n" = 10 ] && r=0 || r=1; check $r "server stopped: $n of 10 pings"
docker exec $p-b perl -MIO::Socket::IP -e '$s = IO::Socket::IP->new(LocalHost => "::", GetAddrInfoFlags => 0, Listen => 1, LocalPort => 9000); $c = $s->accept; while ($r = sysread($c, $b, 1 << 20)) { $n += $r } printf "%d", $n * 8 / 4 / 1e6' > "$work/speed" & receiver=$!
sleep 0.5
cpu() { ps -o time= -p "$up" | awk -F: '{print $1 * 60 + $2}'; }
gaps() { docker exec $p-b awk '/^TcpExt:/{if (!n) n = split($0, h); else {split($0, v); for (i = 1; i <= n; i++) if (h[i] == "TCPOFOQueue") print v[i]}}' /proc/net/netstat; }
cpu0=$(cpu) gaps0=$(gaps)
ping6 -n -c 15 -i 0.2 "$B" > "$work/load" 2>&1 & load=$!
# 6, 0x106 is IPPROTO_TCP, TCP_CONNECTION_INFO: the kernel's own view of the connection.
perl -MIO::Socket::IP -MTime::HiRes=time -e '$c = IO::Socket::IP->new(PeerHost => $ARGV[0], PeerPort => 9000) or exit 1; $b = "x" x 65536; $end = time + 4; while (time < $end) { syswrite($c, $b) or exit 1 } @i = unpack "C4 V13 Q7", getsockopt($c, 6, 0x106); printf "window %d kB, round trip %d ms, %d of %d packets sent again", $i[9] / 1000, $i[14], $i[23], $i[17]' "$B" > "$work/tcp" && r=0 || r=1
[ $r = 0 ] || docker exec $p-b pkill perl || true
wait $receiver || true
check $r "TCP throughput Mac to Linux $(cat "$work/speed") Mbit/s"
wait $load || true
echo "      mac: during the transfer: mesh used $(perl -e 'printf "%.0f", ($ARGV[0] - $ARGV[1]) / 4 * 100' "$(cpu)" "$cpu0")% of a core, $(($(gaps) - gaps0)) TCP packets arrived after a gap, ping $(awk -F'[/ ]' '/round-trip/{print $8}' "$work/load") ms"
echo "      mac: TCP at the end: $(cat "$work/tcp")"
docker exec -d $p-b perl -MIO::Socket::IP -e '$s = IO::Socket::IP->new(LocalHost => "::", GetAddrInfoFlags => 0, Listen => 1, LocalPort => 9001); $c = $s->accept; $b = "x" x 65536; alarm 4; 1 while syswrite($c, $b)'
sleep 0.5; cpu0=$(cpu)
back=$(perl -MIO::Socket::IP -e '$c = IO::Socket::IP->new(PeerHost => $ARGV[0], PeerPort => 9001) or exit 1; while ($r = sysread($c, $b, 1 << 20)) { $n += $r } printf "%d", $n * 8 / 4 / 1e6' "$B") && r=0 || r=1
check $r "TCP throughput Linux to Mac $back Mbit/s, mesh used $(perl -e 'printf "%.0f", ($ARGV[0] - $ARGV[1]) / 4 * 100' "$(cpu)" "$cpu0")% of a core"
echo "      mac: b dropped $(docker exec $p-b awk 'NR > 1 {n += $NF} END {print n + 0}' /proc/net/udp) packets in full socket buffers"
"$mac" revoke "$work/admin" b >/dev/null
cp "$work/admin/network.map" "$work/server/new"; mv "$work/server/new" "$work/server/network.map"; sleep 2
n=$(mping 5); m=$(bping 5); [ "$n$m" = 00 ] && r=0 || r=1; check $r "2 s after revoking b: $n and $m pings"
kill "$up"; wait $sudo_pid 2>/dev/null || true; up=""
# The helper of `mesh up` removes them after the program has ended.
for _ in $(seq 30); do [ -n "$(routes)" ] || break; sleep 0.1; done
[ -z "$(routes)" ] && r=0 || r=1; check $r "device and routes are gone after exit"
exit $failed
