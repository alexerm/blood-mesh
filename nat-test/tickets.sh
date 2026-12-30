#!/usr/bin/env bash
# Tests segments and join tickets. Usage: tickets.sh offline|rules path/to/linux/mesh
#   offline  restarts, jobs that go offline and jobs that return
#   rules    segments, moving a ticket, its end and its revocation
# Devices: laptop (all segments), web (segment web), db (segment db), and jobs that join with tickets.
# Everything runs in local containers named bmt-PART-*, removed at the end.
set -euo pipefail
part=$1 bin=$(realpath "$2") img=blood-mesh-build
p=bmt-$part; net=172.31.$([ "$part" = offline ] && echo 24 || echo 25)
work=$(mktemp -d); failed=0
clean() { docker ps -aq --filter "label=$p" | xargs -r docker rm -f >/dev/null; docker network ls -q --filter "label=$p" | xargs -r docker network rm >/dev/null; }
finish() { if [ $failed != 0 ]; then for c in server laptop web db j1 j2; do echo "--- $c"; docker logs --tail 25 $p-$c 2>&1 || true; done; fi; clean; rm -rf "$work"; }
trap finish EXIT
clean
check() { if [ "$1" = 0 ]; then echo "ok    $part: $2"; else echo "FAIL  $part: $2"; failed=1; fi; }
now() { perl -MTime::HiRes=time -e 'printf "%.1f", time'; }
since() { perl -e 'printf "%.1f", $ARGV[0]-$ARGV[1]' "$(now)" "$1"; }
mesh() { docker run --rm --user "$(id -u):$(id -g)" --label $p --network $p -v "$bin":/mesh:ro -v "$work":/w $img /mesh "$@"; }
# wait_ping FROM IP up|down SECONDS: seconds until pings start or stop
wait_ping() {
  local t s; t=$(now); s=$SECONDS
  while [ $((SECONDS - s)) -le "$4" ]; do
    if docker exec $p-"$1" ping -n -c 1 -W 0.3 "$2" >/dev/null 2>&1; then [ "$3" = up ] && { since "$t"; return 0; }
    else [ "$3" = down ] && { since "$t"; return 0; }; fi
    sleep 0.1
  done
  echo never; return 1
}
reach() { r=0; t=$(wait_ping "$1" "$2" up "${4:-15}") || r=1; check $r "$3 (${t}s)"; }
# apart FROM IP TEXT: no ping of 10 gets through. Only meaningful once FROM reaches something else.
apart() { local got; got=$(docker exec $p-"$1" ping -n -c 10 -i 0.2 -W 1 "$2" 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p' || true); [ "$got" = 0 ] && r=0 || r=1; check $r "$3 (${got:-?} of 10 pings)"; }
publish() { cp "$work/admin/network.map" "$work/server/network.map.new"; mv "$work/server/network.map.new" "$work/server/network.map"; }
run() { docker run -d --label $p --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 --name $p-"$1" --network $p -v "$bin":/mesh:ro -v "$work/$1":/d "${@:2}" >/dev/null; }
up="own; exec /mesh up /m $net.10:51820 mesh0"
device() { run "$1" $img sh -ec "$up"; }
job() { mkdir -p "$work/$1"; cp "$work/admin/$2.ticket" "$work/$1/ticket"; run "$1" $img sh -ec "ip=\$(/mesh join /d $net.10:51820 /d/ticket $1 | awk '{print \$3}'); echo \$ip > /d/ip; $up"; }
# address NAME: from the first line of `mesh up`
address() { for _ in $(seq 150); do docker logs $p-"$1" 2>&1 | sed -n "s/^$1 is \(fd[0-9a-f:]*\),.*/\1/p" | tail -1 | grep . && return; sleep 0.1; done; echo none; }
ip_of() { for _ in $(seq 150); do [ -s "$work/$1/ip" ] && { cat "$work/$1/ip"; return; }; sleep 0.1; done; echo none; }
logged() { # logged CONTAINER TEXT SECONDS
  local s=$SECONDS; while [ $((SECONDS - s)) -le "$3" ]; do docker logs $p-"$1" 2>&1 | grep -x "$2" >/dev/null && return 0; sleep 0.2; done; return 1; }

docker network create --label $p --subnet $net.0/24 $p >/dev/null
mkdir "$work"/{server,laptop,web,db}
for d in server laptop web db; do mesh keygen /w/$d > "$work/$d.card"; done
mesh init /w/admin home "$(cat "$work/server.card")" >/dev/null
mesh add /w/admin laptop "$(cat "$work/laptop.card")" all >/dev/null
mesh add /w/admin web "$(cat "$work/web.card")" web >/dev/null
mesh add /w/admin db "$(cat "$work/db.card")" db >/dev/null
mesh ticket /w/admin ci 1h 30s web >/dev/null
for d in server laptop web db; do cp "$work"/admin/{admin.pub,network.map} "$work/$d/"; done
run server --ip $net.10 $img own /mesh server /m 51820
device laptop; device web; device db
W=$(address web) D=$(address db)
reach laptop $W "laptop reaches web"; reach laptop $D "laptop reaches db"

t=$(now); for j in j1 j2 j3 j4; do job $j ci & done; wait
for j in j1 j2 j3 j4; do ip_of $j > "$work/$j.addr" & done; wait
ips=$(cat "$work"/j?.addr | sort -u | grep -c '^fd[0-9a-f:]*$' || true)
[ "$ips" = 4 ] && r=0 || r=1; check $r "4 jobs join at once with one ticket, $ips addresses ($(since "$t")s)"
J1=$(cat "$work/j1.addr") J2=$(cat "$work/j2.addr")
reach j1 $W "a job reaches web"; reach laptop "$J1" "laptop reaches a job"; reach j1 "$J2" "jobs in one segment reach each other"

if [ "$part" = offline ]; then
docker restart -t 0 $p-server >/dev/null
sleep 1; docker restart -t 0 $p-laptop >/dev/null
reach laptop "$J1" "server and laptop restarted: the job is still a member" 25
docker rm -f $p-j3 >/dev/null; docker pause $p-j4 >/dev/null; t=$(now)
# Both idle timers start independently. Give each the same observation window.
logged laptop "removed j3" 50 & removed3=$!
logged laptop "removed j4" 50 & removed4=$!
r=0
wait "$removed3" || { echo "laptop still lists j3"; r=1; }
wait "$removed4" || { echo "laptop still lists j4"; r=1; }
check $r "laptop removed both offline jobs after $(since "$t")s"
r=0; docker logs $p-laptop 2>&1 | grep -x "removed j1" >/dev/null && r=1; check $r "a running job stays"
docker unpause $p-j4 >/dev/null; job j3 ci
reach laptop "$(cat "$work/j3.addr")" "a job joins again with its old address"
reach laptop "$(cat "$work/j4.addr")" "a job that was only disconnected returns by itself"
exit $failed
fi

apart web $D "web and db are in different segments"
apart j1 $D "a job cannot reach db"; apart db "$J1" "db cannot reach a job"
r=0; out=$(mesh join /w/fake $net.10:51820 /w/admin/ci.ticket laptop 2>&1) && r=1; case $out in *"already in use"*) ;; *) r=1;; esac; check $r "a job cannot call itself laptop"

mesh segments /w/admin ci db >/dev/null; publish
reach j1 $D "ticket moved to segment db: the job reaches db"
apart j1 $W "and no longer web"

# The server is stopped, so only the devices themselves can end a membership.
mesh ticket /w/admin short 25s 0 web >/dev/null; publish; made=$SECONDS
job j5 short; J5=$(ip_of j5); reach laptop "$J5" "a job joins with a 25 s ticket"
sleep 5; docker pause $p-server >/dev/null
r=0; t=$(wait_ping laptop "$J5" down 40) || r=1; age=$((SECONDS - made))
[ $age -ge 23 ] && [ $age -le 32 ] || r=1; check $r "server stopped: laptop drops the job when the ticket ends, after ${age}s"
r=0; logged laptop "removed j5" 3 && logged web "removed j5" 3 || r=1; check $r "laptop and web closed its tunnels themselves"
[ "$(docker wait $p-j5)" = 3 ] && r=0 || r=1; check $r "the job's program ends with a message"
docker unpause $p-server >/dev/null
reach laptop "$J1" "the other jobs go on" 25

mesh revoke /w/admin ci >/dev/null; publish
r=0; t=$(wait_ping laptop "$J1" down 10) || r=1; check $r "ticket revoked: its jobs are cut off after ${t}s"
r=0; mesh join /w/late $net.10:51820 /w/admin/ci.ticket late >/dev/null 2>&1 && r=1; check $r "nobody can join with it any more"
reach laptop $W "approved devices are not affected"
exit $failed
