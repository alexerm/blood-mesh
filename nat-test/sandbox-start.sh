#!/usr/bin/env bash
# Time from a sandbox's first boot command until a laptop reads a reply over Mesh.
# Uses the local blood-mesh-build image and a Linux mesh executable for this host.
set -euo pipefail
umask 077
bin=$(realpath "${1:?pass the Linux mesh binary}")
test -x "$bin"
image=blood-mesh-build
work=$(mktemp -d)
net="mesh-start-$$"
cleanup() {
  docker ps -aq --filter "label=$net" | xargs -r docker rm -f >/dev/null
  docker network rm "$net" >/dev/null
  rm -rf "$work"
}
docker network create --internal "$net" >/dev/null
trap cleanup EXIT
base=(docker run --label "$net" --network "$net" -v "$bin:/mesh:ro")
admin() {
  "${base[@]}" --rm --user "$(id -u):$(id -g)" -v "$work:/w" "$image" /mesh "$@"
}
mkdir "$work/server" "$work/laptop"
admin init /w/admin home "$(admin keygen /w/server)"
admin add /w/admin laptop "$(admin keygen /w/laptop)" workspace
admin ticket /w/admin workspace-pass 1h 0 workspace
for peer in server laptop; do
  cp "$work"/admin/{admin.pub,network.map} "$work/$peer/"
done
"${base[@]}" -d --name "$net-server" -v "$work/server:/d:ro" "$image" own /mesh server /m 51820 >/dev/null
server=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$net-server"):51820
client=("${base[@]}" -d --cap-add NET_ADMIN --device /dev/net/tun
  --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0)
"${client[@]}" --name "$net-laptop" -v "$work/laptop:/d:ro" "$image" own /mesh up /m "$server" mesh0 >/dev/null
timeout_at=$((SECONDS + 15))
until docker exec "$net-laptop" /mesh status /m 2>/dev/null | grep -q 'server connected'; do
  if (( SECONDS >= timeout_at )); then docker logs "$net-laptop"; exit 1; fi
  sleep 0.1
done

# One boot command, a fresh identity per sandbox and the same mounted ticket.
boot='
start=$(date +%s%N)
mkdir /state
chown 1000:1000 /state
ip=$(/mesh join /state "$1" /ticket "$2" | awk "{print \$3}")
chown -R 1000:1000 /state
/mesh up /state "$1" mesh0 >/tmp/mesh.log 2>&1 &
until ip -6 addr show mesh0 2>/dev/null | grep -Fq "inet6 $ip/"; do
  if (( SECONDS >= 10 )); then cat /tmp/mesh.log; exit 1; fi
  sleep 0.01
done
echo "$ip $start"
exec perl -MIO::Socket::IP -e "
  my \$s = IO::Socket::IP->new(LocalAddr => q($ip), LocalPort => 8080, Listen => 1) or die;
  while(my \$c = \$s->accept){ print \$c qq($2\\n); close \$c; }"
'
measure() {
  local name=$1 ip start end
  "${client[@]}" --name "$net-$name" -v "$work/admin/workspace-pass.ticket:/ticket:ro" \
    "$image" bash -euo pipefail -c "$boot" boot "$server" "$name" >/dev/null
  read -r -t 15 ip start < <(docker logs -f "$net-$name")
  [[ $ip == fd* && $start =~ ^[0-9]+$ ]]
  end=$(docker exec "$net-laptop" timeout 10 bash -ec '
    until reply=$(cat < /dev/tcp/"$1"/8080 2>/dev/null); do sleep 0.01; done
    [[ $reply == "$2" ]]
    date +%s%N' probe "$ip" "$name")
  echo "$name $ip $(( (end - start) / 1000000 )) ms to first TCP reply"
}
pids=()
for i in 1 2 3 4; do measure "agent-$i" & pids+=("$!"); done
result=0
for pid in "${pids[@]}"; do wait "$pid" || result=1; done
exit "$result"