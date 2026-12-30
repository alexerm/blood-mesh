#!/usr/bin/env bash
# MESH_LINUX_PATH=/absolute/path/to/mesh nat-test/sparse.sh
# Uses the existing blood-mesh-build image. All Docker resources have a unique label.
set -euo pipefail
umask 077
: "${MESH_LINUX_PATH:?Set MESH_LINUX_PATH to the Linux mesh executable}"
bin=$(realpath "$MESH_LINUX_PATH")
[ -f "$bin" ] || { echo "Missing mesh executable: $bin" >&2; exit 2; }
img=blood-mesh-build
work=$(mktemp -d "${TMPDIR:-/tmp}/blood-mesh-sparse.XXXXXXXX")
tag="bm-sparse-$(basename "$work" | tr '[:upper:]' '[:lower:]')"
label="blood-mesh-sparse=$tag"
finish() {
  local result=$? ids
  trap - EXIT INT TERM
  set +e
  if [ "$result" -ne 0 ]; then
    for node in server a b dns observer job; do
      echo "--- $node" >&2
      docker logs --tail 40 "$tag-$node" >&2 2>&1 || true
    done
  fi
  ids=$(docker ps -aq --filter "label=$label")
  while IFS= read -r id; do [ -z "$id" ] || docker rm -f "$id" >/dev/null || result=1; done <<< "$ids"
  ids=$(docker network ls -q --filter "label=$label")
  while IFS= read -r id; do [ -z "$id" ] || docker network rm "$id" >/dev/null || result=1; done <<< "$ids"
  rm -rf "$work"
  exit "$result"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
fail() { echo "FAIL: $*" >&2; exit 1; }
mesh() { docker run --rm --user "$(id -u):$(id -g)" --label "$label" --network "$tag" -v "$bin:/mesh:ro" -v "$work:/w" "$img" /mesh "$@"; }
run() { local node=$1; shift; docker run -d --label "$label" --name "$tag-$node" --network "$tag" --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 -v "$bin:/mesh:ro" -v "$work/$node:/d" "$img" "$@" >/dev/null; }
status() { docker exec "$tag-$1" /mesh status /m json; }
connected() { status "$1" 2>/dev/null | perl -MJSON::PP -0777 -e '$j=eval {decode_json(<>)}; exit !($j && $j->{server_connected})'; }
wait_connected() {
  local end=$((SECONDS + 35))
  while [ "$SECONDS" -le "$end" ]; do
    if connected "$1"; then return 0; fi
    sleep 0.2
  done
  fail "$1 did not connect to the server"
}
no_peer() { status "$1" | perl -MJSON::PP -0777 -e '$name=shift; $j=decode_json(<>); exit scalar(grep { $_->{name} eq $name } @{$j->{peers}}) ? 1 : 0' "$2"; }
version() { status "$1" | perl -MJSON::PP -0777 -e 'print decode_json(<>)->{version}'; }
fetch() { docker exec "$tag-$1" curl --silent --show-error --fail --max-time 3 --noproxy '*' "http://[$2]:$3/" 2>/dev/null; }
wait_fetch() {
  local end=$((SECONDS + 35)) value
  while [ "$SECONDS" -le "$end" ]; do
    value=$(fetch "$1" "$2" "$3" || true)
    [ "$value" = "$4" ] && return 0
    sleep 0.2
  done
  fail "$1 could not fetch $2:$3 (got '$value')"
}

docker network create --internal --label "$label" "$tag" >/dev/null
mkdir "$work"/{server,a,b,dns,observer,job}
for node in server a b dns observer; do mesh keygen "/w/$node" > "$work/$node.card"; done
mesh init /w/admin home "$(cat "$work/server.card")" >/dev/null
mesh add /w/admin a "$(cat "$work/a.card")" all >/dev/null
mesh add /w/admin b "$(cat "$work/b.card")" web >/dev/null
mesh add /w/admin dns "$(cat "$work/dns.card")" web >/dev/null
mesh add /w/admin observer "$(cat "$work/observer.card")" all >/dev/null
mesh isolate /w/admin ci on >/dev/null
mesh rule /w/admin ci b tcp/8000 >/dev/null
mesh ticket /w/admin ci-ticket 1h 30s ci >/dev/null
# Start the observer from the previous full map to exercise a live directory upgrade.
cp "$work/admin/admin.pub" "$work/admin/network.map" "$work/observer/"
mesh sparse /w/admin >/dev/null
for node in a b dns; do
  mesh export /w/admin "$node" >/dev/null
  cp "$work/admin/admin.pub" "$work/$node/admin.pub"
  cp "$work/admin/$node.map" "$work/$node/network.map"
done
cp "$work/admin/admin.pub" "$work/admin/network.map" "$work/server/"
cp "$work/admin/ci-ticket.ticket" "$work/job/ticket"
run server own /mesh server /m 51820
server_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$tag-server")
[ -n "$server_ip" ] || fail 'server has no Docker address'
for node in a b dns observer; do
  # The arguments expand in the container's shell.
  # shellcheck disable=SC2016
  run "$node" sh -ec 'own; exec /mesh up /m "$1:51820" mesh0' sh "$server_ip"
done
for node in a b dns observer; do wait_connected "$node"; done
field() { status "$1" | perl -MJSON::PP -0777 -e '$k=shift; print decode_json(<>)->{$k}' "$2"; }
B=$(field b address6) DNS=$(field dns address6) resolver=$(field a range); resolver=${resolver%.0.0/16}.255.253
deadline=$((SECONDS + 20))
until [ "$(version observer)" = "$(version a)" ]; do
  [ "$SECONDS" -lt "$deadline" ] || fail 'observer did not upgrade from v4'
  sleep 0.3
done
no_peer observer b || fail 'observer retained its eager roster after migration'
echo 'ok: full-map observer upgraded to the compact directory'
no_peer a b || fail 'untouched b was eagerly loaded on a'
no_peer a dns || fail 'untouched dns was eagerly loaded on a'
echo 'ok: untouched approved devices have no remotes on a'

# Only one echo request is emitted. A retry would hide loss of the first packet.
docker exec "$tag-a" ping -n -c 1 -W 15 "$B" >/dev/null || fail 'first packet to unknown b was not delivered and answered'
echo 'ok: first packet to previously unknown approved IP arrived'

# Query the mesh DNS address directly, leaving Docker resolver configuration untouched.
docker exec "$tag-a" perl -MIO::Socket::INET -e '
  $s=IO::Socket::INET->new(PeerAddr=>$ARGV[0],PeerPort=>53,Proto=>"udp") or die $!;
  $s->send(pack("n6",0x4321,0x0100,1,0,0,0)."\3dns\4home\4mesh\0".pack("n2",28,1)) or die $!;
  $SIG{ALRM}=sub { die "DNS timeout\n" }; alarm 15; $s->recv($r,512); alarm 0;
  length($r)>=28 && unpack("n",substr($r,0,2))==0x4321 && (unpack("n",substr($r,2,2)) & 0x800f)==0x8000 && unpack("n",substr($r,6,2))>0 && substr($r,-16) eq Socket::inet_pton(Socket::AF_INET6(),$ARGV[1]) or die "unexpected DNS answer\n";
' "$resolver" "$DNS" || fail 'DNS lookup of unknown approved device failed'
echo 'ok: DNS resolves dns.home.mesh to its approved address'

# Keep the peer link live while the coordinator stops answering.
deadline=$((SECONDS + 15))
direct() {
  status "$1" | perl -MJSON::PP -0777 -e '
    $name=shift; $j=decode_json(<>);
    exit scalar(grep { $_->{name} eq $name && index($_->{path}, "direct ") == 0 } @{$j->{peers}}) ? 0 : 1' "$2"
}
until direct a b && direct b a; do
  [ "$SECONDS" -lt "$deadline" ] || fail 'direct peer path did not form'
  sleep 0.2
done
docker exec "$tag-a" ping -n -c 1 -W 2 "$B" || fail 'direct path failed before pause'
paused=$SECONDS
docker pause "$tag-server" >/dev/null
echo "Coordinator paused in $((SECONDS - paused)) s"
# A single lost datagram does not establish a policy cutoff. Sample the full
# window, require delivery into the eighth second and silence after ten.
docker exec "$tag-a" ping -n -c 25 -i 0.5 -W 1 "$B" > "$work/window" || fail 'direct peer unavailable during outage'
awk -F'icmp_seq=' '/bytes from/ { last=$2+0; received++ }
  END { print "Direct replies:", received, "last sequence:", last; exit !(received >= 14 && last >= 16 && last <= 21) }' "$work/window" ||
  { cat "$work/window"; fail 'unexpected policy cutoff'; }
if docker exec "$tag-a" ping -n -c 2 -i 0.3 -W 1 "$B" >/dev/null; then fail 'peer continued past policy freshness deadline'; fi
docker unpause "$tag-server" >/dev/null
wait_connected a
wait_connected b
docker exec "$tag-a" ping -n -c 3 -i 0.5 -W 4 "$B" >/dev/null || fail 'peer did not recover after coordinator resumed'
echo 'ok: traffic pauses on stale policy and recovers after reconnect'

# Both ports run the same server. Observer has unrestricted access and is the
# positive control for the service that the isolated ticket must not reach.
docker exec -d "$tag-b" perl -MIO::Socket::IP -e '
  for $port (8000,8001) { if (fork()==0) { $s=IO::Socket::IP->new(LocalHost=>"::",GetAddrInfoFlags=>0,LocalPort=>$port,Listen=>16,ReuseAddr=>1) or die $!; while ($c=$s->accept) { while (<$c>) { last if /^\r?\n$/ } $body="port:$port\n"; print $c "HTTP/1.0 200 OK\r\nContent-Length: ",length($body),"\r\n\r\n",$body; close $c } exit } } wait while wait != -1;
'
wait_fetch observer "$B" 8000 port:8000
wait_fetch observer "$B" 8001 port:8001
# shellcheck disable=SC2016
run job sh -ec '/mesh join /d "$1:51820" /d/ticket job; own; exec /mesh up /m "$1:51820" mesh0' sh "$server_ip"
wait_connected job
wait_fetch job "$B" 8000 port:8000
if fetch job "$B" 8001 >/dev/null; then fail 'isolated ticket reached denied TCP port'; fi
[ "$(fetch job "$B" 8000)" = port:8000 ] || fail 'allowed port stopped working during denial check'
[ "$(fetch observer "$B" 8001)" = port:8001 ] || fail 'denied service stopped working during denial check'
echo 'ok: isolated ticket reaches allowed TCP port and cannot reach the live denied port'

docker exec "$tag-a" ping -n -c 3 -i 0.2 -W 3 "$DNS" >/dev/null || fail 'control peer dns is not reachable before revocation'
old_version=$(version a)
mesh revoke /w/admin b >/dev/null
cp "$work/admin/network.map" "$work/server/network.map.new"
mv "$work/server/network.map.new" "$work/server/network.map"
end=$((SECONDS + 35))
while [ "$SECONDS" -le "$end" ]; do
  current=$(version a 2>/dev/null || echo 0)
  [ "$current" -gt "$old_version" ] && break
  sleep 0.2
done
[ "${current:-0}" -gt "$old_version" ] || fail 'a did not receive the changed map'
if docker exec "$tag-a" ping -n -c 3 -i 0.2 -W 2 "$B" >/dev/null 2>&1; then fail 'revoked b remains reachable'; fi
docker exec "$tag-a" ping -n -c 3 -i 0.2 -W 3 "$DNS" >/dev/null || fail 'control peer dns became unreachable after revocation'
echo 'ok: changed map revokes b'
