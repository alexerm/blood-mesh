#!/usr/bin/env bash
# Disposable pilot for an Android emulator. Run start, status or stop.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work="$PWD/.blood/android-pilot"
bin=${LINUX_MESH:-"$PWD/.blood/native/mesh-linux-arm64"}
image=blood-mesh-build
tag=bm-android
label="blood-mesh.pilot=$tag"
field() { docker exec "$tag-web" /mesh status /m json 2>/dev/null | perl -MJSON::PP -0777 -e '$k=shift; $j=eval {decode_json(<>)} or exit 1; print $j->{$k} // ""' "$1"; }
cleanup() {
  local id
  docker rm -f "$tag-proxy" >/dev/null 2>&1 || true
  for id in $(docker ps -aq --filter "label=$label"); do docker rm -f "$id" >/dev/null; done
  for id in $(docker network ls -q --filter "label=$label"); do docker network rm "$id" >/dev/null; done
  if [ -f "$work/created-by-android-pilot" ]; then rm -rf .blood/android-pilot; fi
}
case ${1:-} in
  stop) cleanup; exit ;;
  status)
    docker logs --tail 20 "$tag-server"
    docker exec "$tag-web" /mesh status /m
    docker logs --tail 20 "$tag-web"
    exit ;;
  start) ;;
  *) echo "Usage: $0 start|status|stop" >&2; exit 2 ;;
esac
test -x "$bin"
docker image inspect "$image" >/dev/null
mkdir "$work"
touch "$work/created-by-android-pilot"
trap cleanup EXIT
trap 'exit 130' INT TERM
mesh() {
  docker run --rm --user "$(id -u):$(id -g)" --network none -v "$bin:/mesh:ro" -v "$work:/w" "$image" /mesh "$@"
}
for node in server web; do mesh keygen "/w/$node" > "$work/$node.card"; done
mesh init /w/admin pilot "$(cat "$work/server.card")"
mesh add /w/admin web "$(cat "$work/web.card")" all
mesh route /w/admin web exit
mesh sparse /w/admin
# A ticket and a device must have distinct names. Allow "phone" as the device name.
mesh ticket /w/admin mobile-pass 1h 5m all
mesh export /w/admin web
cp "$work/admin/mobile-pass.ticket" "$work/phone.ticket"
cp "$work/admin/admin.pub" "$work/admin/network.map" "$work/server/"
cp "$work/admin/admin.pub" "$work/web/"
cp "$work/admin/web.map" "$work/web/network.map"
docker network create --internal --label "$label" "$tag" >/dev/null
docker network create --internal --subnet 203.0.113.0/24 --label "$label" "$tag-public" >/dev/null
docker run -d --name "$tag-server" --label "$label" --network "$tag" \
  -p 127.0.0.1:51828:51820/udp -p 127.0.0.1:443:443/tcp -v "$bin:/mesh:ro" -v "$work/server:/d:ro" \
  "$image" own /mesh server /m 51820 >/dev/null
server=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$tag-server")
# Docker needs a non-internal interface to publish the loopback port.
docker network connect bridge "$tag-server"
docker port "$tag-server" 51820/udp | grep -Fx 127.0.0.1:51828
docker port "$tag-server" 443/tcp | grep -Fx 127.0.0.1:443
docker run -d --name "$tag-proxy" --label "$label" --network "container:$tag-server" \
  -v "$bin:/mesh:ro" "$image" /mesh fallback server 443 51820 >/dev/null
docker run -d --name "$tag-web" --label "$label" --network "$tag" --cap-add NET_ADMIN \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  --device /dev/net/tun -v "$bin:/mesh:ro" -v "$work/web:/d:ro" "$image" own /mesh up /m "$server:51820" mesh0 >/dev/null
docker network connect "$tag-public" "$tag-web"
docker run -d --name "$tag-public-http" --label "$label" --network "$tag-public" --ip 203.0.113.50 \
  --entrypoint perl "$image" -MIO::Socket::INET -e '
  $s=IO::Socket::INET->new(LocalAddr=>"203.0.113.50",LocalPort=>8000,Listen=>8,ReuseAddr=>1) or die $!;
  while ($c=$s->accept) {
    $body="Blood Mesh simulated public HTTP\n";
    print $c "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ",length($body),"\r\n\r\n",$body;
    close $c;
  }' >/dev/null
for attempt in {1..20}; do
  if [ "$(field server_connected || true)" = 1 ]; then break; fi
  echo "Waiting for Linux peer ($attempt/20)"
  sleep 1
done
[ "$(field server_connected)" = 1 ] || { echo "web did not connect to the server" >&2; exit 1; }
web6=$(field address6) web4=$(field address)
echo "web is $web6, for IPv4 programs in its container $web4"
docker exec "$tag-web" /mesh allow /m exit
docker exec -d "$tag-web" perl -MIO::Socket::IP -e '
  $s=IO::Socket::IP->new(LocalHost=>"::",LocalPort=>8000,V6Only=>0,GetAddrInfoFlags=>0,Listen=>8,ReuseAddr=>1) or die $!;
  while ($c=$s->accept) {
    $body="Blood Mesh pilot connected\n";
    print $c "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ",length($body),"\r\n\r\n",$body;
    close $c;
  }'
for host in "[$web6]" "$web4"; do
  docker exec "$tag-web" curl -gfsS --noproxy '*' --retry 3 --retry-connrefused --max-time 3 "http://$host:8000/" | grep -Fx 'Blood Mesh pilot connected'
done
docker exec "$tag-web" curl -fsS --noproxy '*' --retry 3 --retry-connrefused --max-time 3 http://203.0.113.50:8000/ | grep -Fx 'Blood Mesh simulated public HTTP'
echo "Emulator UDP 10.0.2.2:51828, TCP 10.0.2.2:443, ticket $work/phone.ticket"
echo "Peer http://[$web6]:8000/ or http://web.pilot.mesh:8000/, exit web, simulated public http://203.0.113.50:8000/"
trap - EXIT
