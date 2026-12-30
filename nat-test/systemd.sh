#!/usr/bin/env bash
# Tests `mesh install` with a real systemd: a server and a device, each in its own container.
# Usage: systemd.sh path/to/linux/mesh
set -euo pipefail
bin=$(realpath "$1") img=blood-mesh-systemd p=bmt-systemd net=172.31.40
work=$(mktemp -d); failed=0
clean() { docker ps -aq --filter "label=$p" | xargs -r docker rm -f >/dev/null; docker network ls -q --filter "label=$p" | xargs -r docker network rm >/dev/null; }
finish() { if [ $failed != 0 ]; then for c in server a; do echo "--- $c"; docker exec $p-$c journalctl -u 'mesh-*' -n 30 --no-pager 2>&1 || true; done; fi; clean; rm -rf "$work"; }
trap finish EXIT; clean
check() { if [ "$1" = 0 ]; then echo "ok    systemd: $2"; else echo "FAIL  systemd: $2"; failed=1; fi; }
# within SECONDS TEXT COMMAND...: the command succeeds in time.
within() { local r=1 s=$SECONDS; while [ $((SECONDS - s)) -le "$1" ]; do "${@:3}" >/dev/null 2>&1 && { r=0; break; }; sleep 0.2; done; check $r "$2"; }
in_() { docker exec "$p-$1" "${@:2}"; }
sh_() { docker exec "$p-$1" bash -c "set -o pipefail; $2"; }
docker build -q -t $img - >/dev/null <<'D'
FROM blood-mesh-build
RUN apt-get update -q && apt-get install -yq systemd dbus >/dev/null
D
docker network create --label $p --subnet $net.0/24 $p >/dev/null
# systemd needs the rights of a whole machine. Only these two containers have them.
for c in server:10 a:21; do
  docker run -d --label $p --privileged --cgroupns private --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 --tmpfs /run --tmpfs /tmp --name $p-${c%:*} --hostname ${c%:*} --network $p --ip $net.${c#*:} \
    -v "$bin":/mesh:ro -v "$work":/w $img /lib/systemd/systemd >/dev/null
done
for c in server a; do
  within 30 "$c: systemd runs" sh_ $c 'systemctl is-system-running | grep -E "running|degraded"'
  sh_ $c "install -o root -m 755 /mesh /usr/local/bin/mesh; useradd -m user; mkdir -p /srv/home; mesh keygen /srv/home > /w/$c.card"
done
sh_ a 'mesh init /w/admin home "$(cat /w/server.card)" && mesh add /w/admin a "$(cat /w/a.card)"' >/dev/null
for c in server a; do sh_ $c 'cp /w/admin/admin.pub /w/admin/network.map /srv/home/; chown -R user:user /srv/home; systemd-analyze verify /etc/systemd/system/mesh-home.service 2>/dev/null || true'; done

r=0; sh_ server 'mesh install server /srv/home 443' >/dev/null || r=1; check $r "mesh install server"
within 10 "the server runs on port 443" sh_ server 'journalctl -u mesh-home | grep "server ready"'
same() { [ "$1" = "$2" ] && check 0 "$3" || check 1 "$3 ('$1', expected '$2')"; }
same "$(sh_ server 'ps -o user= -C mesh | sort -u | xargs')" user "it runs as the owner of its folder"
same "$(sh_ server 'systemd-analyze verify /etc/systemd/system/mesh-home.service 2>&1 | grep mesh-home || true')" "" "systemd finds no fault in the unit of the server"

before=$(sh_ a 'ip rule; ip route; cat /etc/resolv.conf')
r=0; sh_ a "mesh install up /srv/home $net.10:443 mesh0" >/dev/null || r=1; check $r "mesh install up"
within 15 "the device reaches the server" sh_ a 'mesh status /srv/home | grep "server connected"'
same "$(sh_ a 'systemd-analyze verify /etc/systemd/system/mesh-home.service 2>&1 | grep mesh-home || true')" "" "systemd finds no fault in the unit of the device"
same "$(sh_ a 'ps -o user= -p $(systemctl show -p MainPID --value mesh-home) | xargs || true')" user "the program gave up root"
within 5 "mesh status answers" sh_ a 'mesh status /srv/home | grep "server connected"'
old=$(sh_ a 'systemctl show -p MainPID --value mesh-home'); sh_ a "kill -9 $old"
within 15 "killed: systemd starts it again and it connects" sh_ a "[ \$(systemctl show -p MainPID --value mesh-home) != $old ] && mesh status /srv/home | grep 'server connected'"
docker restart -t 5 $p-a >/dev/null
within 40 "the machine restarts: the device connects by itself" sh_ a 'mesh status /srv/home | grep "server connected"'
r=0; sh_ a 'mesh uninstall /srv/home' >/dev/null || r=1; check $r "mesh uninstall"
within 5 "no program and no tunnel device is left" sh_ a '! pgrep -x mesh && ! ip link show mesh0'
same "$(sh_ a 'ip rule; ip route; cat /etc/resolv.conf')" "$before" "rules, routes and resolver are as before"
exit $failed
