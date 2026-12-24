#!/usr/bin/env bash
# Brings a Linux sandbox into the mesh with one command, through any remote shell that passes on its input.
# Usage: sandbox.sh PROGRAM TICKET SERVER:PORT NAME SHELL...
#   sandbox.sh mesh-linux-amd64 ci.ticket 203.0.113.5:51820 box1 ssh user@host
#   sandbox.sh mesh-linux-amd64 ci.ticket 203.0.113.5:51820 box1 boat ssh bx_123
#   sandbox.sh mesh-linux-arm64 ci.ticket 203.0.113.5:51820 box1 docker exec -i CONTAINER sh -c
# PROGRAM comes from build.sh, TICKET from `mesh ticket`. The sandbox needs root or sudo, and /dev/net/tun.
# It leaves the mesh by itself when it is gone for longer than the ticket allows. Prints its address.
set -euo pipefail
[ $# -ge 5 ] || { sed -n '2,9s/^# //p' "$0"; exit 2; }
program=$1 ticket=$2 server=$3 name=$4; shift 4
[[ $server =~ ^[0-9.]+:[0-9]+$ && $name =~ ^[a-z0-9-]+$ ]] || { echo "expected SERVER:PORT as numbers and a NAME of a-z, 0-9 and -"; exit 2; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
install -m 755 "$program" "$work/mesh"; install -m 600 "$ticket" "$work/ticket"
remote='set -e; umask 077; dir=/var/lib/mesh/sandbox; sudo=; owner=$(id -u):$(id -g)
if [ "$(id -u)" = 0 ]; then owner=65534:65534; else sudo="sudo -n"; fi
t=$(mktemp -d); trap "rm -rf $t" EXIT; tar xf - -C "$t"
[ -c /dev/net/tun ] || { echo "this sandbox has no /dev/net/tun" >&2; exit 1; }
# Root runs the program, so it lies where only root can change it. In some images that is not true of /usr/local/bin.
mesh=/var/lib/mesh/bin/mesh
if [ -d $dir ] && $sudo $mesh status $dir >/dev/null 2>&1; then echo "already in the mesh" >&2; $sudo $mesh status $dir | head -1; exit 0; fi
$sudo mkdir -p /var/lib/mesh/bin $dir; $sudo chown 0:0 /var/lib/mesh /var/lib/mesh/bin; $sudo chmod 755 /var/lib/mesh /var/lib/mesh/bin
$sudo install -o 0 -g 0 -m 755 "$t/mesh" $mesh; $sudo mkdir -p /usr/local/bin; $sudo ln -sf $mesh /usr/local/bin/mesh
$sudo chown -R "$(id -u):$(id -g)" $dir
$mesh join $dir '$server' "$t/ticket" '$name'
$sudo chown -R $owner $dir
if [ -d /run/systemd/system ]; then $sudo $mesh install up $dir '$server' mesh0 >/dev/null
else $sudo sh -c "setsid nohup $mesh up $dir '$server' mesh0 >/var/log/mesh.log 2>&1 </dev/null &"; fi
for _ in $(seq 100); do $sudo $mesh status $dir 2>/dev/null | grep "server connected" && exit 0; sleep 0.1; done
echo "joined, but the server does not answer; see /var/log/mesh.log or journalctl -u mesh-sandbox" >&2; exit 1'
COPYFILE_DISABLE=1 tar cf - --no-xattrs -C "$work" mesh ticket | "$@" "$remote"
