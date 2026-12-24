#!/usr/bin/env bash
# Usage: setup/tests/systemd.sh /absolute/path/to/linux/mesh [--ssh]
# Uses the local blood-mesh-systemd image built by nat-test/systemd.sh.
set -euo pipefail
lib=$(cd "$(dirname "$0")/.." && pwd)
container=bmt-setup-$$
image=blood-mesh-systemd
if [[ ${2:-} == --ssh ]]; then
  image=blood-mesh-setup-ssh
  docker build -q -t "$image" - <<'DOCKER'
FROM blood-mesh-systemd
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server openssh-client && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
DOCKER
fi
docker run -d --privileged --cgroupns private --tmpfs /run --tmpfs /tmp \
  --network none --name "$container" -v "$lib":/setup:ro -v "$1":/bin/mesh-core:ro \
  "$image" /lib/systemd/systemd >/dev/null
trap 'docker rm -f "$container" >/dev/null' EXIT
# Variables in this block belong to the container.
# shellcheck disable=SC2016
docker exec -e TRANSPORT="${2:-local}" "$container" bash -ec '
until test -S /run/systemd/private; do
  echo "Waiting for systemd socket ($SECONDS s)"
  (( SECONDS < 15 )) || exit 1
  sleep .2
done
timeout 30 systemctl is-system-running --wait || test "$(systemctl is-system-running)" = degraded
export MESH_HOME=/root/network MESH_LIBEXEC=/setup MESH_BIN=/bin/mesh-core
args=(--address 127.0.0.1)
if [[ $TRANSPORT == --ssh ]]; then
  umask 077
  mkdir -p -m 700 ~/.ssh
  ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519
  cp ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys
  ssh-keygen -A
  # Record the archive members as received by sshd, before extraction.
  cat >/usr/local/bin/tar <<\TAR
#!/bin/bash
if [[ $1 == -xf ]]; then
  tee >(/usr/bin/tar -tf - >>/root/received) | /usr/bin/tar "$@"
else
  exec /usr/bin/tar "$@"
fi
TAR
  chmod 755 /usr/local/bin/tar
  systemctl start ssh.service
  printf "127.0.0.1 " > ~/.ssh/known_hosts
  cat /etc/ssh/ssh_host_ed25519_key.pub >> ~/.ssh/known_hosts
  printf "Host isolated\n HostName 127.0.0.1\n HostKeyAlgorithms ssh-ed25519\n StrictHostKeyChecking yes\n BatchMode yes\n" > ~/.ssh/config
  chmod 600 ~/.ssh/config ~/.ssh/authorized_keys ~/.ssh/id_ed25519
  args=(--ssh root@isolated --binary "$MESH_BIN")
fi
/setup/mesh-setup "${args[@]}"
test "$(cat "$MESH_HOME/endpoint")" = 127.0.0.1:51820
unit=mesh-server.service
test "$(systemctl is-enabled "$unit")" = enabled
pid=$(systemctl show "$unit" -p MainPID --value)
test "$(ps -o user:20= -p "$pid" | xargs)" = blood-mesh
/setup/mesh-setup "${args[@]}"
test "$pid" = "$(systemctl show "$unit" -p MainPID --value)"
"$MESH_BIN" ticket "$MESH_HOME/admin" guest 1h 5m main
/setup/mesh-setup publish
cmp "$MESH_HOME/admin/network.map" /var/lib/blood-mesh/server/network.map
test ! -e /var/lib/blood-mesh/server/admin.key
if [[ $TRANSPORT == --ssh ]]; then
  test -s "$MESH_HOME/admin/admin.key"
  test -s /root/received
  sort -u /root/received
  diff -u <(printf "%s\n" admin.pub mesh mesh-server network.map) <(sort -u /root/received)
fi
if MESH_HOME=/root/other /setup/mesh-setup "${args[@]}"; then exit 1; fi
systemctl is-active "$unit"
echo "ok systemd service, dedicated account, idempotent install, publish and ownership"
'
