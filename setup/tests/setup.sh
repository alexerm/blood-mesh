#!/usr/bin/env bash
# Usage: setup/tests/setup.sh /absolute/path/to/native/mesh NEW_TEST_DIR
set -euo pipefail
export MESH_BIN=${1:?native binary}
work=${2:?fresh absolute output directory}
mkdir -m 700 "$work"
MESH_LIBEXEC=$(cd "$(dirname "$0")/.." && pwd)
export MESH_LIBEXEC MESH_HOME="$work/owner"
setup="$MESH_LIBEXEC/mesh-setup"
reject() { if "$@"; then echo "unexpected success: $*" >&2; exit 1; fi; }
wait_for() {
  local end=$((SECONDS + 10))
  until grep -Fq "$1" "$work/log"; do
    if ! kill -0 "$pid" || (( SECONDS >= end )); then cat "$work/log"; exit 1; fi
    sleep .1
  done
}
reject "$setup" --ssh '-oProxyCommand=bad'
reject "$setup" --port 0
reject "$setup" --address 256.0.0.1
test ! -e "$MESH_HOME/admin"
port=$((31000 + $$ % 15000))
"$setup" --foreground --address 127.0.0.1 --port "$port" >"$work/log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
wait_for 'server ready, map version 1'
test "$(cat "$MESH_HOME/endpoint")" = "127.0.0.1:$port"
cmp "$MESH_HOME/admin/admin.pub" "$MESH_HOME/server/admin.pub"
test ! -e "$MESH_HOME/server/admin.key"
cp "$MESH_HOME/admin/admin.key" "$work/admin.backup"
cp "$MESH_HOME/server/device.key" "$work/server.backup"
cp -R "$MESH_HOME/admin" "$work/backup"
"$MESH_BIN" ticket "$MESH_HOME/admin" phone 1h 5m main
"$setup" publish
wait_for 'map version 2'
"$MESH_BIN" join "$work/phone" "127.0.0.1:$port" "$MESH_HOME/admin/phone.ticket" phone1
test -s "$work/phone/member"
kill "$pid"
wait "$pid" || true
trap - EXIT
reject "$setup" --foreground --address 127.0.0.1 --port "$port" --name different
"$setup" --foreground --address 127.0.0.1 --port "$port" >"$work/log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
wait_for 'server ready, map version 2'
cmp "$work/admin.backup" "$MESH_HOME/admin/admin.key"
cmp "$work/server.backup" "$MESH_HOME/server/device.key"
kill "$pid"
wait "$pid" || true
trap - EXIT
cp "$MESH_HOME/admin/network.map" "$work/current.map"
printf 'invalid map' > "$MESH_HOME/admin/network.map"
reject "$setup" publish
cmp "$work/current.map" "$MESH_HOME/server/network.map"
cp "$work/current.map" "$MESH_HOME/admin/network.map"
# A restored owner can produce a valid signature over an old or divergent map.
cp "$work/backup/network.map" "$MESH_HOME/admin/network.map"
reject "$setup" publish
cmp "$work/current.map" "$MESH_HOME/server/network.map"
"$MESH_BIN" ticket "$MESH_HOME/admin" divergent 1h 5m main
reject "$setup" publish
cmp "$work/current.map" "$MESH_HOME/server/network.map"
cp "$work/current.map" "$MESH_HOME/admin/network.map"
"$setup" publish
python3 "$MESH_LIBEXEC/tests/locks.py"
echo 'ok local setup, publish, native join, restart, map rollback protection and locks'

# Exercise the exact SSH command and tar streams against an isolated HOME.
mkdir "$work/bin" "$work/remote"
cat >"$work/bin/ssh" <<'SSH'
#!/usr/bin/env bash
set -eu
[[ $1 == -T && $2 == -- && $3 == user@demo && $# == 4 ]] || exit 78
export HOME=$TEST_REMOTE
if [[ $4 == "uname -sm" ]]; then echo "Linux aarch64"; exit; fi
exec sh -c "$4"
SSH
chmod +x "$work/bin/ssh"
export TEST_REMOTE="$work/remote" PATH="$work/bin:$PATH" MESH_HOME="$work/laptop"
"$setup" --ssh user@demo --foreground --binary "$MESH_BIN" --address 127.0.0.1 --port "$port" >"$work/log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
wait_for 'server ready, map version 1'
"$MESH_BIN" ticket "$MESH_HOME/admin" guest 1h 5m main
"$setup" publish
wait_for 'map version 2'
test -z "$(find "$TEST_REMOTE" -name admin.key -o -name '*.ticket')"
cmp "$TEST_REMOTE/.local/state/blood-mesh/server/network.map" "$MESH_HOME/admin/network.map"
reject "$setup" --ssh user@other --foreground --address 127.0.0.1 --port "$port"
echo 'ok SSH transport, public files only, mismatched target refused'
